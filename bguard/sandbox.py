"""Run one package version in throwaway containers and collect what it did."""
import io
import json
import os
import shlex
import subprocess
import tarfile
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from . import traffic
from .decoys import Decoys

ROOT = Path(__file__).resolve().parent.parent
SANDBOX, INTERNET = "bguard-sandbox", "bguard-internet"

LIMITS = ["--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=512", "--memory=2g"]

# Root inside the container, but only able to start programs as "dev" and watch them.
# It needs DAC_OVERRIDE to look up which file or socket a number in the trace means.
RECORDER = ["--user=root", "--cap-add=SETUID", "--cap-add=SETGID", "--cap-add=SYS_PTRACE",
            "--cap-add=DAC_OVERRIDE"]

# Where programs look for extra certificates to trust.
CERTIFICATE = "/etc/ssl/certs/extra-ca.crt"
TRUST = [f"--env={name}={CERTIFICATE}" for name in
         ("NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")]


@dataclass
class Observation:
    traces: dict    # {phase: [[trace text per process] per program we started]}
    exits: dict     # {phase: exit code}
    starts: dict    # {phase: start time}
    used: dict      # how many functions and commands were tried
    traffic: list   # what the pretend internet heard
    decoys: Decoys  # the fake secrets this run had


class SandboxError(RuntimeError):
    pass


def docker_bytes(*args):
    """Run docker and return (stdout, stderr) as bytes."""
    result = subprocess.run(["docker", *args], capture_output=True)
    if result.returncode != 0:
        text = (result.stdout + result.stderr).decode(errors="replace")
        raise SandboxError(text.strip()[-3000:])
    return result.stdout, result.stderr


def docker(*args):
    return b"".join(docker_bytes(*args)).decode(errors="replace")


def build_image():
    for image in (SANDBOX, INTERNET):
        docker("build", "-q", "-t", image, str(ROOT / image.removeprefix("bguard-")))


class PretendInternet:
    """A container that owns a network with no way out, and answers everything on it."""

    def __init__(self, folder):
        self.name = f"bguard-{uuid.uuid4().hex[:12]}"
        self.log = folder / "internet"
        self.log.mkdir()
        self.log.chmod(0o777)
        self.resolv = folder / "resolv.conf"
        self.resolv.write_text("nameserver 127.0.0.1\n")
        self.resolv.chmod(0o644)

    def __enter__(self):
        try:
            # Its extra powers cover only its own private network, and start.sh drops them.
            docker("run", "--detach", "--name", self.name, "--network=none", *LIMITS,
                   "--cap-add=NET_ADMIN", "--cap-add=NET_RAW", "--cap-add=SETUID",
                   "--cap-add=SETGID",
                   "--hostname=dev-laptop",  # some malware quits on sandbox-looking names
                   "-v", f"{self.resolv}:/etc/resolv.conf:ro", "-v", f"{self.log}:/log", INTERNET)
            deadline = time.monotonic() + 30
            while not (self.log / "ca.crt").exists():
                running = docker("inspect", "-f", "{{.State.Running}}", self.name).strip()
                if running != "true" or time.monotonic() > deadline:
                    raise SandboxError("The pretend internet did not start:\n"
                                       + docker("logs", self.name))
                time.sleep(0.1)
        except BaseException:
            self.remove()
            raise
        return self

    def finish(self):
        """Let it write down the last conversations, then read them."""
        docker("stop", "--time=15", self.name)
        return traffic.read_log(self.log / "traffic.jsonl")

    def remove(self):
        subprocess.run(["docker", "rm", "--force", self.name], capture_output=True)

    def __exit__(self, *_):
        self.remove()


def observe(ecosystem, spec):
    mounts = []
    local = Path(spec)
    if local.exists():
        local = local.resolve()
        mounts = ["-v", f"{local}:/src/{local.name}:ro"]
        spec = f"/src/{local.name}"

    with tempfile.TemporaryDirectory(prefix="bguard-", ignore_cleanup_errors=True) as tmp:
        tmp = Path(tmp)
        work, home = tmp / "work", tmp / "home"
        for folder in (work, home):
            folder.mkdir()
            folder.chmod(0o777)  # the container's user may not be ours
        decoys = Decoys()
        decoys.write_home(home)
        base = ["run", "--rm", *LIMITS, *mounts, "-v", f"{work}:/work"]

        # The real network, but no package code and no decoys.
        extra = shlex.split(os.environ.get("BGUARD_FETCH_ARGS", ""))
        docker(*base, *extra, SANDBOX, "/run.sh", "fetch", ecosystem, spec)

        # Package code and decoys, but only the pretend internet.
        env = [f"--env={key}={value}" for key, value in decoys.env.items()]
        with PretendInternet(tmp) as internet:
            recording, _ = docker_bytes(
                *base, *RECORDER, *env, *TRUST, f"--network=container:{internet.name}",
                "-v", f"{internet.log / 'ca.crt'}:{CERTIFICATE}:ro", "-v", f"{home}:/home/dev",
                SANDBOX, "/run.sh", "observe", ecosystem, spec)
            heard = internet.finish()
        return Observation(*read_recording(recording), heard, decoys)


def read_recording(data):
    """Unpack the recorder's tar file in memory. Nothing is written to disk."""
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive:
            if member.isfile():
                text = archive.extractfile(member).read().decode(errors="replace")
                files[member.name.removeprefix("./")] = text

    runs, exits, starts, used = {}, {}, {}, {"functions": 0, "commands": 0, "more": False}
    for name, text in files.items():
        run, _, rest = name.partition(".")
        phase, _, kind = run.partition("-")
        if rest.isdigit():
            runs.setdefault(run, {})[int(rest)] = text
        elif kind == "exit":
            exits[phase] = int(text)
        elif kind == "start":
            starts[phase] = float(text)
        elif run == "commands-count":
            used["commands"] = int(text)
        elif run == "use-progress":
            used |= read_progress(text)

    traces = {}
    for run in sorted(runs, key=lambda run: int(run.partition("@")[2])):
        # Lowest process id first, so each run starts with the command we typed.
        traces.setdefault(run.partition("@")[0], []).append(
            [text for _, text in sorted(runs[run].items())])
    return traces, exits, starts, used


def read_progress(text):
    """The package could have written this, so expect anything."""
    try:
        last = json.loads(text)
        # Without "more", it stopped in the middle of a call.
        return {"functions": int(last["done"]), "more": bool(last.get("more", True))}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {}
