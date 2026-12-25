"""Run one package version in throwaway containers and collect what it did."""
import os
import shlex
import subprocess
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

# Where programs look for extra certificates to trust.
CERTIFICATE = "/etc/ssl/certs/extra-ca.crt"
TRUST = [f"--env={name}={CERTIFICATE}" for name in
         ("NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")]


@dataclass
class Observation:
    traces: dict    # {phase: [trace text per process]}
    exits: dict     # {phase: exit code}
    starts: dict    # {phase: start time}
    traffic: list   # what the pretend internet heard
    decoys: Decoys  # the fake secrets this run had


class SandboxError(RuntimeError):
    pass


def docker(*args):
    result = subprocess.run(["docker", *args], capture_output=True, text=True)
    if result.returncode != 0:
        raise SandboxError((result.stdout + result.stderr).strip()[-3000:])
    return result.stdout + result.stderr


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
        work, trace, home = tmp / "work", tmp / "trace", tmp / "home"
        for folder in (work, trace, home):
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
            docker(*base, *env, *TRUST, f"--network=container:{internet.name}",
                   "-v", f"{internet.log / 'ca.crt'}:{CERTIFICATE}:ro",
                   "-v", f"{trace}:/trace", "-v", f"{home}:/home/dev",
                   SANDBOX, "/run.sh", "observe", ecosystem, spec)
            heard = internet.finish()
        return Observation(*read_traces(trace), heard, decoys)


def read_traces(folder):
    traces, exits, starts = {}, {}, {}
    # Lowest process id first, so each phase starts with the command we ran.
    for path in sorted(folder.iterdir(), key=lambda path: (len(path.name), path.name)):
        # The package could write here, so never follow a link it planted.
        if path.is_symlink() or not path.is_file():
            continue
        phase, _, rest = path.name.partition(".")
        if rest.isdigit():
            traces.setdefault(phase, []).append(path.read_text(errors="replace"))
        elif phase.endswith("-exit"):
            exits[phase.removesuffix("-exit")] = int(path.read_text().strip() or -1)
        elif phase.endswith("-start"):
            starts[phase.removesuffix("-start")] = float(path.read_text())
    return traces, exits, starts
