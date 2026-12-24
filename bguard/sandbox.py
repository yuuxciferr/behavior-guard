"""Run one package version in throwaway containers and collect its traces."""
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

IMAGE = "bguard-sandbox"
SANDBOX_DIR = Path(__file__).resolve().parent.parent / "sandbox"

# Fake secrets. Nothing here is real, so nothing can really be stolen.
DECOY_ENV = {
    "AWS_SECRET_ACCESS_KEY": "DECOY-aws",
    "GITHUB_TOKEN": "DECOY-github",
    "NPM_TOKEN": "DECOY-npm",
}

HARDENING = [
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--pids-limit=512",
    "--memory=2g",
    "--hostname=dev-laptop",  # some malware quits on sandbox-looking names
]


class SandboxError(RuntimeError):
    pass


def docker(*args):
    result = subprocess.run(["docker", *args], capture_output=True, text=True)
    if result.returncode != 0:
        raise SandboxError((result.stdout + result.stderr).strip()[-3000:])


def build_image():
    docker("build", "-q", "-t", IMAGE, str(SANDBOX_DIR))


def observe(ecosystem, spec):
    """Return {phase: [trace text, ...]} and {phase: exit code}."""
    mounts = []
    local = Path(spec)
    if local.exists():
        local = local.resolve()
        mounts = ["-v", f"{local}:/src/{local.name}:ro"]
        spec = f"/src/{local.name}"

    with tempfile.TemporaryDirectory(prefix="bguard-", ignore_cleanup_errors=True) as tmp:
        work, trace = Path(tmp, "work"), Path(tmp, "trace")
        for folder in (work, trace):
            folder.mkdir()
            folder.chmod(0o777)  # the container's user may not be ours
        resolv = Path(tmp, "resolv.conf")
        # Nobody listens there, but the question itself shows up in the trace.
        resolv.write_text("nameserver 127.0.0.1\noptions timeout:1 attempts:1\n")
        resolv.chmod(0o644)
        base = ["run", "--rm", *HARDENING, *mounts, "-v", f"{work}:/work"]

        extra = shlex.split(os.environ.get("BGUARD_FETCH_ARGS", ""))
        docker(*base, *extra, IMAGE, "/run.sh", "fetch", ecosystem, spec)

        env = [f"--env={key}={value}" for key, value in DECOY_ENV.items()]
        docker(*base, *env, "--network=none", "-v", f"{trace}:/trace",
               "-v", f"{resolv}:/etc/resolv.conf:ro",
               IMAGE, "/run.sh", "observe", ecosystem, spec)
        return read_traces(trace)


def read_traces(folder):
    traces, exits = {}, {}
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
    return traces, exits
