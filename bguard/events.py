"""Turn raw strace lines into a small set of meaningful events."""
import re
from typing import NamedTuple

HOME = "/home/dev"


class Event(NamedTuple):
    kind: str    # leak, secret, persist, network, exec, write, read, evade
    detail: str  # normalized, so the same behavior looks the same in each run


SECRETS = re.compile(
    rf"^{HOME}/(\.ssh/|\.aws/|\.azure/|\.kube/|\.docker/config|\.gnupg/|\.npmrc|\.pypirc|\.netrc"
    r"|\.git-credentials|\.bash_history|\.zsh_history|\.config/(gh|gcloud|google-chrome|chromium)/"
    r"|\.mozilla/|\.claude|\.cursor/|\.bitcoin/|\.ethereum/)|^/proc/\d+/environ$|^/etc/shadow$"
)
PERSISTENCE = re.compile(
    rf"^{HOME}/(\.bashrc|\.bash_profile|\.profile|\.zshrc|\.ssh/|\.config/(systemd|autostart)/)"
    r"|^/etc/(cron|systemd|profile)|\.pth$"
)
BORING_WRITES = re.compile(r"^/(dev|proc|tmp/npm-cache)(/|$)|^/work/.*/__pycache__/[^/]+$")

# Folding is risky: folding all of /tmp would let a dropped /tmp/payload hide
# behind someone else's temporary file. So only fold names known to be random.
# Profile.fold_random() learns the others by comparing repeat runs.
RANDOM_NAMES = [
    (re.compile(r"/tmp/tmp[a-z0-9_]{8}(?![a-z0-9_])"), "/tmp/tmp*"),  # Python's tempfile
    (re.compile(r"random\d\d(?![\w])"), "random*"),  # the steady names from use.py
    (re.compile(r"/proc/\d+"), "/proc/PID"),
]
# Unpacking files here is what an install is for. Later on, it is not.
INSTALL_WRITES = ("/work/", "/tmp/pip-install/")

# The address use.mjs and use.py hand to functions that want one. Fetching it is
# what we asked for. (A stolen secret sent there is still reported.)
OUR_ADDRESS = "example.invalid"

CALL = re.compile(r"^(\w+)\((.*)\)\s+= (-?\d+|\?)(.*)$")
STRING = re.compile(r'"((?:\\x[0-9a-f]{2})*)"')
DIR_FD = re.compile(r"^(?:AT_FDCWD|\d+)<([^>]*)>")
WRITE_FLAGS = re.compile(r"O_WRONLY|O_RDWR|O_CREAT")


def unhex(text):
    return bytes.fromhex(text.replace("\\x", ""))


def strings(text):
    return [unhex(match) for match in STRING.findall(text)]


def normalize(text):
    for pattern, replacement in RANDOM_NAMES:
        text = pattern.sub(replacement, text)
    return text


def absolute(args, path):
    path = path.decode(errors="replace")
    if not path.startswith("/"):
        match = DIR_FD.match(args)
        base = match.group(1) if match else "?"
        if "\\x" in base:
            base = unhex(base).decode(errors="replace")
        path = f"{base}/{path}"
    parts = []
    for part in path.split("/"):
        if part == "..":
            parts = parts[:-1]
        elif part not in ("", "."):
            parts.append(part)
    return "/" + "/".join(parts)


def dns_name(packet):
    """Read the hostname out of a raw DNS question."""
    labels, position = [], 12  # the header is 12 bytes
    while position < len(packet) and packet[position]:
        length = packet[position]
        label = packet[position + 1:position + 1 + length]
        if length > 63 or len(label) < length:
            return None
        labels.append(label.decode("ascii", errors="replace"))
        position += 1 + length
    return ".".join(labels) or None


def file_event(path, writing, succeeded):
    if writing and succeeded and PERSISTENCE.search(path):
        return Event("persist", normalize(path))
    # A failed read still counts here: looking for a key is a behavior too.
    if SECRETS.search(path):
        return Event("secret", normalize(path))
    if not succeeded:
        return None
    if writing:
        return None if BORING_WRITES.search(path) else Event("write", normalize(path))
    if path.startswith(HOME + "/"):
        return Event("read", normalize(path))
    return None


def parse_line(line):
    """Return the events for one strace line (usually none)."""
    match = CALL.match(line)
    if not match:
        return []
    call, args, result, _ = match.groups()
    succeeded = not result.startswith("-")
    values = strings(args)

    if call == "io_uring_setup" and succeeded:
        # io_uring does file and network work without the calls we watch.
        return [Event("evade", "io_uring_setup")]

    if call in ("execve", "execveat"):
        if not succeeded or not values:
            return []
        argv = STRING.findall(args.split("[", 1)[-1].split("]", 1)[0])
        command = " ".join(unhex(arg).decode(errors="replace") for arg in argv)
        return [Event("exec", normalize(command))]

    if call in ("open", "openat", "openat2", "creat"):
        if not values:
            return []
        writing = call == "creat" or bool(WRITE_FLAGS.search(args))
        event = file_event(absolute(args, values[0]), writing, succeeded)
        return [event] if event else []

    if call.startswith(("rename", "link", "symlink")):
        if len(values) < 2:
            return []
        event = file_event(absolute(args, values[-1]), True, succeeded)
        return [event] if event else []

    if call == "connect":
        port = re.search(r"sin6?_port=htons\((\d+)\)", args)
        if port and port.group(1) not in ("0", "53"):
            address = re.search(r'inet_(?:addr|pton)\((?:AF_INET6, )?"([^"]+)"', args)
            host = address.group(1) if address else "?"
            if "\\x" in host:
                host = unhex(host).decode()
            if host.startswith(("198.18.", "198.19.")):
                return []  # our pretend internet made this up, and logs it better
            return [Event("network", f"connect {host}:{port.group(1)}")]
        if "AF_UNIX" in args and values:
            path = values[0].decode(errors="replace")
            if "nscd" not in path:
                return [Event("network", f"connect unix:{path}")]
        return []

    if call.startswith("send") and (":53]" in args or "htons(53)" in args):
        names = {dns_name(value) for value in values if len(value) > 12}
        return [Event("network", f"lookup {name}") for name in sorted(filter(None, names))
                if name != OUR_ADDRESS]
    if call.startswith("send"):
        target = re.search(r'sin_port=htons\((\d+)\), sin_addr=inet_addr\("([^"]+)"', args)
        if target and values:
            host = unhex(target.group(2)).decode() if "\\x" in target.group(2) else target.group(2)
            if not host.startswith("127."):
                return [Event("network", f"udp packet to {host}:{target.group(1)}")]
    return []


def launch_arguments(text):
    """The command we started a run with, taken from its first line."""
    first = parse_line(text.split("\n", 1)[0])
    return first[0].detail if first else None


def is_ours(event, launch):
    """Our command, or the same one after its `#!` line named the real program."""
    arguments = launch.partition(" ")[2]
    return event.detail == launch or event.detail.endswith(" " + (arguments or launch))


def collect(traces):
    """{phase: [[trace text per process] per run]} -> {Event: sorted phases it was seen in}.

    The first process of each run is the command we typed ourselves. Its own
    start (and the `npm` -> `node npm` hop) is not package behavior.
    """
    seen = {}
    for phase, runs in traces.items():
        for texts in runs:
            for number, text in enumerate(texts):
                ours = launch_arguments(text) if number == 0 else None
                for event in all_events(text):
                    if ours is not None and event.kind == "exec" and is_ours(event, ours):
                        continue
                    if (phase == "install" and event.kind == "write"
                            and event.detail.startswith(INSTALL_WRITES)):
                        continue
                    seen.setdefault(event, set()).add(phase)
    return {event: sorted(phases) for event, phases in seen.items()}


def all_events(text):
    for line in text.splitlines():
        yield from parse_line(line)
