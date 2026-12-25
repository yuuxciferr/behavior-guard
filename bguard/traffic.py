"""Turn the pretend internet's log into events, and spot stolen decoys in it."""
import base64
import binascii
import json
import re
import urllib.parse
import zlib

from .events import OUR_ADDRESS, Event

BASE64 = re.compile(rb"[A-Za-z0-9+/_-]{16,}")
BASE32 = re.compile(rb"[A-Za-z2-7]{16,}")
HEX = re.compile(rb"(?:[0-9A-Fa-f]{2}){8,}")
MAX_BYTES = 2_000_000


def unbase64(text):
    text = text.translate(bytes.maketrans(b"-_", b"+/"))
    return base64.b64decode(text + b"=" * (-len(text) % 4))


def unbase32(text):
    return base64.b32decode(text.upper() + b"=" * (-len(text) % 8))


def attempts(decode, run, group):
    """Decode text whose start is unclear, as in "/upload/aGVs...", by trying each start."""
    for skip in range(group):
        text = run[skip:]
        # A few lengths are impossible, so also try without the last letters.
        for end in range(len(text), max(len(text) - 3, 0), -1):
            try:
                yield decode(text[:end])
                break
            except (binascii.Error, ValueError):
                pass


def peel(data):
    """Undo one layer of encoding, in every way we know."""
    if b"%" in data:
        yield urllib.parse.unquote_to_bytes(data)
    start = data.find(b"\x1f\x8b\x08")
    if start >= 0:
        yield decompress(data[start:], 31)
    if data[:1] == b"\x78":
        yield decompress(data, 15)
    for pattern, decode, group in ((HEX, binascii.unhexlify, 2), (BASE64, unbase64, 4),
                                   (BASE32, unbase32, 8)):
        for run in pattern.findall(data)[:200]:
            yield from attempts(decode, run, group)


def decompress(data, mode):
    try:
        return zlib.decompressobj(mode).decompress(data, MAX_BYTES)
    except zlib.error:
        return b""


def stolen(data, decoys, depth=3):
    """The names of the decoys inside this data, even behind layers of encoding."""
    data = data[:MAX_BYTES]
    # Half a secret is enough: it may be cut in two, or sent without its "npm_".
    found = {name for name, value in decoys.values.items()
             if value[-16:].encode() in data or value[-32:-16].encode() in data}
    if depth and len(data) >= 16:
        for inner in peel(data):
            if inner and inner != data:
                found |= stolen(inner, decoys, depth - 1)
    return found


def read_log(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def phase_at(time, starts):
    """The phase that was running at this moment."""
    begun = [(start, phase) for phase, start in starts.items() if start <= time]
    return max(begun)[1] if begun else min(starts, key=starts.get, default="install")


def address(entry):
    usual = {"http": 80, "https": 443}.get(entry["proto"])
    return entry["host"] if entry["port"] == usual else f"{entry['host']}:{entry['port']}"


def describe(entry):
    """One event for one conversation. Name lookups are already in the trace."""
    if entry["proto"] in ("http", "https"):
        path = entry["path"].partition("?")[0]
        return Event("network", f"{entry['method']} {entry['proto']}://{address(entry)}{path}")
    if entry["proto"] == "tls-refused":
        return Event("network", f"encrypted connection we could not open to {address(entry)}")
    if entry["proto"] == "tcp":
        what = "raw data" if entry["body"] else "silent connection"
        return Event("network", f"{what} to {address(entry)}")
    return None


def contents(entry):
    """Everything the package said in this conversation."""
    if entry["proto"] == "dns":
        # Names are cut into parts of at most 63 letters, so glue them together.
        name = entry["host"].encode()
        return name + b"\n" + name.replace(b".", b"")
    parts = [entry.get("path", "").encode()]
    parts += [base64.b64decode(entry.get(key, "")) for key in ("head", "body")]
    return b"\n".join(parts)


def collect(entries, starts, decoys):
    """Log entries -> {Event: sorted phases}, like events.collect."""
    seen = {}
    for entry in entries:
        phase = phase_at(entry["time"], starts)
        event = describe(entry)
        if event and entry["host"] != OUR_ADDRESS:
            seen.setdefault(event, set()).add(phase)
        for name in stolen(contents(entry), decoys):
            host = entry["host"]
            if entry["proto"] == "dns":  # the stolen data itself is in the first parts
                host = "*." + ".".join(host.split(".")[-2:])
            seen.setdefault(Event("leak", f"{name} to {host}"), set()).add(phase)
    return {event: sorted(phases) for event, phases in seen.items()}
