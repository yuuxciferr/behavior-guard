"""Pretend to be every server on the internet, and write down what we are told.

DNS: every name exists. TCP: we speak HTTP, HTTPS, or just listen.
Each request becomes one JSON line in LOG/traffic.jsonl.
"""
import base64
import hashlib
import ipaddress
import json
import re
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

LOG = Path(sys.argv[1])
KEYS = Path(tempfile.mkdtemp())
IDLE = 5                  # seconds to wait for a client that says nothing
MAX_REQUEST = 5_000_000   # bytes we accept from one connection
MAX_LOG = 50_000_000      # bytes we write in total
SO_ORIGINAL_DST = 80      # from linux/netfilter_ipv4.h

names = {}                # made-up address -> the name it was made up for
lock = threading.Lock()
logged = 0


def log(**entry):
    global logged
    line = json.dumps(entry) + "\n"
    with lock:
        if logged + len(line) > MAX_LOG:
            return
        logged += len(line)
        with open(LOG / "traffic.jsonl", "a") as file:
            file.write(line)


def encode(data):
    return base64.b64encode(data).decode()


def fake_address(name):
    """The same name always gets the same address, so runs stay comparable.

    198.18.0.0/15 is reserved for testing and is never a real server.
    """
    number = int.from_bytes(hashlib.sha256(name.lower().encode()).digest()[:4], "big")
    address = str(ipaddress.ip_address("198.18.0.1") + number % (2**17 - 2))
    names[address] = name
    return address


class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        labels, position = [], 12
        try:
            while packet[position]:
                length = packet[position]
                labels.append(packet[position + 1:position + 1 + length].decode("latin-1"))
                position += 1 + length
            question = packet[12:position + 5]
            kind = int.from_bytes(packet[position + 1:position + 3], "big")
        except IndexError:
            return
        name = ".".join(labels)
        log(time=time.time(), proto="dns", host=name)
        answer = b""
        if kind == 1:  # an IPv4 address; every other kind of question gets "no records"
            address = socket.inet_aton(fake_address(name))
            answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + address
        counts = b"\x00\x01" + (b"\x00\x01" if answer else b"\x00\x00") + b"\x00\x00\x00\x00"
        sock.sendto(packet[:2] + b"\x81\x80" + counts + question + answer, self.client_address)


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def make_authority():
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "3650", "-subj", "/CN=Root CA",
            "-keyout", str(KEYS / "ca.key"), "-out", str(KEYS / "ca.crt"))
    openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(KEYS / "server.key"))


contexts = {}


def certificate(host):
    """Forge a certificate for this host. Only the sandbox trusts it."""
    with lock:
        if host in contexts:
            return contexts[host]
        try:
            subject = f"IP:{ipaddress.ip_address(host)}"
        except ValueError:
            subject = f"DNS:{host if re.fullmatch(r'[A-Za-z0-9._-]{1,253}', host) else 'unknown'}"
        path = KEYS / f"{len(contexts)}.crt"
        openssl("req", "-x509", "-CA", str(KEYS / "ca.crt"), "-CAkey", str(KEYS / "ca.key"),
                "-key", str(KEYS / "server.key"), "-days", "3650", "-subj", "/CN=server",
                "-addext", f"subjectAltName={subject}",
                "-addext", "basicConstraints=critical,CA:FALSE", "-out", str(path))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(path, KEYS / "server.key")
        contexts[host] = context
        return context


class Stream:
    """Read from a socket without losing bytes when it goes quiet."""

    def __init__(self, sock):
        self.sock, self.buffer, self.total = sock, b"", 0

    def more(self):
        if self.total >= MAX_REQUEST:
            return False
        try:
            chunk = self.sock.recv(65536)
        except OSError:  # includes a timeout
            return False
        self.buffer += chunk
        self.total += len(chunk)
        return bool(chunk)

    def until(self, marker):
        while marker not in self.buffer:
            if not self.more():
                return None
        head, _, self.buffer = self.buffer.partition(marker)
        return head

    def take(self, size):
        while len(self.buffer) < size and self.more():
            pass
        data, self.buffer = self.buffer[:size], self.buffer[size:]
        return data

    def chunks(self):
        """An HTTP body sent in pieces, each with its size in front."""
        body = b""
        while (line := self.until(b"\r\n")) is not None:
            try:
                size = int(line.split(b";")[0], 16)
            except ValueError:
                break
            if size == 0:
                break
            body += self.take(size)
            self.take(2)
        return body


class Tcp(socketserver.BaseRequestHandler):
    def handle(self):
        started, sock = time.time(), self.request
        sock.settimeout(IDLE)
        try:
            original = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        except OSError:
            return  # not redirected here, so not internet traffic
        port = int.from_bytes(original[2:4], "big")
        address = socket.inet_ntoa(original[4:8])
        entry = {"time": started, "host": names.get(address, address), "port": port}
        try:
            first = sock.recv(1, socket.MSG_PEEK)
        except OSError:
            first = b""

        scheme = "http"
        if first == b"\x16":  # the first byte of every TLS connection
            scheme = "https"

            def choose(connection, wanted, _):
                if wanted:
                    entry["host"] = wanted
                connection.context = certificate(entry["host"])

            try:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(KEYS / "ca.crt", KEYS / "ca.key")
                context.sni_callback = choose
                sock = context.wrap_socket(sock, server_side=True)
            except (OSError, subprocess.CalledProcessError):
                log(**entry, proto="tls-refused")
                return

        stream = Stream(sock)
        request = self.request_line(stream)
        if request is None:
            while stream.more():
                pass
            log(**entry, proto="tcp", body=encode(stream.buffer))
            return
        method, path = request
        head = stream.until(b"\r\n\r\n") or b""
        headers = dict(re.findall(r"(?m)^([^:\r\n]+):[ \t]*(.*?)\r?$", head.decode("latin-1").lower()))
        if headers.get("expect") == "100-continue":
            sock.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
        if "chunked" in headers.get("transfer-encoding", ""):
            body = stream.chunks()
        else:
            length = headers.get("content-length", "0")
            body = stream.take(int(length) if length.isdigit() else 0)
        log(**entry, proto=scheme, method=method, path=path, head=encode(head), body=encode(body))
        # "{}" is valid JSON, harmless JavaScript, and a harmless shell script.
        reply = b"" if method == "HEAD" else b"{}"
        sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                     b"Content-Length: 2\r\nConnection: close\r\n\r\n" + reply)

    @staticmethod
    def request_line(stream):
        """(method, path), or None if this is not HTTP."""
        while b"\r\n" not in stream.buffer:
            if len(stream.buffer) > 7 and not re.match(rb"[A-Z]{3,10} ", stream.buffer):
                return None
            if not stream.more():
                return None
        line = stream.buffer.split(b"\r\n", 1)[0]
        match = re.fullmatch(rb"([A-Z]{3,10}) (\S+) HTTP/1\.[01]", line)
        if not match:
            return None
        # Leave the line end in place, so a request without headers still ends in \r\n\r\n.
        stream.buffer = stream.buffer[len(line):]
        return tuple(part.decode("latin-1") for part in match.groups())


class DnsServer(socketserver.ThreadingUDPServer):
    daemon_threads = True


class TcpServer(socketserver.ThreadingTCPServer):
    request_queue_size = 128

    def handle_error(self, request, client_address):
        pass  # a client that hangs up halfway is normal


def main():
    make_authority()
    dns = DnsServer(("127.0.0.1", 61053), Dns)
    tcp = TcpServer(("127.0.0.1", 61080), Tcp)
    threading.Thread(target=dns.serve_forever, daemon=True).start()
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=tcp.shutdown).start())
    (LOG / "traffic.jsonl").touch()
    (LOG / "ca.tmp").write_bytes((KEYS / "ca.crt").read_bytes())
    (LOG / "ca.tmp").rename(LOG / "ca.crt")  # its arrival means "ready"
    tcp.serve_forever()
    tcp.server_close()  # waits until open conversations are logged


main()
