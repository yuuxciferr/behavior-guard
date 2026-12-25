import base64
import gzip
import unittest
import urllib.parse

from bguard.decoys import Decoys
from bguard.events import Event, parse_line
from bguard.traffic import collect, stolen

DECOYS = Decoys()
NAME = "the environment variable NPM_TOKEN"
SECRET = DECOYS.values[NAME].encode()


class Stolen(unittest.TestCase):
    def check(self, data):
        self.assertEqual(stolen(data, DECOYS), {NAME})

    def test_plain(self):
        self.check(b"token=" + SECRET)

    def test_base64_at_every_offset(self):
        for before in (b"", b"a", b"ab"):
            self.check(b'{"d":"' + base64.b64encode(before + SECRET) + b'"}')

    def test_base64_glued_to_other_letters(self):
        self.check(b"/upload/x" + base64.urlsafe_b64encode(SECRET))

    def test_hex_and_base32(self):
        self.check(SECRET.hex().encode())
        self.check(base64.b32encode(SECRET).lower())

    def test_layers(self):
        packed = base64.b64encode(gzip.compress(b"x=" + SECRET))
        self.check(urllib.parse.quote(packed, safe="").encode())

    def test_half_a_secret(self):
        self.check(SECRET[:len(SECRET) // 2 + 4])
        self.check(SECRET[len(SECRET) // 2:])

    def test_ordinary_data_is_not_a_leak(self):
        self.assertEqual(stolen(b"function hello() { return 'world' }" * 50, DECOYS), set())


class Collect(unittest.TestCase):
    starts = {"install": 10.0, "import": 20.0}

    def test_request_gets_the_right_phase_and_drops_the_query(self):
        entry = {"time": 21.0, "proto": "https", "host": "a.invalid", "port": 443, "method": "GET",
                 "path": "/x?id=123", "head": "", "body": ""}
        self.assertEqual(collect([entry], self.starts, DECOYS),
                         {Event("network", "GET https://a.invalid/x"): ["import"]})

    def test_our_own_address_is_ignored_unless_a_secret_goes_there(self):
        entry = {"time": 21.0, "proto": "http", "host": "example.invalid", "port": 80,
                 "method": "POST", "path": "/", "head": "", "body": ""}
        self.assertEqual(collect([entry], self.starts, DECOYS), {})
        entry["body"] = base64.b64encode(SECRET).decode()
        self.assertEqual(collect([entry], self.starts, DECOYS),
                         {Event("leak", f"{NAME} to example.invalid"): ["import"]})

    def test_secret_cut_up_in_a_dns_name(self):
        text = SECRET.hex()
        entry = {"time": 11.0, "proto": "dns", "host": f"{text[:60]}.{text[60:]}.t.evil.invalid"}
        self.assertEqual(collect([entry], self.starts, DECOYS),
                         {Event("leak", f"{NAME} to *.evil.invalid"): ["install"]})


class Udp(unittest.TestCase):
    def test_packet_to_an_address(self):
        address = "".join(f"\\x{byte:02x}" for byte in b"203.0.113.9")
        line = (r'sendto(3<UDP:[1]>, "\x68\x69", 2, 0, {sa_family=AF_INET, sin_port=htons(9999), '
                f'sin_addr=inet_addr("{address}")}}, 16) = 2')
        self.assertEqual(parse_line(line), [Event("network", "udp packet to 203.0.113.9:9999")])


if __name__ == "__main__":
    unittest.main()
