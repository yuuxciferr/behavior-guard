import unittest

from bguard.events import Event, collect, dns_name, parse_line


def hexed(text):
    return '"' + "".join(f"\\x{byte:02x}" for byte in text.encode()) + '"'


def opened(path, flags="O_RDONLY", result="3", folder="/work"):
    return f"openat(AT_FDCWD<{folder}>, {hexed(path)}, {flags}) = {result}"


class ParseLine(unittest.TestCase):
    def test_reading_a_key_is_a_secret(self):
        line = opened("/home/dev/.ssh/id_ed25519")
        self.assertEqual(parse_line(line), [Event("secret", "/home/dev/.ssh/id_ed25519")])

    def test_looking_for_a_missing_key_still_counts(self):
        line = opened("/home/dev/.aws/config", result="-1 ENOENT (No such file or directory)")
        self.assertEqual(parse_line(line)[0].kind, "secret")

    def test_dot_dot_cannot_hide_a_path(self):
        line = opened("../home/dev/x/../.npmrc")
        self.assertEqual(parse_line(line), [Event("secret", "/home/dev/.npmrc")])

    def test_pth_file_is_persistence(self):
        line = opened("/work/venv/lib/site-packages/a.pth", "O_WRONLY|O_CREAT")
        self.assertEqual(parse_line(line)[0].kind, "persist")

    def test_library_reads_are_ignored(self):
        self.assertEqual(parse_line(opened("/usr/lib/libc.so.6")), [])

    def test_exec_keeps_its_arguments(self):
        line = f"execve({hexed('/bin/sh')}, [{hexed('sh')}, {hexed('-c')}], 0x7ff /* 9 vars */) = 0"
        self.assertEqual(parse_line(line), [Event("exec", "sh -c")])

    def test_connect_to_an_address(self):
        line = ("connect(3<TCP:[1]>, {sa_family=AF_INET, sin_port=htons(443), "
                f"sin_addr=inet_addr({hexed('203.0.113.9')})}}, 16) = -1 ENETUNREACH (x)")
        self.assertEqual(parse_line(line), [Event("network", "connect 203.0.113.9:443")])

    def test_dns_question(self):
        packet = b"\0" * 12 + b"\x07example\x03com\0\0\x01\0\x01"
        self.assertEqual(dns_name(packet), "example.com")
        self.assertIsNone(dns_name(b"\0" * 12 + b"\x3fshort"))


class Collect(unittest.TestCase):
    def test_our_own_command_is_left_out(self):
        def run(*argv):
            return f"execve({hexed(argv[0])}, [{', '.join(map(hexed, argv))}], 0x1 /* 1 vars */) = 0"

        ours = run("npm", "rebuild") + "\n" + run("node", "/bin/npm", "rebuild")
        found = collect({"install": [ours, run("curl", "evil.invalid")]})
        self.assertEqual(found, {Event("exec", "curl evil.invalid"): ["install"]})


if __name__ == "__main__":
    unittest.main()
