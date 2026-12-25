"""vx-04 (gap G58): versions in free text, ranges, what a file share service says before a sign-in, the line number of PostgreSQL. Only 127.0.0.1 is contacted.
The SMB 1 answers were given by our practice VM (Metasploitable 2)."""
import random
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402,F401
from test_slow_greetings import server  # noqa: E402

from forensicsre.engines.scan import cvedata, osguess, services, smbask, versions  # noqa: E402

OFFER = bytes.fromhex("ff534d4272000000008801c8000000000000000000000000ffff5246000001001100000332000100044100000000010000000000fde3808080a734179090dd012c01000000")


def wide(text):
    return text.encode("utf-16-le")


def question(build=None, names=()):
    """An NTLM challenge as a server sends it."""
    info = b"".join(struct.pack("<HH", k, len(wide(t))) + wide(t) for k, t in names) + bytes(4)
    version = struct.pack("<BBH", *build) + b"\0\0\0\x0f" if build else b""
    start = 48 + len(version)
    return b"NTLMSSP\0" + struct.pack("<IHHIIQQHHI", 2, 0, 0, start, 0x02000000 if build else 0, 1, 0, len(info), len(info), start) + version + info


def smb1(program, token=b"abc"):
    head = b"\xffSMB\x73\x16\0\0\xc0\x88\x01\xc8" + bytes(20)
    body = token + b"\0" * ((43 + len(token)) & 1) + wide(f"Unix\0{program}\0GROUP\0")
    return head + b"\x04\xff\0\0\0\0\0" + struct.pack("<H", len(token)) + struct.pack("<H", len(body)) + body


def smb2(command, body):
    return b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 0, 0, command, 1, 1, 0, 0, 0, 0, 0) + bytes(16) + body


def share(first, second):
    """A server that answers the version offer with one thing and the sign-in with another; b"" hangs up is not possible here, so it answers nothing."""
    def reply(data):
        body = data[4:]
        answer = first if body[4:5] == b"\x72" or body[12:14] == b"\0\0" and body[:1] == b"\xfe" else second
        answer = answer(body) if callable(answer) else answer
        return struct.pack("!I", len(answer)) + answer if answer else b""
    return server(reply)


class NumberTests(unittest.TestCase):
    def test_text(self):
        for text, want in (("3.0.20-Debian", "3.0.20"), ("4.7p1 Debian 8ubuntu1", "4.7p1"), ("8.3.0 - 8.3.7", "8.3.0 - 8.3.7"), ("3.X - 4.X", ""), ("5.2.4-2ubuntu5.10", "5.2.4"), ("5.0.51a-3ubuntu5", "5.0.51a"),
                           ("2.0-rc1", "2.0-rc1"), ("1.1.1w", "1.1.1w"), ("4.23.6-Ubuntu", "4.23.6"), ("OpenBSD", ""), ("", ""), (None, "")):
            self.assertEqual(versions.number(text), want, text)

    def test_programs_beside_a_web_server(self):
        row = {"product": "Apache httpd", "version": "2.2.8", "extra": "(Ubuntu) DAV/2", "web": {"title": "x", "headers": {"x-powered-by": "PHP/5.2.4-2ubuntu5.10", "server": "Apache/2.2.8 mod_ssl/2.2.8 OpenSSL/0.9.8g"}}}
        self.assertEqual(versions.programs(row), [("apache", "http_server", "2.2.8", ""), ("php", "php", "5.2.4", ""), ("openssl", "openssl", "0.9.8g", "")])
        self.assertEqual(versions.programs({"product": "Apache Tomcat/Coyote JSP engine", "version": "1.1", "web": {"title": "Apache Tomcat/5.5"}}), [("apache", "tomcat", "5.5", "")])
        self.assertEqual(versions.programs({"product": "distccd", "version": "v1"}), [("distcc", "distcc", "", "")])
        self.assertEqual(versions.programs({"product": "nothing known", "version": "1.2"}), [])

    def test_nmap_text_fills_a_name_without_version(self):
        samba = [("samba", "samba", "", "")]
        self.assertEqual(versions.better(samba, {"product": "Samba smbd", "version": "3.0.20-Debian"}), [("samba", "samba", "3.0.20", "")])
        self.assertEqual(versions.better(samba, {"product": "Samba smbd", "version": "3.X - 4.X"}), samba)
        self.assertEqual(versions.better([("openbsd", "openssh", "4.7", "p1")], {"product": "OpenSSH", "version": "4.7p1 Debian 8ubuntu1"}), [("openbsd", "openssh", "4.7", "p1")])
        self.assertEqual(versions.better([("postgresql", "postgresql", "8.3", "")], {"product": "PostgreSQL DB", "version": "8.3.0 - 8.3.7"}), [("postgresql", "postgresql", "8.3.0 - 8.3.7", "")])


class RangeTests(unittest.TestCase):
    def test_range_says_which_entries_fit_only_a_part(self):
        index = cvedata.Index.__new__(cvedata.Index)
        rows = {"8.1": ["CVE-1", "CVE-2"], "8.3": ["CVE-1", "CVE-3"]}
        index._match = lambda v, p, version, update="": {"hits": [{"id": c, "only": [], "score": 5} for c in rows[version]], "without_version": []}
        got = index.match("a", "b", "8.1 - 8.3")
        self.assertEqual([(h["id"], h["only"]) for h in got["hits"]], [("CVE-1", []), ("CVE-2", ["only for a part of the versions 8.1 - 8.3"]), ("CVE-3", ["only for a part of the versions 8.1 - 8.3"])])


class PostgresTests(unittest.TestCase):
    def test_line_number(self):
        def answer(line, name="postmaster.c"):
            return b"E\0\0\0\x7cSFATAL\0C0A000\0Munsupported frontend protocol 4.0: server supports 1.0 to 3.0\0F" + name.encode() + b"\0L" + str(line).encode() + b"\0RProcessStartupPacket\0\0"
        self.assertEqual(services._read_postgres(answer(1497))["version"], "8.3.0 - 8.3.7")
        self.assertEqual(services._read_postgres(answer(5))["version"], "")
        both = services._read_postgres(answer(1441))
        self.assertEqual((both["version"], both["extra"]), ("", "one of 8.0.5, 8.2.20 - 8.2.23"))
        self.assertEqual(services._read_postgres(b"EFATAL:  unsupported frontend protocol 0.0: server supports 1.0 to 3.0\n\0")["version"], "")


class ShareTests(unittest.TestCase):
    def test_old_samba(self):
        with share(OFFER, smb1("Samba 3.0.20-Debian", question(names=((1, "BOX"),)))) as (port, seen):
            got = smbask.ask("127.0.0.1", port, 1)
        self.assertEqual((got["smb1"], got["program"], got["system"], got["group"], got["computer"], got["signing"]), (True, "Samba 3.0.20-Debian", "Unix", "GROUP", "BOX", "off"))
        self.assertEqual(smbask.named(got), {"product": "Samba smbd", "version": "3.0.20-Debian", "extra": "SMB 1, group GROUP"})
        self.assertEqual(len(seen), 2)                                    # the question is never answered
        self.assertNotIn(b"NTLMSSP\0\3", b"".join(seen))

    def test_new_windows_and_new_samba(self):
        for build, product, version in (((10, 0, 26100), "Microsoft Windows SMB", "10.0.26100"), ((6, 1, 0), "Samba smbd", "")):
            def first(body):
                return smb2(0, struct.pack("<HHHH", 65, 3, 0x0311, 0) + bytes(56)) if body[:1] == b"\xfe" else b"\0" * 40
            with share(first, smb2(1, question(build, ((1, "PC"),)))) as (port, seen):
                got = smbask.ask("127.0.0.1", port, 1)
            named = smbask.named(got)
            self.assertEqual((got["smb1"], got["dialect"], got["signing"]), (False, "3.1.1", "required"))
            self.assertEqual((named["product"], named["version"]), (product, version))
        signs = osguess.signs([{"port": 445, "product": "Microsoft Windows SMB", "smb": {"build": "10.0.26100"}}], None, None)
        self.assertIn("Windows 11 24H2", signs[1][2])

    def test_damaged_answers(self):
        rng, good = random.Random(5), smb1("Samba 3.0.20-Debian", question((6, 1, 7601), ((1, "BOX"),)))
        for _ in range(300):
            bad = bytearray(good[:rng.randrange(30, len(good))] if rng.random() < 0.4 else good)
            for _ in range(3):
                bad[rng.randrange(len(bad))] = rng.randrange(256)
            for read in (smbask.texts, smbask.challenge):
                try:
                    read(bytes(bad))
                except (IndexError, struct.error):
                    pass

    def test_nothing_in_the_messages_names_anybody(self):
        self.assertNotRegex(smbask.TOKEN.lower(), rb"user|admin|guest")
        self.assertEqual(smbask.NTLM1[16:], bytes(16))


class IndexTests(unittest.TestCase):
    def test_new_names_are_in_the_groups(self):
        for name in ("Samba smbd", "PostgreSQL DB", "UnrealIRCd", "Ruby DRb"):
            vendor, product = cvedata.PRODUCTS[name]
            self.assertIn((vendor, product), cvedata.names(vendor, product))


if __name__ == "__main__":
    unittest.main()
