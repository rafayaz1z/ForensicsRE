"""Network recordings, branch net-01: pcap and pcapng readers, flows, DNS, HTTP, TLS names, and the Network add-on.
Secrets never leave the parser, damaged packets never crash it, and nothing is judged."""
import json
import random
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_builder as B  # noqa: E402
import cases  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.core import addons  # noqa: E402
from forensicsre.engines.net import apps, capture, flows  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
A, S, D = "10.0.0.5", "10.0.0.80", "10.0.0.53"
A6, S6 = "fd00::5", "fd00::80"
GET = b"GET /a/b.html?x=1 HTTP/1.1\r\nHost: www.lab.test\r\n\r\n"


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name)
        self.n = 0

    def file(self, data):
        self.n += 1
        p = self.dir / f"r{self.n}.pcap"
        p.write_bytes(data)
        return p

    def read(self, frames, **kw):
        return flows.Traffic(self.file(B.pcap(frames, **kw)))

    def http(self, *pieces, **kw):
        return [(r["method"], r["host"], r["path"]) for r in self.read(B.talk(A, S, 40000, 80, pieces, **kw)).http]


class FileTests(Base):
    def test_every_file_form_gives_the_same(self):
        frames = B.talk(A, S, 40000, 80, [GET], [b"HTTP/1.1 200 OK\r\n\r\n"])
        seen = []
        for data in [B.pcap(frames, o, n) for o in "<>" for n in (False, True)] + [B.pcapng(frames, o) for o in "<>"]:
            t = flows.Traffic(self.file(data))
            self.assertEqual(t.problems, [])
            seen.append((t.packets, t.bytes, t.first, t.last, list(t.flows.values()), t.http))
        self.assertEqual(seen[0][0], len(frames))
        self.assertEqual(flows.when(seen[0][2]), "2025-12-22T10:05:03.000000+00:00")
        self.assertEqual(flows.when(seen[0][3]), "2025-12-22T10:05:03.004000+00:00")
        for s in seen[1:]:
            self.assertEqual(s, seen[0])

    def test_pcapng_details(self):
        f = B.frame(A, D, 17, B.udp(5000, 53, B.dns("x.test")))
        ns = B.interface(options=B.option(9, b"\x09") + B.option(2, b"eth7"))
        half = B.interface(options=B.option(9, b"\x8a"))                      # 2^-10 seconds
        data = (B.section() + ns + half + B.enhanced(f, B.T0 * 10 ** 9 + 5) + B.enhanced(f, B.T0 * 1024 + 512, no=1)
                + B.block(3, B.struct.pack("<I", len(f)) + f)                  # simple packet, no time
                + B.block(10, b"secret keys here") + B.block(0x1234, b"zz")
                + B.block(5, bytes(12) + B.option(5, (9).to_bytes(8, "little")))
                + B.section(">") + B.interface(">") + B.enhanced(f, B.T0 * 10 ** 6, ">"))
        t = flows.Traffic(self.file(data))
        self.assertEqual((t.packets, t.no_time, len(t.dns)), (4, 1, 4))
        self.assertEqual([m["time"] for m in t.dns],
                         [B.T0 * 10 ** 9 + 5, B.T0 * 10 ** 9 + 5 * 10 ** 8, None, B.T0 * 10 ** 9])
        self.assertEqual((t.info["dropped"], t.info["secrets_blocks"], t.info["skipped_blocks"]), (9, 1, 1))
        self.assertEqual(t.info["interfaces"][0]["name"], "eth7")

    def test_not_a_recording(self):
        for data in (b"", b"MZ" + bytes(100), b"\xa1\xb2\xcd\x34" + bytes(40), B.pcap([])[:20]):
            with self.assertRaises(capture.NotReadable):
                flows.Traffic(self.file(data))
        self.assertEqual(flows.Traffic(self.file(B.pcap([]))).packets, 0)

    def test_damaged_record_length_stops_with_a_reason(self):
        frames = B.talk(A, S, 40000, 80, [GET])
        data = bytearray(B.pcap(frames))
        data[24 + 16 + len(frames[0]) + 11] = 0xFF                          # second record: captured length
        t = flows.Traffic(self.file(bytes(data)))
        self.assertEqual(t.packets, 1)
        self.assertIn("packet 2", t.problems[0])
        self.assertFalse(t.info["complete"])

    def test_every_truncation_and_random_damage(self):
        frames = (B.talk(A, S, 40000, 80, [GET], [b"HTTP/1.1 200 OK\r\n\r\n"]) + B.talk(A6, S6, 40001, 443,
                  [B.hello("a.test", ["h2"])]) + [B.frame(A, D, 17, B.udp(5000, 53, B.dns("x.test", answer="1.2.3.4")))])
        r = random.Random(4)
        for data in (B.pcap(frames), B.pcapng(frames)):
            for n in range(24, len(data), 31):
                flows.Traffic(self.file(data[:n]))
            for _ in range(300):
                b = bytearray(data)
                for _ in range(r.randrange(1, 12)):
                    b[r.randrange(24, len(b))] = r.randrange(256)
                flows.Traffic(self.file(bytes(b)))

    def test_random_frames_on_every_link_type(self):
        r = random.Random(5)
        for link in (0, 1, 12, 101, 108, 113, 228, 229, 276, 105, 999):
            t = self.read([r.randbytes(r.randrange(0, 90)) for _ in range(200)], link=link)
            self.assertEqual(t.packets, 200)

    def test_packet_limit_is_said(self):
        t = flows.Traffic(self.file(B.pcap(B.talk(A, S, 1, 80, [GET]))), max_packets=2)
        self.assertEqual(t.packets, 2)
        self.assertIn("first 2 packets", t.stopped)


class FlowTests(Base):
    def test_flow_facts(self):
        t = self.read(B.talk(A, S, 40000, 80, [GET], [b"x" * 100]) + B.talk(A6, S6, 40001, 443))
        f = next(f for f in t.flows.values() if f["client"] == (A, 40000))
        self.assertEqual((f["server"], f["packets_out"], f["packets_in"], f["data_out"], f["data_in"]),
                         ((S, 80), 3, 2, len(GET), 100))
        self.assertEqual((f["bytes_in"], f["start_seen"], f["ended"], f["reset"]), (54 + 154, True, True, False))
        self.assertEqual(f["names"], ["www.lab.test"])
        self.assertIn((A6, 40001), [f["client"] for f in t.flows.values()])

    def test_answer_first_still_finds_the_client(self):
        t = self.read(B.talk(A, S, 40000, 80, [GET])[1:])
        self.assertEqual(next(iter(t.flows.values()))["client"], (A, 40000))

    def test_vlan_cooked_and_raw(self):
        body = B.udp(5000, 53, B.dns("x.test"))
        self.assertEqual(len(self.read([B.frame(A, D, 17, body, vlan=(5, 6))]).dns), 1)
        raw = B.packet(A, D, 17, body)
        self.assertEqual(len(self.read([raw], link=101).dns), 1)
        self.assertEqual(len(self.read([bytes(14) + b"\x08\0" + raw], link=113).dns), 1)
        self.assertEqual(len(self.read([b"\x08\0" + bytes(18) + raw], link=276).dns), 1)
        self.assertEqual(len(self.read([b"\x02\0\0\0" + raw], link=0).dns), 1)

    def test_other_frames_counted(self):
        t = self.read([B.ether(0x0806, bytes(28)), B.frame(A, S, 1, bytes(8)), B.frame(A, S, 47, bytes(20))])
        self.assertEqual((t.other["ARP"], t.protocols["ICMP"], t.protocols["GRE"]), (1, 1, 1))

    def test_fragments(self):
        body = B.udp(5000, 6000, bytes(1000))
        t = self.read([B.frame(A, D, 17, body[:504], frag=0x2000, ident=9), B.frame(A, D, 17, body[504:], frag=63, ident=9)])
        self.assertEqual((t.fragments, len(t.flows)), (2, 1))
        self.assertEqual(next(iter(t.flows.values()))["packets_out"], 2)


class HttpTests(Base):
    WANT = ("GET", "www.lab.test", "/a/b.html?x=1")

    def test_split_and_keep_alive_and_bodies(self):
        self.assertEqual(self.http(*[GET[i:i + 1] for i in range(len(GET))]), [self.WANT])
        self.assertEqual(self.http(GET + GET, GET), [self.WANT] * 3)
        post = b"POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: 60\r\n\r\n" + GET.ljust(60, b"z")[:60]
        self.assertEqual(self.http(post[:80], post[80:] + GET), [("POST", "h", "/up"), self.WANT])
        chunks = (b"POST /c HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nGET /\r\n"
                  b"a;x=y\r\n0123456789\r\n0\r\nTrailer: 1\r\n\r\n")
        for cut in range(1, len(chunks)):
            self.assertEqual(self.http(chunks[:cut], chunks[cut:] + GET), [("POST", "h", "/c"), self.WANT], cut)

    def test_order_repeats_and_loss(self):
        f = B.talk(A, S, 40000, 80, [GET[:20], GET[20:40], GET[40:], GET])
        self.assertEqual(len(self.read([f[0], f[1], f[3], f[2], f[2], f[4], f[3], f[5]]).http), 2)
        t = self.read([f[0], f[1], f[2], f[4], f[5]])                       # one piece lost
        self.assertEqual(t.http[-1]["path"], "/a/b.html?x=[hidden]")
        self.assertEqual((len(t.http), t.gaps), (1, 1))
        over = [f[0], B.frame(A, S, 6, B.tcp(40000, 80, 1001, GET[:30])), B.frame(A, S, 6, B.tcp(40000, 80, 1011, GET[10:]))]
        self.assertEqual(len(self.read(over).http), 1)

    def test_hole_inside_a_body_is_counted(self):
        post = b"POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: 120\r\n\r\n"
        body = [b"GET /no HTTP/1.1\r\n\r\n".ljust(40, b"z")] * 3
        f = B.talk(A, S, 40000, 80, [post, *body, GET])
        t = self.read(f[:3] + f[4:])
        self.assertEqual([r["path"] for r in t.http], ["/up", "/a/b.html?x=1"])
        self.assertEqual([r["after_loss"] for r in t.http], [False, False])
        t = self.read(B.talk(A, S, 40000, 80, [b"x" * 9, GET])[3:])
        self.assertTrue(t.http[0]["after_loss"])
        self.assertEqual(t.http[0]["path"], "/a/b.html?x=[hidden]")     # every value: names can be damaged

    def test_damaged_chunk_size_loses_one_body_only(self):
        bad = b"POST /c HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc\r\n0\r\n\r\n"
        self.assertEqual([r[1] for r in self.http(bad, GET)], ["h", "www.lab.test"])

    def test_sequence_wrap_and_port_reuse(self):
        self.assertEqual(self.http(GET[:9], GET[9:], isn=0xFFFFFFFA), [self.WANT])
        t = self.read(B.talk(A, S, 40000, 80, [GET]) + B.talk(A, S, 40000, 80, [GET], isn=900000))
        self.assertEqual((len(t.http), len(t.flows)), (2, 1))

    def test_joined_midway(self):
        self.assertEqual(len(self.read(B.talk(A, S, 40000, 80, [b"rest of something", GET])[3:]).http), 1)

    def test_cut_packets(self):
        t = self.read(B.talk(A, S, 40000, 80, [GET + b"X" * 200, GET]), snaplen=54 + 30)
        self.assertGreater(t.cut, 0)
        self.assertEqual(t.http[0]["path"], "/a/b.html?x=1")
        self.assertFalse(t.http[0]["complete"])

    def test_not_http(self):
        for data in (b"USER bob\r\nPASS x\r\n", b"SSH-2.0-x\r\n", b"GET / FTP/1.1\r\n\r\n", b"\0\1\2", b"get / HTTP/1.1\r\n\r\n"):
            self.assertEqual(self.http(data), [])

    def test_secrets_hidden(self):
        head = (b"GET http://bob:Sup3rGeheim@h.test/p;jsessionid=Sup3rGeheim/q?user=bob&p%61ssword=Sup3rGeheim&"
                b"access_token=Sup3rGeheim&n=token=Sup3rGeheim&page=2#key=Sup3rGeheim HTTP/1.1\r\nHost: bob:Sup3rGeheim@h.test\r\n"
                b"Cookie: sid=Sup3rGeheim\r\nAuthorization: Basic Sup3rGeheim\r\n\r\n")
        t = self.read(B.talk(A, S, 40000, 80, [head]))
        r = t.http[0]
        self.assertNotIn("Sup3rGeheim", json.dumps(t.http))
        self.assertEqual((r["authorization"], r["cookie"], r["secret_in_address"], r["host"]),
                         ("Basic", True, True, "[hidden]@h.test"))
        self.assertIn("user=bob", r["path"])
        self.assertIn("page=2", r["path"])
        self.assertIn("/q?", r["path"])
        r = self.read(B.talk(A, S, 1, 80, [b"GET / HTTP/1.1\r\nHost: h\r\nAuthorization: Sup3rGeheim\r\n\r\n"])).http[0]
        self.assertEqual(r["authorization"], "other")

    def test_strange_bytes_are_coded(self):
        self.assertEqual(self.http(b"GET /\xff\x1b[31m\\ HTTP/1.1\r\nHost: a\xffb\x00Cookie: Sup3rGeheim\r\n\r\n"),
                         [("GET", "a\\xffb", "/\\xff\\x1b[31m\\x5c")])


class TlsDnsTests(Base):
    def tls(self, *pieces):
        return self.read(B.talk(A, S, 40000, 443, pieces))

    def test_server_name(self):
        h = B.hello("www.lab.test", ["h2", "http/1.1"], pad=3000)
        for pieces in ((h,), (h[:3], h[3:700], h[700:])):
            t = self.tls(*pieces)
            self.assertEqual([(r["name"], r["alpn"]) for r in t.tls], [("www.lab.test", ["h2", "http/1.1"])])
        two = h[5:]                                                          # one hello in two TLS records
        parts = b"".join(b"\x16\3\1" + len(x).to_bytes(2, "big") + x for x in (two[:900], two[900:]))
        self.assertEqual(self.tls(parts).tls[0]["name"], "www.lab.test")
        self.assertIsNone(self.tls(B.hello()).tls[0]["name"])
        self.assertEqual(self.tls(h[:500]).tls_incomplete, 1)

    def test_tls_after_connect(self):
        t = self.tls(b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n", B.hello("a.test"))
        self.assertEqual((t.http[0]["method"], t.tls[0]["name"]), ("CONNECT", "a.test"))

    def test_dns(self):
        q, a = B.dns("www.lab.test"), B.dns("www.lab.test", answer="10.0.0.80")
        a6, no = B.dns("www.lab.test", 28, answer="fd00::80"), B.dns("no.test", rcode=3)
        fr = [B.frame(A, D, 17, B.udp(5000, 53, q))] + [B.frame(D, A, 17, B.udp(53, 5000, x)) for x in (a, a6, no)]
        t = self.read(fr + B.talk(A, D, 5001, 53, [len(q).to_bytes(2, "big") + q[:9], q[9:]]))
        self.assertEqual([m["questions"][0] for m in t.dns],
                         [("www.lab.test", "A")] * 2 + [("www.lab.test", "AAAA"), ("no.test", "A"), ("www.lab.test", "A")])
        self.assertEqual([m["answers"][0][2] for m in t.dns if m["answers"]], ["10.0.0.80", "fd00::80"])
        self.assertEqual(t.dns[3]["rcode"], 3)

    def test_dns_over_tcp_after_a_loss(self):
        q = B.dns("www.lab.test")
        q = len(q).to_bytes(2, "big") + q
        f = B.talk(A, D, 5001, 53, [q, q, q])
        self.assertEqual(len(self.read(f[:2] + f[3:]).dns), 2)

    def test_dns_loops_and_junk(self):
        head = B.struct.pack(">HHHHHH", 1, 0x100, 1, 0, 0, 0)
        for body in (b"\xc0\x0c\0\1\0\1", b"\x3fabc", b"\xc0\xff\0\1\0\1", b"\x01a" * 200 + b"\0\0\1\0\1", b""):
            self.assertIsNone(apps.dns(head + body), body[:4])
        self.assertEqual(apps.dns(head + b"\x03a.b\x00\0\1\0\1")["questions"][0][0], "a\\x2eb")
        self.assertFalse(apps.dns(B.dns("x.test", answer="1.2.3.4")[:-2])["complete"])


class AddonTests(Base):
    def run_net(self, data):
        self.case = cases.new_case(self.dir / f"case{self.n}")
        with cases.frozen_time():
            item = self.case.evidence.add(self.file(data))
        self.assertEqual(cli.choose_addon(self.case, item["id"])[0], "network" if capture.kind(data[:24]) else
                         "programs_malware")
        module, manifest = addons.load_entry(ROOT, "network")
        res = module.run(self.case, item["id"], root=self.case.root, manifest=manifest)
        return res, json.loads(Path(res["report_path"]).read_text(encoding="utf-8")), self.case.findings.all()

    def sample(self):
        login = (b"GET /login?password=Sup3rGeheim HTTP/1.1\r\nHost: malicious-virus.test\r\nCookie: a=Sup3rGeheim\r\n"
                 b"Authorization: Basic Sup3rGeheim\r\n\r\n")
        return (B.talk(A, S, 40000, 80, [GET, login]) + B.talk(A6, S6, 40001, 443, [B.hello("tls.lab.test")])
                + [B.frame(A, D, 17, B.udp(5000, 53, B.dns("www.lab.test"))),
                   B.frame(D, A, 17, B.udp(53, 5000, B.dns("www.lab.test", answer=S))),
                   B.frame(A, S, 17, B.udp(5000, 443, bytes(30)))])

    def test_findings(self):
        for data in (B.pcap(self.sample()), B.pcapng(self.sample())):
            res, rep, fs = self.run_net(data)
            text = "\n".join(f.title + "\n" + f.detail for f in fs)
            for must in ("tls.lab.test", "www.lab.test", "10.0.0.5:40000 -> 10.0.0.80:80", "[fd00::5]:40001", "QUIC",
                         "/login?password=[hidden]", "Basic login header, cookie"):
                self.assertIn(must, text)
            everything = text + json.dumps(rep) + json.dumps(self.case.custody.entries()) + res["summary_text"]
            self.assertNotIn("Sup3rGeheim", everything)
            self.assertEqual([f.severity for f in fs if "unencrypted-login" in f.tags], ["low"])
            for f in fs:
                self.assertTrue(f.not_checked and f.confidence)
                self.assertEqual(verdict_words((f.title + f.detail).replace("malicious-virus.test", "")), [])
            self.assertEqual(rep["traffic"]["packets"], len(self.sample()))
            self.assertTrue(self.case.custody.verify()[0])

    def test_report_is_accepted(self):
        import contextlib
        import io
        self.run_net(B.pcap(self.sample()))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = cli.main(["--root", str(self.case.root), "report", "--case", self.case.case_id, "--format", "both"])
        self.assertEqual(code, 0, out.getvalue())

    def test_damaged_and_refused(self):
        _, rep, fs = self.run_net(B.pcap(self.sample())[:-9])
        self.assertTrue(any("could-not-parse" in f.tags for f in fs))
        _, rep, fs = self.run_net(b"\xa1\xb2\xcd\x34" + bytes(40))
        self.assertEqual((len(fs), rep["traffic"]), (1, None))
        self.assertIn("modified pcap", fs[0].detail)

    def test_changed_evidence_refused(self):
        case = cases.new_case(self.dir / "c")
        p = self.file(B.pcap(self.sample()))
        with cases.frozen_time():
            case.evidence.add(p)
        p.write_bytes(p.read_bytes() + b"x")
        module, manifest = addons.load_entry(ROOT, "network")
        with self.assertRaises(ValueError):
            module.run(case, "E001", root=case.root, manifest=manifest)

    def test_no_capture_code(self):
        for p in list((ROOT / "forensicsre" / "engines" / "net").glob("*.py")) + [ROOT / "addons/network/analyze.py"]:
            text = p.read_text(encoding="utf-8")
            for bad in ("import socket", "subprocess", '"wb"', "urllib.request", "scapy", "dpkt"):
                self.assertNotIn(bad, text, p.name)


if __name__ == "__main__":
    unittest.main()
