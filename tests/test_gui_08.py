"""GUI pages of branch show-01: network recordings, search, copy evidence. Same results as run.py, same safety rules."""
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_builder as cb  # noqa: E402
from guitest import GuiCase, run_cli  # noqa: E402

HTTP = b"GET /plan?token=GEHEIM HTTP/1.1\r\nHost: <b>files.test\r\nCookie: a=GEHEIM\r\n\r\n"


def recording():
    frames = [cb.frame("10.0.0.5", "10.0.0.53", 17, cb.udp(5000, 53, cb.dns("files.test")))] + cb.talk("10.0.0.5", "10.0.0.80", 4000, 80, [HTTP], [b"ok"])
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(struct.pack("<IIII", cb.T0 + i, 0, len(f), len(f)) + f for i, f in enumerate(frames))


class NewPagesTests(GuiCase):
    def setUp(self):
        super().setUp()
        self.make_case("GUI-N")
        self.src = self.tmp / "net.pcap"
        self.src.write_bytes(recording())

    def started(self):
        return [j.argv[0] for j in self.c.gui.jobs.items.values()]

    def work(self, name):
        return self.root / "cases" / "GUI-N" / "work" / name

    def test_network_page(self):
        self.assertIn("No network recording was analyzed yet", self.c.get("c/GUI-N/network")[1])
        self.add_evidence("GUI-N", self.src)
        job, _ = self.c.job("c/GUI-N/do/analyze", {"evidence": "E001", "addon": "network"})
        self.assertEqual(job.argv, ["analyze", "--case", "GUI-N", "--evidence", "E001", "--addon", "network"])
        page = self.c.get("c/GUI-N/network")[1]
        self.assertIn('action="' + f"/{self.c.token}/c/GUI-N/do/analyze" + '"', page)
        page += self.c.get("c/GUI-N/network?list=http")[1]
        for must in ("files.test", "10.0.0.80", "/plan?token=[hidden]", "Connections", "DNS", "Rows 1 to 2 of 2"):
            self.assertIn(must, page)
        self.assertNotIn("GEHEIM", page)
        self.assertNotIn("<b>files", page)
        self.assertIn("Rows 1 to 1 of 1", self.c.get("c/GUI-N/network?q=UDP")[1])
        self.assertEqual(self.c.get("c/GUI-N/network?w=../case.json")[0], 200)           # an unknown name falls back to the newest file

    def test_network_page_of_an_unreadable_recording(self):
        bad = self.tmp / "bad.pcap"
        bad.write_bytes(b"not a recording")
        self.add_evidence("GUI-N", bad)
        self.c.job("c/GUI-N/do/analyze", {"evidence": "E001", "addon": "network"})
        status, page = self.c.get("c/GUI-N/network")
        self.assertEqual(status, 200)
        self.assertIn("could not be read", page)

    def test_search_same_as_run_py(self):
        self.add_evidence("GUI-N", self.src)
        listed = self.tmp / "list.txt"
        listed.write_text("d41d8cd98f00b204e9800998ecf8427e\n", encoding="utf-8")
        job, _ = self.c.job("c/GUI-N/do/search", {"text": "-FILES\r\n\r\nplan", "pattern": "[a-z]+[.]test", "hash_list": str(listed), "evidence": "E001",
                                                 "ignore_case": "on", "max_seconds": "60"})
        self.assertEqual(job.status, "done", job.output())
        self.assertEqual(job.argv, ["search", "--case", "GUI-N", "--text=-FILES", "--text=plan", "--pattern=[a-z]+[.]test", f"--hash-list={listed}",
                                    "--evidence", "E001", "--ignore-case", "--max-seconds", "60"])
        code, out = run_cli(self.root, *job.argv)
        self.assertEqual(code, 0, out)
        a, b = (json.loads(self.work(f"search-00{n}.json").read_text(encoding="utf-8")) for n in (1, 2))
        self.assertEqual((a["terms"], a["hits"], a["not_searched"]), (b["terms"], b["hits"], b["not_searched"]))
        page = self.c.get("c/GUI-N/search")[1]
        self.assertIn(f"Rows 1 to {len(a['hits'])} of {len(a['hits'])}", page)
        self.assertIn("<mark>files.test</mark>", page)
        self.assertIn("not searched", page.lower())
        self.assertNotIn("<b>files", page)
        self.assertEqual(self.c.get("c/GUI-N/file/work/search-001.csv")[0], 200)
        self.assertIn("Rows 1 to 1 of 1", self.c.get("c/GUI-N/search?term=3&encoding=ASCII/UTF-8&q=files")[1])

    def test_search_refuses(self):
        self.add_evidence("GUI-N", self.src)
        for f in ({}, {"text": "x\n" * 60}, {"text": "a", "evidence": "E009"}, {"text": "a", "max_seconds": "0"}, {"hash_list": "list.txt"},
                  {"text": "a\x01b"}):
            self.assertEqual(self.c.post("c/GUI-N/do/search", f)[0], 400, f)
        self.assertNotIn("search", self.started())
        job, page = self.c.job("c/GUI-N/do/search", {"pattern": "a(?=b)"})                 # run.py's own check says why
        self.assertEqual(job.exit_code, 2)
        self.assertIn("nothing was searched", page)

    def test_copy_same_as_run_py(self):
        job, page = self.c.job("c/GUI-N/do/copy", {"source": str(self.src), "name": "net-copy.pcap"})
        self.assertEqual(job.status, "done", job.output())
        self.assertEqual(job.argv, ["copy", "--case", "GUI-N", "--source", str(self.src), "--dest", str(self.work("net-copy.pcap"))])
        self.assertIn("Second read: source and copy are equal.", page)
        self.assertEqual(self.work("net-copy.pcap").read_bytes(), self.src.read_bytes())
        page = self.c.get("c/GUI-N/copy")[1]
        self.assertIn("net-copy.pcap", page)
        self.assertIn("equal", page)
        job, _ = self.c.job("c/GUI-N/do/evidence_add", {"work": "net-copy.pcap"})           # the button next to a copy
        self.assertEqual(job.status, "done", job.output())
        job, page = self.c.job("c/GUI-N/do/copy", {"source": str(self.src), "name": "net-copy.pcap"})
        self.assertEqual(job.exit_code, 2)
        self.assertIn("nothing was copied", page)

    def test_copy_refuses(self):
        other = self.root / "cases" / "OTHER"
        other.mkdir(parents=True)
        (other / "case.json").write_text("{}", encoding="utf-8")
        good = {"source": str(self.src), "name": "a.dd"}
        for change in ({"source": ""}, {"source": "net.pcap"}, {"source": str(self.tmp)}, {"source": "\\\\.\\PhysicalDrive0"}, {"source": "/dev/sda"},
                       {"source": str(other / "case.json")}, {"name": ""}, {"name": "../a.dd"}, {"name": "x/a.dd"}, {"name": "..dd"}, {"name": "a.json"},
                       {"name": "E001-disk-001.csv"}, {"name": "a.dd:x"}, {"name": "CON.dd"}, {"name": "a"}):
            self.assertEqual(self.c.post("c/GUI-N/do/copy", {**good, **change})[0], 400, change)
        self.assertNotIn("copy", self.started())

    def test_every_action_needs_the_token_and_pages_have_no_scripts(self):
        self.add_evidence("GUI-N", self.src)
        before = len(self.started())
        for action, f in (("search", {"text": "a"}), ("copy", {"source": str(self.src), "name": "a.dd"})):
            for kw in ({"csrf": False}, {"csrf": "0" * 64}, {"origin": "http://evil.test"}):
                self.assertEqual(self.c.post(f"c/GUI-N/do/{action}", f, **kw)[0], 403, (action, kw))
        self.assertEqual(len(self.started()), before)
        for name in ("network", "search", "copy"):
            page = self.c.get(f"c/GUI-N/{name}")[1]
            self.assertNotIn("<script", page.lower())
            self.assertEqual(page.count('<form class="inline" method="post"') + page.count('<form class="block" method="post"'),
                             page.count('name="csrf"'))


if __name__ == "__main__":
    unittest.main()
