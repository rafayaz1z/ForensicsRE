"""GUI v2 step 2 (branch gui2-02): Add Data Source wizard (disk image .dd/.img/.raw/.001/.E01, folder, file, pcap),
the detected type, hashing with progress, Choose analyses (rule-table suggestions pre-ticked, one line of what each
add-on does and does not check), Start, the jobs panel with progress and cancel. Results must equal run.py's."""
import hashlib
import json
import sys
import unittest
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_builder  # noqa: E402
import ewf_builder  # noqa: E402
from builders import build_pe  # noqa: E402
from gui2test import V2Case, custody_actions, demo_image, run_cli, titles  # noqa: E402
from forensicsre.core import hashing  # noqa: E402

NEW = {"name": "Harbour", "number": "HB-1", "examiner": "Tester", "authorized": "on"}


class Base(V2Case):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.v2_post("cases/new", NEW)[0], 303)
        self.img = self.tmp / "demo.001"
        self.img.write_bytes(demo_image())

    def add(self, kind, path, **more):
        status, where = self.v2_post("c/HB-1/sources/add", {"kind": kind, "path": str(path), **more})
        self.assertEqual(status, 303, where)
        return where

    def wait_batch(self, where):
        bid = where.rsplit("batch=", 1)[-1]
        batch = self.c.gui.v2_batches[bid]
        self.assertTrue(batch.wait(600), f"batch {bid} did not finish")
        return batch

    def evidence(self):
        p = self.root / "cases" / "HB-1" / "evidence.json"
        return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else []


class HashProgress(unittest.TestCase):
    def test_progress_hook_and_stop(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "f.bin"
            p.write_bytes(b"x" * (3 * hashing.CHUNK + 5))
            seen = []
            hashing.set_progress(lambda done, total: seen.append((done, total)))
            try:
                h = hashing.hash_file(p)
            finally:
                hashing.set_progress(None)
            self.assertEqual(h["sha256"], hashlib.sha256(p.read_bytes()).hexdigest())
            self.assertEqual(seen[-1], (h["size"], h["size"]))
            self.assertEqual(len(seen), 4)

            def stop(done, total):
                raise KeyboardInterrupt
            hashing.set_progress(stop)
            try:
                with self.assertRaises(KeyboardInterrupt):
                    hashing.hash_file(p)
            finally:
                hashing.set_progress(None)
            seen.clear()
            hashing.hash_file(p)                              # no hook: nothing is called
            self.assertEqual(seen, [])


class AddSourceWizard(Base):
    def test_wizard_page(self):
        status, text = self.v2("c/HB-1/add")
        self.assertEqual(status, 200)
        for want in ("Add Data Source", 'value="image"', 'value="folder"', 'value="file"', 'value="pcap"',
                     ".dd", ".img", ".raw", ".001", ".E01", 'name="path"', "Step 1", "full path"):
            self.assertIn(want, text)
        self.assertEqual(self.v2("c/NOPE-9/add")[0], 404)

    def test_probe_detects_type_by_content(self):
        e01 = ewf_builder.write(self.tmp, ewf_builder.build(demo_image()), stem="demo")
        pcap = self.tmp / "rec.pcap"
        pcap.write_bytes(capture_builder.pcap([]))
        pe = self.tmp / "p.exe"
        pe.write_bytes(build_pe())
        pic_as_txt = self.tmp / "holiday.txt"
        from gui2test import PNG
        pic_as_txt.write_bytes(PNG)
        for path, kind, want in ((self.img, "image", "volume image"), (e01, "image", "E01"), (pcap, "pcap", "network recording"),
                                 (pe, "file", "program"), (pic_as_txt, "file", "picture")):
            status, d = self.v2_json(f"c/HB-1/api/probe?kind={kind}&path={quote(str(path))}")
            self.assertEqual(status, 200, d)
            self.assertTrue(d["ok"], d)
            self.assertIn(want, d["label"], (path, d))
            self.assertEqual(d["size"], path.stat().st_size)
        status, d = self.v2_json(f"c/HB-1/api/probe?kind=folder&path={quote(str(self.tmp))}")
        self.assertEqual(status, 200, d)
        self.assertGreaterEqual(d["files"], 5)
        status, d = self.v2_json(f"c/HB-1/api/probe?kind=image&path={quote(str(pcap))}")
        self.assertIn("not a disk image", d["warning"])           # a warning; analyses are chosen by content
        for kind, path, word in (("image", "relative.img", "full path"), ("image", str(self.tmp), "folder"),
                                 ("folder", str(self.img), "not a folder"), ("image", "\\\\.\\PhysicalDrive0", "Devices"),
                                 ("zip", str(self.img), "kind")):
            status, d = self.v2_json(f"c/HB-1/api/probe?kind={kind}&path={quote(str(path))}")
            self.assertEqual(status, 400, (kind, path, d))
            self.assertIn(word, d["error"])

    def test_add_image_hashes_with_progress(self):
        where = self.add("image", self.img, note="seized laptop")
        self.assertIn("/v2/c/HB-1/analyses?batch=", where)
        batch = self.wait_batch(where)
        self.assertEqual(batch.status, "done")
        ev = self.evidence()
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["sha256"], hashlib.sha256(self.img.read_bytes()).hexdigest())
        self.assertEqual(ev[0]["note"], "seized laptop")
        self.assertIn("evidence_added", custody_actions(self.root, "HB-1"))
        job = self.c.gui.jobs.get(batch.jobs[0])
        self.assertEqual(job.progress, {"what": "hashing", "done": self.img.stat().st_size, "total": self.img.stat().st_size})
        status, d = self.v2_json("api/jobs")
        self.assertEqual(d["jobs"][0]["progress"]["done"], self.img.stat().st_size)
        self.assertEqual(d["batches"][0]["status"], "done")

    def test_add_e01_and_pcap(self):
        e01 = ewf_builder.write(self.tmp, ewf_builder.build(demo_image()), stem="demo")
        pcap = self.tmp / "rec.pcapng"
        pcap.write_bytes(capture_builder.pcap([]))
        self.wait_batch(self.add("image", e01))
        self.wait_batch(self.add("pcap", pcap))
        self.assertEqual([Path(e["path"]).name for e in self.evidence()], ["demo.E01", "rec.pcapng"])

    def test_add_folder_adds_each_file(self):
        f = self.tmp / "folder"
        (f / "sub").mkdir(parents=True)
        for name in ("a.txt", "b.bin", "sub/c.txt"):
            (f / name).write_bytes(name.encode() * 10)
        batch = self.wait_batch(self.add("folder", f))
        self.assertEqual(batch.status, "done")
        self.assertEqual(sorted(Path(e["path"]).name for e in self.evidence()), ["a.txt", "b.bin", "c.txt"])
        self.assertEqual(len(batch.jobs), 3)

    def test_add_refusals_change_nothing(self):
        for fields, word, code in (({"kind": "image", "path": "rel.img"}, "full path", 400),
                                   ({"kind": "folder", "path": str(self.img)}, "not a folder", 400),
                                   ({"kind": "image", "path": str(self.tmp)}, "folder", 400),
                                   ({"kind": "evil", "path": str(self.img)}, "kind", 400),
                                   ({"kind": "file", "path": str(self.root / "cases" / "HB-1" / "case.json")},
                                    "cases folder", 400)):
            status, text = self.v2_post("c/HB-1/sources/add", fields)
            self.assertEqual(status, code, fields)
            self.assertIn(word, text)
        self.assertEqual(self.v2_post("c/HB-1/sources/add", {"kind": "image", "path": str(self.img)}, csrf=False)[0], 403)
        self.assertEqual(self.v2_post("c/HB-1/sources/add", {"kind": "image", "path": str(self.img)},
                                      origin="http://evil.example")[0], 403)
        self.assertEqual(self.evidence(), [])

    def test_cancel_while_hashing(self):
        big = self.tmp / "big.raw"
        with open(big, "wb") as fh:
            fh.write(b"\x00" * (96 * 1024 * 1024))
        old = hashing.CHUNK
        hashing.CHUNK = 1024                                     # many small reads: the job is still hashing at Cancel
        try:
            where = self.add("image", big)
            bid = where.rsplit("batch=", 1)[-1]
            status, d = self.v2_post_json(f"batches/{bid}/cancel", {})
            self.assertEqual(status, 200, d)
            batch = self.c.gui.v2_batches[bid]
            self.assertTrue(batch.wait(120))
        finally:
            hashing.CHUNK = old
        self.assertEqual(batch.status, "cancelled")
        self.assertEqual(self.evidence(), [])                    # stopped before the register was written
        self.assertNotIn("evidence_added", custody_actions(self.root, "HB-1"))


class ChooseAnalyses(Base):
    def test_empty_state(self):
        status, text = self.v2("c/HB-1/analyses")
        self.assertEqual(status, 200)
        self.assertIn("No data source yet", text)

    def test_page_pre_ticks_by_content_and_explains(self):
        self.wait_batch(self.add("image", self.img))
        status, text = self.v2("c/HB-1/analyses")
        self.assertEqual(status, 200)
        self.assertIn('name="pick" value="E001:disk" checked', text)
        self.assertIn('name="pick" value="E001:pictures"', text)
        self.assertNotIn('name="pick" value="E001:pictures" checked', text)
        self.assertIn("Does not check", text)
        self.assertIn("chosen by content", text)
        status, d = self.v2_json("c/HB-1/api/analyses")
        row = d["evidence"][0]
        self.assertEqual(row["by_content"], "disk")
        self.assertIn("disk", row["ticked"])

    def test_start_same_findings_as_run_py(self):
        self.wait_batch(self.add("image", self.img))
        status, where = self.v2_post("c/HB-1/analyses/start", {"pick": ["E001:disk"], "carve": "on"})
        self.assertEqual(status, 303, where)
        batch = self.wait_batch(where)
        self.assertEqual(batch.status, "done", [self.c.gui.jobs.get(j).output() for j in batch.jobs])
        run_cli(self.root, "init", "--case-id", "CLI-A", "--examiner", "T", "--authorized")
        run_cli(self.root, "evidence", "add", str(self.img), "--case", "CLI-A")
        run_cli(self.root, "analyze", "--case", "CLI-A", "--evidence", "E001", "--addon", "disk", "--carve")
        self.assertEqual(titles(self.root, "HB-1"), titles(self.root, "CLI-A"))
        job = self.c.gui.jobs.get(batch.jobs[0])
        self.assertIn("--addon disk --carve", job.command_line())

    def test_start_refusals(self):
        self.wait_batch(self.add("image", self.img))
        for fields, word in (({}, "Tick at least one"), ({"pick": "E001:evil"}, "add-on"), ({"pick": "E009:disk"}, "evidence"),
                             ({"pick": "nonsense"}, "add-on"), ({"pick": "E001:disk", "max_seconds": "-1"}, "max seconds")):
            status, text = self.v2_post("c/HB-1/analyses/start", fields)
            self.assertEqual(status, 400, fields)
            self.assertIn(word, text)
        self.assertEqual(self.v2_post("c/HB-1/analyses/start", {"pick": "E001:disk"}, csrf=False)[0], 403)


class JobsPanel(Base):
    def test_panel_job_page_and_api(self):
        batch = self.wait_batch(self.add("image", self.img))
        jid = batch.jobs[0]
        status, text = self.v2("jobs")
        self.assertEqual(status, 200)
        for want in (jid, "Add data source", "done", "jobs-live"):
            self.assertIn(want, text)
        status, text = self.v2(f"jobs/{jid}")
        self.assertEqual(status, 200)
        self.assertIn("py -3.14 run.py evidence add", text)
        status, d = self.v2_json(f"api/jobs/{jid}")
        self.assertEqual(d["status"], "done")
        self.assertIn("sha256", d["output"])
        self.assertEqual(self.v2(f"jobs/J99999")[0], 404)
        self.assertEqual(self.v2_json("api/jobs/J99999")[0], 404)
        status, d = self.v2_post_json(f"jobs/{jid}/cancel", {})
        self.assertEqual((status, d["cancelled"]), (200, False))      # finished jobs are not cancelled
        self.assertEqual(self.v2_post(f"jobs/{jid}/cancel", {}, csrf=False)[0], 403)


class EndToEnd(Base):
    def run_py(self, case_id, path):
        run_cli(self.root, "init", "--case-id", case_id, "--examiner", "T", "--authorized")
        run_cli(self.root, "evidence", "add", str(path), "--case", case_id)
        self.assertEqual(run_cli(self.root, "analyze", "--case", case_id, "--evidence", "E001")[0], 0)

    def test_raw_image_workflow(self):
        self.wait_batch(self.add("image", self.img))
        ticked = self.v2_json("c/HB-1/api/analyses")[1]["evidence"][0]["ticked"]
        self.assertEqual(ticked, ["disk"])
        status, where = self.v2_post("c/HB-1/analyses/start", {"pick": [f"E001:{a}" for a in ticked]})
        self.assertEqual(self.wait_batch(where).status, "done")
        self.run_py("CLI-R", self.img)
        self.assertEqual(titles(self.root, "HB-1"), titles(self.root, "CLI-R"))
        self.assertGreater(len(titles(self.root, "HB-1")), 0)

    def test_e01_workflow(self):
        e01 = ewf_builder.write(self.tmp, ewf_builder.build(demo_image()), stem="demo")
        self.wait_batch(self.add("image", e01))
        status, where = self.v2_post("c/HB-1/analyses/start", {"pick": "E001:disk"})
        self.assertEqual(self.wait_batch(where).status, "done")
        self.run_py("CLI-E", e01)
        self.assertEqual(titles(self.root, "HB-1"), titles(self.root, "CLI-E"))
        self.assertGreater(len(titles(self.root, "HB-1")), 0)


if __name__ == "__main__":
    unittest.main()
