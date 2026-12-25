"""lab/demo_run.py: one demo scenario end to end with PASS/FAIL against the ground truth (owner request 2026-12-14).

Tested here without the 2 GiB images: the expectation table, the PASS/FAIL judgement of an accuracy result, the
image check against lab/demo/images.sha256 (a wrong or missing image is refused before any case is made), and the
command list (DEMO_PLAN commands only, the photo of scenario 1 analyzed without --addon).
"""
import hashlib
import importlib.util
import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("demo_run", ROOT / "lab" / "demo_run.py")
dr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dr)


def scores(file=(69, 69), deleted=(10, 0), carve=(0, 0), ind=(11, 11, 0, 0)):
    return {"ForensicsRE": {
        "file": {"planted": file[0], "path_matched": file[0], "hash_matched": file[1], "missed": []},
        "deleted_file": {"planted": 12, "path_matched": deleted[0], "first_character_lost": deleted[1],
                         "missed": []},
        "carve": {"planted": carve[0], "hash_matched": carve[1], "attempted": bool(carve[0])},
        "indicator": {"planted": ind[0], "found": ind[1], "missed": ["x"] * ind[2], "wrong": ["y"] * ind[3],
                      "attempted": True}}}


class DemoRunTests(unittest.TestCase):
    def test_expectations_cover_three_scenarios(self):
        self.assertEqual(sorted(dr.EXPECT), [1, 2, 3])
        self.assertEqual(dr.EXPECT[1]["indicator_found"], 11)
        self.assertEqual(dr.EXPECT[2]["indicator_found"], 3)
        self.assertEqual(dr.EXPECT[2]["carve_hash"], 1)
        self.assertEqual(dr.EXPECT[3]["carve_hash"], 6)
        for n in (1, 2, 3):
            self.assertTrue((ROOT / "lab" / "demo" / "truth" / f"scenario{n}.json").is_file())

    def test_optional_scenario_4b_has_its_own_case(self):
        rows = dr.file_steps("4b", "DEMO4b-X")
        self.assertEqual(len(rows), 9)
        self.assertFalse([a for args, want in rows for a in args + want if "DEMO-P4" in a])
        files = [args[2] for args, _ in rows if args[:2] == ["evidence", "add"]]
        self.assertEqual(files, ["lab/demo/windows/prefetch/NOTEPAD.EXE-C5670914.pf", "lab/demo/windows/recent/GAPS.md.lnk"])
        self.assertTrue(set(files) <= set(dr.file_hashes()))
        self.assertEqual(len(dr.file_steps(4, "X1")), 16)

    def test_scenarios_4_and_5_come_from_the_runbook(self):
        for n in (4, 5):
            rows = dr.file_steps(n, f"DEMO{n}-X")
            self.assertGreaterEqual(len(rows), 10)
            for args, expected in rows:
                self.assertIn(args[0], {"init", "evidence", "analyze", "finding", "custody", "report"})
                self.assertTrue(expected)
                self.assertFalse(any(f"DEMO-P{n}" in x for x in args + expected))
                self.assertFalse(any("\\" in x for x in args))
            self.assertIn(f"DEMO{n}-X", rows[0][0])
            files = [args[2] for args, _ in rows if args[:2] == ["evidence", "add"]]
            self.assertEqual(len(files), 4)
            listed = dr.file_hashes()
            for f in files:
                self.assertRegex(listed[f], r"^[0-9a-f]{64}$")

    def test_scenario_6_reads_our_own_program(self):
        rows = dr.file_steps(6, "DEMO6-X")
        self.assertFalse([a for args, want in rows for a in args + want if "DEMO-P6" in a])
        added = [args[2] for args, _ in rows if args[:2] == ["evidence", "add"]]
        self.assertEqual(added[0], "lab/demo_files/hello_puzzle.bin")
        self.assertTrue(added[1].startswith("cases/DEMO6-X/work/E001-"), added)
        data = (ROOT / added[0]).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), dr.file_hashes()[added[0]])
        shown = [args for args, _ in rows if args[0] == "powershell"]
        self.assertEqual(len(shown), 1)
        self.assertTrue(shown[0][1].startswith("(Get-Content cases\\DEMO6-X\\work\\"), shown)
        source = (ROOT / "lab" / "demo_files" / "hello_puzzle.c").read_text(encoding="utf-8")
        self.assertIn(hex(0x7C9E6865 + 2026), " ".join(dr.file_steps(6, "X")[[r[0][0] for r in rows].index("powershell")][1]))
        self.assertIn("0x7C9E6865 + 2026", source)                    # the pseudo-C shows the number of the source

    def test_scenario_7_contacts_one_lab_address_with_safe_checks(self):
        for target in (dr.TARGET, "192.168.20.77"):
            rows = dr.file_steps(7, "DEMO7-X", target)
            scans = [args for args, _ in rows if args[0] == "vuln"]
            self.assertEqual(len(scans), 1)
            self.assertEqual(scans[0][:2], ["vuln", "run"])
            self.assertEqual([scans[0][i + 1] for i, a in enumerate(scans[0]) if a == "--target"], [target])
            self.assertNotIn("--default-logins", scans[0])
            text = " ".join(e for _, want in rows for e in want)
            self.assertIn(f"{target}:21/tcp: possible, based on the version; not tested on the target", text)
            self.assertFalse([a for args, want in rows for a in args + want if "DEMO-P7" in a])

    def test_scenario_7_offline_reads_our_own_scan_file_and_contacts_nothing(self):
        rows = dr.file_steps("7-offline", "DEMO7F-X")
        self.assertFalse([a for args, want in rows for a in args + want if "DEMO-P7" in a])
        self.assertEqual([args[2] for args, _ in rows if args[:2] == ["evidence", "add"]], ["lab/demo_files/metasploitable-nmap.xml"])
        self.assertFalse([args for args, _ in rows if "--target" in args or args[:2] == ["vuln", "run"]])
        self.assertEqual([args[:2] for args, _ in rows if args[0] == "vuln"], [["vuln", "match"]])
        scan = (ROOT / "lab" / "demo_files" / "metasploitable-nmap.xml").read_text(encoding="utf-8")
        self.assertEqual(set(re.findall(r'<address addr="([^"]+)"', scan)), {dr.TARGET})   # one address was scanned: the lab VM
        self.assertNotIn("vulners", scan)                                          # no lookup on the internet

    def test_files_we_made_are_the_listed_ones(self):
        listed = {k: v for k, v in dr.file_hashes().items() if k.startswith("lab/demo_files/")}
        self.assertEqual(len(listed), 33)                     # 7 before run 5, 8 more with the tour steps of ed820f2, 3 more in run 2026-12-21e, 12 more in tour-2, 3 in tour-3
        for name, want in listed.items():
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), want, name)

    def test_tour_has_one_case_and_listed_files(self):
        rows = dr.file_steps("tour", "DEMOtour-X")
        self.assertFalse([a for args, want in rows for a in args + want if "DEMO-T" in a])
        added = [args[2] for args, _ in rows if args[:2] == ["evidence", "add"]]
        self.assertEqual(len(added), 30)                      # 6 before run 5, 7 more with the tour steps of ed820f2, 3 more in run 2026-12-21e, 11 more in tour-2, 3 in tour-3
        self.assertTrue(set(added) <= set(dr.file_hashes()))
        targets = {args[args.index("--target") + 1] for args, _ in rows if "--target" in args}
        self.assertEqual(targets, {"127.0.0.1", "192.168.10.137", dr.TARGET})       # our own computer, our own VM and the practice VM, nothing else

    def test_judge_pass_and_fail(self):
        ok = dr.judge(1, scores())
        self.assertTrue(all(c["ok"] for c in ok), ok)
        bad = dr.judge(1, scores(file=(69, 68)))
        self.assertFalse(all(c["ok"] for c in bad))
        self.assertTrue(any("hash" in c["name"] and not c["ok"] for c in bad))
        bad = dr.judge(1, scores(ind=(11, 10, 1, 0)))
        self.assertFalse(all(c["ok"] for c in bad))
        bad = dr.judge(1, scores(ind=(11, 11, 0, 1)))
        self.assertFalse(all(c["ok"] for c in bad))

    def test_image_check(self):
        base = Path(tempfile.mkdtemp())
        try:
            img = base / "scenario1.img"
            img.write_bytes(b"abc")
            (base / "images.sha256").write_text(f"{hashlib.sha256(b'abc').hexdigest()}  scenario1.img\n",
                                                encoding="utf-8")
            self.assertEqual(dr.check_image(img, base / "images.sha256"), hashlib.sha256(b"abc").hexdigest())
            img.write_bytes(b"abd")
            with self.assertRaises(SystemExit):
                dr.check_image(img, base / "images.sha256")
            with self.assertRaises(SystemExit):
                dr.check_image(base / "missing.img", base / "images.sha256")
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_commands(self):
        steps = dr.steps(1, "DEMO-X", Path("lab/demo/scenario1.img"))
        names = [s[0] for s in steps]
        self.assertEqual(names[:3], ["init", "evidence add", "analyze disk"])
        flat = [" ".join(s[1]) for s in steps]
        self.assertTrue(any("--carve" in c for c in flat))
        photo = [c for c in flat if "--evidence E002" in c and c.startswith("analyze")]
        self.assertEqual(len(photo), 1)
        self.assertNotIn("--addon", photo[0])
        for n in (2, 3):
            self.assertFalse(any("E002" in " ".join(s[1]) for s in dr.steps(n, "D", Path("x.img"))))
        for n in (1, 2, 3):
            cmds = {s[1][0] for s in dr.steps(n, "D", Path("x.img"))}
            self.assertLessEqual(cmds, {"init", "evidence", "analyze", "finding", "ask", "timeline", "score",
                                        "custody", "report"})


if __name__ == "__main__":
    unittest.main()
