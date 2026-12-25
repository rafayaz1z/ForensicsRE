"""GUI v2 step 1 (branch gui2-01): the workbench under /v2 of `run.py serve --gui`: start screen, recent cases
(demo and test cases behind a toggle), the New Case wizard (name, number, examiner, description, authorization),
the static script, refusals (CSRF, Origin, paths), v1 still working, and run.py init --description."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gui2test import V2Case, custody_actions, demo_image, raw_request, run_cli, titles  # noqa: E402

GOOD = {"name": "Harbour theft", "number": "HT-2026-01", "examiner": "Tester", "description": "Laptop of the suspect",
        "authorized": "on"}


class StartScreen(V2Case):
    def test_start_page_light_offline_with_banner(self):
        status, text = self.v2()
        self.assertEqual(status, 200)
        for want in ("New Case", "Open Case", "Recent cases", "No cases yet", 'name="csrf"', "Indicators, not proof",
                     "theme-light", "<svg", "static/app.js", "Keyboard shortcuts"):
            self.assertIn(want, text)
        self.assert_no_outside_links(text)
        self.assertNotIn("<script>", text)           # no inline script: only the own file under script-src 'self'

    def test_security_headers(self):
        status, h = self.headers("")
        self.assertEqual(status, 200)
        csp = h["Content-Security-Policy"]
        self.assertIn("script-src 'self'", csp)
        self.assertIn("default-src 'none'", csp)
        self.assertIn("connect-src 'self'", csp)
        self.assertNotIn("unsafe-eval", csp)
        self.assertEqual(h["X-Frame-Options"], "DENY")
        self.assertEqual(h["Cache-Control"], "no-store")

    def test_static_script_and_refusals(self):
        status, h, body = self.c.get_bytes("v2/static/app.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", h["Content-Type"])
        self.assertIn(b"keydown", body)
        self.assertNotIn(b"eval(", body)
        self.assert_no_outside_links(body.decode("utf-8"))
        self.assertEqual(self.c.get("v2/static/other.js")[0], 404)
        self.assertEqual(self.c.get("v2/static/app.js/x")[0], 404)
        for bad in ("v2/static/../gui.py", "v2/c/../../x", "v2/c/%2e%2e/", "v2/./", "v2//", "v2/c/A\\B/"):
            self.assertEqual(raw_request(self.c.port, "GET", f"/{self.c.token}/{bad}"), 404, bad)
        self.assertEqual(raw_request(self.c.port, "GET", "/wrongtoken/v2/"), 404)

    def test_recent_cases_hide_demo_and_test_cases(self):
        for cid in ("REAL-1", "DEMO-1-MON", "TEST-X"):
            run_cli(self.root, "init", "--case-id", cid, "--examiner", "E", "--title", f"title {cid}", "--authorized")
        text = self.v2()[1]
        self.assertIn("REAL-1", text)
        self.assertNotIn("DEMO-1-MON", text)
        self.assertNotIn("TEST-X", text)
        self.assertIn("Show demo and test cases (2 hidden)", text)
        text = self.v2("?all=1")[1]
        for cid in ("REAL-1", "DEMO-1-MON", "TEST-X"):
            self.assertIn(cid, text)
        status, data = self.v2_json("api/cases")
        self.assertEqual(status, 200)
        self.assertEqual([c["id"] for c in data["cases"]], ["REAL-1"])
        self.assertEqual(data["hidden"], 2)
        status, data = self.v2_json("api/cases?all=1")
        self.assertEqual(sorted(c["id"] for c in data["cases"]), ["DEMO-1-MON", "REAL-1", "TEST-X"])
        self.assertTrue(next(c for c in data["cases"] if c["id"] == "TEST-X")["demo_or_test"])

    def test_case_text_is_escaped(self):
        run_cli(self.root, "init", "--case-id", "ESC-1", "--examiner", "<b>E</b>", "--title", "<script>x</script>",
                "--authorized")
        text = self.v2()[1]
        self.assertNotIn("<script>x", text)
        self.assertIn("&lt;script&gt;x", text)

    def test_v1_still_works_and_links_to_v2(self):
        status, text = self.c.get("")
        self.assertEqual(status, 200)
        self.assertIn("Home and cases", text)
        self.assertIn(f"/{self.c.token}/v2/", text)
        status, text = self.v2()
        self.assertIn(f'href="/{self.c.token}/"', text)          # back to the classic GUI


class NewCaseWizard(V2Case):
    def test_wizard_page_has_every_field(self):
        status, text = self.v2("new")
        self.assertEqual(status, 200)
        for name in ("name", "number", "examiner", "description", "authorized"):
            self.assertIn(f'name="{name}"', text)
        self.assertIn("I confirm that I am authorized", text)
        self.assertIn("Step 1", text)

    def test_create_case(self):
        status, where = self.v2_post("cases/new", GOOD)
        self.assertEqual(status, 303, where)
        self.assertTrue(where.endswith("/v2/c/HT-2026-01/home"), where)          # gui2-10: the Case overview
        meta = json.loads((self.root / "cases" / "HT-2026-01" / "case.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["title"], "Harbour theft")
        self.assertEqual(meta["description"], "Laptop of the suspect")
        self.assertEqual(meta["examiner"], "Tester")
        self.assertTrue(meta["authorization"]["confirmed"])
        self.assertEqual(custody_actions(self.root, "HT-2026-01")[:2], ["case_created", "authorization_confirmed"])
        status, text = self.v2("c/HT-2026-01/")
        self.assertEqual(status, 200)
        self.assertIn("No data source yet", text)
        self.assertIn("Add Data Source", text)
        self.assertIn("Harbour theft", text)

    def test_same_case_as_run_py_init(self):
        self.v2_post("cases/new", GOOD)
        code, out = run_cli(self.root, "init", "--case-id", "CLI-1", "--examiner", "Tester", "--title", "Harbour theft",
                            "--description", "Laptop of the suspect", "--authorized")
        self.assertEqual(code, 0, out)
        a = json.loads((self.root / "cases" / "HT-2026-01" / "case.json").read_text(encoding="utf-8"))
        b = json.loads((self.root / "cases" / "CLI-1" / "case.json").read_text(encoding="utf-8"))
        for k in ("title", "description", "examiner", "tool"):
            self.assertEqual(a[k], b[k], k)
        self.assertEqual(sorted(a), sorted(b))
        self.assertEqual(custody_actions(self.root, "HT-2026-01"), custody_actions(self.root, "CLI-1"))

    def test_init_without_description_unchanged(self):
        run_cli(self.root, "init", "--case-id", "CLI-2", "--examiner", "T", "--authorized")
        meta = json.loads((self.root / "cases" / "CLI-2" / "case.json").read_text(encoding="utf-8"))
        self.assertNotIn("description", meta)

    def test_refusals_change_nothing(self):
        cases = self.root / "cases"
        self.assertEqual(self.v2_post("cases/new", GOOD, csrf=False)[0], 403)
        self.assertEqual(self.v2_post("cases/new", GOOD, csrf="0" * 64)[0], 403)
        self.assertEqual(self.v2_post("cases/new", GOOD, origin="http://evil.example")[0], 403)
        self.assertEqual(self.v2_post("cases/new", GOOD, origin=False)[0], 403)
        for change, word in (({"authorized": ""}, "Authorization first"), ({"number": "../x"}, "case number"),
                             ({"number": "a"}, "case number"), ({"examiner": " "}, "examiner"),
                             ({"name": "x" * 301}, "name")):
            status, text = self.v2_post("cases/new", {**GOOD, **change})
            self.assertEqual(status, 400, change)
            self.assertIn(word, text)
            self.assertIn("Nothing was created", text)
        self.assertFalse(cases.exists() and any(cases.iterdir()))
        self.assertEqual(self.v2_post("cases/new", GOOD)[0], 303)
        status, text = self.v2_post("cases/new", GOOD)
        self.assertEqual(status, 400)
        self.assertIn("exists already", text)
        self.assertEqual(self.c.get("v2/c/NOPE-1/")[0], 404)
        self.assertEqual(self.c.post("v2/cases/zzz", GOOD)[0], 404)


class EndToEnd(V2Case):
    def test_case_from_v2_then_demo_image_same_findings_as_run_py(self):
        img = self.tmp / "demo.img"
        img.write_bytes(demo_image())
        self.assertEqual(self.v2_post("cases/new", {**GOOD, "number": "HARB-7"})[0], 303)
        self.add_evidence("HARB-7", img)                                  # v1 action (the v2 wizard is step 2)
        job, _ = self.c.job("c/HARB-7/do/analyze", {"evidence": "E001"})
        self.assertEqual(job.status, "done", job.output())
        run_cli(self.root, "init", "--case-id", "CLI-E", "--examiner", "Tester", "--authorized")
        run_cli(self.root, "evidence", "add", str(img), "--case", "CLI-E")
        self.assertEqual(run_cli(self.root, "analyze", "--case", "CLI-E", "--evidence", "E001")[0], 0)
        self.assertEqual(titles(self.root, "HARB-7"), titles(self.root, "CLI-E"))
        n = len(titles(self.root, "CLI-E"))
        self.assertGreater(n, 0)
        text = self.v2("c/HARB-7/")[1]
        self.assertIn(f"{n} findings", text)
        self.assertIn("1 data source", text)
        status, data = self.v2_json("api/cases")
        row = next(c for c in data["cases"] if c["id"] == "HARB-7")
        self.assertEqual((row["findings"], row["evidence"]), (n, 1))


if __name__ == "__main__":
    unittest.main()
