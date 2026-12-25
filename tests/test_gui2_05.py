"""GUI v2 step 5 (branch gui2-05): the Vulnerability workspace: scope lock (per case and session), authorization
tick, target, profile, live progress, and the results as host -> service -> CVE (from run.py vuln run and from an
imported Nmap XML file with the vulners script). Only our own test service on 127.0.0.1 is contacted."""
import json
import socket
import sys
import threading
import unittest
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_vuln_check as V  # noqa: E402
from gui2test import V2Case, run_cli, titles  # noqa: E402
from forensicsre import fullscan  # noqa: E402

BANNER = b"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8\r\n"


class Greeter:
    """Our own test service on 127.0.0.1: an SSH greeting line, nothing else."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            try:
                c.sendall(BANNER)
                c.settimeout(1)
                try:
                    c.recv(100)
                except OSError:
                    pass
            finally:
                c.close()

    def close(self):
        self.sock.close()


class Workspace(V2Case):
    def setUp(self):
        super().setUp()
        run_cli(self.root, "init", "--case-id", "VA-1", "--examiner", "T", "--authorized")
        run_cli(self.root, "init", "--case-id", "VA-2", "--examiner", "T", "--authorized")
        self.g = Greeter()
        self.addCleanup(self.g.close)
        q = fullscan.PROFILES["quick"]
        old = q["ports"]
        q["ports"] = str(self.g.port)
        self.addCleanup(q.__setitem__, "ports", old)

    def run_form(self, **more):
        return {"targets": "127.0.0.1", "profile": "quick", "timeout": "0.5", "authorized": "on", **more}

    def test_page_and_empty_state(self):
        status, text = self.v2("c/VA-1/vuln")
        self.assertEqual(status, 200)
        for want in ("Vulnerability workspace", "Scope lock", "No scope set", 'name="targets"', 'value="quick"',
                     'value="normal"', 'value="full"', 'name="authorized"', "nothing is attacked", "No results yet"):
            self.assertTrue(want in text, want)
        self.assertEqual(self.v2("c/NOPE-1/vuln")[0], 404)

    def test_scope_lock_and_refusals(self):
        status, text = self.v2_post("c/VA-1/vuln/run", self.run_form())
        self.assertEqual(status, 400)
        self.assertIn("Set the scope", text)
        self.assertEqual(self.v2_post("c/VA-1/vuln/scope", {"scope": "10.0.0.0/24"})[0], 303)
        status, text = self.v2_post("c/VA-1/vuln/run", self.run_form())
        self.assertEqual(status, 400)
        self.assertIn("outside the scope", text)
        self.v2_post("c/VA-1/vuln/scope", {"scope": "127.0.0.1"})
        self.assertIn("127.0.0.1", self.v2("c/VA-1/vuln")[1])
        self.assertIn("No scope set", self.v2("c/VA-2/vuln")[1])                # per case
        for change, word in (({"authorized": ""}, "Authorization first"), ({"targets": "127.0.0.1;rm"}, "not an address"),
                             ({"profile": "loud"}, "profile"), ({"timeout": "999"}, "timeout"),
                             ({"data": "relative.sqlite"}, "full path")):
            status, text = self.v2_post("c/VA-1/vuln/run", self.run_form(**change))
            self.assertEqual(status, 400, change)
            self.assertIn(word, text)
        self.assertEqual(self.v2_post("c/VA-1/vuln/scope", {"scope": "not-an-address"})[0], 400)
        self.assertEqual(self.v2_post("c/VA-1/vuln/run", self.run_form(), csrf=False)[0], 403)
        self.assertEqual(self.v2_post("c/VA-1/vuln/scope", {"scope": "127.0.0.1"}, origin="http://evil.example")[0], 403)
        self.assertEqual(self.v2_post("c/VA-1/vuln/scope", {"scope": "", "clear": "on"})[0], 303)
        self.assertIn("No scope set", self.v2("c/VA-1/vuln")[1])
        self.assertFalse(list((self.root / "cases" / "VA-1" / "work").glob("vuln-*")))     # nothing was contacted

    def test_run_live_progress_and_tree_equal_to_run_py(self):
        self.v2_post("c/VA-1/vuln/scope", {"scope": "127.0.0.0/8"})
        status, where = self.v2_post("c/VA-1/vuln/run", self.run_form())
        self.assertEqual(status, 303, where)
        self.assertIn("/v2/c/VA-1/vuln?batch=", where)
        b = self.c.gui.v2_batches[where.rsplit("batch=", 1)[-1]]
        self.assertTrue(b.wait(300))
        self.assertEqual(b.status, "done", self.c.gui.jobs.get(b.jobs[0]).output())
        job = self.c.gui.jobs.get(b.jobs[0])
        self.assertIn("run.py vuln run --case VA-1 --target 127.0.0.1 --profile quick", job.command_line())
        self.assertIn("--authorized", job.command_line())
        status, text = self.v2("c/VA-1/vuln?batch=" + b.id)
        self.assertTrue('id="batch-card"' in text and 'id="live-output"' in text)
        status, d = self.v2_json(f"api/jobs/{b.jobs[0]}")
        self.assertIn("Open ports, services and checks", d["output"])
        code, out = run_cli(self.root, "vuln", "run", "--case", "VA-2", "--target", "127.0.0.1", "--profile", "quick",
                            "--timeout", "0.5", "--authorized")
        self.assertEqual(code, 0, out)
        self.assertEqual(sorted(titles(self.root, "VA-1")), sorted(titles(self.root, "VA-2")))
        status, d = self.v2_json("c/VA-1/api/vuln/tree")
        self.assertEqual(status, 200)
        host = next(h for h in d["hosts"] if h["address"] == "127.0.0.1")
        svc = next(s for s in host["services"] if s["port"] == self.g.port)
        self.assertEqual((svc["product"], svc["version"]), ("OpenSSH", "7.2p2"))
        self.assertIn("banner.version", [c["id"] for c in svc["checks"]])
        # Checks that could not be done (the test service only greets) give no CVE id, not even a "possible" one.
        cbc = next(c for c in svc["checks"] if c["id"] == "ssh.cipher-cbc")
        self.assertEqual((cbc["state"], cbc["cve"]), ("not checked", ["CVE-2008-5161"]))
        self.assertEqual(svc["cves"], [])
        text = self.v2("c/VA-1/vuln")[1]
        self.assertIn("OpenSSH 7.2p2", text)
        self.assertNotIn("CVE-2008-5161", text)
        self.assertIn("could not be done (facts missing)", text)
        status, v = self.v2_json(f"c/VA-1/api/view?node={quote('cat:vulns')}")
        self.assertNotIn("CVE-2008-5161", json.dumps(v["rows"]))

    def test_imported_nmap_host_service_cve(self):
        x = self.tmp / "scan.xml"
        x.write_bytes(V.SAMPLE)
        run_cli(self.root, "evidence", "add", str(x), "--case", "VA-1")
        self.assertEqual(run_cli(self.root, "analyze", "--case", "VA-1", "--evidence", "E001", "--addon", "vulnerability_check")[0], 0)
        status, d = self.v2_json("c/VA-1/api/vuln/tree")
        host = next(h for h in d["hosts"] if h["address"] == "192.0.2.5")
        svc = next(s for s in host["services"] if s["port"] == 22)
        self.assertEqual(sorted(c["id"] for c in svc["cves"]), ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"])
        self.assertEqual(next(c for c in svc["cves"] if c["id"] == "CVE-2026-0001")["score"], "9.4")
        self.assertEqual(len(svc["exploits"]), 3)
        self.assertIn("version match", d["meaning"])
        text = self.v2("c/VA-1/vuln")[1]
        for want in ("192.0.2.5", "22/tcp", "CVE-2026-0001", "9.4", "possible"):
            self.assertTrue(want in text, want)
        status, v = self.v2_json(f"c/VA-1/api/view?node={quote('cat:vulns')}")
        self.assertTrue(any(r.get("cve") == "CVE-2026-0001" and r.get("host") == "192.0.2.5" for r in v["rows"]))
        status, t = self.v2_json("c/VA-1/api/tree")
        self.assertEqual(next(n for n in t["nodes"] if n["id"] == "cat:vulns")["count"], v["total"])
        row = next(r for r in v["rows"] if r.get("cve") == "CVE-2026-0001")["_row"]
        status, m = self.v2_json(f"c/VA-1/api/detail?row={quote(row)}&tab=meta")
        self.assertEqual(status, 200, m)
        self.assertIn("CVE-2026-0001", json.dumps(m["fields"]))
        self.assertEqual(self.v2_json("c/VA-1/api/detail?row=vs:99999&tab=meta")[0], 404)


if __name__ == "__main__":
    unittest.main()
