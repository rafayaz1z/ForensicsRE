"""Helpers for the GUI v2 tests (web/v2/, branch gui2-01 and later): a small demo disk image of our own, JSON reads,
and a v2 client built on tests/guitest.py (a real GUI server on port 0, cookies, CSRF, the same Origin)."""
import json
import re
import sys
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fat_builders as F  # noqa: E402
import image_builders as I  # noqa: E402
from guitest import GuiCase, raw_request, run_cli  # noqa: E402,F401

A_TXT = b"alpha report: meeting at the old harbour\n" * 20
B_BIN = bytes(range(256)) * 9
GONE = b"G" * 1500
PNG = I.png(width=40, height=20)


def demo_image() -> bytes:
    """A FAT16 volume with a folder, two files, a deleted file and a deleted picture (our own bytes, harmless)."""
    b = F.FatImage("16")
    b.add_dir("/DOCS")
    b.add_file("/DOCS/alpha report.txt", A_TXT)
    b.add_file("/DOCS/b.bin", B_BIN)
    b.add_file("/DOCS/gone plan.txt", GONE)
    b.add_file("/PIC.PNG", PNG)
    b.delete("/DOCS/gone plan.txt")
    b.delete("/PIC.PNG")
    return b.build()


def findings(root, case_id) -> list:
    p = Path(root) / "cases" / case_id / "findings.jsonl"
    if not p.is_file():
        return []
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]


def titles(root, case_id) -> list:
    return [(d["severity"], d["source"], d["title"]) for d in findings(root, case_id)]


def custody_actions(root, case_id) -> list:
    p = Path(root) / "cases" / case_id / "custody.jsonl"
    return [json.loads(x)["action"] for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]


class V2Case(GuiCase):
    """GuiCase with v2 helpers."""

    def v2(self, rest=""):
        return self.c.get("v2/" + rest)

    def v2_json(self, rest):
        status, text = self.c.get("v2/" + rest)
        try:
            return status, json.loads(text)
        except ValueError:
            return status, {"_text": text}

    def v2_post(self, rest, fields=None, **kw):
        return self.c.post("v2/" + rest, fields, **kw)

    def v2_post_json(self, rest, fields=None, **kw):
        status, text = self.c.post("v2/" + rest, fields, **kw)
        try:
            return status, json.loads(text)
        except (ValueError, TypeError):
            return status, {"_text": text}

    def headers(self, rest):
        status, headers, _ = self.c.get_bytes("v2/" + rest)
        return status, headers

    def assert_no_outside_links(self, text):
        """Fully offline: no address of another computer in a page, a style or a script."""
        found = re.findall(r"(?:https?:)?//[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text)
        found = [f for f in found if "127.0.0.1" not in f and "www.w3.org/2000/svg" not in f]
        self.assertEqual(found, [])

    def wait_job(self, job_id, timeout=600):
        job = self.c.gui.jobs.get(job_id)
        self.assertIsNotNone(job, job_id)
        self.assertTrue(self.c.gui.jobs.wait(job, timeout), f"job {job_id} did not finish")
        return job
