"""The Windows traces in run.py timeline (branch win-07). Every file is built here; nothing comes from a real computer."""
import csv
import io
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import test_amcache  # noqa: E402
import test_hive_logs  # noqa: E402
import test_shellbags  # noqa: E402
import test_win_traces  # noqa: E402
from evtx_builder import build_evtx  # noqa: E402
from hive_builder import build_hive, filetime  # noqa: E402
from prefetch_builder import wide  # noqa: E402

from forensicsre.core import addons, timeline, timeline_windows  # noqa: E402

T0 = 1_790_000_000
T = "2026-09-21T14:13:20+00:00"


def rows(**parts):
    return [(r["text"], r["zone"], r["event"], r["item"], r["source"]) for r in timeline_windows.rows(parts)]


class RowTests(unittest.TestCase):
    """One work-file part each; the parts have the form the add-on writes."""

    def test_program_traces(self):
        self.assertEqual(rows(prefetch={"name": "A.EXE", "program": "\\X\\A.EXE", "times": [T, T], "volumes": [{"serial": "1", "created": T}]}),
                         [(T, "UTC", "program run", "\\X\\A.EXE", "Prefetch")] * 2 + [(T, "UTC", "volume created", "volume 1", "Prefetch")])
        self.assertEqual(rows(registry={"shimcache": {"key_written": T, "entries": [{"place": 1, "path": "C:\\a.exe", "file_modified": T}, {"place": 2, "path": "b", "file_modified": None}]}}),
                         [(T, "UTC", "file last modified", "C:\\a.exe", "ShimCache"), (T, "UTC", "ShimCache saved", "ShimCache", "ShimCache")])
        self.assertEqual(rows(registry={"background_runs": [{"sid": "S", "program": "p.exe", "time": T}], "last_shutdown": T, "computer": "PC"}),
                         [(T, "UTC", "last run", "p.exe", "background activity"), (T, "UTC", "last shutdown", "PC", "Windows settings")])

    def test_files_and_folders(self):
        link = {"target": "E:\\a.txt", "created": T, "modified": T, "accessed": None}
        self.assertEqual(rows(shortcut=link), [(T, "UTC", "target created", "E:\\a.txt", "shortcut"), (T, "UTC", "target modified", "E:\\a.txt", "shortcut")])
        self.assertEqual(rows(jump_list={"entries": [{"path": "E:\\a.txt", "time": T, "link": link}, {"path": "b", "time": None, "link": None}]})[0],
                         (T, "UTC", "last opened", "E:\\a.txt", "jump list"))
        self.assertEqual(rows(recycle_bin={"path": "C:\\x", "deleted": T}), [(T, "UTC", "put into Recycle Bin", "C:\\x", "Recycle Bin")])

    def test_logs_usb_and_networks(self):
        self.assertEqual(rows(event_log={"cleared": [{"log": "Security", "time": T}]}, event_meanings=[{"title": "Remote desktop", "lines": ["2026-09-21 14:13:20 UTC, record 7: from 10.0.0.5", "no time, record 8: x"]}]),
                         [(T, "UTC", "log cleared", "Security", "event log"), ("2026-09-21 14:13:20 UTC", "UTC", "Remote desktop", "record 7: from 10.0.0.5", "event log")])
        self.assertEqual([r[2] for r in rows(usb={"devices": [{"name": "Stick", "serial": "9", "first_installed": T, "installed": T, "last_connected": T, "last_removed": T}]})],
                         ["first installed", "installed", "last connected", "last removed"])
        self.assertEqual(rows(registry={"windows": "W", "installed_at": None, "networks": [{"name": "Home", "first": "2026-09-21 14:13:20 (local time)", "last": None}]}),
                         [("2026-09-21 14:13:20", timeline.LOCAL, "network first connected", "Home", "network list")])

    def test_empty_and_odd(self):
        self.assertEqual(rows(), [])
        self.assertEqual(rows(registry=None, usb=None, jump_list=None, prefetch=None, event_log=None, shellbags={"folders": []}), [])


class TimelineTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.folder = Path(t.name)
        self.case = cases.new_case(self.folder / "base")

    def analyse(self, name, data):
        p = self.folder / name
        p.write_bytes(data)
        module, manifest = addons.load_entry(cases.ROOT, "windows_activity")
        return module.run(self.case, self.case.evidence.add(p)["id"], manifest=manifest)

    def test_all_in_one_list(self):
        self.analyse("NTUSER.DAT", build_hive(test_hive_logs.user_tree()))
        self.analyse("UsrClass.dat", test_shellbags.hive())
        self.analyse("Amcache.hve", build_hive(test_amcache.tree()))
        self.analyse("$IABC.txt", struct.pack("<QQQI", 2, 5, filetime(T0 + 500), 9) + wide("C:\\a.txt") + b"\0\0")
        r = timeline.build(self.case)
        found = {(e["source"], e["event"]) for e in r["events"]}
        for must in (("UserAssist", "last run"), ("RecentDocs", "last opened"), ("RunMRU", "typed (newest entry)"), ("TypedPaths", "typed (newest entry)"),
                     ("shellbags", "folder last opened (estimate)"), ("shellbags", "folder entry last changed"), ("shellbags", "folder modified"),
                     ("AmCache", "first noted"), ("Recycle Bin", "put into Recycle Bin")):
            self.assertIn(must, found)
        self.assertEqual([e["sort_time"] for e in r["events"]], sorted(e["sort_time"] for e in r["events"]))
        self.assertEqual((r["events"][-1]["item"], r["events"][-1]["volume"]), ("C:\\a.txt", "$IABC.txt"))
        sha = next(e for e in r["events"] if e["source"] == "AmCache" and "tool.exe" in e["item"])
        self.assertTrue(sha["findings"])
        lines = list(csv.DictReader(io.StringIO(Path(r["csv"]).read_text(encoding="utf-8"))))
        self.assertEqual(len(lines), len(r["events"]))
        text = " ".join(self.case.findings.all()[-1].not_checked)
        self.assertIn("estimate", text)
        self.assertNotIn("no event logs, registry", text)

    def test_event_log_lines_arrive(self):
        self.analyse("x.evtx", build_evtx([test_win_traces.sample_log()]))
        r = timeline.build(self.case)
        self.assertIn("event log", {e["source"] for e in r["events"]})
        self.assertTrue(any(e["item"].startswith("record ") for e in r["events"]))

    def test_latest_run_only_and_changed_file(self):
        data = build_hive(test_amcache.tree())
        out = self.analyse("Amcache.hve", data)
        timeline.build(self.case)
        p = Path(out["report_path"])
        p.write_text(json.dumps({**json.loads(p.read_text(encoding="utf-8")), "x": 1}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "has changed"):
            timeline.build(self.case)

    def test_nothing_analysed(self):
        with self.assertRaisesRegex(ValueError, "Windows trace"):
            timeline.build(self.case)


if __name__ == "__main__":
    unittest.main()
