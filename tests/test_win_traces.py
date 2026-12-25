"""More Windows traces (branch win-01): what SYSTEM, SOFTWARE and NTUSER.DAT hives say, the meaning of events, Recycle Bin
records. Everything is built here by hand; nothing comes from a real computer."""
import codecs
import contextlib
import io
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from evtx_builder import Chunk, Sub, build_evtx, cleared_security, event, wide  # noqa: E402
from hive_builder import build_hive, filetime, sz  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.core import addons  # noqa: E402
from forensicsre.engines.windows import evtx, meaning, recycle, regf, traces  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402

T0 = 1_790_000_000
T0_TEXT = regf.iso(filetime(T0))
SID = "S-1-5-21-1-2-3-1001"


def dword(n):
    return struct.pack("<I", n)


def key(values=(), time=0, **keys):
    return {"values": list(values), "keys": keys, "time": filetime(time) if time else 0}


def nest(path, leaf):
    for part in reversed(path.split("\\")):
        leaf = {"values": [], "keys": {part: leaf}}
    return leaf


def merge(*trees):
    out = {"values": [], "keys": {}}
    for t in trees:
        out["values"] += t.get("values", [])
        for name, k in t.get("keys", {}).items():
            out["keys"][name] = merge(out["keys"][name], k) if name in out["keys"] else k
        if t.get("time"):
            out["time"] = t["time"]
    return out


def system_tree(prefetch=3, eventlog=2):
    c = "ControlSet001\\"
    return merge(
        {"values": [], "keys": {"Select": key([("Current", 4, dword(1))])}},
        nest(c + "Control\\ComputerName\\ComputerName", key([("ComputerName", 1, sz("LAB-PC"))])),
        nest(c + "Control\\TimeZoneInformation", key([("TimeZoneKeyName", 1, sz("Pacific Standard Time")), ("ActiveTimeBias", 4, dword(480))])),
        nest(c + "Control\\Windows", key([("ShutdownTime", 3, struct.pack("<Q", filetime(T0)))])),
        nest(c + "Control\\Session Manager\\Memory Management\\PrefetchParameters", key([("EnablePrefetcher", 4, dword(prefetch))])),
        nest(c + "Services\\EventLog", key([("Start", 4, dword(eventlog)), ("Type", 4, dword(32)), ("ImagePath", 2, sz("%SystemRoot%\\System32\\svchost.exe"))])),
        nest(c + "Services\\Odd", key([("Start", 4, dword(2)), ("Type", 4, dword(16)), ("ImagePath", 2, sz("C:\\Users\\lab\\odd.exe -x"))], time=T0)),
        nest(c + "Services\\Off", key([("Start", 4, dword(0)), ("Type", 4, dword(1))], StartOverride=key([("0", 4, dword(3))]))),
        nest(c + "Services\\bam\\State\\UserSettings\\" + SID, key([
            ("Version", 4, dword(1)), ("\\Device\\HarddiskVolume3\\tools\\sdelete.exe", 3, struct.pack("<QQQ", filetime(T0), 0, 0)),
            ("\\Device\\HarddiskVolume3\\cut.exe", 3, b"123")])))


def user_tree():
    explorer = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\"
    count = bytearray(72)
    struct.pack_into("<I", count, 4, 7)
    struct.pack_into("<Q", count, 60, filetime(T0))
    name = codecs.encode("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\notepad.exe", "rot13")
    return merge(
        nest("Control Panel", key()),
        nest("Software\\Microsoft\\Windows\\CurrentVersion\\Run", key([("Tool", 1, sz("C:\\t\\tool.exe"))], time=T0)),
        nest(explorer + "UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count", key([(name, 3, bytes(count)), ("HRZR_PGYFRFFVBA", 3, bytes(72))])),
        nest(explorer + "RecentDocs", key([("0", 3, wide("old.txt") + b"\0\0xx"), ("1", 3, wide("new.pdf") + b"\0\0"),
                                           ("MRUListEx", 3, struct.pack("<3I", 1, 0, 0xFFFFFFFF))], time=T0)),
        nest(explorer + "RunMRU", key([("a", 1, sz("cmd\\1")), ("b", 1, sz("regedit\\1")), ("MRUList", 1, sz("ba"))])),
        nest("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Y", key([("DisplayName", 1, sz("Mine"))])),
        nest(explorer + "TypedPaths", key([("url1", 1, sz("E:\\secret"))])),
        nest(explorer + "MountPoints2", key(**{"##server#share": key(time=T0), "{11111111-0000-0000-0000-000000000000}": key(), "CPC": key()})))


def software_tree():
    nt = "Microsoft\\Windows NT\\CurrentVersion"
    when = struct.pack("<8H", 2026, 12, 5, 18, 9, 30, 0, 0)
    return merge(
        nest("Classes", key()),
        nest(nt, key([("ProductName", 1, sz("Windows 10 Pro")), ("CurrentBuild", 1, sz("19045")), ("InstallDate", 4, dword(T0))])),
        nest(nt + "\\ProfileList\\" + SID, key([("ProfileImagePath", 2, sz("C:\\Users\\lab"))])),
        nest(nt + "\\NetworkList\\Profiles\\{A}", key([("ProfileName", 1, sz("Home net")), ("DateCreated", 3, when), ("DateLastConnected", 3, when)])),
        nest("Microsoft\\Windows\\CurrentVersion\\Uninstall\\X", key([("DisplayName", 1, sz("Seven")), ("DisplayVersion", 1, sz("7.1")),
                                                                      ("InstallDate", 1, sz("20261218"))], time=T0)),
        nest("Microsoft\\Windows\\CurrentVersion\\Uninstall\\NoName", key()),
        nest("WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", key([("U", 1, sz("C:\\u.exe"))])))


def root(tree):
    return regf.Hive(build_hive(tree)).root


class HiveTests(unittest.TestCase):
    def test_kind(self):
        self.assertEqual([traces.kind(root(t)) for t in (system_tree(), software_tree(), user_tree(), key())],
                         ["SYSTEM", "SOFTWARE", "NTUSER", None])

    def test_system(self):
        s = traces.system(root(system_tree()))
        self.assertEqual((s["computer"], s["time_zone"], s["minutes_behind_utc"], s["last_shutdown"]), ("LAB-PC", "Pacific Standard Time", 480, T0_TEXT))
        self.assertEqual(s["background_runs"], [{"sid": SID, "program": "\\Device\\HarddiskVolume3\\tools\\sdelete.exe", "time": T0_TEXT}])
        odd = next(x for x in s["services"] if x["name"] == "Odd")
        self.assertEqual((odd["start"], odd["program"], odd["key_written"], odd["outside_windows"]), ("automatic", "C:\\Users\\lab\\odd.exe -x", T0_TEXT, True))
        self.assertFalse(next(x for x in s["services"] if x["name"] == "EventLog")["outside_windows"])
        off = next(x for x in s["services"] if x["name"] == "Off")
        self.assertEqual((off["start"], off["start_stored"], off["kind"]), ("on demand", "at boot", "driver"))
        self.assertEqual((s["settings"]["prefetch"], s["settings"]["event_log_service"]), (3, "automatic"))

    def test_service_paths(self):
        for path, outside in (("\\SystemRoot\\System32\\drivers\\a.sys", False), ("System32\\drivers\\a.sys", False), ('"C:\\Windows\\x.exe" -k', False),
                              ("C:\\WindowsFake\\a.exe", True), ("\\??\\C:\\Windows\\a.sys", False), ('"C:\\Program Files\\a.exe"', True), ("", False),
                              ("C:\\Windows\\..\\t\\a.exe", True)):
            self.assertEqual(traces.outside_windows(path), outside, path)

    def test_user(self):
        u = traces.user(root(user_tree()))
        self.assertEqual(u["programs"], [{"program": "System32\\notepad.exe", "runs": 7, "last": T0_TEXT}])
        self.assertEqual(u["autostart"], [{"where": "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "name": "Tool", "command": "C:\\t\\tool.exe", "key_written": T0_TEXT}])
        self.assertEqual(u["recent_files"], ["new.pdf", "old.txt"])
        self.assertEqual(u["recent_files_changed"], T0_TEXT)
        self.assertEqual([p["name"] for p in u["installed"]], ["Mine"])
        self.assertEqual(u["run_box"], ["regedit", "cmd"])
        self.assertEqual(u["typed_paths"], ["E:\\secret"])
        self.assertEqual([m["name"] for m in u["mounted"]], ["\\\\server\\share", "{11111111-0000-0000-0000-000000000000}"])

    def test_software(self):
        s = traces.software(root(software_tree()))
        self.assertEqual((s["windows"], s["build"], s["installed_at"]), ("Windows 10 Pro", "19045", T0_TEXT))
        self.assertEqual(s["programs"], [{"name": "Seven", "version": "7.1", "publisher": None, "installed": "20261218", "key_written": T0_TEXT}])
        self.assertEqual(s["networks"], [{"name": "Home net", "first": "2026-12-18 09:30:00 (local time)", "last": "2026-12-18 09:30:00 (local time)"}])
        self.assertEqual(s["users"], [{"sid": SID, "folder": "C:\\Users\\lab"}])
        self.assertEqual(s["autostart"][0]["command"], "C:\\u.exe")

    def test_damaged_values_do_not_stop_it(self):
        bad = merge(user_tree(), nest("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs", key([("2", 3, b"\xff")])))
        self.assertEqual(traces.user(root(bad))["recent_files"], ["new.pdf", "old.txt"])


class RecycleTests(unittest.TestCase):
    def test_both_versions(self):
        path = "C:\\Users\\lab\\plan ä.txt"
        new = struct.pack("<QQQI", 2, 1234, filetime(T0), len(path) + 1) + wide(path) + b"\0\0"
        old = struct.pack("<QQQ", 1, 1234, filetime(T0)) + (wide(path) + b"\0\0").ljust(520, b"\0")
        for data in (new, old):
            r = recycle.read(data)
            self.assertEqual((r["path"], r["size"], r["deleted"]), (path, 1234, T0_TEXT))
            self.assertTrue(recycle.looks_like(data))
        for bad in (new[:30], old[:100], struct.pack("<QQQI", 2, 1, filetime(T0), 90000) + b"xx"):
            self.assertFalse(recycle.looks_like(bad))
            with self.assertRaises(regf.NotReadable):
                recycle.read(bad)


def data_event(chunk, number, when, provider, event_id, channel, **data):
    names = list(data)
    body = (300 + event_id % 97 + len(names), ("EventData", {}, [("Data", {"Name": n}, [Sub(i, 1)]) for i, n in enumerate(names)]),
            [(1, wide(str(v))) for v in data.values()])
    event(chunk, number, when, provider, event_id, channel, body, extra="EventData")


AUDIT = "Microsoft-Windows-Security-Auditing"


def sample_log():
    c = Chunk()
    data_event(c, 1, T0, AUDIT, 4624, "Security", TargetUserName="lab", TargetDomainName="LAB-PC", LogonType="10", IpAddress="10.0.0.7")
    data_event(c, 2, T0 + 5, AUDIT, 4625, "Security", TargetUserName="admin", LogonType="3", IpAddress="10.0.0.9")
    data_event(c, 3, T0 + 6, AUDIT, 4624, "Security", TargetUserName="SYSTEM", LogonType="5", IpAddress="-")
    data_event(c, 4, T0 + 9, "Service Control Manager", 7045, "System", ServiceName="Odd", ImagePath="C:\\odd.exe", StartType="auto start", AccountName="LocalSystem")
    data_event(c, 5, T0 + 10, "Microsoft-Windows-Kernel-General", 1, "System", NewTime="2026-01-01T00:00:00.0000000Z", OldTime="2026-01-03T00:00:00.0000000Z", Reason="1")
    data_event(c, 6, T0 - 90000, "Else", 7045, "System", ServiceName="Not a service event")
    return c


class MeaningTests(unittest.TestCase):
    def test_groups(self):
        groups = {g["id"]: g for g in meaning.explain(evtx.read(build_evtx([sample_log()])))}
        self.assertEqual(set(groups), {"logon", "logon_failed", "service_installed", "clock_changed"})
        self.assertEqual(groups["logon"]["count"], 1)            # the logon of SYSTEM is left out
        self.assertIn("lab", groups["logon"]["lines"][0])
        self.assertIn("remote desktop", groups["logon"]["lines"][0])
        self.assertIn("10.0.0.7", groups["logon"]["lines"][0])
        self.assertIn("C:\\odd.exe", groups["service_installed"]["lines"][0])
        self.assertIn("2 days", groups["clock_changed"]["lines"][0])

    def test_small_clock_steps_are_not_listed(self):
        c = Chunk()
        data_event(c, 1, T0, "Microsoft-Windows-Kernel-General", 1, "System", NewTime="2026-01-01T00:00:01.0000000Z", OldTime="2026-01-01T00:00:00.0000000Z")
        self.assertEqual(meaning.explain(evtx.read(build_evtx([c]))), [])


class AddonTests(unittest.TestCase):
    def analyse(self, name, data, addon="windows_activity", **more):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        case = cases.new_case(Path(t.name) / "base")
        p = Path(t.name) / name
        p.write_bytes(data)
        ev = case.evidence.add(p)["id"]
        module, manifest = addons.load_entry(cases.ROOT, addon)
        module.run(case, ev, manifest=manifest, **more)
        self.printed = module.run(case, ev, manifest=manifest)["summary_text"] if more else ""
        self.assertTrue(case.custody.verify()[0])
        found = self.found = case.findings.all()
        for f in found:
            self.assertTrue(f.not_checked, f.title)
            self.assertEqual(verdict_words(f.title + "\n" + f.detail + "\n" + "\n".join(f.not_checked)), [], f.title)
        return found

    def test_hives(self):
        found = self.analyse("SYSTEM", build_hive(system_tree()), all_traces=True)
        self.assertIn("--all-traces", self.printed)
        self.assertEqual(sum("run recorded" in f.title for f in found), 1)      # the second run without the option adds only the old one
        self.assertIn("No USB storage devices", found[0].title)              # the USB history stays first
        self.assertIn("1 run recorded", " ".join(f.title for f in found))
        found = self.analyse("NTUSER.DAT", build_hive(user_tree()))
        text = " ".join(f.detail for f in found)
        for must in ("notepad.exe", "new.pdf", "E:\\secret", "\\\\server\\share", "tool.exe"):
            self.assertIn(must, text)
        self.assertIn("Home net", " ".join(f.detail for f in self.analyse("SOFTWARE", build_hive(software_tree()))))

    def test_log_and_recycle_bin(self):
        found = self.analyse("x.evtx", build_evtx([sample_log()]), all_traces=True)
        self.assertIn("event-log", found[0].tags)
        self.assertTrue(any("remote desktop" in f.detail for f in found))
        found = self.analyse("$IABC.txt", struct.pack("<QQQI", 2, 5, filetime(T0), 9) + wide("C:\\a.txt") + b"\0\0")
        self.assertIn("C:\\a.txt", found[0].title)
        self.assertEqual(found[0].event_time, T0_TEXT)


class OptionTests(unittest.TestCase):
    def test_all_traces_on_the_command_line(self):
        with tempfile.TemporaryDirectory() as t:
            case = cases.new_case(Path(t) / "base")
            shutil.copytree(cases.ROOT / "addons", Path(t) / "base" / "addons")
            hive = Path(t) / "SYSTEM"
            hive.write_bytes(build_hive(system_tree()))
            case.evidence.add(hive)
            base = ["--root", str(case.root), "analyze", "--case", case.case_id, "--evidence", "E001", "--addon"]
            counts = []
            for more, code in ((["disk", "--all-traces"], 2), (["windows_activity"], 0), (["windows_activity", "--all-traces"], 0)):
                out, before = io.StringIO(), len(case.findings.all())
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    self.assertEqual(cli.main(base + more), code, out.getvalue())
                counts.append(len(case.findings.all()) - before)
            self.assertEqual(counts[:2], [0, 1])                  # refused; without the option the one finding of 0.3.0
            self.assertGreater(counts[2], 1)


class CoverTests(AddonTests):
    def cover(self, name, data):
        return self.analyse(name, data, "anti_cover_up")

    test_hives = test_log_and_recycle_bin = None

    def test_log(self):
        c = sample_log()
        event(c, 9, T0 + 40, "Microsoft-Windows-Eventlog", 1102, "Security", cleared_security(bytes.fromhex("010500000000000515000000010000000200000003000000e9030000"), "lab", "LAB-PC"))
        tags = {t for f in self.cover("s.evtx", build_evtx([c])) for t in f.tags}
        self.assertLessEqual({"log-cleared", "clock-changed", "log-time-backwards", "log-gap"}, tags)

    def test_quiet_log_says_what_was_looked_for(self):
        c = Chunk()
        data_event(c, 1, T0, "Else", 5, "System", a="b")
        found = self.cover("q.evtx", build_evtx([c]))
        self.assertEqual(len(found), 1)
        self.assertIn("does not mean", found[0].detail)

    def test_system_hive(self):
        found = self.cover("SYSTEM", build_hive(system_tree(prefetch=0, eventlog=4)))
        text = " ".join(f.title + f.detail for f in found)
        for must in ("Prefetch", "event log service", "sdelete.exe"):
            self.assertIn(must, text)
        self.assertEqual(len(self.cover("SYSTEM", build_hive(merge({"values": [], "keys": {"Select": key([("Current", 4, dword(1))])}},
                                                                  nest("ControlSet001\\Services", key()))))), 1)

    def test_disk_image(self):
        import disk_builders
        import ntfs_builders
        b = ntfs_builders.sample()
        b.add(".", is_dir=True, number=5, parent=5)
        b.add("plan.txt", data=b"\x89PNG\r\n\x1a\n" + bytes(40))
        b.add("cover.txt", data=b"text", ads=("hidden.exe", b"MZ" + bytes(30)))
        vol = b.build()
        disk = bytearray(disk_builders.mbr_image([(0x07, 64, len(vol) // 512)], size_sectors=64 + len(vol) // 512 + 64))
        disk[64 * 512:64 * 512 + len(vol)] = vol
        disk[30 * 512:30 * 512 + 9] = b"some text"
        found = self.cover("d.dd", bytes(disk))
        text = "\n".join(f.title + "\n" + f.detail for f in found)
        for must in ("stomped.exe", "/plan.txt", "PNG", "/cover.txt:hidden.exe", "outside the partitions"):
            self.assertIn(must, text)
        self.assertNotIn("Zone.Identifier", text)

    def test_other_file_is_said(self):
        self.assertIn("not checked", self.cover("a.bin", b"hello")[0].title.lower())


if __name__ == "__main__":
    unittest.main()
