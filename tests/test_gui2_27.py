"""GUI v2 fixes from the scenario test (branch gui2-27).
1. Choose analyses pre-ticks what the rule table suggests for the evidence type (helper/rules.py content_type, by
   content, never by name): registry hives, event logs, Prefetch files and shortcuts get Windows Activity, browser
   history gets Web Activity, an Nmap XML file gets Vulnerability Check, a .NET program gets Code Viewer; plain
   Windows and Linux programs keep Programs and Malware (the demo guide's choices for scenarios 4, 4b, 5, 6, 7).
2. The selected table row stays highlighted on even rows (the selected style comes after the even-row style).
3. A volume's count in the tree says what it counts.
4. Long add-on names break between words only.
5. The case report's key cards find the vulnerability-list guide for scan findings."""
import json
import re
import shutil
import sqlite3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_browser_history as BH  # noqa: E402
from builders import build_elf, build_pe  # noqa: E402
from evtx_builder import build_evtx  # noqa: E402
from gui2test import V2Case, demo_image, run_cli  # noqa: E402
from hive_builder import build_hive  # noqa: E402
from prefetch_builder import build_lnk, build_pf  # noqa: E402

from forensicsre.helper import rules  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEMO_FILES = ROOT / "lab" / "demo_files"


def history_bytes() -> bytes:
    con = sqlite3.connect(":memory:")
    con.executescript(BH.SCHEMA)
    con.commit()
    data = bytes(con.serialize())
    con.close()
    return data


def samples() -> dict:
    """{file name: (bytes, evidence type, the add-on the demo guide uses)}. Our own bytes only."""
    return {
        "SYSTEM.hiv": (build_hive({"Select": {}}), "registry_hive", "windows_activity"),
        "Security.evtx": (build_evtx([]), "event_log", "windows_activity"),
        "NOTEPAD.EXE-C5670914.pf": (build_pf(), "prefetch_file", "windows_activity"),
        "GAPS.md.lnk": (build_lnk(r"C:\Users\lab\GAPS.md"), "shortcut_file", "windows_activity"),
        "History": (history_bytes(), "browser_history", "web_activity"),
        "scan.xml": ((DEMO_FILES / "metasploitable-nmap.xml").read_bytes(), "nmap_xml", "vulnerability_check"),
        "DemoLogin.bin": (build_pe(imports=[("mscoree.dll", ["_CorExeMain"])], clr="valid", entry=0),
                          "dotnet_program", "code_viewer"),
        "program_signed.bin": (build_pe(), None, "programs_malware"),
        "hello_puzzle.bin": (build_elf(), None, "programs_malware"),
    }


class ContentTypes(unittest.TestCase):
    def test_each_type_by_content_not_by_name(self):
        import tempfile
        tmp = Path(tempfile.mkdtemp())
        try:
            for name, (data, kind, _) in samples().items():
                for fname in (name, "renamed.dat"):                 # the name never decides
                    p = tmp / fname
                    p.write_bytes(data)
                    got = rules.content_type({"type": "unidentified", "path": str(p)})
                    self.assertEqual(got, kind or "unidentified", name)
            p = tmp / "x"
            p.write_bytes(build_pe(clr="fake"))
            self.assertEqual(rules.content_type({"type": "unidentified", "path": str(p)}), "unidentified")
            p.write_bytes(b"SQLite format 3\0" + b"\0" * 4000)        # an SQLite file without urls and visits
            self.assertEqual(rules.content_type({"type": "unidentified", "path": str(p)}), "unidentified")
            p.write_bytes(b'<?xml version="1.0"?><report>no nmap</report>')
            self.assertEqual(rules.content_type({"type": "unidentified", "path": str(p)}), "unidentified")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_history_with_a_schema_over_several_pages(self):
        import tempfile
        con = sqlite3.connect(":memory:")
        con.execute("PRAGMA page_size=1024")
        con.executescript("".join(f"CREATE TABLE t{i}(a{i} LONGVARCHAR, b LONGVARCHAR, c INTEGER DEFAULT 0);\n"
                                  for i in range(60)) + BH.SCHEMA)
        con.execute("VACUUM")
        data = bytes(con.serialize())
        con.close()
        self.assertEqual(data[100], 0x05, "the schema should start with an inner page")
        tmp = Path(tempfile.mkdtemp())
        try:
            p = tmp / "History"
            p.write_bytes(data)
            self.assertEqual(rules.content_type({"type": "unidentified", "path": str(p)}), "browser_history")
            p.write_bytes(data[:5000])                                   # cut short: not recognised, no error
            self.assertIn(rules.content_type({"type": "unidentified", "path": str(p)}), ("unidentified",))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_manifests_suggest_the_new_types(self):
        addons = rules.load_addons(ROOT)
        for _, (_, kind, addon) in samples().items():
            if kind:
                self.assertIn(kind, addons[addon]["suggests_for"], (kind, addon))


class PreTicked(V2Case):
    def test_choose_analyses_pre_ticks_the_demo_guides_add_on(self):
        run_cli(self.root, "init", "--case-id", "PT-1", "--examiner", "T", "--title", "Types", "--authorized")
        want = {}
        for n, (name, (data, _, addon)) in enumerate(samples().items(), 1):
            p = self.tmp / name
            p.write_bytes(data)
            self.assertEqual(run_cli(self.root, "evidence", "add", str(p), "--case", "PT-1")[0], 0)
            want[f"E{n:03d}"] = [addon]
        got = {e["id"]: e["ticked"] for e in self.v2_json("c/PT-1/api/analyses")[1]["evidence"]}
        self.assertEqual(got, want)
        plan = {e["id"]: e for e in self.v2_json("c/PT-1/api/analyses")[1]["evidence"]}
        for eid, e in plan.items():                                      # every item names its own suggestion
            if want[eid] != ["programs_malware"]:
                self.assertEqual([s["addon"] for s in e["suggested"] if s["trigger"].startswith("evidence type")],
                                 want[eid], eid)
        self.assertEqual(plan["E002"]["label"], "Windows event log (EVTX; read by Windows Activity)")
        self.assertTrue(plan["E005"]["label"].startswith("Chrome or Edge History database"))
        self.assertTrue(plan["E007"]["label"].startswith(".NET program"))
        self.assertEqual(plan["E008"]["label"], "Windows program or library (PE)")
        page = self.v2("c/PT-1/analyses")[1]
        self.assertIn('value="E001:windows_activity" checked>', page)
        self.assertIn('value="E002:windows_activity" checked>', page)
        self.assertIn('value="E001:programs_malware">', page)
        self.assertIn("suggested: evidence type event_log", page)
        self.assertIn("default of run.py analyze", page)
        self.assertNotIn("other file (read by Programs and Malware)", page)

    def test_finding_suggestions_are_marked_not_ticked(self):
        run_cli(self.root, "init", "--case-id", "PT-2", "--examiner", "T", "--title", "Types", "--authorized")
        p = self.tmp / "SYSTEM.hiv"
        p.write_bytes(build_hive({"Select": {}}))
        run_cli(self.root, "evidence", "add", str(p), "--case", "PT-2")
        self.assertEqual(run_cli(self.root, "analyze", "--case", "PT-2", "--evidence", "E001", "--addon",
                                 "windows_activity")[0], 0)
        e = self.v2_json("c/PT-2/api/analyses")[1]["evidence"][0]
        self.assertEqual(e["ticked"], [])                            # it ran; nothing else is pre-ticked
        self.assertIn("windows_activity", e["already_run"])


class Styles(unittest.TestCase):
    def test_selected_row_rule_comes_after_every_row_background(self):
        from forensicsre.web.v2 import layout
        css = layout.STYLE
        sel = css.index("table.grid tbody tr.sel, table.grid tbody tr.sel:hover { background: var(--sel); }")
        for rule in ("tr:nth-child(even) {", "tr:nth-child(even):hover {", "tbody tr:hover {"):
            self.assertLess(css.index(rule), sel, rule)
        # no row background after the selected rule, and no second, earlier selected rule that could be read as the fix
        after = css[css.index("}", sel) + 1:]
        self.assertNotRegex(after, r"tbody tr[^{]*\{[^}]*background")
        self.assertEqual(css.count("tr.sel"), 2)

    def test_add_on_names_break_between_words_only(self):
        from forensicsre.web.v2 import layout, workbench
        css = layout.STYLE
        self.assertIn("td.words, span.words { overflow-wrap: normal; word-break: normal; }", css)
        self.assertLess(css.index("p, td, th, li { overflow-wrap: anywhere; }"), css.index("td.words"))
        self.assertEqual(layout.words("code_viewer, programs_malware"), "code_<wbr>viewer, programs_<wbr>malware")
        self.assertEqual(layout.words("<a_b>"), "&lt;a_<wbr>b&gt;")
        self.assertEqual(next(c for c in workbench.F_COLS if c["key"] == "source")["type"], "addon")
        js = (ROOT / "forensicsre" / "web" / "v2" / "app.js").read_text(encoding="utf-8")
        self.assertIn('c.type === "addon" && v) { td.className = "words"', js)
        self.assertIn('td.append(el("wbr"))', js)
        home = (ROOT / "forensicsre" / "web" / "v2" / "home.py").read_text(encoding="utf-8")
        self.assertIn('<td class="words">{words(', home)


class VolumeCount(V2Case):
    def test_volume_and_folder_counts_equal_their_tables(self):
        img = self.tmp / "v.img"
        img.write_bytes(demo_image())
        run_cli(self.root, "init", "--case-id", "VC-1", "--examiner", "T", "--title", "Vol", "--authorized")
        run_cli(self.root, "evidence", "add", str(img), "--case", "VC-1")
        self.assertEqual(run_cli(self.root, "analyze", "--case", "VC-1", "--evidence", "E001")[0], 0)
        nodes = self.v2_json("c/VC-1/api/tree?node=ev:E001")[1]["nodes"]
        vol = next(n for n in nodes if n["id"].startswith("dir:") and n["id"].endswith(":/"))
        todo, checked = [vol], 0
        while todo:
            n = todo.pop()
            total = self.v2_json(f"c/VC-1/api/view?node={n['id']}&size=500")[1]["total"]
            self.assertEqual(n["count"], total, n["id"])
            checked += 1
            if n.get("children"):
                todo += self.v2_json(f"c/VC-1/api/tree?node={n['id']}")[1]["nodes"]
        self.assertGreater(checked, 1)
        whole = int(re.search(r"; (\d+) entries listed in the whole volume", vol["title"]).group(1))
        self.assertGreater(whole, vol["count"])                      # the demo disk has entries below the top folder
        self.assertTrue(vol["title"].endswith("deleted"), vol["title"])
        self.assertIn("directly inside the top folder", vol["title"])


class ScanGuide(unittest.TestCase):
    def test_key_card_finds_the_vulnerability_guide_for_version_match_lists(self):
        from forensicsre.helper.guides import load_all
        from forensicsre.report import case_report
        match = case_report._guides(ROOT)
        # the tags run.py vuln match and vuln run write (forensicsre/vulncheck.py), scenario 7 live and offline
        f = {"id": "F0003", "title": "3 CVE entries for vsftpd 2.3.4 on 192.168.20.128 port 21/tcp", "severity": "low",
             "tags": ["cve-match", "version-match"]}
        self.assertEqual([g["id"] for g in match(f)], ["vulnerability-list"])
        self.assertEqual(match(f)[0]["pack"], "windows-and-scan-guides 0.1.4")
        for tags in (["cve-list", "version-match"], ["exploit-list"]):           # the Nmap vulners lists, as before
            self.assertEqual([g["id"] for g in match(dict(f, tags=tags))], ["vulnerability-list"], tags)
        for tags in (["version-match"], ["packages", "version-match"], ["nmap"]):  # not every version match
            self.assertEqual(match(dict(f, tags=tags)), [], tags)
        packs, problems = load_all(ROOT)
        self.assertEqual(problems, [])
        starter = next(p for p in packs if p["id"] == "starter-guides")
        self.assertEqual(starter["version"], "0.3.1")                             # unchanged before the demo


class Screens(unittest.TestCase):
    def test_new_screens_listed_taken_and_described(self):
        sys.path.insert(0, str(ROOT / "lab"))
        import gui2_screenshots as shots
        names = [s[0] for s in shots.screens({"raw": "A", "e01": "B", "limits": "C", "recovery_finding": "F0001"})]
        walk = (ROOT / "docs" / "GUI2_WALKTHROUGH.md").read_text(encoding="utf-8")
        for n in ("40-choose-analyses-by-type", "41-selected-even-row"):
            self.assertIn(n, names)
            self.assertEqual((ROOT / "docs" / "gui2" / f"{n}.png").read_bytes()[:4], b"\x89PNG", n)
            self.assertIn(f"`{n}.png`", walk)
        for s in ("default of run.py analyze", "never by its name", "what is directly inside", "never inside a word"):
            self.assertIn(s, walk)


if __name__ == "__main__":
    unittest.main()
