"""G6 checkpoint 6e-5: rule pack 0.5.0 and one ELF parser change (owner decision 2026-12-12).

See docs/FALSE_ALARMS_linux-2026-12-12.md, section "6e-4".
  L1b  elf.evasion.libc_hooks: imports dlsym and exports 2 or more of 12 C library names (a library that
       replaces C library functions); severity high, not alone is enough.
       elf.evasion.preload_rootkit: the same hooks plus the text /etc/ld.so.preload; high, alone is enough.
  N1   elf.net.connect ("Can connect to other computers") and elf.net.accept ("Can accept network connections"),
       info; any.net.sockets keeps its condition under an honest title ("Uses socket functions ...").
  E2   ELF parser: high_entropy_section on a section that is NOT executable is a low note (was medium);
       on an executable section it stays medium.
  I1 is held; the odd-section-name options are not applied.

Golden part: tests/data/golden_rules_6e5.json pins the results of the frozen rule pack 0.4.0
(lab/rule_packs_0.4.0), written with the engine as it is at 6e-5 (the engine is not changed here) BEFORE the
0.5.0 changes. The installed pack must give the same results as frozen 0.4.0 for Windows (pe) and any-file rules,
and for Linux files differ only in the four new rules.
Re-write the golden file only from frozen 0.4.0:  py -3.14 tests\\test_g6_rules_0_5_0.py --write-golden
"""
import json
import random
import sys
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from builders import build_elf  # noqa: E402
from forensicsre.engines.binary import capabilities, elf, strings, summary  # noqa: E402
from forensicsre.engines.rules import compile_rules, load_rule_packs  # noqa: E402
from forensicsre.engines.rules.engine import load_rule_file  # noqa: E402
from test_g6d2_engine import FEATURE_SETS, golden_data  # noqa: E402

GOLDEN = Path(__file__).resolve().parent / "data" / "golden_rules_6e5.json"
FROZEN_040 = PROJECT / "lab" / "rule_packs_0.4.0" / "capabilities-core"
# The frozen 0.6.1: tests/test_rules_0_7_0.py shows that its rules stand unchanged in the installed pack.
INSTALLED = PROJECT / "lab" / "rule_packs_0.6.1" / "capabilities-core"
RULES = load_rule_packs(PROJECT, only=["capabilities-core"])
META = {r.meta["id"]: r.meta for r in RULES.rules}

NEW_0_5_0 = {"elf.evasion.libc_hooks", "elf.evasion.preload_rootkit", "elf.net.connect", "elf.net.accept"}
APPROVED = set(NEW_0_5_0)
ALONE_IS_ENOUGH_0_5_0 = {"win.impact.ransomware_pattern", "any.impact.delete_backups", "any.impact.cryptominer",
                         "win.credentials.lsass_dump", "elf.exec.compact_remote_shell",
                         "elf.evasion.preload_rootkit"}
HOOKS = ["readdir", "readdir64", "opendir", "fopen", "fopen64", "open", "open64", "stat", "lstat", "__xstat",
         "accept", "pam_authenticate"]
RESOLVE = ["getaddrinfo", "gethostbyname", "gethostbyname2", "gethostbyname_r", "getnameinfo", "inet_pton",
           "inet_aton", "inet_addr", "inet_ntop"]
PRELOAD = b"\x00/etc/ld.so.preload\x00"
NOISE = random.Random(3).randbytes(4096)             # random-looking bytes: entropy close to 8


def pack_rules(folder):
    raw = []
    for f in sorted((folder / "rules").glob("*.json")):
        raw += load_rule_file(f)
    return raw


def results(folder, origin):
    """Match results of one pack folder on the 6d-2 golden data (same data, feature sets and scopes)."""
    raw = pack_rules(folder)
    frozen_raw = pack_rules(FROZEN_040)          # data is always built from 0.4.0's strings, so both packs see it
    rs = compile_rules(raw, origin=origin)
    out = {}
    for seed in (1, 2):
        data = golden_data(frozen_raw, seed)
        for fname, feats in FEATURE_SETS.items():
            for scope in ("pe", "elf", "file"):
                res = rs.match(data, features=feats, scope=scope, time_limit=600)
                out[f"0.4.0-data/seed{seed}/{fname}/{scope}"] = {
                    "matches": [{k: m[k] for k in ("id", "matched_strings", "matched_features")}
                                for m in res["matches"]],
                    "truncated": res["truncated"], "rules_run": res["rules_run"]}
    return json.loads(json.dumps(out))


def fired(data=b"", imports=(), exports=(), count=None, scope="elf"):
    feats = {"import": [i.lower() for i in imports], "export": [e.lower() for e in exports]}
    feats["import_count"] = len(imports) if count is None else count
    return {m["id"] for m in RULES.match(data, features=feats, scope=scope)["matches"]}


def level(ids, anomalies=()):
    caps = [{"id": i, "severity": META[i]["severity"], "alone_is_enough": META[i]["alone_is_enough"]} for i in ids]
    return summary.attention_with_reason({"anomalies": list(anomalies)}, caps)


class GoldenFrozen040Tests(unittest.TestCase):
    """Proof 2: frozen 0.4.0 unchanged; Windows and any-file results of 0.5.0 identical to 0.4.0."""

    @classmethod
    def setUpClass(cls):
        cls.golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
        cls.installed = results(INSTALLED, "installed")

    def test_frozen_0_4_0_gives_the_recorded_results(self):
        now = results(FROZEN_040, "frozen-0.4.0")
        self.assertEqual(sorted(now), sorted(self.golden))
        for key in self.golden:
            with self.subTest(case=key):
                self.assertEqual(now[key], self.golden[key])

    def test_frozen_copy_is_version_0_4_0(self):
        self.assertEqual(json.loads((FROZEN_040 / "pack.json").read_text(encoding="utf-8"))["version"], "0.4.0")

    def test_windows_and_any_file_results_unchanged(self):
        for key, want in self.golden.items():
            if key.endswith("/elf"):
                continue
            with self.subTest(case=key):
                self.assertEqual(self.installed[key], want)

    def test_linux_results_differ_only_in_the_approved_rules(self):
        for key, want in self.golden.items():
            if not key.endswith("/elf"):
                continue
            with self.subTest(case=key):
                old = [m for m in want["matches"] if m["id"] not in APPROVED]
                new = [m for m in self.installed[key]["matches"] if m["id"] not in APPROVED]
                self.assertEqual(new, old)
                self.assertEqual(self.installed[key]["truncated"], want["truncated"])

    def test_golden_file_is_not_trivial(self):
        ids = {m["id"] for case in self.golden.values() for m in case["matches"]}
        self.assertGreaterEqual(len(ids), 40)
        self.assertTrue({"elf.exec.compact_remote_shell", "elf.persist.ld_preload", "any.net.sockets"} <= ids)


class PackVersionTests(unittest.TestCase):
    def test_installed_version(self):
        self.assertEqual(json.loads((INSTALLED / "pack.json").read_text(encoding="utf-8"))["version"], "0.6.1")  # 0.6.0 since G23 (branch pe-elf-gaps)

    def test_alone_is_enough_set(self):
        self.assertEqual({i for i, m in META.items() if m["alone_is_enough"]}, ALONE_IS_ENOUGH_0_5_0)

    def test_new_rules_and_severities(self):
        self.assertTrue(NEW_0_5_0 <= set(META))
        self.assertEqual(META["elf.evasion.libc_hooks"]["severity"], "high")
        self.assertEqual(META["elf.evasion.preload_rootkit"]["severity"], "high")
        self.assertEqual(META["elf.net.connect"]["severity"], "info")
        self.assertEqual(META["elf.net.accept"]["severity"], "info")
        self.assertEqual(META["elf.persist.ld_preload"]["severity"], "medium")      # L1a unchanged
        raw = {r["id"]: r for r in pack_rules(INSTALLED)}          # scope is not kept in the compiled meta
        for rid in NEW_0_5_0:
            self.assertEqual(raw[rid]["scope"], ["elf"], rid)


class L1bHookTests(unittest.TestCase):
    def test_two_hooks_and_dlsym_fire(self):
        self.assertIn("elf.evasion.libc_hooks", fired(imports=["dlsym"], exports=["readdir", "readdir64"]))

    def test_every_hook_name_counts(self):
        for name in HOOKS:
            other = "fopen" if name != "fopen" else "open"
            with self.subTest(hook=name):
                self.assertIn("elf.evasion.libc_hooks", fired(imports=["dlsym"], exports=[name, other]))

    def test_one_hook_is_not_enough(self):
        for name in HOOKS:
            with self.subTest(hook=name):
                self.assertNotIn("elf.evasion.libc_hooks", fired(imports=["dlsym"], exports=[name, "my_helper"]))

    def test_no_dlsym_no_hook_rule(self):
        """The C library exports all 12 names but does not import dlsym."""
        ids = fired(imports=["__libc_start_main"], exports=HOOKS)
        self.assertEqual(ids & {"elf.evasion.libc_hooks", "elf.evasion.preload_rootkit"}, set())

    def test_imports_of_the_names_do_not_count(self):
        """Importing readdir (calling it) is normal; only exporting (replacing) it counts."""
        self.assertNotIn("elf.evasion.libc_hooks", fired(imports=["dlsym", "readdir", "readdir64", "fopen"]))

    def test_combined_rule_needs_hooks_and_the_preload_path(self):
        self.assertIn("elf.evasion.preload_rootkit", fired(PRELOAD, ["dlsym"], ["readdir", "readdir64"]))
        self.assertNotIn("elf.evasion.preload_rootkit", fired(b"", ["dlsym"], ["readdir", "readdir64"]))
        self.assertNotIn("elf.evasion.preload_rootkit", fired(PRELOAD, ["dlsym"], ["readdir"]))
        self.assertNotIn("elf.evasion.preload_rootkit", fired(PRELOAD, ["puts"], ["readdir", "readdir64"]))

    def test_not_for_windows_files(self):
        ids = fired(PRELOAD, ["dlsym"], ["readdir", "readdir64"], scope="pe")
        self.assertEqual(ids & NEW_0_5_0, set())

    def test_attention(self):
        lvl, why = level(fired(imports=["dlsym"], exports=["readdir", "readdir64"]))
        self.assertEqual(lvl, "medium")
        self.assertIn("one kind of high-severity ability (evasion)", why)
        ids = fired(PRELOAD, ["dlsym"], ["readdir", "readdir64"])
        self.assertTrue({"elf.evasion.libc_hooks", "elf.evasion.preload_rootkit", "elf.persist.ld_preload"} <= ids)
        lvl, why = level(ids)
        self.assertEqual(lvl, "high")
        self.assertIn("elf.evasion.preload_rootkit", why)
        self.assertEqual(level(fired(PRELOAD))[0], "medium")                     # mention only: L1a unchanged


class N1SocketTests(unittest.TestCase):
    def test_connect_needs_an_address_or_name_function(self):
        for name in RESOLVE:
            with self.subTest(function=name):
                self.assertIn("elf.net.connect", fired(imports=["socket", "connect", name]))
        ids = fired(imports=["socket", "connect"])
        self.assertNotIn("elf.net.connect", ids)
        self.assertIn("any.net.sockets", ids)                                    # the vague statement stays
        self.assertNotIn("elf.net.connect", fired(imports=["connect", "getaddrinfo"]))     # no socket

    def test_accept(self):
        for name in ("accept", "accept4"):
            with self.subTest(function=name):
                self.assertIn("elf.net.accept", fired(imports=["socket", "bind", "listen", name]))
        self.assertNotIn("elf.net.accept", fired(imports=["socket", "bind", "listen"]))
        self.assertNotIn("elf.net.accept", fired(imports=["socket", "bind", "send"]))

    def test_old_rule_same_condition_honest_title(self):
        frozen = {r["id"]: r for r in pack_rules(FROZEN_040)}
        raw = {r["id"]: r for r in pack_rules(INSTALLED)}          # the condition is not kept in the compiled meta
        # 0.6.0 (G23): the same condition, plus the same list asked of the fact "linked" (static programs).
        self.assertEqual(raw["any.net.sockets"]["condition"],
                         frozen["any.net.sockets"]["condition"] + " or " +
                         frozen["any.net.sockets"]["condition"].replace("import(", "linked("))
        self.assertEqual(raw["any.net.sockets"]["scope"], frozen["any.net.sockets"]["scope"])
        self.assertEqual(META["any.net.sockets"]["severity"], "info")
        self.assertIn("local or network", META["any.net.sockets"]["title"])
        self.assertEqual(META["elf.net.connect"]["title"], "Can connect to other computers")
        self.assertEqual(META["elf.net.accept"]["title"], "Can accept network connections")

    def test_info_only_no_attention(self):
        ids = fired(imports=["socket", "connect", "getaddrinfo", "bind", "listen", "accept"])
        self.assertTrue({"elf.net.connect", "elf.net.accept", "any.net.sockets"} <= ids)
        self.assertEqual(level(ids)[0], "none found")


def notes(data):
    return {a["id"]: a["severity"] for a in elf.parse(data)["anomalies"]}


def attention(data):
    parsed = elf.parse(data)
    found = strings.extract(data)
    caps = capabilities.analyze(data, parsed, found, ruleset=RULES)
    return summary.summarize(parsed, found, caps)["attention"]


class E2EntropyTests(unittest.TestCase):
    def test_non_executable_section_gives_a_low_note(self):
        data = build_elf(rodata=NOISE)
        self.assertEqual(notes(data).get("high_entropy_section"), "low")
        self.assertEqual(attention(data), "low")

    def test_executable_section_keeps_the_old_level(self):
        """Owner request: a high-entropy executable section must keep the old level (medium note, MEDIUM)."""
        data = build_elf(text=NOISE)
        self.assertEqual(notes(data).get("high_entropy_section"), "medium")
        self.assertEqual(attention(data), "medium")

    def test_executable_wins_when_both(self):
        data = build_elf(text=NOISE, rodata=NOISE)
        self.assertEqual(attention(data), "medium")

    def test_small_or_plain_sections_give_no_note(self):
        self.assertNotIn("high_entropy_section", notes(build_elf(rodata=NOISE[:400])))
        self.assertNotIn("high_entropy_section", notes(build_elf(rodata=b"plain table " * 100)))

    def test_text_says_whether_it_is_code(self):
        texts = [a["text"] for a in elf.parse(build_elf(rodata=NOISE))["anomalies"]
                 if a["id"] == "high_entropy_section"]
        self.assertEqual(len(texts), 1)
        self.assertIn("not code", texts[0])


if __name__ == "__main__":
    if "--write-golden" in sys.argv:
        GOLDEN.parent.mkdir(exist_ok=True)
        GOLDEN.write_text(json.dumps(results(FROZEN_040, "frozen-0.4.0"), indent=0, sort_keys=True) + "\n",
                          encoding="utf-8", newline="\n")
        print("written", GOLDEN, GOLDEN.stat().st_size, "bytes")
    else:
        unittest.main()
