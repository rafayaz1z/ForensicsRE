"""G6 checkpoint 6e-3: rule pack 0.4.0, the Linux proposals S1, S2, S3 and L1a (owner decision 2026-12-12).

See docs/FALSE_ALARMS_linux-2026-12-12.md, section "Proposals".
  S1  the shell rules count only the C library's real exec functions (no `exec*` wildcard);
  S2  the bind-shell rule also needs a shell path (/bin/sh, /bin/bash, /bin/zsh, /bin/dash);
  S3  the two shell rules lose "alone is enough"; the new elf.exec.compact_remote_shell has it and fires only on a
      shell combination in a file with 1 to 40 imported names (limit PROVISIONAL until real samples, G7);
  L1a elf.persist.ld_preload: a mention only, severity medium (was high).

Golden part: tests/data/golden_rules_6e3.json pins the results of the frozen rule pack 0.3.0
(lab/rule_packs_0.3.0), written with the engine as it is at 6e-3 (the engine is not changed here) BEFORE the
0.4.0 changes. The installed pack must give the same results as frozen 0.3.0 for Windows (pe) and any-file rules,
and for Linux files differ only in the four approved rules.
Re-write the golden file only from frozen 0.3.0:  py -3.14 tests\\test_g6_rules_0_4_0.py --write-golden
"""
import json
import sys
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from forensicsre.engines.binary import summary  # noqa: E402
from forensicsre.engines.rules import compile_rules, load_rule_packs  # noqa: E402
from forensicsre.engines.rules.engine import load_rule_file  # noqa: E402
from test_g6d2_engine import FEATURE_SETS, golden_data  # noqa: E402

GOLDEN = Path(__file__).resolve().parent / "data" / "golden_rules_6e3.json"
FROZEN_030 = PROJECT / "lab" / "rule_packs_0.3.0" / "capabilities-core"
# The frozen 0.6.1: tests/test_rules_0_7_0.py shows that its rules stand unchanged in the installed pack.
INSTALLED = PROJECT / "lab" / "rule_packs_0.6.1" / "capabilities-core"
RULES = load_rule_packs(PROJECT, only=["capabilities-core"])
META = {r.meta["id"]: r.meta for r in RULES.rules}

APPROVED = {"elf.exec.bind_shell", "elf.exec.reverse_shell", "elf.exec.compact_remote_shell",
            "elf.persist.ld_preload",
            # Rule pack 0.5.0 (G6 6e-5, owner decision 2026-12-12): four new Linux rules (L1b, N1)
            "elf.evasion.libc_hooks", "elf.evasion.preload_rootkit", "elf.net.connect", "elf.net.accept"}
ALONE_IS_ENOUGH_0_4_0 = {"win.impact.ransomware_pattern", "any.impact.delete_backups", "any.impact.cryptominer",
                         "win.credentials.lsass_dump", "elf.exec.compact_remote_shell",
                         "elf.evasion.preload_rootkit"}      # + 0.5.0 (L1b)
EXEC_FAMILY = ["execl", "execle", "execlp", "execv", "execve", "execvp", "execvpe", "execveat", "fexecve"]
HELPERS = ["exec_context_done", "exec_command_done", "exec_context_dump"]     # systemd-executor's own names
SH = b"\x00/bin/sh\x00"


def pack_rules(folder):
    raw = []
    for f in sorted((folder / "rules").glob("*.json")):
        raw += load_rule_file(f)
    return raw


def results(folder, origin):
    """Match results of one pack folder on the 6d-2 golden data (same data, feature sets and scopes)."""
    raw = pack_rules(folder)
    frozen_raw = pack_rules(FROZEN_030)          # data is always built from 0.3.0's strings, so both packs see it
    rs = compile_rules(raw, origin=origin)
    out = {}
    for seed in (1, 2):
        data = golden_data(frozen_raw, seed)
        for fname, feats in FEATURE_SETS.items():
            for scope in ("pe", "elf", "file"):
                res = rs.match(data, features=feats, scope=scope, time_limit=600)
                out[f"0.3.0-data/seed{seed}/{fname}/{scope}"] = {
                    "matches": [{k: m[k] for k in ("id", "matched_strings", "matched_features")}
                                for m in res["matches"]],
                    "truncated": res["truncated"], "rules_run": res["rules_run"]}
    return json.loads(json.dumps(out))


def fired(data=b"", imports=(), count=None, scope="elf"):
    feats = {"import": list(imports)}
    feats["import_count"] = len(imports) if count is None else count
    return {m["id"] for m in RULES.match(data, features=feats, scope=scope)["matches"]}


class GoldenFrozen030Tests(unittest.TestCase):
    """Proof 2: frozen 0.3.0 unchanged; Windows and any-file results of 0.4.0 identical to 0.3.0."""

    @classmethod
    def setUpClass(cls):
        cls.golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
        cls.installed = results(INSTALLED, "installed")

    def test_frozen_0_3_0_gives_the_recorded_results(self):
        now = results(FROZEN_030, "frozen-0.3.0")
        self.assertEqual(sorted(now), sorted(self.golden))
        for key in self.golden:
            with self.subTest(case=key):
                self.assertEqual(now[key], self.golden[key])

    def test_frozen_copy_is_version_0_3_0(self):
        self.assertEqual(json.loads((FROZEN_030 / "pack.json").read_text(encoding="utf-8"))["version"], "0.3.0")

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
        self.assertTrue({"elf.exec.reverse_shell", "elf.exec.bind_shell", "elf.persist.ld_preload"} <= ids)


class PackVersionTests(unittest.TestCase):
    def test_installed_version(self):
        self.assertEqual(json.loads((INSTALLED / "pack.json").read_text(encoding="utf-8"))["version"], "0.6.1")  # 0.6.0 since G23 (branch pe-elf-gaps)

    def test_alone_is_enough_set(self):
        self.assertEqual({i for i, m in META.items() if m["alone_is_enough"]}, ALONE_IS_ENOUGH_0_4_0)

    def test_severities(self):
        self.assertEqual(META["elf.exec.reverse_shell"]["severity"], "high")
        self.assertEqual(META["elf.exec.bind_shell"]["severity"], "high")
        self.assertEqual(META["elf.exec.compact_remote_shell"]["severity"], "high")
        self.assertEqual(META["elf.persist.ld_preload"]["severity"], "medium")      # L1a
        self.assertEqual(META["elf.persist.ld_preload"]["confidence"], "low")


class S1RealExecTests(unittest.TestCase):
    def test_every_real_exec_function_counts(self):
        for name in EXEC_FAMILY + ["system"]:
            with self.subTest(function=name):
                self.assertIn("elf.exec.reverse_shell", fired(SH, ["dup2", "connect", name]))
                self.assertIn("elf.exec.bind_shell", fired(SH, ["bind", "listen", "accept", "dup2", name]))

    def test_spawn_counts_for_reverse_only(self):
        for name in ("posix_spawn", "posix_spawnp"):
            with self.subTest(function=name):
                self.assertIn("elf.exec.reverse_shell", fired(SH, ["dup2", "connect", name]))
                self.assertNotIn("elf.exec.bind_shell", fired(SH, ["bind", "listen", "accept", "dup2", name]))

    def test_own_helper_names_do_not_count(self):
        """systemd-executor: exec_context_done and friends start with "exec" but start no program."""
        ids = fired(SH, ["socket", "connect", "dup2", "bind", "listen", "accept"] + HELPERS)
        self.assertEqual(ids & {"elf.exec.reverse_shell", "elf.exec.bind_shell", "elf.exec.compact_remote_shell"},
                         set())

    def test_spawn_helper_names_do_not_count(self):
        ids = fired(SH, ["dup2", "connect", "posix_spawn_file_actions_init", "posix_spawn_file_actions_adddup2"])
        self.assertNotIn("elf.exec.reverse_shell", ids)


class S2BindNeedsShellTests(unittest.TestCase):
    BIND = ["socket", "bind", "listen", "accept", "dup2", "execl"]

    def test_fires_with_a_shell_path(self):
        for path in (b"/bin/sh", b"/bin/bash", b"/bin/zsh", b"/bin/dash"):
            with self.subTest(path=path):
                self.assertIn("elf.exec.bind_shell", fired(b"\x00" + path + b"\x00", self.BIND))

    def test_accept4_still_counts(self):
        self.assertIn("elf.exec.bind_shell", fired(SH, ["bind", "listen", "accept4", "dup2", "execve"]))

    def test_no_shell_path_no_bind_shell(self):
        """The 0.3.0 known-positive (imports only) no longer fires: 21 Ubuntu bind hits had no shell path."""
        self.assertNotIn("elf.exec.bind_shell", fired(b"", self.BIND))
        self.assertNotIn("elf.exec.bind_shell", fired(b"/usr/bin/env python", self.BIND))


class S3CompactShellTests(unittest.TestCase):
    REV = ["socket", "connect", "dup2", "execve"]
    BIND = ["socket", "bind", "listen", "accept", "dup2", "execl"]

    def test_small_reverse_and_bind_shells(self):
        self.assertIn("elf.exec.compact_remote_shell", fired(SH, self.REV))
        self.assertIn("elf.exec.compact_remote_shell", fired(SH, self.BIND))

    def test_limit_is_40_imports(self):
        self.assertIn("elf.exec.compact_remote_shell", fired(SH, self.REV, count=40))
        self.assertNotIn("elf.exec.compact_remote_shell", fired(SH, self.REV, count=41))
        self.assertNotIn("elf.exec.compact_remote_shell", fired(SH, self.REV, count=0))

    def test_big_program_keeps_the_shell_rule_but_not_compact(self):
        ids = fired(SH, self.REV, count=60)
        self.assertIn("elf.exec.reverse_shell", ids)
        self.assertNotIn("elf.exec.compact_remote_shell", ids)

    def test_needs_the_whole_combination(self):
        self.assertNotIn("elf.exec.compact_remote_shell", fired(b"", self.REV))                   # no shell path
        self.assertNotIn("elf.exec.compact_remote_shell", fired(SH, ["socket", "connect", "execve"]))   # no dup2
        self.assertNotIn("elf.exec.compact_remote_shell", fired(SH, ["dup2", "connect"] + HELPERS))      # S1
        self.assertNotIn("elf.exec.compact_remote_shell", fired(SH, ["bind", "listen", "dup2", "execl"]))  # no accept

    def test_not_for_windows_files(self):
        self.assertNotIn("elf.exec.compact_remote_shell", fired(SH, self.REV, scope="pe"))

    def level(self, ids):
        caps = [{"id": i, "severity": META[i]["severity"], "alone_is_enough": META[i]["alone_is_enough"]}
                for i in ids]
        return summary.attention_with_reason({"anomalies": []}, caps)

    def test_attention(self):
        self.assertEqual(self.level(fired(SH, self.REV))[0], "high")                         # compact: alone
        lvl, why = self.level(fired(SH, self.REV, count=60))
        self.assertEqual(lvl, "medium")
        self.assertIn("one kind of high-severity ability (exec)", why)
        both = fired(SH, self.REV + ["bind", "listen", "accept"], count=60)
        self.assertTrue({"elf.exec.reverse_shell", "elf.exec.bind_shell"} <= both)
        self.assertEqual(self.level(both)[0], "medium")       # two shell rules are one kind (exec)

    def test_big_shell_with_a_hiding_sign_is_still_high(self):
        caps = [{"id": "elf.exec.reverse_shell", "severity": "high", "alone_is_enough": False}]
        lvl, _ = summary.attention_with_reason(
            {"anomalies": [{"id": "writable_executable_section", "severity": "medium"}]}, caps)
        self.assertEqual(lvl, "high")


class L1aPreloadMentionTests(unittest.TestCase):
    def test_mention_fires_as_medium(self):
        self.assertIn("elf.persist.ld_preload", fired(b"/etc/ld.so.preload"))
        self.assertEqual(META["elf.persist.ld_preload"]["severity"], "medium")

    def test_not_alone_is_enough(self):
        self.assertFalse(META["elf.persist.ld_preload"]["alone_is_enough"])


if __name__ == "__main__":
    if "--write-golden" in sys.argv:
        GOLDEN.parent.mkdir(exist_ok=True)
        GOLDEN.write_text(json.dumps(results(FROZEN_030, "frozen-0.3.0"), indent=0, sort_keys=True) + "\n",
                          encoding="utf-8", newline="\n")
        print("written", GOLDEN, GOLDEN.stat().st_size, "bytes")
    else:
        unittest.main()
