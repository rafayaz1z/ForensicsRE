"""G6 checkpoint 6c Group 2: rule pack 0.2.0 (P2, P6 Windows part, LSASS split) and the P5 calibration.

Every changed or new rule has a MUST-FIRE and a MUST-NOT-FIRE case. The must-not-fire cases include the
examples that fired under 0.1.0 and stop on purpose in 0.2.0, so the narrowing stays visible.
Samples are facts and short byte strings in memory: nothing is written to disk and nothing is run.
"""
import json
import unittest
from pathlib import Path

from builders import build_pe
from forensicsre.engines.binary import capabilities, pe, strings, summary
from forensicsre.engines.rules import compile_rules, load_rule_packs
from forensicsre.engines.rules.engine import RuleError

PROJECT = Path(__file__).resolve().parent.parent
RULES = load_rule_packs(PROJECT, only=["capabilities-core"])
SEV = {r.meta["id"]: r.meta["severity"] for r in RULES.rules}

# Rule pack 0.4.0 (G6 6e-3, S3, owner decision 2026-12-12): the two broad shell rules lost "alone is enough";
# the new elf.exec.compact_remote_shell (shell combination with at most 40 imports) has it.
# Rule pack 0.5.0 (G6 6e-5, L1b, owner decision 2026-12-12): elf.evasion.preload_rootkit (hooks + preload path).
ALONE_IS_ENOUGH = {"win.impact.ransomware_pattern", "any.impact.delete_backups", "any.impact.cryptominer",
                   "elf.exec.compact_remote_shell", "win.credentials.lsass_dump", "elf.evasion.preload_rootkit"}


def fired(scope, data=b"", features=None):
    return {m["id"] for m in RULES.match(data, features=features or {}, scope=scope)["matches"]}


# rule id: (expected severity, [must-fire cases], [must-not-fire cases]); a case is (scope, data, features).
CHANGED = {
    "win.collect.keylogger": ("medium", [
        ("pe", b"", {"import": ["SetWindowsHookExW", "GetAsyncKeyState", "MapVirtualKeyW"]}),
        ("pe", b"", {"import": ["SetWindowsHookExA", "GetKeyboardState", "ToUnicodeEx"]}),
        ("pe", b"", {"import": ["GetAsyncKeyState", "GetForegroundWindow", "GetWindowTextW"]}),
    ], [
        ("pe", b"", {"import": ["SetWindowsHookExW", "GetKeyState", "MapVirtualKeyW"]}),   # GetKeyState dropped
        ("pe", b"", {"import": ["SetWindowsHookExW", "GetAsyncKeyState"]}),                # 0.1.0 example
    ]),
    "win.persist.service": ("medium", [
        ("pe", b"sc create updater binPath= C:\\x.exe", {}),
        ("pe", "SC CREATE x".encode("utf-16-le"), {}),
    ], [
        ("pe", b"", {"import": ["CreateServiceW"]}),                                       # now the low rule
    ]),
    "win.persist.service_api": ("low", [
        ("pe", b"", {"import": ["CreateServiceW"]}),
    ], [
        ("pe", b"", {"import": ["OpenServiceW", "StartServiceW"]}),
    ]),
    "win.privilege.debug": ("low", [
        ("pe", b"SeDebugPrivilege", {"import": ["AdjustTokenPrivileges"]}),
    ], [
        ("pe", b"SeDebugPrivilege", {"import": []}),
    ]),
    "win.exec.powershell": ("medium", [
        ("pe", b"powershell -ExecutionPolicy Bypass -File a.ps1", {}),
        ("pe", "powershell.exe -EncodedCommand SQBFAFgA".encode("utf-16-le"), {}),
    ], [
        ("pe", b"powershell.exe Get-Date", {"import": ["CreateProcessW"]}),              # now the info rule
        ("pe", b"-EncodedCommand without the program name", {}),
    ]),
    "win.exec.powershell_mention": ("info", [
        ("pe", b"powershell.exe Get-Date", {"import": ["CreateProcessW"]}),
    ], [
        ("pe", b"powershell.exe Get-Date", {"import": []}),
        ("pe", b"powershell -nop -w hidden", {"import": ["CreateProcessW"]}),             # the medium rule instead
    ]),
    "win.credentials.lsass_dump": ("high", [
        ("pe", b"lsass.exe", {"import": ["MiniDumpWriteDump"]}),
        ("pe", b"rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\t\\lsass.dmp full", {}),
    ], [
        ("pe", b"lsass MiniDumpWriteDump comsvcs.dll", {"import": []}),                  # KernelBase-like
        ("pe", b"comsvcs.dll MiniDump rundll32", {}),                                    # no lsass
        ("pe", b"", {"import": ["MiniDumpWriteDump"]}),                                  # no lsass
    ]),
    "win.credentials.dump_names_mention": ("medium", [
        ("pe", b"lsass MiniDumpWriteDump comsvcs.dll", {"import": []}),
        ("pe", b"lsass.exe and comsvcs.dll", {"import": ["GetProcAddress"]}),
    ], [
        ("pe", b"lsass.exe", {"import": ["MiniDumpWriteDump"]}),                         # the high rule instead
        ("pe", b"rundll32 comsvcs.dll MiniDump lsass", {}),                              # the high rule instead
        ("pe", b"MiniDumpWriteDump comsvcs.dll", {}),                                    # no lsass
    ]),
    "win.evasion.packed": ("medium", [
        ("pe", b"", {"anomaly": ["packer_section_name"], "import_count": 50, "max_section_entropy": 5.0,
                     "max_code_section_entropy": 5.0}),
        ("pe", b"", {"anomaly": [], "import_count": 0, "max_section_entropy": 7.8, "max_code_section_entropy": 7.6}),
        ("pe", b"", {"anomaly": [], "import_count": 3, "max_section_entropy": 7.8, "max_code_section_entropy": 5.0}),
    ], [
        # resource-only DLL: no imports, the only high entropy is in a non-executable section (.rsrc)
        ("pe", b"", {"anomaly": [], "import_count": 0, "max_section_entropy": 7.9, "max_code_section_entropy": 0.0}),
        ("pe", b"", {"anomaly": [], "import_count": 40, "max_section_entropy": 7.9, "max_code_section_entropy": 7.5}),
    ]),
    "win.evasion.disable_defender": ("medium", [
        ("pe", b"Set-MpPreference -DisableRealtimeMonitoring $true", {}),
    ], [
        ("pe", b"Microsoft Defender Antivirus status", {}),
    ]),
    "win.evasion.clear_event_logs": ("high", [
        ("pe", b"wevtutil cl Security", {}),
        ("pe", "Clear-EventLog -LogName System".encode("utf-16-le"), {}),
    ], [
        ("pe", b"", {"import": ["ClearEventLogW"]}),                                       # now the medium rule
        ("pe", b"wevtutil qe Security", {}),
    ]),
    "win.evasion.clear_event_logs_api": ("medium", [
        ("pe", b"", {"import": ["ClearEventLogW"]}),
    ], [
        ("pe", b"", {"import": ["OpenEventLogW", "ReadEventLogW"]}),
    ]),
    "win.privilege.uac_bypass": ("high", [
        ("pe", b"Software\\Classes\\ms-settings\\shell\\open\\command", {}),
        ("pe", "HKCU\\SOFTWARE\\CLASSES\\mscfile\\shell\\open\\command".encode("utf-16-le"), {}),
    ], [
        ("pe", b"MSCFile\\shell\\Open\\command", {}),                                      # mmc.exe's own association
    ]),
    "win.net.sockets": ("info", [
        ("pe", b"", {"library": ["ws2_32.dll", "ws2_32"]}),
        ("pe", b"", {"library": ["wsock32.dll", "wsock32"]}),
        ("pe", b"", {"library": [], "import": ["GetAddrInfoW", "WSAConnectByNameW"]}),
    ], [
        ("pe", b"", {"library": ["kernel32.dll", "kernel32"], "import": ["getaddrinfo"]}),  # only one function
        ("elf", b"", {"library": ["ws2_32"], "import": ["socket", "connect"]}),            # Windows rule only
    ]),
    "any.net.sockets": ("info", [
        ("elf", b"", {"import": ["socket", "connect"]}),                                    # Linux unchanged
    ], [
        ("pe", b"", {"import": ["socket", "connect"]}),                                     # 0.1.0 example (PE)
    ]),
}


class ChangedRuleTests(unittest.TestCase):
    def test_severities(self):
        for rid, (sev, _yes, _no) in CHANGED.items():
            with self.subTest(rule=rid):
                self.assertEqual(SEV[rid], sev)

    def test_must_fire(self):
        for rid, (_sev, yes, _no) in CHANGED.items():
            self.assertTrue(yes, f"{rid} has no must-fire case")
            for i, (scope, data, feats) in enumerate(yes):
                with self.subTest(rule=rid, case=i):
                    self.assertIn(rid, fired(scope, data, feats))

    def test_must_not_fire(self):
        for rid, (_sev, _yes, no) in CHANGED.items():
            self.assertTrue(no, f"{rid} has no must-not-fire case")
            for i, (scope, data, feats) in enumerate(no):
                with self.subTest(rule=rid, case=i):
                    self.assertNotIn(rid, fired(scope, data, feats))

    def test_lsass_rules_never_both_fire(self):
        cases = [c for rid in ("win.credentials.lsass_dump", "win.credentials.dump_names_mention")
                 for part in CHANGED[rid][1:] for c in part]
        for scope, data, feats in cases:
            ids = fired(scope, data, feats)
            self.assertFalse({"win.credentials.lsass_dump", "win.credentials.dump_names_mention"} <= ids, data)

    def test_pack_version(self):
        """The live pack moved on to 0.3.0 (G6 6d-2) and 0.4.0 (G6 6e-3); 0.2.0 is kept frozen in the lab. The
        cases above still describe the live pack: 0.3.0 and 0.4.0 changed only the rules in
        tests/test_g6_rules_0_3_0.py and tests/test_g6_rules_0_4_0.py."""
        frozen = json.loads((PROJECT / "lab" / "rule_packs_0.2.0" / "capabilities-core" / "pack.json")
                            .read_text(encoding="utf-8"))
        self.assertEqual(frozen["version"], "0.2.0")
        self.assertEqual(RULES.sources[0]["version"], "0.8.0")  # 0.5.0 since G6 6e-5, 0.6.0 since G23


class AloneIsEnoughFieldTests(unittest.TestCase):
    def test_exactly_the_agreed_rules(self):
        marked = {r.meta["id"] for r in RULES.rules if r.meta["alone_is_enough"]}
        self.assertEqual(marked, ALONE_IS_ENOUGH)

    def test_refused_on_non_high_rule(self):
        with self.assertRaises(RuleError):
            compile_rules([{"id": "x", "title": "t", "severity": "medium", "alone_is_enough": True,
                            "condition": "true"}])

    def test_refused_if_not_boolean(self):
        with self.assertRaises(RuleError):
            compile_rules([{"id": "x", "title": "t", "severity": "high", "alone_is_enough": "yes",
                            "condition": "true"}])


def cap(rid, sev="high", alone=False):
    return {"id": rid, "severity": sev, "alone_is_enough": alone}


class AttentionCalibrationTests(unittest.TestCase):
    """P5: the cases listed in docs/FALSE_ALARMS_windows-2026-12-10.md, section P5."""

    def level(self, caps, anomalies=()):
        return summary.attention_with_reason({"anomalies": [{"id": a, "severity": "medium"} for a in anomalies]},
                                             caps)

    def test_one_high_ability_alone_is_medium(self):
        lvl, why = self.level([cap("win.inject.remote_thread")])
        self.assertEqual(lvl, "medium")
        self.assertIn("one kind of high-severity ability (inject)", why)
        self.assertIn("keeps severity high", why)

    def test_three_rules_of_one_kind_is_medium(self):          # the kernel32.dll case
        self.assertEqual(self.level([cap("win.inject.remote_thread"), cap("win.inject.apc"),
                                     cap("win.inject.hollowing")])[0], "medium")

    def test_two_kinds_is_high(self):
        self.assertEqual(self.level([cap("win.inject.remote_thread"), cap("win.evasion.clear_event_logs")])[0],
                         "high")

    def test_corroborating_anomaly_is_high(self):
        for a in summary.CORROBORATING_ANOMALIES:
            with self.subTest(anomaly=a):
                self.assertEqual(self.level([cap("win.inject.remote_thread")], [a])[0], "high")

    def test_corroborating_rule_is_high(self):
        for r in summary.CORROBORATING_RULES:
            with self.subTest(rule=r):
                self.assertEqual(self.level([cap("win.inject.remote_thread"), cap(r, "medium")])[0], "high")

    def test_other_medium_anomaly_does_not_corroborate(self):
        self.assertEqual(self.level([cap("win.inject.remote_thread")], ["timestamp_future"])[0], "medium")

    def test_critical_is_high(self):
        self.assertEqual(self.level([cap("x.custom.thing", "critical")])[0], "high")

    def test_alone_is_enough_is_high(self):
        lvl, why = self.level([cap("win.credentials.lsass_dump", alone=True)])
        self.assertEqual(lvl, "high")
        self.assertIn("win.credentials.lsass_dump", why)

    def test_medium_low_none_unchanged(self):
        self.assertEqual(self.level([cap("a.b.c", "medium")])[0], "medium")
        self.assertEqual(self.level([], ["timestamp_future"])[0], "medium")
        self.assertEqual(self.level([cap("a.b.c", "low")])[0], "low")
        self.assertEqual(self.level([cap("a.b.c", "info")])[0], "none found")
        self.assertEqual(self.level([])[0], "none found")

    def test_names_mention_never_raises_high(self):
        lvl, _ = self.level([cap("win.credentials.dump_names_mention", "medium")])
        self.assertEqual(lvl, "medium")

    def test_kind(self):
        self.assertEqual(summary.ability_kind("win.inject.apc"), "inject")
        self.assertEqual(summary.ability_kind("any.impact.delete_backups"), "impact")

    def test_summary_text_says_why(self):
        # Nine imports: fewer would add the tiny_import_table sign, which (correctly) corroborates to HIGH.
        data = build_pe(imports=[("KERNEL32.dll", ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                                                   "OpenProcess", "CreateFileW", "ReadFile", "WriteFile",
                                                   "CloseHandle", "GetLastError"])])
        parsed = pe.parse(data)
        self.assertNotIn("tiny_import_table", {a["id"] for a in parsed["anomalies"]})
        found = strings.extract(data)
        caps = capabilities.analyze(data, parsed, found, ruleset=RULES)
        summ = summary.summarize(parsed, found, caps)
        self.assertEqual(summ["attention"], "medium")
        text = summary.render_text(summ)
        self.assertIn("Why this level: one kind of high-severity ability (inject)", text)
        inject = next(c for c in caps["capabilities"] if c["id"] == "win.inject.remote_thread")
        self.assertEqual(inject["severity"], "high")          # the finding keeps its severity


if __name__ == "__main__":
    unittest.main()
