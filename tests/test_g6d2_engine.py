"""G6 checkpoint 6d-2, engine part: the `fullword` text option, the `required` text window search for
regexes, and `wide` for simple regexes (docs/RULE_FORMAT.md).

1. Golden test: every rule of the frozen packs 0.1.0 and 0.2.0 (lab/rule_packs_*) must give exactly the
   match results recorded in tests/data/golden_rules_6d2.json, which was written with the engine as it was
   BEFORE 6d-2 (commit c2eb6d5). This proves the new options change nothing for existing rules.
   Re-write the file only with the pre-6d-2 engine:  py -3.14 tests\\test_g6d2_engine.py --write-golden
2. Each fast path (whole-word find, window search) must give the same results as the plain regex search
   (fast=False), on planted, random, cut and empty data, and at the 1,000-offset cap.
Everything happens in memory except one temporary rule pack folder (deleted at the end).
"""
import json
import random
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT))

from forensicsre.engines.rules import compile_rules, load_rule_packs  # noqa: E402
from forensicsre.engines.rules.engine import MAX_OFFSETS, RuleError, load_rule_file  # noqa: E402

GOLDEN = Path(__file__).resolve().parent / "data" / "golden_rules_6d2.json"
FROZEN = {v: PROJECT / "lab" / f"rule_packs_{v}" / "capabilities-core" for v in ("0.1.0", "0.2.0")}
ONION = r"(?<![a-z2-7])(?:[a-z2-7]{56}|[a-z2-7]{16})\.onion"
ONION_SPEC = {"regex": ONION, "nocase": True, "wide": True, "required": ".onion"}
V3 = "pzhdfe7jraknpj2qgu5aw6p3oiuthrx3p6ijhrxydbelt7svbdmbsqyd"   # 56 characters of [a-z2-7]
V2 = "expyuzz4wqqyqhjn"                                            # 16 characters


# --- golden data: fixed bytes built from each frozen pack's own strings -------------------------

FEATURE_SETS = {
    "rich": {"import": ["CryptEncrypt", "CryptGenKey", "FindFirstFileW", "FindNextFileW", "VirtualAllocEx",
                        "WriteProcessMemory", "CreateRemoteThread", "OpenProcess", "RegSetValueExW",
                        "CreateServiceW", "MiniDumpWriteDump", "SetWindowsHookExW", "GetAsyncKeyState",
                        "MapVirtualKeyW", "URLDownloadToFileW", "socket", "connect", "dup2", "execve",
                        "IsDebuggerPresent", "AdjustTokenPrivileges", "ClearEventLogW", "GetProcAddress",
                        "LoadLibraryW", "bind", "listen", "accept", "QueueUserAPC", "NtUnmapViewOfSection",
                        "SetThreadContext", "InternetOpenW", "CheckRemoteDebuggerPresent", "BitBlt",
                        "GetDesktopWindow", "GetDIBits", "OpenClipboard", "GetClipboardData",
                        "CreateToolhelp32Snapshot", "Process32FirstW"],
             "library": ["kernel32.dll", "kernel32", "ws2_32.dll", "ws2_32", "libc.so.6"],
             "anomaly": ["packer_section_name", "writable_executable_section", "packer_upx"],
             "import_count": 3, "max_section_entropy": 7.8, "max_code_section_entropy": 7.6, "section_wx": 1,
             "base64_blobs": 6, "stripped": 1, "static": 0, "is_dll": 0, "is_dotnet": 0, "signed": 0,
             "overlay_size": 4096, "file_entropy": 7.1, "urls": 2, "ips": 1},
    "exec": {"import": ["CreateProcessW", "ShellExecuteW", "GetProcAddress", "LoadLibraryW"], "import_count": 40,
             "library": ["kernel32.dll", "kernel32"], "anomaly": []},
    "none": {},
}


def _text_forms(spec):
    value = spec["text"]
    forms = []
    if spec.get("ascii", True):
        forms.append(value.encode("utf-8"))
    if spec.get("wide"):
        forms.append(value.encode("utf-16-le"))
    return forms


def golden_data(raw_rules, seed, size=1 << 17):
    """Random bytes with every text clue of the pack planted: as written, case-changed, glued between
    letters, between separators, and at both ends; plus regex samples. Deterministic for a seed."""
    rnd = random.Random(seed)
    data = bytearray(rnd.randbytes(size))
    pieces = [b"/bin/sh -i", b"/bin/bash", b"chmod +x /tmp/a", b"chmod 755 x", (V2 + ".onion").encode(),
              ("x" + V3 + ".onion").encode(), V3.upper().encode() + b".ONION", (V3 + ".onion").encode("utf-16-le"),
              b"Not resolving .onion address (RFC 7686)", b"sxMRIgg", b"xmrig.exe", b"XMRig/6.2", b"xmrig-cuda"]
    for rule in raw_rules:
        for spec in rule.get("strings", {}).values():
            if "text" not in spec:
                continue
            for form in _text_forms(spec):
                pieces += [form, form.swapcase() if spec.get("nocase") else form, b"a" + form + b"z",
                           b"_" + form + b".", b"9" + form + b"-", form + form]
    for piece in pieces:
        at = rnd.randrange(0, len(data) - len(piece))
        data[at:at + len(piece)] = piece
    return bytes(data[:7] + b"vssadmin") + bytes(data[15:]) + b"stratum+tcp://"   # clues at both ends


def frozen_rules(version):
    raw = []
    for f in sorted((FROZEN[version] / "rules").glob("*.json")):
        raw += load_rule_file(f)
    return raw


def golden_results():
    out = {}
    for version in FROZEN:
        raw = frozen_rules(version)
        rs = compile_rules(raw, origin=f"frozen-{version}")
        for seed in (1, 2):
            data = golden_data(raw, seed)
            for fname, feats in FEATURE_SETS.items():
                for scope in ("pe", "elf", "file"):
                    res = rs.match(data, features=feats, scope=scope, time_limit=600)
                    out[f"{version}/seed{seed}/{fname}/{scope}"] = {
                        "matches": [{k: m[k] for k in ("id", "matched_strings", "matched_features")}
                                    for m in res["matches"]],
                        "truncated": res["truncated"], "rules_run": res["rules_run"]}
    return json.loads(json.dumps(out))


class GoldenTests(unittest.TestCase):
    """Existing rules: identical results to the engine before 6d-2."""

    @classmethod
    def setUpClass(cls):
        cls.golden = json.loads(GOLDEN.read_text(encoding="utf-8"))

    def test_frozen_packs_give_the_recorded_results(self):
        now = golden_results()
        self.assertEqual(sorted(now), sorted(self.golden))
        for key in self.golden:
            with self.subTest(case=key):
                self.assertEqual(now[key], self.golden[key])

    def test_golden_file_is_not_trivial(self):
        fired = {m["id"] for case in self.golden.values() for m in case["matches"]}
        self.assertGreaterEqual(len(fired), 40, "the golden data should make most rules fire")


# --- helpers for the equivalence tests ------------------------------------------------------------

def one_rule(spec):
    return compile_rules([{"id": "t", "title": "t", "condition": "$a", "strings": {"$a": spec}}])


def scans(rs, view):
    key = next(iter(rs.patterns))
    return rs.scan(key, view, view.lower(), fast=True), rs.scan(key, view, fast=False)


class FullwordTests(unittest.TestCase):
    XMRIG = {"text": "xmrig", "nocase": True, "fullword": True, "wide": True}

    def offsets(self, spec, data):
        fast, slow = scans(one_rule(spec), data)
        self.assertEqual(fast, slow, data)
        return fast[0]

    def test_option_is_checked(self):
        for bad in ({"hex": "41 42", "fullword": True}, {"regex": "ab", "fullword": True},
                    {"text": "ab", "fullword": "yes"}):
            with self.subTest(spec=bad), self.assertRaises(RuleError):
                one_rule(bad)

    def test_owner_examples(self):
        for data, want in ((b"xmrig.exe", [0]), (b"XMRig/6.2", [0]), (b"xmrig-cuda", [0]), (b"sxMRIgg", []),
                           (b"xmrig_cuda", [0]), (b" xmrig ", [1]), (b"(xmrig)", [1]), (b"xmrigs", []),
                           (b"2xmrig", []), (b"xmrig2", []), (b"libxmrig", []), (b"xmrig", [0]),
                           (b"\xe9xmrig\xe9", [1])):                        # non-ASCII bytes are boundaries
            with self.subTest(data=data):
                self.assertEqual(self.offsets(self.XMRIG, data), want)

    def test_wide_form(self):
        for text, want in (("run xmrig.exe", [8]), ("XMRig/6.2", [0]), ("sxmrigg", []), ("axmrig", []),
                           ("xmrig9", []), ("_xmrig_", [2])):
            with self.subTest(text=text):
                self.assertEqual(self.offsets(self.XMRIG, text.encode("utf-16-le")), want)

    def test_case_and_ascii_options(self):
        self.assertEqual(self.offsets({"text": "xmrig", "fullword": True}, b"XMRIG xmrig"), [6])
        self.assertEqual(self.offsets({"text": "ab", "fullword": True, "wide": True, "ascii": False},
                                      b"ab " + "ab".encode("utf-16-le")), [3])

    def test_same_as_regex_on_planted_data(self):
        specs = [self.XMRIG, {"text": "ab", "fullword": True}, {"text": "--donate-level", "fullword": True},
                 {"text": "a.b", "nocase": True, "fullword": True, "wide": True},
                 {"text": "zz", "fullword": True, "wide": True, "ascii": False}]
        for seed in (1, 2, 3):
            rnd = random.Random(seed)
            data = bytearray(rnd.randbytes(1 << 16))
            for spec in specs:
                for form in _text_forms(spec):
                    for left, right in ((b"", b""), (b"a", b""), (b"", b"9"), (b"_", b"."), (b"a\x00", b"z\x00"),
                                        (b" \x00", b"\x00\x00")):
                        piece = left + (form.swapcase() if spec.get("nocase") else form) + right
                        at = rnd.randrange(0, len(data) - len(piece))
                        data[at:at + len(piece)] = piece
            for spec in specs:
                with self.subTest(seed=seed, spec=spec):
                    for cut in (len(data), 0, 1, 5, rnd.randrange(len(data))):
                        fast, slow = scans(one_rule(spec), bytes(data[:cut]))
                        self.assertEqual(fast, slow)

    def test_same_as_regex_at_the_cap(self):
        view = (b"ab." + "AB ".encode("utf-16-le") + b"xab ") * (MAX_OFFSETS + 50)
        fast, slow = scans(one_rule({"text": "ab", "nocase": True, "fullword": True, "wide": True}), view)
        self.assertEqual(fast, slow)
        self.assertEqual(len(fast[0]), MAX_OFFSETS)


class RequiredWindowTests(unittest.TestCase):
    def test_option_is_checked(self):
        bad = [
            {"text": "abc", "required": "b"},                                   # only for regex
            {"regex": "ab", "required": ""},
            {"regex": "(?:abc|\\.onion)", "required": ".onion"},                # not in every match
            {"regex": "[a-z]{16}(?:\\.onion)?", "required": ".onion"},          # optional
            {"regex": "[a-z]+\\.onion", "required": ".onion"},                  # no length limit
            {"regex": "[a-z]{16}\\.onion(?!x)", "required": ".onion"},          # looks ahead
            {"regex": "[a-z]{16}\\.onion$", "required": ".onion"},              # end anchor
            {"regex": "[a-z]{16}\\.onion\\b", "required": ".onion"},
            {"regex": "[a-z]{16}\\.ONION", "required": ".onion"},               # case differs, no nocase
        ]
        for spec in bad:
            with self.subTest(spec=spec), self.assertRaises(RuleError):
                one_rule(spec)
        one_rule({"regex": "[a-z]{16}\\.ONION", "required": ".onion", "nocase": True})   # nocase: fine

    def test_wide_regex_is_checked(self):
        for spec in ({"regex": "\\d{3}x", "wide": True}, {"regex": "a\\b", "wide": True},
                     {"regex": "(?i:a)b", "wide": True}):
            with self.subTest(spec=spec), self.assertRaises(RuleError):
                one_rule(spec)

    def test_wide_regex_finds_utf16(self):
        rs = one_rule({"regex": "ab[0-9]{2}", "wide": True})
        fast, slow = scans(rs, b"ab12 " + "ab34".encode("utf-16-le") + b" a\x00b\x00x\x00")
        self.assertEqual(fast, slow)
        self.assertEqual(fast[0], [0, 5])
        self.assertEqual(scans(one_rule({"regex": "ab[0-9]{2}", "wide": True, "ascii": False}),
                               b"ab12 " + "ab34".encode("utf-16-le"))[0][0], [5])

    def test_onion_examples(self):
        rs = one_rule(ONION_SPEC)
        cases = [
            (f"see http://{V2}.onion/pay".encode(), [11]),
            (f"{V3}.onion".encode(), [0]),
            (f"x{V3}.onion".encode(), []),                          # 57 letters: not an address
            (f"/{V3.upper()}.ONION".encode(), [1]),
            (f"go to {V3}.onion".encode("utf-16-le"), [12]),
            (b"Not resolving .onion address (RFC 7686)", []),
            (b"Servernetdnsdomaingophertelnetreturn.onion", []),
            ((V2 + ".onion " + V2 + ".onion").encode(), [0, 23]),
            ((V2 + ".onion" + V2 + ".onion").encode(), [0]),        # the second one is glued to "onion"
        ]
        for data, want in cases:
            with self.subTest(data=data[:40]):
                fast, slow = scans(rs, data)
                self.assertEqual(fast, slow)
                self.assertEqual(fast[0], want)

    def test_same_as_regex_on_planted_data(self):
        rs = one_rule(ONION_SPEC)
        for seed in (1, 2, 3, 4):
            rnd = random.Random(seed)
            data = bytearray(rnd.choice([rnd.randbytes(1 << 16), bytes(rnd.choice(b"abcxyz234567.") for _ in
                                                                         range(1 << 15))]))
            for _ in range(60):
                addr = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(rnd.choice(
                    (15, 16, 17, 55, 56, 57, 80))))
                text = rnd.choice(["", "/", "x", "."]) + rnd.choice([addr, addr.upper()]) + rnd.choice(
                    [".onion", ".ONION", ".oNiOn", ".onio", "onion"]) + rnd.choice(["", "/p", "x"])
                piece = text.encode("utf-16-le") if rnd.random() < 0.4 else text.encode()
                at = rnd.randrange(0, len(data) - len(piece))
                data[at:at + len(piece)] = piece
            data = bytes(data)
            for cut in (len(data), 0, 3, 70, rnd.randrange(len(data)), len(data) - 3):
                with self.subTest(seed=seed, cut=cut):
                    fast, slow = scans(rs, data[:cut])
                    self.assertEqual(fast, slow)

    def test_same_as_regex_at_the_cap(self):
        rs = one_rule(ONION_SPEC)
        view = (f"/{V2}.onion " + f"/{V3}.onion ").encode() * 600 + (f"/{V2}.onion").encode("utf-16-le") * 10
        fast, slow = scans(rs, view)
        self.assertEqual(fast, slow)
        self.assertEqual(len(fast[0]), MAX_OFFSETS)

    def test_window_search_is_faster_on_the_same_machine(self):
        """Relative speed, best of 3 each on the same random 1 MiB; the lab measures the real numbers."""
        rs = one_rule(ONION_SPEC)
        key = next(iter(rs.patterns))
        view = random.Random(5).randbytes(1 << 20) + f"{V3}.onion".encode()
        lowered = view.lower()
        slow_t, fast_t = [], []
        for _ in range(3):
            start = time.perf_counter()
            slow = rs.scan(key, view, fast=False)
            slow_t.append(time.perf_counter() - start)
            start = time.perf_counter()
            fast = rs.scan(key, view, lowered, fast=True)
            fast_t.append(time.perf_counter() - start)
        self.assertEqual(fast, slow)
        self.assertLess(min(fast_t) * 1.5, min(slow_t), f"window {min(fast_t):.3f} s, regex {min(slow_t):.3f} s")


class PackLoadingTests(unittest.TestCase):
    def test_load_rule_packs_keeps_the_fast_plans(self):
        """Group 1 lesson: the fast-search tables must travel with the patterns through load_rule_packs."""
        with tempfile.TemporaryDirectory() as tmp:
            pack = Path(tmp) / "packs" / "rule_packs" / "t"
            (pack / "rules").mkdir(parents=True)
            (pack / "pack.json").write_text(json.dumps({"id": "t", "type": "rule", "name": "t", "version": "1.0.0",
                                                        "description": "t"}), encoding="utf-8")
            (pack / "rules" / "r.json").write_text(json.dumps({"format": "forensicsre-rules/1", "rules": [
                {"id": "w", "title": "t", "condition": "$a", "strings": {"$a": {"text": "xmrig", "fullword": True}}},
                {"id": "o", "title": "t", "condition": "$a", "strings": {"$a": ONION_SPEC}}]}), encoding="utf-8")
            rs = load_rule_packs(tmp)
            self.assertEqual(rs.warnings, [])
            self.assertEqual(len(rs.fullword), 1)
            self.assertEqual(len(rs.windows), 1)
            res = rs.match(b"sxmrigg xmrig " + f"{V3}.onion".encode("utf-16-le"), scope="file")
            self.assertEqual({m["id"] for m in res["matches"]}, {"w", "o"})


if __name__ == "__main__":
    if "--write-golden" in sys.argv:
        GOLDEN.parent.mkdir(exist_ok=True)
        GOLDEN.write_text(json.dumps(golden_results(), indent=0, sort_keys=True) + "\n", encoding="utf-8",
                          newline="\n")
        print("written", GOLDEN, GOLDEN.stat().st_size, "bytes")
    else:
        unittest.main()
