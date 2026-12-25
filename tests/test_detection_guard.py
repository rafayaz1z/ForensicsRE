"""Detection guard (G6, checkpoint 6c): proves that tuning against false alarms does not weaken detection.

Every sample is a small HAND-BUILT byte string shaped like a program. Nothing here is real malware,
nothing is written to disk and nothing is ever run. Each sample says:

  must_fire  rules that must still fire, before and after every tuning step (never remove one to pass);
  today      the attention level with the calibration of rule pack 0.1.0 (any high ability -> HIGH).

LEVEL_CHANGES lists every level change the P5 calibration is predicted to cause, one line per sample:
(sample, level today, level after P5, status). Status EXPECTED means the owner accepted the change.
Status UNEXPECTED means it is NOT accepted: the sample must keep today's level, so if P5 lowers it the
test fails and names it. A sample not in the list must keep today's level. Moving a line from
UNEXPECTED to EXPECTED is an owner decision, made in its own commit, never to make a test pass.

CALIBRATION_APPLIED says whether P5 is in the product. It is switched to True in the same commit that
applies P5, and not before.

Run as a script to print the table:
    py -3.14 tests\\test_detection_guard.py --table
"""
import sys
import unittest
from pathlib import Path
from unittest import mock

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT))           # so "--table" also works when run directly

import random  # noqa: E402

from builders import build_elf, build_pe, signature_blob  # noqa: E402
from forensicsre.engines.binary import capabilities, elf, pe, strings, summary  # noqa: E402
from forensicsre.engines.rules import load_rule_packs  # noqa: E402

RULES = load_rule_packs(PROJECT)

CALIBRATION_APPLIED = True      # P5 applied with rule pack 0.2.0 (2026-12-11, G6 6c Group 2)

CODE = {"name": ".text", "data": b"\xc3" * 64, "chars": 0x60000020}          # read + execute
BASIC = ["CreateFileW", "ReadFile", "WriteFile", "CloseHandle", "GetLastError"]
INJECT = ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "OpenProcess"]


def _data(*texts, wide=False):
    blob = b"\x00".join(t.encode("utf-16-le") if wide else t.encode("ascii") for t in texts) + b"\x00"
    return {"name": ".data", "data": blob, "chars": 0xC0000040}               # read + write


def _obj(*sections):
    """G6 6e-6: a relocatable object file (ET_REL, no program headers) with the given (name, bytes, flags) sections."""
    import struct
    data = bytearray(build_elf(etype=1, interp=None, dynamic=False, build_id=None, extra_sections=list(sections)))
    struct.pack_into("<H", data, 0x38, 0)
    return bytes(data)


MADE_UP = b"made-up section contents " * 4


def _pe(imports, texts=(), sections=None, entry=None, wide=False, **extra):
    secs = sections if sections is not None else [CODE] + ([_data(*texts, wide=wide)] if texts else [])
    return build_pe(sections=secs, imports=[("KERNEL32.dll", imports)], entry=entry, **extra)


# G6 6d-2 samples (owner decision 2026-12-11)
RANSOM = ["CryptEncrypt", "CryptGenKey", "FindFirstFileW", "FindNextFileW"]
V3 = "pzhdfe7jraknpj2qgu5aw6p3oiuthrx3p6ijhrxydbelt7svbdmbsqyd"                 # a 56-character v3 address
BASE64_SXMRIGG = "QWxsIHRoZSB3b3JsZCdzIGEgc3RhZ2Usc3hNUklnZ0FuZCBhbGwgdGhlIG1lbsxMRIggbsdWQgd29tZW4="
NOISE = random.Random(3).randbytes(4096)          # high entropy, like a compressed payload
PLAIN = b"plain text payload " * 107              # low entropy extra data (like OneDrive's zlib1.dll)
TINY = ["ExitProcess", "GetCommandLineW"]         # G21: fewer than 5 imported functions
# G6 6e-3 (S3): 56 ordinary C library names, so a sample has 60 imports in all (above the compact limit of 40).
FILLER_56 = ("malloc", "free", "calloc", "realloc", "memcpy", "memmove", "memset", "memcmp", "strlen", "strcmp",
             "strncmp", "strchr", "strrchr", "strdup", "strstr", "strtol", "strtoul", "snprintf", "fprintf",
             "fputs", "fwrite", "fread", "fopen64", "fclose", "fflush", "fgets", "getenv", "setenv", "getpid",
             "getuid", "geteuid", "time", "gettimeofday", "clock_gettime", "nanosleep", "signal", "sigaction",
             "waitpid", "fork", "pipe", "close", "read", "write", "open64", "lseek64", "fstat64", "unlink",
             "rename", "mkdir", "opendir", "readdir64", "closedir", "getopt_long", "perror", "exit",
             "__stack_chk_fail")


class _TimedOut:
    """A parser whose time limit has already passed (G17): only the headers are read, every table step stops."""

    def __init__(self, parser):
        self.parser = parser

    def parse(self, data):
        return self.parser.parse(data, time_limit=-1)


NOT_EVALUATED = "not evaluated because the"   # G17: the note every skipped check leaves under "Not checked"


# name: (parser, builder, must_fire, level today, note)
SAMPLES = {
    "ransomware_pattern": (
        pe, lambda: _pe(["CryptEncrypt", "CryptGenKey", "FindFirstFileW", "FindNextFileW"] + BASIC,
                        ["vssadmin delete shadows /all /quiet", "YOUR FILES HAVE BEEN ENCRYPTED"], wide=True),
        {"win.impact.ransomware_pattern", "any.impact.delete_backups", "any.impact.ransom_note"},
        "high", "strongest combination (alone is enough)"),
    "delete_backups_only": (
        pe, lambda: _pe(BASIC, ["vssadmin.exe Delete Shadows /all /quiet"]),
        {"any.impact.delete_backups"}, "high", "strongest combination (alone is enough)"),
    "cryptominer": (
        pe, lambda: _pe(BASIC, ["-o stratum+tcp://pool.example:3333 --donate-level 1"]),
        {"any.impact.cryptominer"}, "high", "strongest combination (alone is enough)"),
    # Rule pack 0.4.0 (G6 6e-3, S3): both stay HIGH through the compact rule (5 and 7 imports, at most 40).
    "reverse_shell_elf": (
        elf, lambda: build_elf(imports=("socket", "connect", "dup2", "execve", "__stack_chk_fail"),
                               text=b"\x90" * 16 + b"/bin/sh\x00"),
        {"elf.exec.reverse_shell", "elf.exec.compact_remote_shell"}, "high",
        "strongest combination; small program (alone is enough through the compact rule since 0.4.0)"),
    # S2 (owner decision 2026-12-12): the sample gets the shell path a bind shell needs since 0.4.0.
    "bind_shell_elf": (
        elf, lambda: build_elf(imports=("socket", "bind", "listen", "accept", "dup2", "execl", "__stack_chk_fail"),
                               text=b"\x90" * 16 + b"/bin/sh\x00"),
        {"elf.exec.bind_shell", "elf.exec.compact_remote_shell"}, "high",
        "strongest combination with a shell path; small program (compact rule since 0.4.0)"),
    "injection_alone": (
        pe, lambda: _pe(INJECT + BASIC),
        {"win.inject.remote_thread"}, "high", "one kind of high ability, no hiding sign"),
    "injection_packed": (
        pe, lambda: _pe(INJECT + BASIC, sections=[
            {"name": "UPX0", "data": b"", "vsize": 0x8000, "rawsize": 0, "chars": 0xE0000080},
            {"name": "UPX1", "data": bytes(range(256)) * 16, "chars": 0xE0000040}], entry=0x9000),
        {"win.inject.remote_thread", "win.evasion.packed"}, "high", "high ability + packer section name"),
    "injection_wx_section": (
        pe, lambda: _pe(INJECT + BASIC, sections=[{"name": ".text", "data": b"\xc3" * 64, "chars": 0xE0000020}]),
        {"win.inject.remote_thread"}, "high", "high ability + writable and executable section"),
    "keylogger": (
        pe, lambda: _pe(["SetWindowsHookExW", "GetAsyncKeyState", "MapVirtualKeyW", "ToUnicode",
                         "GetForegroundWindow", "GetWindowTextW", "CallNextHookEx"] + BASIC),
        {"win.collect.keylogger"}, "medium", "hook + key state + key-to-text"),
    "lsass_dump_import": (
        pe, lambda: _pe(["MiniDumpWriteDump", "OpenProcess"] + BASIC, ["lsass.exe"]),
        {"win.credentials.lsass_dump"}, "high", "lsass reference + MiniDumpWriteDump import"),
    "lsass_dump_comsvcs_cmd": (
        pe, lambda: _pe(["CreateProcessW"] + BASIC,
                        ["rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\temp\\lsass.dmp full"]),
        {"win.credentials.lsass_dump"}, "high", "the full rundll32 comsvcs.dll MiniDump command against lsass"),
    "lsass_names_mention": (
        pe, lambda: _pe(["GetProcAddress", "LoadLibraryW"] + BASIC, ["lsass.exe", "MiniDumpWriteDump", "comsvcs.dll"]),
        {"win.credentials.dump_names_mention"}, "high",
        "names only, function looked up while running (like KernelBase.dll); added with rule pack 0.2.0"),
    "persistence_download": (
        pe, lambda: _pe(["RegSetValueExW", "RegOpenKeyExW", "URLDownloadToFileW"] + BASIC,
                        ["Software\\Microsoft\\Windows\\CurrentVersion\\Run"], wide=True),
        {"win.persist.run_key", "win.net.download"}, "medium", "two medium abilities"),
    "clean_pe": (
        pe, lambda: _pe(BASIC, ["Hello, world"]), set(), "none found", "plain program"),
    "clean_elf": (
        elf, lambda: build_elf(), set(), "none found", "plain program"),
    # G17 (2026-12-11): a parse that stops on the time limit must not invent hiding signs.
    "log_wipe_timed_out": (
        _TimedOut(pe), lambda: _pe(BASIC, ["wevtutil cl System"]),
        {"win.evasion.clear_event_logs"}, "high",
        "one high ability (text only); parser time limit hit before the section table, so no section, "
        "entry-point, overlay or import-table check may run"),
    "clean_elf_timed_out": (
        _TimedOut(elf), lambda: build_elf(), set(), "none found",
        "plain program; parser time limit hit before the program and section headers"),
    # --- G6 6d-2 (2026-12-11). "today" = the level with rule pack 0.2.0 and the parser before 6d-2. ---
    "xmrig_name_only": (
        pe, lambda: _pe(BASIC, ["xmrig.exe --config=config.json"]),
        {"any.impact.cryptominer_mention"}, "high", "Q1: the miner's name alone, no pool address"),
    "base64_sxmrigg": (
        pe, lambda: _pe(BASIC, [BASE64_SXMRIGG]), set(), "high",
        "Q1: 'xMRIg' by chance inside base64 text (Program Files false alarm 1)"),
    "ransomware_sensenas_like": (
        pe, lambda: _pe(RANSOM + BASIC, ["Not resolving .onion address (RFC 7686)", "SEC_E_DECRYPT_FAILURE",
                                         "DecryptMessage", "decrypt-only"]), set(), "high",
        "Q2: crypto + file listing + 'decrypt' + curl's .onion sentence (Program Files false alarm 2)"),
    "ransomware_onion_v3": (
        pe, lambda: _pe(RANSOM + BASIC, [f"http://{V3}.onion/pay", "send bitcoin", "to decrypt your files"]),
        {"win.impact.ransomware_pattern", "any.net.tor"}, "high",
        "Q2: real v3 onion address + bitcoin + decrypt + crypto and file-listing imports"),
    "ransomware_onion_wide": (
        pe, lambda: _pe(RANSOM + BASIC, [f"http://{V3}.onion/pay", "to decrypt your files"], wide=True),
        {"win.impact.ransomware_pattern", "any.net.tor"}, "high",
        "Q2 + tor: UTF-16 onion address + decrypt (the address is the second clue)"),
    "dotnet_entry_zero": (
        pe, lambda: build_pe(sections=[CODE], imports=[("mscoree.dll", ["_CorExeMain"])], clr="valid", entry=0),
        set(), "medium", "Q3: .NET program (valid CLR header), entry point 0 is normal"),
    "native_entry_zero": (
        pe, lambda: _pe(BASIC, entry=0), set(), "medium", "Q3: native program with entry point 0"),
    "native_fake_clr_entry_zero": (
        pe, lambda: _pe(BASIC, entry=0, clr="fake"), set(), "medium",
        "Q3 safeguard: native program, CLR directory points at bytes that are not a CLR header"),
    "signed_plain_overlay": (
        pe, lambda: _pe(BASIC, cert=signature_blob(body_size=10600), overlay=PLAIN), set(), "medium",
        "Q5 / G19: valid signature + 2 KB of plain extra data (OneDrive MinGW DLL case)"),
    "signed_payload_after": (
        pe, lambda: _pe(BASIC, cert=signature_blob(), overlay=NOISE), set(), "medium",
        "Q5: valid signature + a random-looking 4 KiB payload after it"),
    "fake_cert_payload": (
        pe, lambda: _pe(BASIC, cert=NOISE), set(), "none found",
        "Q5 safeguard: the certificate table covers a random-looking payload, not a signature"),
    "oversized_cert_payload": (
        pe, lambda: _pe(BASIC, cert=signature_blob() + NOISE), set(), "none found",
        "Q5 safeguard: a real-shaped signature with a 4 KiB payload hidden inside the same table entry"),
    # --- G21 (owner decision 2026-12-12). "today" = the parser after 6d-2 Part A. ---
    "native_tiny_imports": (
        pe, lambda: _pe(TINY), set(), "medium", "G21 reference: native program, only 2 imports"),
    "native_fake_clr_tiny_imports": (
        pe, lambda: _pe(TINY, clr="fake"), set(), "none found",
        "G21: native program, only 2 imports, CLR directory points at bytes that are not a CLR header"),
    # --- G6 6e-3 (owner decision 2026-12-12: S1, S2, S3, L1a). "today" = the level with rule pack 0.3.0. ---
    "exec_helper_names_elf": (
        elf, lambda: build_elf(imports=("socket", "connect", "dup2", "exec_context_done", "exec_command_done",
                                        "__stack_chk_fail"), text=b"\x90" * 16 + b"/bin/sh\x00"),
        set(), "high",
        "S1: dup2 + connect + /bin/sh, but only the program's own exec_* helpers (systemd-executor case)"),
    "big_program_shell_elf": (
        elf, lambda: build_elf(imports=("socket", "connect", "dup2", "execve") + FILLER_56,
                               text=b"\x90" * 16 + b"/bin/sh\x00"),
        {"elf.exec.reverse_shell"}, "high",
        "S3: the reverse_shell_elf combination in a program with 60 imports (no hiding sign)"),
    # --- G6 6e-5 (owner decision 2026-12-12: L1b with 2 hook functions + combined rule, N1, E2).
    # "today" = the level with rule pack 0.4.0 and the ELF parser before 6e-5. ---
    "readdir_hook_lib_elf": (
        elf, lambda: build_elf(etype=3, imports=("dlsym", "strcmp", "strstr", "__stack_chk_fail"),
                               exports=[("readdir", 0), ("readdir64", 8)]),
        {"elf.evasion.libc_hooks"}, "none found",
        "L1b: a library that replaces only readdir and readdir64 and finds the real ones with dlsym"),
    "preload_rootkit_elf": (
        elf, lambda: build_elf(etype=3, imports=("dlsym", "strcmp", "strstr", "__stack_chk_fail"),
                               exports=[("readdir", 0), ("readdir64", 8)],
                               text=b"\x90" * 16 + b"/etc/ld.so.preload\x00"),
        {"elf.evasion.libc_hooks", "elf.evasion.preload_rootkit", "elf.persist.ld_preload"}, "medium",
        "L1b combined: the same hooks plus the /etc/ld.so.preload path (alone is enough)"),
    "hook_wrapper_no_dlsym_elf": (
        elf, lambda: build_elf(etype=3, imports=("__libc_start_main", "syscall"),
                               exports=[("readdir", 0), ("fopen", 8), ("open", 16)]),
        set(), "none found",
        "L1b safeguard: exports the C library names but does not import dlsym (like libc.so.6 itself)"),
    "rodata_noise_elf": (
        elf, lambda: build_elf(rodata=NOISE), set(), "medium",
        "E2: a random-looking 4 KiB .rodata (data, not code): low note since 6e-5"),
    "code_noise_elf": (
        elf, lambda: build_elf(text=NOISE), set(), "medium",
        "E2 safeguard: a random-looking 4 KiB .text (executable) keeps the medium note"),
    # --- G6 6e-6 (owner decision 2026-12-12: O1 for object files that are not kernel modules, toolchain names;
    # C-identifier names NOT applied). "today" = the ELF parser before 6e-6. ---
    "object_odd_name_elf": (
        elf, lambda: _obj((".mysecret", MADE_UP, 2)), set(), "low",
        "O1: a relocatable object file (not a kernel module) with a made-up section name"),
    "kernel_module_odd_name_elf": (
        elf, lambda: _obj((".modinfo", b"license=GPL\x00name=demo\x00", 2), (".mysecret", MADE_UP, 2)), set(), "low",
        "O1 safeguard: a kernel module (recognised by its .modinfo section) keeps the odd-name note"),
    "payload_section_elf": (
        elf, lambda: build_elf(extra_sections=[("payload", MADE_UP, 2)]), set(), "low",
        "C-identifier step not applied: a program section named 'payload' keeps the note"),
    "toolchain_names_elf": (
        elf, lambda: build_elf(extra_sections=[(n, MADE_UP, 2) for n in (".relro_padding", "rodata.cst32",
                                                                            ".gresource.gtk", ".probes")]),
        set(), "low", "toolchain names: sections made by linkers, SystemTap and GLib are normal"),
}
INCOMPLETE_PARSE = ("log_wipe_timed_out", "clean_elf_timed_out")

# Rules that must NOT fire on a sample (G6 6d-2): the narrowing must stay visible.
MUST_NOT_FIRE = {
    "xmrig_name_only": {"any.impact.cryptominer"},
    "base64_sxmrigg": {"any.impact.cryptominer", "any.impact.cryptominer_mention"},
    "ransomware_sensenas_like": {"win.impact.ransomware_pattern", "any.net.tor"},
    # G6 6e-3
    "exec_helper_names_elf": {"elf.exec.reverse_shell", "elf.exec.bind_shell", "elf.exec.compact_remote_shell"},
    "big_program_shell_elf": {"elf.exec.compact_remote_shell"},
    # G6 6e-5
    "readdir_hook_lib_elf": {"elf.evasion.preload_rootkit"},
    "hook_wrapper_no_dlsym_elf": {"elf.evasion.libc_hooks", "elf.evasion.preload_rootkit"},
}

# Structure notes a sample must have / must not have (G6 6d-2, Q3 and Q5).
STRUCTURE = {
    "dotnet_entry_zero": (set(), {"entry_point_zero", "tiny_import_table"}),
    "native_tiny_imports": ({"tiny_import_table"}, set()),
    "native_fake_clr_tiny_imports": ({"tiny_import_table"}, set()),
    "native_entry_zero": ({"entry_point_zero"}, set()),
    "native_fake_clr_entry_zero": ({"entry_point_zero"}, set()),
    "signed_plain_overlay": ({"overlay"}, set()),
    "signed_payload_after": ({"overlay"}, set()),
    "fake_cert_payload": ({"overlay"}, set()),
    "oversized_cert_payload": ({"overlay"}, set()),
    # G6 6e-5 (E2): the note stays in both cases; only its level depends on the section being code.
    "rodata_noise_elf": ({"high_entropy_section"}, set()),
    "code_noise_elf": ({"high_entropy_section"}, set()),
    # G6 6e-6 (O1, toolchain names)
    "object_odd_name_elf": (set(), {"odd_section_name"}),
    "kernel_module_odd_name_elf": ({"odd_section_name"}, set()),
    "payload_section_elf": ({"odd_section_name"}, set()),
    "toolchain_names_elf": (set(), {"odd_section_name"}),
}

EXPECTED, UNEXPECTED = "EXPECTED", "UNEXPECTED"

# Every level change P5 is predicted to cause: (sample, level today, level after P5, status).
LEVEL_CHANGES = [
    ("injection_alone", "high", "medium", EXPECTED),            # owner accepted, 2026-12-11
    # lsass_dump_import and lsass_dump_comsvcs_cmd were UNEXPECTED here until 2026-12-11 (Group 2 part 1).
    # Owner decision (Group 2 part 2): the tightened LSASS rule is alone_is_enough, so both must stay HIGH;
    # they are no longer listed, which makes the guard demand today's level (HIGH).
    ("lsass_names_mention", "high", "medium", EXPECTED),        # owner decision 2026-12-11: loose names -> MEDIUM rule
    # Owner request 2026-12-11 (G17): a timed-out parse with one kind of high ability is "not HIGH".
    ("log_wipe_timed_out", "high", "medium", EXPECTED),
    # Owner decision 2026-12-11 ("apply" Q1, Q2, the tor fix, Q3 and Q5; G6 6d-2):
    ("xmrig_name_only", "high", "medium", EXPECTED),              # Q1: name only -> the medium mention rule
    ("base64_sxmrigg", "high", "none found", EXPECTED),           # Q1: not a whole word
    ("ransomware_sensenas_like", "high", "none found", EXPECTED),  # Q2: ".onion" without an address
    ("dotnet_entry_zero", "medium", "none found", EXPECTED),      # Q3
    ("signed_plain_overlay", "medium", "low", EXPECTED),          # Q5 / G19
    ("fake_cert_payload", "none found", "medium", EXPECTED),      # Q5 safeguard: now measured and noted
    ("oversized_cert_payload", "none found", "medium", EXPECTED),  # Q5 safeguard: now measured and noted
    # Owner decision 2026-12-12 (G21: the validated-.NET test also for tiny_import_table):
    ("native_fake_clr_tiny_imports", "none found", "medium", EXPECTED),
    # Owner decision 2026-12-12 (G6 6e-3: apply S1, S2, S3 with limit 40, L1a):
    ("exec_helper_names_elf", "high", "none found", EXPECTED),     # S1: no real exec function
    ("big_program_shell_elf", "high", "medium", EXPECTED),         # S3: 60 imports, not alone is enough
    # Owner decision 2026-12-12 (G6 6e-5: L1b with 2 hooks + combined rule, N1, E2):
    ("readdir_hook_lib_elf", "none found", "medium", EXPECTED),    # L1b: one kind of high ability (evasion)
    ("preload_rootkit_elf", "medium", "high", EXPECTED),           # L1b combined rule: alone is enough
    ("rodata_noise_elf", "medium", "low", EXPECTED),               # E2: high entropy in data, not code
    # Owner decision 2026-12-12 (G6 6e-6: O1 except kernel modules, toolchain names):
    ("object_odd_name_elf", "low", "none found", EXPECTED),        # O1: object file, not a kernel module
    ("toolchain_names_elf", "low", "none found", EXPECTED),        # toolchain names are normal
]
_CHANGES = {name: (today, after, status) for name, today, after, status in LEVEL_CHANGES}


def required_level(name, calibration_applied):
    """The level the test demands for a sample: today's, unless P5 is applied and the change is EXPECTED."""
    today = SAMPLES[name][3]
    if calibration_applied and name in _CHANGES and _CHANGES[name][2] == EXPECTED:
        return _CHANGES[name][1]
    return today


def level_problem(name, actual, calibration_applied):
    """None if the level is acceptable, otherwise a plain message saying what is wrong."""
    want = required_level(name, calibration_applied)
    if actual == want:
        return None
    today = SAMPLES[name][3]
    if name in _CHANGES and _CHANGES[name][2] == UNEXPECTED and actual == _CHANGES[name][1]:
        return (f"UNEXPECTED change: {name} went from {today.upper()} to {actual.upper()}. "
                f"This change is not accepted; it needs the owner's decision (LEVEL_CHANGES).")
    return f"{name}: attention {actual.upper()}, required {want.upper()} (today {today.upper()})"


def run_sample(name):
    parser, build, *_ = SAMPLES[name]
    data = build()
    parsed = parser.parse(data)
    found = strings.extract(data)
    caps = capabilities.analyze(data, parsed, found, ruleset=RULES)
    summ = summary.summarize(parsed, found, caps)
    return parsed, caps, summ


class DetectionGuardTests(unittest.TestCase):
    def test_samples_parse(self):
        for name in SAMPLES:
            with self.subTest(sample=name):
                parsed, _c, _s = run_sample(name)
                self.assertTrue(parsed["ok"], parsed.get("error"))

    def test_must_fire_rules_still_fire(self):
        for name, (_p, _b, must, *_rest) in SAMPLES.items():
            with self.subTest(sample=name):
                _parsed, caps, _s = run_sample(name)
                fired = {c["id"] for c in caps["capabilities"]}
                self.assertEqual(must - fired, set(), f"{name}: rules that stopped firing")
                self.assertFalse(caps["truncated"])

    def test_attention_level(self):
        for name in SAMPLES:
            with self.subTest(sample=name):
                _parsed, _caps, summ = run_sample(name)
                problem = level_problem(name, summ["attention"], CALIBRATION_APPLIED)
                self.assertIsNone(problem, problem)

    def test_level_change_list_is_consistent(self):
        names = [c[0] for c in LEVEL_CHANGES]
        self.assertEqual(len(names), len(set(names)), "a sample is listed twice")
        for name, today, after, status in LEVEL_CHANGES:
            with self.subTest(sample=name):
                self.assertIn(name, SAMPLES)
                self.assertEqual(today, SAMPLES[name][3], "LEVEL_CHANGES 'today' differs from SAMPLES")
                self.assertNotEqual(today, after)
                self.assertIn(status, (EXPECTED, UNEXPECTED))

    def test_unexpected_changes_are_flagged(self):
        """The guard itself: with P5 applied, an UNEXPECTED drop fails and an EXPECTED one passes."""
        for name, today, after, status in LEVEL_CHANGES:
            with self.subTest(sample=name):
                problem = level_problem(name, after, calibration_applied=True)
                if status == UNEXPECTED:
                    self.assertIsNotNone(problem)
                    self.assertIn("UNEXPECTED change", problem)
                else:
                    self.assertIsNone(problem)
                    self.assertIsNotNone(level_problem(name, today, calibration_applied=True))
        self.assertIsNotNone(level_problem("keylogger", "low", calibration_applied=True))  # unlisted change
        # The list may hold no UNEXPECTED line at a given time; check the flag with a made-up one.
        with mock.patch.dict(_CHANGES, {"keylogger": ("medium", "low", UNEXPECTED)}):
            problem = level_problem("keylogger", "low", calibration_applied=True)
            self.assertIn("UNEXPECTED change: keylogger went from MEDIUM to LOW", problem)
            self.assertIsNone(level_problem("keylogger", "medium", calibration_applied=True))

    def test_incomplete_parse_samples(self):
        """G17: no structure note from a step that did not finish; the summary says what was not evaluated."""
        for name in INCOMPLETE_PARSE:
            with self.subTest(sample=name):
                parsed, _caps, summ = run_sample(name)
                self.assertNotEqual(summ["attention"], "high")
                self.assertTrue(parsed["incomplete_steps"])
                anomalies = {a["id"] for a in parsed["anomalies"]}
                self.assertEqual(anomalies & {"entry_outside_sections", "entry_outside_segments", "overlay",
                                              "tiny_import_table", "no_section_table"}, set())
                self.assertTrue(any(NOT_EVALUATED in n for n in summ["not_checked"]), summ["not_checked"])
                self.assertNotIn("signs of hiding or packing", summ["attention_reason"])

    def test_must_not_fire(self):
        for name, banned in MUST_NOT_FIRE.items():
            with self.subTest(sample=name):
                _parsed, caps, _s = run_sample(name)
                self.assertEqual(banned & {c["id"] for c in caps["capabilities"]}, set())

    def test_structure_notes(self):
        for name, (must_have, must_lack) in STRUCTURE.items():
            with self.subTest(sample=name):
                parsed, _caps, _s = run_sample(name)
                found = {a["id"] for a in parsed["anomalies"]}
                self.assertEqual(must_have - found, set(), "missing structure notes")
                self.assertEqual(must_lack & found, set(), "structure notes that must not be there")

    def test_clean_samples_fire_nothing(self):
        for name in ("clean_pe", "clean_elf"):
            with self.subTest(sample=name):
                _parsed, caps, _s = run_sample(name)
                self.assertEqual(caps["capabilities"], [])


def print_table():
    print(f"{'sample':24} {'now':11} {'after P5':11} {'status':11} rules fired now")
    for name, (_p, _b, _m, _today, note) in SAMPLES.items():
        parsed, caps, summ = run_sample(name)
        ids = sorted(c["id"] + f"({c['severity']})" for c in caps["capabilities"])
        anom = sorted({a["id"] for a in parsed.get("anomalies", [])})
        after, status = (_CHANGES[name][1], _CHANGES[name][2]) if name in _CHANGES else (summ["attention"], "-")
        print(f"{name:24} {summ['attention']:11} {after:11} {status:11} {', '.join(ids) or '-'}"
              + (f"  [anomalies: {', '.join(anom)}]" if anom else ""))
        print(f"{'':24} note: {note}")


if __name__ == "__main__":
    if "--table" in sys.argv:
        print_table()
    else:
        unittest.main()
