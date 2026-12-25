"""G17: checks that depend on a parse step that did not finish must be skipped, never guessed.

Analogy: if you only read the first page of a table of contents, you cannot say "chapter 9 does not
exist". The parser must say "not evaluated" instead.

All samples are small HAND-BUILT byte strings. Nothing is real malware, nothing is run.
A time-out is forced in two ways:
  * time_limit=-1: the deadline has already passed, so the first time check stops the step;
  * a patched _Reader.tick that stops on its N-th call, so a table is read only part of the way.
"""
import unittest
from unittest import mock

from builders import build_elf, build_pe
from forensicsre.engines.binary import capabilities, elf, pe, strings, summary
from forensicsre.engines.rules import load_rule_packs
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
RULES = load_rule_packs(PROJECT)

PE_NOTE = "not evaluated because the section table was not read completely"
ELF_PH_NOTE = "not evaluated because the program header table was not read completely"
ELF_SH_NOTE = "not evaluated because the section header table was not read completely"

CODE = {"name": ".text", "data": b"\xc3" * 64, "chars": 0x60000020}
BASIC = ["CreateFileW", "ReadFile", "WriteFile", "CloseHandle", "GetLastError"]
# A high-severity ability that fires on text alone and is NOT "alone is enough" (win.evasion.clear_event_logs).
LOG_WIPE = {"name": ".data", "data": b"wevtutil cl System\x00", "chars": 0xC0000040}


def ids(res):
    return {a["id"] for a in res["anomalies"]}


def stop_on_call(module, n):
    """Patch module._Reader.tick so the n-th call (and every later one) reports the time limit."""
    calls = [0]

    def tick(self):
        calls[0] += 1
        if calls[0] >= n:
            raise module.TimeLimit("time limit reached (test)")

    return mock.patch.object(module._Reader, "tick", tick)


def log_wipe_pe():
    return build_pe(sections=[CODE, LOG_WIPE], imports=[("KERNEL32.dll", BASIC)])


class PETimeOutTests(unittest.TestCase):
    def test_complete_parse_of_the_sample_is_clean(self):
        """Control: read completely, the sample has no entry, overlay or import-table notes."""
        res = pe.parse(log_wipe_pe())
        self.assertTrue(res["ok"])
        self.assertEqual(res["warnings"], [])
        self.assertEqual(ids(res) & {"entry_outside_sections", "overlay", "tiny_import_table"}, set())

    def test_time_out_before_the_section_table(self):
        res = pe.parse(log_wipe_pe(), time_limit=-1)
        self.assertTrue(res["ok"])
        self.assertNotIn("entry_outside_sections", ids(res))
        self.assertNotIn("overlay", ids(res))
        self.assertNotIn("tiny_import_table", ids(res))
        self.assertIsNone(res["overlay"])
        text = "\n".join(res["warnings"])
        self.assertIn(f"entry point location {PE_NOTE}", text)
        self.assertIn(f"overlay {PE_NOTE}", text)

    def test_time_out_part_way_through_the_section_table(self):
        # Three sections; the entry point is genuinely inside the third, which is never read.
        third = {"name": ".itext", "data": b"\xc3" * 16, "chars": 0x60000020}
        data = build_pe(sections=[CODE, LOG_WIPE, third], imports=[("KERNEL32.dll", BASIC)], entry=0x3000)
        self.assertNotIn("entry_outside_sections", ids(pe.parse(data)))     # control: complete parse
        with stop_on_call(pe, 2):                                            # only the first section is read
            res = pe.parse(data)
        self.assertEqual([s["name"] for s in res["sections"]], [".text"])   # what was read is kept
        self.assertNotIn("entry_outside_sections", ids(res))
        self.assertNotIn("entry_outside_code", ids(res))
        self.assertNotIn("overlay", ids(res))
        self.assertIn(f"entry point location {PE_NOTE}", "\n".join(res["warnings"]))

    def test_time_out_in_the_import_list_skips_the_tiny_import_check(self):
        # Sections complete (1 tick each for 2 sections + .idata = 3), then stop inside the import list.
        with stop_on_call(pe, 4):
            res = pe.parse(log_wipe_pe())
        self.assertEqual(len(res["sections"]), 3)
        self.assertNotIn("tiny_import_table", ids(res))
        self.assertIn("tiny import table check not evaluated because the import list was not read completely",
                      "\n".join(res["warnings"]))
        self.assertNotIn(f"entry point location {PE_NOTE}", "\n".join(res["warnings"]))

    def test_time_out_before_the_debug_directory_skips_the_timestamp_date_checks(self):
        # Reproducible build: the timestamp field holds a hash that looks like a date in the future.
        data = build_pe(imports=[("KERNEL32.dll", BASIC)], debug_types=[2, 16], timestamp=0xFFFFFFF0)
        self.assertNotIn("timestamp_future", ids(pe.parse(data)))           # control: complete parse
        with stop_on_call(pe, 4):    # sections (.text, .idata, .rdata) complete; imports stop
            res = pe.parse(data)
        self.assertEqual(res["incomplete_steps"].get("debug directory"), "time limit")
        self.assertNotIn("timestamp_future", ids(res))
        self.assertIn("compile timestamp check not evaluated because the debug directory was not read completely",
                      "\n".join(res["warnings"]))
        self.assertIn("timestamp_future", ids(pe.parse(build_pe(timestamp=0xFFFFFFF0))))  # genuine, no debug dir

    def test_incomplete_parse_is_not_a_hiding_sign_for_p5(self):
        data = log_wipe_pe()
        parsed = pe.parse(data, time_limit=-1)
        found = strings.extract(data)
        caps = capabilities.analyze(data, parsed, found, ruleset=RULES)
        self.assertIn("win.evasion.clear_event_logs", {c["id"] for c in caps["capabilities"]})
        summ = summary.summarize(parsed, found, caps)
        self.assertEqual(summ["attention"], "medium", summ["attention_reason"])
        self.assertTrue(any(PE_NOTE in n for n in summ["not_checked"]), summ["not_checked"])
        self.assertFalse(any("outside every section" in w for w in summ["warning_signs"]))


class PEGenuineTests(unittest.TestCase):
    """A complete parse must still report the real thing."""

    def test_genuine_entry_outside_sections(self):
        res = pe.parse(build_pe(entry=0x50000, imports=[("KERNEL32.dll", BASIC)]))
        self.assertIn("entry_outside_sections", ids(res))
        self.assertFalse(any("not evaluated" in w for w in res["warnings"]))

    def test_genuine_overlay(self):
        res = pe.parse(build_pe(imports=[("KERNEL32.dll", BASIC)], overlay=b"EXTRA" * 20))
        self.assertIn("overlay", ids(res))
        self.assertEqual(res["overlay"]["size_without_certificate"], 100)

    def test_genuine_hiding_sign_still_counts_for_p5(self):
        data = build_pe(sections=[CODE, LOG_WIPE], imports=[("KERNEL32.dll", BASIC)], entry=0x50000)
        parsed = pe.parse(data)
        found = strings.extract(data)
        summ = summary.summarize(parsed, found, capabilities.analyze(data, parsed, found, ruleset=RULES))
        self.assertEqual(summ["attention"], "high")
        self.assertIn("entry_outside_sections", summ["attention_reason"])


class ELFTimeOutTests(unittest.TestCase):
    def test_time_out_before_any_table(self):
        res = elf.parse(build_elf(), time_limit=-1)
        self.assertTrue(res["ok"])
        self.assertNotIn("no_section_table", ids(res))           # there is one; it was just not read
        self.assertNotIn("entry_outside_segments", ids(res))
        self.assertNotIn("overlay", ids(res))
        hard = res["hardening"]
        self.assertEqual((hard["nx"], hard["pie"], hard["relro"], hard["canary"], hard["fortify"]),
                         ("unknown", "unknown", "unknown", "unknown", "unknown"))
        self.assertIsNone(res["symbols"]["stripped"])
        text = "\n".join(res["warnings"])
        self.assertIn(f"section table presence {ELF_SH_NOTE}", text)
        self.assertIn(f"entry point location {ELF_PH_NOTE}", text)

    def test_time_out_part_way_through_the_program_headers(self):
        # No interpreter, so the order is LOAD (code), LOAD (data), ... The entry point is genuinely in the
        # data segment; only the code segment is read before the time-out.
        probe = elf.parse(build_elf(interp=None))
        data_vaddr = [s for s in probe["segments"] if s["type_name"] == "LOAD"][1]["vaddr"]
        data = build_elf(interp=None, entry=data_vaddr)
        full = elf.parse(data)
        self.assertIn("entry_not_executable", ids(full))              # control: the real finding
        self.assertNotIn("entry_outside_segments", ids(full))
        with stop_on_call(elf, 2):
            res = elf.parse(data)
        self.assertEqual(len(res["segments"]), 1)
        self.assertNotIn("entry_outside_segments", ids(res))
        self.assertNotIn("entry_not_executable", ids(res))
        self.assertIn(f"entry point location {ELF_PH_NOTE}", "\n".join(res["warnings"]))

    def test_genuine_results_unchanged(self):
        self.assertIn("entry_outside_segments", ids(elf.parse(build_elf(entry=0x7FFF0000))))
        self.assertIn("no_section_table", ids(elf.parse(build_elf(with_sections=False))))
        res = elf.parse(build_elf(overlay=b"PAYLOAD" * 10))
        self.assertIn("overlay", ids(res))
        self.assertFalse(any("not evaluated" in w for w in res["warnings"]))
        hard = elf.parse(build_elf())["hardening"]
        self.assertEqual((hard["nx"], hard["pie"], hard["relro"], hard["canary"], hard["fortify"]),
                         ("yes", "yes", "full", "yes", "yes"))


if __name__ == "__main__":
    unittest.main()
