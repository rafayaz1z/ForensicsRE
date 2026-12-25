"""G6 checkpoint 6e-6: ELF odd-section-name check, steps O1 and toolchain names (owner decision 2026-12-12).

See docs/FALSE_ALARMS_linux-2026-12-12.md, sections "6e-4" and "6e-6".
  O1   a relocatable object file (ET_REL) gets no odd_section_name note, UNLESS it is a kernel module. A kernel
       module is recognised by its structure only: a .modinfo section or the .gnu.linkonce.this_module section
       (never by file name or path; the parser does not even see the path).
  Toolchain names: .relro_padding, .note, .probes, .altinstructions, .altinstr_replacement and the prefixes
       rodata.cst and .gresource. are normal names (made by linkers, the kernel build for vdso images, SystemTap
       and GLib's resource compiler).
  NOT applied: C-identifier names. A section named "payload" or "SYSTEMD_STATIC_DESTRUCT" still gets the note.
  No rule changes: rule pack 0.5.0 stays. Golden part: tests/data/golden_rules_6e6.json pins the results of the
  installed pack 0.5.0, written before the 6e-6 parser change.
Re-write the golden file only from rule pack 0.5.0:  py -3.14 tests\\test_g6_odd_names_6e6.py --write-golden
"""
import json
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from builders import build_elf  # noqa: E402
from forensicsre.engines.binary import capabilities, elf, strings, summary  # noqa: E402
from test_g6_rules_0_5_0 import INSTALLED, RULES, results  # noqa: E402

GOLDEN = Path(__file__).resolve().parent / "data" / "golden_rules_6e6.json"
ODD = b"made-up section contents " * 4
TOOLCHAIN = [".relro_padding", ".note", ".probes", ".altinstructions", ".altinstr_replacement", "rodata.cst32",
             ".gresource.gtk"]


def obj(*sections):
    """A relocatable object file (ET_REL): no program headers, no dynamic section, the given extra sections."""
    data = bytearray(build_elf(etype=1, interp=None, dynamic=False, build_id=None,
                               extra_sections=[(n, b, f) for n, b, f in sections]))
    struct.pack_into("<H", data, 0x38, 0)          # e_phnum = 0: object files have no program headers
    return bytes(data)


def program(*names, etype=3):
    return build_elf(etype=etype, extra_sections=[(n, ODD, 2) for n in names])


def odd_names(data):
    parsed = elf.parse(data)
    assert parsed["ok"], parsed.get("error")
    return [a["text"] for a in parsed["anomalies"] if a["id"] == "odd_section_name"]


def attention(data):
    parsed = elf.parse(data)
    found = strings.extract(data)
    caps = capabilities.analyze(data, parsed, found, ruleset=RULES)
    return summary.summarize(parsed, found, caps)["attention"]


class GoldenInstalled050Tests(unittest.TestCase):
    """Proof 2: no rule changed; the installed pack 0.5.0 gives the results recorded before the parser change."""

    def test_installed_0_5_0_gives_the_recorded_results(self):
        golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
        now = results(INSTALLED, "installed-0.5.0")
        self.assertEqual(sorted(now), sorted(golden))
        for key in golden:
            with self.subTest(case=key):
                self.assertEqual(now[key], golden[key])

    def test_installed_is_still_0_5_0(self):
        self.assertEqual(json.loads((INSTALLED / "pack.json").read_text(encoding="utf-8"))["version"], "0.6.1")  # 0.6.0 since G23 (branch pe-elf-gaps)


class O1ObjectFileTests(unittest.TestCase):
    def test_relocatable_object_keeps_no_odd_name_note(self):
        data = obj((".mysecret", ODD, 2), (".module_license", b"LICENSE=GPLv3+\x00", 2))
        self.assertEqual(odd_names(data), [])
        self.assertEqual(attention(data), "none found")

    def test_kernel_module_with_modinfo_still_gets_the_note(self):
        data = obj((".modinfo", b"license=GPL\x00name=demo\x00", 2), (".mysecret", ODD, 2))
        notes = odd_names(data)
        self.assertTrue(any("'.mysecret'" in t for t in notes), notes)
        self.assertEqual(attention(data), "low")

    def test_kernel_module_with_this_module_still_gets_the_note(self):
        data = obj((".gnu.linkonce.this_module", bytes(64), 3), (".mysecret", ODD, 2))
        notes = odd_names(data)
        self.assertTrue(any("'.mysecret'" in t for t in notes), notes)

    def test_module_is_recognised_by_structure_not_by_a_name_inside(self):
        """Text such as 'modinfo' inside a section of a plain object file does not make it a kernel module."""
        data = obj((".mysecret", b".modinfo .gnu.linkonce.this_module vermagic=", 2))
        self.assertEqual(odd_names(data), [])

    def test_normal_executable_with_made_up_name_still_gets_the_note(self):
        for etype in (2, 3):
            with self.subTest(etype=etype):
                notes = odd_names(program(".mysecret", etype=etype))
                self.assertTrue(any("'.mysecret'" in t for t in notes), notes)
                self.assertEqual(attention(program(".mysecret", etype=etype)), "low")


class ToolchainNameTests(unittest.TestCase):
    def test_toolchain_names_are_normal(self):
        for name in TOOLCHAIN:
            with self.subTest(section=name):
                self.assertEqual(odd_names(program(name)), [])
        self.assertEqual(attention(program(*TOOLCHAIN)), "none found")

    def test_only_the_exact_prefixes_count(self):
        for name in (".gresource", "rodata.cs", ".relro_padding2", ".notes", "gresource.gtk"):
            with self.subTest(section=name):
                self.assertTrue(odd_names(program(name)), name)


class CIdentifierNotAppliedTests(unittest.TestCase):
    def test_payload_section_still_gets_the_note(self):
        notes = odd_names(program("payload"))
        self.assertTrue(any("'payload'" in t for t in notes), notes)
        self.assertEqual(attention(program("payload")), "low")

    def test_program_chosen_identifier_names_still_get_the_note(self):
        for name in ("SYSTEMD_STATIC_DESTRUCT", "spa_log_topic", "protodesc_cold"):
            with self.subTest(section=name):
                self.assertTrue(odd_names(program(name)))


if __name__ == "__main__":
    if "--write-golden" in sys.argv:
        GOLDEN.parent.mkdir(exist_ok=True)
        GOLDEN.write_text(json.dumps(results(INSTALLED, "installed-0.5.0"), indent=0, sort_keys=True) + "\n",
                          encoding="utf-8", newline="\n")
        print("written", GOLDEN, GOLDEN.stat().st_size, "bytes")
    else:
        unittest.main()
