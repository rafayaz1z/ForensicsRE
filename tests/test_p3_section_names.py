"""G6 proposal P3: the normal-names whitelist for "odd section name" must never hide a packer name.

Samples are hand-built PE byte strings in memory: nothing is written to disk and nothing is run.
"""
import unittest

from builders import build_pe
from forensicsre.engines.binary import pe

# Broad list of packer and protector section names (lower case). A copy of PACKER_NAMES in
# lab/falsealarm_simulate.py, kept here so the tests do not depend on lab code.
WIDE_PACKER_NAMES = {
    "upx0", "upx1", "upx2", "upx3", ".upx", "upx!", ".aspack", ".adata", ".asdata", ".petite",
    ".themida", "themida", ".taz", ".winlice", ".vmp0", ".vmp1", ".vmp2", "vmprotect", ".mpress1",
    ".mpress2", ".nsp0", ".nsp1", ".nsp2", "nsp0", "nsp1", "nsp2", "pec1", "pec2", "pecompact",
    "pec2to", "pec2mo", ".enigma1", ".enigma2", ".packed", ".perplex", ".yp", ".y0da", "mew",
    ".spack", ".svkp", "fsg!", "kkrunchy", ".rlpack", ".ccg", ".boom", "procrypt", "bitarts",
    "pepack!!", "pelocknt", ".pelock", ".neolite", ".upack", ".bydwing", ".mackt", ".maskpe",
    "pebundle", ".rpcrypt", ".seau", ".sforce3", ".shrink1", ".shrink2", ".shrink3", ".tsuarch",
    ".tsustub", ".wwpack", ".wwp32", "_winzip_", "peshield", "vprotect", "!epack", ".charmve",
    ".gentee", "dastub", ".ecode", ".edata2", "lz32", "obsidium", ".obsidium", ".packer",
}
WHITELISTED = ["GFIDS", "_RDATA", "NONPAGE", "_wpp_sf", "PAGEDATA", "PAGECONS", "PAGECMRC", "PAGELK",
               ".no_bbt", "ALMOSTRO", "INITDATA", "INITCONS", "NONPAGED", "PAGEcjaw"]
STAY_FLAGGED = ["?g_Encry", "LZMADEC", "", "awesome", "PGAE", "Pad1", ".zzz",
                # vendor names: the owner chose "normal names only" (2026-12-11), so these stay flagged
                ".guids", ".nep", ".sdbid", ".tPolicy", "RT_CODE", "RT_DATA", "RT_BSS", "RT_CONST",
                "IPPCODE", "IPPDATA", "malloc_h", "CPADinfo"]


def _variants(name):
    return {name, name.upper(), name.lower(), "".join(c.upper() if i % 2 else c for i, c in enumerate(name))}


def section_flags(name):
    """The name-related anomaly ids for a one-section PE whose section has this name."""
    res = pe.parse(build_pe(sections=[{"name": name, "data": b"\xc3" * 16, "chars": 0x60000020}]))
    assert res["ok"], res.get("error")
    return {a["id"] for a in res["anomalies"]} & {"packer_section_name", "odd_section_name"}


class WhitelistTests(unittest.TestCase):
    def test_parser_packer_names_stay_packer_names(self):
        for name in pe.PACKER_SECTIONS:
            for variant in _variants(name):
                if len(variant.encode()) > 8:          # a PE section name has at most 8 bytes
                    continue
                with self.subTest(name=variant):
                    self.assertEqual(section_flags(variant), {"packer_section_name"})

    def test_wide_packer_list_is_never_silent(self):
        checked = 0
        for name in WIDE_PACKER_NAMES:
            for variant in _variants(name):
                if len(variant.encode()) > 8:
                    continue
                checked += 1
                with self.subTest(name=variant):
                    self.assertTrue(section_flags(variant), f"{variant!r} is not flagged at all")
        self.assertGreater(checked, 200)

    def test_no_packer_name_on_the_whitelist(self):
        packers = WIDE_PACKER_NAMES | set(pe.PACKER_SECTIONS)
        self.assertEqual(packers & pe.KNOWN_SECTIONS, set())
        self.assertEqual({p for p in packers if p.startswith(pe.KNOWN_SECTION_PREFIXES)}, set())

    def test_normal_names_are_not_flagged(self):
        for name in WHITELISTED:
            with self.subTest(name=name):
                self.assertEqual(section_flags(name), set())

    def test_other_names_stay_flagged(self):
        for name in STAY_FLAGGED:
            with self.subTest(name=name):
                self.assertEqual(section_flags(name), {"odd_section_name"})


if __name__ == "__main__":
    unittest.main()
