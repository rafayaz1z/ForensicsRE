"""G6 checkpoint 6d-2: rule pack 0.3.0 (Q1 cryptominer, Q2 ransomware onion address, any.net.tor).

Every changed or new rule has MUST-FIRE and MUST-NOT-FIRE cases. The must-not-fire cases include the two
Program Files false alarms (docs/FALSE_ALARMS_windows-programfiles-2026-12-11.md) and the 0.2.0 examples that
stop on purpose, so the narrowing stays visible. Short byte strings in memory; nothing is written or run.
"""
import unittest
from pathlib import Path

from forensicsre.engines.rules import load_rule_packs

PROJECT = Path(__file__).resolve().parent.parent
RULES = load_rule_packs(PROJECT, only=["capabilities-core"])
SEV = {r.meta["id"]: r.meta["severity"] for r in RULES.rules}
ALONE = {r.meta["id"] for r in RULES.rules if r.meta["alone_is_enough"]}

V3 = "pzhdfe7jraknpj2qgu5aw6p3oiuthrx3p6ijhrxydbelt7svbdmbsqyd"   # 56 characters
V2 = "expyuzz4wqqyqhjn"                                            # 16 characters
RANSOM_IMPORTS = {"import": ["CryptEncrypt", "CryptGenKey", "FindFirstFileW", "FindNextFileW"]}
# DatahubEmbed.Resources.dll: "xMRIg" by chance inside base64 text (offset 0x7273c1)
BASE64_SXMRIGG = b"QWxsIHRoZSB3b3JsZCdzIGEgc3RhZ2Usc3hNUklnZ0FuZCBhbGwgdGhlIG1lbsxMRIggbsdWQgd29tZW4="
# SenseNAS.exe: curl's RFC 7686 message, Windows SSPI and OpenSSL texts
SENSENAS = b"Not resolving .onion address (RFC 7686)\x00SEC_E_DECRYPT_FAILURE\x00DecryptMessage\x00decrypt-only"


def fired(scope, data=b"", features=None):
    return {m["id"] for m in RULES.match(data, features=features or {}, scope=scope)["matches"]}


# rule id: (severity, [must-fire cases], [must-not-fire cases]); a case is (scope, data, features).
CHANGED = {
    "any.impact.cryptominer": ("high", [
        ("pe", b"-o stratum+tcp://pool.example:3333", {}),                        # 0.2.0 example kept
        ("file", b"url = STRATUM+SSL://pool.example:443", {}),
        ("pe", b"XMRig/6.21.0 --donate-level=1", {}),
        ("elf", b"xmrig\x00cryptonight", {}),
        ("pe", b"--donate-level 5 cryptonight/r", {}),
    ], [
        ("pe", BASE64_SXMRIGG, {}),                                               # false alarm 1
        ("pe", b"xmrig.exe", {}),                                                 # name only: the medium rule
        ("pe", b"--donate-level", {}),                                            # fired under 0.2.0
        ("pe", b"cryptonight", {}),                                               # fired under 0.2.0
        ("pe", b"libxmrig cryptonightish --donate-level", {}),                    # not whole words
    ]),
    "any.impact.cryptominer_mention": ("medium", [
        ("pe", b"xmrig.exe", {}),
        ("pe", b"XMRig/6.2", {}),
        ("pe", b"xmrig-cuda", {}),
        ("pe", b"xmrig_cuda", {}),
        ("elf", b"uses the cryptonight algorithm", {}),
    ], [
        ("pe", BASE64_SXMRIGG, {}),
        ("pe", b"sxMRIgg", {}),
        ("pe", b"libxmrig", {}),
        ("pe", "xmrig.exe".encode("utf-16-le"), {}),                              # ASCII only, as in 0.2.0
    ]),
    "win.impact.ransomware_pattern": ("high", [
        ("pe", b"vssadmin delete shadows", {"import": ["CryptEncrypt", "FindFirstFileW", "FindNextFileW"]}),
        ("pe", "vssadmin delete shadows /all\x00YOUR FILES HAVE BEEN ENCRYPTED".encode("utf-16-le"),
         RANSOM_IMPORTS),
        ("pe", f"to decrypt your files visit http://{V3}.onion/".encode(), RANSOM_IMPORTS),
        ("pe", f"decrypt: {V3}.onion".encode("utf-16-le"), RANSOM_IMPORTS),             # wide address
        ("pe", f"bitcoin to {V2}.onion".encode(), RANSOM_IMPORTS),
    ], [
        ("pe", SENSENAS, RANSOM_IMPORTS),                                         # false alarm 2
        ("pe", b"decrypt your files: see our .onion site", RANSOM_IMPORTS),      # bare ".onion" (cost, noted)
        ("pe", b"", RANSOM_IMPORTS),                                              # imports alone (0.2.0 case)
        ("pe", f"decrypt {V3}.onion".encode(), {"import": ["FindFirstFileW", "FindNextFileW"]}),   # no crypto
    ]),
    "any.net.tor": ("medium", [
        ("file", b"see http://abcdefghijklmnop.onion/pay", {}),                   # 0.2.0 example kept
        ("pe", f"{V3}.onion".encode(), {}),
        ("pe", f"/{V3.upper()}.ONION/".encode(), {}),
        ("pe", f"http://{V3}.onion".encode("utf-16-le"), {}),                    # new: wide
    ], [
        ("pe", SENSENAS, {}),
        ("pe", b"Servernetdnsdomaingophertelnetreturn.onion", {}),               # Tailscale Go string table
        ("pe", f"x{V3}.onion".encode(), {}),                                      # 57 characters
        ("pe", b"abcdefghijklmnopq.onion", {}),                                   # 17 characters
    ]),
}


class RulePack030Tests(unittest.TestCase):
    def test_pack_version(self):
        # The live pack is 0.5.0 since G6 6e-5 (Linux rules only); the rules tested in this file are unchanged.
        self.assertEqual(RULES.sources[0]["version"], "0.8.0")  # 0.6.0 since G23 (branch pe-elf-gaps)

    def test_severities(self):
        for rid, (sev, _yes, _no) in CHANGED.items():
            with self.subTest(rule=rid):
                self.assertEqual(SEV.get(rid), sev)

    def test_must_fire(self):
        for rid, (_sev, yes, _no) in CHANGED.items():
            for i, (scope, data, feats) in enumerate(yes):
                with self.subTest(rule=rid, case=i):
                    self.assertIn(rid, fired(scope, data, feats))

    def test_must_not_fire(self):
        for rid, (_sev, _yes, no) in CHANGED.items():
            for i, (scope, data, feats) in enumerate(no):
                with self.subTest(rule=rid, case=i):
                    self.assertNotIn(rid, fired(scope, data, feats))

    def test_alone_is_enough_set_unchanged(self):
        # Rule pack 0.4.0 (G6 6e-3, S3, owner decision 2026-12-12): the broad shell rules are replaced here by
        # elf.exec.compact_remote_shell; the four Windows/any-file rules are unchanged since 0.3.0.
        # Rule pack 0.5.0 (G6 6e-5, L1b): plus elf.evasion.preload_rootkit.
        self.assertEqual(ALONE, {"win.impact.ransomware_pattern", "any.impact.delete_backups",
                                 "any.impact.cryptominer", "elf.exec.compact_remote_shell",
                                 "win.credentials.lsass_dump", "elf.evasion.preload_rootkit"})

    def test_onion_pattern_is_shared_and_searched_once(self):
        keys = {r.meta["id"]: r.strings["$onion"] for r in RULES.rules
                if r.meta["id"] in ("any.net.tor", "win.impact.ransomware_pattern")}
        self.assertEqual(len(set(keys.values())), 1, keys)
        self.assertIn(next(iter(keys.values())), RULES.windows)

    def test_whole_word_clues_use_the_fast_find(self):
        crypto = next(r for r in RULES.rules if r.meta["id"] == "any.impact.cryptominer")
        for sid in ("$s3", "$s5"):
            self.assertIn(crypto.strings[sid], RULES.fullword, sid)


if __name__ == "__main__":
    unittest.main()
