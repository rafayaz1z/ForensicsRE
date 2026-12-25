# Self-test logs, HP EliteBook 840r G4, 2026-12-17 ("Real-PC test 2")

Copied (not moved) from `forensicsre/selftest/` on the owner's output stick (exFAT) with ISO `ec24cb1`. The stick was only
read. SHA-256 of each original before and after the copy, and of the copy: the same.

| File | When | SHA-256 (original on the stick = copy) | `liveusb/parse_selftest.py` |
|---|---|---|---|
| `selftest-20261217-020011.log` | before option 2 (kept in RAM, saved by option 2) | `3dbd6e6cc5d7e619d2d1cb1748f19171b8ebf14747ef8195b94522e46faccf94` | PASS, mode real |
| `selftest-20261217-023246.log` | after option 2 | `ee39a21a492ef10dea1493aef7ce7cdd8f75944dcaaf6a29d50575c3ac50f95b` | PASS, mode real |

The times in the file names are the laptop's clock as the live system read it. Results: `docs/REAL_BOOT_TEST.md`, section 10.
