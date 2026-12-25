# Piece 7: signer and certificate chain read from the file, branch `signer-chain` (2026-12-18, night)

> **Note of 2026-12-19:** this text describes the state **before the merges of 2026-12-18**. It is kept as it was written. All four pieces are
> in `main` since then, some with changes. Today's state: `CLAUDE.md` section 14 and `docs/HISTORY.md`.

**What it does.** `forensicsre/engines/binary/certchain.py` reads the certificates inside a program's embedded
signature: names, serial numbers, dates, SHA-1 and SHA-256 thumbprints, key kind and size. From the signer upward it
checks each step: does the certificate's RSA signature verify with the key of the certificate above it (found in the
file by name). It also checks the signer's own signature over the signed data. Standard library only (RSA with
Python's big numbers). Expiry is judged on the check date.

**Not done (honest limits, also in the finding's "not checked" list):** whether the root is in Windows' trusted roots
(the trust store is not read, so the tool never says "trusted"); revocation (needs the internet); the time stamp
(counter-signature); key usage and code-signing purpose fields; EC keys (listed, not checked).

**Where it shows (changed 2026-12-18 in the afternoon, owner decision).** As a finding of its own right after the
signature finding: "Signature chain: signer NAME, N certificates, checked as far as the file goes; signer trust not
checked" (info; low when a step or the signer's signature does not verify). The summary line and the signature finding
now say what was checked; when the chain cannot be read they keep the old words "signer trust and certificate chain not
checked" and there is no chain finding. Two lines of the guide pack `windows-and-scan-guides` were corrected.

**Expired certificates (owner's rule: the wording must not suggest that the file is bad).** The texts say "N expired by
now, timestamp not checked", that expiry alone does not mean that something is wrong with the file, and that Windows
normally keeps a signature valid after expiry when it carries a trusted timestamp. The tool does not read the timestamp,
so it does not say that the certificate expired after signing. Expiry does not raise the severity or the attention level.
For the demo file this was asked in the lab (Windows, `SignedCms`, read only): `program_signed.bin` carries a timestamp of
2026-08-25 10:08:06 UTC; its certificates ended on 2026-10-17 and 2026-10-19.

**Scenario 5 changed with it:** step 3 (expected lines and Say line), the answers about trust and expiry, and the finding
numbers in steps 6, 11 and 12 (F0006, F0011, F0012 are now F0007, F0013, F0014). `lab/demo_run.py` reads its expected
lines from the runbook, so the script did not change.

**Gate.**

| Check | Result |
|---|---|
| Tests first | `docs/oracle/signer-chain-tests-first-2026-12-18.txt`, then 11 tests |
| Test files | `tests/data/signed`: an invented chain "ForensicsRE Lab Root / Intermediate / Signer" made with openssl in the VM, signed with osslsigncode 2.13 on a hand-built PE (never run): full chain, expired signer, signer only. `lab/make_signed_samples.sh`; thumbprints by openssl in `thumbprints.txt`. No private key is kept in the repository. |
| Answer key: Windows | 600 random programs with an embedded signature: **embedded signer thumbprint 598 of 598 equal** (2: Windows gave no certificate); **chain 582 of 598 equal as far as the file goes**; the 16 others explained (11 cross-signed copies of the same issuer, 5 where Windows could not build the chain without downloads); **our links never fail where Windows says Valid**. `docs/oracle/signer-chain-2026-12-18.txt` |
| Full tests, demos, bundle | see `docs/OVERNIGHT-2026-12-18.md` |

**To change in the shared files at the merge:** `addons/programs_malware/addon.json` version and note ("signer chain
read and shown as a finding, G3"); `docs/GAPS.md` G3 note: chain and signer signature now checked against the file, trust
store, revocation, timestamp, key usage and EC keys still open; guide pack `windows-and-scan-guides` 0.1.1 (and its
pin in `tests/test_stage0.py`); `CLAUDE.md` section 6: `binary/certchain.py`.
