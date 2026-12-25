# Piece 4, first step: UPX pack header, branch `upx-header` (2026-12-18, night)

> **Note of 2026-12-19:** this text describes the state **before the merges of 2026-12-18**. It is kept as it was written. All four pieces are
> in `main` since then, some with changes. Today's state: `CLAUDE.md` section 14 and `docs/HISTORY.md`.

The owner's piece 4 is "UPX unpacking (read-only, into the case work folder), checked against upx in the VM". Only the
**first step** was reached tonight: **nothing is unpacked yet**.

**What it does.** `forensicsre/engines/binary/upx.py` finds the header UPX writes into a packed program and reads it
(UPX version, format, method, level, original size, unpacked and packed size, filter). A header counts only when its
checksum fits and its version is 10 to 20. Names only for numbers checked against upx 4.2.4: formats win32/pe,
win64/pe, linux/i386, linux/amd64; methods NRV2B, NRV2D, NRV2E, LZMA. The programs add-on gives one **info** finding
"UPX packing header read: FORMAT, method METHOD" and a report key `upx`.

**Gate.**

| Check | Result |
|---|---|
| Tests first | `docs/oracle/upx-header-tests-first-2026-12-18.txt`, then 10 tests |
| Answer key: upx 4.2.4 | 17 packed programs made in the VM (PE 32/64, ELF 32/64; NRV2B, NRV2D, NRV2E, LZMA, --best): **119 of 119 fields equal**; 4 unpacked files: no header, and upx agrees. `docs/oracle/upx-header-2026-12-18.txt` |
| Ordinary Windows programs | 4,996 random files: **header found in 0** |
| Full tests, demos, bundle | see `docs/OVERNIGHT-2026-12-18.md` |

**Next steps of piece 4 (not started):** NRV2B/D/E and LZMA decompression, PE and ELF rebuilding, filters (0x49 call
trick), comparison byte for byte with `upx -d` output in the VM, saving into the case work folder.

**To change in the shared files at the merge:** add-on version and note ("UPX header read, G4 first step");
`docs/GAPS.md` G4 note (header read; unpacking still open; a UPX header changed on purpose is not recognized);
`CLAUDE.md` section 6: `binary/upx.py`.
