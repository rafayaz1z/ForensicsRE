"""LAB ONLY: the planted programs of lab/obfuscation_samples.sh: which signs are found, and are the plain twins silent?
    python3 lab/oracle_obfuscation.py FOLDER"""
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, obfuscation, pe  # noqa: E402

WANT = {"xor": "decryption_loop", "flat": "flattened_flow", "opaque": "opaque_jumps", "hash": "api_hashing"}
score = Counter()
for p in sorted(Path(sys.argv[1]).iterdir()):
    if p.name.split("-")[0] not in WANT or not (p.suffix == ".exe" or p.name.endswith(("elf32", "elf64"))):
        continue                                # other files in the folder
    data = p.read_bytes()
    got = {s["id"]: (s["count"], s["confidence"]) for s in obfuscation.scan(
        data, (elf if data[:4] == b"\x7fELF" else pe).parse(data))["signs"]}
    want, plain = WANT[p.name.split("-")[0]], "-plain" in p.name
    ok = not got if plain else set(got) == {want}
    score["plain silent" if plain and ok else "PLAIN WITH SIGN" if plain else "planted found" if want in got else "PLANTED MISSED"] += 1
    if not ok:
        print(f"{p.name:26} {got or 'nothing'}")
print(dict(score))
