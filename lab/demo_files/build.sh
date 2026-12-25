#!/bin/bash
# LAB ONLY (Ubuntu VM): builds hello_puzzle.bin for demo scenario 6. Nothing is run.   bash build.sh NEWFOLDER   (needs gcc and upx)
set -euo pipefail
[ $# -eq 1 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name"; exit 2; }
here=$(cd "$(dirname "$0")" && pwd); mkdir "$1"; cd "$1"
python3 - <<'P'
import random
text = b"http://demo.invalid/library-at-14-00 (demo text, an address that does not exist)"
open("secret.inc", "w").write(",".join(map(str, (c ^ 0x5A for c in text))) + ",0\n")
r = random.Random(2026)
open("filler.inc", "w").write("/* numbers without a meaning: UPX only packs programs above a certain size */\nconst int filler[12000] = {" + ",".join(str(r.randrange(900)) for _ in range(12000)) + "};\n")
P
gcc -O1 -rdynamic -fcf-protection=none -I. -o hello_puzzle "$here/hello_puzzle.c" -ldl
strip -o hello_puzzle.stripped hello_puzzle
upx -q -o hello_puzzle.bin hello_puzzle.stripped | tail -3
sha256sum hello_puzzle.bin; ls -la hello_puzzle.bin
