"""LAB ONLY (G65, rx-31): XOR decoding loops in AArch64 programs, planted in our own C programs (aarch64-linux-gnu-gcc, -O0 and -O2,
stripped), each with a twin that copies the same bytes without XOR; and ordinary AArch64 libraries. Nothing is run.
   python3 lab/oracle_obf_arm.py NEWFOLDER [PER_KIND] [LIBFOLDER...]       (Ubuntu VM)"""
import os
import random
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, obfuscation  # noqa: E402

rnd = random.Random(31)


def program(n, xor):
    key = rnd.randrange(1, 256)
    data = ",".join(str(rnd.randrange(256)) for _ in range(rnd.randrange(12, 40)))
    body = f"o[i] = t[i] ^ {key};" if xor else "o[i] = t[i];"
    # the input depends on the run (argc), so that the compiler cannot work the loop out beforehand
    return "\n".join(["#include <stdio.h>", "#include <stdlib.h>", f"static const unsigned char s[] = {{{data}}};",
                      f"__attribute__((noinline)) static void dec(unsigned char *o, const unsigned char *t, int n) {{ for (int i = 0; i < n; i++) {body} }}",
                      "int main(int c, char **v) { unsigned char o[64]; dec(o, c > 100 ? (const unsigned char *)v[0] : s, sizeof s);",
                      "  fwrite(o, 1, sizeof s, stdout);",
                      "  printf(\"usage: %s file\\n\", v[0]); return c > 3; }"])


if __name__ == "__main__":
    folder, per = Path(sys.argv[1]), int((sys.argv[2:] or [20])[0])
    folder.mkdir()
    table = Counter()
    for n in range(2 * per):
        xor, opt = n % 2 == 0, "-O2" if (n // 2) % 2 else "-O0"
        src = folder / f"p{n}.c"
        src.write_text(program(n, xor))
        r = subprocess.run(["aarch64-linux-gnu-gcc", opt, "-s", "-o", str(src)[:-2], str(src)], capture_output=True, text=True)
        if r.returncode:
            table["not built"] += 1
            continue
        data = Path(str(src)[:-2]).read_bytes()
        res = obfuscation.scan(data, elf.parse(data))
        hit = any(s["id"] == "decryption_loop" for s in res["signs"])
        table[("XOR loop" if xor else "plain twin", opt, "sign" if hit else "no sign")] += 1
    for k, v in sorted(table.items(), key=str):
        print(k, v)
    files = [p for d in sys.argv[3:] for p in Path(d).rglob("*") if p.is_file() and not p.is_symlink()]
    seen, signs = 0, Counter()
    for p in files:
        data = p.read_bytes()
        if data[:4] != b"\x7fELF" or data[18:20] != b"\xb7\x00":
            continue
        seen += 1
        res = obfuscation.scan(data, elf.parse(data))
        for s in res["signs"]:
            signs[s["id"], s["confidence"]] += 1
            print("ordinary:", p.name, s["id"], s["confidence"], len(s.get("places", [])))
    print("ordinary AArch64 files:", seen, "signs:", dict(signs))
