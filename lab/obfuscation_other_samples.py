"""LAB ONLY (Ubuntu VM, reva-more-08, G65): XOR decoding loops planted in our own C programs for MIPS, RISC-V and PowerPC (clang, -O0 and -O2,
stripped, never run), each with a twin that copies the same bytes without XOR; then ordinary programs and libraries of these processors.
   python3 -I lab/obfuscation_other_samples.py NEWFOLDER PER_KIND [FOLDER WITH ORDINARY FILES...]"""
import random
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, obfuscation  # noqa: E402

TARGETS = ["mips-linux-gnu", "mipsel-linux-gnu", "mips64el-linux-gnuabi64", "mips64-linux-gnuabi64", "riscv64-linux-gnu", "riscv32-linux-gnu",
           "powerpc-linux-gnu", "powerpc64-linux-gnu", "powerpc64le-linux-gnu"]
rnd = random.Random(8)


def program(xor: bool) -> str:
    key = rnd.randrange(1, 256)
    data = ",".join(str(rnd.randrange(256)) for _ in range(rnd.randrange(12, 40)))
    body = f"o[i] = t[i] ^ {key};" if xor else "o[i] = t[i];"
    # no system headers (none for these processors here); the input and its length depend on the run, so the compiler keeps the loop
    # (with a fixed length clang -O2 writes the loop out byte by byte: no loop is left, and none is looked for)
    return "\n".join(["unsigned long fwrite(const void *, unsigned long, unsigned long, void *); int printf(const char *, ...); extern void *stdout;",
                      f"static const unsigned char s[] = {{{data}}};",
                      f"__attribute__((noinline)) static void dec(unsigned char *o, const unsigned char *t, int n) {{ for (int i = 0; i < n; i++) {body} }}",
                      "int main(int c, char **v) { unsigned char o[64]; dec(o, c > 100 ? (const unsigned char *)v[0] : s, (int)sizeof s - (c > 200));",
                      "  fwrite(o, 1, sizeof s, stdout); printf(\"usage: %s file\\n\", v[0]); return c > 3; }"])


def signs(path: Path):
    data = path.read_bytes()
    parsed = elf.parse(data)
    return obfuscation.scan(data, parsed) if parsed.get("ok") else None


def main(folder: Path, per: int, ordinary: list) -> None:
    folder.mkdir()
    table = Counter()
    for target in TARGETS:
        for n in range(2 * per):
            xor, opt = n % 2 == 0, "-O2" if (n // 2) % 2 else "-O0"
            src = folder / f"{target}-{n}.c"
            src.write_text(program(xor))
            out = str(src)[:-2]
            r = subprocess.run(["clang", f"--target={target}", opt, "-fno-pie", "-nostdlib", "-static", "-fuse-ld=lld", "-s",
                                "-Wl,--unresolved-symbols=ignore-all", "-Wl,-e,main", "-o", out, str(src)], capture_output=True, text=True)
            if r.returncode:
                table[target, "not built"] += 1
                print("not built", target, r.stderr.strip().splitlines()[-1:])
                continue
            got = signs(Path(out))
            found = any(s["id"] == "decryption_loop" for s in got["signs"])
            table[target, opt, "planted" if xor else "twin", "found" if found else "not found"] += 1
    for k in sorted(table):
        print(*k, table[k])
    seen = Counter()
    for top in ordinary:
        for f in sorted(Path(top).rglob("*")):
            if not f.is_file() or f.is_symlink() or f.stat().st_size > 64 << 20:
                continue
            head = f.read_bytes()[:20]
            if head[:4] != b"\x7fELF":
                continue
            machine = int.from_bytes(head[18:20], "big" if head[5] == 2 else "little")
            if machine not in (8, 20, 21, 243):
                continue
            got = signs(f)
            if got is None:
                continue
            hit = [s for s in got["signs"] if s["id"] == "decryption_loop"]
            seen[machine, "files"] += 1
            if hit:
                seen[machine, "sign " + hit[0]["confidence"]] += 1
                print("ordinary file with a sign:", machine, f.name, hit[0]["confidence"], hit[0]["count"])
    for k in sorted(seen):
        print("ordinary", *k, seen[k])


if __name__ == "__main__":
    main(Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3:])
