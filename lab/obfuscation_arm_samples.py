"""LAB ONLY (Ubuntu VM, reva-final-10, G65): harmless ARM programs with planted signs of obfuscation, each with a plain twin; then our scan of all of them. Nothing is run.
   python3 lab/obfuscation_arm_samples.py NEWFOLDER [FOLDER WITH ORDINARY ARM FILES...]"""
import random
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, obfuscation, pe  # noqa: E402

r = random.Random(10)


def xor(n):
    texts = [f"harmless text number {i}" for i in range(6)]
    keys = [r.randrange(1, 255) for _ in texts]
    head = "#include <stdio.h>\n"
    planted = "".join(f"static unsigned char t{i}[] = {{{','.join(str(c ^ k) for c in (t + chr(0)).encode())}}};\n__attribute__((noinline)) void d{i}(int n) {{ for (int i = 0; i < n; i++) t{i}[i] ^= {k}; puts((char *)t{i}); }}\n"
                      for i, (t, k) in enumerate(zip(texts, keys)))
    main = "int main(int c, char **v) { " + "".join(f"d{i}({len(t)} + c); " for i, t in enumerate(texts)) + "return 0; }\n"
    plain = "".join(f"static unsigned char t{i}[] = \"{t}\", o{i}[64];\n__attribute__((noinline)) void d{i}(int n) {{ for (int i = 0; i < n; i++) o{i}[i] = t{i}[i]; puts((char *)o{i}); }}\n" for i, t in enumerate(texts))
    return head + planted + main, head + plain + main


def flat(n):
    k = r.randrange(12, 40)
    s = [r.randrange(1 << 24, 0xF0000000) for _ in range(k + 1)]
    body = "".join(f"    case {s[i]:#x}u: a = a * {i + 3} + {i}; s = a % 7 ? {s[i + 1]:#x}u : {s[(i + 5) % k]:#x}u; break;\n" for i in range(k))
    main = 'int main(int c, char **v) { printf("%d\\n", work(c)); return 0; }\n'
    vol = "volatile " if n % 2 else ""
    return (f"#include <stdio.h>\n__attribute__((noinline)) int work(int a) {{ {vol}unsigned s = {s[0]:#x}u; for (;;) switch (s) {{\n{body}    default: return a; }} }}\n" + main,
            "#include <stdio.h>\n__attribute__((noinline)) int work(int a) {\n" + "".join(f"  a = a * {i + 3} + {i}; if (a % 7 == 0) a += 5;\n" for i in range(k)) + "  return a; }\n" + main)


def opaque(n):
    j = 'asm volatile("cmp %w0, #5\\n b.eq 1f\\n b.ne 1f\\n .word 0x12345678\\n 1:" :: "r"(c) : "cc");'
    j32 = 'asm volatile("cmp %0, #5\\n beq 1f\\n bne 1f\\n .word 0x12345678\\n 1:" :: "r"(c) : "cc");'
    body = "".join(f"c = c * 3 + {i}; J " for i in range(12))
    head = f"#include <stdio.h>\n#ifdef __aarch64__\n#define J {j}\n#else\n#define J {j32}\n#endif\n#ifdef PLAIN\n#undef J\n#define J\n#endif\n"
    text = head + "int main(int c, char **v) { " + body + 'printf("%d\\n", c); return 0; }\n'
    return text, "#define PLAIN\n" + text


def hashes(n):
    turn, act = r.choice((5, 7, 11, 13, 19)), r.choice("+^")
    peb = ('#ifdef __aarch64__\n  char *peb; __asm__("ldr %0, [x18, #0x60]" : "=r"(peb)); L *head = (L *)(*(char **)(peb + 0x18) + 0x20);\n'
           '#else\n  char *teb; __asm__("mrc p15, 0, %0, c13, c0, 2" : "=r"(teb)); char *peb = *(char **)(teb + 0x30); L *head = (L *)(*(char **)(peb + 0x0c) + 0x14);\n#endif\n')
    top = "typedef struct L { struct L *next, *prev; } L;\nvolatile unsigned out;\n"
    loop = f"__attribute__((noinline)) unsigned hash(const char *s) {{ unsigned h = 0; while (*s) {{ h = (h >> {turn}) | (h << {32 - turn}); h {act}= (unsigned char)*s++; }} return h; }}\n"
    return (top + loop + "int start(void) {\n" + peb + "  int n = 0; for (L *p = head->next; p != head; p = p->next) n += hash((char *)p);\n  return n; }\n",
            top + "int start(void) { int n = 0; for (int i = 0; i < 9; i++) n += out * i; return n; }\n")


BUILDS = {"a64-gcc": ["aarch64-linux-gnu-gcc", "-s"], "a32-gcc": ["arm-linux-gnueabihf-gcc", "-marm", "-s"], "t32-gcc": ["arm-linux-gnueabihf-gcc", "-mthumb", "-s"],
          "a64-clang": ["clang", "--target=aarch64-linux-gnu", "-fuse-ld=lld", "-s"], "a32-clang": ["clang", "--target=arm-linux-gnueabihf", "-marm", "-fuse-ld=lld", "-s"],
          "t32-clang": ["clang", "--target=arm-linux-gnueabihf", "-mthumb", "-fuse-ld=lld", "-s"]}
WINDOWS = {"win-a64": "aarch64-pc-windows-msvc", "win-t32": "thumbv7-pc-windows-msvc"}
WANT = {"xor": "decryption_loop", "flat": "flattened_flow", "opaque": "opaque_jumps", "hashes": "api_hashing"}


def signs(path):
    data = path.read_bytes()
    parsed = pe.parse(data) if data[:2] == b"MZ" else elf.parse(data)
    return {s["id"]: s["confidence"] for s in obfuscation.scan(data, parsed)["signs"]}


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    folder.mkdir()
    found, all_of, extra, missed = Counter(), Counter(), Counter(), defaultdict(list)
    for make in (xor, flat, opaque, hashes):
        for n in range(4):
            for twin, text in zip(("planted", "plain"), make(n)):
                src = folder / f"{make.__name__}{n}-{twin}.c"
                src.write_text(text)
                for name, tool in (WINDOWS if make is hashes else BUILDS).items():
                    for level in ("-O0", "-O1", "-O2", "-Os"):
                        out = folder / f"{src.stem}{level}-{name}"
                        if make is hashes:
                            subprocess.run(["clang", f"--target={tool}", level, "-c", "-w", "-ffreestanding", "-fno-stack-protector", "-o", f"{out}.o", src], check=True)
                            subprocess.run(["lld-link", "/nologo", "/entry:start", "/subsystem:console", "/nodefaultlib", f"/out:{out}", f"{out}.o"], check=True)
                        else:
                            subprocess.run([*tool, level, "-w", "-o", out, src], check=True)
                        got = signs(out)
                        key = make.__name__, name, twin
                        all_of[key] += 1
                        found[key] += WANT[make.__name__] in got
                        if (WANT[make.__name__] in got) != (twin == "planted"):
                            missed[key].append(out.name)
                        extra.update(x for x in got if x != WANT[make.__name__])
    for key in all_of:
        print(f"{key[0]:7} {key[1]:10} {key[2]:8} sign in {found[key]:3} of {all_of[key]:3}  {' '.join(missed[key][:5])}")
    print("other signs in these programs:", dict(extra))
    files = [p for d in sys.argv[2:] for p in Path(d).rglob("*") if p.is_file() and not p.is_symlink()]
    seen, alarms = Counter(), Counter()
    for p in files:
        with open(p, "rb") as f:
            head = f.read(20)
        if head[:4] != b"\x7fELF" or head[18:20] not in (b"\xb7\0", b"\x28\0"):
            continue
        way = "64" if head[18] == 0xB7 else "32"
        seen[way] += 1
        for s, c in signs(p).items():
            alarms[way, s, c] += 1
            print("ordinary:", p, s, c)
    print("ordinary files:", dict(seen), "signs:", {" ".join(k): v for k, v in alarms.items()})
