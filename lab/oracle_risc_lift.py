"""LAB ONLY (rx-05, in the VM): does risc_lift.py say about one instruction what the processor does?
Words are taken from real programs. Each word is run by itself under qemu-user with random registers; next to it the C text of our translation
gets the same registers, and everything is compared: whole numbers, vector registers, and for the ARM family every condition after it.
   python3 lab/oracle_risc_lift.py arm64|arm|thumb|mipsel|mips64el FOLDER MIPSROOTS FILE...      (words with memory or jumps are not run)
"""
import re
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import arm32, elf, mips, pseudo, risc, risc_lift, vectors  # noqa: E402

KIND, OUT, ROOTS, FILES = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]).resolve(), sys.argv[4:]
PER_FORM, TRIES, PART = 3, 60, 400
BITS = 64 if KIND in ("arm64", "mips64el") else 32
CC = "eq ne cs cc mi pl vs vc hi ls ge lt gt le".split()
if KIND == "arm64":
    ARCH, REGS = risc_lift.Arm64(), [f"x{i}" for i in range(28) if i != 18]
    REAL = [f"V{i}{h}" for i in range(32) for h in ("", "h")]
    BUILD, RUN = ["aarch64-linux-gnu-gcc"], ["qemu-aarch64"]
elif KIND in ("arm", "thumb"):
    ARCH, REGS = risc_lift.Arm32(), ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r9", "sl", "fp", "ip", "lr"]
    REAL = [f"S{i}" for i in range(32)] + [f"D{i}" for i in range(16, 32)]
    if KIND == "thumb":
        REGS.remove("lr")                                                 # the test needs it for the way back
    BUILD, RUN = ["arm-linux-gnueabihf-gcc", "-mcpu=cortex-a15", "-mfpu=neon-vfpv4", "-marm"], ["qemu-arm", "-cpu", "max"]
else:
    ARCH = risc_lift.Mips(BITS, False)
    REGS = [n for n in ARCH.names if n not in ("zero", "sp", "gp", "s8", "k0", "k1", "ra")]
    REAL = [f"F{i}" for i in range(32)]
    triple = {"mipsel": "mipsel-linux-gnu", "mips64el": "mips64el-linux-gnuabi64"}[KIND]
    root = ROOTS / f"root_{KIND}"
    lib = root / "usr/lib/gcc" / triple / "12"
    BUILD = ["clang", f"--target={triple}", "-march=" + ("mips64r2" if BITS == 64 else "mips32r2"), *(["-mfp32", "-modd-spreg"] if BITS == 32 else []), "-fuse-ld=lld", f"--sysroot={root}", f"-B{lib}", f"-L{lib}", "-Wl,-z,execstack", "-fno-pic", "-mno-abicalls"][:-2]
    RUN = [f"qemu-{KIND}", "-L", str(root)]
WORD = "u64" if BITS == 64 else "u32"


def words():
    """(bytes, step, effects) of every form, at most PER_FORM each."""
    seen, left = {}, {}
    for name in FILES:
        data = Path(name).read_bytes()
        parsed = elf.parse(data)
        for s in parsed["sections"]:
            if not s["flags_value"] & 4 if "flags_value" in s else "X" not in str(s.get("flags", "")):
                continue
            code = data[s["offset"]:s["offset"] + s["size"]]
            at, state = 0, (KIND == "thumb", ())
            while at + 4 <= len(code):
                word = code[at:at + 4]
                step, _ = ARCH.step(word + b"\0\0\0\0", 0, 0x10000, state)
                at += step.size if KIND == "thumb" else 4
                form = (step.name, *(type(o).__name__ if type(o) is not str else "r" if o in REGS or o.lower() in REGS else re.sub(r"0x[0-9a-f]+|[0-9.]+e?[-+]?", "", o) if "." not in o or o[0] == "#" else re.sub(r"^v\d+|\[\d+\]", "", o) for o in step.operands))
                if len(seen.get(form, ())) >= PER_FORM or word[:step.size] in seen.get(form, ()) or step.name == "(bad)" or step.cond:
                    continue
                try:
                    if ARCH.way(step)[0] != "next" or step.name in ("adr", "adrp"):
                        continue
                    effects = ARCH.lift(step)
                except risc_lift.Unlifted:
                    left[step.name] = left.get(step.name, 0) + 1
                    continue
                flat = repr(effects)
                used = set(re.findall(r"'v', '(\w+)'", flat)) | {r for e in effects for r in e[1:] if type(r) is str}
                if not effects or "'load'" in flat or "'store'" in flat or not used - {"before"} <= {*REGS, *REAL, "hi", "lo", "fcc0"} or "asm" in flat[:8] or " pc" in step.text:
                    continue
                seen.setdefault(form, {})[word[:step.size]] = step, effects
    return [(w, *x) for row in seen.values() for w, x in row.items()], left


def text(e):
    return pseudo.text(e, True)


def run_part(n: int, part: list) -> str:
    """One C program for some of the words."""
    asm, calls, lines = [], [], []
    for i, (word, step, effects) in enumerate(part):
        value = int.from_bytes(word, "little")
        inst = (f".inst.n {value:#x}" if len(word) == 2 else f".inst.w {value & 0xFFFF:#06x}{value >> 16:04x}") if KIND == "thumb" else f".4byte {value:#x}" if "mips" in KIND else f".inst {value:#x}"
        asm.append(stub(i, inst))
        calls.append(f"extern void asm_{i}(void *); static void text_{i}(State *s, u8 *cond) {{")
        sets, flags, compared = [], None, None

        def known(x):
            if x[0] != "cond":
                return x
            return risc.flag_condition(("sub", 4, ("v", "cmpa", 4), ("v", "cmpb", 4)), x[1]) or ("rel", "==" if x[1] == "vc" else "!=", pseudo.k(0, 4), pseudo.k(0, 4), False)

        def free(e):
            return risc.rebuild(e, known)
        for e in effects:
            if e[0] == "set":
                sets.append((e[1], free(e[2])))
            elif e[0] == "pair":
                v = free(e[3])
                sets += [(e[1], pseudo.cut(v, 4)), (e[2], pseudo.cut(pseudo.op(">>", v, pseudo.k(32, 1), 8), 4))]
            elif e[0] == "flags":
                flags = (*e[1:3], free(e[3]), free(e[4]))
            elif e[0] == "fcmp":
                compared = "float", e[1], free(e[2]), free(e[3])
            elif e[0] == "pick":
                flags = "pick", free(e[1]), (*e[2][:2], free(e[2][2]), free(e[2][3])), e[3]
        if flags and flags[0] != "none" and KIND != "thumb" or flags and KIND == "thumb":
            for j, cc in enumerate(CC):
                c = risc.flag_condition(flags, cc) if flags[-1] != "before" else None
                calls.append(f"cond[{j}] = {text(c) if c else 2};")
        else:
            calls.append("memset(cond, 2, 14);")
        _ = compared
        for j, (r, e) in enumerate(sets):
            calls.append(f"u64 n{j} = (u64)({text(e)});")
        calls += [f"{r} = n{j};" for j, (r, _) in enumerate(sets)] + ["}"]
        lines.append(f'{{asm_{i}, text_{i}, "{step.text.replace(chr(34), chr(39))}"}}')
    body = "\n".join(calls)
    names = {**{r: f"s->r[{i}]" for i, r in enumerate(REGS)}, **({"hi": "s->hi", "lo": "s->lo"}), "fcc0": "s->fcc", "cmpa": "s->cmpa", "cmpb": "s->cmpb"}
    v_type = "u64" if ARCH.float_size == 8 else "u32"
    for i, r in enumerate(REAL):
        names[r] = f"s->v[{i}]" if r[0] != "D" else f"*(u64a *)&s->v[{32 + 2 * (i - 32)}]"
    body = re.sub(r"\b(\w+)\b", lambda m: names.get(m[1], m[1]), body)
    count = 64
    words_used = set(re.findall(r"\w+", body))
    head = "\n".join([pseudo.HEAD[1], *pseudo.HEAD[2:]]) if len(pseudo.HEAD) > 1 else ""
    head += "\n" + "\n".join(vectors.head(body + "\n b64 b32 f64_ f32_")) + "\n" + "\n".join(t for x, t in risc.HELPERS.items() if x in words_used)
    program = f"""#define _GNU_SOURCE
#include <stdio.h>
#include <signal.h>
#include <setjmp.h>
#include <string.h>
{head}
typedef u64 u64a __attribute__((aligned(4), may_alias));
double fma(double, double, double); float fmaf(float, float, float);
typedef struct {{ {WORD} r[{len(REGS)}]; {WORD} hi, lo, flags, keep; {v_type} v[{count}] __attribute__((aligned(16))); u32 cmpa, cmpb, fcc; }} State;
{body}
asm({chr(10).join('"' + line + chr(92) + 'n"' for line in ";".join(asm).split(";"))});
static struct {{ void (*real)(void *); void (*ours)(State *, u8 *); const char *name; }} list[] = {{ {", ".join(lines)} }};
static u64 seed = 88172645463325252ull;
static u64 next(void) {{ seed ^= seed << 13; seed ^= seed >> 7; return seed ^= seed << 17; }}
static const double odd[] = {{0, -0.0, 1, -1, 2.5, 1e10, -3e20, 1e-9, 7, 1.0 / 0.0, 0.0 / 0.0}};
int main(void) {{
  static State a, b;
  int good = 0, left = 0;
  static char room[65536];
  stack_t own = {{.ss_sp = room, .ss_size = sizeof room}};
  sigaltstack(&own, 0);
  struct sigaction act = {{.sa_handler = stopped, .sa_flags = SA_ONSTACK | SA_NODEFER}};
  sigaction(SIGILL, &act, 0); sigaction(SIGSEGV, &act, 0); sigaction(SIGTRAP, &act, 0); sigaction(SIGBUS, &act, 0); sigaction(SIGFPE, &act, 0);
  for (unsigned n = 0; n < sizeof list / sizeof *list; n++) {{
    volatile int bad = 0;
    int why = sigsetjmp(back, 1);
    if (why) {{ left++; printf("NOT RUN %s: signal %d\\n", list[n].name, why); continue; }}
    for (int t = 0; t < {TRIES} && !bad; t++) {{
      memset(&a, 0, sizeof a);
      for (int i = 0; i < {len(REGS)}; i++) {{ a.r[i] = t % 4 == 0 ? next() % 70 : t % 4 == 1 ? -(next() % 40) : next(); {"a.r[i] = (long)(int)a.r[i];" if KIND == "mips64el" else ""} }}
      a.hi = next(); a.lo = next();
      for (int i = 0; i < {count}; i++) a.v[i] = next();
      if (t % 3 == 0) for (int i = 0; i < {count} / {1 if v_type == "u64" else 2}; i++) {{ double d = t % 2 ? odd[next() % 11] : (double)(i64)next() / 3e15; memcpy((char *)a.v + 8 * i, &d, 8); }}
      if (t % 3 == 1) for (int i = 0; i < {count} * {2 if v_type == "u64" else 1}; i++) {{ float d = t % 2 ? odd[next() % 11] : (float)(i64)next() / 3e15f; memcpy((char *)a.v + 4 * i, &d, 4); }}
      if (t % 6 == 5) for (int i = 0; i < {count}; i++) a.v[i] = {"a.v[i] & 0x1f1f1f1f1f1f1f1full" if v_type == "u64" else "a.v[i] & 0x1f1f1f1f"};
      a.cmpa = next() % 3; a.cmpb = next() % 3;
      {flags_c()}
      b = a;
      single = {int(KIND == "mips64el")} && (strstr(list[n].name, ".s") || strstr(list[n].name, ".w") || strstr(list[n].name, "mtc1"));   // the upper half is not defined
      u8 cond[14];
      memset(cond, 2, 14);
      list[n].real(&a);
      list[n].ours(&b, cond);
      int same = !memcmp(a.r, b.r, sizeof a.r) && {"(a.hi == b.hi && a.lo == b.lo && a.fcc == b.fcc) &&" if "mips" in KIND else ""} same_real(&a, &b);
      {conditions() if "mips" not in KIND else ""}
      if (!same) {{ bad = 1; printf("DIFFERENT %s  (try %d)\\n", list[n].name, t); }}
    }}
    good += !bad;
  }}
  printf("good %d\\n", good);
  return 0;
}}
"""
    program = program.replace("int main(void) {", f"""static int single;
static sigjmp_buf back;
static void stopped(int s) {{ siglongjmp(back, s); }}
static int same_real(State *a, State *b) {{ for (int i = 0; i < {count}; i++) if (a->v[i] != b->v[i]) {{
  {v_type} x = a->v[i], y = b->v[i]; double dx, dy; float fx[2], fy[2]; int w = i & ~1;
  {"memcpy(&dx, &a->v[i], 8); memcpy(&dy, &b->v[i], 8); memcpy(fx, &x, 8); memcpy(fy, &y, 8);" if v_type == "u64" else "memcpy(&dx, &a->v[w], 8); memcpy(&dy, &b->v[w], 8); memcpy(fx, &x, 4); memcpy(fy, &y, 4); fx[1] = fy[1] = 0;"}
  int both = dx != dx && dy != dy, floats = 1; for (int j = 0; j < 2; j++) floats &= !memcmp(fx + j, fy + j, 4) || (fx[j] != fx[j] && fy[j] != fy[j]);
  if (!both && !floats && !(single && !memcmp(fx, fy, 4) | (single && fx[0] != fx[0] && fy[0] != fy[0]))) return 0; }} return 1; }}
int main(void) {{""", 1)
    path = OUT / f"lift_{KIND}_{n}.c"
    path.write_text(program, encoding="utf-8")
    made = subprocess.run([*BUILD, "-static" if "mips" not in KIND else "-no-pie", "-O1", "-w", "-std=gnu17", "-fwrapv", "-fno-builtin", "-fno-strict-aliasing", "-ffp-contract=off", "-o", path.with_suffix(""), path, *(["-lm"] if "mips" not in KIND else [str(next(root.glob("lib/*/libm.so.6")))])], capture_output=True, text=True)
    if made.returncode:
        return "NOT COMPILED " + made.stderr[:1500]
    done = subprocess.run([*RUN, path.with_suffix("")], capture_output=True, text=True, timeout=100)
    return done.stdout + (f"exit {done.returncode} {done.stderr[-300:]}" if done.returncode else "")


def flags_c() -> str:
    """The flags before the instruction are those of comparing cmpa with cmpb."""
    n, z, c, v = "((int)(a.cmpa - a.cmpb) < 0)", "(a.cmpa == a.cmpb)", "(a.cmpa >= a.cmpb)", "0"
    return f"a.flags = ({WORD}){n} << 31 | ({WORD}){z} << 30 | ({WORD}){c} << 29 | {v};" if "mips" not in KIND else ""


def conditions() -> str:
    """Every condition from the flags the processor left."""
    return """{ int N = a.flags >> 31 & 1, Z = a.flags >> 30 & 1, C = a.flags >> 29 & 1, V = a.flags >> 28 & 1;
      u8 real[14] = {Z, !Z, C, !C, N, !N, V, !V, C && !Z, !C || Z, N == V, N != V, !Z && N == V, Z || N != V};
      for (int j = 0; j < 14; j++) same &= cond[j] == 2 || !cond[j] == !real[j]; }"""


def stub(i: int, inst: str) -> str:
    """The function that fills the registers, does the one instruction and stores the registers."""
    n = len(REGS)
    if KIND == "arm64":
        load = [f"ldr {r}, [x28, #{8 * j}]" for j, r in enumerate(REGS)]
        low, high = [(f"ldp q{j}, q{j + 1}, [x9], #32" if False else f"ldr q{j}, [x28, #{base_v() + 16 * j}]") for j in range(32)], [f"str q{j}, [x28, #{base_v() + 16 * j}]" for j in range(32)]
        return ";".join([f".global asm_{i}", f"asm_{i}:", "sub sp, sp, #192", "stp x19, x20, [sp]", "stp x21, x22, [sp, #16]", "stp x23, x24, [sp, #32]", "stp x25, x26, [sp, #48]", "stp x27, x28, [sp, #64]", "stp d8, d9, [sp, #80]", "stp d10, d11, [sp, #96]",
                         "stp d12, d13, [sp, #112]", "stp d14, d15, [sp, #128]", "stp x29, x30, [sp, #144]", "mov x28, x0", f"ldr x9, [x28, #{8 * (n + 2)}]", "msr nzcv, x9", *low, *load, inst, *(x.replace("ldr", "str") for x in load), "mrs x9, nzcv",
                         f"str x9, [x28, #{8 * (n + 2)}]", *high, "ldp x19, x20, [sp]", "ldp x21, x22, [sp, #16]", "ldp x23, x24, [sp, #32]", "ldp x25, x26, [sp, #48]", "ldp d8, d9, [sp, #80]", "ldp d10, d11, [sp, #96]", "ldp d12, d13, [sp, #112]",
                         "ldp d14, d15, [sp, #128]", "ldp x29, x30, [sp, #144]", "ldp x27, x28, [sp, #64]", "add sp, sp, #192", "ret"])
    if KIND in ("arm", "thumb"):
        load = [f"ldr {r}, [r8, #{4 * j}]" for j, r in enumerate(REGS)]
        go = [f".thumb", inst, *(["nop"] if inst.startswith(".inst.n") else []), "bx pc", "nop", ".arm"]
        middle = [f"add ip, r8, #{4 * n}", "ldr r0, [r8, #0]", *[]]
        _ = middle
        work = [inst] if KIND == "arm" else ["blx 9f"]
        thumb = [] if KIND == "arm" else ["b 8f", ".thumb", ".thumb_func", "9:", inst, "bx lr", ".balign 4", ".arm", "8:"]
        _ = go
        regs = load if KIND == "arm" else [x for x in load if " lr," not in x]
        return ";".join([".syntax unified", ".arm", f".global asm_{i}", f".type asm_{i}, %function", f"asm_{i}:", "push {r4-r11, lr}", "vpush {d8-d15}", "mov r8, r0", f"ldr r1, [r8, #{4 * (n + 2)}]", "msr APSR_nzcvq, r1", f"add r1, r8, #{base_v()}",
                         "vldmia r1!, {d0-d15}", "vldmia r1, {d16-d31}", *regs, *work, *(x.replace("ldr", "str") for x in regs), "mrs r1, APSR", f"str r1, [r8, #{4 * (n + 2)}]", f"add r1, r8, #{base_v()}", "vstmia r1!, {d0-d15}", "vstmia r1, {d16-d31}",
                         "vpop {d8-d15}", "pop {r4-r11, pc}", *thumb])
    w, ld, sd = BITS // 8, "ld" if BITS == 64 else "lw", "sd" if BITS == 64 else "sw"
    real = {name: f"${j}" for j, name in enumerate(ARCH.names)}
    load = [f"{ld} {real[r]}, {w * j}($30)" for j, r in enumerate(REGS)]
    step, count = ("dc1", 32) if BITS == 64 else ("wc1", 32)
    keep = [*range(16, 24), 30, 31, 28]
    save = [f"{sd} ${r}, {8 * j}($29)" for j, r in enumerate(keep)] + [f"sdc1 $f{r}, {88 + 8 * j}($29)" for j, r in enumerate(range(20, 32, 2 if BITS == 32 else 1))]
    back = [x.replace(sd + " ", ld + " ", 1).replace("sdc1", "ldc1") for x in save]
    fcc = base_v() + 64 * ARCH.float_size + 8
    return ";".join([".set push", ".set noreorder", ".set noat", ".set nomacro", f".global asm_{i}", f".type asm_{i}, @function", f"asm_{i}:", f"addiu $29, $29, -256" if BITS == 32 else "daddiu $29, $29, -256", *save, "move $30, $4",
                     f"{ld} $8, {w * n}($30)", f"{ld} $9, {w * (n + 1)}($30)", "mthi $8", "mtlo $9", "ctc1 $0, $25",
                     *(f"l{step} $f{j}, {base_v() + ARCH.float_size * j}($30)" for j in range(count)), *load, inst, *(x.replace(ld + " ", sd + " ", 1) for x in load), "mfhi $8", "mflo $9", f"{sd} $8, {w * n}($30)", f"{sd} $9, {w * (n + 1)}($30)",
                     *(f"s{step} $f{j}, {base_v() + ARCH.float_size * j}($30)" for j in range(count)), "cfc1 $8, $25", "andi $8, $8, 1", f"sw $8, {fcc}($30)", *back, "jr $31", "addiu $29, $29, 256" if BITS == 32 else "daddiu $29, $29, 256", ".set pop"])


def base_v() -> int:
    """Where v[] stands in State."""
    return ((len(REGS) + 4) * BITS // 8 + 15) // 16 * 16


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    todo, left = words()
    good = 0
    for n in range(0, len(todo), PART):
        out = run_part(n // PART, todo[n:n + PART])
        good += int((re.search(r"good (\d+)", out) or [0, 0])[1])
        for line in out.splitlines():
            if not line.startswith("good"):
                print("  ", line[:260])
    names = {s.name for _, s, _ in todo}
    print(f"{KIND}: {len(todo)} words of {len(names)} instructions run, {good} give the same result in all {TRIES} tries")
    print("not translated (words in these files, first of each form):", " ".join(f"{n}:{c}" for n, c in sorted(left.items(), key=lambda x: -x[1])[:60]))
    _ = arm32, mips, struct
