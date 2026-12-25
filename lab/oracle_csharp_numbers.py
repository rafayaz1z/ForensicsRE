"""LAB ONLY (reva-final-02, G55), in the Ubuntu VM: random C# functions that mix number types -> compiled -> source rebuilt by our tool -> compiled again.
    python3 lab/oracle_csharp_numbers.py WORKDIR SEED COUNT [opt|debug]        needs the .NET SDK (dotnet)
Both programs call every function with the same 24 sets of numbers and print a line for each function (all results or the kind of error); the lines must be equal."""
import os
import random
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.binary import dotnet, dotnet_source, pe  # noqa: E402

INTS = ["int", "uint", "long", "ulong", "byte", "sbyte", "short", "ushort", "char"]
KINDS = INTS + ["int", "uint", "long", "ulong", "double", "float", "bool", "Few", "Big"]
WIDE = {"byte": 1, "sbyte": 1, "short": 2, "ushort": 2, "char": 2, "int": 4, "uint": 4, "long": 8, "ulong": 8}


class Maker:
    def __init__(self, r):
        self.r, self.names = r, {}

    def const(self, kind):
        r = self.r
        n = r.choice([0, 1, 2, 3, 5, 7, 31, 100, 127, 128, 255, 1000, 65535, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, r.randrange(1 << 32), r.randrange(1 << 63)])
        if kind == "bool":
            return r.choice(["true", "false"])
        if kind in ("double", "float"):
            return f"({kind}){r.choice([0.5, 1.25, 3, 1e9, 1e19, 7])}"
        if kind in ("Few", "Big"):
            return f"{kind}.{r.choice('ABC')}"
        return f"unchecked(({kind}){'-' if r.random() < .25 else ''}{n}L)"

    def of(self, kind, depth):
        """An expression of exactly this type."""
        r = self.r
        same = [n for n, k in self.names.items() if k == kind]
        if depth <= 0 or r.random() < .12:
            return r.choice(same) if same and r.random() < .8 else self.const(kind)
        go = lambda k: self.of(k, depth - 1)  # noqa: E731
        any_int = lambda: r.choice(INTS)  # noqa: E731
        if kind == "bool":
            way = r.random()
            if way < .55:
                k = r.choice(INTS + ["double", "int", "uint", "long", "ulong"])
                return f"({go(k)} {r.choice(['<', '>', '<=', '>=', '==', '!='])} {go(k)})"
            if way < .7:
                return f"({go('bool')} {r.choice(['&&', '||', '&', '|', '^', '==', '!='])} {go('bool')})"
            if way < .8:
                return f"(!{go('bool')})"
            k = r.choice(["Few", "Big"])
            return f"(({go(k)} & {go(k)}) {r.choice(['==', '!='])} 0)"
        if kind in ("double", "float"):
            if r.random() < .5:
                return f"({kind}){go(any_int())}"
            return f"({kind})({go(kind)} {r.choice('+-*/')} {go(kind)})"
        if kind in ("Few", "Big"):
            if r.random() < .4:
                return f"({kind}){go(any_int())}"
            return f"({go(kind)} {r.choice('&|^')} {go(kind)})" if r.random() < .8 else f"(~{go(kind)})"
        if kind not in ("int", "uint", "long", "ulong"):
            return f"unchecked(({kind}){go(r.choice(INTS + ['Few', 'Big']))})"
        way = r.random()
        if way < .30:                                                      # another type becomes this one
            return f"unchecked(({kind}){go(r.choice(INTS + ['Few', 'Big']))})"
        if way < .36:
            return f"checked(({kind}){go(any_int())})"
        if way < .42:
            return f"checked({go(kind)} {r.choice('+-*')} {go(kind)})"
        if way < .52:
            return f"({go(kind)} {r.choice(['<<', '>>'])} {go('int')})"
        if way < .56:
            return f"({go('bool')} ? {go(kind)} : {go(kind)})"
        if way < .62 and kind in ("int", "long"):
            return f"(-{go(kind)})"
        if way < .66:
            return f"(~{go(kind)})"
        if way < .72:                                                      # two types meet, C# decides
            small = r.choice({"int": ["short", "byte", "char", "sbyte"], "uint": ["ushort", "byte", "char"], "long": ["int", "uint"], "ulong": ["uint", "byte"]}[kind])
            return f"({go(small)} {r.choice('+-*&|^')} {go(kind)})" if kind != "uint" or small != "int" else go(kind)
        return f"({go(kind)} {r.choice(['+', '-', '*', '/', '%', '&', '|', '^'])} {go(kind)})"

    def function(self, n):
        r = self.r
        kinds = [r.choice(KINDS) for _ in range(4)]
        self.names = {x: k for x, k in zip("abcd", kinds)}
        back = r.choice(KINDS)
        lines = [f"    static {back} F{n}({', '.join(f'{k} {x}' for x, k in zip('abcd', kinds))})", "    {"]
        for i in range(r.randrange(3)):
            k = r.choice(KINDS)
            value = self.of(k, 2)
            lines.append(f"        {k} v{i} = {value};")
            self.names[f"v{i}"] = k
        for _ in range(r.randrange(3)):
            name, k = r.choice(list(self.names.items()))
            way = r.random()
            if way < .45:
                lines.append(f"        if ({self.of('bool', 2)}) {{ {name} = {self.of(k, 2)}; }}")
            elif way < .7 and k in INTS:
                lines.append(f"        {name} {r.choice(['+=', '-=', '*=', '&=', '|=', '^='])} {self.of(k, 1)};" if r.random() < .6 else f"        {name}{r.choice(['++', '--'])};")
            else:
                lines.append(f"        for (int i = 0; i < 3; i++) {{ {name} = {self.of(k, 2)}; }}")
        return "\n".join(lines + [f"        return {self.of(back, 3)};", "    }"]), kinds


def program(seed, count, empty=()):
    r = random.Random(seed)
    m = Maker(r)
    made = [m.function(n) for n in range(count)]
    made = [(re.sub(r'\{.*', '{ return default; }', t, flags=re.S), k) if n in empty else (t, k) for n, (t, k) in enumerate(made)]
    calls = [f'        Try({n}, i => F{n}({", ".join(f"To{k[0].upper() + k[1:]}(i * 4 + {x})" for x, k in enumerate(kinds))}));' for n, (_, kinds) in enumerate(made)]
    parts = [calls[i:i + 100] for i in range(0, len(calls), 100)]
    return f"""using System;
using System.Globalization;
using System.Text;
[Flags] public enum Few : int {{ None = 0, A = 1, B = 0x40000000, C = -2147483648 }}
[Flags] public enum Big : ulong {{ None = 0, A = 1, B = 0x100000000, C = 0x8000000000000000 }}
public static class Made
{{
""" + "\n".join(text for text, _ in made) + """
    static readonly long[] N = { 0, 1, -1, 2, 7, -77, 127, 128, 255, 256, 32767, 32768, 65535, 65536, int.MaxValue, int.MinValue, uint.MaxValue, 4294967296, long.MaxValue, long.MinValue, 123456789, -987654321012, 31, 33 };
    static long At(int i) { return N[(i * 7 + i / 24 * 5) % 24]; }
    static int ToInt(int i) { return unchecked((int)At(i)); }
    static uint ToUint(int i) { return unchecked((uint)At(i)); }
    static long ToLong(int i) { return At(i); }
    static ulong ToUlong(int i) { return unchecked((ulong)At(i)); }
    static byte ToByte(int i) { return unchecked((byte)At(i)); }
    static sbyte ToSbyte(int i) { return unchecked((sbyte)At(i)); }
    static short ToShort(int i) { return unchecked((short)At(i)); }
    static ushort ToUshort(int i) { return unchecked((ushort)At(i)); }
    static char ToChar(int i) { return unchecked((char)At(i)); }
    static double ToDouble(int i) { return At(i) / 4.0; }
    static float ToFloat(int i) { return At(i) / 4f; }
    static bool ToBool(int i) { return At(i) % 2 != 0; }
    static Few ToFew(int i) { return unchecked((Few)At(i)); }
    static Big ToBig(int i) { return unchecked((Big)At(i)); }
    static void Try(int n, Func<int, object> f)
    {
        StringBuilder all = new StringBuilder("F" + n);
        for (int i = 0; i < 24; i++)
        {
            all.Append(' ');
            try { object x = f(i); all.Append(x is char c ? ((int)c).ToString() : x is Enum e ? e.ToString("X") : Convert.ToString(x, CultureInfo.InvariantCulture)); }
            catch (Exception e) { all.Append(e.GetType().Name); }
        }
        Console.WriteLine(all);
    }
""" + "\n".join(f"    static void Part{i}()\n    {{\n" + "\n".join(p) + "\n    }" for i, p in enumerate(parts)) + "\n    public static void Main()\n    {\n" \
        + "\n".join(f"        Part{i}();" for i in range(len(parts))) + "\n    }\n}\n", [t for t, _ in made]


def build(folder: Path, text: str, mode: str):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "p.cs").write_text(text, encoding="utf-8")
    sdk = sorted(Path("/usr/lib/dotnet/sdk").glob("*/Roslyn/bincore/csc.dll"))[-1]
    refs = sorted(Path("/usr/lib/dotnet/packs/Microsoft.NETCore.App.Ref").glob("*/ref/net*"))[-1]
    done = subprocess.run(["dotnet", str(sdk), "-nologo", "-warn:0", "-unsafe", "-nostdlib", *(f"-r:{x}" for x in refs.glob("*.dll")), "-optimize+" if mode == "opt" else "-debug:portable",
                           f"-out:{folder / 'p.dll'}", str(folder / "p.cs")], capture_output=True, text=True)
    runtime = sorted(x.name for x in Path("/usr/lib/dotnet/shared/Microsoft.NETCore.App").iterdir())[-1]
    (folder / "p.runtimeconfig.json").write_text('{"runtimeOptions":{"tfm":"net10.0","framework":{"name":"Microsoft.NETCore.App","version":"' + runtime + '"}}}')
    return done.returncode, done.stdout


def run(folder):
    return subprocess.run(["dotnet", str(folder / "p.dll")], capture_output=True, text=True, env={**os.environ, "DOTNET_TieredPGO": "0"}).stdout.splitlines()


if __name__ == "__main__":
    work, seed, count = Path(sys.argv[1]).resolve() / f"n{sys.argv[2]}", int(sys.argv[2]), int(sys.argv[3])
    for mode in sys.argv[4:5] or ("opt", "debug"):
        text, made = program(seed, count)
        empty = set()
        for _ in range(6):                                                 # C# itself refuses some constants: these functions are left empty
            code, said = build(work / f"{mode}1", text, mode)
            if not code:
                break
            rows = text.splitlines()
            for line in {int(x) for x in re.findall(r"p\.cs\((\d+),", said)}:
                at = next((k for k in range(line - 1, -1, -1) if re.match(r"    static \w+ F\d+\(", rows[k])), None)
                if at is not None:
                    empty.add(int(re.search(r" F(\d+)\(", rows[at])[1]))
            text, made = program(seed, count, empty)
        if code:
            sys.exit("the made program was not compiled:\n" + said[:1500])
        refused = Counter()
        for _ in range(4):
            data = (work / f"{mode}1" / "p.dll").read_bytes()
            p = dotnet.read(data, pe.parse(data))
            ours = "\n".join(dotnet_source.source(p)) + "\n"
            code, said = build(work / f"{mode}2", ours, mode)
            if not code:
                break
            rows, fresh = ours.splitlines(), set()                        # shown, counted and left out, so that the others can be compared
            for line, number, rest in re.findall(r"p\.cs\((\d+),\d+\): error (CS\d+): (.*)", said):
                at = next((k for k in range(int(line) - 1, -1, -1) if re.match(r"    \w+ static .* F\d+\(", rows[k])), None)
                n = int(re.search(r" F(\d+)\(", rows[at])[1]) if at is not None else -1
                if n not in fresh:
                    refused[number] += 1
                    if refused[number] <= 3:
                        print(f"  F{n} {number} {rest[:100]}\n      {rows[int(line) - 1].strip()[:200]}\n      {made[n] if len(made[n]) < 500 else ''}")
                fresh.add(n)
            fresh -= {-1}
            if not fresh:
                break
            empty |= fresh
            text, made = program(seed, count, empty)
            build(work / f"{mode}1", text, mode)
        if code:
            print(f"seed {seed} {mode}: NOT COMPILED", said[:300])
            continue
        old, new = run(work / f"{mode}1"), run(work / f"{mode}2")
        other = [(a, b) for a, b in zip(old, new) if a != b]
        print(f"seed {seed} {mode}: {count - len(empty)} functions, not rebuilt {p.rebuilt['not_rebuilt']}, lines {len(old)} and {len(new)}, different {len(other)}, refused by the compiler {dict(refused)}")
        for a, b in other[:4]:
            n = int(a.split()[0][1:])
            k = next(i for i, (x, y) in enumerate(zip(a.split(), b.split())) if x != y)
            i = ours.index(f" F{n}(")
            print(made[n], "\n  ours:", ours[i - 20:i + 900].split("\n    }\n")[0], f"\n  set {k - 1}: {a.split()[k]} -> {b.split()[k]}")
