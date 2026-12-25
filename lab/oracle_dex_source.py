"""LAB ONLY (re-28, in the VM): does the source rebuilt from DEX do the same as the original?

  python3 lab/oracle_dex_source.py behave FOLDER     Java methods -> dex -> our source -> javac again; both programs get the same numbers
  python3 lab/oracle_dex_source.py count FILE.apk... every call and text that dexdump lists must stand in our source as often
"""
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import dex, dex_source  # noqa: E402

SHAPES = """public class Shapes {
  static int a0(int a, int b) { return a > b ? a - b : b - a; }
  static int a1(int a, int b) { int s = 0; for (int i = 0; i < (a & 15); i++) s += i * b; return s; }
  static int a2(int a, int b) { while (b != 0) { int t = a % b; a = b; b = t; } return a; }
  static int a3(int a, int b) { switch (a & 7) { case 0: return b; case 1: return b + 1; case 2: b *= 3; case 3: b ^= 5; break; case 6: b = -b; break; default: b = ~b; } return b + a; }
  static int a4(int a, int b) { switch (a) { case -1000: return 1; case 7: return 2; case 99999: return 3; default: return b >>> 3; } }
  static int a5(int a, int b) { if (a > 0 && b > 0 || a < -100 && b < -100) return a ^ b; return a | b; }
  static int a6(int a, int b) { int n = 0; for (int i = 0; i < 12; i++) { if ((a >> i & 1) == 0) continue; if (i > (b & 15)) break; n += i; } return n; }
  static int a7(int a, int b) { int n = 0; for (int i = 0; i < 6; i++) for (int j = i; j < 6; j++) { if (i * j == (a & 31)) return n; n += j - i; } return n + b; }
  static int a8(int a, int b) { int x = a; int y = b; int t = x; x = y; y = t; x += y << 2; y -= x >> 1; return x * 31 + y; }
  static int a9(int a, int b) { int r = 1; do { r = r * 33 ^ a; a >>>= 3; } while (a != 0); return r - b; }
  static int b0(int a, int b) { return a < 0 ? -1 : a == 0 ? 0 : b < 0 ? 2 : 1; }
  static int b1(int a, int b) { return (byte) a + (short) b + (char) (a ^ b); }
  static int b2(int a, int b) { int d = 100 - a; int e = a / 7 - b % 9; return d * e + 2147483647; }
  static int b3(int a, int b) { try { return a / (b & 3); } catch (ArithmeticException e) { return a + 77; } }
  static int b4(int a, int b) { int s = a; try { s += 5; s = s / (b & 1); s += 9; } catch (ArithmeticException e) { s -= 3; } return s * 2; }
  static int b5(int a, int b) { return a1(a, b) + a2(b, a & 1023 | 1) * a0(a, 3); }
  static int b6(int a, int b) { int n = 0; int x = a; while (x != 1 && n < 60) { x = (x & 1) == 0 ? x / 2 : 3 * x + 1; n++; } return n; }
  static int b7(int a, int b) { int old = a; a = a + b; b = old; return a * 3 + b - old * a; }
  static int b8(int a, int b) { int m = a & 255; int hit = 0; for (int i = 2; i * i <= m; i++) { if (m % i == 0) { hit = i; break; } } return hit == 0 ? m : hit * 1000 + b; }
  static int b9(int a, int b) { int c = a0(a, b); int d = a0(b, 5); return d - c; }
}
"""
NUMBERS = [0, 1, -1, 2, 3, 5, 7, 8, 13, 31, 64, 99, 100, -5, -101, -1000, 255, 256, 1024, 99999, 65535, -32769, 123456789, 2147483647, -2147483648]


def run(*cmd, cwd=None):
    done = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd)
    if done.returncode:
        raise SystemExit(f"{cmd[:3]} failed ({done.returncode}):\n{done.stdout[-1500:]}\n{done.stderr[-3000:]}")
    return done.stdout


def behave(folder):
    box = Path(folder)
    for part in ("one", "two"):
        (box / part).mkdir(parents=True, exist_ok=True)
    names = re.findall(r"static int (\w+)\(", SHAPES)
    main = "public class Main { static final int[] N = {" + ",".join(f"{n}" for n in NUMBERS) + "};\n  public static void main(String[] x) {\n" + \
        "".join(f'    for (int a : N) for (int b : N) {{ String r; try {{ r = "" + Shapes.{n}(a, b); }} catch (RuntimeException e) {{ r = e.getClass().getName(); }} '
                f'System.out.println("{n} " + a + " " + b + " " + r); }}\n' for n in names) + "  }\n}\n"
    (box / "one/Shapes.java").write_text(SHAPES)
    (box / "one/Main.java").write_text(main)
    run("javac", "--release", "8", "-Xlint:-options", "Shapes.java", "Main.java", cwd=box / "one")
    run(*sys.argv[3:], "--dex", f"--output={(box / 'shapes.dex').resolve()}", "Shapes.class", cwd=box / "one")
    d, out, skipped = dex.Dex((box / "shapes.dex").read_bytes()), ["public class Shapes {"], []
    for item in d.classes():
        for m in item["methods"]:
            if m["name"] not in names:
                continue
            rows = dex_source.Method(d, item["name"], m).lines(dex_source.declared(m, item["name"]))
            text = "\n".join(rows)
            if "goto L_" in text:
                skipped.append(m["name"])
                out.append("  " + re.search(rf"static int {m['name']}\(.*", SHAPES)[0])
                continue
            head, _, rest = text.partition("{\n")
            rest = rest.replace(" = the caught exception;", " = 0;").replace("Shapes.", "Shapes.")
            rest = re.sub(r"\} catch \((\S+)\) \{", lambda n: f"}} catch ({n[1]} caught{n.start()}) {{", rest)
            local = sorted(set(re.findall(r"\bv\d+\b", rest)))
            out.append(head + "{\n" + (f"int {', '.join(v + ' = 0' for v in local)};\n" if local else "") + rest)
    (box / "two/Shapes.java").write_text("\n".join([*out, "}"]))
    (box / "two/Main.java").write_text(main)
    run("javac", "Shapes.java", "Main.java", cwd=box / "two")
    one, two = (run("java", "-cp", str(box / p), "Main").splitlines() for p in ("one", "two"))
    wrong = [(a, b) for a, b in zip(one, two) if a != b]
    print(f"methods {len(names)}, rebuilt and compiled again {len(names) - len(skipped)}, with goto (Java has none, not compared) {skipped}")
    print(f"results compared {len(one)}, equal {len(one) - len(wrong)}, different {len(wrong)}", wrong[:4])


def count(paths):
    for path in paths:
        counts, rows = {}, []
        for _, d in dex.open_file(Path(path).read_bytes())["files"]:
            rows += dex_source.source(d, counts)
        text = re.sub(r'''"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)\'''', '""', "\n".join(r.split("    // ")[0] for r in rows))
        theirs, heads = Counter(), Counter()
        dump = subprocess.run(["dexdump", "-d", path], capture_output=True).stdout.decode("utf-8", "replace")
        for m in re.finditer(r"\|[0-9a-f]{4}: invoke-(\w+)(?:/range)? \{[^}]*\}, \S+?\.([^.:\s]+):", dump):
            theirs[m[2]] += m[2] != "<init>"
        ours = Counter(re.findall(r"\.([^\s.()<>]+)\(", re.sub(r"\bnew [^\s()\[]+\(", "(", text)))
        news = len(re.findall(r"(?m)(?<![\w.])(?:new [\w.$-]+|super|this|\S+\.<constructor of [^>]+>)\(", text))
        inits = len(re.findall(r"invoke-direct(?:/range)? \{[^}]*\}, \S+\.<init>:", dump))
        short = {n: (ours[n], k) for n, k in theirs.items() if k and ours[n] != k}
        print(f"{Path(path).name}: {counts}; calls {sum(theirs.values())} in dexdump, in our source {sum(min(ours[n], k) for n, k in theirs.items())}; names whose number differs {len(short)} {dict(list(short.items())[:5])}; "
              f"constructors {inits} in dexdump, {news} in our source", dict(heads) or "")


if sys.argv[1] == "behave":
    behave(sys.argv[2])
else:
    count(sys.argv[2:])
