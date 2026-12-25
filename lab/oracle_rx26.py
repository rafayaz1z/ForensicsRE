"""LAB ONLY (rx-26, in the VM): what rx-26 added to the rebuilt C#, against ILSpy's text, file by file.
    python3 lab/oracle_rx26.py ILSPY_TYPES.jsonl FILE ...      (the .jsonl comes from lab/ilspy_types.cs, run over the same files)
Two decompilers never write the same text, so names are counted, kind by kind:
  assembly  [assembly: X] and [module: X] by short name        return   [return: X] by short name
  param     [X] inside the parameter list of a declaration      marshal  MarshalAs(UnmanagedType.K) by K, wherever it stands
  security  SecurityAction.A on attribute lines by A            fixed    "fixed T Name[N]" by Name and N
  explicit  members written as Interface.Name (properties, events, methods) by the last two parts of the name
Compiler-made assembly attributes that we leave out on purpose are counted apart (see COMPILER below)."""
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import dotnet, dotnet_source, pe  # noqa: E402

KINDS = ("assembly", "return", "param", "marshal", "security", "fixed", "explicit")
COMPILER = {"CompilationRelaxations", "RuntimeCompatibility", "Debuggable", "UnverifiableCode", "SecurityPermission"}
WORDS = r"(?:(?:public|private|protected|internal|static|virtual|override|abstract|sealed|new|extern|unsafe|readonly|async|partial|ref)\s+)*"


def short(name: str) -> str:
    last = name.rsplit(".", 1)[-1]
    return last[:-9] if last.endswith("Attribute") and len(last) > 9 else last


def split_top(text: str) -> list:
    out, depth, start, quoted = [], 0, 0, False
    for i, ch in enumerate(text):
        if ch == '"' and (i == 0 or text[i - 1] != "\\"):
            quoted = not quoted
        elif not quoted and ch in "([{<":
            depth += 1
        elif not quoted and ch in ")]}>":
            depth -= 1
        elif not quoted and ch == "," and depth == 0:
            out.append(text[start:i])
            start = i + 1
    out.append(text[start:])
    return out


def facts(text: str) -> dict:
    out = {k: Counter() for k in KINDS}
    out["compiler"] = Counter()
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r"\[(assembly|module|return): (.*)\]$", s)
        if m:
            for part in split_top(m[2]):
                n = re.match(r"\s*([\w.]+)", part)
                if n:
                    kind = "return" if m[1] == "return" else "assembly"
                    if kind == "assembly" and short(n[1]) in COMPILER and (short(n[1]) != "SecurityPermission" or "SkipVerification" in part):
                        out["compiler"][m[1] + " " + short(n[1])] += 1
                    else:
                        out[kind][m[1] + " " + short(n[1])] += 1
        for k in re.findall(r"MarshalAs\((?:System\.Runtime\.InteropServices\.)?UnmanagedType\.(\w+)", s):
            out["marshal"][k] += 1
        if s.startswith("[") and "SecurityAction." in s and not s.startswith("[assembly:"):
            out["security"].update(re.findall(r"SecurityAction\.(\w+)", s))
        f = re.match(WORDS + r"fixed ([\w.]+) (\w+)\[(\d+)\];", s)
        if f:
            out["fixed"][f"{f[2]}[{f[3]}]"] += 1
        d = re.match(WORDS + r"(?:event\s+)?[\w.<>\[\],?*]+(?:<[^()]*>)?\s+([\w.<>]+?)\.([\w]+)\s*(\(|\{|$|=>|\[)", s)
        if d and not s.startswith(("[", "return ", "await ")) and "=" not in s.split("(")[0].split("=>")[0] and re.match(r"(\w+\.)*I[A-Z]\w*(<.*>)?$", d[1]):
            out["explicit"][re.sub(r"<.*>", "", d[1]).rsplit(".", 1)[-1] + "." + d[2]] += 1
        h = re.match(WORDS + r"[\w.<>\[\],?*]+\s+[\w.<>]+\s*\((.*)\)\s*(;|\{|$|where|=>)", s)
        if h and not s.startswith(("[", "return ", "if ", "while ", "for", "switch ", "using ", "lock ", "throw ", "yield ", "else", "case ",
                                   "await ", "checked", "fixed ", "goto ", "var ", "new ", "delegate")) and "=" not in s.split("(")[0].split("=>")[0] and "this[" not in s:
            start, depth = s.index("(", h.start(1) - 1), 0
            for end in range(start, len(s)):                      # the parameter list only, up to its own closing bracket
                depth += s[end] == "("
                depth -= s[end] == ")"
                if depth == 0:
                    break
            for part in split_top(s[start + 1:end]):
                out["param"].update(short(x) for x in re.findall(r"\[([A-Za-z_][\w.]*)", part.split("=")[0]))
    return out


theirs = defaultdict(lambda: {k: Counter() for k in KINDS + ("compiler",)})
for line in open(sys.argv[1], encoding="utf-8"):
    row = json.loads(line)
    for k, v in facts(row["text"]).items():
        theirs[row["file"]][k].update(v)
total = {k: [0, 0, 0] for k in KINDS + ("compiler",)}
missing, extra = Counter(), Counter()
for path in sys.argv[2:]:
    data = Path(path).read_bytes()
    try:
        program = dotnet.read(data, pe.parse(data))
        mine = facts("\n".join(dotnet_source.source(program)))
    except Exception as exc:                                     # the lab script says what broke and goes on
        print(f"{Path(path).name}: NOT READ {type(exc).__name__}: {exc}")
        continue
    row = []
    for k in KINDS + ("compiler",):
        a, t = mine[k], theirs[Path(path).name][k]
        total[k][0] += sum(t.values())
        total[k][1] += sum(a.values())
        total[k][2] += sum((a & t).values())
        if k != "compiler":
            missing.update({f"{k} {x}": v for x, v in (t - a).items()})
            extra.update({f"{k} {x}": v for x, v in (a - t).items()})
        row.append(f"{k} {sum((a & t).values())}/{sum(t.values())}/{sum(a.values())}")
    print(Path(path).name + ": " + ", ".join(row))
print("kind: ILSpy, ours, equal")
for k, (t, a, e) in total.items():
    print(f"  {k:9} {t:6} {a:6} {e:6}")
print("only ILSpy (top 30):", missing.most_common(30))
print("only ours (top 30):", extra.most_common(30))
