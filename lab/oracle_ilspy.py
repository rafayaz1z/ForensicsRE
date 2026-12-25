"""LAB ONLY (re-18, in the VM): our rebuilt C#-like source against ILSpy's decompiler, method by method.
    python3 lab/oracle_ilspy.py ILSPY.jsonl FILE ...      (the .jsonl comes from lab/ilspy_oracle.cs, run over the same files)
Two decompilers never write the same text, so facts are compared: the texts in quotes, the names that are called, the numbers, how many loops,
catch, finally, throw and switch there are."""
import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import dotnet, dotnet_source, pe  # noqa: E402

WORDS = {"if", "while", "for", "foreach", "switch", "catch", "return", "lock", "using", "fixed", "typeof", "sizeof", "default", "checked", "unchecked", "new", "base",
         "this", "stackalloc", "else", "do", "ref", "out", "throw", "case", "in", "is", "as", "goto", "bool", "byte", "char", "double", "float", "int", "long",
         "object", "sbyte", "short", "string", "uint", "ulong", "ushort", "void", "decimal"}


def facts(text: str) -> dict:
    texts = Counter()

    def keep(m):
        raw = m[0]
        if raw[0] == "'":
            return " 'c' "
        try:
            raw = re.sub(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{1,4})|([0abfnrtv]))", lambda x: chr(int(x[1] or x[2], 16)) if x[1] or x[2] else
                         {"0": "\0", "a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}[x[3]], raw)
        except ValueError:
            pass
        texts[re.sub(r"\\(.)", r"\1", raw)] += 1
        return ' "" '

    text = re.sub(r"//[^\n]*(?=\n)|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'", lambda m: "" if m[0][:2] == "//" else keep(m), text)
    calls = Counter(x for x in re.findall(r"([A-Za-z_]\w*)(?:<[\w., \[\]<>]*>)?\(", text) if x not in WORDS)
    count = lambda word: len(re.findall(rf"\b{word}\b", text))  # noqa: E731
    return {"texts": texts, "calls": calls, "loops": count("while") + count("for") + count("foreach"), "catch": count("catch"), "finally": count("finally"),
            "throw": count("throw"), "switch": count("switch"), **({"await": count("await"), "yield return": len(re.findall(r"\byield\s+return\b", text)),
            "lambdas": text.count("=>")} if UNDO else {})}


UNDO = sys.argv[1] == "--undo"                 # rx-08: ILSpy ran with UNDO=1; methods that the compiler made are left out
if UNDO:
    del sys.argv[1]
theirs = {}
for line in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines():
    row = json.loads(line)
    theirs[row["file"], row["token"]] = row
total, same, both, examples = Counter(), Counter(), 0, {}
for path in sys.argv[2:]:
    data = Path(path).read_bytes()
    try:
        program = dotnet.read(data, pe.parse(data))
    except dotnet.NotReadable as exc:
        print(Path(path).name, "not read:", exc)
        continue
    for t in program.types:
        for m in t["methods"]:
            row = theirs.get((Path(path).name, int(m["token"], 16)))
            if not m["rva"] or not row or UNDO and ("<" in m["name"] or "<" in t["name"]):
                continue
            total["methods with IL"] += 1
            body, why = dotnet_source.method(program, m)
            total["not rebuilt by us"] += body is None
            total["not rebuilt by ILSpy"] += bool(row["error"])
            if body is None or row["error"]:
                continue
            if UNDO and not re.search(r"\bawait\b|\byield\b|=>", row["text"] + "\n".join(body)):
                continue
            both += 1
            inside = row["text"][row["text"].find("\n{") + 1 if not row["text"].startswith("{") else 0:]
            ours, other = facts("\n".join(body) + "\n"), facts(inside + "\n")
            for key in ours:
                if ours[key] == other[key]:
                    same[key] += 1
                else:
                    examples.setdefault(key, []).append((Path(path).name, m["token"], ours[key], other[key]))
            same["all"] += ours == other
print(dict(total), "compared", both)
for key in ("all", "texts", "calls", "loops", "catch", "finally", "throw", "switch", *(("await", "yield return", "lambdas") if UNDO else ())):
    print(f"  {key:8} equal in {same[key]} of {both} ({100 * same[key] / max(both, 1):.2f}%)")
for key, rows in examples.items():
    if key == "calls":
        sugar = Counter()
        for *_, a, b in rows:
            sugar[", ".join(sorted("-" + x for x in (a - b))) + " | " + ", ".join(sorted("+" + x for x in (b - a)))] += 1
        print("  kinds of call differences (- ours only, + ILSpy only):", sugar.most_common(25))
    for name, token, a, b in rows[:: max(len(rows) // 5, 1)][:5]:
        print(f"  {key}: {name} {token}", f"ours only {dict(a - b)} ILSpy only {dict(b - a)}" if type(a) is Counter else f"ours {a} ILSpy {b}")
