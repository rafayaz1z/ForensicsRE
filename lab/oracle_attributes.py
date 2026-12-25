"""LAB ONLY (rx-21, in the VM): attributes and events in our rebuilt C# against ILSpy's, file by file.
    python3 lab/oracle_attributes.py ILSPY_TYPES.jsonl FILE ...      (the .jsonl comes from lab/ilspy_types.cs, run over the same files)
Two decompilers never write the same text, so names are compared: every attribute that stands on its own line ("[Obsolete(...)]") by its
short name, and every event by its name. Attributes inside a parameter list or with "return:" are not counted (we do not write them)."""
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import dotnet, dotnet_source, pe  # noqa: E402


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


def facts(text: str) -> tuple:
    attrs, events = Counter(), Counter()
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("[") and not s.startswith(("[return:", "[assembly:", "[module:", "[field:", "[param:")) and s.endswith("]") or \
                s.startswith("[") and "] //" in s:
            body = s[1:s.index("] //")] if "] //" in s else s[1:-1]
            for part in split_top(body):
                name = re.match(r"\s*([\w.]+)", part)
                if name:
                    last = name[1].rsplit(".", 1)[-1]
                    attrs[last[:-9] if last.endswith("Attribute") and len(last) > 9 else last] += 1
        m = re.match(r"(?:(?:public|private|protected|internal|static|virtual|override|abstract|sealed|new|extern|unsafe|readonly)\s+)*event\s+.+?\s+([\w@]+)\s*(?:;|$|\{)", s)
        if m:
            events[m[1].lstrip("@")] += 1
    return attrs, events


theirs = defaultdict(lambda: [Counter(), Counter()])
errors = Counter()
DETAIL = __import__("os").environ.get("DETAIL")              # one name: the types where the counts of that attribute differ
by_type = {}
for line in open(sys.argv[1], encoding="utf-8"):
    row = json.loads(line)
    by_type[(row["file"], row["name"])] = row["text"]
    if row["error"]:
        errors[row["file"]] += 1
    a, e = facts(row["text"])
    theirs[row["file"]][0].update(a)
    theirs[row["file"]][1].update(e)

total = {"attrs ILSpy": 0, "attrs ours": 0, "attrs equal": 0, "events ILSpy": 0, "events ours": 0, "events equal": 0}
missing, extra = Counter(), Counter()
for path in sys.argv[2:]:
    data = Path(path).read_bytes()
    try:
        program = dotnet.read(data, pe.parse(data))
        text = "\n".join(dotnet_source.source(program))
    except Exception as exc:                                     # the lab script says what broke and goes on
        print(f"{Path(path).name}: NOT READ {type(exc).__name__}: {exc}")
        continue
    a, e = facts(text)
    ta, te = theirs[Path(path).name]
    if DETAIL:
        ours_by, name, waiting = defaultdict(list), None, []
        for x in text.splitlines():
            m = re.match(r"(?:class|struct|interface|enum) ([\w.]+)", x)
            if m:
                name = next((n for (f, n) in by_type if f == Path(path).name and (m[1] == re.sub(r"`\d+", "", n) or m[1].startswith(re.sub(r"`\d+", "", n) + "."))), m[1])
                ours_by[name] += waiting
                waiting = []
            if x.startswith("["):                                 # the attributes of a type stand in front of it
                waiting.append(x)
            else:
                ours_by[name].append(x)
        for (f, n), t in by_type.items():
            if f == Path(path).name and facts(t)[0][DETAIL] != facts("\n".join(ours_by[n]))[0][DETAIL]:
                print(f"--- {f} {n}: ILSpy {facts(t)[0][DETAIL]}, ours {facts(chr(10).join(ours_by[n]))[0][DETAIL]}")
                print("ILSPY:", [x.strip() for x in t.splitlines() if DETAIL in x][:4])
                print("OURS:", [x.strip() for x in ours_by[n] if DETAIL in x][:4])
    total["attrs ILSpy"] += sum(ta.values())
    total["attrs ours"] += sum(a.values())
    total["attrs equal"] += sum((a & ta).values())
    total["events ILSpy"] += sum(te.values())
    total["events ours"] += sum(e.values())
    total["events equal"] += sum((e & te).values())
    missing.update(ta - a)
    extra.update(a - ta)
    missing.update({"event " + k: v for k, v in (te - e).items()})
    extra.update({"event " + k: v for k, v in (e - te).items()})
    print(f"{Path(path).name}: attributes {sum((a & ta).values())} equal of ILSpy {sum(ta.values())} / ours {sum(a.values())}; "
          f"events {sum((e & te).values())} equal of ILSpy {sum(te.values())} / ours {sum(e.values())}; ILSpy errors {errors[Path(path).name]}")
print(total)
print("only ILSpy (top 25):", missing.most_common(25))
print("only ours (top 25):", extra.most_common(25))
