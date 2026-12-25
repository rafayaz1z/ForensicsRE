"""Undo what a C# compiler makes of lambdas, iterators, async methods and filters (gap G55, rx-08). Used by dotnet_source.py.

Analogy: the compiler cuts a method with pauses ("yield return", "await") into a board game: a field number says where to go on next
time. Here the squares are laid in their old order again and the field number is taken away.

Every step needs the exact shape a compiler writes. When something does not fit, Unfit is raised and the method is shown as it is stored,
with the helper classes of the compiler: longer, but right.
"""
from __future__ import annotations

import re
import struct

from .dotnet import NotReadable

STATE, CURRENT, BUILDER, CLOSURE, UNPIN = "state__", "current__", "builder__", "closure__", "unpin__"
PROMISE, DISPOSE = "promise__", "dispose__"           # rx-21: the two extra fields of an async iterator
LEFT = re.compile(rf"<>(?=\w)(?![fopyzA]__|[AF]\{{)|CS\$<>|<\w+>[bdg]__|\b(?:{STATE}|{CURRENT}|{BUILDER}|{CLOSURE}|{UNPIN}|{PROMISE}|{DISPOSE})\b")     # must not stand in a finished method


class Unfit(ValueError):
    """The shape is not one this module knows."""


def bare(text: str) -> str:
    """The name of a class without type arguments and without & or *: A<T>.<>c__DisplayClass1<T>& is A.<>c__DisplayClass1."""
    text, before = text.rstrip("&*"), None
    while text != before:
        before, text = text, re.sub(r"(?<=\w)<[^<>]*>", "", text)
    return text


def helpers(program, type_name) -> dict:
    """{name of a helper class: {"kind": closure, cache or state; "index"; "methods": {name: item}; "fields": [(name, type)]}}"""
    if not hasattr(program, "helper_classes"):
        program.helper_classes = {}
        rows = {}
        for k, owner in program.field_owner.items():
            rows.setdefault(owner, []).append(k)
        for entry in program.types:
            last = entry["name"].rsplit("/", 1)[-1]
            if not last.startswith(("<", "CS$<>")) or last.startswith("<Module>"):
                continue
            index = int(entry["token"], 16) & 0xFFFFFF
            try:
                names = {program._string(program._row(0x04, k)[1]): k for k in rows.get(index, [])}
            except (NotReadable, struct.error, IndexError):              # a damaged file: the class stays as it is stored
                continue
            methods = {m["name"]: m for m in entry["methods"]}
            kind = "state" if "<>1__state" in names and "MoveNext" in methods else "cache" if "<>9" in names or last.startswith("<>O") else \
                "closure" if "DisplayClass" in last else "data" if "PrivateImplementationDetails" in last else "other"
            program.helper_classes[bare(type_name(entry["name"]))] = {"kind": kind, "index": index, "methods": methods, "fields": names, "token": entry["token"]}
    return program.helper_classes


def pointer_end(text: str, start: int) -> int:
    """Where the type of a function pointer that starts here ends: method void *(int32); start itself for every other text."""
    if not text.startswith("method ", start) or (k := text.find(" *(", start)) < 0:
        return start
    depth = 0
    for i in range(k + 2, len(text)):
        depth += (text[i] == "(") - (text[i] == ")")
        if depth == 0:
            return i + 1
    return start


def field_rows(program, info: dict, type_name) -> list:
    """[(name, type)] of the fields of a helper class, as the class names them."""
    if "rows" not in info:
        info["rows"] = []
        for name, k in info["fields"].items():
            program.owner_type = (0x02, info["index"])
            shown = program._member(0x04, k).partition("::")[0]
            depth, cut, start = 0, len(shown), pointer_end(shown, 0)
            for i, c in enumerate(shown):
                if i < start:                                             # reva-final-02: the type of a function pointer holds spaces
                    continue
                depth += (c in "<([") - (c in ">)]")
                if c == " " and depth == 0:
                    cut = i
                    break
            info["rows"].append((name, type_name(shown[:cut])))
    return info["rows"]


# ---- one instruction after the other: [offset, name, text, value]

def _word(step) -> str:
    word = step[1].split("    //")[0]
    return word[:-2] if word.endswith(".s") else word


def without_caches(steps: list) -> list:
    """A lambda is kept in a field after its first use ("if the field is empty, make it"). Only the making is left."""
    out, i = [], 0

    def shape(*words):
        return len(steps) >= i + len(words) and all(_word(s) == w for s, w in zip(steps[i:], words))
    jumps = {}
    for s in steps:
        for v in s[3] if isinstance(s[3], (list, tuple)) else [s[3]] if _word(s).startswith(("b", "leave")) else []:
            jumps[v] = jumps.get(v, 0) + 1
    while i < len(steps):
        s = steps[i]
        helper = _word(s) == "ldsfld" and re.search(r"::(?:<>9__|CS\$<>|<\d+>__)", s[2])
        if helper and shape("ldsfld", "dup", "brtrue", "pop"):
            j = next((k for k in range(i + 4, min(i + 9, len(steps))) if _word(steps[k]) == "stsfld"), None)
            extra = j is not None and _word(steps[j - 1]).startswith("stloc") and _word(steps[j + 1]).startswith("ldloc")      # ... dup; stloc V; stsfld; ldloc V
            made, end = (j - 1 - extra, j + 1 + extra) if j else (0, 0)
            if j and _word(steps[made]) == "dup" and _word(steps[made - 1]) == "newobj" and steps[j][3] == s[3] and steps[i + 2][3] == steps[end][0]:
                kept = [list(x) for x in steps[i + 4:made]]
                kept[0][0] = s[0]
                jumps[steps[end][0]] -= 1
                out += kept
                i = end
                continue
        if helper and shape("ldsfld", "brtrue"):
            j = next((k for k in range(i + 2, min(i + 7, len(steps))) if _word(steps[k]) == "stsfld"), None)
            if j and _word(steps[j - 1]) == "newobj" and steps[j][3] == s[3]:
                after = j + 1 + (_word(steps[j + 1]) == "br")
                if steps[i + 1][3] == steps[after][0] and _word(steps[after]) == "ldsfld" and steps[after][3] == s[3] and \
                        jumps.get(steps[after][0], 0) == after - j:
                    kept = [list(x) for x in steps[i + 2:j]]
                    kept[0][0] = s[0]
                    out += kept
                    i = after + 1
                    continue
        # the same inside a helper class: X; ldfld; dup; brtrue L; pop; X; (make it); dup; stloc V; stfld; ldloc V; L:
        k = next((k for k in (1, 2, 3) if i + k < len(steps) and _word(steps[i + k]) == "ldfld" and "::<>9__" in steps[i + k][2]), None)
        if k and [_word(x) for x in steps[i + k + 1:i + k + 4]] == ["dup", "brtrue", "pop"] and \
                [x[1:] for x in steps[i:i + k]] == [x[1:] for x in steps[i + k + 4:i + k + 4 + k]]:
            p = i + k + 4
            j = next((n for n in range(p, min(p + 16, len(steps))) if _word(steps[n]) == "stfld"), None)
            if j and steps[j][3] == steps[i + k][3] and _word(steps[j - 2]) == "dup" and _word(steps[j - 3]) == "newobj" and steps[i + k + 2][3] == steps[j + 2][0]:
                kept = [list(x) for x in steps[p + k:j - 2]]
                kept[0][0] = s[0]
                out += kept
                i = j + 2
                continue
        out.append(list(s))
        i += 1
    for s in out:
        if _word(s) == "ldsfld" and re.search(r"<>c[^:]*::<>9$", s[2]):
            s[1:] = ["ldnull", "", None]                                 # the one object that only carries lambdas
    return out


def filter_start(steps: list, at: int) -> tuple | None:
    """The common start of a filter: is it the wanted exception? (index of the first step behind it, token of the type)"""
    i = next((k for k, s in enumerate(steps) if s[0] == at), None)
    if i is None or [_word(s) for s in steps[i:i + 6]] != ["isinst", "dup", "brtrue", "pop", "ldc.i4.0", "br"] or steps[i + 2][3] != steps[i + 6][0]:
        return None
    return i, steps[i][3]


# ---- statements: lists of nodes as in dotnet_source.py

def inside(node) -> list:
    if node[0] == "try":
        return [node[1], *(h[1] for h in node[2])]
    return [node[2]] if node[0] in ("loop", "fixed") else [node[2], node[3]] if node[0] == "ifelse" else [c[1] for c in node[2]] if node[0] == "cases" else []


def walk(items: list):
    """Every list of statements, outer ones first."""
    yield items
    for x in items:
        for part in inside(x):
            yield from walk(part)


def short_returns(items: list) -> None:
    """"V = x; goto L" with "L: return V;" is "return x;"."""
    ends = {}
    for part in walk(items):
        for i, x in enumerate(part):
            if x[0] == "label":
                j = next((k for k in range(i + 1, len(part)) if part[k][0] != "label"), None)
                m = re.fullmatch(r"return (?:ref )?(V_\d+);", part[j][1]) if j is not None and part[j][0] == "s" else None
                if m:
                    ends[x[1]] = m[1]
                elif j is not None and part[j] == ["s", "return;"]:
                    ends[x[1]] = ""
    for part in walk(items):
        i = 0
        while i < len(part):
            x = part[i]
            if x[0] == "goto" and x[1] in ends:
                name = ends[x[1]]
                if not name:
                    part[i] = ["s", "return;"]
                elif i and part[i - 1][0] == "s" and part[i - 1][1].startswith(name + " = "):
                    part[i - 1:i + 1] = [["s", "return " + part[i - 1][1][len(name) + 3:]]]
                    continue
            i += 1


TEST = re.compile(r"\(?(\w+)(?: ([+-]) \(?(-?\d+)\)?)?\)?(?: (==|!=|<=|>=|<|>) \(?(-?\d+)\)?)?")


def _known(text: str, names: set, state: int):
    """Value of a test on the state number, or None when it is about something else."""
    unsigned = "(uint)" in text
    m = TEST.fullmatch(text.replace("(uint)", ""))
    if not m or m[1] not in names:
        return None
    value = state + (int(m[3]) * (1 if m[2] == "+" else -1) if m[2] else 0)
    if not m[4]:
        return value
    b = int(m[5])
    if unsigned:
        value, b = value & 0xFFFFFFFF, b & 0xFFFFFFFF
    return {"==": value == b, "!=": value != b, "<=": value <= b, ">=": value >= b, "<": value < b, ">": value > b}[m[4]]


def _state_names(items: list) -> set:
    names = {STATE}
    for part in walk(items):
        for x in part:
            m = re.fullmatch(r"(V_\d+|tmp\d+|var tmp\d+) = " + STATE + ";", x[1]) if x[0] == "s" else None
            if m:
                names.add(m[1].replace("var ", ""))
    for part in walk(items):
        for x in part:
            m = re.fullmatch(r"(V_\d+) = (\w+);", x[1]) if x[0] == "s" else None
            if m and m[2] in names:
                names.add(m[1])
    return names


def _places(items: list) -> dict:
    return {x[1]: i for i, x in enumerate(items) if x[0] == "label"}


def _land(items: list, names: set, state: int) -> int:
    """Where a call with this state number gets to: the first statement that is not about the number."""
    i, place, steps = 0, _places(items), 0
    names = set(names)
    while i < len(items) and steps < 5000:
        steps += 1
        x, to = items[i], None
        if x[0] == "goto":
            to = x[1]
        elif x[0] == "if":
            v = _known(x[1].text, names, state)
            if v is None:
                return i
            if v:
                to = x[2]
        elif x[0] == "switch":
            v = _known(x[1], names, state)
            if v is None:
                return i
            if 0 <= v < len(x[2]):
                to = x[2][int(v)]
        elif x[0] == "s" and (m := re.fullmatch(r"(?:var )?(\w+) = (\w+);", x[1])) and m[2] in names:
            names.add(m[1])
        elif x[0] != "label":
            return i
        if to is None:
            i += 1
        elif to in place:
            i = place[to]
        else:
            raise Unfit("a jump out of the list of states")
    if i >= len(items):
        return i
    raise Unfit("the states go in a circle")


def iterator(items: list, finallies: dict) -> list:
    """The flat statements of MoveNext as the body of the iterator. finallies: {name of a helper method: its statements}."""
    short_returns(items)
    names = _state_names(items)
    marks, yields = iter(range(0xF00000, 0xFFFFFF)), []
    for i, x in enumerate(items):                                         # current = X; state = k; return true
        if x[0] == "s" and x[1].startswith(CURRENT + " = "):
            j = i + 1
            m = re.fullmatch(STATE + r" = (-?\d+);", items[j][1]) if j < len(items) and items[j][0] == "s" else None
            if not m or items[j + 1:j + 2] != [["s", "return true;"]]:
                raise Unfit("a yield of another shape")
            yields.append((i, int(m[1])))
    starts = {}
    for state in {0, *(k for _, k in yields)}:
        starts[state] = _land(items, names, state)
    labels = {}
    for i in sorted(set(starts.values()), reverse=True):                  # from behind, so that the places in front stay
        new = next(marks)
        items.insert(i, ["label", new])
        labels.update({k: new for k, v in starts.items() if v == i})
        yields = [(y + (y >= i), k) for y, k in yields]
    for i, k in sorted(yields, reverse=True):
        items[i:i + 3] = [["s", "yield return " + items[i][1][len(CURRENT) + 3:]], ["goto", labels[k]]]
    items.insert(0, ["goto", labels[0]])
    _reached(items)
    back = {m[1] for part in walk(items) for x in part if x[0] == "s" and (m := re.fullmatch(r"return (V_\d+);", x[1]))}
    for name in back:                                                     # every "return true" was a yield: what is left can only be false
        for part in walk(items):
            if ["s", name + " = true;"] in part or any(x[0] == "s" and x[1].startswith(name + " = ") and x[1] != name + " = false;" for x in part):
                raise Unfit("a result of another shape")
            part[:] = [["s", "return false;"] if x == ["s", f"return {name};"] else x for x in part if x != ["s", name + " = false;"]]
    place = _places(items)
    for i, x in enumerate(items):                                         # yield break inside try: all finally blocks run
        if x == ["s", "this.System.IDisposable.Dispose();"]:
            after = items[i + 1] if i + 1 < len(items) else [""]
            k = place.get(after[1], len(items)) if after[0] == "goto" else i + 1
            while k < len(items) and items[k][0] == "label":
                k += 1
            if items[k:k + 1] != [["s", "return false;"]]:
                raise Unfit("an early end of another shape")
            items[i:i + 2] = [["s", "yield break;"], ["nothing"]]
    items[:] = [x for x in items if x[0] != "nothing"]
    place, calls = _places(items), [["s", f"this.{name}();"] for name in finallies]
    for i, x in enumerate(items):                                         # the same, with the calls of the finally blocks one by one
        k, passed, steps = place.get(x[1], len(items)) if x[0] == "goto" else len(items), 0, 0
        while k < len(items) and steps < 100 and (items[k][0] in ("label", "goto") or items[k] in calls):
            passed, steps = passed + (items[k] in calls), steps + 1
            k = place.get(items[k][1], len(items)) if items[k][0] == "goto" else k + 1
        if passed and items[k:k + 1] == [["s", "return false;"]]:
            items[i] = ["s", "yield break;"]
    _reached(items)
    _regions(items, finallies, set(labels.values()))
    out = items
    for part in walk(out):
        part[:] = [x for x in part if not (x[0] == "s" and re.fullmatch(STATE + r" = -?\d+;|(?:var )?\w+ = " + STATE + ";", x[1]))]
    for part in walk(out):
        for i, x in enumerate(part):
            if x[0] == "s" and x[1] == "return false;":
                part[i] = ["s", "yield break;"]
            elif x[0] == "s" and (STATE in x[1] or CURRENT in x[1] or x[1].startswith("return")):
                raise Unfit("the number of the state is used in another way")
    return out


def _reached(items: list) -> None:
    """Takes away what no way leads to: the list of states at the start."""
    place, seen, todo = _places(items), set(), [0]
    while todo:
        i = todo.pop()
        if i in seen or i >= len(items):
            continue
        seen.add(i)
        x = items[i]
        ends = x[0] == "goto" or x[0] == "s" and x[1].startswith(("return", "throw", "yield break"))
        targets = [y[-1] for part in walk([x]) for y in part if y[0] in ("goto", "if")] + [t for part in walk([x]) for y in part if y[0] == "switch" for t in y[2]]
        todo += [place[t] for t in targets if t in place] + ([] if ends else [i + 1])
    items[:] = [x for i, x in enumerate(items) if i in seen]


def _regions(items: list, finallies: dict, landings: set) -> None:
    """try with finally: "state = -3" opens it, the call of a helper method closes it."""
    def opens(i):
        m = re.fullmatch(STATE + r" = (-?\d+);", items[i][1]) if items[i][0] == "s" else None
        return int(m[1]) if m and int(m[1]) not in (-1, -2) else None

    def reached(i):
        while i and items[i - 1][0] == "label":
            i -= 1
            if items[i][1] in landings:
                return True
        return False
    begins = [i for i in range(len(items)) if opens(i) is not None and not reached(i)]
    todo = []
    for name in finallies:
        closes = [i for i, x in enumerate(items) if x == ["s", f"this.{name}();"]]
        if closes:
            todo.append((closes[0], closes, name))
    taken = set()
    plan = []
    for first, closes, name in sorted(todo):
        start = max((b for b in begins if b < first and b not in taken), default=None)
        if start is None:
            raise Unfit("the start of a try block was not found")
        taken.add(start)
        plan.append((start, closes, name))
    if len(taken) != len(begins):
        raise Unfit("a state number without a try block")
    for start, closes, name in sorted(plan, key=lambda p: -p[0]):         # inner ones start later
        mark = [["s", f"this.{name}();"]]
        ends = [i for i, x in enumerate(items) if x == mark[0] and i > start]
        last = ends[-1]
        body = items[start + 1:last]
        labels = {x[1] for part in walk(body) for x in part if x[0] == "label"}
        for x in (y for part in walk(items[:start] + items[last:]) for y in part):
            if x[0] in ("goto", "if") and x[-1] in labels or x[0] == "switch" and labels & set(x[2]):
                raise Unfit("a jump into a try block")
        clean, left = [], set()
        for i, x in enumerate(body):
            if x == mark[0]:
                after = body[i + 1] if i + 1 < len(body) else [""]
                if after[0] == "goto" and after[1] not in labels or after[0] == "s" and after[1].startswith("return"):
                    left.add(i + 1)
                    continue
                raise Unfit("a try block that ends in the middle")
            # leaving without the call of the helper would be another program
            if i not in left and (x[0] in ("goto", "if") and x[-1] not in labels or x[0] == "s" and x[1].startswith("return")):
                raise Unfit("a jump out of a try block without its end")
            clean.append(x)
        items[start:last + 1] = [["try", clean, [("finally", finallies[name])]]]


def _outer_try(items: list, carrier: str) -> None:
    for x in items:                                                       # the outer try only carries errors into the task
        if x[0] == "try" and len(x[2]) == 1 and any(carrier + ".SetException(" in s[1] for s in x[2][0][1] if s[0] == "s"):
            at = items.index(x)
            items[at:at + 1] = x[1]
            return
    raise Unfit("the outer try block was not found")


def _lead(items: list, i: int) -> int:
    """The first place at or after i that is not a label, following plain jumps."""
    place, steps = _places(items), 0
    while i < len(items) and steps < 100:
        steps += 1
        if items[i][0] == "label":
            i += 1
        elif items[i][0] == "goto" and items[i][1] in place:
            i = place[items[i][1]]
        else:
            return i
    return i


def _lead_deep(items: list, part, i, label=None, names=()) -> list | None:
    """rx-26: the first statement reached from part[i] (or from a label), following labels, plain jumps (out of try blocks too) and,
    when names are given, settings of the state number."""
    where = {x[1]: (p, n) for p in walk(items) for n, x in enumerate(p) if x[0] == "label"}
    if label is not None:
        if label not in where:
            return None
        part, i = where[label]
    for _ in range(200):
        if part is None or i >= len(part):
            return None
        x = part[i]
        if x[0] == "label" or x[0] == "s" and (m := re.fullmatch(r"(\w+) = -?\d+;", x[1])) and m[1] in names:
            i += 1
        elif x[0] == "goto" and x[1] in where:
            part, i = where[x[1]]
        else:
            return x
    return None


def _land_deep(items: list, names: set, state: int) -> tuple:
    """rx-26: (id of the list, place) where a call with this state number gets to, into try blocks too."""
    part = items
    for _ in range(20):
        i = _land(part, names, state)
        if i < len(part) and part[i][0] == "try":
            part = part[i][1]
            continue
        return id(part), i
    raise Unfit("the states go in a circle")


def async_iterator(items: list) -> list:
    """rx-21: MoveNext of an async iterator (IAsyncEnumerable). It is an async method whose pauses for "yield return" hand the value over
    through promiseOfValueOrEnd: current = X; state = k; promise.SetResult(true). The end: builder.Complete(); promise.SetResult(false)."""
    _outer_try(items, PROMISE)
    names = _state_names(items)
    yields = []                                                           # rx-26: also a yield inside a try block (part, statement, length, state)
    for part in walk(items):
        for i, x in enumerate(part):
            if x[0] == "s" and x[1].startswith(CURRENT + " = "):
                j = i + 1
                while j < len(part) and part[j][0] == "s" and (m := re.fullmatch(r"(\w+) = (-?\d+);", part[j][1])) and m[1] in names and m[1] != STATE:
                    j += 1
                m = re.fullmatch(STATE + r" = (-?\d+);", part[j][1]) if j < len(part) and part[j][0] == "s" else None
                if not m:
                    if re.fullmatch(r"null|0|false|default\(.*\)|'\\0'|0\.0f?", x[1][len(CURRENT) + 3:-1]):
                        continue                                          # current is emptied (at the end, or before an await): taken away below
                    raise Unfit("a yield of another shape")
                if _lead_deep(items, part, j + 1) != ["s", PROMISE + ".SetResult(true);"]:
                    raise Unfit("a yield of another shape")
                yields.append((part, x, j + 1 - i, int(m[1])))
    if not yields:
        raise Unfit("an async iterator without a yield")
    starts = {k: _land_deep(items, names, k) for _, _, _, k in yields}
    labels, marks = {}, iter(range(0xF00000, 0xFFFFFF))
    for where in set(starts.values()):
        labels[where] = next(marks)
    for (pid, at), new in sorted(labels.items(), key=lambda w: -w[0][1]):
        part = next(p for p in walk(items) if id(p) == pid)
        part.insert(at, ["label", new])
    for part, x, length, k in yields:
        a = next(i for i, y in enumerate(part) if y is x)
        part[a:a + length + 1] = [["s", "yield return " + x[1][len(CURRENT) + 3:]], ["goto", labels[starts[k]]]]
    place = _places(items)
    for i, x in enumerate(items):                                         # the end of the method
        if x == ["s", PROMISE + ".SetResult(false);"]:
            items[i] = ["s", "yield break;"]
            if items[i + 1:i + 2] == [["s", "return;"]]:
                items[i + 1] = ["nothing"]
        elif x == ["s", BUILDER + ".Complete();"] or x[0] == "s" and x[1].startswith(CURRENT + " = ") and not x[1].startswith("yield"):
            items[i] = ["nothing"]
    items[:] = [x for x in items if x[0] != "nothing"]
    for i, x in enumerate(items):                                         # the end also empties the kept variables: state = -2; a = null; ...
        if x == ["s", "yield break;"]:
            k = i - 1
            while k >= 0:                                                 # reva-final-02: structures too, and the joined token of two callers
                if items[k][0] == "s" and re.fullmatch(r"\w+ = (?:null|default\(.*\));", items[k][1]):
                    k -= 1
                elif k > 3 and items[k][0] == "label" and items[k - 3][0] == "if" and items[k - 3][2] == items[k][1] and (m := re.fullmatch(r"(\w+) == null", items[k - 3][1].text)) \
                        and items[k - 2:k] == [["s", f"{m[1]}.Dispose();"], ["s", f"{m[1]} = null;"]]:
                    k -= 4
                else:
                    break
            if k >= 0 and items[k] == ["s", STATE + " = -2;"]:
                for n in range(k + 1, i):
                    items[n] = ["nothing"]
    items[:] = [x for x in items if x[0] != "nothing"]
    items = _after_try(items)
    for part in reversed(list(walk(items))):
        _late_finally(part)
    _stops(items)
    _reached(items)
    while items and items[-1][0] == "label":
        items.pop()
    for part in walk(items):                                              # current is emptied before an await, inside try blocks too
        part[:] = [x for x in part if not (x[0] == "s" and re.fullmatch(CURRENT + r" = (?:null|0|false|default\(.*\)|'\\0'|0\.0f?);", x[1]))]
    text = "\n".join(x[1] for part in walk(items) for x in part if x[0] == "s")
    if re.search(rf"\b(?:{STATE}|{CURRENT}|{PROMISE}|{DISPOSE})\b", text):
        raise Unfit("the number of the state is used in another way")
    return items


def _late_finally(part: list) -> None:
    """reva-final-02: a finally block with an await in it is kept by the compiler as
        kept = null; try { ... } catch (Exception ex) { kept = ex; } L: the finally block; if (kept != null) throw it again;
    With yields inside the try block it must become a finally block again: only then it also runs when the caller stops early."""
    for i in range(len(part) - 1, -1, -1):
        x = part[i]
        if x[0] != "try" or len(x[2]) != 1 or not str(x[2][0][0]).startswith("catch ("):
            continue
        lines = [y for y in x[2][0][1] if y[0] != "label"]
        if len(lines) not in (2, 3) or any(y[0] != "s" for y in lines[:2]) or any(y[0] != "goto" for y in lines[2:]):
            continue
        one, two = (re.fullmatch(r"(\w+) = (\w+);", y[1]) for y in lines[:2])
        if not one or not two or two[2] != one[1] or not str(x[2][0][0]).endswith(f" {one[2]})"):
            continue
        kept = two[1]
        j = next((k for k in range(i + 1, len(part)) if part[k][0] == "s" and re.fullmatch(r"(?:var )?\w+ = " + kept + ";", part[k][1])), None)
        if j is None or j + 1 >= len(part) or part[j + 1][0] != "if" or part[j + 1][1].text != part[j][1].split(" = ")[0].removeprefix("var ") + " == null":
            continue
        end = next((k for k in range(j + 2, len(part)) if part[k] == ["label", part[j + 1][2]]), None)
        again = part[j + 2:end] if end is not None else []
        if not any(y[0] == "s" and re.search(r"ExceptionDispatchInfo\.Capture\(\w+\)\.Throw\(\);$", y[1]) for y in again) or any(y[0] not in ("s", "if", "label") for y in again):
            continue
        first = i + 1
        while first < j and part[first][0] == "label":
            first += 1
        last = part[first:j]
        own = {y[1] for q in walk(last) for y in q if y[0] == "label"}
        mine = {t for q in walk(last) for y in q for t in ([y[-1]] if y[0] in ("goto", "if") else y[2] if y[0] == "switch" else [])}
        others = {t for q in [part[:i + 1] + part[j:], *(w for y in part[:i + 1] + part[j:] for z in inside(y) for w in walk(z))] for y in q
                  for t in ([y[-1]] if y[0] in ("goto", "if") else y[2] if y[0] == "switch" else [])}
        if mine - own or others & own or any(y[0] == "s" and y[1].startswith(("return", "yield")) for q in walk(last) for y in q):
            raise Unfit("a finally block with an await of another shape")
        part[i:end] = [["try", x[1], [("finally", last)]], *part[i + 1:first]]
        k = i - 1
        while k >= 0 and (part[k][0] == "label" or part[k][0] == "s" and re.fullmatch(r"\w+ = (?:null|0);", part[k][1])):
            if part[k] == ["s", f"{kept} = null;"]:
                del part[k]
                break
            k -= 1


def _stops(items: list) -> None:
    """reva-final-02: "if (stopped) goto X" behind a yield or a finally block, and "stopped = true; goto X" for yield break. The compiler sends them from the
    end of one finally block to the next one and to the end of the method: that is what a yield break does by itself, so it may be written that way.
    Anything else on that way is another program."""
    where = {x[1]: (p, n) for p in walk(items) for n, x in enumerate(p) if x[0] == "label"}
    up = {id(q): (p, n) for p in walk(items) for n, x in enumerate(p) for q in inside(x)}

    def ends(label) -> bool:
        part, i = where.get(label, (None, 0))
        for _ in range(500):
            if part is None:
                return False
            if i >= len(part):
                part, i = up.get(id(part), (None, 0))
                i += 1
                continue
            x = part[i]
            if x[0] == "goto" or x[0] == "if" and x[1].text == DISPOSE:
                part, i = where.get(x[-1], (None, 0))
            elif x[0] == "label" or x[0] == "if" and x[1].text == "!" + DISPOSE:
                i += 1
            else:
                return x == ["s", "yield break;"]
        return False
    new = []
    for part in walk(items):
        for i, x in enumerate(part):
            after = part[i + 1] if i + 1 < len(part) else [""]
            if x[0] == "if" and x[1].text == DISPOSE:
                fits, put = ends(x[2]), [["nothing"]]
            elif x[0] == "if" and x[1].text == "!" + DISPOSE:
                fits, put = after[0] == "goto" and ends(after[1]), [["goto", x[2]], ["nothing"]]
            elif x == ["s", DISPOSE + " = true;"]:
                fits, put = after[0] == "goto" and ends(after[1]), [["s", "yield break;"], ["nothing"]]
            else:
                continue
            if not fits:
                raise Unfit("a stop of another shape (inside try or finally)")
            new.append((part, i, put))
    for part, i, put in new:
        part[i:i + len(put)] = put
    for part in walk(items):
        part[:] = [x for x in part if x[0] != "nothing"]


def asynchronous(items: list) -> list:
    """The statements of MoveNext, with its own try blocks already as nodes, as the body of the async method."""
    _outer_try(items, BUILDER)
    return _after_try(items)


def _after_try(items: list) -> list:
    names = _state_names(items)
    for part in walk(items):
        _awaits(part)
    for part in walk(items):
        part[:] = [x for x in part if not (x[0] == "s" and re.fullmatch(r"V_\d+ = default\([\w.]*Awaiter\b.*\);", x[1]))]
    told = {}                                                             # "run the finally blocks" is true when nothing pauses any more
    for part in walk(items):
        for x in part:
            if x[0] == "s" and (m := re.match(r"(V_\d+) = (.*);$", x[1], re.S)):
                told.setdefault(m[1], set()).add(m[2])
    text = "\n".join(x[1] if x[0] == "s" else x[1].text if x[0] == "if" else "" for part in walk(items) for x in part)
    for name in (n for n, values in told.items() if values == {"true"}):
        uses = sum(x[0] == "if" and x[1].text in (name, "!" + name) for part in walk(items) for x in part)
        sets = sum(x == ["s", name + " = true;"] for part in walk(items) for x in part)
        if uses + sets == len(re.findall(rf"\b{name}\b", text)):
            for part in walk(items):
                part[:] = [["goto", x[2]] if x[0] == "if" and x[1].text == name else x for x in part
                           if not (x == ["s", name + " = true;"] or x[0] == "if" and x[1].text == "!" + name)]
    for part in walk(items):
        i = 0
        while i < len(part):
            x = part[i]
            if x[0] == "if" and (v := _known(x[1].text, names, -1)) is not None:
                part[i:i + 1] = [["goto", x[2]]] if v else []
                continue
            if x[0] == "switch" and (v := _known(x[1], names, -1)) is not None:
                part[i:i + 1] = [["goto", x[2][int(v)]]] if 0 <= v < len(x[2]) else []
                continue
            if x[0] == "s" and (re.fullmatch(STATE + r" = (?:-?\d+|\w+);|(?:var )?\w+ = " + STATE + ";", x[1]) or
                                (m := re.fullmatch(r"(\w+) = (?:-?\d+|\w+);", x[1])) and m[1] in names):
                del part[i]
                continue
            if x[0] == "s" and x[1].startswith(BUILDER + ".SetResult("):
                value = x[1][len(BUILDER) + 11:-2]
                if part[i + 1:i + 2] == [["s", "return;"]]:
                    del part[i + 1]
                part[i] = ["s", f"return {value};" if value else "return;"]
            i += 1
    short_returns(items)
    return items


def _awaits(part: list) -> None:
    """w = X.GetAwaiter(); if (w.IsCompleted) goto L; (come back later) L: ... w.GetResult() ... is: ... await X ..."""
    i = 0
    while i < len(part):
        x = part[i]
        m = re.fullmatch(r"(?:var )?(\w+) = (.*)\.GetAwaiter\(\);", x[1], re.S) if x[0] == "s" else None
        if not m:
            i += 1
            continue
        name, what = m[1], m[2]
        j = i + 1                                                         # values that wait on the stack meanwhile
        while j < len(part) and part[j][0] == "s" and re.fullmatch(r"stack\w+ = [\w.]+;", part[j][1]):
            j += 1
        test = part[j] if j < len(part) else [""]
        if test[0] != "if" or test[1].text not in (f"{name}.IsCompleted", f"!{name}.IsCompleted"):
            i += 1                                                        # an awaiter that the program uses itself
            continue
        place = _places(part)
        if test[1].text[0] == "!":
            raise Unfit("an await of another shape")
        after = place.get(test[2])
        if after is None or after < i:
            raise Unfit("an await of another shape")
        use = after
        while use < len(part) and (part[use][0] == "label" or part[use][0] == "s" and f"{name}.GetResult()" not in part[use][1]):
            use += 1
        if use >= len(part) or f"{name}.GetResult()" not in (part[use][1] if part[use][0] == "s" else part[use][1].text if part[use][0] == "if" else ""):
            raise Unfit("the result of an await was not found")
        value = f"await {what if re.fullmatch(r'[^ ]*|new .*', what, re.S) else f'({what})'}"
        text = part[use][1] if part[use][0] == "s" else part[use][1].text
        call = f"{name}.GetResult()"
        if any(x[0] != "label" for x in part[after:use]):                 # X was worked out before these lines
            first = f"awaited{after}_{name[2:]}"
            part.insert(after + 1, ["s", f"var {first} = {value};"])
            use, value = use + 1, first
        new = value + ";" if text == call + ";" else text.replace(call, value if re.fullmatch(r"(?:var )?[\w.]+ = " + re.escape(call) + ";", text) else f"({value})", 1)
        if part[use][0] == "s":
            part[use] = ["s", new]
        else:
            part[use][1].text, part[use][1].value = new, None
        part[i:after] = part[i + 1:j]
        # a second look at the same place: X itself can hold another await
