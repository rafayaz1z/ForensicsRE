"""Simple Java-like source from bytecode (plan Stage 1b, re-14). Works like dotnet_source.py and uses its jump structuring.

Rebuilt: expressions, calls, if, else, while, do, switch, try, catch, finally, synchronized, text joining, lambdas, and the generic
types of declarations (re-17). Not rebuilt, with the reason: bytecode this reader does not know. It is a reading aid, not the
original source.
"""
from __future__ import annotations

import re
import struct
import time
from bisect import bisect_left
from collections import Counter

from . import java
from .dotnet_source import E, _as, _compare, _not, render, structure
from .java import ARRAYS, JavaClass, NotReadable, kind, signature

TIME_LIMIT = 40.0
LETTER = {"i": "int", "l": "long", "f": "float", "d": "double", "a": "Object", "b": "byte", "c": "char", "s": "short"}
BASIC = set(LETTER.values()) | {"bool"}
MATH = {"add": ("+", 7), "sub": ("-", 7), "mul": ("*", 8), "div": ("/", 8), "rem": ("%", 8), "shl": ("<<", 6), "shr": (">>", 6),
        "ushr": (">>>", 6), "and": ("&", 4), "or": ("|", 2), "xor": ("^", 3)}
TEST = {"eq": "==", "ne": "!=", "lt": "<", "ge": ">=", "gt": ">", "le": "<="}
BACK = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}
BLANK = {"int": "0", "long": "0L", "float": "0f", "double": "0.0", "bool": "false", "byte": "0", "char": "0", "short": "0"}
WIDE = {"long", "double"}


def name_of(text: str) -> str:
    return (kind(text)[0] if text.startswith("[") else text.replace("/", ".")).replace("$", ".")


def inner(type_: str) -> str:
    """The names used while rebuilding: boolean is bool (as in dotnet_source), java.lang.String is String."""
    base, dims = type_.replace("[]", ""), type_.count("[]")
    base = {"boolean": "bool", "java.lang.String": "String", "java.lang.Object": "Object"}.get(base, base.replace("$", "."))
    return base + "[]" * dims


def shown(type_: str) -> str:
    return re.sub(r"^bool\b", "boolean", type_) if type_ != "?" else "Object"


def own_name(name: str) -> str:
    """lambda$main$0 becomes lambda_main_0: the compiler makes names with $ itself, and the two would clash."""
    return name.replace("$", "_") if name.startswith("lambda$") else name


# --- generic types: what the Signature attribute says; only declarations use it, the code works with the plain classes
def _generic(text: str, at: int) -> tuple:
    """One type of a signature as Java writes it, and where it ends."""
    c = text[at:at + 1]
    if c == "[":
        inside, at = _generic(text, at + 1)
        return inside + "[]", at
    if c == "T":
        end = text.index(";", at)
        return text[at + 1:end], end + 1
    if c != "L":
        return kind(text, at)
    out, at = "", at + 1
    while text[at] != ";":
        if text[at] == "<":
            parts, at = [], at + 1
            while text[at] != ">":
                mark = text[at]
                if mark == "*":
                    parts.append("?")
                    at += 1
                    continue
                word, at = _generic(text, at + (mark in "+-"))
                parts.append({"+": "? extends ", "-": "? super "}.get(mark, "") + word)
            out, at = out + f"<{', '.join(parts)}>", at + 1
        else:
            out, at = out + (text[at] if text[at] not in "/$" else "."), at + 1
    return out, at + 1


def _letters(text: str) -> tuple:
    """The part <T extends X> in front of a signature, the names in it, and where it ends."""
    if text[:1] != "<":
        return "", [], 0
    at, out, words = 1, [], []
    while text[at] != ">":
        end = text.index(":", at)
        word, at, bounds = text[at:end], end, []
        while text[at] == ":":
            at += 1
            if text[at] == ":":
                continue
            bound, at = _generic(text, at)
            bounds.append(bound)
        bounds = [b for b in bounds if b != "java.lang.Object"]
        words.append(word)
        out.append(word + (" extends " + " & ".join(bounds) if bounds else ""))
    return f"<{', '.join(out)}>", words, at + 1


def _signature(c: JavaClass, attributes: dict) -> str | None:
    raw = attributes.get("Signature")
    return c.text(int.from_bytes(raw[:2], "big")) if raw and len(raw) == 2 else None


def generic_class(c: JavaClass, line: str) -> str:
    """The first line of a class with its generic types."""
    text = _signature(c, c.attributes)
    if not text:
        return line
    head, _, at = _letters(text)
    types = []
    while at < len(text):
        word, at = _generic(text, at)
        types.append(word)
    if len(types) != 1 + len(c.interfaces):
        raise NotReadable("the generic types do not fit")
    front = line.split(" extends ")[0].split(" implements ")[0]
    face = bool(c.flags & 0x200)
    above = f" extends {types[0]}" if not face and types[0] != "java.lang.Object" else ""
    return front + head + above + (f" {'extends' if face else 'implements'} {', '.join(types[1:])}" if types[1:] else "")


def generic_method(c: JavaClass, m: dict) -> tuple | None:
    """(letters in front, types of the parameters, type of the result, names of the letters)."""
    text = _signature(c, m["attributes"])
    if not text:
        return None
    head, words, at = _letters(text)
    at, params = at + 1, []
    while text[at] != ")":
        word, at = _generic(text, at)
        params.append(word)
    result = _generic(text, at + 1)[0]
    return (head, params, result, words) if len(params) == len(signature(m["type"])[0]) else None


class _Mixed(Exception):
    """A slot without a stored name holds objects of different classes; the method is read again with Object and casts."""


def _fit(e: E, wanted: str) -> str:
    """Like _as, and an Object gets the cast that the bytecode does not need but Java source does."""
    if e.type == "Object" and wanted not in BASIC and wanted not in ("Object", "?", "void"):
        return f"({shown(wanted)}) {e.at(8.5)}"
    return _as(e, wanted)


def _plain_step(step) -> tuple:
    """iload_3 and iload 3 are the same: (name, slot or None)."""
    name, value = step[1], step[2]
    m = re.fullmatch(r"([ilfda](?:load|store))(?:_(\d)|_w)?", name)
    if m:
        return m[1], int(m[2]) if m[2] else value[0]
    return (name, value[0]) if name in ("iinc", "ret") else (name.removesuffix("_w") if name != "ldc_w" else "ldc", None)


def _same_steps(steps: list, index: dict, a: int, b: int, count: int) -> bool:
    """Do the same instructions stand at a and at b? Slots may differ if they differ in the same way everywhere."""
    if max(a, b) + count > len(steps):
        return False
    slots = {}
    for i in range(count):
        x, y = steps[a + i], steps[b + i]
        (name, slot), (other, slot2) = _plain_step(x), _plain_step(y)
        if name != other or (slot is None) != (slot2 is None):
            return False
        if slot is not None:
            if slots.setdefault(slot, slot2) != slot2 or x[2][1:] != y[2][1:]:
                return False
        elif name.startswith(("if", "goto")) or name.endswith("switch"):
            one, two = ([t for _, t in z[2][0]] + [z[2][1]] if name.endswith("switch") else [z[2][0]] for z in (x, y))
            over = steps[b + count] if b + count < len(steps) else (0, "", ())
            if len(one) != len(two) or any(
                    index.get(p, -9) - a != index.get(q, -9) - b and p != q            # below: the compiler shortens a jump to a jump
                    and not (index.get(p, -9) - a == count and over[1].startswith("goto") and over[2][0] == q) for p, q in zip(one, two)):
                return False
        elif x[2] != y[2]:
            return False
    return True


def _whole_blocks(steps: list, catches: list, size: int) -> tuple:
    """The compiler copies a finally block behind every way out and catches everything once more; synchronized works the same way. This takes
    the copies out again: (steps, named catches, [(title, start, end of the body, end of the finally part)])."""
    index, gone, nodes, spans = {s[0]: i for i, s in enumerate(steps)}, set(), [], []
    after = [s[0] for s in steps[1:]] + [size]
    for goal in sorted({g for _, _, g, t in catches if not t}):
        ranges = [(s, e) for s, e, g, t in catches if not t and g == goal and s < goal]
        if not ranges:
            continue
        start, i = min(s for s, _ in ranges), index[goal]
        name, keep = _plain_step(steps[i])
        if name != "astore":
            raise NotReadable("a finally block of an unknown form")
        last = next((j for j in range(i + 1, len(steps) - 1) if _plain_step(steps[j]) == ("aload", keep) and steps[j + 1][1] == "athrow"), None)
        if last is None:
            raise NotReadable("a finally block that does not end in the usual way")
        size_, over = last - i - 1, after[last + 1]
        first = index[start]
        if size_ == 2 and steps[i + 2][1] == "monitorexit":
            lock = _plain_step(steps[i + 1])[1]
            if first < 3 or steps[first - 1][1] != "monitorenter" or _plain_step(steps[first - 2]) != ("astore", lock) or steps[first - 3][1] != "dup":
                raise NotReadable("a synchronized block of an unknown form")
            gone.update((first - 2, first - 3, *range(i, last + 2)))
            for j in range(first, i - 1):
                if _plain_step(steps[j]) == ("aload", lock) and steps[j + 1][1] == "monitorexit":
                    gone.update((j, j + 1))
            nodes.append(("synchronized", start, goal, goal))
            continue
        begins = sorted({s for s, _ in ranges} | {goal})
        for end in {e for _, e in ranges if e < goal and e not in begins}:
            # a piece without protection: one or more copies, each followed by the way out (a jump or a return)
            j, stop = index[end], index[begins[bisect_left(begins, end)]]
            while j < stop:
                if not _same_steps(steps, index, i + 1, j, size_):
                    raise NotReadable("a finally block whose copies differ")
                gone.update(range(j, j + size_))
                spans.append((steps[j][0], steps[j + size_ - 1][0]))
                j += size_
                while j < stop and not steps[j][1].startswith(("goto", "athrow")) and not steps[j][1].endswith(("return", "switch")):
                    j += 1
                j += 1
        gone.update((i, last, last + 1))
        nodes.append(("finally", start, goal, over))
    kept = [s for i, s in enumerate(steps) if i not in gone]
    places = [s[0] for s in kept]

    def go(t: int) -> int:
        k = bisect_left(places, t)
        return places[k] if k < len(places) else size

    out = []
    for at, name, value in kept:
        if name.startswith(("if", "goto")):
            value = (go(value[0]),)
        elif name.endswith("switch"):
            value = ([(k, go(t)) for k, t in value[0]], go(value[1]))
        out.append((at, name, value))
    copied = lambda at: any(a <= at <= b for a, b in spans)  # noqa: E731
    named = [(go(s), go(e), go(g), t) for s, e, g, t in catches if t and not copied(s) and go(s) < go(e)]
    return out, named, [(w, go(s), go(g), go(o)) for w, s, g, o in nodes if not copied(s)]


class _Method:
    def __init__(self, c: JavaClass, m: dict, loose: set = frozenset()):
        self.loose = loose                                   # slots without a name that hold more than one kind of object
        self.c, self.m, self.out, self.stack, self.temps = c, m, [], [], 0
        self.body = c.code(m)
        self.saved, self.joined, self.vars, self.names = {}, {}, {}, []
        params, result = signature(m["type"])
        letters, self.narrow = _signature(c, c.attributes), set()
        try:
            self.letters = set(_letters(letters)[1]) if letters and not m["flags"] & 8 else set()
            own = generic_method(c, m)
            self.letters |= set(own[3]) if own else set()
            self.open_result = own[2] if own and own[2].replace("[]", "") in self.letters else None
            self.open_fields = {f["name"]: t for f in c.fields for s in [_signature(c, f["attributes"])] if s
                                for t in [_generic(s, 0)[0]] if t.replace("[]", "") in self.letters}
        except (IndexError, ValueError):
            raise NotReadable("its generic types are damaged") from None
        self.params, self.result, self.here = [inner(p) for p in params], inner(result), name_of(c.name)
        slot = 0 if m["flags"] & 8 else 1
        for p in self.params:
            named = [n for n in self.body["names"].get(slot, []) if n[0] == 0]
            word = named[0][2] if named else f"arg{len(self.names)}"
            self.vars[(slot, p if p in BASIC else "Object")] = [word, p, True]
            self.names.append(word)
            if own and "<" in own[1][len(self.names) - 1]:
                self.narrow.add(word)
            slot += 2 if p in WIDE else 1
        self.arguments = slot

    # --- stack and statements ---
    def pop(self) -> E:
        if not self.stack:
            raise NotReadable("the stack is empty where a value is needed")
        return self.stack.pop()

    def put(self, text, type_="?", level=9, fixed=False, value=None):
        self.stack.append(E(text, type_, level, fixed, value))

    def spill(self):
        for i, e in enumerate(self.stack):
            if not e.fixed:
                if e.type == "cmp":
                    raise NotReadable("a comparison is used later")
                self.temps += 1
                self.out.append(["s", f"{shown(e.type) if e.level != 1 else 'Object'} tmp{self.temps} = {e.text};"])
                self.stack[i] = E(f"tmp{self.temps}", e.type, fixed=True)

    def say(self, text: str):
        self.spill()
        self.out.append(["s", text])

    def variable(self, slot: int, letter: str, at: int, value: E | None = None) -> E:
        if slot == 0 and not self.m["flags"] & 8 and letter == "a":
            return E("this", self.here, fixed=True)
        named = [n for n in self.body["names"].get(slot, []) if n[0] <= at < n[1]]
        if named:
            type_, word = inner(kind(named[0][3])[0]), named[0][2]
            key = (slot, word, type_) if slot >= self.arguments else (slot, type_ if type_ in BASIC else "Object")
            if key not in self.vars:
                taken = {v[0] for v in self.vars.values()}
                self.vars[key] = [word if word not in taken else f"{word}_{len(taken)}", type_, False]
        else:
            type_ = LETTER[letter]
            key = (slot, type_)
            if key not in self.vars and type_ == "int":
                key = next((k for k in self.vars if k[0] == slot and k[1] in ("bool", "byte", "char", "short")), key)
            if key not in self.vars:
                real = value.type if value is not None and value.type not in ("null", "?") and (type_ == "Object" or value.type == "bool") else type_
                taken = {v[0] for v in self.vars.values()}
                self.vars[key] = [f"v{slot}" if f"v{slot}" not in taken else f"v{slot}{letter}", real, False]
        word, type_, param = self.vars[key]
        if not named and key[1] == "Object":
            if slot in self.loose and not param:
                type_ = self.vars[key][1] = "Object"
            elif value is not None and value.type not in ("null", "?", type_):
                if param:
                    raise NotReadable("a parameter without a name is used for another object")
                raise _Mixed(slot)
        return E(word, type_)

    def flush(self, targets=()):
        """Values that stay on the stack over a jump get a name, the same name on every way to the same place."""
        known = [self.joined[t] for t in targets if t in self.joined]
        if any(len(n) != len(self.stack) for n in known):
            raise NotReadable("the stack has two different depths at one place")
        for i, e in enumerate(self.stack):
            if e.type == "cmp" or e.level == 8 and e.text.startswith("new "):
                raise NotReadable("a half finished value crosses a jump")
            word = known[0][i] if known else e.text if e.text in self.saved else None
            if word is None:
                type_ = "Object" if e.type == "null" else e.type
                word = next((n for n, (k, t) in self.saved.items() if (k, t) == (i, type_)), None)
                if word is None:
                    word = f"stack{i}" + "_" * sum(k == i for k, _ in self.saved.values())
                    self.saved[word] = (i, type_)
            if e.text != word:
                self.out.append(["s", f"{word} = {_as(e, self.saved[word][1])};"])
                self.stack[i] = E(word, self.saved[word][1])
        for t in targets:
            self.joined.setdefault(t, [e.text for e in self.stack])

    @staticmethod
    def _array(a: E, first: str) -> E:
        return E(f"(({LETTER[first]}[]) {a.at(8.5)})", LETTER[first] + "[]") if a.type == "Object" else a

    # --- calls ---
    def call(self, name: str, index: int):
        owner, word, type_ = self.c.reference(index)
        params, result = signature(type_)
        args = [self.pop() for _ in params][::-1]
        texts = [_fit(a, inner(p)) for a, p in zip(args, params)]
        if word == "<init>":
            this = self.pop()
            if this.text == "this":
                self.out.append(["s", f"{'this' if name_of(owner) == self.here else 'super'}({', '.join(texts)});"])
                return
            done = E(f"new {name_of(owner)}({', '.join(texts)})", name_of(owner), 8.9)
            if self.stack and self.stack[-1] is this:
                self.stack.pop()
                self.spill()
                self.stack.append(done)
            else:
                self.say(done.text + ";")
            return
        if name == "invokestatic":
            where = name_of(owner)
        else:
            this = self.pop()
            where = "super" if name == "invokespecial" and this.text == "this" and name_of(owner) != self.here else \
                f"({_fit(this, inner(name_of(owner)))})" if this.type == "Object" and name_of(owner) != "java.lang.Object" else this.at(9)
            if this.text in self.narrow and any(a.type == "Object" and a.text not in self.names for a in args):
                where = f"(({inner(name_of(owner))}) {this.text})"             # without its generic types it takes any object
        text, result = f"{where}.{word}({', '.join(texts)})", inner(result)
        if result == "void":
            self.say(text + ";")
        else:
            self.put(text, result)

    def dynamic(self, index: int):
        number, pair = self.c.pool[index][1]
        params, result = signature(self.c.pair(pair)[1])
        args = [self.pop() for _ in params][::-1]
        method, extra = self.c.bootstrap[number]
        helper = self.c.reference(self.c.pool[method][1][1])[:2]
        if helper == ("java/lang/invoke/StringConcatFactory", "makeConcatWithConstants"):
            recipe, parts, left = self.c.text(self.c.pool[extra[0]][1]), [], list(zip(args, params))
            if "\x02" in recipe:
                raise NotReadable("a joined text with a hidden constant")
            for piece in re.findall("\x01|[^\x01]+", recipe):
                if piece == "\x01":
                    a, p = left.pop(0)
                    parts.append(E(_as(a, inner(p)), a.type, a.level))
                else:
                    parts.append(E(f'"{java._escape(piece)}"', "String"))
            if "String" not in [p.type for p in parts[:2]]:
                parts.insert(0, E('""', "String"))
            self.put(parts[0].at(7) + "".join(f" + {p.at(7.1)}" for p in parts[1:]), "String", 7)
        elif helper[0] == "java/lang/invoke/LambdaMetafactory":
            how, target = self.c.pool[extra[1]][1]
            owner, real, _ = self.c.reference(target)
            takes = [inner(p) for p in signature(self.c.text(self.c.pool[extra[2]][1]))[0]]
            if real.startswith("lambda$"):
                given = [f"p{i}" for i in range(len(takes))]
                inside = [a.text for a in args[0 if how == 6 else 1:]] + [f"({shown(t)}) {g}" for g, t in zip(given, takes)]
                self.put(f"({', '.join(given)}) -> {name_of(owner) if how == 6 else 'this'}.{own_name(real)}({', '.join(inside)})", inner(result), 1)
            else:
                self.put(f"{args[0].at(9) if args else name_of(owner)}::{'new' if real == '<init>' else real}", inner(result), 1)
        else:
            raise NotReadable(f"a call made by {helper[0]}.{helper[1]}")

    # --- one instruction ---
    def step(self, at: int, name: str, value: tuple, after: int):
        if name.endswith("_w") and name not in ("ldc_w", "ldc2_w", "goto_w", "jsr_w"):
            name = name[:-2]
        first, rest = name[0], name[1:]
        if name == "nop":
            return
        if name == "aconst_null":
            self.put("null", "null", fixed=True)
        elif re.fullmatch(r"[ilfd]const_\w+", name):
            n = -1 if name.endswith("m1") else int(name[-1])
            text = {"i": f"{n}", "l": f"{n}L", "f": f"{n}.0f", "d": f"{n}.0"}[first]
            self.put(text, LETTER[first], 9 if n >= 0 else 8.5, True, n if first == "i" else None)
        elif name in ("bipush", "sipush"):
            self.put(str(value[0]), "int", 9 if value[0] >= 0 else 8.5, True, value[0])
        elif name.startswith("ldc"):
            self.constant(*self.c.pool[value[0]])
        elif re.fullmatch(r"[ilfda]load(_\d)?", name):
            self.stack.append(self.variable(value[0] if value else int(name[-1]), first, at))
        elif re.fullmatch(r"[ilfda]store(_\d)?", name):
            v = self.pop()
            e = self.variable(value[0] if value else int(name[-1]), first, after, v)
            self.say(f"{e.text} = {_fit(v, e.type)};")
        elif name == "iinc":
            e = self.variable(value[0], "i", at)
            self.say(f"{e.text} {'+' if value[1] >= 0 else '-'}= {abs(value[1])};")
        elif re.fullmatch(r"[ilfdabcs]aload", name):
            i, a = self.pop(), self._array(self.pop(), first)
            self.put(f"{a.at(9)}[{i.text}]", a.type[:-2] if a.type.endswith("[]") else LETTER[first])
        elif re.fullmatch(r"[ilfdabcs]astore", name):
            v, i, a = self.pop(), self.pop(), self._array(self.pop(), first)
            self.say(f"{a.at(9)}[{i.text}] = {_as(v, a.type[:-2] if a.type.endswith('[]') else LETTER[first])};")
        elif name in ("pop", "pop2"):
            for _ in range(2 if name == "pop2" and self.stack and self.stack[-1].type not in WIDE else 1):
                e = self.pop()
                if e.text.endswith(")") and not e.fixed and e.level >= 8.9:
                    self.say(e.text + ";")
        elif name == "dup" and self.stack and self.stack[-1].level == 8 and self.stack[-1].text.startswith("new "):
            self.stack.append(self.stack[-1])
        elif name.startswith("dup"):
            self.spill()
            count = 2 if name.startswith("dup2") and self.stack and self.stack[-1].type not in WIDE else 1
            top, under = [self.pop() for _ in range(count)][::-1], []
            if "_x" in name:
                under = [self.pop()]
                if name.endswith("x2") and under[0].type not in WIDE:
                    under.insert(0, self.pop())
            self.stack += top + under + top
        elif name == "swap":
            self.spill()
            b, a = self.pop(), self.pop()
            self.stack += [b, a]
        elif first in "ilfd" and rest in MATH:
            op, level = MATH[rest]
            b, a = self.pop(), self.pop()
            if op in "&|^" and "bool" in (a.type, b.type) and all(x.type == "bool" or x.value in (0, 1) and x.fixed for x in (a, b)):
                self.put(f"{E(_as(a, 'bool'), '', a.level).at(level)} {op} {E(_as(b, 'bool'), '', b.level).at(level + .1)}", "bool", level)
                return
            a, b = (E(_as(x, "int"), "int") if x.type == "bool" else x for x in (a, b))
            self.put(f"{a.at(level)} {op} {b.at(level + .1)}", LETTER[first], level)
        elif first in "ilfd" and rest == "neg":
            self.put("-" + self.pop().at(8.6), LETTER[first], 8.5)
        elif re.fullmatch(r"[ilfd]2[ilfdbcs]", name):
            e, to = self.pop(), LETTER[name[2]]
            e = E(_as(e, "int"), "int") if e.type == "bool" else e
            self.put(f"({to}) {e.at(8.5)}", to, 8.5)
        elif name in ("lcmp", "fcmpl", "fcmpg", "dcmpl", "dcmpg"):
            b, a = self.pop(), self.pop()
            self.stack.append(E("?", "cmp", value=(a, b, name[-1])))
        elif name.startswith("if"):
            c = self.condition(name)
            self.flush(value)
            self.out.append(["if", c, value[0]])
        elif name in ("goto", "goto_w"):
            self.flush(value)
            self.out.append(["goto", value[0]])
        elif name in ("tableswitch", "lookupswitch"):
            e = self.pop()
            pairs = [(k, t) for k, t in value[0] if t != value[1]]
            self.flush([*{t for _, t in pairs}, value[1]])
            self.out += [["switch", e.text, [t for _, t in pairs], [k for k, _ in pairs]], ["goto", value[1]]]
        elif name == "return":
            self.out.append(["s", "return;"])
        elif re.fullmatch(r"[ilfda]return", name):
            e = self.pop()
            text = f"({self.open_result}) {e.at(8.5)}" if self.open_result and e.type != "null" else _fit(e, self.result)
            self.out.append(["s", f"return {text};"])
        elif name in ("getstatic", "getfield", "putstatic", "putfield"):
            owner, word, type_ = self.c.reference(value[0])
            type_, v = inner(kind(type_)[0]), self.pop() if name[0] == "p" else None
            where = name_of(owner) if name.endswith("static") else self.pop().at(9)
            where = "" if where == self.here and name.endswith("static") else where + "."      # a final one takes no class name
            if v is None:
                self.put(f"{where}{word}", type_)
            else:
                open_ = self.open_fields.get(word) if name_of(owner) == self.here and v.type != "null" else None
                self.say(f"{where}{word} = {f'({open_}) {v.at(8.5)}' if open_ else _fit(v, type_)};")
        elif name == "invokedynamic":
            self.dynamic(value[0])
        elif name.startswith("invoke"):
            self.call(name, value[0])
        elif name == "new":
            word = name_of(self.c.class_name(value[0]))
            self.put(f"new {word}", word, 8, True)
        elif name in ("newarray", "anewarray"):
            type_ = inner(ARRAYS.get(value[0], "?") if name[0] == "n" else name_of(self.c.class_name(value[0])))
            self.put(f"new {shown(type_.replace('[]', ''))}[{self.pop().text}]" + "[]" * type_.count("[]"), type_ + "[]", 8.9)
        elif name == "multianewarray":
            type_ = inner(kind(self.c.class_name(value[0]))[0])
            sizes = [self.pop() for _ in range(value[1])][::-1]
            self.put(f"new {shown(type_.replace('[]', ''))}" + "".join(f"[{s.text}]" for s in sizes) + "[]" * (type_.count("[]") - value[1]), type_, 8.9)
        elif name == "arraylength":
            a = self.pop()
            self.put(f"java.lang.reflect.Array.getLength({a.text})" if a.type == "Object" else f"{a.at(9)}.length", "int")
        elif name == "athrow":
            e = self.pop()                                    # a slot for several kinds of objects: its class is not known any more
            self.out.append(["s", f"throw {'(RuntimeException) ' + e.at(8.5) if e.type == 'Object' else e.text};"])
        elif name in ("checkcast", "instanceof"):
            type_ = inner(name_of(self.c.class_name(value[0])))
            e = self.pop()
            if name == "checkcast":
                self.put(f"({shown(type_)}) {e.at(8.5)}", type_, 8.5)
            else:
                self.put(f"{e.at(5.1)} instanceof {shown(type_)}", "bool", 5)
        elif name == "monitorenter":
            lock = self.pop().text
            self.spill()
            self.out.append(["s", f"synchronized ({lock})"])
        elif name == "monitorexit":
            raise NotReadable("a synchronized block of an unknown form")
        else:
            raise NotReadable(f"the instruction {name} is not rebuilt")

    def constant(self, tag: int, v):
        if tag == 8:
            self.put(f'"{java._escape(self.c.text(v))}"', "String", fixed=True)
        elif tag == 7:
            self.put(f"{name_of(self.c.text(v))}.class", "java.lang.Class", fixed=True)
        elif tag in (3, 5):
            self.put(f"{v}{'L' if tag == 5 else ''}", "int" if tag == 3 else "long", 9 if v >= 0 else 8.5, True, v if tag == 3 else None)
        elif tag in (4, 6):
            type_ = "float" if tag == 4 else "double"
            text = f"{type_.capitalize()}." + ("NaN" if v != v else "POSITIVE_INFINITY" if v > 0 else "NEGATIVE_INFINITY") \
                if v != v or abs(v) == float("inf") else repr(v) + ("f" if tag == 4 else "")
            self.put(text, type_, 8.5 if text.startswith("-") else 9, True)
        else:
            raise NotReadable("a constant of an unusual kind")

    def condition(self, name: str) -> E:
        if name in ("ifnull", "ifnonnull"):
            return _compare(self.pop(), "==" if name == "ifnull" else "!=", E("null", "null", fixed=True))
        if name.startswith("if_"):
            b, a = self.pop(), self.pop()
            return _compare(a, TEST[name[-2:]], b)
        a, op = self.pop(), TEST[name[2:]]
        if a.type != "cmp":
            return _compare(a, op, E("0", "int", fixed=True, value=0))
        left, right, how = a.value
        # A comparison with NaN gives -1 (ends with l) or 1 (ends with g): then the jump is taken although no test is true.
        if how == "g" and op in (">", ">=") or how == "l" and op in ("<", "<="):
            return _not(E(_compare(left, BACK[op], right).text, "bool", 5))
        return _compare(left, op, right)

    # --- whole method ---
    def rebuild(self) -> list:
        code = self.body["code"]
        steps, catches, wholes = list(self.c.instructions(code)), self.body["catches"], []
        if any(not t for *_, t in catches):
            steps, catches, wholes = _whole_blocks(steps, catches, len(code))
        targets, groups, caught = {0}, {}, {}
        for _, name, value in steps:
            if name.startswith(("if", "goto")):
                targets.add(value[0])
            elif name.endswith("switch"):
                targets.update([t for _, t in value[0]] + [value[1]])
        for start, end, goal, type_ in catches:
            word = name_of(self.c.class_name(type_))
            groups.setdefault((start, end), {}).setdefault(goal, []).append(word)
            caught.setdefault(goal, []).append(word)
        ends = dict(zip([s[0] for s in steps], [s[0] for s in steps[1:]] + [len(code)]))
        by, before = {s[0]: s for s in steps}, {b: a for a, b in ends.items()}
        bounds, blocks = {x for s, e in groups for x in (s, e)} | set(caught), []
        for (start, end), goals in sorted(groups.items(), key=lambda g: g[0][1] - g[0][0]):
            jump = by.get(end, (0, "", ()))
            if jump[1] != "goto":
                jump = by.get(before.get(min(goals)), (0, "", ()))
            over = jump[2][0] if jump[1] == "goto" and jump[2][0] > max(goals) else len(code)
            over = min([over, *(g for _, s, g, _ in wholes if s <= start and g > max(goals))])
            order = sorted(goals)
            blocks.append((start, order[0], [(g, (order + [over])[i + 1], goals[g]) for i, g in enumerate(order)]))
            bounds.add(over)
        for title, start, goal, over in wholes:
            blocks.append((start, goal, [(goal, over, title)]))
            bounds.update((start, goal, over))
        blocks.sort(key=lambda b: b[2][-1][1] - b[0])
        place, ended = {}, False
        for at, name, value in steps:
            if at in targets or at in bounds:
                if not ended:
                    self.flush([at])
                self.stack = [E(n, self.saved[n][1]) for n in self.joined.get(at, [])]
                if at in caught:
                    self.stack = [E("ex", caught[at][0] if len(caught[at]) == 1 else "java.lang.Throwable", fixed=True)]
                place[at] = len(self.out)
                self.out.append(["label", at])
            elif ended:
                self.stack = []
            self.step(at, name, value, ends[at])
            ended = name.startswith(("goto", "athrow")) or name.endswith(("return", "switch"))
        place[len(code)] = len(self.out)
        self.out.append(["label", len(code)])
        flat = [(i, i + 1, x) for i, x in enumerate(self.out)]
        for start, goal, handlers in blocks:
            a, b, last = place[start], place[goal], place[handlers[-1][1]]
            if any(x[0] < a < x[1] or x[0] < last < x[1] for x in flat):
                raise NotReadable("two try blocks overlap")
            whole = handlers[0][2] if type(handlers[0][2]) is str else None
            title = "try"
            if whole == "synchronized":
                title = self.out[a - 1][1] if a and self.out[a - 1][0] == "s" else ""
                if not title.startswith("synchronized ("):
                    raise NotReadable("a synchronized block of an unknown form")
                flat, a = [x for x in flat if x[:2] != (a - 1, a)], a - 1
            node = ["try", [x[2] for x in flat if a <= x[0] and x[1] <= b],
                    [] if whole == "synchronized" else [("finally", [x[2] for x in flat if b <= x[0] and x[1] <= last])] if whole else
                    [(f"catch ({' | '.join(types)} ex)", [x[2] for x in flat if place[g] <= x[0] and x[1] <= place[e]]) for g, e, types in handlers], title]
            label = node[1].pop(0) if node[1] and node[1][0][0] == "label" else None
            flat = [x for x in flat if not (a <= x[0] and x[1] <= last)] + ([(a, a, label)] if label else []) + [(a, last, node)]
            flat.sort(key=lambda x: (x[0], x[1]))
        items, keys = [x[2] for x in flat], {}
        _number_cases(items, keys)
        items = structure(items)
        _name_cases(items, keys)
        _blocks(items)
        head = [f"{shown(t)} {w} = {BLANK.get(t, 'null')};" for w, t, param in self.vars.values() if not param]
        head += [f"{shown(t)} {w} = {BLANK.get(t, 'null')};" for w, (_, t) in sorted(self.saved.items())]
        lines = head + render(items)
        if lines and lines[-1] == "return;":
            lines.pop()
        return lines


def _number_cases(items: list, keys: dict):
    """structure() counts cases 0, 1, 2; the real numbers are kept aside under a mark in the text."""
    for x in items:
        if x[0] == "switch":
            mark = f"\x00{len(keys)}\x00"
            keys[mark] = x.pop(3)
            x[1] = mark + x[1]
        elif x[0] == "try":
            for part in (x[1], *(h[1] for h in x[2])):
                _number_cases(part, keys)


def _name_cases(items: list, keys: dict):
    for x in items:
        if x[0] == "switch":
            raise NotReadable("a switch with cases that run into each other is not rebuilt")
        if x[0] == "cases":
            mark = re.match("\x00\\d+\x00", x[1])[0]
            x[1] = x[1][len(mark):]
            x[2] = [([n if n == "default" else keys[mark][n] for n in names], part) for names, part in x[2]]
        for part in _parts(x):
            _name_cases(part, keys)


def _parts(x: list) -> list:
    return {"cases": lambda: [p for _, p in x[2]], "loop": lambda: [x[2]], "block": lambda: [x[2]], "ifelse": lambda: [x[2], x[3]],
            "try": lambda: [x[1], *(h[1] for h in x[2])]}.get(x[0], lambda: [])()


def _leave(items: list, target: int):
    """Jumps to the end of a labelled block become: break label."""
    for i, x in enumerate(items):
        if x[0] == "goto" and x[1] == target:
            items[i] = ["s", f"break IL_{target:04X};"]
        elif x[0] == "if" and x[2] == target:
            items[i] = ["ifelse", x[1], [["s", f"break IL_{target:04X};"]], []]
        for part in _parts(x):
            _leave(part, target)


def _blocks(items: list):
    """A jump forward out of some statements: the statements get a labelled block around them, which ends at the target."""
    for x in items:
        for part in _parts(x):
            _blocks(part)
    k = 0
    while k < len(items):
        if items[k][0] == "label":
            target = items[k][1]
            first = next((i for i in range(k) if items[i][0] in ("goto", "if") and items[i][-1] == target or
                          any(_jumps(p, target) for p in _parts(items[i]))), None)
            if first is not None:
                body = items[first:k]
                _leave(body, target)
                items[first:k] = [["block", target, body]]
                k = first + 1
            if not any(x[0] in ("goto", "if") and x[-1] == target or any(_jumps(p, target) for p in _parts(x)) for x in items):
                del items[k]
                continue
        k += 1


def _jumps(items: list, target: int) -> bool:
    return any(x[0] in ("goto", "if") and x[-1] == target or any(_jumps(p, target) for p in _parts(x)) for x in items)


def method(c: JavaClass, m: dict) -> tuple:
    """(lines, names of the parameters, None) or (None, None, why not)."""
    if "Code" not in m["attributes"]:
        return None, None, "it has no code"
    try:
        loose = set()
        while True:
            work = _Method(c, m, loose)
            try:
                lines = work.rebuild()
                break
            except _Mixed as exc:
                if exc.args[0] in loose:
                    raise NotReadable("a slot holds objects of different classes") from None
                loose.add(exc.args[0])
        if any(re.search(r"^ *(if \(.*\) )?goto IL_\w+;$", x) for x in lines):
            return None, None, "a jump that Java source cannot say (Java has no goto)"
        return lines, work.names, None
    except NotReadable as exc:
        return None, None, str(exc)
    except (KeyError, IndexError, ValueError, TypeError, AttributeError, struct.error, RecursionError) as exc:
        return None, None, f"its instructions do not fit together ({type(exc).__name__})"


def source(classes: list, numbers: dict):
    """Yields the lines for all classes; numbers gets: methods, not_rebuilt, reasons."""
    done, reasons, until = 0, Counter(), time.monotonic() + TIME_LIMIT
    for c in classes:
        first = next(java.listing(c)).split("    //")[0].replace("$", ".")
        try:
            first = generic_class(c, first)
        except (NotReadable, IndexError, ValueError):
            yield "// the generic types of this class could not be read"
        yield first + " {"
        for f in c.fields:
            line = java.field_line(f).replace("$", ".")
            try:
                text = _signature(c, f["attributes"])
                line = f"{java.words(f['flags'], 'field')}{_generic(text, 0)[0]} {f['name'].replace('$', '.')}" if text else line
            except (NotReadable, IndexError, ValueError):
                line += " /* its generic type could not be read */"
            yield f"    {line};"
        for m in c.methods:
            if m["flags"] & 0x1040 == 0x1040:
                yield ""
                yield f"    // left out: {m['name']}, a bridge the compiler adds for generic types; it only calls the method of the same name"
                continue
            lines, names, why = method(c, m) if time.monotonic() < until else (None, None, "the time for this file was over")
            try:
                text = java.declaration(c, m, names)
            except NotReadable as exc:
                text, lines, why = m["name"], None, str(exc)
            try:
                wide = generic_method(c, m)
                if wide and "(" in text:
                    shown_ = [f"{t} {n}" for t, n in zip(wide[1], names)] if names else wide[1]
                    result = "" if m["name"] == "<init>" else wide[2] + " "
                    word = c.name.replace("/", ".") if m["name"] == "<init>" else m["name"]
                    text = f"{java.words(m['flags'])}{wide[0] + ' ' if wide[0] else ''}{result}{word}({', '.join(shown_)})"
            except (NotReadable, IndexError, ValueError):
                why = why or "its generic types are damaged"
            raw = m["attributes"].get("Exceptions", b"")
            try:
                thrown = [name_of(c.class_name(int.from_bytes(raw[i:i + 2], "big"))) for i in range(2, len(raw) - 1, 2)]
            except NotReadable:
                thrown = []
            text += " throws " + ", ".join(thrown) if thrown and "(" in text else ""
            text = text.replace(m["name"], own_name(m["name"]))
            if m["name"] == "<init>":
                own = c.name.replace("/", ".")
                text = text.replace(own + "(", re.split(r"[.$]", own)[-1] + "(", 1)
            yield ""
            if lines is None:
                if why != "it has no code":
                    reasons[why] += 1
                yield f"    {text};"
                yield f"    // not rebuilt: {why}"
                continue
            done += 1
            text = "static" if m["name"] == "<clinit>" else text
            yield f"    {text} {{"
            for line in lines:
                yield "        " + line
            yield "    }"
        yield "}"
        yield ""
    numbers.update(methods=done, not_rebuilt=sum(reasons.values()), reasons=dict(reasons.most_common(20)))
