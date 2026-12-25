"""Excel 4 macro text put together from its pieces, without running anything (xlm-03, G71).

The formula text of each cell (as xlm.py shows it) is read into a small tree. Only these are worked out: text and number
constants, &, + - * / ^, CHAR, CONCATENATE, MID, LEFT, RIGHT, LOWER, UPPER, TRIM, LEN, CODE, SUBSTITUTE, REPT, INT, ABS, MOD,
references to cells of the same sheet whose content is known, and SET.VALUE and FORMULA (FORMULA.FILL) that put a known text
into a cell. The cells are taken in the order of the sheet (down each column), once, plus formulas that FORMULA puts into
cells: IF, GOTO, RUN, loops and everything Excel asks the computer (GET.WORKSPACE, NOW ...) are NOT followed or worked out.
So the result is "rebuilt text, not run": what the pieces say when joined as written, not what a run would do.
"""
import math
import re

MAX_TEXT = 20000            # a built text longer than this is not followed
MAX_PLANTED = 2000          # formulas put into cells by FORMULA that are read in turn
LABEL = "rebuilt text, not run"

TOKEN = re.compile(r"""
    (?P<space>\s+)
  | (?P<str>"(?:[^"]|"")*")
  | (?P<err>\#(?:NULL!|DIV/0!|VALUE!|REF!|NAME\?|NUM!|N/A|GETTING_DATA|REF|ERROR\d*))
  | (?P<sheet>(?:'(?:[^']|'')+'|\[[^\]]*\]|[A-Za-z_\\][\w.]*(?::[A-Za-z_\\][\w.]*)?)!)
  | (?P<r1c1>R(?:\[-?\d+\]|\d+)?C(?:\[-?\d+\]|\d+)?(?![\w.(]))
  | (?P<a1>\$?[A-Za-z]{1,3}\$?\d+(?![\w.(]))
  | (?P<num>(?:\d+\.?\d*|\.\d+)(?:[Ee][+-]?\d+)?)
  | (?P<word>[A-Za-z_\\][\w.]*)
  | (?P<op><>|<=|>=|[-+*/^&=<>%(),;{}:])
""", re.X)
PRECEDENCE = {"=": 1, "<>": 1, "<": 1, ">": 1, "<=": 1, ">=": 1, "&": 2, "+": 3, "-": 3, "*": 4, "/": 4, "^": 5}
UNARY = 6
# Arguments that name a cell rather than give a value: never replaced by the cell's content.
REF_ARGS = {"SET.VALUE": {0}, "FORMULA": {1}, "FORMULA.FILL": {1}, "FORMULA.ARRAY": {1}, "GOTO": {0}, "RUN": {0}, "GET.CELL": {1},
            "GET.FORMULA": {0}, "ROW": {0}, "COLUMN": {0}, "ROWS": {0}, "COLUMNS": {0}, "OFFSET": {0}, "INDEX": {0}, "SELECT": {0, 1},
            "ISBLANK": {0}, "ISREF": {0}, "SET.NAME": {1}, "DEFINE.NAME": {1}, "ON.TIME": {1}, "VLOOKUP": {1}, "HLOOKUP": {1},
            "MATCH": {1}, "LOOKUP": {1, 2}, "SUM": {0, 1, 2, 3}, "COUNT": {0, 1, 2}, "COUNTA": {0, 1, 2}, "AREAS": {0}, "CELL": {1}}
PUTS = {"SET.VALUE": (1, 0), "FORMULA": (0, 1), "FORMULA.FILL": (0, 1)}       # function: (place of the value, place of the target)


class Unreadable(ValueError):
    pass


def _tokens(text: str) -> list:
    out, p = [], 0
    while p < len(text):
        m = TOKEN.match(text, p)
        if not m:
            raise Unreadable(f"character {text[p]!r} at {p}")
        if m.lastgroup != "space":
            out.append((m.lastgroup, m.group(), m.start(), m.end()))
        p = m.end()
    return out


class _Parser:
    def __init__(self, text: str):
        self.text, self.toks, self.i = text, _tokens(text), 0

    def peek(self, value=None):
        if self.i >= len(self.toks):
            return None
        t = self.toks[self.i]
        return t if value is None or t[1] == value else None

    def take(self):
        t = self.toks[self.i]
        self.i += 1
        return t

    def expr(self, least: int = 1) -> dict:
        """Operators of precedence >= least; all of them left to right, like Excel."""
        left = self.prefix()
        while True:
            t = self.peek()
            if t and t[0] == "op" and t[1] == "%":
                self.take()
                left = {"k": "pct", "a": left, "s": left["s"], "e": t[3]}
                continue
            if not (t and t[0] == "op" and t[1] in PRECEDENCE) or PRECEDENCE[t[1]] < least:
                return left
            op = self.take()[1]
            right = self.expr(PRECEDENCE[op] + 1)
            if op == "&":
                parts = (left["parts"] if left["k"] == "cat" else [left]) + [right]
                left = {"k": "cat", "parts": parts, "s": left["s"], "e": right["e"]}
            else:
                left = {"k": "op", "op": op, "a": left, "b": right, "s": left["s"], "e": right["e"]}

    def prefix(self) -> dict:
        if self.i >= len(self.toks):
            raise Unreadable("the formula ends too soon")
        kind, value, s, e = self.take()
        if kind == "op" and value in "+-":
            inner = self.expr(UNARY)
            return {"k": "neg" if value == "-" else "pos", "a": inner, "s": s, "e": inner["e"]}
        if kind == "op" and value == "(":
            inner = self.expr()
            close = self.take()
            if close[1] != ")":
                raise Unreadable("a bracket is not closed")
            return {"k": "paren", "a": inner, "s": s, "e": close[3]}
        if kind == "op" and value == "{":
            depth, end = 1, e
            while depth:
                t = self.take()
                depth += {"{": 1, "}": -1}.get(t[1], 0) if t[0] == "op" else 0
                end = t[3]
            return {"k": "raw", "s": s, "e": end}
        if kind == "str":
            return {"k": "lit", "v": value[1:-1].replace('""', '"'), "s": s, "e": e}
        if kind == "num":
            return {"k": "lit", "v": float(value), "s": s, "e": e}
        if kind == "err":
            return {"k": "raw", "s": s, "e": e}
        sheet = None
        if kind == "sheet":
            sheet = value[:-1]
            if self.i >= len(self.toks):
                raise Unreadable("a sheet name without a cell")
            kind, value, _s, e = self.take()
        if kind in ("a1", "r1c1"):
            node = {"k": "ref", "sheet": sheet, "ref": value, "s": s, "e": e}
            if self.peek(":"):
                self.take()
                other = self.take()
                if other[0] not in ("a1", "r1c1"):
                    raise Unreadable("a range does not end with a cell")
                return {"k": "range", "s": s, "e": other[3]}
            return node
        if kind == "word":
            if self.peek("("):
                self.take()
                args = []
                if self.peek(")"):
                    self.take()
                    return {"k": "call", "name": value.upper(), "args": args, "s": s, "e": self.toks[self.i - 1][3], "sheet": sheet}
                while True:
                    if self.peek(",") or self.peek(")"):
                        t = self.peek()
                        args.append({"k": "empty", "s": t[2], "e": t[2]})
                    else:
                        args.append(self.expr())
                    t = self.take()
                    if t[1] == ")":
                        return {"k": "call", "name": value.upper(), "args": args, "s": s, "e": t[3], "sheet": sheet}
                    if t[1] != ",":
                        raise Unreadable("the arguments of a function do not fit")
            if value.upper() in ("TRUE", "FALSE") and not sheet:
                return {"k": "lit", "v": value.upper() == "TRUE", "s": s, "e": e}
            return {"k": "name", "s": s, "e": e}
        raise Unreadable(f"{value!r} cannot start a value")


def parse(text: str) -> dict:
    body = text[1:] if text.startswith("=") else text
    p = _Parser(body)
    node = p.expr()
    if p.i != len(p.toks):
        raise Unreadable("more text after the formula")
    return node


def shift_refs(text: str, drow: int, dcol: int) -> str | None:
    """The formula text with every relative part of its A1 references moved by (drow, dcol): how Excel fills a shared formula
    into the other cells of its range. None when the text cannot be read or a reference would leave the sheet."""
    try:
        toks = _tokens(text)
    except Unreadable:
        return None
    out, at = "", 0
    for kind, value, s, e in toks:
        if kind != "a1":
            continue
        m = re.fullmatch(r"(\$?)([A-Za-z]{1,3})(\$?)(\d+)", value)
        col = 0
        for ch in m.group(2).upper():
            col = col * 26 + ord(ch) - 64
        col, row = col - 1 + (0 if m.group(1) else dcol), int(m.group(4)) - 1 + (0 if m.group(3) else drow)
        if col < 0 or row < 0:
            return None
        letters = place_name(row, col)[:-len(str(row + 1))]
        out += text[at:s] + f"{m.group(1)}{letters}{m.group(3)}{row + 1}"
        at = e
    return out + text[at:]


def cell_place(name: str) -> tuple | None:
    m = re.fullmatch(r"\$?([A-Za-z]{1,3})\$?(\d+)", name)
    if not m:
        return None
    col = 0
    for ch in m.group(1).upper():
        col = col * 26 + ord(ch) - 64
    return int(m.group(2)) - 1, col - 1


def place_name(row: int, col: int) -> str:
    out, c = "", col + 1
    while c:
        c, r = divmod(c - 1, 26)
        out = chr(65 + r) + out
    return f"{out}{row + 1}"


def _ref_key(ref: str, here: tuple) -> str | None:
    """A1 or R1C1 (relative to here) -> "A1"."""
    if ref.upper().startswith("R") and "C" in ref.upper() and not re.fullmatch(r"\$?[A-Za-z]{1,3}\$?\d+", ref):
        m = re.fullmatch(r"R(\[-?\d+\]|\d+)?C(\[-?\d+\]|\d+)?", ref, re.I)
        if not m:
            return None
        def part(x, now):
            if x is None:
                return now
            return now + int(x[1:-1]) if x.startswith("[") else int(x) - 1
        row, col = part(m.group(1), here[0]), part(m.group(2), here[1])
        return place_name(row, col) if row >= 0 and col >= 0 else None
    p = cell_place(ref)
    return place_name(*p) if p else None


def _num(v):
    if isinstance(v, bool):
        return float(v)
    if isinstance(v, float):
        return v
    if isinstance(v, str):
        try:
            return float(v.strip()) if v.strip() else None
        except ValueError:
            return None
    return None


def text_of(v) -> str:
    if isinstance(v, bool):
        return "TRUE" if v else "FALSE"
    if isinstance(v, float):
        return str(int(v)) if v == int(v) and abs(v) < 1e15 else f"{v:.15g}"
    return v


def _int(v):
    n = _num(v)
    return int(n) if n is not None and abs(n) < 1e9 else None


def values(cells: list) -> dict:
    """{"A1": value} of the cells that hold a value and no formula; numbers become numbers."""
    out = {}
    for c in cells:
        if "formula" not in c and c.get("value") not in (None, "") and cell_place(c.get("cell", "")):
            v = c["value"]                                  # the readers write numbers as plain digits: they stay numbers here
            out[place_name(*cell_place(c["cell"]))] = float(v) if isinstance(v, str) and re.fullmatch(r"-?\d+(\.\d+)?(E[+-]\d+)?", v) else v
    return out


class _Sheet:
    def __init__(self, name: str, env: dict, others: dict | None = None):
        self.name, self.env, self.others = name, env, others or {}

    def same(self, sheet: str | None) -> bool:
        if sheet is None:
            return True
        bare = sheet[1:-1].replace("''", "'") if sheet.startswith("'") else sheet
        return bare.lower() == self.name.lower()

    def value(self, node: dict, here: tuple):
        """The value of a node, or None when it cannot be known without running."""
        k = node["k"]
        if k == "lit":
            return node["v"]
        if k in ("paren", "pos"):
            return self.value(node["a"], here)
        if k == "neg":
            n = _num(self.value(node["a"], here))
            return -n if n is not None else None
        if k == "pct":
            n = _num(self.value(node["a"], here))
            return n / 100 if n is not None else None
        if k == "cat":
            out = ""
            for part in node["parts"]:
                v = self.value(part, here)
                if v is None:
                    return None
                out += text_of(v)
                if len(out) > MAX_TEXT:
                    return None
            return out
        if k == "op":
            if node["op"] not in "+-*/^":
                return None
            a, b = _num(self.value(node["a"], here)), _num(self.value(node["b"], here))
            if a is None or b is None:
                return None
            try:
                v = {"+": a + b, "-": a - b, "*": a * b, "/": a / b if b else None, "^": a ** b if abs(b) < 64 else None}[node["op"]]
            except (OverflowError, ZeroDivisionError, ValueError, TypeError):
                return None
            return float(v) if isinstance(v, (int, float)) and math.isfinite(v) else None
        if k == "ref":
            key = _ref_key(node["ref"], here)
            if not key:
                return None
            if self.same(node["sheet"]):
                return self.env.get(key)
            bare = node["sheet"][1:-1].replace("''", "'") if node["sheet"].startswith("'") else node["sheet"]
            return self.others.get(bare.lower(), {}).get(key)          # a constant cell of another sheet
        if k == "call" and node["sheet"] is None:
            return self.call(node["name"], node["args"], here)
        return None

    def call(self, name: str, args: list, here: tuple):
        if any(a["k"] == "empty" for a in args):
            return None
        vals = [self.value(a, here) for a in args]
        if name == "CONCATENATE":
            if any(v is None for v in vals):
                return None
            out = "".join(text_of(v) for v in vals)
            return out if len(out) <= MAX_TEXT else None
        if not vals or vals[0] is None:
            return None
        v0 = vals[0]
        if name == "CHAR" and len(vals) == 1:
            n = _int(v0)
            return bytes([n]).decode("cp1252", "replace") if n is not None and 1 <= n <= 255 else None
        if name == "CODE" and len(vals) == 1:
            s = text_of(v0)
            return float(s[:1].encode("cp1252", "replace")[0]) if s else None
        if name in ("LOWER", "UPPER", "TRIM", "LEN") and len(vals) == 1:
            s = text_of(v0)
            return {"LOWER": s.lower(), "UPPER": s.upper(), "TRIM": re.sub(" +", " ", s).strip(), "LEN": float(len(s))}[name]
        if name in ("INT", "ABS") and len(vals) == 1:
            n = _num(v0)
            return None if n is None else float(math.floor(n)) if name == "INT" else abs(n)
        if any(v is None for v in vals):
            return None
        if name == "MOD" and len(vals) == 2:
            a, b = _num(vals[0]), _num(vals[1])
            return a - b * math.floor(a / b) if a is not None and b else None
        if name == "MID" and len(vals) == 3:
            s, start, n = text_of(v0), _int(vals[1]), _int(vals[2])
            return s[start - 1:start - 1 + n] if start is not None and n is not None and start >= 1 and n >= 0 else None
        if name in ("LEFT", "RIGHT") and len(vals) in (1, 2):
            s, n = text_of(v0), (_int(vals[1]) if len(vals) == 2 else 1)
            if n is None or n < 0:
                return None
            return s[:n] if name == "LEFT" else (s[-n:] if n else "")
        if name == "SUBSTITUTE" and len(vals) == 3:
            old = text_of(vals[1])
            out = text_of(v0).replace(old, text_of(vals[2])) if old else text_of(v0)
            return out if len(out) <= MAX_TEXT else None
        if name == "REPT" and len(vals) == 2:
            n = _int(vals[1])
            return text_of(v0) * n if n is not None and 0 <= n and len(text_of(v0)) * n <= MAX_TEXT else None
        return None

    def render(self, node: dict, text: str, here: tuple, ref_place: bool = False) -> tuple:
        """(formula text with every known built piece written as its text, whether anything was replaced)."""
        k = node["k"]
        if not ref_place and k in ("cat", "call", "ref", "op", "paren", "neg", "pct"):
            v = self.value(node, here)
            if isinstance(v, str) and len(v) <= MAX_TEXT:
                return '"' + v.replace('"', '""') + '"', True
        kids = []
        if k in ("paren", "neg", "pos", "pct"):
            kids = [(node["a"], ref_place)]
        elif k == "cat":
            kids = [(p, False) for p in node["parts"]]
        elif k == "op":                                  # the two sides of a comparison (a condition) stay as written
            kids = [(node["a"], node["op"] not in "+-*/^"), (node["b"], node["op"] not in "+-*/^")]
        elif k == "call":
            refs = REF_ARGS.get(node["name"], set())
            kids = [(a, i in refs) for i, a in enumerate(node["args"])]
        out, at, changed = "", node["s"], False
        for kid, place in kids:
            piece, did = self.render(kid, text, here, place)
            out += text[at:kid["s"]] + piece
            at, changed = kid["e"], changed or did
        return out + text[at:node["e"]], changed


def rebuild(sheet: dict, others: dict | None = None) -> list:
    """Adds "rebuilt" to the formula cells whose text changes when the known pieces are joined, and returns the list of
    what was rebuilt: {"cell", "what": "value" | "formula" | "puts", "text", "target"?}. others: {sheet name in lower case:
    values()} of the other sheets: only their constant cells are used. Never raises."""
    env, out = values(sheet.get("cells", [])), []
    me = _Sheet(sheet.get("name", ""), env, others)
    queue = [(c.get("cell", ""), c["formula"], c) for c in sheet.get("cells", []) if c.get("formula")]
    trees = []
    for cell, text, _owner in queue:                     # like Excel's recalculation: formulas without commands get their values
        try:
            if cell_place(cell):
                trees.append((place_name(*cell_place(cell)), cell_place(cell), parse(text)))
        except (Unreadable, IndexError, ValueError, KeyError, TypeError, RecursionError):
            continue
    for _round in range(3):
        for key, here, tree in trees:
            try:
                v = me.value(tree, here)
            except (IndexError, ValueError, KeyError, TypeError, RecursionError, OverflowError):
                v = None
            if v is not None:
                env[key] = v
    planted = 0
    while queue:
        cell, text, owner = queue.pop(0)
        here = cell_place(cell)
        if not here:
            continue
        try:
            tree = parse(text)
            body = text[1:] if text.startswith("=") else text
            top = tree
            while top["k"] == "paren":
                top = top["a"]
            if top["k"] == "call" and top["name"] in PUTS and len(top["args"]) > max(PUTS[top["name"]]) and top["args"][PUTS[top["name"]][1]]["k"] == "ref":
                vi, ti = PUTS[top["name"]]
                target = _ref_key(top["args"][ti]["ref"], here) if me.same(top["args"][ti]["sheet"]) else None
                value = me.value(top["args"][vi], here)
                if target and value is not None:
                    shown = text_of(value)
                    if top["name"] != "SET.VALUE" and shown.startswith("="):
                        env.pop(target, None)
                        out.append({"cell": cell, "what": "puts", "function": top["name"], "target": target, "text": shown})
                        if planted < MAX_PLANTED:
                            planted += 1
                            queue.append((target, shown, None))
                    else:
                        env[target] = value
                        out.append({"cell": cell, "what": "puts", "function": top["name"], "target": target, "text": '"' + shown + '"'})
            v = me.value(tree, here)
            if v is not None:
                env[place_name(*here)] = v
            new, changed = me.render(tree, body, here)
            if out and out[-1]["cell"] == cell and out[-1]["what"] == "puts":
                if owner is not None and changed:
                    owner["rebuilt"] = "=" + new
                continue                                     # already shown as what it puts where
            if changed:
                entry = ({"cell": cell, "what": "value", "text": new} if new.startswith('"') and tree["k"] != "lit"
                         else {"cell": cell, "what": "formula", "text": "=" + new})
                if owner is None:
                    entry["planted"] = True
                out.append(entry)
                if owner is not None:
                    owner["rebuilt"] = entry["text"]
            elif owner is None:
                out.append({"cell": cell, "what": "formula", "text": text, "planted": True})
        except (Unreadable, IndexError, ValueError, KeyError, TypeError, RecursionError, OverflowError):
            continue
    return out


def lines(entries: list) -> list:
    """Text lines of the rebuilt list for a listing."""
    out = []
    for e in entries:
        if e["what"] == "puts":
            out.append(f"  {e['cell']:<7} {e['function']} puts into {e['target']}: {e['text']}")
        elif e.get("planted"):
            out.append(f"  {e['cell']:<7} (put there by FORMULA) {e['text']}")
        else:
            out.append(f"  {e['cell']:<7} {e['text']}")
    return out
