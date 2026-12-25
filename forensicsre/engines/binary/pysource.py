"""Python source rebuilt from compiled Python code, 3.8 to 3.14 (rx-12). Own code; nothing from the file is run.

Analogy: from the finished cake back to the recipe. Ingredients and steps are found again; remarks of the cook (comments), the exact layout,
and which of two equal ways of writing was used are lost. A function that is not understood is said to be so and shown as a listing.

How: pyflow.py gives the graph of a function. Here each block is worked through with a stack of expressions, "and", "or", "x if c else y" and
comprehensions are folded, and what is left becomes if, while, for, try and with. The text is written by Python's own ast module.
"""
from __future__ import annotations

import ast
import sys
import time

from .pycode import Code, Marked, NotRead, Slice, listing
from .pyflow import CONDS, EMPTY, ENDS, Flow
from .pymatch import Cases, Fits, holds, leads, pattern

MAX_BLOCKS, MAX_TEXT = 6000, 20_000_000
MARK = "\x00not rebuilt "
N = ast.Name
PLAIN = (ast.Name, ast.Constant)


FAULTS = (NotRead, RecursionError, KeyError, IndexError, AttributeError, TypeError, ValueError, StopIteration)      # foreign or damaged code never stops the rest
COPIES = 24                                                               # pieces of one function written out twice at most

class V:
    """One value on the stack. kind "": an expression; other kinds are marks (the end of a with, an error, an iterator)."""

    __slots__ = ("e", "kind", "x", "targets", "used", "seq", "left", "right", "asked", "home")
    count = 0

    def __init__(self, e=None, kind="", x=None):
        V.count += 1
        self.e, self.kind, self.x, self.targets, self.used, self.seq, self.left, self.right, self.asked = e, kind, x, [], 0, V.count, None, None, False
        self.home = None                                                  # the block it was made in


class FuncRef(ast.expr):
    """A function as a value: its definition is written where it gets its name."""
    _fields = ()


class Bind(ast.stmt):
    """except ... as name"""
    _fields = ()


class Append(ast.stmt):
    """An element put into a list, set or dict that is being built."""
    _fields = ()


class Edge:
    __slots__ = ("to", "stack", "src", "trail")

    def __init__(self, to, stack, src):
        self.to, self.stack, self.src, self.trail = to, stack, src, []


class Block:
    __slots__ = ("n", "nodes", "stmts", "stack", "kind", "cond", "a", "b", "cover", "ins", "done", "head", "target", "iter", "wait", "extra", "info", "past", "left", "works")

    def __init__(self, n):
        self.n, self.nodes, self.stmts, self.stack, self.kind, self.cond, self.a, self.b = n, [], [], None, "", None, None, None
        self.cover, self.ins, self.done, self.head, self.target, self.iter, self.wait = n.cover, [], False, False, None, None, []
        self.extra, self.info, self.past, self.left = [], None, False, set()
        self.works = False                                                # a block put into this one works something out

    def edges(self):
        return [e for e in (self.a, self.b) if e is not None]

    def outs(self):
        return self.edges() + self.extra

    def __repr__(self):
        return f"<B{self.n.i} {self.kind} {len(self.stmts)}>"


def constant(v):
    """A constant as an expression."""
    if type(v) is Marked:
        items = [constant(x) for x in v[1]]
        return ast.Set(items) if items else ast.Call(N("frozenset"), [], [])
    if type(v) is tuple:
        return ast.Tuple([constant(x) for x in v], ast.Load())
    if type(v) is Slice:
        return ast.Slice(*(None if x is None else constant(x) for x in v))
    if type(v) is Code:
        raise NotRead("code used as a plain value")
    if type(v) in (int, float) and (v < 0 or repr(v).startswith("-")):
        return ast.UnaryOp(ast.USub(), constant(-v))
    if type(v) is float and v != v:
        return ast.Call(N("float"), [ast.Constant("nan")], [])
    if type(v) is complex and (repr(v.real) != "0.0"):
        return ast.BinOp(constant(v.real), ast.Add(), ast.Constant(complex(0, v.imag)))
    return ast.Constant(v)


BIN = {"+": ast.Add, "&": ast.BitAnd, "//": ast.FloorDiv, "<<": ast.LShift, "@": ast.MatMult, "*": ast.Mult, "%": ast.Mod, "|": ast.BitOr, "**": ast.Pow, ">>": ast.RShift,
       "-": ast.Sub, "/": ast.Div, "^": ast.BitXor}
CMP = {"<": ast.Lt, "<=": ast.LtE, "==": ast.Eq, "!=": ast.NotEq, ">": ast.Gt, ">=": ast.GtE, "in": ast.In, "not in": ast.NotIn, "is": ast.Is, "is not": ast.IsNot}
FLIP = {ast.In: ast.NotIn, ast.NotIn: ast.In, ast.Is: ast.IsNot, ast.IsNot: ast.Is}


def negate(e):
    if isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.Not):
        return e.operand
    if isinstance(e, ast.Compare) and len(e.ops) == 1 and type(e.ops[0]) in FLIP:
        return ast.Compare(e.left, [FLIP[type(e.ops[0])]()], e.comparators)
    return ast.UnaryOp(ast.Not(), e)


def as_target(e):
    """An expression as the goal of an assignment."""
    if isinstance(e, (ast.Name, ast.Attribute, ast.Subscript)):
        e.ctx = ast.Store()
    return e


def stays_away(rows) -> bool:
    """True when the line behind these statements is never reached from them."""
    x = rows[-1] if rows else None
    return isinstance(x, (ast.Return, ast.Raise, ast.Break, ast.Continue)) or isinstance(x, ast.If) and stays_away(x.body) and stays_away(x.orelse)


def same_ast(a, b) -> bool:
    return ast.dump(a) == ast.dump(b)


class Builder:
    """One function, class body or module."""

    def __init__(self, code: Code, version: tuple, whole, kind: str = "module"):
        self.c, self.version, self.whole, self.kind = code, version, whole, kind
        self.new = version >= (3, 11)
        self.final = None                                                 # names that a finally part stores
        self.result = None                                                # the value a comprehension function gives back

    # ------------------------------------------------------------------------------------ values
    def use(self, v: V):
        """The expression of a value that is used up here."""
        if v.kind == "part" and len(v.x[0].x["goals"]) == 1:              # *args: *Ts
            return ast.Starred(self.use(v.x[0].x["value"]), ast.Load())
        if v.kind not in ("", "func"):
            raise NotRead(f"a value of the kind '{v.kind}' is used in an expression")
        v.used += 1
        if v.used > 1 and not isinstance(v.e, PLAIN) and not v.targets:
            self.twice.append(v)
        if v.targets:
            if len(v.targets) == 1 and isinstance(v.targets[0], ast.Name) and v.used == 1:
                e = v.e
                v.e = ast.NamedExpr(N(v.targets[0].id, ast.Store()), e)
                v.targets = []
                return v.e
            raise NotRead("a value is stored and used in an unusual way")
        if v.kind == "func":
            return self.whole.lambda_of(self, v)
        return v.e

    def pop(self):
        if not self.st:
            raise NotRead("the stack of a function is empty")
        return self.st.pop()

    def popn(self, n):
        if n > len(self.st):
            raise NotRead("the stack of a function is empty")
        out = self.st[len(self.st) - n:]
        del self.st[len(self.st) - n:]
        return out

    def push(self, e, kind="", x=None):
        if e is not None and type(e) not in (ast.Constant, ast.Name):
            self.busy.add(self.here)
        v = V(e, kind, x)
        v.home = self.now
        self.st.append(v)
        return v

    def pushes(self, e):
        return self.push(e)

    def name(self, n):
        return ".0" if n == ".0" else n

    # ------------------------------------------------------------------------------------ storing
    def store(self, v: V, target, line=None):
        """A value gets a name (or goes into an attribute, an element)."""
        if v.kind in ("param", "params") or isinstance(target, ast.Name) and target.id == ".generic_base":
            return
        if v.kind == "alias":
            self.out(ast.TypeAlias(target, v.x[1], v.x[2]))
            return
        if v.kind == "saved" or v.kind == "exc" and not isinstance(target, ast.Name):
            return
        if v.kind == "exc":
            b = Bind()
            b.name = target.id
            self.out(b)
            return
        if v.kind in ("enter", "item"):
            v.x["target"] = target
            return
        if v.kind == "part":
            owner, i = v.x
            owner.x["goals"][i] = target
            if all(g is not None for g in owner.x["goals"]):
                goals = list(owner.x["goals"])
                if owner.x["star"] is not None:
                    goals[owner.x["star"]] = ast.Starred(goals[owner.x["star"]], ast.Store())
                self.store(owner.x["value"], ast.Tuple(goals, ast.Store()), line)
            return
        if any(o is v for o in self.st):                                  # copied before: a = b = value, or (a := value)
            v.targets.append(target)
            return
        if v.kind == "from":
            if v.x["owner"]["path"]:
                self.out(ast.Import([ast.alias(v.x["owner"]["module"], target.id if isinstance(target, ast.Name) else None)]))
                return
            v.x["names"].append((v.x["last"], target.id if isinstance(target, ast.Name) else None))
            return
        if v.kind == "import":
            self.imported(v, target)
            return
        if v.kind not in ("", "func"):
            raise NotRead(f"a value of the kind '{v.kind}' is stored")
        waiting = [o for o in self.st if o.kind in ("", "func") and o not in self.base]
        if waiting or self.later:
            self.later.append((v, target))
            if not waiting:
                rows, self.later = sorted(self.later, key=lambda r: r[0].seq), []
                if len({id(r[0]) for r in rows}) != len(rows) or any(r[0].targets for r in rows):
                    raise NotRead("several values are stored in an unusual order")
                self.out(ast.Assign([ast.Tuple([r[1] for r in rows], ast.Store())], ast.Tuple([self.use(r[0]) for r in rows], ast.Load())))
            return
        if v.kind == "func" or isinstance(v.e, (ast.Call, FuncRef)):
            done = self.whole.definition(self, v, target)
            if done is not None:
                self.out(done)
                return
        goals, v.targets = v.targets + [target], []
        if v.left is not None and v.left[0] == "inplace" and len(goals) == 1 and same_ast(ast.Expression(as_load(v.left[1])), ast.Expression(as_load(target))):
            self.out(ast.AugAssign(target, v.left[2], v.left[3]))
            return
        self.out(ast.Assign(goals, self.use(v)))

    def out(self, stmt):
        if not isinstance(stmt, Append) and any(self.waits(v) for v in self.st):
            raise NotRead("a value is worked out before a statement and used after it")
        stmt.lineno = self.line or 0
        self.stmts.append(stmt)

    @staticmethod
    def waits(v):
        """A value with a call or the like in it that stands in no statement yet."""
        return v.kind == "" and not v.used and not v.asked and not v.targets and v.e is not None and any(isinstance(x, (ast.Call, ast.Attribute, ast.Subscript, ast.Await, ast.Yield, ast.YieldFrom)) for x in ast.walk(v.e))

    # ------------------------------------------------------------------------------------ one block
    def run(self, b: Block, stack: list):
        """Works through the instructions of a block."""
        self.now = b
        self.st, self.stmts, self.later, self.base, self.gone = list(stack), b.stmts, [], list(stack), None
        for i, n in enumerate(b.nodes):
            self.here, self.line, self.ended = n, n.line, i > 0 and b.nodes[i - 1].op == "END_FOR"
            if n.op == "FITS":
                b.kind, b.cond = "cond", self.fits_case(n)
                b.a, b.b = self.way(n, "next", list(self.st), b), self.way(n, "to", list(self.st), b)
                break
            if n.op in CONDS:
                top = self.st[-1] if n.op.startswith("OR_POP") else self.pop()
                if n.op.startswith("OR_POP"):
                    stay, go = list(self.st), self.st[:-1]
                else:
                    stay = go = list(self.st)
                b.kind = "cond"
                self.named([v for v in self.st if v is not top])
                value = top
                if self.st and self.st[-1] is top:                        # 3.12 and later: x and y copies x before it asks
                    top.asked = True
                if n.op in ("IF_NONE", "IF_NOT_NONE"):
                    value = V(ast.Compare(self.use(top), [ast.Is()], [ast.Constant(None)]))
                jump, fall = self.way(n, "to", stay, b), self.way(n, "next", go, b)
                b.cond = value
                b.a, b.b = (jump, fall) if n.op in ("IF_TRUE", "OR_POP_TRUE", "IF_NONE") else (fall, jump)
                if value.kind not in ("", "func", "match", "exitcall"):
                    raise NotRead(f"a test of a value of the kind '{value.kind}'")
                break
            if n.op == "FOR_ITER":
                it = self.pop()
                if it.kind != "iter":
                    raise NotRead("a loop over something unusual")
                b.kind, b.iter = "for", it
                b.info = {"target": None, "async": n.arg == "async"}
                keep = self.version >= (3, 13) and n.arg != "async"
                b.a = self.way(n, "next", self.st + [it, V(None, "item", b.info)], b)
                b.b = self.way(n, "to", self.st + ([it] if keep else []), b)
                break
            if n.op in ENDS:
                self.end(n, b)
                break
            if n.op == "PASS":
                b.kind, b.a = "goto", Edge(n, list(self.st), b)
                break
            self.step(n)
            if self.gone is not None:                                     # break: what stands behind it begins a new block
                it, self.gone = self.gone, None
                rest = b.nodes[b.nodes.index(n) + 1:]
                if rest and rest[0].op not in ENDS:
                    new = Block(rest[0])
                    new.nodes, new.left, new.wait, b.nodes = rest, {it}, [b], b.nodes[:-len(rest)]
                    self.rank[new] = self.rank[b]
                    for m in {rest[-1].next, rest[-1].to} - {None}:
                        if rest[-1].op not in ENDS and m in self.at:
                            self.at[m].wait = [new if x is b else x for x in self.at[m].wait]
                    self.fresh.append(new)
                    b.kind, b.a = "goto", Edge(new, list(self.st), b)
                    break
                if not rest and b.nodes[-1].next is not None:
                    self.at[b.nodes[-1].next].left.add(it) if len(self.at[b.nodes[-1].next].wait) else None
        else:
            self.named([v for v in self.st if v.asked])
            b.kind, b.a = "goto", self.way(b.nodes[-1], "next", list(self.st), b)
        if self.later:
            raise NotRead("several values are stored in an unusual order")
        b.done, b.stack = True, list(self.st)

    def named(self, rows):
        """case z if z > 3: the subject has a name now and stays for the next case."""
        for v in dict.fromkeys(rows):
            if v.kind == "" and v.targets and not v.used:
                goals, v.targets = v.targets, []
                if not isinstance(v.e, PLAIN) or isinstance(v.e, N) and v.e.id in self.flow.renewed:
                    self.subject(v)
                self.out(ast.Assign(goals, v.e))
                v.asked = True

    def subject(self, v):
        """The subject of a match statement gets a name of its own."""
        if isinstance(v.e, N) and v.e.id in self.whole.invented:
            return
        i, taken = 1, {*self.c.varnames, *self.c.names, *self.c.freevars, *self.c.cellvars, *self.whole.invented}
        while f"_subject{i}" in taken:
            i += 1
        name, e = f"_subject{i}", v.e
        self.whole.invented.add(name)
        v.e = N(name, ast.Load())
        self.out(ast.Assign([N(name, ast.Store())], e))

    def fits_case(self, n):
        """The test of one case. A subject that is worked out gets a name of its own, because every case looks at it."""
        what, names, stays = n.arg
        v = self.st[-1] if stays else self.pop()
        if v.kind != "" or v.used:
            raise NotRead("a match statement of an unusual form")
        if not isinstance(v.e, PLAIN) and stays or isinstance(v.e, N) and (v.e.id in {x[0] for x in names} or v.e.id in self.flow.renewed):
            self.subject(v)
        self.outside.update(x for x in names if x[1] in ("global", "deref"))
        self.busy.add(n)
        v.asked = True                                                    # thrown away when the case is decided: no statement of its own

        def value(x, plain=False):
            if plain:
                return constant(x)
            e = constant(x[0].arg) if x[0].op == "CONST" else N(x[0].arg[0], ast.Load())
            for a in x[1:]:
                e = ast.Attribute(e, a.arg, ast.Load())
            return e
        return V(Fits(v.e if stays else self.use(v), pattern(what, value)))

    @staticmethod
    def way(n, which, stack, b):
        e = Edge(getattr(n, which), stack, b)
        e.trail = n.trail.get(which, [])
        return e

    def end(self, n, b):
        b.kind = "end"
        if n.op not in ("RETURN_VALUE", "RAISE_VARARGS", "LEAVE") and any(self.waits(v) for v in self.st):
            raise NotRead("a value is worked out and thrown away")
        if n.op == "LEAVE":                                              # rx-25: a value made for the return still waits; else return None
            waiting = [v for v in self.st if self.waits(v)]
            self.out(ast.Return(self.use(waiting[-1]) if waiting else None))
        elif n.op == "RETURN_VALUE":
            v = self.pop()
            if self.kind == "generic":
                self.result = v
                self.out(ast.Return(None))
            elif v.kind == "listing" or isinstance(v.e, Coll) or self.kind == "comprehension" and getattr(v.e, "generators", None):
                self.result = v
                self.out(ast.Return(v.e))
            else:
                self.out(ast.Return(self.use(v)))
        elif n.op == "RAISE_VARARGS":
            parts = [self.use(v) for v in self.popn(n.arg)]
            self.out(ast.Raise(*(parts + [None, None])[:2]))
        else:
            b.kind = "reraise"

    def step(self, n):
        op, arg = n.op, n.arg
        f = getattr(self, "op_" + op, None)
        if f is None:
            raise NotRead(f"the instruction {op} is not rebuilt yet")
        f(arg)

    # ------------------------------------------------------------------------------------ the instructions
    def op_CONST(self, arg):
        self.push(None, "code", arg) if type(arg) is Code else self.push(constant(arg)).__setattr__("x", (arg,))

    def op_LOAD(self, arg):
        if arg[0] == ".0":                                                # what a comprehension function goes through
            self.push(None, "iter", N(".0", ast.Load()))
            return
        self.push(N(arg[0], ast.Load()))
        self.st[-1].e.at, self.st[-1].e.by = self.here.cover, self
        if arg[1] == "assert" or self.version == (3, 8) and arg[0] == "AssertionError":
            self.st[-1].e.is_assert = True

    def op_STORE(self, arg):
        self.store(self.pop(), N(arg[0], ast.Store()))
        if arg[1] in ("global", "deref"):
            self.outside.add(arg)

    def op_DELETE(self, arg):
        self.out(ast.Delete([N(arg[0], ast.Del())]))
        if arg[1] in ("global", "deref"):
            self.outside.add(arg)

    def op_SAVE(self, arg):
        self.push(None, "saved")

    def op_CLOSURE(self, arg):
        self.push(N(arg, ast.Load()))

    def op_NULL(self, arg):
        self.push(None, "null")

    def op_NULL_UNDER(self, arg):
        self.st.insert(len(self.st) - 1, V(None, "null"))

    def op_POP_LOCALS(self, arg):
        self.pop()

    def op_LOAD_LOCALS(self, arg):
        self.push(ast.Call(N("locals", ast.Load()), [], []))

    def op_ATTR(self, arg):
        self.push(ast.Attribute(self.use(self.pop()), arg, ast.Load()))

    def op_SUPER(self, arg):
        name, two, method = arg
        rest = [self.use(v) for v in self.popn(3)]
        if method:
            self.op_NULL(None)
        self.push(ast.Attribute(ast.Call(rest[0], rest[1:] if two else [], []), name, ast.Load()))

    def op_STORE_ATTR(self, arg):
        obj = self.pop()
        self.store(self.pop(), ast.Attribute(self.use(obj), arg, ast.Store()))

    def op_DELETE_ATTR(self, arg):
        self.out(ast.Delete([ast.Attribute(self.use(self.pop()), arg, ast.Del())]))

    def subscript(self, obj, key, ctx):
        e = self.use(key)
        return ast.Subscript(self.use(obj), e, ctx)

    def op_BINARY_SUBSCR(self, arg):
        key, obj = self.pop(), self.pop()
        e = self.subscript(obj, key, ast.Load())
        self.push(e).right = (obj, key)

    def element(self, value, obj, keys, make):
        """x[i] = value; x[i] += value when the same x and i were copied before."""
        if value.left is not None and value.left[0] == "inplace" and value.left[4] is not None and value.left[4].right is not None:
            parts = value.left[4].right
            if parts[0] is obj and len(parts) == len(keys) + 1 and all(a is b for a, b in zip(parts[1:], keys)):
                self.out(ast.AugAssign(as_target(value.left[1]), value.left[2], value.left[3]))
                return
        self.store(value, make())

    def op_STORE_SUBSCR(self, arg):
        key, obj, value = self.pop(), self.pop(), self.pop()
        if isinstance(obj.e, ast.Name) and obj.e.id == "__annotations__" and isinstance(key.e, ast.Constant) and type(key.e.value) is str:
            self.annotated(key.e.value, value)
            return
        if self.c.name == "__annotate__" and isinstance(obj.e, Coll) and isinstance(obj.e.e, ast.Dict) and any(o is obj for o in self.st):
            obj.e.e.keys.append(self.use(key))                            # 3.14: {name: kind} filled one by one
            obj.e.e.values.append(self.use(value))
            return
        self.element(value, obj, (key,), lambda: self.subscript(obj, key, ast.Store()))

    def annotated(self, name, value):
        """name: kind  (3.8 to 3.13 at the top of a file or class)"""
        kind, last = self.whole.plain_kind(self.use(value)), self.stmts[-1] if self.stmts else None
        if isinstance(last, ast.Assign) and len(last.targets) == 1 and isinstance(last.targets[0], ast.Name) and last.targets[0].id == name:
            self.stmts.pop()
            self.out(ast.AnnAssign(last.targets[0], kind, last.value, 1))
        else:
            self.out(ast.AnnAssign(N(name, ast.Store()), kind, None, 1))

    def op_DELETE_SUBSCR(self, arg):
        key, obj = self.pop(), self.pop()
        self.out(ast.Delete([self.subscript(obj, key, ast.Del())]))

    def cut(self, low, high):
        return ast.Slice(*(None if isinstance(x, ast.Constant) and x.value is None else x for x in (self.use(low), self.use(high))), None)

    def op_BINARY_SLICE(self, arg):
        obj, low, high = self.popn(3)
        s = self.cut(low, high)
        self.push(ast.Subscript(self.use(obj), s, ast.Load())).right = (obj, low, high)

    def op_STORE_SLICE(self, arg):
        value, obj, low, high = self.popn(4)
        self.element(value, obj, (low, high), lambda: ast.Subscript(self.use(obj), self.cut(low, high), ast.Store()))

    def op_BUILD_SLICE(self, arg):
        parts = [self.use(v) for v in self.popn(arg)]
        self.push(ast.Slice(*[None if isinstance(x, ast.Constant) and x.value is None else x for x in parts]))

    def op_BINARY(self, arg):
        b, a = self.pop(), self.pop()
        left = self.use(a)
        self.push(ast.BinOp(left, BIN[arg](), self.use(b)))

    def op_INPLACE(self, arg):
        b, a = self.pop(), self.pop()
        left, right = self.use(a), self.use(b)
        self.push(ast.BinOp(left, BIN[arg](), right)).left = ("inplace", left, BIN[arg](), right, a)

    def op_UNARY(self, arg):
        v = self.pop()
        if v.kind == "match":
            raise NotRead("a test of an error type of an unusual form")
        e = self.use(v)
        if arg == "BOOL":
            self.push(ast.UnaryOp(ast.Not(), ast.UnaryOp(ast.Not(), e)))
            return
        self.push(ast.UnaryOp({"NOT": ast.Not, "NEGATIVE": ast.USub, "INVERT": ast.Invert, "POSITIVE": ast.UAdd}[arg](), e))

    def op_COMPARE(self, arg):
        b, a = self.pop(), self.pop()
        left = self.use(a)
        v = self.push(ast.Compare(left, [CMP[arg]()], [self.use(b)]))
        v.left, v.right = ("compare", a), b

    def op_EXC_MATCH(self, arg):
        kind = self.pop()
        if not self.new:
            self.pop()
        self.push(None, "match", self.use(kind))

    def op_COPY(self, arg):
        if not 0 < arg <= len(self.st):
            raise NotRead("the stack of a function is empty")
        self.st.append(self.st[-arg])

    def op_COPY_TWO(self, arg):
        self.st += self.popn(2) * 2

    def op_SWAP(self, arg):
        if arg > len(self.st):
            raise NotRead("the stack of a function is empty")
        self.st[-1], self.st[-arg] = self.st[-arg], self.st[-1]

    def op_ROT(self, arg):
        if arg > len(self.st):
            raise NotRead("the stack of a function is empty")
        self.st.insert(len(self.st) - arg, self.st.pop())

    def op_POP_TOP(self, arg):
        v = self.pop()
        if v.kind == "iter" and not self.ended:
            self.gone = v
        if v.kind in ("exc", "iter", "exit", "enter", "exitcall", "null", "saved", "from", "import"):
            if v.kind in ("from", "import"):
                self.imported(v, None)
            return
        if v.kind == "item":
            v.x["target"] = N("_", ast.Store())
            return
        if v.used or v.asked or any(o is v for o in self.st):                        # the copy of a value that is used elsewhere (a < b < c)
            return
        if v.kind == "part":                                              # _, _, x = ...: only the last store of a name stays
            n = self.here.next
            name = n.arg[0] if n is not None and n.op == "STORE" else "_"        # a name that is never read: only that it is not used is left of it
            if name == "_" and any(x.op == "LOAD" and x.arg[0] == "_" for x in self.flow.nodes):
                name = "_unused"
            self.store(v, N(name, ast.Store()))
            return
        if v.targets:
            goals, v.targets = v.targets, []
            self.out(ast.Assign(goals, self.use(v)))
            return
        home = v.home
        while home in self.moved:
            home = self.moved[home]
        if home is not None and home is not self.now and home in self.live and home.kind == "goto" and len(home.cover) > len(self.now.cover):
            s = ast.Expr(self.use(v))                                     # try: return g(a) with a finally part that returns itself: g(a) runs inside the try,
            s.lineno = self.line or 0                                     # its value is thrown away behind it. The statement stands where g(a) runs
            home.stmts.append(s)
            return
        self.out(ast.Expr(self.use(v)))

    def op_POP_ITER(self, arg):
        self.pop()

    def op_POP_EXCEPT(self, arg):
        for _ in range(1 if self.new else 3):
            if self.pop().kind != "exc":
                raise NotRead("the end of an except part does not fit")

    def op_PUSH_EXC_INFO(self, arg):
        self.push(None, "exc")

    def op_POP_FINALLY(self, arg):
        pass

    def op_END_FOR(self, arg):
        pass

    op_PASS = op_NOP = op_END_FOR

    # with
    def op_ENTER(self, arg):
        info = {"e": self.use(self.pop()), "target": None, "async": arg}
        for _ in range(2 if self.version >= (3, 14) else 1):
            self.push(None, "exit", info)
        self.push(None, "enter", info)

    def op_BEGIN_FINALLY(self, arg):
        self.push(None, "null")

    def op_WITH_CLEANUP_START(self, arg):
        if [v.kind for v in self.popn(2)] != ["exit", "null"]:
            raise NotRead("the end of a with statement does not fit")
        self.push(None, "exitcall")

    def op_WITH_CLEANUP_FINISH(self, arg):
        pass

    def op_WITH_END(self, arg):
        if self.pop().kind != "exitcall":
            raise NotRead("the end of a with statement does not fit")

    # building
    def op_BUILD_TUPLE(self, arg):
        rows = self.st[len(self.st) - arg:]
        if any(v.kind == "param" for v in rows):
            self.params = [v.x for v in self.popn(arg)]
            self.push(None, "params", self.params)
            return
        after = self.here.next
        if arg == 3 and after is not None and after.op == "CALL_INTRINSIC_1" and after.arg == 11:
            self.push(None, "raw", self.popn(arg))
            return
        self.push(ast.Tuple([self.use(v) for v in self.popn(arg)], ast.Load()))

    def op_BUILD_LIST(self, arg):
        self.push(ast.List([self.use(v) for v in self.popn(arg)], ast.Load()) if arg else Coll(ast.List([], ast.Load())))

    def op_BUILD_SET(self, arg):
        self.push(ast.Set([self.use(v) for v in self.popn(arg)]) if arg else Coll(ast.Set([])))

    def op_BUILD_MAP(self, arg):
        parts = [self.use(v) for v in self.popn(2 * arg)]
        self.push(ast.Dict(parts[::2], parts[1::2]) if arg else Coll(ast.Dict([], [])))

    def op_BUILD_CONST_KEY_MAP(self, arg):
        keys = self.pop()
        values = [self.use(v) for v in self.popn(arg)]
        self.push(ast.Dict(list(keys.e.elts), values))

    def op_BUILD_STRING(self, arg):
        self.push(ast.JoinedStr([p for v in self.popn(arg) for p in self.pieces(self.use(v))]))

    @staticmethod
    def pieces(e):
        if isinstance(e, ast.JoinedStr):
            return e.values
        if isinstance(e, ast.Constant) and type(e.value) is str:
            return [e]
        return [ast.FormattedValue(e, -1, None)]

    def op_FORMAT(self, arg):
        how, spec = arg
        form = self.use(self.pop()) if spec else None
        v = self.pop()
        e = self.use(v)
        if v.kind == "" and isinstance(v.left, tuple) and v.left[0] == "convert":
            how = v.left[1]
        self.push(ast.JoinedStr([ast.FormattedValue(e, how, None if form is None else ast.JoinedStr(self.pieces(form)))]))

    def op_CONVERT(self, arg):
        self.push(self.use(self.pop())).left = ("convert", arg)

    def op_BUILD_INTERPOLATION(self, arg):
        """3.14: {value} of a t"..." text; its own text is kept next to it."""
        form = self.use(self.pop()) if arg & 1 else None
        said = self.pop().e
        how = {0: -1, 1: 115, 2: 114, 3: 97}[arg >> 2]
        e = ast.FormattedValue(self.use(self.pop()), how, None if form is None else ast.JoinedStr(self.pieces(form)))
        e.said = said.value if isinstance(said, ast.Constant) else ""
        self.push(e)

    def op_BUILD_TEMPLATE(self, arg):
        """The texts and the values between them."""
        values, texts = self.use(self.pop()), self.use(self.pop())
        if not isinstance(texts, ast.Tuple) or not isinstance(values, ast.Tuple):
            raise NotRead("a template string of an unusual form")
        rows = []
        for i, x in enumerate(texts.elts):
            rows += ([x] if x.value else []) + values.elts[i:i + 1]
        self.push(Template(rows))

    def grow(self, arg, kind):
        """An element, or a whole list, put into the container that lies further down."""
        v = self.pop()
        e = self.use(v)
        if arg > len(self.st):
            raise NotRead("the stack of a function is empty")
        box = self.st[-arg]
        inner = box.e.e if isinstance(box.e, Coll) else box.e
        if kind == "extend" and isinstance(inner, (ast.List, ast.Set)):
            star = ast.Starred(e, ast.Load())
            if type(inner) is ast.Set and isinstance(e, ast.Set) and v.x is not None or type(inner) is ast.List and isinstance(e, ast.Tuple) and v.x is not None:
                if not inner.elts:
                    box.e = type(inner)(list(e.elts), ast.Load()) if type(inner) is ast.List else ast.Set(list(e.elts))
                    return
            items = inner.elts + [star]
            box.e = ast.List(items, ast.Load()) if type(inner) is ast.List else ast.Set(items)
        elif kind == "update" and isinstance(inner, ast.Dict):
            if isinstance(e, ast.Dict) and not any(k is None for k in e.keys) and len(e.keys) >= 15:
                box.e = ast.Dict(inner.keys + e.keys, inner.values + e.values)
            else:
                box.e = ast.Dict(inner.keys + [None], inner.values + [e])
        else:
            raise NotRead("a container is built in an unusual way")

    def op_LIST_EXTEND(self, arg):
        self.grow(arg, "extend")

    op_SET_UPDATE = op_LIST_EXTEND

    def op_DICT_UPDATE(self, arg):
        self.grow(arg, "update")

    op_DICT_MERGE = op_DICT_UPDATE

    def op_LIST_APPEND(self, arg):
        value = self.pop()
        self.append(arg, self.use(value))

    op_SET_ADD = op_LIST_APPEND

    def op_MAP_ADD(self, arg):
        key, value = self.popn(2)
        self.append(arg, (self.use(key), self.use(value)))

    def append(self, arg, value):
        if arg > len(self.st):
            raise NotRead("the stack of a function is empty")
        box = self.st[-arg]
        inner = box.e.e if isinstance(box.e, Coll) else box.e
        loop = any(v.kind == "iter" for v in self.st[len(self.st) - arg:])
        if not loop and isinstance(inner, (ast.List, ast.Set)):           # [*a, b]
            items = inner.elts + [value]
            box.e = ast.List(items, ast.Load()) if type(inner) is ast.List else ast.Set(items)
            return
        if not loop and isinstance(inner, ast.Dict):
            box.e = ast.Dict(inner.keys + [value[0]], inner.values + [value[1]])
            return
        if isinstance(box.e, ast.Name) and box.e.id == "__conditional_annotations__":
            box.used += 1                                                 # 3.14 notes which annotations were reached
            return
        a = Append()
        a.box, a.value = box, value
        self.out(a)

    def op_LIST_TO_TUPLE(self, arg):
        e = self.use(self.pop())
        self.push(ast.Tuple(e.e.elts if isinstance(e, Coll) else e.elts, ast.Load()))

    def stars(self, arg):
        out = []
        for v in self.popn(arg):
            e = self.use(v)
            e = e.e if isinstance(e, Coll) else e
            out += e.elts if isinstance(e, (ast.Tuple, ast.List, ast.Set)) else [ast.Starred(e, ast.Load())]
        return out

    def op_BUILD_TUPLE_UNPACK(self, arg):
        self.push(ast.Tuple(self.stars(arg), ast.Load()))

    op_BUILD_TUPLE_UNPACK_WITH_CALL = op_BUILD_TUPLE_UNPACK

    def op_BUILD_LIST_UNPACK(self, arg):
        self.push(ast.List(self.stars(arg), ast.Load()))

    def op_BUILD_SET_UNPACK(self, arg):
        self.push(ast.Set(self.stars(arg)))

    def op_BUILD_MAP_UNPACK(self, arg):
        keys, values = [], []
        for v in self.popn(arg):
            e = self.use(v)
            e = e.e if isinstance(e, Coll) else e
            if isinstance(e, ast.Dict):
                keys, values = keys + e.keys, values + e.values
            else:
                keys, values = keys + [None], values + [e]
        self.push(ast.Dict(keys, values))

    op_BUILD_MAP_UNPACK_WITH_CALL = op_BUILD_MAP_UNPACK

    def op_UNPACK_SEQUENCE(self, arg, star=None):
        v = self.pop()
        owner = V(None, "unpack", {"value": v, "goals": [None] * arg, "star": star})
        if not arg:
            self.store(v, ast.Tuple([], ast.Store()))
        self.st += [V(None, "part", (owner, i)) for i in range(arg - 1, -1, -1)]

    def op_UNPACK_EX(self, arg):
        self.op_UNPACK_SEQUENCE((arg & 255) + (arg >> 8) + 1, arg & 255)

    # calls
    def call(self, func, args, keys=()):
        if func.kind == "exit":
            self.push(None, "exitcall")
            return
        n = len(args) - len(keys)
        if func.kind == "func":
            inner = self.whole.comprehension(self, func, args)
            if inner is not None:
                self.push(inner)
                return
        if func.kind == "build":
            self.push(None, "class", (args, keys))
            made = self.st[-1]
            made.e, made.kind = FuncRef(), "func"
            made.e.v = made
            made.x = ("class", args, keys)
            return
        f = self.use(func)
        parts = []
        for v in args[:n]:
            if v.kind == "func":
                v.used += 1
                parts.append(v.e if not self.whole.is_lambda(v) else self.whole.lambda_of(self, v))
            else:
                parts.append(self.use(v))
        self.push(ast.Call(f, parts, [ast.keyword(k, self.use(v)) for k, v in zip(keys, args[n:])])).x = None

    def op_CALL(self, arg):
        n, keys, new = arg
        if keys is None:
            keys = self.pop().x[0]
        args = self.popn(n)
        if not new:
            self.call(self.pop(), args, keys)
            return
        second, first = self.pop(), self.pop()
        if first.kind == "null":
            self.call(second, args, keys)
        elif second.kind == "null" or first.kind == "exit":
            self.call(first, args, keys)
        else:
            self.call(first, [second] + args, keys)

    def op_CALL_EX(self, arg):
        more = None
        if arg == 2:
            more = self.pop()
            more = None if more.kind == "null" else more
        elif arg:
            more = self.pop()
        args = self.pop()
        if self.version >= (3, 13):
            self.pop()
            func = self.pop()
        else:
            func = self.pop()
            if self.new:
                if self.pop().kind != "null":
                    raise NotRead("a call of an unusual form")
        if func.kind == "build":                                          # class X(*bases, **words)
            a, m = self.use(args), None if more is None else self.use(more)
            a, m = a.e if isinstance(a, Coll) else a, m.e if isinstance(m, Coll) else m
            if not isinstance(a, ast.Tuple) or len(a.elts) < 2 or not isinstance(a.elts[0], FuncRef):
                raise NotRead("a class of an unusual form")
            words = [] if m is None else [ast.keyword(None, m)] if not isinstance(m, ast.Dict) else \
                [ast.keyword(None if k is None else k.value, v) for k, v in zip(m.keys, m.values)]
            made = self.push(FuncRef(), "func")
            made.e.v = made
            made.x = ("class", [a.elts[0].v, V(a.elts[1])] + [V(e) for e in a.elts[2:]], (), words)
            return
        f, a = self.use(func), self.use(args)
        a = a.e if isinstance(a, Coll) else a
        parts = list(a.elts) if isinstance(a, ast.Tuple) else [ast.Starred(a, ast.Load())]
        words = []
        if more is not None:
            m = self.use(more)
            m = m.e if isinstance(m, Coll) else m
            if isinstance(m, ast.Dict):
                for k, v in zip(m.keys, m.values):
                    words.append(ast.keyword(k.value if isinstance(k, ast.Constant) and type(k.value) is str and k.value.isidentifier() else None, v if k is None or isinstance(k, ast.Constant) else ast.Dict([k], [v])))
            else:
                words.append(ast.keyword(None, m))
        self.push(ast.Call(f, parts, words))

    def op_LOAD_BUILD_CLASS(self, arg):
        self.push(None, "build")

    def op_MAKE_FUNCTION(self, arg):
        if not self.new:
            self.pop()
        code = self.pop()
        if code.kind != "code":
            raise NotRead("a function made from something unusual")
        x = {"code": code.x, "defaults": None, "words": None, "kinds": None, "annotate": None}
        arg = arg or 0
        if arg & 8:
            self.pop()
        if arg & 4:
            x["kinds"] = self.use(self.pop())
        if arg & 2:
            x["words"] = self.use(self.pop())
        if arg & 1:
            x["defaults"] = self.use(self.pop())
        v = self.push(FuncRef(), "func", x)
        v.e.v = v

    def op_SET_FUNCTION_ATTRIBUTE(self, arg):
        func, value = self.pop(), self.pop()
        if func.kind != "func":
            raise NotRead("a function made from something unusual")
        if arg == 16:
            func.x["annotate"] = value
        elif arg != 8:
            func.x[{1: "defaults", 2: "words", 4: "kinds"}[arg]] = self.use(value)
        self.st.append(func)

    # loops, generators
    def op_GET_ITER(self, arg):
        if self.st and self.st[-1].kind == "iter":                        # asked for twice (3.13)
            return
        self.push(None, "iter", self.use(self.pop()))

    op_GET_AITER = op_GET_ITER

    def op_YIELD_VALUE(self, arg):
        e = self.use(self.pop())
        self.push(ast.Yield(None if isinstance(e, ast.Constant) and e.value is None else e))

    def op_YIELD_FROM(self, arg):
        self.push(ast.YieldFrom(self.use(self.pop())))

    def op_AWAIT(self, arg):
        v = self.pop()
        if v.kind in ("enter", "exitcall"):
            self.st.append(v)
        else:
            e = self.use(v)                                               # up to 3.11 the compiler itself waits for [... async for ...]
            self.push(e if isinstance(e, (ast.ListComp, ast.SetComp, ast.DictComp)) else ast.Await(e))

    # imports
    def op_IMPORT_NAME(self, arg):
        names, level = self.pop(), self.pop()
        self.push(None, "import", {"module": arg, "level": level.x[0], "wanted": names.x[0], "names": [], "last": None, "path": False})

    def op_IMPORT_FROM(self, arg):
        v = self.st[-1] if self.st else V()
        if v.kind != "import":
            if v.kind == "from" and v.x["owner"]["path"]:                 # import a.b.c as d
                self.st.append(V(None, "from", {**v.x, "last": arg}))
                return
            raise NotRead("an import of an unusual form")
        x = v.x
        self.st.append(V(None, "from", {"names": x["names"], "last": arg, "owner": x}))

    def op_IMPORT_STAR(self, arg):
        x = self.pop().x
        self.out(ast.ImportFrom(x["module"] or None, [ast.alias("*", None)], x["level"]))

    def imported(self, v, target):
        x = v.x
        if v.kind == "from":
            return
        if x["wanted"] is None and not x["names"] and target is None and "." in x["module"]:
            x["path"] = True
            return
        if x["wanted"] is None and x["names"] and target is None:         # import a.b as c
            self.out(ast.Import([ast.alias(x["module"], x["names"][-1][1])]))
        elif x["wanted"] is None or not x["names"] and target is not None:
            name = target.id if isinstance(target, ast.Name) else None
            first = x["module"].split(".")[0]
            self.out(ast.Import([ast.alias(x["module"], None if name in (None, first) and not ("." in x["module"] and x["names"]) else name)]))
            if name is None:
                raise NotRead("an import of an unusual form")
        else:
            self.out(ast.ImportFrom(x["module"] or None, [ast.alias(a, None if a == b or b is None else b) for a, b in x["names"]], x["level"]))

    def op_CALL_INTRINSIC_1(self, arg):
        if arg == 2:
            self.op_IMPORT_STAR(None)
            self.op_CONST(None)
        elif arg == 4:
            pass
        elif arg == 5:
            self.push(ast.UnaryOp(ast.UAdd(), self.use(self.pop())))
        elif arg == 6:
            self.op_LIST_TO_TUPLE(None)
        elif arg in (7, 8, 9):                                            # T, **P, *Ts
            self.push(None, "param", Param({7: "", 8: "**", 9: "*"}[arg] + self.pop().e.value, None, None))
        elif arg == 10 and self.kind == "generic":                        # the base Generic[T] of class name[T]
            self.pop()
            self.push(N(".generic_base", ast.Load())).asked = True
        elif arg == 11:                                                   # type X = ...
            name, params, func = self.pop().x
            self.push(None, "alias", (name.e.value, params.x if params.kind == "params" else [], self.whole.late(func)))
        else:
            raise NotRead("type parameters of an unusual form")

    def op_CALL_INTRINSIC_2(self, arg):
        b, a = self.pop(), self.pop()
        if arg in (2, 3):                                                 # T: int, T: (int, str)
            self.push(None, "param", Param(a.e.value, self.whole.late(b), None))
        elif arg == 5 and a.kind == "param":                              # T = int
            a.x.default_value = self.whole.late(b)
            self.st.append(a)
        elif arg == 4 and "func" in (a.kind, b.kind):
            self.st.append(a if a.kind == "func" else b)
        else:
            raise NotRead("type parameters of an unusual form")

    # ------------------------------------------------------------------------------------ the graph of blocks
    def graph(self):
        """Blocks from the nodes, each with its ways in."""
        flow = self.flow = Flow(self.c, self.version)
        if self.kind not in ("function", "comprehension", "generic"):      # a file or a class body has one end
            ends = [n for n in flow._alive() if n.op == "CONST" and n.arg is None and n.next is not None and n.next.op == "RETURN_VALUE"]
            for n in flow.nodes if len(ends) > 1 else ():
                n.next, n.to = ends[0] if n.next in ends else n.next, ends[0] if n.to in ends else n.to
            for h, n in flow.swallow.items():
                flow.swallow[h] = ends[0] if n in ends else n
            if ends:
                ends[0].cover = ends[0].next.cover = ()
                flow.entry = ends[0] if flow.entry in ends else flow.entry
        alive = flow._alive()
        ways = {n: 0 for n in alive}
        for n in alive:
            for m in (n.next, n.to):
                if m is not None:
                    ways[m] = ways.get(m, 0) + 1
        starts = {flow.entry}
        for h, kind in flow.kinds.items():
            m = flow.swallow.get(h) if kind == "with" else flow._start(h)
            if m is not None:
                starts.add(m)
        for n in alive:
            if n.op in CONDS or n.op in ("FOR_ITER", "PASS"):
                starts |= {m for m in (n.next, n.to) if m is not None}
            if n.op in ("FOR_ITER", "PASS"):
                starts.add(n)
            if n.op == "POP_EXCEPT" and n.next is not None:
                starts.add(n.next)
            for m in (n.next, n.to):
                if m is not None and (ways[m] > 1 or m.cover != n.cover):
                    starts.add(m)
        self.at = {}
        for s in starts & set(alive):
            b = self.at[s] = Block(s)
            n = s
            while n is not None:
                b.nodes.append(n)
                if n.op in CONDS or n.op in ENDS or n.op in ("FOR_ITER", "PASS") or n.next in starts:
                    break
                n = n.next
        if len(self.at) > MAX_BLOCKS:
            raise NotRead("a function with too many ways")
        for n in alive:
            if n.op == "POP_EXCEPT" and n.next in self.at:
                self.at[n.next].past = True
        self.entry = self.at[flow.entry]

    def prepare(self):
        """Order of the blocks, and which ways lead back."""
        def goes(b):
            last = b.nodes[-1]
            out = [self.at[m] for m in (last.next, last.to) if m is not None] if last.op not in ENDS else []
            for h in b.cover:
                m = self.flow.swallow.get(h) if self.flow.kinds[h] == "with" else self.flow._start(h)
                if m is not None and m in self.at and self.at[m] is not b:
                    out.append(self.at[m])
            return out
        seen, order, todo = {self.entry}, [], [(self.entry, iter(goes(self.entry)))]
        while todo:
            b, it = todo[-1]
            for m in it:
                if m not in seen:
                    seen.add(m)
                    todo.append((m, iter(goes(m))))
                    break
            else:
                order.append(b)
                todo.pop()
        order.reverse()
        self.rank = {b: i for i, b in enumerate(order)}
        self.order = order
        for b in order:
            last = b.nodes[-1]
            for m in ((last.next, last.to) if last.op not in ENDS else ()):
                if m is not None:
                    b2 = self.at[m]
                    b2.wait.append(b)
                    if self.rank[b2] <= self.rank[b]:
                        b2.head = True
        self.regions = {}
        for b in order:                                                   # the first block of every watched region
            for h in b.cover:
                if h not in self.regions:
                    self.regions[h] = {"first": b, "handler": None, "with": None, "stack": None}

    def work(self):
        """Every block is worked through once its ways in are known; expressions are folded on the way."""
        self.twice, self.outside, self.errors, self.fresh, self.busy, self.moved = [], set(), set(), [], set(), {}
        self.graph()
        self.prepare()
        start = []
        self.live = set()
        known = {self.entry: [Edge(self.entry, start, None)]}
        self.known = known
        todo = [self.entry]
        left = dict.fromkeys(self.order)
        while left:
            if time.monotonic() > self.whole.deadline:
                raise NotRead("the time limit was reached")
            ready = None
            for b in sorted(todo, key=self.after_filling):                # the code behind a comprehension waits for its loop, the inner one first
                if b in left and known.get(b) and all(p.done or self.rank[p] >= self.rank[b] for p in b.wait) and self.alike([e.stack for e in known[b]]):
                    ready = b
                    break
            if ready is None:
                cands = [b for b in todo if b in left and known.get(b)]
                if not cands:
                    break
                if not self.split(cands, todo, left):
                    raise NotRead("the values of two ways that meet do not fit together")
                continue
            todo.remove(ready)
            del left[ready]
            b = ready
            stack = known[b][0].stack
            for h in b.cover:
                r = self.regions[h]
                if r["first"] is b:
                    r["stack"] = list(stack)
                    if self.flow.kinds[h] == "with":
                        if not stack or stack[-1].kind != "enter":
                            raise NotRead("a with statement of an unusual form")
                        r["with"] = stack[-1].x
                        marks = 3 if self.version >= (3, 14) else 2
                        m, rest = self.flow.swallow.get(h), list(stack[:-marks])
                    else:
                        m, rest = self.flow._start(h), list(stack) + [V(None, "exc") for _ in range(1 if self.new else 6)]
                        if self.version == (3, 8) and self.flow.kinds[h] == "finally":
                            rest = list(stack) + [V(None, "exc") for _ in range(6)]
                    if m is not None:
                        e = Edge(self.at[m], rest, b)
                        r["handler"] = e
                        if self.flow.kinds[h] != "with":
                            self.errors.add(e)
                        b.extra.append(e)
                        known.setdefault(e.to, []).append(e)
                        todo.append(e.to) if e.to not in todo else None
            self.run(b, stack)
            self.live.add(b)
            for new in self.fresh:
                left[new] = None
            self.fresh = []
            for e in b.edges():
                e.to = self.at[e.to] if not isinstance(e.to, Block) else e.to
                if e.to not in left and known.get(e.to) and not self.alike([known[e.to][0].stack, e.stack]):
                    raise NotRead("the values of two ways that meet do not fit together")     # reva-final-01: a way back brings another value than the first one
                known.setdefault(e.to, []).append(e)
                if e.to in left and e.to not in todo:
                    todo.append(e.to)
            self.fold(b)
            todo.sort(key=self.rank.get)
        for v in self.twice:
            if v.used > 1:
                raise NotRead("a value is used twice")

    def after_filling(self, b):
        rows = self.known.get(b, [])
        return max((len(e.stack) for e in rows if e.src is not None and e.src.kind == "for" and e is e.src.b and any(isinstance(v.e, Coll) for v in e.stack)), default=1 << 20) * -1 % (1 << 20)

    def split(self, cands, todo, left):
        """A return that several ways share with different values becomes one return for each way."""
        for b in cands:
            small = len(b.nodes) < 4 and all(n.op in ("POP_TOP", "ROT", "SWAP") for n in b.nodes) or b.n in self.flow.shared and len(b.nodes) < 14 and b.nodes[-1].op not in CONDS | {"FOR_ITER", "PASS"}
            if (b.n.op in ENDS or small or len(b.nodes) < 8 and b.nodes[-1].op in ENDS) and not b.head and all(p.done for p in b.wait) and not self.first_of(b):
                for e in self.known[b][1:]:
                    new = Block(b.n)
                    new.nodes, new.wait = list(b.nodes), []
                    e.to, self.known[new], self.rank[new], left[new] = new, [e], self.rank[b], None
                    todo.append(new)
                    if small and b.nodes[-1].next in self.at:
                        self.at[b.nodes[-1].next].wait.append(new)
                del self.known[b][1:]
                return True
        return False

    @staticmethod
    def alike(stacks):
        a = stacks[0]
        same = lambda x, y: x.kind == y.kind == "" and type(x.e) is type(y.e) is ast.Constant and x.used == y.used == 0 and x.e.value is y.e.value
        return all(len(s) == len(a) and all(x is y or same(x, y) or x.kind == y.kind != "" and x.kind in ("exc", "null", "saved", "exitcall") for x, y in zip(a, s)) for s in stacks[1:])

    def drop(self, e):
        rows = self.known.get(e.to, [])
        if e in rows:
            rows.remove(e)

    def lead(self, e, to, stack):
        """An edge gets a new goal."""
        self.drop(e)
        e.to, e.stack = to, stack
        self.known.setdefault(to, []).append(e)

    def single(self, b):
        """The one way into b, when there is only one and b starts no region."""
        rows = self.known.get(b, [])
        return rows[0] if len(rows) == 1 and b.done and b is not self.entry and all(p.done for p in b.wait) else None

    def first_of(self, b):
        return any(self.regions[h]["first"] is b for h in b.cover)

    def fold(self, b):
        """Folds around b as long as something changes."""
        todo, steps = self.near(b), 0
        while todo:
            steps += 1
            if steps > 20000:
                raise NotRead("the expressions of a function are too long")
            b = todo.pop()
            if b not in self.live or not b.done:
                continue
            for x in self._fold(b):
                if x is not None and x in self.live:
                    todo += self.near(x)

    def near(self, b):
        """A changed block, the blocks that lead to it and the loops it leads to."""
        return [e.to for e in b.edges() if isinstance(e.to, Block) and e.to.kind == "for"] + [e.src for e in self.known.get(b, []) if e.src is not None] + [b]

    def _fold(self, b):
        rows = self.known.get(b, [])
        # an empty block: the ways lead on
        if b.kind == "goto" and not b.stmts and b.a.to is not b and b is not self.entry and not b.head and not (b.past and not self.idle(b)) and rows and not self.first_of(b) and all(p.done for p in b.wait):
            plain = len(b.a.stack) <= len(rows[0].stack) and all(x is y for x, y in zip(b.a.stack, rows[0].stack))
            if (len(rows) == 1 or plain) and all(e not in self.errors and (e.src is None or len(b.cover) == len(e.src.cover) or len(b.cover) < len(e.src.cover) and plain or e in e.src.extra and (plain or self.idle(b) and not self.renamed(b.a.stack[len(rows[0].stack):], b.a.to.cover, True) or b.a.to.cover == b.cover)) for e in rows):
                if b.left:
                    b.a.to.left |= b.left
                goal, stack = b.a.to, b.a.stack
                self.drop(b.a)
                srcs = [e.src for e in rows]
                for x in srcs if not self.idle(b) else ():
                    if x is not None:
                        x.works = True
                for e in list(rows):
                    e.trail = e.trail + b.a.trail
                    self.lead(e, goal, list(stack))
                self.live.discard(b)
                return srcs + [goal]
        # one after the other
        e = self.single(b)
        if e is not None and e.src is not None and e.src.kind == "goto" and e.src.a is e and e.src.cover == b.cover and e.src is not b and not self.first_of(b) and not b.head and b.kind != "for" and not b.past and not b.left:
            a = e.src
            self.drop(e)
            a.stmts += b.stmts
            a.works = a.works or not self.idle(b)
            self.moved[b] = a
            a.kind, a.cond, a.a, a.b, a.stack = b.kind, b.cond, b.a, b.b, b.stack
            for x in a.edges():
                x.src = a
            self.live.discard(b)
            return [a] + [x.to for x in a.edges()]
        if b.kind == "goto" and b.a.to.done and b.a.to in self.live and self.single(b.a.to) is b.a and b.a.to is not b:
            t = b.a.to
            if t.cover == b.cover and not self.first_of(t) and not t.head and t.kind != "for" and not t.past and not t.left:
                return [t]
        if b.kind == "for":
            if self.collapse(b):
                return [b, b.a.to] + [x.src for x in self.known.get(b, [])]
            if self.comp(b, 0) is None or b.info.get("tried"):
                return []
            b.info["tried"] = True                                         # the loop around it may be ready now
            return [f for x in self.known.get(b, []) if x.src is not None for f in [x.src] + [y.src for y in self.known.get(x.src, [])] if f is not None and f is not b and f.kind == "for" and f.a.to in (b, x.src)]
        if b.kind == "cond":
            if b.cond.kind == "match":
                return []
            for mine, other in ((b.a, b.b), (b.b, b.a)):
                t = mine.to
                # two tests that share a goal
                if t.done and t in self.live and t.kind == "cond" and not t.stmts and self.single(t) is mine and t.cover == b.cover and not self.first_of(t) and not t.head and t.cond.kind != "match" and t is not b:
                    for his, rest in ((t.a, t.b), (t.b, t.a)):
                        if his.to is other.to and self.alike([his.stack, other.stack]) and self.fits(b.cond, t.cond, mine is b.a):
                            self.join(b, t, mine is b.a, his is t.a)
                            return [b] + [x.src for x in self.known.get(b, [])] + [x.to for x in b.edges()]
                        # x and y, of which the value itself goes on
                        if his.to is other.to and (mine is b.a) != (his is t.a) and len(his.stack) == len(other.stack) == len(rest.stack) > 0 and other.stack[-1] is b.cond \
                                and his.stack[-1] is rest.stack[-1] is t.cond and self.alike([his.stack[:-1], other.stack[:-1]]) and "" == b.cond.kind == t.cond.kind:
                            self.join(b, t, mine is b.a, his is t.a)
                            b.cond.asked = True
                            b.a.stack, b.b.stack = b.a.stack[:-1] + [b.cond], b.b.stack[:-1] + [b.cond]
                            return [b] + [x.src for x in self.known.get(b, [])] + [x.to for x in b.edges()]
            ta, tb = b.a.to, b.b.to
            if ta is tb and len(b.a.stack) == len(b.b.stack):
                sa, sb = b.a.stack, b.b.stack
                if self.alike([sa, sb]):
                    if any(self.waits(v) for v in sa):                    # f(x) == (b if c else b): the test runs between the two sides
                        if sa[-1] is sb[-1] or type(sa[-1].e) not in PLAIN or not self.alike([sa[:-1], sb[:-1]]):
                            raise NotRead("a value is worked out before a test and used after it")
                        v = V(ast.IfExp(self.truth(b.cond), self.use(sa[-1]), self.use(sb[-1])))
                        self.drop(b.b)
                        b.a.stack = sa[:-1] + [v]
                        b.kind, b.b, b.cond = "goto", None, None
                        return [b, ta]
                    s = ast.If(self.truth(b.cond), [ast.Pass()], [])
                    s.lineno = 0
                    b.stmts.append(s)
                    self.drop(b.b)
                    b.kind, b.b, b.cond = "goto", None, None
                    return [b, ta]
                if sa[-1].kind == sb[-1].kind == "func" and self.listed(sa[-1]) and self.listed(sb[-1]):
                    return []                                             # [.. for ..] if c else [.. for ..]: the call behind them is shared; it is parted again
                if self.alike([sa[:-1], sb[:-1]]) and sa[-1].kind in ("", "func") and sb[-1].kind in ("", "func"):
                    v = self.choose(b.cond, sa[-1], sb[-1])
                    v.home = b
                    self.drop(b.b)
                    b.a.stack = sa[:-1] + [v]
                    b.kind, b.b, b.cond = "goto", None, None
                    return [b, ta]
            # c ? (x ? T : F) : (y ? T : F)
            if ta.done and tb.done and ta is not tb and ta.kind == tb.kind == "cond" and not ta.stmts and not tb.stmts and self.single(ta) is b.a and self.single(tb) is b.b \
                    and ta.cover == tb.cover == b.cover and ta.a.to is tb.a.to and ta.b.to is tb.b.to and not ta.head and not tb.head and "match" not in (ta.cond.kind, tb.cond.kind) \
                    and self.alike([ta.a.stack, tb.a.stack]) and self.alike([ta.b.stack, tb.b.stack]) and not self.first_of(ta) and not self.first_of(tb):
                v = V(ast.IfExp(self.truth(b.cond), self.truth(ta.cond), self.truth(tb.cond)))
                for e in (b.a, b.b, tb.a, tb.b):
                    self.drop(e)
                b.cond, b.a, b.b = v, ta.a, ta.b
                b.a.src = b.b.src = b
                self.live -= {ta, tb}
                b.works = b.works or not self.idle(ta) or not self.idle(tb)
                return [b, b.a.to, b.b.to]
        return []

    @staticmethod
    def listed(v):
        return type(v.x) is dict and v.x["code"].name in ("<listcomp>", "<setcomp>", "<dictcomp>", "<genexpr>")

    def truth(self, v):
        if v.kind == "exitcall":
            raise NotRead("the end of a with statement does not fit")
        if v.left is not None and v.left[0] == "bool":
            v.used += 1
            return v.e
        return self.use(v)

    def fits(self, first, second, way):
        if any(v.kind == "" and isinstance(v.e, ast.AST) and holds(v.e) for v in (first, second)):       # a pattern may only stand first: case P if c
            return way and first.kind == second.kind == "" and leads(first.e) and not holds(second.e)
        return first.kind != "exitcall" and second.kind != "exitcall"

    def join(self, b, t, way, shared):
        """b leads to the test t when its value is `way`; t leads to the other goal of b when its value is `shared`."""
        x, y = b.cond, t.cond
        keep = t.b if shared else t.a
        if way:
            # b true -> t. t true  -> other: other when not x or y;  t false -> other: other when not (x and y)
            e = self.both(ast.And(), x, y) if not shared else None
            if e is not None:
                v, yes = e, True
            else:
                v, yes = self.both(ast.And(), x, V_not(self, y)), True
        else:
            e = self.both(ast.Or(), x, y) if shared else None
            if e is not None:
                v, yes = e, False
            else:
                v, yes = self.both(ast.Or(), x, V_not(self, y)), False
        other = b.b if way else b.a
        mine = b.a if way else b.b
        for e in (mine, t.a, t.b):
            self.drop(e)
        keep.src = b
        self.known.setdefault(keep.to, []).append(keep)
        b.cond = v
        b.a, b.b = (keep, other) if yes else (other, keep)
        self.live.discard(t)
        b.works = b.works or not self.idle(t)

    def both(self, op, x, y):
        """x and y; a < b and b < c with the same b becomes a < b < c."""
        if type(op) is ast.And and y.left is not None and y.left[0] == "compare" and x.right is not None and x.left is not None and x.left[0] == "compare" and y.left[1] is x.right:
            v = V(ast.Compare(x.e.left, x.e.ops + y.e.ops, x.e.comparators + y.e.comparators))
            x.right.used -= 1
            v.left, v.right = ("compare", x.left[1]), y.right
            return v
        if type(op) is ast.And and x.left is not None and x.left[0] == "bool" and x.left[1] is ast.And and y.left is not None and y.left[0] == "compare" and x.left[2].right is y.left[1]:
            tail = self.both(op, x.left[2], y)                            # a and b < c < d
            v = V(ast.BoolOp(op, x.e.values[:-1] + [tail.e]))
            v.left = ("bool", ast.And, tail)
            return v
        if type(op) is ast.Or and y.left is not None and y.left[0] == "not" and y.left[1].left is not None and y.left[1].left[0] == "compare":
            tail = x.left[2] if x.left is not None and x.left[0] == "bool" and x.left[1] is ast.Or else x
            if tail.left is not None and tail.left[0] == "not" and tail.left[1].right is y.left[1].left[1]:      # reva-more-01: a or not (b < c) or not (c < d)
                new = V_not(self, self.both(ast.And(), tail.left[1], y.left[1]))
                if tail is x:
                    return new
                v = V(ast.BoolOp(op, x.e.values[:-1] + [new.e]))
                v.left = ("bool", ast.Or, new)
                return v
        left, right = self.truth(x), self.truth(y)
        parts = list(left.values) if isinstance(left, ast.BoolOp) and type(left.op) is type(op) and x.left is not None else [left]
        v = V(ast.BoolOp(op, parts + [right]))
        v.left, v.right = ("bool", type(op), y), None
        return v

    def last(self, v, kind):
        """The value that decides when a chain of and (or) ends true (false)."""
        while v.left is not None and v.left[0] == "bool" and v.left[1] is kind:
            v = v.left[2]
        return v

    def choose(self, c, yes, no):
        """One value from two ways: and, or, x if c else y."""
        if no is c or no is self.last(c, ast.Or):
            no.used = 0
            return self.value_of(self.both_value(ast.And(), c, yes))
        if yes is c or yes is self.last(c, ast.And):
            return self.value_of(self.both_value(ast.Or(), c, no))
        return V(ast.IfExp(self.truth(c), self.use(yes), self.use(no)))

    def both_value(self, op, c, v):
        if v.kind == "func":
            v = V(self.use(v))
        return self.both(op, c, v)

    @staticmethod
    def value_of(v):
        v.used = 0
        return v

    # ------------------------------------------------------------------------------------ comprehensions
    def collapse(self, h):
        """A loop that only fills one container, or a generator expression, becomes one expression."""
        found = self.comp(h, 0)
        if found is None:
            return self.never(h)
        rows, last, blocks = found

        def rounds():
            return [ast.comprehension(info["target"], it, [self.truth(v) if good else negate(self.truth(v)) for v, good in tests], int(info["async"])) for info, it, tests in rows]
        boxes = {id(a.box): a.box for a in (last,) if isinstance(a, Append)}
        if boxes:
            box = last.box
            kind = box.e.e if isinstance(box.e, Coll) else None
            at = next((i for i, v in enumerate(h.b.stack) if v is box), None)
            if kind is None or at is None or any(v.kind == "iter" and v is not h.iter for v in h.b.stack[at:]):
                return False
            if box.used:
                raise NotRead("a list is used before it is filled")
            if isinstance(kind, ast.Dict):
                box.e = ast.DictComp(last.value[0], last.value[1], rounds())
            else:
                box.e = (ast.ListComp if isinstance(kind, ast.List) else ast.SetComp)(last.value, rounds())
        else:
            if self.c.name != "<genexpr>" or any(v.kind == "iter" and v is not h.iter for v in h.b.stack):
                return False
            self.result = V(ast.GeneratorExp(last.value.value or ast.Constant(None), rounds()))
        for b in blocks:
            for e in b.outs():
                self.drop(e)
            if b is not h:
                self.live.discard(b)
        keep = h.b
        h.kind, h.a, h.b, h.head = "goto", keep, None, False
        self.known.setdefault(keep.to, []).append(keep)
        return True

    def never(self, h):
        """[x for a in b if False]: the compiler drops x and leaves a loop that fills nothing. What x was is lost; the empty result is not."""
        if h.kind != "for" or not h.done or h.stmts or h.a.to is not h or h.info["target"] is None:
            return False
        if not (self.kind == "comprehension" or any(v.kind == "saved" for v in h.b.stack)):
            return False
        box = next((v for v in reversed(h.b.stack) if v.kind != "iter"), None)
        if box is None or box.kind != "" or not isinstance(box.e, Coll) or box.used:
            return False
        kind, none = box.e.e, ast.Constant(None)
        rounds = [ast.comprehension(h.info["target"], h.iter.x, [ast.Constant(False)], int(h.info["async"]))]
        box.e = ast.DictComp(none, none, rounds) if isinstance(kind, ast.Dict) else (ast.ListComp if isinstance(kind, ast.List) else ast.SetComp)(none, rounds)
        self.drop(h.a)
        h.kind, h.a, h.b, h.head = "goto", h.b, None, False
        return True

    def comp(self, h, deep):
        """(generators, the filling statement, blocks) when everything in the loop only serves one container."""
        if deep > 40 or not h.done or h.kind != "for" or h.stmts:
            return None
        blocks, tests, e = [h], [], h.a
        while True:
            b = e.to
            if not b.done or b not in self.live or self.single(b) is not e and not (b.kind == "for") or b.cover != h.cover or b in blocks:
                return None
            if b.kind == "cond" and not b.stmts and b.cond.kind == "":
                if b.b.to is h:
                    tests.append((b.cond, True))
                    blocks.append(b)
                    e = b.a
                    continue
                if b.a.to is h:
                    tests.append((b.cond, False))
                    blocks.append(b)
                    e = b.b
                    continue
                return None
            if b.kind == "goto" and len(b.stmts) == 0 and b.a.to.kind == "for" and b.a.to is not h:
                blocks.append(b)
                e = b.a
                continue
            if b.kind == "for":
                inner = self.comp(b, deep + 1)
                if inner is None or b.b.to is not h:
                    return None
                rounds, last, more = inner
                blocks += more
                break
            if b.kind == "goto" and len(b.stmts) == 1 and b.a.to is h and (isinstance(b.stmts[0], Append) or isinstance(b.stmts[0], ast.Expr) and isinstance(b.stmts[0].value, ast.Yield)):
                rounds, last = [], b.stmts[0]
                blocks.append(b)
                break
            return None
        if h.info["target"] is None:
            return None
        return [(h.info, h.iter.x, tests)] + rounds, last, blocks

    # ------------------------------------------------------------------------------------ statements
    def body(self):
        """The statements of the whole code."""
        self.work()
        self.returns()
        self.seen, self.active, self.copies = set(), set(), 0
        blocks = [self.entry]
        marks = {self.entry}
        for b in blocks:
            for e in b.outs():
                if e.to not in marks:
                    marks.add(e.to)
                    blocks.append(e.to)
        if any(not b.done for b in blocks):
            raise NotRead("a part of a function could not be worked through")
        order, seen, todo = [], {self.entry}, [(self.entry, iter(self.entry.outs()))]
        active = {self.entry}
        self.loops = {}
        backs = []
        while todo:
            b, it = todo[-1]
            for e in it:
                if e.to in active:
                    backs.append((b, e.to))
                elif e.to not in seen:
                    seen.add(e.to)
                    active.add(e.to)
                    todo.append((e.to, iter(e.to.outs())))
                    break
            else:
                order.append(b)
                active.discard(b)
                todo.pop()
        order.reverse()
        if any(b.kind == "cond" and b.cond.kind == "" and b.cond.used and not isinstance(b.cond.e, PLAIN) for b in order):
            raise NotRead("a value is tested and kept in an unusual way")     # written twice, its calls would run twice
        self.rank = {b: i for i, b in enumerate(order)}
        into = {}
        for b in order:
            for e in b.outs():
                into.setdefault(e.to, []).append(b)
        for src, h in backs:
            mine = self.loops.setdefault(h, {h})
            todo = [src]
            while todo:
                x = todo.pop()
                if x not in mine:
                    mine.add(x)
                    todo += into.get(x, [])
        try:
            return self.placed(self.emit(self.entry, Where(None, None, None, ())))
        except NotRead:
            for b in order:                                               # once more, with every way that only ends with statements and returns leading straight there
                for e in b.outs():
                    x, steps = e.to, 0
                    while x.kind == "goto" and not x.stmts and steps < 50 and x not in self.loops and self.idle(x):
                        x, steps = x.a.to, steps + 1
                    if steps and self.beside(x) and len(e.to.cover) < len(b.cover):
                        self.lead(e, x, x.stack)
            self.seen, self.active, self.copies = set(), set(), 0
            return self.placed(self.emit(self.entry, Where(None, None, None, ())))

    def placed(self, body):
        """reva-final-01: a last look at the finished statements: each name that was asked for inside so many with and finally parts must stand inside as many.
        Otherwise a call or a changed name moved over the end of one of them, and the source would do something else."""
        self.renamed([], (), True)
        depth = lambda c: sum(self.flow.kinds.get(h) in ("finally", "with") for h in c)
        todo = [(x, 0, False) for x in body]
        while todo:
            x, d, works = todo.pop()
            if isinstance(x, N) and getattr(x, "by", None) is self and depth(x.at) != d and (works or x.id in self.final):
                raise NotRead("a value would be worked out on another side of a finally or with part")
            works = works or isinstance(x, (ast.Call, ast.Await, ast.BinOp, ast.Subscript, ast.Attribute, ast.Compare))
            for name, value in ast.iter_fields(x):
                more = d + (isinstance(x, (ast.Try, ast.TryStar)) and name != "finalbody" and bool(x.finalbody) or isinstance(x, (ast.With, ast.AsyncWith)) and name == "body" or isinstance(x, ast.withitem) and name == "optional_vars")
                todo += [(y, more, works and not isinstance(x, ast.stmt)) for y in (value if type(value) is list else [value]) if isinstance(y, ast.AST)]
        return body

    def returns(self):
        """return f(x) inside with or try: the value is worked out there, the RETURN stands behind the ends of all of them. The statement belongs to the value."""
        for b in list(self.live):
            if b.kind != "goto" or not isinstance(b.a.to, Block) or self.idle(b):
                continue
            x, steps = b.a.to, 0
            while x.kind == "goto" and not x.stmts and self.idle(x) and steps < 50 and isinstance(x.a.to, Block):
                x, steps = x.a.to, steps + 1
            if len(x.cover) < len(b.cover) and self.beside(x) and isinstance(x.stmts[0], ast.Return) and any(v.e is x.stmts[0].value is not None for v in b.a.stack):
                self.drop(b.a)
                b.kind, b.a, b.stmts = "end", None, b.stmts + [ast.Return(x.stmts[0].value)]

    def reach(self, b, stops):
        seen, todo = set(), [b]
        while todo:
            x = todo.pop()
            if x in seen or x is None:
                continue
            seen.add(x)
            if x not in stops:
                todo += [e.to for e in x.outs()]
        return seen

    def meet(self, starts, w, also=()):
        """The first block where ways meet again; None when they do not, or only at a place the loop or the rest knows already."""
        stops = w.stops() | set(also)
        sets = [self.reach(s, stops) for s in starts]
        deep = max(map(self.deep, starts))
        common = {x for x in set.intersection(*sets) if self.deep(x) <= deep}
        if common & stops or any(x & stops for x in sets):                # a plain return both ways may take is no place where they meet, when they meet later
            common = {x for x in common if x in stops or not (self.beside(x) and isinstance(x.stmts[0], ast.Return) and isinstance(x.stmts[0].value, (ast.Constant, type(None))))}
        return (self.first(common, stops) if common else None), stops

    def deep(self, b):
        """How many errors are being handled where the block begins: only an except part has them, so such a block never stands behind it."""
        marks = [v.kind for v in self.known[b][0].stack] if self.known.get(b) else []
        return marks.count("exc") // (1 if self.new else 3)

    def idle(self, b):
        return not b.works and not any(n in self.busy for n in b.nodes)

    def beside(self, b):
        """A last statement that may move into a watched part: nothing is worked out in it that could fail or that the end of a with could change."""
        return self.tiny(b) and (len(b.nodes) < 2 and not b.works or isinstance(b.stmts[0], ast.Return) and self.idle(b) and not self.in_comprehension(b)) \
            and not (isinstance(b.stmts[0], ast.Return) and self.renamed([b.stmts[0].value], b.cover, False))

    def renamed(self, rows, cover, inside):
        """Whether a finally part may give another value to a name in these expressions that was asked for deeper inside than cover (or, inside=False,
        not deeper): then return a means something else behind the finally part than in front of it."""
        if self.final is None:
            self.final, seen = set(), set()
            todo = [(self.flow._first(h), 0, len(h.cover)) for h, k in self.flow.kinds.items() if k == "finally"]
            while todo:
                n, d, base = todo.pop()
                if n is None or n in seen or n.op == "POP_EXCEPT" and d == 0:                 # behind it the finally part is left
                    continue
                seen.add(n)
                d += {"PUSH_EXC_INFO": 1, "POP_EXCEPT": -1}.get(n.op, 0)
                todo += [(h, d + (not self.new), base) for h in n.cover[base:]]
                if n.op in ("STORE", "DELETE") and type(n.arg) is tuple:
                    self.final.add(n.arg[0])
                todo += [(n.next, d, base), (n.to, d, base)]
        depth = lambda c: sum(self.flow.kinds.get(h) == "finally" for h in c)
        return bool(self.final) and any(isinstance(x, N) and x.id in self.final and hasattr(x, "at") and (depth(x.at) > depth(cover)) is inside for v in rows for x in ast.walk(v.e if isinstance(v, V) and v.e is not None else v if isinstance(v, ast.AST) else ast.Pass()))

    def in_comprehension(self, b):
        """rx-25: the end of a comprehension written inline (3.12 on): its work was done just before, behind what the try left."""
        return any(v.kind == "saved" for k in self.known.get(b, [])[:1] for v in k.stack)

    def first(self, blocks, stops):
        """The first of some blocks; places that are known already (a loop's head lies before everything) come last."""
        return min(blocks, key=lambda x: (x in stops, self.rank[x]))

    @staticmethod
    def tiny(b):
        return b.kind == "end" and len(b.stmts) == 1 and (isinstance(b.stmts[0], ast.Raise) or isinstance(b.stmts[0], ast.Return) and not isinstance(b.stmts[0].value, Coll))

    def emit(self, b, w):
        """Statements from b on until the place where the surrounding statement goes on."""
        out = []
        while b is not None:
            if time.monotonic() > self.whole.deadline:
                raise NotRead("the time limit was reached")
            if b is w.open:
                pass
            elif b is w.follow:
                break
            elif b is w.head:
                out.append(ast.Continue())
                break
            elif b is w.after:
                out.append(ast.Break())
                break
            if b.cover[:len(w.cover)] != w.cover and b.kind == "goto" and not b.stmts and self.idle(b):
                b = b.a.to                                                # only the ends of with statements on the way to a return
                continue
            if self.same_end(b, w.follow):
                break
            if self.deep(b) > w.deep:
                raise NotRead("an except part goes on in an unusual way")
            if b.cover[:len(w.cover)] != w.cover and (not self.beside(b) or isinstance(b.stmts[0], ast.Raise)):        # an error raised inside would be caught there
                raise NotRead("a try statement is left in an unusual way")
            if b in self.seen and not (self.tiny(b) or b.kind == "reraise"):
                self.again(b)
            if b in self.loops and b is not w.open and not self.around(b, w):
                part, b = self.loop(b, w)
                out += part
                continue
            if len(b.cover) > len(w.cover) and b.cover[:len(w.cover)] == w.cover:
                part, b = self.region(b, w)
                out += part
                w = w.but(open=None)
                continue
            self.seen.add(b)
            w = w.but(open=None) if w.open is b else w
            out += b.stmts
            if b.kind == "reraise" and w.follow is not None and not (w.follow.kind == "reraise" and not w.follow.stmts):
                raise Falls("a finally part ends in an unusual way")      # what follows would run, too
            if b.kind in ("end", "reraise"):
                break
            if b.kind == "goto":
                b = b.a.to
                continue
            if b.kind == "for":
                part, b = self.loop(b, w)
                out += part
                continue
            if b.cond.kind != "":
                raise NotRead("a test of an error type outside an except part")
            cond = self.truth(b.cond)
            yes, no = b.a.to, b.b.to
            join, stops = self.meet([yes, no], w)
            if join in stops:
                join = None
            inner = w.but(follow=join) if join is not None else w
            if yes.n.i > no.n.i and yes is not join or no is join and False:
                first, second, cond = no, yes, negate(cond)
            else:
                first, second = yes, no
            if first is join:
                first, second, cond = second, first, negate(cond)
            one = self.emit(first, inner)
            if join is None and second is not w.follow and self.stopped(one):
                out.append(ast.If(cond, one or [ast.Pass()], []))
                b = second
                continue
            two = self.emit(second, inner) if second is not join else []
            if not one:
                one, two, cond = two or [ast.Pass()], [], negate(cond)
            out.append(ast.If(cond, one, two))
            b = join
        return out

    def same_end(self, b, c):
        """reva-more-01: two ends of one finally part that only raise the waiting error again: a way to one is a way to the other."""
        return c is not None and b.kind == c.kind == "reraise" and not b.stmts and not c.stmts and b.cover == c.cover and self.deep(b) == self.deep(c)

    def past(self, start, stops, base, ends=frozenset()):
        """What an except part leads to once the error is done with. ends: places known already; one of them may be the answer, what stands behind them is not looked at."""
        base_deep = [v.kind for v in base].count("exc") // (1 if self.new else 3)
        return [x for x in self.reach(start, stops | ends) if (x.past or self.deep(x) <= base_deep and x is not start) and x not in stops and len(self.known[x][0].stack) <= len(base) and not (self.tiny(x) and not self.raise_only(x) and (len(x.nodes) < 2 or isinstance(getattr(x.stmts[0], "value", None), ast.Constant)))]

    @staticmethod
    def raise_only(b):
        """rx-25: a raise may not move into an except part: a bare raise would re-raise that error, any other would name it as the earlier one."""
        return len(b.stmts) == 1 and isinstance(b.stmts[0], ast.Raise)                # any raise: inside an except part it would name that error as the earlier one

    def around(self, b, w):
        """Whether a try that begins with the same instruction as a loop stands around the loop."""
        if len(b.cover) <= len(w.cover):
            return False
        h = b.cover[len(w.cover)]
        # rx-25: jumps and other empty steps cannot fail, so the compiler leaves them out of the try's range (3.12 on); only a step that does
        # something (a copy of a finally part, marked by the flow) shows that the way back to the loop head leaves the try
        return all(h in x.cover for x in self.loops[b]) and not any(h not in n.cover and n.op not in EMPTY for x in self.loops[b] for e in x.edges() if e.to is b for n in e.trail)

    @staticmethod
    def stopped(stmts):
        s, stopped = stmts[-1] if stmts else None, Builder.stopped
        if isinstance(s, ast.If):
            return stopped(s.body) and stopped(s.orelse)
        if isinstance(s, ast.Try):
            return stopped(s.finalbody) or stopped(s.orelse or s.body) and all(stopped(h.body) for h in s.handlers)
        if isinstance(s, ast.Match):
            return all(stopped(c.body) for c in s.cases) and Cases.rest(s.cases[-1])
        return isinstance(s, (ast.Return, ast.Raise, ast.Continue, ast.Break))

    def loop(self, h, w):
        """(the loop statement, the block after it)"""
        if h in self.active:
            raise NotRead("the ways through a function cross in an unusual manner")
        self.active.add(h)
        try:
            return self.one_loop(h, w)
        finally:
            self.active.discard(h)

    def again(self, b):
        """A piece two ways share that fits no nesting is written out twice: longer than the original, the same steps."""
        self.copies += 1
        if self.copies > COPIES or b in self.active:
            raise NotRead("the ways through a function cross in an unusual manner")

    def one_loop(self, h, w):
        mine = self.loops.get(h, {h})
        leaving, inside = [], set()
        for b in sorted(mine, key=self.rank.get):
            for e in b.outs():
                if e.to not in mine and e.to not in leaving:
                    leaving.append(e.to)
                    if e in self.errors:
                        x = e.to                                          # an except part belongs to the loop, also when it leaves it
                        while x is not None and x not in inside:
                            inside.add(x)
                            match = x.kind == "cond" and x.cond.kind == "match"
                            if match and not x.a.to.past and len(self.known.get(x.a.to, [])) == 1:
                                inside.add(x.a.to)
                            x = x.b.to if match else None
                        inside |= {p for p in self.reach(e.to, mine) if self.deep(p) > self.deep(h)}
                        leaving += [p for p in self.past(e.to, mine, next(r["stack"] for r in self.regions.values() if r["handler"] is e), w.stops() - {h}) if p not in mine and p not in leaving]
        test = None
        if h.kind == "for":
            end, start = h.b.to, h.a.to
        elif h.kind == "cond" and not h.stmts and h.cond.kind == "" and (h.a.to in mine) != (h.b.to in mine) and not (len(h.cover) > len(w.cover)):
            good = h.a.to in mine
            test = self.truth(h.cond) if good else negate(self.truth(h.cond))
            end, start = (h.b.to, h.a.to) if good else (h.a.to, h.b.to)
        else:
            end, start = None, h
        inside |= {x for x in leaving if self.deep(x) > self.deep(h)}
        rest = [x for x in leaving if x is not end]
        stops = w.stops()
        if end is not None:
            after = end
            broken = {x for s in rest for x in self.reach(s, stops | mine) if h.iter in x.left} if h.kind == "for" else set()
            past = self.reach(end, stops)
            ways = set()
            for x in rest:
                ways |= self.reach(x, stops | mine)
            common = past & ways
            common -= inside
            later = [x for x in rest if x.n.i > end.n.i and x not in inside and x not in stops and not self.tiny(x)]
            if past & stops:                                              # reva-more-01: the else part goes on to what follows; a way that only ends is no break
                later = [x for x in later if self.reach(x, stops | mine) & stops]
            if h.kind == "for":                                           # break is where the thing gone through is dropped
                broken = [x for x in broken if x is end or not (self.tiny(x) and isinstance(getattr(x.stmts[0], "value", None), (ast.Constant, type(None))))]
                base = len(self.known[h][0].stack) - 1                   # rx-25: a return whose value was taken before the way out is no break
                broken = [x for x in broken if x is end or not (self.tiny(x) and isinstance(x.stmts[0], ast.Return) and self.known.get(x) and (len(self.known[x][0].stack) > base or any(v.e is x.stmts[0].value is not None for v in self.known[x][0].stack)))]
                after = self.first(broken, stops) if broken and end not in broken else end
            elif not common and later and end not in stops:               # while ... else: return
                after = self.first(later, stops)
            elif not common and any(x in stops and x not in inside for x in rest):      # reva-more-01: break goes on to a place around the loop, the else part to another one
                after = self.first([x for x in rest if x in stops and x not in inside], stops)
            elif common:
                after = self.first(common, stops)
                if self.tiny(after) and after is not end and after not in stops and not self.tiny(end) and end not in stops and all(self.tiny(x) for x in rest if after in self.reach(x, stops | mine)):
                    after = end                                           # both only end in the same return
        else:
            sets = [self.reach(x, stops | mine) for x in rest]
            many = {b for i, s in enumerate(sets) for b in s if sum(b in o for o in sets) > 1} - inside
            after = None
            if many:
                after = self.first(many, stops)
            if after is None or self.tiny(after) and after not in stops:
                end_at = max(x.n.i for x in mine)                         # only what stands behind the loop is what follows it
                big = [x for s in sets for x in s if x not in inside and self.deep(x) <= self.deep(h) and (x in stops or x.n.i > end_at and not self.tiny(x))]
                if not big and after is None and rest and all(len(b.cover) > len(h.cover) for b in mine for e in b.outs() if e.to in rest):      # reva-final-01: while True: with w: break
                    big = [x for s in sets for x in s if x not in inside and self.deep(x) <= self.deep(h) and len(x.cover) <= len(h.cover)]
                if any(x in stops for x in big):                          # reva-more-01: a way that only ends (a raise of two lines) is not what follows
                    big = [x for x in big if self.reach(x, stops | mine) & stops]
                after = self.first(big, stops) if big else after
        inner = Where(h, h, after, h.cover[:len(w.cover)], open=h, deep=w.deep)
        if h.kind == "for" or test is not None:
            self.seen.add(h)
            inner.open = None
        body = self.emit(start, inner)
        if body and isinstance(body[-1], ast.Continue):
            body.pop()
        body = body or [ast.Pass()]
        other = self.emit(end, w.but(follow=after)) if end is not None and end is not after else []
        if h.kind == "for":
            if any(v.kind == "saved" for v in self.known[h][0].stack):     # its own names would leak out of it
                raise NotRead("a comprehension that never gives anything")
            if h.info["target"] is None:
                raise NotRead("a for loop without a name for its element")
            s = (ast.AsyncFor if h.info["async"] else ast.For)(h.info["target"], h.iter.x, body, other)
            return h.stmts + [s], after
        return [ast.While(test if test is not None else ast.Constant(True), body, other)], after

    def region(self, b, w):
        """(the try or with statement, the block after it)"""
        h = b.cover[len(w.cover)]
        r, kind = self.regions[h], self.flow.kinds[h]
        if r["first"] is not b and self.flow.kinds[h] == "with":
            raise NotRead("a try statement is entered in two places")
        if h in self.seen:
            self.again(h)
        self.seen.add(h)
        stops = w.stops()
        mine = [x for x in self.reach(b, stops - {b}) if h in x.cover]
        outs = {e.to for x in mine for e in x.edges() if h not in e.to.cover}
        outs |= {e.to for x in mine for e in x.extra if h not in e.to.cover and e is not r["handler"] and e not in self.errors}
        for x in mine:                                                    # rx-25: the way on after an inner with that takes the error may leave this one
            for h2 in x.cover[x.cover.index(h) + 1:]:
                e2 = self.regions.get(h2, {}).get("handler")
                if self.flow.kinds.get(h2) == "with" and e2 is not None and isinstance(e2.to, Block) and h not in e2.to.cover:
                    outs.add(e2.to)
        carried = {e.to for x in mine for e in x.edges() if h not in e.to.cover and len(e.stack) > len(r["stack"])}      # a return of a value made in here belongs in here
        goals = [x for x in outs if x not in stops and not self.beside(x) and x not in carried and self.deep(x) <= self.deep(b)]
        if not goals:                                                     # a raise written inside would be watched; so this one stands behind
            goals = [x for x in outs if x not in stops and x.kind == "end" and self.raise_only(x) and x not in carried and self.deep(x) <= self.deep(b)]
        if not goals:
            small = [x for x in outs if x not in stops and x not in carried] if w.follow not in outs else []
            if not small and len(outs) == 1 and outs <= stops and w.follow not in outs:     # every way goes on to the same break or continue
                small = list(outs)
            goals = small if len(small) == 1 else []
            if goals and kind == "except" and w.follow is not None and w.follow is not small[0] and w.follow in self.reach(r["handler"].to, stops):
                goals = []                                                # the watched part returns, an except part goes on behind the statement
        after = self.first(goals, stops) if goals else None
        inner = h.cover
        cover = b.cover[:len(w.cover) + 1]
        if kind == "with":
            swallow = r["handler"].to if r["handler"] is not None else None
            if swallow is not None:
                after = swallow
            body = self.emit(b, Where(after if after is not None else w.follow, w.head, w.after, cover, open=w.open, deep=w.deep))
            x = r["with"]
            item = ast.withitem(x["e"], x["target"])
            s = (ast.AsyncWith if x["async"] else ast.With)([item], body or [ast.Pass()])
            return [s], after
        start = r["handler"].to
        if after is None and kind == "except" and not outs & stops:                            # the watched part never ends by itself: what follows an except part
            past = self.past(start, stops, r["stack"])
            after = self.first(past, stops) if past else None
        if kind == "finally":
            body = self.emit(b, Where(after if after is not None else w.follow, w.head, w.after, cover, open=w.open, deep=w.deep))
            last = self.emit(start, Where(None, w.head, w.after, w.cover, deep=self.deep(start) + self.new))
            body = body or [ast.Pass()]
            if len(body) == 1 and isinstance(body[0], ast.Try) and not body[0].finalbody:
                body[0].finalbody = last or [ast.Pass()]
                return body, after
            return [ast.Try(body, [], [], last or [ast.Pass()])], after
        other, join = [], after
        if after is not None:
            common = self.reach(start, stops | {after}) & self.reach(after, stops)
            if common and after not in common:
                join = self.first(common, stops)
            elif not common:                                              # the watched part ends by itself, an except part goes on later
                past = [x for x in self.past(start, stops, r["stack"]) if x.n.i > after.n.i]
                join = self.first(past, stops) if past else after
                if not past and w.follow is not None and w.follow in self.reach(start, stops):
                    join = w.follow
            if join is not after and self.tiny(join) and join not in stops and self.tiny(after) and not self.raise_only(join):
                join = after
        follow = join if join is not None else w.follow
        body = self.emit(b, Where(after if after is not None else w.follow, w.head, w.after, cover, open=w.open, deep=w.deep))
        handlers = self.handlers(start, w.but(follow=follow, open=None, deep=self.deep(start) + self.new))
        if join is not after:
            try:
                other = self.emit(after, w.but(follow=follow, open=None))
            except Falls:                                                 # inside a finally part: the rest stands there once for each way
                if join in stops:
                    raise
                rest = w.but(follow=None, open=None)
                other, last = self.emit(after, rest), self.emit(join, rest)
                if [ast.dump(x) for x in other] != [ast.dump(x) for x in last]:
                    raise
                return self.star(h, ast.Try(body or [ast.Pass()], handlers, [], []), None, last, w), None
        return self.star(h, ast.Try(body or [ast.Pass()], handlers, other, []), join, [], w), join

    def star(self, h, e, join, last, w):
        """try/except, or try/except*: there no part can return or leave a loop itself, so a return at its end is the one behind the statement."""
        e.star = h in self.flow.stars
        if not e.star:
            return [e, *last]
        ends = []

        def cut(rows):
            if rows and isinstance(rows[-1], (ast.Return, ast.Break, ast.Continue)):
                ends.append(rows.pop())
            elif rows and isinstance(rows[-1], ast.If):
                cut(rows[-1].body)
                rows[-1].body = rows[-1].body or [ast.Pass()]
                cut(rows[-1].orelse)
        for x in e.handlers:
            cut(x.body)
            x.body = x.body or [ast.Pass()]
            if leaves(x.body):
                raise NotRead("except* of an unusual form")
        if ends and join is not None:                                     # what follows is written once more by the caller
            last, own_end = [], join.stmts if join.kind == "end" and len(join.stmts) == 1 else [None]
        else:
            own_end = last[-1:] or ends[:1]
        if any(x is None or ast.dump(x) != ast.dump(own_end[0] or ast.Pass()) for x in ends):
            raise NotRead("except* of an unusual form")
        if ends and join is None and not last and not stays_away(e.orelse or e.body):       # the watched part goes on elsewhere, not to the return written behind
            if w.head is None or w.follow is not w.head:
                raise NotRead("except* of an unusual form")
            (e.orelse or e.body).append(ast.Continue())
        return [e, *(last or ([] if join is not None else ends[:1]))]

    def handlers(self, b, w):
        out = []
        while b.kind != "reraise":
            if b.cover != w.cover or b in self.seen:
                raise NotRead("an except part of an unusual form")
            if b.kind == "cond" and b.cond.kind == "match" and not b.stmts:
                self.seen.add(b)
                body, kind, b = self.emit(b.a.to, w), b.cond.x, b.b.to
            else:
                body, kind, b = self.emit(b, w), None, None
            name = None
            if body and isinstance(body[0], Bind):
                name = body.pop(0).name
            out.append(ast.ExceptHandler(kind, name, body or [ast.Pass()]))
            if b is None:
                break
        return out


class Param(ast.type_param):
    """T, T: kind, T = kind, *Ts, **P. Written as text at the end, because Python 3.12 does not know the default yet."""
    _fields = ("name", "bound", "default_value")


class Template(ast.expr):
    """t"..." of 3.14; the text is written like f"...", with another letter in front."""
    _fields = ("values",)


class Coll(ast.expr):
    """An empty list, set or dict that may still be filled."""
    _fields = ("e",)


class Falls(NotRead):
    """A way that ends while other statements would still follow."""


class Where:
    """Where the statements stand: what follows them, the loop around them, the watched regions around them."""

    __slots__ = ("follow", "head", "after", "cover", "open", "deep")

    def __init__(self, follow, head, after, cover, open=None, deep=0):
        self.follow, self.head, self.after, self.cover, self.open, self.deep = follow, head, after, cover, open, deep

    def but(self, **new):
        w = Where(self.follow, self.head, self.after, self.cover, self.open, self.deep)
        for k, v in new.items():
            setattr(w, k, v)
        return w

    def stops(self):
        return {x for x in (self.follow, self.head, self.after) if x is not None}


def V_not(builder, v):
    out = V(negate(builder.truth(v)))
    out.left = ("not", v)
    return out


def as_load(e):
    if isinstance(e, ast.Name):
        return N(e.id, ast.Load())
    if isinstance(e, ast.Attribute):
        return ast.Attribute(e.value, e.attr, ast.Load())
    if isinstance(e, ast.Subscript):
        return ast.Subscript(e.value, e.slice, ast.Load())
    return e


class Unmangle(ast.NodeTransformer):
    """Inside class X the name __a is stored as _X__a: written back as it stood in the source."""

    def __init__(self):
        self.front = []

    def short(self, name):
        f = self.front[-1] if self.front else ""
        return name[len(f) - 2:] if f and name and name.startswith(f) and len(name) > len(f) and not name.endswith("__") and "." not in name else name

    def visit_ClassDef(self, n):
        n.name = self.short(n.name)
        for k in ("decorator_list", "bases", "keywords"):
            setattr(n, k, [self.visit(x) for x in getattr(n, k)])
        bare = n.name.lstrip("_")
        self.front.append(f"_{bare}__" if bare else "")
        n.body = [self.visit(x) for x in n.body]
        self.front.pop()
        return n

    def visit_FunctionDef(self, n):
        n.name = self.short(n.name)
        return self.generic_visit(n)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Name(self, n):
        n.id = self.short(n.id)
        return n

    def visit_Attribute(self, n):
        n.attr = self.short(n.attr)
        return self.generic_visit(n)

    def visit_arg(self, n):
        n.arg = self.short(n.arg)
        return self.generic_visit(n)

    visit_keyword = visit_arg

    def visit_Global(self, n):
        n.names = [self.short(x) for x in n.names]
        return n

    visit_Nonlocal = visit_Global


class Clean(ast.NodeTransformer):
    """Last touches: empty containers, assert, names of constants that cannot be written."""

    old = False                                                           # before 3.12 no \\ may stand inside the brackets of an f-string

    def visit_JoinedStr(self, n):
        self.generic_visit(n)
        if not self.old or "\\" not in "".join(ast.unparse(x.value) for x in ast.walk(n) if isinstance(x, ast.FormattedValue)):
            return n
        args = []

        def text(s):
            out = ""
            for v in s.values:
                if isinstance(v, ast.Constant):
                    out += v.value.replace("{", "{{").replace("}", "}}")
                else:
                    args.append(v.value)
                    out += "{" + (f"!{chr(v.conversion)}" if v.conversion > 0 else "") + (":" + text(v.format_spec) if v.format_spec else "") + "}"
            return out
        return ast.Call(ast.Attribute(ast.Constant(text(n)), "format", ast.Load()), args, [])

    def visit_Coll(self, n):
        e = n.e
        return ast.Call(N("set", ast.Load()), [], []) if isinstance(e, ast.Set) and not e.elts else self.generic_visit(e)

    def check(self, tree):
        for x in ast.walk(tree):
            if isinstance(x, (Append, FuncRef)):
                getattr(self, "visit_" + type(x).__name__)(x)

    def visit_FuncRef(self, n):
        raise NotRead("a function without a name is used in an unusual way")

    def visit_Append(self, n):
        raise NotRead("a list is filled in an unusual way")

    visit_Bind = visit_Append

    def visit_Raise(self, n):
        self.generic_visit(n)
        e = n.exc
        if self.exact and n.cause is None and isinstance(e, ast.Name) and getattr(e, "is_assert", False):
            return ast.Assert(ast.Constant(False), None)
        if self.exact and n.cause is None and isinstance(e, ast.Call) and getattr(e.func, "is_assert", False) and len(e.args) == 1 and not isinstance(e.args[0], ast.Starred):
            return ast.Assert(ast.Constant(False), e.args[0])
        return n

    def visit_If(self, n):
        self.generic_visit(n)
        r = n.body[0] if len(n.body) == 1 else None
        if isinstance(r, ast.Assert) and not n.orelse and isinstance(r.test, ast.Constant) and r.test.value is False:
            return ast.Assert(negate(n.test), r.msg)
        if isinstance(r, ast.Raise) and not n.orelse and r.cause is None:
            e = r.exc
            if isinstance(e, ast.Name) and getattr(e, "is_assert", False):
                return ast.Assert(negate(n.test), None)
            if isinstance(e, ast.Call) and getattr(e.func, "is_assert", False) and len(e.args) == 1:
                return ast.Assert(negate(n.test), e.args[0])
        return n


def leaves(stmts, loop=False) -> bool:
    """Whether a return, or a break or continue of a loop outside, stands in the statements."""
    for s in stmts:
        if isinstance(s, ast.Return) or isinstance(s, (ast.Break, ast.Continue)) and not loop:
            return True
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        inner = loop or isinstance(s, (ast.For, ast.AsyncFor, ast.While))
        rows = [x for x in ast.iter_child_nodes(s) if isinstance(x, ast.stmt) and x not in getattr(s, "orelse", ())]
        for x in [*getattr(s, "handlers", ()), *getattr(s, "cases", ())]:
            rows += x.body
        if leaves(rows, inner) or leaves(getattr(s, "orelse", None) or (), loop):
            return True
    return False


class Templates(ast.NodeTransformer):
    """t"..." written as text."""

    def visit_Template(self, n):
        self.generic_visit(n)
        for x in n.values:
            if isinstance(x, ast.FormattedValue):                         # the program also keeps how the value was written
                try:
                    if ast.dump(ast.parse(x.said.strip(), mode="eval").body) == ast.dump(ast.parse(ast.unparse(x.value), mode="eval").body):
                        x.value = N(x.said, ast.Load())
                except (SyntaxError, ValueError):
                    pass
        return N("t" + ast.unparse(ast.JoinedStr(n.values))[1:], ast.Load())


def own(stmts):
    """Everything in some statements without the insides of other functions and classes."""
    todo = list(stmts)
    while todo:
        x = todo.pop()
        yield x
        if not isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef, ast.GeneratorExp)):
            todo += ast.iter_child_nodes(x)


class Whole:
    """A compiled file: its code and everything inside it."""

    def __init__(self, version: tuple, seconds: float = 60):
        self.version, self.failed, self.functions, self.deadline = version, [], 0, time.monotonic() + seconds
        self.future, self.invented, self.typed = False, set(), []         # typed: the type parameters around the code that is read

    # -------------------------------------------------------------------------------- functions as values
    def is_lambda(self, v):
        return type(v.x) is dict and v.x["code"].name == "<lambda>"

    def lambda_of(self, b, v):
        if type(v.x) is not dict or v.x["code"].name != "<lambda>":
            return v.e                                                    # a decorator: the name comes later
        code = v.x["code"]
        stmts = self.inside(code)
        last = stmts[-1] if stmts else None
        if len(stmts) == 1 and isinstance(last, ast.Return):
            body = last.value
        else:
            body = self.one_value(stmts)
        return ast.Lambda(self.arguments(v.x), body)

    def one_value(self, stmts):
        """if c: return a; return b  ->  a if c else b"""
        if len(stmts) == 1 and isinstance(stmts[0], ast.Return):
            return stmts[0].value or ast.Constant(None)
        if stmts and isinstance(stmts[0], ast.If) and (stmts[1:] or stmts[0].orelse):
            return ast.IfExp(stmts[0].test, self.one_value(stmts[0].body), self.one_value(stmts[0].orelse or stmts[1:]))
        raise NotRead("a lambda of an unusual form")

    def inside(self, code):
        b = Builder(code, self.version, self, "function")
        self.functions += 1
        return b.body()

    def comprehension(self, b, func, args):
        """[x for ...] of 3.8 to 3.11, generator expressions of all versions: a small function called at once."""
        if type(func.x) is not dict:
            return None
        code = func.x["code"]
        if code.name not in ("<listcomp>", "<setcomp>", "<dictcomp>", "<genexpr>") or len(args) != 1:
            return None
        inner = Builder(code, self.version, self, "comprehension")
        inner.body()
        b.outside |= inner.outside                                        # [(x := y) for ...] stores in the function around it
        if inner.result is None:
            raise NotRead(f"a {code.name[1:-1]} of an unusual form")
        e = inner.result.e
        if isinstance(e, Coll) or not getattr(e, "generators", None):
            raise NotRead(f"a {code.name[1:-1]} of an unusual form")
        a = args[0]
        first = a.x if a.kind == "iter" else b.use(a)
        if not isinstance(e.generators[0].iter, ast.Name) or e.generators[0].iter.id != ".0":
            raise NotRead(f"a {code.name[1:-1]} of an unusual form")
        e.generators[0].iter = first
        return e

    def arguments(self, x):
        c = x["code"]
        names = list(c.varnames)
        plain, words = names[:c.argcount], names[c.argcount:c.argcount + c.kwonly]
        at = c.argcount + c.kwonly
        star = names[at] if c.flags & 4 and at < len(names) else None
        more = names[at + bool(c.flags & 4)] if c.flags & 8 and at + bool(c.flags & 4) < len(names) else None
        kinds = self.kinds_of(x)

        def arg(n):
            return ast.arg(n, kinds.get(n))
        d = x["defaults"]
        d = d.e if isinstance(d, Coll) else d
        if d is not None and not isinstance(d, ast.Tuple):
            raise NotRead("default values of an unusual form")
        kw = x["words"]
        kw = kw.e if isinstance(kw, Coll) else kw
        given = {k.value: v for k, v in zip(kw.keys, kw.values)} if isinstance(kw, ast.Dict) else {}
        return ast.arguments([arg(n) for n in plain[:c.posonly]], [arg(n) for n in plain[c.posonly:]], arg(star) if star else None, [arg(n) for n in words],
                             [given.get(n) for n in words], arg(more) if more else None, list(d.elts) if d is not None else [])

    def plain_kind(self, e):
        """With "from __future__ import annotations" a kind is kept as text; it is written back without the quotes."""
        if self.future and isinstance(e, ast.Constant) and type(e.value) is str and len(e.value) < 5000:
            try:
                return ast.parse(e.value, mode="eval").body
            except (SyntaxError, ValueError, MemoryError, RecursionError):
                pass
        return e

    def kinds_of(self, x):
        return {k: self.plain_kind(v) for k, v in self._kinds_of(x).items()}

    def _kinds_of(self, x):
        """Annotations of the parameters."""
        k = x["kinds"]
        if x["annotate"] is not None:
            return self.annotate(x["annotate"])
        k = k.e if isinstance(k, Coll) else k
        if k is None:
            return {}
        if isinstance(k, ast.Dict):
            return {a.value: b for a, b in zip(k.keys, k.values)}
        if isinstance(k, ast.Tuple):
            return {a.value: b for a, b in zip(k.elts[::2], k.elts[1::2])}
        raise NotRead("annotations of an unusual form")

    def annotate(self, v):
        """3.14 keeps the annotations in a small function of their own."""
        if v.kind != "func" or type(v.x) is not dict:
            raise NotRead("annotations of an unusual form")
        out = {}
        for s in self.inside(v.x["code"]):
            if isinstance(s, ast.Return) and s.value is not None:
                e = s.value.e if isinstance(s.value, Coll) else s.value
                if isinstance(e, ast.Dict):
                    out.update({a.value: b for a, b in zip(e.keys, e.values) if isinstance(a, ast.Constant)})
            todo = [s]
            while todo:
                t = todo.pop()
                todo += getattr(t, "body", []) if isinstance(t, ast.If) else []
                if isinstance(t, ast.Assign) and isinstance(t.targets[0], ast.Subscript) and isinstance(t.targets[0].slice, ast.Constant):
                    out[t.targets[0].slice.value] = t.value
        return out

    def definition(self, b, v, target):
        """def or class, when a function made here gets its own name; decorators are peeled off."""
        if not isinstance(target, ast.Name):
            return None
        e, peeled = v.e, []
        while isinstance(e, ast.Call) and len(e.args) == 1 and not e.keywords and not isinstance(e.args[0], ast.Starred) and not isinstance(e.func, FuncRef):
            peeled.append(e.func)
            e = e.args[0]
        if isinstance(e, ast.Call) and isinstance(e.func, FuncRef) and type(e.func.v.x) is dict and e.func.v.x["code"].name.startswith("<generic"):
            code = e.func.v.x["code"]
            state = len(self.failed), self.functions
            try:
                return self.with_params(b, code, e.args, peeled, target)
            except FAULTS as exc:
                del self.failed[state[0]:]
                self.functions = state[1]
                return self.generic(code, peeled, exc)
        if not isinstance(e, FuncRef):
            return None
        f = e.v
        if type(f.x) is dict and f.x["code"].name == "<lambda>":
            return None
        if type(f.x) is tuple:
            return self.klass(b, f, peeled, target)
        code = f.x["code"]
        if code.name == "__annotate__":
            return Fields(self.annotate(f))
        if not plain_name(code.name, target.id):
            raise NotRead("a function gets a name that is not its own")
        f.used += 1
        kinds = self.kinds_of(f.x)
        args = self.arguments(f.x)
        body = self.function(code)
        kind = ast.AsyncFunctionDef if code.flags & 0x280 else ast.FunctionDef
        return kind(code.name if code.name.startswith("__") else target.id, args, body, peeled, kinds.get("return"), None, [])

    def with_params(self, b, code, given, peeled, target):
        """def name[T], class name[T], type name[T]: a small function around it makes T and is called at once."""
        self.typed.append({q for q in (*code.varnames, *code.cellvars) if "." not in q})
        try:
            return self._with_params(code, given, peeled, target)
        finally:
            self.typed.pop()

    def _with_params(self, code, given, peeled, target):
        made = Builder(code, self.version, self, "generic")
        made.body()
        v, params = made.result, made.params
        if v is None or v.kind not in ("func", "alias"):
            raise NotRead("type parameters of an unusual form")
        if v.kind == "alias":
            return ast.TypeAlias(target, v.x[1], v.x[2])
        if type(v.x) is dict:
            outer = dict(zip(code.varnames[:code.argcount], given))
            for k in ("defaults", "words"):                               # worked out outside and handed in
                e = v.x[k]
                if isinstance(e, N) and e.id in outer:
                    v.x[k] = outer[e.id]
        else:
            v.x = (v.x[0], [a for a in v.x[1] if not (isinstance(a.e, N) and a.e.id == ".generic_base")], *v.x[2:])
        out = self.definition(made, v, target)
        if not isinstance(out, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            raise NotRead("type parameters of an unusual form")
        out.type_params, out.decorator_list = params, peeled
        return out

    def late(self, v):
        """The value of a small function that is asked later: the kind of T: kind, of type X = kind."""
        if v.kind != "func" or type(v.x) is not dict:
            raise NotRead("type parameters of an unusual form")
        rows = self.inside(v.x["code"])
        if len(rows) == 2 and isinstance(rows[0], ast.If) and any(isinstance(x, N) and x.id == ".format" for x in ast.walk(rows[0].test)):
            rows = rows[1:]                                               # 3.14: only the values themselves can be asked for
        return self.one_value(rows)

    def generic(self, code, peeled, exc):
        """def name[T]: the inner function or class is shown; the part that makes T stays a listing."""
        name = code.name.rsplit(" ", 1)[-1][:-1]
        inner = next((k for k in code.consts if type(k) is Code and k.name == name), None)
        note = self.instead(code, exc)
        if inner is None or not plain_name(name, name):
            return note[0]
        if not inner.flags & 1:
            return ast.ClassDef(name, [], [], note + self.class_body(inner), peeled, [])
        args = self.arguments({"code": inner, "defaults": None, "words": None, "kinds": None, "annotate": None})
        kind = ast.AsyncFunctionDef if inner.flags & 0x280 else ast.FunctionDef
        return kind(name, args, note + self.function(inner), peeled, None, None, [])

    def function(self, code):
        """The body of a function; a listing with the reason when it is not understood."""
        self.functions += 1
        try:
            b = Builder(code, self.version, self, "function")
            body = b.body()
            clean = Clean()
            clean.exact = False
            for s in body:                                                # what is left over spoils this function, not the whole file
                clean.check(s)
            if code.flags & 0x200:                                        # an async generator: only "return", without a value
                for s in own(body):
                    if isinstance(s, ast.Return) and isinstance(s.value, ast.Constant) and s.value.value is None:
                        s.value = None
            if code.flags & 0x220 and not any(isinstance(x, (ast.Yield, ast.YieldFrom)) for x in own(body)):
                body = [ast.If(ast.Constant(False), [ast.Expr(ast.Yield(None))], []), *body]      # a generator that gives nothing: the compiler leaves only a mark
            stored = {n.arg[0] for n in b.flow.nodes if n.op in ("STORE", "DELETE") and type(n.arg) is tuple} | set(code.varnames[:code.argcount + code.kwonly + bool(code.flags & 4) + bool(code.flags & 8)])
            for x in reversed(code.varnames):                             # asked for, never given: x: int, or if False: x = 1
                if x not in stored and any(n.op == "LOAD" and n.arg == (x, "fast") for n in b.flow.nodes) and x.isidentifier():
                    body = [ast.If(ast.Constant(False), [ast.Assign([N(x, ast.Store())], ast.Constant(None))], []), *body]
            return self.finish(b, body, code)
        except FAULTS as exc:
            return self.instead(code, exc)

    def instead(self, code, exc):
        why = "it is nested too deeply" if isinstance(exc, RecursionError) else str(exc) if isinstance(exc, NotRead) else "its instructions do not fit together"
        self.failed.append((code, why))
        return [ast.Expr(ast.Constant(f"{MARK}{len(self.failed) - 1}"))]

    def finish(self, b, stmts, code):
        """global and nonlocal lines, the text that describes a function, the last return."""
        if stmts and isinstance(stmts[-1], ast.Return) and (stmts[-1].value is None or isinstance(stmts[-1].value, ast.Constant) and stmts[-1].value.value is None):
            stmts.pop()
        top = []
        words = sorted({n for n, how in b.outside if how == "global"})
        if b.kind == "function" and words:
            top.append(ast.Global(words))
        told = {n.arg if n.op == "CLOSURE" else n.arg[0] for n in b.flow.nodes if n.op == "CLOSURE" or n.op in ("LOAD", "STORE", "DELETE")}
        free = sorted({n for n, how in b.outside if how == "deref" and n in code.freevars and not any(n in q for q in self.typed)} | {n for n in code.freevars if n not in told and n != "__class__" and "." not in n and not any(n in q for q in self.typed)})
        if free:
            top.append(ast.Nonlocal(free))
        doc = None
        if b.kind == "function" and code.consts and (code.flags & 0x4000000 if self.version >= (3, 14) else type(code.consts[0]) is str):
            doc = code.consts[0]
        if type(doc) is str and (self.version >= (3, 14) or self.version < (3, 11) or True) and not self.uses_first(b, code):
            top.insert(0, ast.Expr(ast.Constant(doc)))
        return (top + stmts) or [ast.Pass()]

    def uses_first(self, b, code):
        """Whether the first constant is a value of the code and not its description."""
        if self.version >= (3, 14):
            return False
        return any(n.op == "CONST" and n.arg is code.consts[0] for n in b.flow.nodes)

    def klass(self, b, f, peeled, target):
        _, args, keys = f.x[:3]
        f.used += 1
        func, name = args[0], args[1]
        if func.kind != "func" or type(func.x) is not dict or not isinstance(name.e, ast.Constant):
            raise NotRead("a class of an unusual form")
        code = func.x["code"]
        if code.name != name.e.value or not plain_name(code.name, target.id):
            raise NotRead("a class gets a name that is not its own")
        n = len(args) - len(keys)
        bases = [b.use(v) for v in args[2:n]]
        words = [ast.keyword(k, b.use(v)) for k, v in zip(keys, args[n:])] + (f.x[3] if len(f.x) > 3 else [])
        return ast.ClassDef(target.id, bases, words, self.class_body(code), peeled, [])

    def class_body(self, code):
        self.functions += 1
        try:
            b = Builder(code, self.version, self, "class")
            stmts = self.no_return(self.without_notes(b.body()))
        except FAULTS as exc:
            return self.instead(code, exc)
        out = []
        for i, s in enumerate(stmts):
            if (isinstance(s, ast.Return) or isinstance(s, ast.Pass)) and i == len(stmts) - 1:
                continue
            if isinstance(s, ast.Assign) and isinstance(s.targets[0], ast.Name):
                name = s.targets[0].id
                if name == "__module__" and not (isinstance(s.value, ast.Name) and s.value.id == "__name__"):
                    out.append(s)
                    continue
                if name in ("__module__", "__qualname__", "__firstlineno__", "__static_attributes__", "__classcell__", "__classdictcell__", "__classdict__", "__conditional_annotations__", "__type_params__") and (i < 5 or i >= len(stmts) - 4 or name.startswith("__class")):
                    continue
                if name == "__doc__" and i < 4 and not out and isinstance(s.value, ast.Constant) and type(s.value.value) is str:
                    out.append(ast.Expr(s.value))
                    continue
            if isinstance(s, Fields):
                out = self.fields(out, s)
                continue
            out.append(s)
        free = sorted({n for n, how in b.outside if how == "deref" and n in code.freevars and not any(n in q for q in self.typed)})
        words = sorted({n for n, how in b.outside if how == "global"})
        top = ([ast.Global(words)] if words else []) + ([ast.Nonlocal(free)] if free else [])
        at = 1 if out and isinstance(out[0], ast.Expr) and isinstance(out[0].value, ast.Constant) else 0
        return out[:at] + top + out[at:] or [ast.Pass()]

    @staticmethod
    def fields(stmts, s):
        """3.14: name: kind. A name that gets a plain value takes its kind there; the others stand at the top, in their order."""
        kinds, rest = dict(s.kinds), []
        for x in stmts:
            if isinstance(x, ast.Assign) and len(x.targets) == 1 and isinstance(x.targets[0], ast.Name) and x.targets[0].id in kinds:
                x = ast.AnnAssign(x.targets[0], kinds.pop(x.targets[0].id), x.value, 1)
            rest.append(x)
        at = 1 if rest and isinstance(rest[0], ast.Expr) and isinstance(rest[0].value, ast.Constant) else 0
        while at < len(rest) and isinstance(rest[at], ast.ImportFrom) and rest[at].module == "__future__":
            at += 1
        for n in s.kinds:                                                 # each in the order of the original: a dataclass depends on it
            if n in kinds:
                rest.insert(at, ast.AnnAssign(N(n, ast.Store()), kinds[n], None, 1))
                at += 1
            else:
                at = next(i for i, x in enumerate(rest) if isinstance(x, ast.AnnAssign) and x.target.id == n) + 1
        return rest

    # -------------------------------------------------------------------------------- the file
    def module(self, code):
        self.functions += 1
        self.future = bool(code.flags & (0x1000000 if self.version >= (3, 9) else 0x100000))
        try:
            b = Builder(code, self.version, self, "module")
            stmts = b.body()
        except FAULTS as exc:
            return ast.Module(self.instead(code, exc) + self.parts(code), [])
        if stmts and isinstance(stmts[-1], ast.Return):
            stmts.pop()
        try:
            stmts = self.no_return([s for s in stmts if not (isinstance(s, ast.Assign) and isinstance(s.targets[0], ast.Name) and s.targets[0].id == "__conditional_annotations__")])
        except NotRead as exc:
            return ast.Module(self.instead(code, exc) + self.parts(code), [])
        words = sorted({n for n, how in b.outside if how == "global"})
        out = []
        for i, s in enumerate(stmts):
            if i == 0 and isinstance(s, ast.Assign) and isinstance(s.targets[0], ast.Name) and s.targets[0].id == "__doc__" and isinstance(s.value, ast.Constant) and type(s.value.value) is str:
                out.append(ast.Expr(s.value))
            elif isinstance(s, Fields):
                out = self.fields(out, s)
            else:
                out.append(s)
        if words:
            at = 1 if out and isinstance(out[0], ast.Expr) and isinstance(out[0].value, ast.Constant) else 0
            while at < len(out) and isinstance(out[at], ast.ImportFrom) and out[at].module == "__future__":
                at += 1
            out.insert(at, ast.Global(words))
        return ast.Module(out, [])

    def without_notes(self, stmts):
        """What the compiler writes into a class for itself, also inside the last if or try."""
        out = []
        for s in stmts:
            if isinstance(s, ast.Assign) and isinstance(s.targets[0], ast.Name) and s.targets[0].id in ("__static_attributes__", "__classcell__", "__classdictcell__"):
                continue
            for k in ("body", "orelse", "finalbody"):
                if isinstance(s, (ast.If, ast.For, ast.While, ast.With, ast.Try)) and getattr(s, k, None):
                    setattr(s, k, self.without_notes(getattr(s, k)) or ([ast.Pass()] if k == "body" else []))
            for h in getattr(s, "handlers", []):
                h.body = self.without_notes(h.body) or [ast.Pass()]
            out.append(s)
        return out

    def no_return(self, stmts, loop=False, last=True):
        """A file has no "return": leaving it early is written with else and break."""
        out = []
        for i, s in enumerate(stmts):
            end = last and i == len(stmts) - 1
            if isinstance(s, ast.Return):
                if not end and not loop or not last:
                    raise NotRead("the file or class is left early in an unusual way")
                out.append(ast.Break() if loop else ast.Pass())
                return out
            if isinstance(s, ast.If) and not loop and not end and last and s.body and isinstance(s.body[-1], ast.Return) and not s.orelse:
                s.body = s.body[:-1] or [ast.Pass()]
                s.orelse = self.no_return(stmts[i + 1:], loop, last)
                return out + [s]
            for k in ("body", "orelse", "finalbody"):
                if isinstance(s, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)) and getattr(s, k, None):
                    around = isinstance(s, (ast.For, ast.AsyncFor, ast.While))
                    setattr(s, k, self.no_return(getattr(s, k), k == "body" if around else loop, end and not (around and s.orelse) if around else last if loop else end and not getattr(s, "finalbody", None)))
            for h in getattr(s, "handlers", []):
                h.body = self.no_return(h.body, loop, last if loop else end and not s.finalbody)
            out.append(s)
        return out

    def parts(self, code):
        """The functions inside a file that is not understood as a whole."""
        out = []
        for k in code.consts:
            if type(k) is Code and k.name.isidentifier() and not k.flags & 1:
                out.append(ast.ClassDef(k.name, [], [], self.class_body(k), [], []))
            elif type(k) is Code and k.name.isidentifier() and not any("." in n for n in k.varnames[:k.argcount]):
                x = {"code": k, "defaults": None, "words": None, "kinds": None, "annotate": None}
                out.append(ast.FunctionDef(k.name, self.arguments(x), self.function(k), [], None, None, []))
        return out

    def write(self, tree) -> str:
        """The tree as text; functions that are not understood as remarks."""
        tree = Cases(self.invented, Builder.stopped).visit(tree)
        clean = Clean()
        clean.old = self.version < (3, 12)
        clean.exact = self.version > (3, 8)                               # later versions have an instruction only assert uses
        tree = Unmangle().visit(clean.visit(tree))
        for x in ast.walk(tree):
            if getattr(x, "star", False):
                x.__class__ = ast.TryStar
            if getattr(x, "type_params", None):
                x.type_params = [ast.TypeVar(q.name + (f": {ast.unparse(q.bound)}" if q.bound is not None else "") + (f" = {ast.unparse(q.default_value)}" if q.default_value is not None else ""), None)
                                 for q in x.type_params]
        text = ast.unparse(ast.fix_missing_locations(Templates().visit(tree)))
        if len(text) > MAX_TEXT:
            raise NotRead("the text is too long")
        if not self.failed:
            return text + "\n"
        out = []
        for line in text.split("\n"):
            plain = line.lstrip(" ")
            if plain.startswith(("'\\x00not rebuilt ", '"""\x00not rebuilt ', '"""\\x00not rebuilt ')):
                pad = " " * (len(line) - len(plain))
                number = int("".join(ch for ch in plain.split("rebuilt ")[1] if ch.isdigit()))
                code, why = self.failed[number]
                out.append(f"{pad}pass  # {code.name}: not rebuilt as source: {why}. Its instructions:")
                rows = []
                for row in listing(code, self.version):
                    if not row:
                        break
                    rows.append(f"{pad}# {row}".replace("\r", "\\r").replace("\n", "\\n"))
                out += rows
            else:
                out.append(line)
        return "\n".join(out) + "\n"


class Fields(ast.stmt):
    """The annotated names of a class or file (3.14)."""
    _fields = ()

    def __init__(self, kinds):
        super().__init__()
        self.kinds = kinds


def plain_name(name, target) -> bool:
    """Whether a function called name may stand under target (names with two underscores get the class name before them)."""
    return name == target or name.startswith("__") and target.startswith("_") and target.endswith(name)


def rebuild(code: Code, version: tuple, seconds: float = 60) -> tuple:
    """(source text, number of functions, [(code, reason)] that were not rebuilt)"""
    whole, old = Whole(version, seconds), sys.getrecursionlimit()
    try:
        sys.setrecursionlimit(max(old, 6000))
        tree = whole.module(code)
        for _ in range(3):
            try:
                return whole.write(tree), whole.functions, whole.failed
            except NotRead as exc:
                tree = ast.Module(whole.instead(code, exc), [])
    finally:
        sys.setrecursionlimit(old)
    raise NotRead("the text could not be written")
