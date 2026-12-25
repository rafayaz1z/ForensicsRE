"""LAB ONLY (rx-12): our Python source against the compiled original, with each Python itself.
    (in the VM)  PYTHON lab/oracle_pysource.py compile OUT.pkl FILE.py ...       compiles files with this Python, keeps .pyc bytes
    (here)       py -3.14 lab/oracle_pysource.py rebuild IN.pkl OUT.pkl          our source for each of them
    (in the VM)  PYTHON lab/oracle_pysource.py compare IN.pkl OUT.pkl [N]        compiles our source again and compares every function instruction by instruction"""
import dis
import marshal
import pickle
import sys
import time
import types


def plain(code):
    """The instructions of a function without places and line numbers; jumps as the number of the instruction they lead to."""
    rows, where = [], {}
    silent = {"NOP", "EXTENDED_ARG", "CACHE", "RESUME", "NOT_TAKEN", "PRECALL"}
    ins = list(dis.get_instructions(code))
    k = 0
    for i in ins:
        where[i.offset] = k
        k += i.opname not in silent
    for i in ins:
        if i.opname in silent:
            continue
        v = i.argval
        if i.opcode in dis.hasjrel or i.opcode in dis.hasjabs:
            v = where.get(v)
        elif isinstance(v, types.CodeType):
            v = "<code %s>" % v.co_name
        elif i.opcode in dis.hasconst:
            v = repr(sorted(map(repr, v)) if isinstance(v, frozenset) else v)
        elif isinstance(v, str) and v.startswith("<code"):
            v = "code"
        rows.append((i.opname, v))
    return rows


def graph(code):
    """{number: (what it says, the ways on)} of a function: plain jumps are followed, tests have one form, errors are a way too."""
    ins = [i for i in dis.get_instructions(code)]
    at = {i.offset: k for k, i in enumerate(ins)}
    skip = {"PUSH_NULL", "NOP", "EXTENDED_ARG", "CACHE", "RESUME", "NOT_TAKEN", "PRECALL", "JUMP_ABSOLUTE", "JUMP_FORWARD", "JUMP_BACKWARD", "JUMP_BACKWARD_NO_INTERRUPT"}
    jumps = set(dis.hasjrel) | set(dis.hasjabs)
    errors = {}
    if sys.version_info >= (3, 11):
        for e in dis._parse_exception_table(code):
            for k, i in enumerate(ins):
                if e.start <= i.offset < e.end:
                    errors[k] = (at[e.target], e.depth, e.lasti)
    out = {}
    flip = {"is not": "is", "not in": "in"}
    turned, unwanted = set(), set()
    for k, i in enumerate(ins):
        name, v, ways = i.opname, i.argval, [k + 1]
        if i.opcode in jumps:
            v, ways = None, [k + 1, at.get(i.argval)]
        elif isinstance(v, types.CodeType):
            v = v.co_name
        elif i.opcode in dis.hasconst:
            v = repr(sorted(map(repr, v)) if isinstance(v, frozenset) else v)
        if name == "COMPARE_OP" and v == "exception match":               # 3.8: END_FINALLY after an error nobody wanted raises it again
            unwanted.update(at[j.argval] for j in ins[k + 1:k + 4] if j.opname == "POP_JUMP_IF_FALSE")
        if name == "END_FINALLY" and k in unwanted:
            name, ways = "RERAISE", []
        if name in ("RETURN_VALUE", "RAISE_VARARGS", "RERAISE", "RETURN_CONST", "INTERPRETER_EXIT"):
            ways = []
        if name in ("JUMP_ABSOLUTE", "JUMP_FORWARD", "JUMP_BACKWARD", "JUMP_BACKWARD_NO_INTERRUPT"):
            ways = ways[1:]
        m = k + 1
        while m < len(ins) and i.opname != "EXTENDED_ARG" and ins[m].opname in ("EXTENDED_ARG", "CACHE", "TO_BOOL"):
            m += 1
        test = m < len(ins) and ins[m].opname.startswith("POP_JUMP")
        if test and (name == "COMPARE_OP" and v in flip or name in ("IS_OP", "CONTAINS_OP") and i.arg == 1):
            v = flip.get(v, 0)
            turned.add(m)
        if k in turned:
            ways = ways[::-1]
        for a, b in (("_IF_NOT_NONE", "_IF_NONE"), ("_IF_FALSE", "_IF_TRUE")):
            if a in name:
                name, ways = name.replace(a, b), ways[::-1]
        name = name.replace("_FORWARD", "").replace("_BACKWARD", "")
        if name == "LOAD_CONST" and k + 1 < len(ins) and ins[k + 1].argval == "__static_attributes__":
            v = "names"
        if name == "LOAD_SMALL_INT":
            name, v = "LOAD_CONST", repr(v)
        if name == "LOAD_CONST" and k + 1 < len(ins) and ins[k + 1].argval == "__firstlineno__":
            v = "line"
        name = name.replace("_BORROW", "").replace("LOAD_FAST_CHECK", "LOAD_FAST")
        if name in ("LOAD_FAST_LOAD_FAST", "STORE_FAST_LOAD_FAST", "STORE_FAST_STORE_FAST") and isinstance(v, tuple):
            out[k + 0.5] = (name[name.index("FAST") + 5:], v[1], ways, errors.get(k), False)
            name, v, ways = name[:name.index("FAST") + 4], v[0], [k + 0.5]
        out[k] = (name, v if name != "LOAD_CONST" or not str(v).startswith("'<code") else "", ways, errors.get(k), i.opname in skip)
    return out


TIDY = {"POP_TOP", "SWAP", "COPY", "DUP_TOP", "DUP_TOP_TWO", "ROT_TWO", "ROT_THREE", "ROT_FOUR", "ROT_N", "POP_EXCEPT", "END_FOR", "POP_ITER", "POP_BLOCK", "BEGIN_FINALLY", "CALL_FINALLY", "POP_FINALLY"}


def ways_equal(c, d, loose=False):
    """Walks through both functions in step: equal when every way says the same. loose: the moment at which the stack is tidied does not count,
    nor whether a step stands inside or just behind a watched part; the steps themselves and their order still must be equal."""
    a, b = graph(c), graph(d)
    for g in (a, b) if sys.version_info < (3, 10) else ():                # (1, 2) made while running or kept ready: the compiler skips this step in files with long gaps
        for k in sorted(g):
            m, row = k, []
            while m in g and g[m][0] == "LOAD_CONST":
                row.append(g[m][1])
                m += 1
            if row and m in g and g[m][0] == "BUILD_TUPLE" and g[m][1] == len(row):
                g[k] = ("LOAD_CONST", "(" + ", ".join(row) + (",)" if len(row) == 1 else ")"), g[m][2], g[k][3], False)
    if loose:
        for g in (a, b):
            for k, x in g.items():
                if x[0] in TIDY and len(x[2]) == 1:
                    g[k] = x[:4] + (True,)

    def real(g, k):
        seen = set()
        while k in g and g[k][4] and k not in seen:
            seen.add(k)
            k = g[k][2][0]
        return k
    pairs, todo = set(), [(real(a, 0), real(b, 0))]
    while todo:
        p = todo.pop()
        if p in pairs:
            continue
        pairs.add(p)
        x, y = a.get(p[0]), b.get(p[1])
        if x is None or y is None:
            if x is not y:
                return False, p
            continue
        if x[:2] != y[:2] or len(x[2]) != len(y[2]) or (x[3] is None) != (y[3] is None) and not loose:
            return False, p
        todo += [(real(a, m), real(b, n)) for m, n in zip(x[2], y[2])]
        if x[3] and y[3]:
            if x[3][1:] != y[3][1:] and not loose:
                return False, p
            todo.append((real(a, x[3][0]), real(b, y[3][0])))
        if len(pairs) > 200000:
            return False, p
    return True, None


def codes(code, path=""):
    """{place in the file: code} for every function; equal names are counted."""
    out, seen = {path + code.co_name: code}, {}
    for k in code.co_consts:
        if isinstance(k, types.CodeType):
            n = seen[k.co_name] = seen.get(k.co_name, 0) + 1
            for a, b in codes(k, path + code.co_name + "/%d:" % n).items():
                out[a] = b
    return out


def main(mode, *a):
    if mode == "compile":
        rows = []
        for f in a[1:]:
            try:
                rows.append((f, marshal.dumps(compile(open(f, "rb").read(), "t.py", "exec", dont_inherit=True))))
            except (SyntaxError, ValueError, RecursionError) as e:
                print("not compiled", f, str(e)[:80])
        pickle.dump((sys.version_info[:2], rows), open(a[0], "wb"), 4)
        print(len(rows), "files")
    elif mode == "rebuild":
        sys.path.insert(0, ".")
        from forensicsre.engines.binary import pymarshal, pysource
        version, rows = pickle.load(open(a[0], "rb"))
        out, reasons, total, slow = [], {}, 0, (0, "")
        for f, data in rows:
            t = time.time()
            try:
                text, n, failed = pysource.rebuild(pymarshal.load(data, version), version, 120)
            except pymarshal.NotRead as e:
                text, n, failed = None, 1, [(None, "FILE " + str(e))]
            except Exception as e:
                import traceback
                text, n, failed = None, 1, [(None, "CRASH %r %s" % (e, traceback.format_exc().splitlines()[-3].strip()[-60:]))]
            slow = max(slow, (round(time.time() - t, 1), f))
            total += n
            for c, why in failed:
                reasons.setdefault(why, []).append("%s:%s" % (f, c and (c.name, c.firstline)))
            out.append((f, text))
        pickle.dump(out, open(a[1], "wb"), 4)
        print(version, "files", len(rows), "functions", total, "not rebuilt", sum(map(len, reasons.values())), "slowest", slow)
        for why, where in sorted(reasons.items(), key=lambda r: -len(r[1]))[:25]:
            print("  %5d %s  e.g. %s" % (len(where), why, where[len(where) // 2]))
    else:
        version, rows = pickle.load(open(a[0], "rb"))
        ours = dict(pickle.load(open(a[1], "rb")))
        show = int(a[2]) if len(a) > 2 else 5
        same = ways = tidy = other = lost = bad = size = skipped = 0
        for f, data in rows:
            if ours[f] is None:
                bad += 1
                continue
            first = codes(marshal.loads(data))
            try:
                second = codes(compile(ours[f], "t.py", "exec", dont_inherit=True))
            except (SyntaxError, ValueError, RecursionError) as e:
                bad += 1
                print("NOT COMPILED", f, str(e)[:150])
                continue
            gone = [k for k in first if k not in second]
            for k, c in first.items():
                if k not in second:
                    lost += 1
                    continue
                x, y = plain(c), plain(second[k])
                if y[:2] and len(y) <= 3 and len(x) > 3 and "not rebuilt as source" in ours[f]:
                    skipped += 1
                elif x == y:
                    same += 1
                elif ways_equal(c, second[k])[0]:
                    ways += 1
                elif ways_equal(c, second[k], True)[0]:
                    tidy += 1
                else:
                    other += 1
                    if show:
                        show -= 1
                        g, (d, e) = graph(c), ways_equal(c, second[k], True)[1]
                        h = graph(second[k])
                        ka, kb = sorted(g), sorted(h)
                        x, y, d, e = [g[q][:2] for q in ka], [h[q][:2] for q in kb], ka.index(d) if d in g else 0, kb.index(e) if e in h else 0
                        print("DIFF", f, k, "line", c.co_firstlineno, "at", d, "\n    was ", x[max(0, d - 2):d + 5], "\n    ours", y[max(0, e - 2):e + 5])
        print("functions: same instructions", same, "same ways", ways, "same but for tidying", tidy, "different", other, "not rebuilt", skipped, "not found", lost, "files not compiled", bad, "of", len(rows))


main(*sys.argv[1:])
