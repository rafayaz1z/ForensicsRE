"""LAB ONLY (reva-final-01): small functions of every shape that was not rebuilt (or rebuilt wrong) before, compiled by each Python version.
    python3 lab/python_shapes.py OUT.zip      (in the VM; the Python builds are in ~/pys)     The tests rebuild them and compare what they do."""
import json
import os
import subprocess
import sys
import zipfile

H = "def f(a, b=1, c=None):\n"
SHAPES = {
    # a finally part that returns, breaks, or holds a with, a loop or a try of its own
    "finally returns": H + "    try:\n        g(a)\n    finally:\n        return k(c, 4)\n",
    "finally returns, try returns": H + "    try:\n        if g(a):\n            return k(a)\n        h(a)\n    finally:\n        return m(a)\n",
    "finally returns nothing, the call in the try stays inside": H + "    try:\n        return h(b, 0)\n    finally:\n        return\n",
    "finally returns, in a with": H + "    with w(c) as c:\n        try:\n            k(b)\n        finally:\n            return c\n",
    "finally breaks": H + "    for a in range(3):\n        try:\n            g(a)\n        finally:\n            break\n    k(a)\n",
    "finally with a with": H + "    try:\n        g(a)\n    finally:\n        with w(c) as a:\n            k(b)\n    h(a)\n",
    "finally with a with that may take the error": H + "    try:\n        g(a)\n    finally:\n        with w(b):\n            raise F(1)\n    h(a)\n",
    "finally with a loop left early": H + "    try:\n        g(a)\n    finally:\n        for c in range(2):\n            if h(c):\n                break\n            if m(c):\n                return 5\n    k(b)\n",
    "finally with a try of its own": H + "    try:\n        g(a)\n    finally:\n        try:\n            raise F(2)\n        except F:\n            pass\n    k(b)\n",
    "finally in a finally, both end the function": H + "    try:\n        g(a)\n    finally:\n        try:\n            g(b)\n        finally:\n            h(a)\n            return\n",
    "a with in a try whose finally returns": H + "    try:\n        with w(c) as c:\n            pass\n    finally:\n        return c\n",
    # the order of calls: what follows a try/finally stands behind it, also when it is one long return
    "return with a choice behind try/finally": H + "    while g(a) and (not g(c)):\n        if m(b):\n            try:\n                k(c)\n            except F as e:\n                k(k(c))\n"
                                               "            finally:\n                h(b, 7)\n            return m(a or k(a))\n",
    "return of a choice inside a loop and a with": H + "    for c in range(1):\n        for b in range(1):\n            with w(a):\n                if m(c):\n                    pass\n"
                                                   "                else:\n                    return k(a, 2) or 2\n                return\n",
    "return of a choice in an else": H + "    try:\n        if k(c, 2):\n            with w(c) as a:\n                return\n    except F:\n        pass\n    else:\n        return (b if a else h(b, 0)) and k(a)\n",
    "a raise behind two withs": H + "    with w(a) as c:\n        with w(a) as c:\n            k(b)\n            raise E(1)\n    raise E(1)\n",
    "a bare raise in an else": H + "    try:\n        k(b)\n    except (E, F):\n        try:\n            b = g(b, 5)\n        except F:\n            pass\n        else:\n            raise\n",
    # tests of loops with a choice in them; values that meet
    "a while test with a choice": H + "    while g(b) and ((g(c) if g(c, 2) else 1) is None):\n        k(1)\n",
    "a test between the two sides of ==": H + "    b = ((1 and k(c)) == (c if m(a, 3) else c))\n    return b\n",
    "f(a, 4) or f(b, 4)": H + "    b = ((b and h(b, 4)) if (not h(b, 8)) else h(c, 4))\n    return b\n",
    "nothing taken in a list": H + "    a = [k(a) for a in range(2) if 0]\n    return a\n",
    "break and else in a with": H + "    with w(b) as a:\n        for a in range(2):\n            break\n        else:\n            g(a)\n    g(a)\n",
    "three ways out of a with": H + "    with w(a):\n        try:\n            g(a)\n        except E:\n            try:\n                h(a)\n                return None\n            except F as e:\n                return None\n"
                                "            except E as e:\n                pass\n    return k(a)\n",
    "loop, try, else, loop": H + "    while 1:\n        try:\n            for a in range(2):\n                g(a)\n        except E:\n            break\n        else:\n            c = None\n            while c is None:\n"
                             "                c = h(b)\n                if c not in (1, 2):\n                    c = 3\n            if c == 1:\n                break\n",
    "with that takes the error, then a return, in a finally": H + "    try:\n        with w(b):\n            raise F(2)\n        return g(1) is None\n    finally:\n        c = h(c)\n",
    "two list comprehensions in one line": H + "    a = [k(b, 7) for a in range(1)] if k(a) == h(c) else [1 for a in range(1) if b]\n    return a\n",
    "two list comprehensions in one line of a finally": H + "    try:\n        g(1)\n    finally:\n        a = [k(b, 7) for a in range(1)] if k(a) else [1 for a in range(1) if b]\n    return a\n",
    "two lambdas in one line": H + "    a = (lambda: k(1)) if g(a) else (lambda: k(2))\n    return a()\n",
    "return of a name the finally part changes": H + "    try:\n        with w(c):\n            try:\n                return h(a, 1)\n            finally:\n                pass\n        return a\n    finally:\n        a = m(a, 8)\n",
    "return behind a finally part that changes the name": H + "    try:\n        try:\n            a = k(b)\n        except E as e:\n            return\n        finally:\n            a = m(a)\n    except F:\n        pass\n    else:\n        return a\n",
    "raise behind a with that returns from its loop": H + "    try:\n        try:\n            k(b)\n        except E:\n            with w(a) as a:\n                for b in range(0):\n                    return h(c, 4)\n                g(1)\n            raise\n    except F as e:\n        pass\n    return a\n",
    "with as a place that is worked out": H + "    x = {}\n    with w(c) as x[h(a)]:\n        k(b)\n    try:\n        with w(a) as (x[k(1)], y):\n            m(2)\n    except TypeError:\n        k(3)\n    return list(x)\n",
    "break inside a with, lines behind it": H + "    while True:\n        a = k(a)\n        with w(c):\n            b = g(a)\n            break\n        a = m(a)\n    return h(a, b)\n",
    # match (3.10): every kind of pattern
    "match: lists": H + "    match [g(a), h(a)]:\n        case [1, x]:\n            return k(x)\n        case [None, *_]:\n            k(3)\n        case [x, (0 | 2) as y] if m(x):\n            k(y)\n        case [x, y]:\n            return x\n    k(a)\n",
    "match: dicts": H + "    match {'q': g(a), 'r': [a, b]}:\n        case {'q': 1, **rest}:\n            return k(len(rest))\n        case {'q': None, 'r': [x, _]} if h(x):\n            k(x)\n        case {'z': _}:\n            k(9)\n        case {}:\n            k(8)\n",
    "match: classes": H + "    match P(g(a), P(1, h(b))):\n        case P(1, y=P(x=1, y=z)):\n            return k(z)\n        case P(0 | None) | P(x=2, y=P(y=1)):\n            k(2)\n        case P(x=x):\n            k(x)\n    return m(1)\n",
    "match: values and names": H + "    for c in range(3):\n        match g(c):\n            case A.x:\n                continue\n            case 0 | -1 | 'q':\n                k(1)\n            case None:\n                break\n            case z if h(z):\n                k(z)\n            case _:\n                k(5)\n        m(c)\n",
    "match: a name as last choice": H + "    match a:\n        case [x] | x:\n            return k(x)\n",
    "match: only one case": H + "    match b:\n        case int():\n            k(b)\n    m(b)\n",
    "match: the subject gets a new value": H + "    match a:\n        case 1 if not (a := g(b)):\n            k(1)\n        case 1:\n            k(a)\n        case _:\n            k(3)\n",
    "match in a finally part": H + "    try:\n        g(a)\n    finally:\n        match h(b):\n            case 1 | 2 as x:\n                k(x)\n            case [_]:\n                k(0)\n",
    "two cases with the same end are not one": H + "    while g(a):\n        match {'q': b}:\n            case {'q': {'q': e}}:\n                continue\n            case ['q', *_]:\n                continue\n    k(1)\n",
    # except* (3.11)
    "except* with two parts": H + "    try:\n        g(a)\n        h(b)\n    except* E as e:\n        k(len(e.exceptions))\n    except* (F, TypeError):\n        k(2)\n    m(3)\n",
    "except* with else and finally": H + "    try:\n        g(a)\n    except* E:\n        if h(b):\n            raise\n        k(1)\n    else:\n        k(2)\n    finally:\n        k(3)\n    return m(a)\n",
    "except* in a loop": H + "    for c in range(2):\n        try:\n            try:\n                g(c)\n            except* F:\n                for b in range(2):\n                    if h(b):\n                        break\n        except Exception as e:\n            k(c)\n        else:\n            m(c)\n",
    "except* and continue": H + "    for b in range(2):\n        try:\n            if c:\n                raise E(1)\n            else:\n                continue\n        except* F as e:\n            pass\n        return h(b, 8)\n    k(1)\n",
    # type parameters (3.12), defaults of them (3.13), t-strings (3.14), a class with bases from a list
    "def name[T]": H + "    def q[T: int, *Ts, **S](x: T, y=g(a), *, z=h(b)) -> T:\n        return k(x)\n    q(1)\n    return [t.__name__ for t in q.__type_params__], q.__type_params__[0].__bound__, q.__defaults__\n",
    "class name[T]": H + "    class Q[T: (int, str)](P):\n        z: T\n        def n[U](self, u: U) -> T:\n            return u\n    return Q(1, 2).n(g(a)), Q.__type_params__[0].__constraints__, len(Q.n.__type_params__)\n",
    "type name = ...": H + "    type X = int | X\n    type Y[T] = list[T]\n    return Y.__name__, len(Y.__type_params__), X.__value__ is None\n",
    "def name[T = kind]": H + "    def q[T = int](x: T):\n        return x\n    return q(g(a)), q.__type_params__[0].__default__\n",
    "t-string": H + "    x = t'a{g(a)!r:>{b}}b{a+1}'\n    return x.strings, [(i.expression, i.conversion, i.format_spec) for i in x.interpolations]\n",
    "class name(*bases, **words)": H + "    q = (P,)\n    class Q(*q, **{}):\n        n = g(a)\n    class R(Q, *(), metaclass=type):\n        pass\n    return Q.n, issubclass(R, P)\n",
    # names and generators
    "a name that never gets a value": H + "    if 0:\n        x = 1\n    k(a)\n    return x\n",
    "yield in a finally part": H + "    def q():\n        try:\n            yield 1\n            g(a)\n        finally:\n            yield 2\n        yield 3\n    return list(q())\n",
    # reva-more-01: the shapes behind the last 35 functions of the standard library
    "a loop left from an except part, a test behind it": H + "    while True:\n        try:\n            a = g(a)\n        except E:\n            break\n    if b and (not h(b)):\n        k(b)\n    return a\n",
    "a loop left from an except part, a for behind it": H + "    while True:\n        try:\n            c = g(a)\n        except E:\n            break\n        k(c)\n    for b in range(2):\n        m(b)\n",
    "while ... else in a loop, left from a try": H + "    for a in range(3):\n        if h(a):\n            continue\n        while True:\n            if m(a):\n                return k(a)\n            while g(b):\n                try:\n                    c = h(c)\n                    break\n                except E:\n                    k(b)\n            else:\n                break\n    return None\n",
    "a with that returns in two places": H + "    with w(b):\n        if g(a):\n            return\n        k(1)\n        if h(b):\n            return\n    m(a)\n",
    "a with that returns False in two places": H + "    with w(b):\n        c = g(a)\n        if not c:\n            return False\n        if k(1):\n            c = 2\n        elif k(2):\n            c = 3\n        if h(c):\n            return False\n    if m(a):\n        return True\n    return False\n",
    "a loop in a with, left from an except part": H + "    while h(a):\n        with w(b):\n            while True:\n                try:\n                    c = g(a)\n                except E:\n                    break\n                k(c)\n        if b or not m(a):\n            k(b)\n",
    "a loop in a with, left from two except parts": H + "    while h(a):\n        c = False\n        with w(b):\n            while True:\n                try:\n                    try:\n                        a = g(a)\n                    except F:\n                        break\n                except E as e:\n                    if m(a):\n                        k(2)\n                    c = True\n                    break\n                k(a)\n        if c:\n            continue\n        k(b)\n",
    "a chain of < behind and": H + "    if g(a) is not None and 0 <= h(b) <= k(c):\n        m(1)\n    return a\n",
    "a chain of < behind and, leaving a loop": H + "    while m(a):\n        if a is not None and 0 <= b <= k(c):\n            break\n        h(b)\n    g(c)\n",
    "a chain of < behind or, leaving a loop": H + "    while m(a):\n        h(b)\n        if g(a) or k(c) >= b > 0:\n            break\n    g(c)\n",
    "and, not and or in one value": H + "    return (lambda n: g(n) and (h(n) and not k(n)) or m(n))(a)\n",
    "a with around try and pass in a finally part": H + "    try:\n        g(a)\n    finally:\n        with w(b):\n            try:\n                h(a)\n            except:\n                pass\n",
    "a loop that raises and breaks, another behind it": H + "    if g(a):\n        while True:\n            b = h(b)\n            if k(b):\n                raise E(1)\n            if m(b):\n                break\n            if k(2):\n                raise F(2)\n    if b == c:\n        return None\n    while True:\n        if h(c):\n            raise F(1)\n        if g(c):\n            break\n    return b\n",
    "a while whose way out goes on, with a raise of two lines": H + "    if a:\n        while True:\n            if g(a):\n                if h(a):\n                    raise E(1)\n                break\n            if m(a):\n                b = 1 if k(a) else 2\n                raise F(b)\n    if c == a:\n        k(b)\n    return h(c)\n",
    "a while without a test, with a raise of two lines behind the break": H + "    if a:\n        while True:\n            b = g(b)\n            if h(a):\n                raise E(1)\n            if k(a):\n                break\n            if m(a):\n                b = 1 if k(a) else 2\n                raise F(b)\n    if c == a:\n        k(b)\n    return h(c)\n",
    "and, not and or over several lines": H + "    return k(\n        g(a) and\n        (h(b) and not m(c))\n        or g(c))\n",
    "or, not and and over several lines": H + "    b = (g(a) or\n         (h(b) or not m(c))\n         and g(c))\n    if (g(b) and\n        (h(a) or\n         k(b))):\n        b = 7\n    return b\n",
    "a while test over two lines": H + "    while (g(a) != h(b) and\n           k(a)):\n        a = m(2)\n        h(4)\n    return a\n",
    "a loop in a loop, both without a test": H + "    while True:\n        c = g(a)\n        if m(c):\n            break\n        while True:\n            if h(c):\n                raise E(1)\n            if k(c):\n                break\n            c = 2\n        k(3)\n    return c\n",
}

if __name__ == "__main__":
    out = {}
    for v in ("3.8", "3.9", "3.10", "3.11", "3.12", "3.13", "3.14"):
        todo = SHAPES
        done = subprocess.run([os.path.expanduser(f"~/pys/{v}/python/bin/python{v}"), "-W", "ignore", "-c",
                               "import sys, json, marshal\nout = {}\nfor k, t in json.load(sys.stdin).items():\n    try:\n        out[k] = [t, marshal.dumps(compile(t, 't.py', 'exec')).hex()]\n"
                               "    except SyntaxError:\n        pass\njson.dump(out, sys.stdout)"], input=json.dumps(todo), capture_output=True, text=True, check=True)
        out[v] = json.loads(done.stdout)
        print(v, len(out[v]), "of", len(todo))
    with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(zipfile.ZipInfo("shapes.json", (2026, 12, 23, 0, 0, 0)), json.dumps(out), zipfile.ZIP_DEFLATED)
