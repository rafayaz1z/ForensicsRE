"""A harmless test program: many ways of writing Python, with a known output."""
import base64
import contextlib
import os.path as paths
from functools import reduce, wraps

LIMIT, NAMES = 3, ["ant", "bee", "cat"]
HIDDEN = base64.b64decode("aGFybWxlc3M=").decode()


def noisy(times=2, *, sign="+"):
    def wrap(f):
        count = 0

        @wraps(f)
        def inner(*args, **kw):
            nonlocal count
            count += times
            return f"{sign}{count}:{f(*args, **kw)!r:>6}"
        return inner
    return wrap


class Shape:
    __slots__ = ("side", "__secret")
    made = 0

    def __init__(self, side: int = 1) -> None:
        self.side, self.__secret = side, side * 7
        Shape.made += 1

    @property
    def area(self):
        return self.side ** 2 if self.side > 0 else -1

    @staticmethod
    def of(text):
        try:
            number = int(text)
        except ValueError as problem:
            return str(problem)
        except (TypeError, OverflowError):
            return None
        else:
            return Shape(number)._Shape__secret
        finally:
            Shape.made -= 1


@noisy(times=3, sign="*")
def search(rows, wanted):
    for i, row in enumerate(rows):
        if not row:
            continue
        for cell in row:
            if cell == wanted:
                break
        else:
            continue
        return i, cell
    return None


def numbers(limit):
    n = 0
    while True:
        if n % 2 == 0 and n or n == 5:
            got = yield n
            if got:
                n += got
        n += 1
        if n > limit:
            return "done"


def collect():
    end = yield from numbers(9)
    yield end


@contextlib.contextmanager
def room(name):
    print("in", name)
    try:
        yield name.upper()
    finally:
        print("out", name)


def mixed(a, b=2, /, c=3, *rest, d, e=5, **more):
    global LIMIT
    LIMIT -= 1
    assert a < b <= c, "order"
    with room("x") as x, room("y"):
        table = {k: [v * 2 for v in range(k) if v != 1] for k in range(c) if k}
        table[0] = {x for x in "aab"} and (lambda q, w=1: q + w)(4)
        first, *middle, last = [*rest, d, e, *more.values()]
        del table[1][:]
        return x, table, first, middle, last, a if a else b


async def later(x):
    async with contextlib.AsyncExitStack() as stack:
        stack.push(lambda *e: None)
        return [y async for y in steps(x) if y]


async def steps(n):
    for i in range(n):
        yield i


def run(coroutine):
    try:
        coroutine.send(None)
    except StopIteration as end:
        return end.value


def main():
    print(__doc__, HIDDEN, paths.join("a", "b").replace("\\", "/"))
    print(search([[], [1, 2], [3]], 3), search([], 0))
    print(Shape(4).area, Shape(-1).area, Shape.of("6"), Shape.of("x"), Shape.of(None), Shape.made)
    print(list(collect()), run(later(4)), reduce(lambda p, q: p * q, (2, 3, 7)))
    print(mixed(1, 2, 3, 4, d=6, z=0), LIMIT)
    print("%s-%05.1f|%s" % ("t", 2.25, NAMES[::-1]), b"\x00\xff", 1e100, 3j, not NAMES, -LIMIT, ~LIMIT)
    try:
        mixed(5, d=1)
    except AssertionError as e:
        print("stopped:", e)


if __name__ == "__main__":
    main()
