"""The ways through a function: jump tables (switch), blocks and loops (x86 and x86-64, re-16, G68). Nothing is run.

Analogy: the listing is a street directory; this draws the map. A jump table is a signpost with many arms: the code computes a
number and reads the next address from a list in the file. The list can be read too, when the few instructions before the jump
show where it stands and how many arms it has.

A table is only followed when its place is known, a comparison before it gives the number of arms (or the list ends by itself),
and every arm lands inside the same function. Otherwise the jump stays "computed" and is counted.
"""
from __future__ import annotations

from . import disasm
from .disasm import Imm, Mem, Target

ENDS = {"ret", "retw", "retf", "retfw", "retfq", "jmp", "jmpw", "hlt", "ud2", "int3", "iret", "iretq", "iretw", "sysretq", "sysretd", "sysexitd", "(bad)"}
NO_RETURN = {"exit", "_exit", "abort", "__stack_chk_fail", "__assert_fail", "ExitProcess", "_Unwind_Resume", "longjmp", "__longjmp_chk",
             "__cxa_throw", "__cxa_rethrow", "__fortify_fail", "__chk_fail", "_CxxThrowException", "quick_exit", "ExitThread", "__libc_start_main"}
MAX_STEPS = 20_000
MAX_ARMS = 1_024
LOOK_BACK = 40
_WIDE = {}
for _row in (disasm.R8, disasm.R16, disasm.R32, disasm.R64):
    for _name, _full in zip(_row, disasm.R64):
        _WIDE[_name] = _full
_WIDE.update({"ah": "rax", "ch": "rcx", "dh": "rdx", "bh": "rbx"})
_KEEP = ("cmp", "test", "push", "nop", "j", "bt", "endbr")


def wide(register) -> str | None:
    return _WIDE.get(register) if type(register) is str else None


def _number(image, address: int, size: int, signed: bool = False) -> int | None:
    at = image.offset(address)
    if at is None or at + size > len(image.data):
        return None
    return int.from_bytes(image.data[at:at + size], "little", signed=signed)


def _trace(steps: list, bits: int, got: int | None, known: dict | None = None) -> dict:
    """What each register holds after these instructions: a number, ("load", size, signed, address, index, scale) or ("sum", load, number)."""
    mask, now = (1 << bits) - 1, dict(known or {})

    def place(m: Mem):
        """(fixed address, index register, scale) of a memory operand, or None."""
        if m.base in ("rip", "eip"):
            return m.target, None, 1
        if m.seg not in (None, "ds"):
            return None
        fixed, free = m.disp, []
        for reg, scale in ((m.base, 1), (m.index, m.scale)):
            if reg:
                value = now.get(wide(reg))
                if type(value) is int and (reg != m.index or scale == 1):    # the row number is never fixed, only one way to here is
                    fixed += value * scale
                else:
                    free.append((wide(reg), scale))
        if len(free) > 1:
            return None
        return fixed & mask, *(free[0] if free else (None, 1))

    for one in steps:
        ops, name = one.operands, one.name
        if name.startswith("call"):
            for r in ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"):
                now.pop(r, None)
            if bits == 32 and got and ops and type(ops[0]) is Target:
                now["call"] = True                                        # perhaps the small helper that gives the own address
            continue
        goal = wide(ops[0]) if ops else None
        if goal is None or name.startswith(_KEEP):
            continue
        value, source = None, ops[1] if len(ops) > 1 else None
        if name == "lea" and type(source) is Mem:
            p = place(source)
            value = p[0] if p and p[1] is None else None
        elif name in ("mov", "movabs") and type(source) is Imm:
            value = source.value & mask
        elif name in ("mov", "movsxd", "movzx", "movsx") and type(source) is Mem:
            p = place(source)
            if p:
                value = ("load", source.size, name.startswith("movs"), *p)
        elif name in ("mov", "movsxd", "movzx") and wide(source):
            value = now.get(wide(source), ("same", wide(source)))
        elif name == "add":
            a, b = now.get(goal), source.value if type(source) is Imm else now.get(wide(source))
            if bits == 32 and got and now.get("call") and type(source) is Imm:
                value = got                                               # add ebx, number after the helper call: the table of addresses
            elif type(a) is int and type(b) is int:
                value = a + b & mask
            elif type(a) is tuple and a[0] == "load" and type(b) is int:
                value = ("sum", a, b)
            elif type(b) is tuple and b[0] == "load" and type(a) is int:
                value = ("sum", b, a)
        if value is None:
            now.pop(goal, None)
        else:
            now[goal] = value
    now["place"] = place
    return now


def _arms(steps: list) -> int | None:
    """How many arms the last comparison before the jump allows."""
    last = None
    for i, one in enumerate(steps):
        if one.name == "cmp" and type(one.operands[1]) is Imm:
            after = next((x.name.split(",")[0] for x in steps[i + 1:] if x.name[0] == "j"), "")
            n = one.operands[1].value
            if n < MAX_ARMS * 16:
                last = n + 1 if after in ("ja", "jbe") else n if after in ("jae", "jb") else last
        elif one.name == "and" and type(one.operands[1]) is Imm and 0 < one.operands[1].value < 256 and one.operands[1].value + 1 & one.operands[1].value == 0:
            last = one.operands[1].value + 1
    return last


def table(image, steps: list, bits: int, inside, got: int | None = None, known: dict | None = None) -> list | None:
    """The arms of the jump at the end of steps (the instructions that lead to it), or None when they are not certain."""
    jump = steps[-1].operands[-1] if steps[-1].operands else None
    now = _trace(steps[:-1], bits, got, known)
    add = 0
    if type(jump) is Mem:
        p = now["place"](jump)
        load = ("load", jump.size, False, *p) if p else None
    else:
        load = now.get(wide(jump))
        if type(load) is tuple and load[0] == "sum":
            load, add = load[1], load[2]
    if type(load) is not tuple or load[0] != "load" or load[4] is None:
        return None
    _, size, signed, address, index, scale = load
    if scale != size or size not in (4, 8) or (size == 4 and bits == 64 and not add):
        return None
    arms, mask = _arms(steps), (1 << bits) - 1
    # MSVC: a table of bytes chooses the row of the table of addresses
    rows = now.get(index)
    if type(rows) is tuple and rows[0] == "load" and rows[1] in (1, 2) and rows[4] is not None and arms:
        picks = [_number(image, rows[3] + i * rows[1], rows[1]) for i in range(min(arms, MAX_ARMS))]
        if None in picks:
            return None
        values = [_number(image, address + i * size, size, signed) for i in range(max(picks) + 1)]
        arms_list = [None if values[p] is None else values[p] + add & mask for p in picks]
        return arms_list if all(a is not None and inside(a) for a in arms_list) else None
    out = []
    for i in range(min(arms or MAX_ARMS, MAX_ARMS)):
        value = _number(image, address + i * size, size, signed)
        goal = None if value is None else value + add & mask
        if goal is None or not inside(goal):
            if arms:
                return None                                               # the comparison promised more arms than the list holds
            break
        out.append(goal)
    return out if len(out) > 1 else None


def _constants(seen: dict) -> dict:
    """Registers that get one fixed address and nothing else in the code seen so far (a compiler moves it in front of a loop)."""
    out = {}
    for one in seen.values():
        goal = wide(one.operands[0]) if one.operands else None
        if goal and not one.name.startswith(_KEEP) and one.name != "pop":
            m = one.operands[1] if len(one.operands) > 1 else None
            value = m.target if one.name == "lea" and type(m) is Mem and m.base == "rip" else None
            out[goal] = value if goal not in out or out[goal] == value else None
    return {r: v for r, v in out.items() if v is not None}


def walk(image, code: bytes, base: int, start: int, stop: int, bits: int, name_of=lambda one: "", got: int | None = None) -> tuple:
    """({address: instruction}, {address of a jump: [arms]}) reached from start without leaving start..stop."""
    seen, tables, before, ways = {}, {}, {}, [(start, None)]
    while ways:
        at, source = ways.pop()
        while start <= at < stop and at not in seen and len(seen) < MAX_STEPS:
            one = seen[at] = disasm.decode(code, at - base, at, bits)
            before[at] = source
            last = one.operands[-1] if one.operands else None
            if type(last) is Target and one.name not in ("call", "callw", "xbegin"):
                ways.append((last.value, at))
            word = one.name.split(",")[0]
            if word == "jmp" and type(last) is not Target and not name_of(one):
                path, p = [], at
                while p is not None and len(path) < LOOK_BACK:
                    path.append(seen[p])
                    p = before[p]
                if bits == 32 and got and start in seen:                  # the own address is often fetched at the very beginning
                    first, p = [], start
                    while p in seen and len(first) < 25 and seen[p] not in path:
                        first.append(seen[p])
                        p += seen[p].size
                    path += first[::-1]
                arms = table(image, path[::-1], bits, lambda a: start <= a < stop, got) or table(
                    image, path[::-1], bits, lambda a: start <= a < stop, got, _constants(seen))
                if arms:
                    tables[at] = arms
                    ways += [(a, at) for a in set(arms)]
            if ends(one, word, name_of):
                break
            source, at = at, at + one.size
    return seen, tables


def ends(one, word: str, name_of) -> bool:
    """Nothing is run behind this instruction. int 0x29 is how Windows programs stop at once when something is badly wrong."""
    return word in ENDS or (word == "call" and name_of(one) in NO_RETURN) or (word == "int" and one.operands[0].value == 0x29)


def blocks(steps: dict, tables: dict, start: int, name_of=lambda one: "") -> dict:
    """{start of a block: {"steps": [...], "next": [addresses inside], "leaves": True when it ends or goes outside}}. The first way of a
    condition is the jump, the second the next line."""
    goals = {start}
    for at, one in steps.items():
        last = one.operands[-1] if one.operands else None
        if type(last) is Target and not one.name.startswith(("call", "xbegin")):
            goals.add(last.value)
            goals.add(at + one.size)
        elif at in tables:
            goals.update(tables[at])
    out, seen = {}, set()
    for first in sorted(g for g in goals if g in steps):
        at, body = first, []
        while True:
            one = steps[at]
            body.append(one)
            seen.add(at)
            last = one.operands[-1] if one.operands else None
            word, after = one.name.split(",")[0], at + one.size
            stops = ends(one, word, name_of)
            if type(last) is Target and not word.startswith(("call", "xbegin")):
                ways = [last.value] + ([] if stops else [after])
            elif at in tables:
                ways = list(dict.fromkeys(tables[at]))
            elif stops:
                ways = []
            elif after in goals or after not in steps:
                ways = [after]
            else:
                at = after
                continue
            out[first] = {"steps": body, "next": [w for w in ways if w in steps], "leaves": not ways or any(w not in steps for w in ways)}
            break
    return out


def order(graph: dict, start) -> list:
    """Blocks so that each one comes after the ones that lead to it (loops apart)."""
    out, seen, stack = [], {start}, [(start, iter(graph[start]))]
    while stack:
        node, ways = stack[-1]
        for w in ways:
            if w in graph and w not in seen:
                seen.add(w)
                stack.append((w, iter(graph[w])))
                break
        else:
            out.append(node)
            stack.pop()
    return out[::-1]


def dominators(graph: dict, start) -> tuple:
    """({block: the last block every way to it goes through}, order)."""
    line = order(graph, start)
    place, above, parents = {b: i for i, b in enumerate(line)}, {start: start}, {b: [] for b in line}
    for b in line:
        for w in graph[b]:
            if w in parents:
                parents[w].append(b)
    changed = True
    while changed:
        changed = False
        for b in line[1:]:
            new = None
            for p in parents[b]:
                if p in above:
                    if new is None:
                        new = p
                    else:
                        other = p
                        while new != other:
                            while place[new] > place[other]:
                                new = above[new]
                            while place[other] > place[new]:
                                other = above[other]
            if above.get(b) != new:
                above[b], changed = new, True
    return above, line


def loops(graph: dict, start) -> set:
    """The first blocks of the loops: some later block jumps back to a block it must have passed."""
    above, line = dominators(graph, start)
    place, out = {b: i for i, b in enumerate(line)}, set()
    for b in line:
        for w in graph[b]:
            if w in place and place[w] <= place[b]:
                x = b
                while x != w and x != start:
                    x = above[x]
                if x == w:
                    out.add(w)
    return out
