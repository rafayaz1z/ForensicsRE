"""Machine code listing of x86 and x86-64 programs, function by function (Level 3, re-15). Nothing is run.

Analogy: disasm.py reads single words, this follows the sentences. From each function start it walks along the code, takes both ways at
a condition and stops where the code returns. So bytes that are data between the code are mostly not read as code.

Starts come from the entry point, the exported names, the symbols, the tables for error handling and the calls (functions.py).
Jump tables (switch) are followed when the table can be read (flow.py); pseudo() gives simple pseudo-C (pseudo.py).
Not found: functions that are only reached through a number computed while running.
"""
from __future__ import annotations

import re
import struct
import time

from . import callmap, flow, functions, gocode, obfuscation, pseudo, vectors, x87
from .disasm import Imm, Mem, Target

MAX_INSTRUCTIONS = 400_000
MAX_FUNCTIONS = 20_000
TIME_LIMIT = 25.0
PSEUDO_LIMIT = 20.0


class NotReadable(ValueError):
    pass


def _symbols(image: callmap.Image) -> dict:
    """{address: name} of functions named inside the file."""
    parsed, out = image.parsed, {}
    if parsed["format"] == "pe":
        exports = parsed.get("exports") or {}
        for f in exports.get("functions", []) if isinstance(exports, dict) else []:
            if f.get("name") and f.get("rva") and not f.get("forwarder"):
                out.setdefault(image.base + f["rva"], f["name"])
        return out
    data, sections = image.data, parsed.get("sections", [])
    size = 24 if image.bits == 64 else 16
    for s in sections:
        if s["type"] not in (2, 11) or not 0 < s["link"] < len(sections):
            continue
        names = sections[s["link"]]["offset"]
        for at in range(s["offset"], min(s["offset"] + s["size"], len(data)) - size + 1, size):
            if image.bits == 64:
                name, info, _, part, value, _ = struct.unpack_from("<IBBHQQ", data, at)
            else:
                name, value, _, info, _, part = struct.unpack_from("<IIIBBH", data, at)
            if info & 15 == 2 and part and name and len(out) < callmap.MAX_SLOTS:
                end = data.find(b"\0", names + name, names + name + 400)
                if end > 0:
                    out.setdefault(value, data[names + name:end].decode("utf-8", "replace"))
    return out


class Program:
    def __init__(self, data: bytes, parsed: dict):
        if not (parsed and parsed.get("ok") and parsed.get("format") in ("pe", "elf")):
            raise NotReadable("it is not a PE or ELF program that can be read")
        if not obfuscation.is_x86(data):
            raise NotReadable("the machine code is for a processor that is not read yet (read are: x86, x86-64, ARM, ARM64, MIPS)")
        found = functions.find(data, parsed)
        self.image, self.bits = found["image"], found["image"].bits
        self.windows = parsed["format"] == "pe"
        self.got = callmap.got_base(self.image) if self.bits == 32 else None
        self.deadline = time.monotonic() + TIME_LIMIT
        self.names = _symbols(self.image)
        self.names = {**(gocode.names(found["go"]) if found.get("go") else {}), **self.names}
        for address, (names, _size, _libs) in functions.recognise(self.image, found["starts"]).items():
            self.names.setdefault(address, names[0] + " (fits a known C library function)")
        self.slots = callmap.slots(self.image)
        self.stubs = callmap.stubs(self.image, self.slots)
        entry = parsed["optional"]["image_base"] + parsed["optional"]["entry_point"] if parsed["format"] == "pe" else parsed["header"]["entry_point"]
        self.entry = entry if self._code(entry) else None
        inside = [a for a in self.names if self._code(a)]
        self.starts = sorted({a for a in (*found["starts"], *inside, *([entry] if self.entry is not None else [])) if self._code(a)})
        self.counts = {"functions": 0, "instructions": 0, "not_decoded": 0, "computed_jumps": 0, "jump_tables": 0, "blocks": 0, "loops": 0, "functions_found": len(self.starts)}
        self.limits, self.found = [], {}

    def _code(self, address: int) -> tuple | None:
        return next(((base, code) for base, _offset, code in self.image.code if base <= address < base + len(code)), None)

    def name(self, address: int) -> str:
        return self.names.get(address) or ("entry" if address == self.entry else f"sub_{address:x}")

    def function(self, start: int, stop: int) -> tuple:
        """({address: instruction}, {address of a jump: its arms}) reached from start without leaving start..stop."""
        base, code = self._code(start)
        return flow.walk(self.image, code, base, start, stop, self.bits, self.called, self.got)

    def called(self, one) -> str:
        """The bare name of the function a call or jump reaches, as far as known."""
        if not one.name.startswith(("call", "jmp")):
            return ""
        name = self.note(one).split(" (fits")[0]
        return "" if name.startswith('"') else name

    def text_at(self, address: int) -> str | None:
        """The text at an address as a C string, when it looks like one."""
        text = self.image.text(address) if address > 0xFFF else None
        return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"' if text and len(text) >= 4 else None

    def pseudo(self):
        """Lines of simple pseudo-C for the functions of the listing (call listing() first)."""
        c = self.counts
        c.update(pseudo_whole=0, pseudo_with_asm=0, pseudo_not=0)
        end, shapes, made = time.monotonic() + PSEUDO_LIMIT, {}, {}
        used = {start: {o.value for one in steps.values() for o in one.operands if type(o) is Target} for start, (steps, _) in self.found.items()}
        before = {}
        for _turn in range(3):                                            # the arguments of a function are known only after it was read
            changed = {a for a in shapes if shapes[a] != before.get(a)}
            before = dict(shapes)
            for start, (steps, tables) in self.found.items():
                if time.monotonic() > end:
                    break
                if start in made and not used[start] & changed:
                    continue
                try:
                    made[start] = f = self._one_function(start, steps, tables, shapes)
                    shapes[start] = f.takes, f.pops, f.given, f.gives, f.sizes
                except pseudo.NotRebuilt as exc:
                    made[start] = str(exc)
                except (KeyError, IndexError, ValueError, TypeError, RecursionError) as exc:
                    made[start] = f"unexpected code ({type(exc).__name__})"
            if before == shapes:
                break
        rows = list(self._functions(made, c))
        yield from pseudo.HEAD
        yield from vectors.head("\n".join(rows))
        for n in (8, 16, 32, 64):
            for name, what in (("copy", f"*(u{n} *)(to + i * {n // 8}) = *(u{n} *)(from + i * {n // 8})"), ("fill", f"*(u{n} *)(to + i * {n // 8}) = (u{n})from")):
                if any(f"{name}{n}(" in row for row in rows):
                    u = f"u{self.bits}"
                    yield f"static inline {u} {name}{n}({u} to, {u if name == 'copy' else 'u64'} from, {u} count) {{ for ({u} i = 0; i < count; i++) {what}; return to; }}"
        body = "\n".join(rows)
        yield from x87.helpers(set(re.findall(r"\w+_fpu\w*", body))) if "f80" in body else ()
        yield ""
        yield from rows

    def _one_function(self, start: int, steps: dict, tables: dict, shapes: dict):
        try:
            return pseudo.Function(_View(self), start, steps, tables, shapes)
        except (pseudo.NotRebuilt, x87.Fallback, x87.Again, KeyError, IndexError, ValueError, TypeError, RecursionError):
            return pseudo.Function(_View(self), start, steps, tables, shapes, new=False)

    def _functions(self, made: dict, c: dict):
        for start in self.found:
            f = made.get(start, "the time limit was reached")
            for again in (True, False) if type(f) is not str and f.new else (False,):
                if type(f) is str:
                    break
                try:
                    lines = f.lines(self.name(start))
                    break
                except (pseudo.NotRebuilt, KeyError, IndexError, ValueError, TypeError, RecursionError) as exc:
                    f = str(exc) if type(exc) is pseudo.NotRebuilt else f"unexpected code ({type(exc).__name__})"
                    if again:
                        try:
                            f = pseudo.Function(_View(self), start, *self.found[start], {}, new=False)
                        except (pseudo.NotRebuilt, KeyError, IndexError, ValueError, TypeError, RecursionError):
                            pass
            if type(f) is str:
                c["pseudo_not"] += 1
                yield f"// {self.name(start)} at {start:#x}: not rebuilt: {f}"
            else:
                c["pseudo_with_asm" if f.asm else "pseudo_whole"] += 1
                yield f"// at {start:#x}" + (f"; {f.asm} instructions were not rebuilt" if f.asm else "")
                yield from lines
            yield ""

    def note(self, one) -> str:
        """What an operand points to: the name of a function or a readable text."""
        for o in one.operands:
            where = None
            if type(o) is Target:
                if one.name.startswith("call") or o.value in self.stubs:
                    return self.stubs.get(o.value) or self.name(o.value)
                continue
            if type(o) is Mem:
                where = o.target if o.base in ("rip", "eip") else o.disp & o.wide if o.base is None and o.index is None and o.seg in (None, "ds") else None
            elif type(o) is Imm and o.value > 0xFFFF:
                where = o.value
            if where is None:
                continue
            if where in self.slots:
                return self.slots[where]
            if where in self.names:
                return self.names[where]
            if type(o) is Imm or one.name == "lea":
                text = self.image.text(where)
                if text and len(text) >= 4:
                    return '"' + text + '"'
        return ""

    def listing(self):
        """Lines of the whole listing; fills counts and limits."""
        c = self.counts
        for i, start in enumerate(self.starts):
            if c["instructions"] >= MAX_INSTRUCTIONS or c["functions"] >= MAX_FUNCTIONS or time.monotonic() > self.deadline:
                self.limits.append(f"{len(self.starts) - i} of {len(self.starts)} functions were not listed: the limit of "
                                   f"{MAX_INSTRUCTIONS:,} instructions, {MAX_FUNCTIONS:,} functions or {TIME_LIMIT:.0f} seconds was reached")
                return
            base, code = self._code(start)
            stop = min(self.starts[i + 1] if i + 1 < len(self.starts) else base + len(code), base + len(code))
            steps, tables = self.found[start] = self.function(start, stop)
            parts = flow.blocks(steps, tables, start, self.called)
            graph = {a: p["next"] for a, p in parts.items()}
            rounds = flow.loops(graph, start)
            c["blocks"] += len(parts)
            c["loops"] += len(rounds)
            c["jump_tables"] += len(tables)
            c["functions"] += 1
            c["instructions"] += len(steps)
            goals = {o.value for one in steps.values() if not one.name.startswith("call") for o in one.operands if type(o) is Target} | {a for arms in tables.values() for a in arms}
            yield f"{self.name(start)}:    // at {start:#x}, {len(parts)} blocks, {len(rounds)} loops"
            end = start
            for at in sorted(steps):
                one = steps[at]
                if at > end:
                    yield f"    // {at - end} bytes not reached from here"
                elif at < end:
                    yield "    // the next line starts inside the one before"
                if at in goals and at != start:
                    yield f"  loc_{at:x}:" + ("    // a loop starts here" if at in rounds else "")
                text = one.text
                last = one.operands[-1] if one.operands else None
                if type(last) is Target and last.value in steps:
                    text = text[:text.rindex(" ")] + f" loc_{last.value:x}"
                c["not_decoded"] += one.name == "(bad)"
                c["computed_jumps"] += one.name == "jmp" and type(last) is not Target and not self.note(one) and at not in tables
                note = self.note(one)
                if at in tables:
                    arms = [f"loc_{a:x}" for a in tables[at]]
                    note = f"switch with {len(arms)} ways: " + ", ".join(arms[:40]) + (" ..." if len(arms) > 40 else "")
                yield f"    {at:x}  {text}" + (f"    // {note}" if note else "")
                end = at + one.size
            yield ""


class _View:
    """What pseudo.py needs from the program; notes are bare function names here."""

    def __init__(self, program: Program):
        self.bits, self.windows, self.image, self.name, self.text_at = program.bits, program.windows, program.image, program.name, program.text_at
        self.note = program.called
        fixed = []                                                        # (address, size) of what is loaded but not writable
        if program.image.parsed["format"] == "elf":
            fixed = [(s["vaddr"], s["filesz"]) for s in program.image.parsed.get("segments", []) if s["type_name"] == "LOAD" and "W" not in s["flags"]]
        else:
            fixed = [(program.image.base + s["virtual_address"], s["raw_size"]) for s in program.image.parsed.get("sections", []) if not s["characteristics"] & 0x80000000]

        def constant(address: int, size: int) -> int | None:
            at = program.image.offset(address)
            if at is None or not any(a <= address and address + size <= a + n for a, n in fixed):
                return None
            return int.from_bytes(program.image.data[at:at + size], "little")
        self.constant = constant


def processor(program) -> str:
    """The name of the processor for the reader of a report."""
    name = {"arm": "ARM", "arm64": "ARM64", "mips": "MIPS"}.get(getattr(program, "cpu", ""))
    if name is None:
        return "x86-64" if program.bits == 64 else "x86"
    return f"{name} ({program.bits}-bit)" if name != "ARM64" else name


def read(data: bytes, parsed: dict):
    """The reader for the processor of this program: x86 and x86-64 here, the ARM family and MIPS in risc.py."""
    from . import risc
    if parsed and parsed.get("ok") and parsed.get("format") in ("elf", "pe") and risc.machine_of(parsed):
        return risc.Program(data, parsed)
    return Program(data, parsed)
