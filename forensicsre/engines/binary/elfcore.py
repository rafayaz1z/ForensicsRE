"""Core dumps of Linux programs: what the notes at the front say (reva-final-10, gap G1). Read only.

A core dump is a photograph of a program at the moment it crashed. The notes are the text on the back of the photograph: which program, started with which words,
which signal stopped it, where each thread stood, and which files were open as parts of its memory.
"""
from __future__ import annotations

import struct

PRSTATUS, PRPSINFO, AUXV, FILES, SIGINFO = 1, 3, 6, 0x46494C45, 0x53494749
SIGNALS = {1: "SIGHUP", 2: "SIGINT", 3: "SIGQUIT", 4: "SIGILL", 5: "SIGTRAP", 6: "SIGABRT", 7: "SIGBUS", 8: "SIGFPE", 9: "SIGKILL", 11: "SIGSEGV", 13: "SIGPIPE", 15: "SIGTERM", 19: "SIGSTOP",
           24: "SIGXCPU", 25: "SIGXFSZ", 31: "SIGSYS"}
MIPS_SIGNALS = {7: "SIGEMT", 10: "SIGBUS", 12: "SIGSYS", 30: "SIGXCPU", 31: "SIGXFSZ"}
WORDS = {19: "halted, as a debugger does when it makes the dump", 1: "hang-up", 2: "stopped from the keyboard", 3: "quit from the keyboard", 4: "an instruction that the processor does not know", 5: "a stop for a debugger",
         6: "the program stopped itself (abort)", 7: "bad memory access", 8: "bad calculation, such as a division by zero", 9: "killed", 11: "access to memory that is not its own",
         13: "writing to a closed pipe", 15: "asked to end", 31: "a forbidden system call"}
# where the program counter and the stack pointer stand among the saved registers: {(machine, 64 bits): (pc, sp)}
PLACES = {(62, True): (16, 19), (3, False): (12, 15), (183, True): (32, 31), (40, False): (15, 13), (8, True): (34, 29), (8, False): (40, 35), (20, False): (32, 1), (21, True): (32, 1),
          (243, True): (0, 2), (243, False): (0, 2), (22, True): (1, 17), (258, True): (33, 4)}
MAX_THREADS, MAX_FILES = 4096, 20_000
MIPS_QEMU = (40, 35)                     # reva-more-06: program counter and stack pointer when qemu writes a 64-bit MIPS dump in the 32-bit order


def _runs(parsed: dict, address) -> bool:
    """Whether an address lies in a part of the dump marked executable (a place where code can stand)."""
    return address is not None and any(s["type"] == 1 and "X" in str(s.get("flags", "")) and s["vaddr"] <= address < s["vaddr"] + s["memsz"]
                                       for s in parsed.get("segments", []))


def _notes(data: bytes, e: str, segments: list):
    for s in segments:
        if s["type"] != 4:
            continue
        p, end = s["offset"], min(s["offset"] + s["filesz"], len(data))
        while p + 12 <= end:
            n, size, kind = struct.unpack_from(e + "III", data, p)
            a = p + 12 + (n + 3 & ~3)
            nxt = a + (size + 3 & ~3)
            if nxt > end + 3:
                yield None, 0, b""                                         # cut off
                break
            yield data[p + 12:p + 12 + n].rstrip(b"\0").decode("latin-1"), kind, data[a:a + size]
            p = nxt


def _text(raw: bytes) -> str:
    return raw.split(b"\0")[0].decode("utf-8", "replace")


def read(data: bytes, parsed: dict) -> dict | None:
    """None when it is no core dump. Fields that the file does not say are None."""
    h = parsed.get("header") or {}
    if h.get("type") != 4:
        return None
    wide, e, machine = h["bits"] == 64, "<" if h["endian"] == "little" else ">", h["machine"]
    word, w = ("Q", 8) if wide else ("I", 4)
    out = {"program": None, "arguments": None, "pid": None, "parent": None, "user": None, "group": None, "signal": None, "signal_name": None, "fault_address": None,
           "threads": [], "files": [], "started_as": None, "problems": []}
    starts = {}
    for name, kind, d in _notes(data, e, parsed.get("segments", [])):
        try:
            if name is None:
                out["problems"].append("the notes are cut off")
            elif name != "CORE":
                continue
            elif kind == PRSTATUS and len(out["threads"]) < MAX_THREADS:
                signal, = struct.unpack_from(e + "H", d, 12)
                pid, = struct.unpack_from(e + "I", d, 16 + 2 * w)
                at = 32 + 10 * w if wide else 72
                place, reg, rw = PLACES.get((machine, wide)), word, w
                if machine == 8 and not wide and h.get("flags", 0) & 0x20:    # reva-more-06: MIPS n32 saves 64-bit registers, in the kernel's 64-bit order
                    place, reg, rw = PLACES[(8, True)], "Q", 8
                thread = {"id": pid, "signal": signal, "pc": None, "sp": None}
                block = d[at:at + 45 * rw] if machine == 8 else d[at:at + 34 * rw]
                if place and block and not any(block):
                    out["problems"].append("the registers were not saved in the dump (all zero), so it does not say where the threads stood")
                elif place:
                    thread["pc"], thread["sp"] = (struct.unpack_from(e + reg, d, at + rw * i)[0] for i in place)
                    if machine == 8 and rw == 8 and not any(d[at:at + 48]) and not _runs(parsed, thread["pc"]):
                        other = [struct.unpack_from(e + reg, d, at + rw * i)[0] for i in MIPS_QEMU]
                        if _runs(parsed, other[0]):                      # qemu keeps the 32-bit order (six empty words first) for 64-bit MIPS too
                            thread["pc"], thread["sp"] = other
                            out["problems"].append("the registers are in qemu's order, not in the order of the Linux kernel's asm/reg.h; read in qemu's order")
                out["threads"].append(thread)
            elif kind == PRPSINFO:
                at = 16 if wide else 8
                ids, step = ("II", 8) if wide or len(d) >= 128 else ("HH", 4)
                out["user"], out["group"] = struct.unpack_from(e + ids, d, at)
                out["pid"], out["parent"] = struct.unpack_from(e + "ii", d, at + step)
                out["program"], out["arguments"] = _text(d[at + step + 16:at + step + 32]), _text(d[at + step + 32:at + step + 112]).rstrip()
            elif kind == SIGINFO:
                signal, first, second = struct.unpack_from(e + "iii", d)
                code = first if machine != 8 else second                   # MIPS has the two the other way round
                out["signal"] = signal
                if signal in (4, 5, 7, 8, 11) and code > 0:
                    out["fault_address"], = struct.unpack_from(e + word, d, 16 if wide else 12)
            elif kind == AUXV:
                for a in range(0, len(d) - 2 * w + 1, 2 * w):
                    key, value = struct.unpack_from(e + 2 * word, d, a)
                    starts[key] = value
            elif kind == FILES:
                count, page = struct.unpack_from(e + 2 * word, d)
                if count > MAX_FILES:
                    out["problems"].append(f"{count} files are listed; this is over the limit")
                    continue
                names = d[2 * w + 3 * w * count:].split(b"\0")
                for i in range(count):
                    a, b, off = struct.unpack_from(e + 3 * word, d, 2 * w + 3 * w * i)
                    out["files"].append({"start": a, "end": b, "offset": off * page, "name": names[i].decode("utf-8", "replace") if i < len(names) else ""})
        except struct.error:
            out["problems"].append(f"a note of kind {kind} is too short")
    if out["signal"] is None and out["threads"]:
        out["signal"] = out["threads"][0]["signal"]
    if out["signal"]:
        n = out["signal"]
        out["signal_name"] = (MIPS_SIGNALS if machine == 8 else {}).get(n) or SIGNALS.get(n, f"signal {n}")
    if 31 in starts:                                                       # AT_EXECFN: the name the program was started with
        out["started_as"] = _memory(data, parsed, starts[31])
    for t in out["threads"]:
        t["where"] = place_of(out, t["pc"])
    return out


def _memory(data: bytes, parsed: dict, address: int, size: int = 4096) -> str | None:
    """A text at an address of the program's memory, when the dump holds it."""
    for s in parsed.get("segments", []):
        if s["type"] == 1 and s["vaddr"] <= address < s["vaddr"] + s["filesz"]:
            at = s["offset"] + address - s["vaddr"]
            raw = data[at:min(at + size, s["offset"] + s["filesz"])]
            return _text(raw) if b"\0" in raw else None
    return None


def place_of(core: dict, address) -> str | None:
    """libc.so.6 + 0x1234 (place in the file), for the examiner to look at there."""
    for f in core["files"]:
        if address is not None and f["start"] <= address < f["end"]:
            return f"{f['name']} + 0x{address - f['start'] + f['offset']:x}"
    return None


def lines(core: dict) -> list:
    out = []
    if core["program"] is not None:
        out.append(f"The program was {core['program']!r}, started with: {core['arguments']!r}" + (f" ({core['started_as']})" if core["started_as"] else "")
                   + f"; process {core['pid']}, parent {core['parent']}, user number {core['user']}.")
    elif core["started_as"]:
        out.append(f"The program was started as {core['started_as']!r}.")
    if core["signal"]:
        name = core["signal_name"]
        word = next((WORDS[k] for k, v in SIGNALS.items() if v == name and k in WORDS), None)
        out.append(f"It was stopped by {name}" + (f" ({word})" if word else "") + (f", address 0x{core['fault_address']:x}" if core["fault_address"] is not None else "") + ".")
    if core["threads"]:
        t = core["threads"][0]
        out.append(f"It had {len(core['threads'])} thread{'s' if len(core['threads']) != 1 else ''}"
                   + (f"; the first stood at 0x{t['pc']:x}" + (f", {t['where']}" if t["where"] else "") if t["pc"] is not None else "") + ".")
    names = list(dict.fromkeys(f["name"] for f in core["files"]))
    if names:
        out.append(f"Files that were part of its memory: {', '.join(names[:12])}" + (f" and {len(names) - 12} more" if len(names) > 12 else "") + ".")
    out += [f"Not read completely: {p}." if "cut off" in p or "too short" in p or "over the limit" in p else f"Note: {p}." for p in dict.fromkeys(core["problems"])]
    return out


def finding(core: dict | None) -> dict | None:
    if not core or not lines(core):
        return None
    gone = [f["name"] for f in core["files"] if f["name"].endswith(" (deleted)") or f["name"].startswith("/memfd:")]
    text = lines(core)
    if gone:
        text.append("Part of its memory came from a file that was deleted or never stood on the disk: " + ", ".join(list(dict.fromkeys(gone))[:8])
                    + ". Updates, databases and just-in-time compilers do this too.")
    return {"title": f"Core dump of {core['program'] or core['started_as'] or 'a program'}: what it was doing when it stopped", "severity": "low" if gone else "info", "confidence": "high",
            "detail": "\n".join(text), "tags": ["core-dump"] + (["deleted-file"] if gone else []),
            "not_checked": ["the memory itself beyond its texts: no variables, no calls that led there", "whether an attack caused the crash", "times: a core dump holds none of the clock",
                            "whether the program's own names are true: a program may change them while it runs"]}
