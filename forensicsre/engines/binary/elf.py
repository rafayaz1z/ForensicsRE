"""ELF parser: reads Linux and Unix programs without running them.

Analogy: an ELF file has two maps of the same building.
  * The program headers ("segments") are the map the loader uses to put
    the program into memory. They must be correct or the program won't run.
  * The section headers are the map for tools (names such as .text, .data).
    Programs run without them, so malware often removes them.
We read both, and fall back to the loader's map when the tool map is gone.

Hardening checks answer "yes", "no" or "unknown". "unknown" is used when
the file does not hold enough information (for example, no symbols).

Safety rules (CLAUDE.md, section 4): read-only, never run the file, fail
safely with "could not parse ...", caps on every list, a time limit.
Standard library only. Checked in the lab against readelf (oracle).
"""
from __future__ import annotations

import struct
import time

from .entropy import HIGH, ByteCounts

# --- guards ---------------------------------------------------------------------
MAX_FILE = 512 * 1024 * 1024
TIME_LIMIT = 10.0
MAX_SEGMENTS = 512
MAX_SECTIONS = 20_000
MAX_DYNAMIC = 4096
MAX_SYMBOLS = 200_000
MAX_NOTES = 256
MAX_NAME = 1024
MAX_FUNCTION_NAMES = 20_000

# --- lookup tables -------------------------------------------------------------------
TYPES = {0: "NONE", 1: "REL (object file)", 2: "EXEC (executable)", 3: "DYN (shared object or PIE)",
         4: "CORE (core dump)"}
MACHINES = {
    0: "None", 2: "SPARC", 3: "x86 (i386)", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 22: "S390",
    40: "ARM", 42: "SuperH", 43: "SPARC V9", 50: "IA-64", 62: "x86-64", 183: "AArch64",
    243: "RISC-V", 247: "BPF", 258: "LoongArch",
}
OSABI = {0: "SYSV", 1: "HP-UX", 2: "NetBSD", 3: "Linux (GNU)", 6: "Solaris", 9: "FreeBSD",
         12: "OpenBSD", 97: "ARM", 255: "Standalone"}
PT = {
    0: "NULL", 1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE", 5: "SHLIB", 6: "PHDR", 7: "TLS",
    0x6474E550: "GNU_EH_FRAME", 0x6474E551: "GNU_STACK", 0x6474E552: "GNU_RELRO",
    0x6474E553: "GNU_PROPERTY", 0x6474E554: "GNU_SFRAME",
}
SHT = {
    0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA", 5: "HASH", 6: "DYNAMIC",
    7: "NOTE", 8: "NOBITS", 9: "REL", 10: "SHLIB", 11: "DYNSYM", 14: "INIT_ARRAY",
    15: "FINI_ARRAY", 16: "PREINIT_ARRAY", 17: "GROUP", 18: "SYMTAB_SHNDX", 19: "RELR",
    0x6FFFFFF5: "GNU_ATTRIBUTES",
    0x6FFFFFF6: "GNU_HASH", 0x6FFFFFFD: "VERDEF", 0x6FFFFFFE: "VERNEED", 0x6FFFFFFF: "VERSYM",
}
# Processor-specific types (0x70000000 and up) mean different things on different machines (G1, 2026-12-18): only the
# names checked against readelf on a real file are listed. 8 = MIPS, 40 = ARM, 183 = AArch64, 243 = RISC-V.
PT_BY_MACHINE = {8: {0x70000000: "REGINFO", 0x70000003: "ABIFLAGS"}, 40: {0x70000001: "ARM_EXIDX"},
                 243: {0x70000003: "RISCV_ATTRIBUT"}}
SHT_BY_MACHINE = {8: {0x70000006: "MIPS_REGINFO", 0x7000000D: "MIPS_OPTIONS", 0x7000002A: "MIPS_ABIFLAGS"},
                  40: {0x70000001: "ARM_EXIDX", 0x70000003: "ARM_ATTRIBUTES"}, 183: {0x70000003: "AARCH64_ATTRIBUTES"},
                  243: {0x70000003: "RISCV_ATTRIBUTES"}}


def _type_name(table: dict, by_machine: dict, machine, value: int) -> str:
    return table.get(value) or by_machine.get(machine, {}).get(value) or f"{value:#x}"
SYM_TYPES = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE", 5: "COMMON", 6: "TLS",
             10: "IFUNC"}
SYM_BINDS = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK", 10: "UNIQUE"}

PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_NOTE = 1, 2, 3, 4
PT_GNU_STACK, PT_GNU_RELRO = 0x6474E551, 0x6474E552
SHT_SYMTAB, SHT_DYNAMIC, SHT_NOTE, SHT_NOBITS, SHT_DYNSYM = 2, 6, 7, 8, 11
DT_NULL, DT_NEEDED, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_STRSZ, DT_SYMENT = 0, 1, 4, 5, 6, 10, 11
DT_SONAME, DT_RPATH, DT_DEBUG, DT_TEXTREL, DT_BIND_NOW, DT_RUNPATH, DT_FLAGS = 14, 15, 21, 22, 24, 29, 30
DT_FLAGS_1 = 0x6FFFFFFB
DF_BIND_NOW, DF_TEXTREL = 0x8, 0x4
DF_1_NOW, DF_1_PIE = 0x1, 0x08000000

KNOWN_SECTION_PREFIXES = (
    ".note.", ".debug_", ".zdebug_", ".rela.", ".rel.", ".text.", ".data.", ".rodata.", ".bss.",
    ".gnu.", ".ARM.", ".go", ".init_array.", ".fini_array.", ".tdata.", ".tbss.", ".gcc_except_table",
    ".stapsdt", ".comment",
    # G6 6e-6 (owner decision 2026-12-12): toolchain names seen on Ubuntu 26.04.1: rodata.cst* (merged constants
    # from some compilers) and .gresource.* (GLib's resource compiler, one section per resource bundle).
    "rodata.cst", ".gresource.",
)
# Sections that only a kernel module has. A relocatable object (ET_REL) with one of them is a kernel module,
# recognised by structure, never by file name or path (G6 6e-6, O1).
KERNEL_MODULE_SECTIONS = frozenset({".modinfo", ".gnu.linkonce.this_module"})
KNOWN_SECTIONS = frozenset("""
.interp .gnu.hash .hash .dynsym .dynstr .init .plt .plt.got .plt.sec .text .fini .rodata
.eh_frame_hdr .eh_frame .init_array .fini_array .preinit_array .dynamic .got .got.plt .data
.bss .tbss .tdata .data.rel.ro .symtab .strtab .shstrtab .ctors .dtors .jcr .relr.dyn .sframe
.tm_clone_table .noptrdata .noptrbss .typelink .itablink .gosymtab .gopclntab .rodata1 .data1
.sdata .sbss .got2 .toc .opd .MIPS.abiflags .reginfo .rela.dyn .rela.plt .rel.dyn .rel.plt
.gnu_debuglink .gnu_debugaltlink .gnu.version .gnu.version_r .gnu.version_d .gnu.warning
.gnu.attributes .riscv.attributes .ARM.attributes .ARM.exidx .ARM.extab .tdata1 .lbss .ldata
.lrodata
.relro_padding .note .probes .altinstructions .altinstr_replacement
""".split())    # last line: G6 6e-6 toolchain names (newer linkers, plain .note, SystemTap, kernel-built vdso images)


class ParseError(Exception):
    """The bytes do not form the structure we expected."""


class TimeLimit(ParseError):
    """The per-file time limit was reached."""


def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a


class _Reader:
    def __init__(self, data: bytes, deadline: float):
        self.data = data
        self.deadline = deadline
        self.e = "<"            # byte order: "<" little-endian, ">" big-endian
        self.loads = []         # (vaddr, filesz, offset) of PT_LOAD segments
        self.counted = ByteCounts(data)

    def entropy(self, offset: int, size: int):
        """Counting bytes takes time that only depends on the file size: it is not taken from the parser's limit (G9)."""
        start = time.monotonic()
        try:
            return self.counted.entropy(offset, size)
        finally:
            self.deadline += time.monotonic() - start

    def unpack(self, fmt: str, off):
        fmt = self.e + fmt
        size = struct.calcsize(fmt)
        if off is None or off < 0 or off + size > len(self.data):
            raise ParseError(f"needs {size} bytes at offset {off if off is None else hex(off)}, "
                             f"file is {len(self.data)} bytes")
        return struct.unpack_from(fmt, self.data, off)

    def cstring(self, off, end=None, limit: int = MAX_NAME) -> str:
        n = len(self.data) if end is None else min(end, len(self.data))
        if off is None or off < 0 or off >= n:
            raise ParseError("text pointer outside its table")
        stop = self.data.find(b"\x00", off, min(off + limit, n))
        if stop == -1:
            stop = min(off + limit, n)
        return self.data[off:stop].decode("utf-8", errors="replace")

    def tick(self):
        if time.monotonic() > self.deadline:
            raise TimeLimit("time limit reached")

    def vaddr_to_off(self, vaddr):
        """Turn a memory address into a file offset using the loader's map (PT_LOAD)."""
        if vaddr is None:
            return None
        for va, filesz, off in self.loads:
            if va <= vaddr < va + filesz:
                o = off + (vaddr - va)
                return o if o < len(self.data) else None
        return None


# --- header -----------------------------------------------------------------------

def _parse_header(r: _Reader, res: dict):
    d = r.data
    if len(d) < 16:
        raise ParseError("file too small for an ELF identification block (needs 16 bytes)")
    if d[:4] != b"\x7fELF":
        raise ParseError("no ELF signature: not an ELF file")
    ei_class, ei_data, ei_version, ei_osabi, ei_abiver = d[4], d[5], d[6], d[7], d[8]
    if ei_class not in (1, 2):
        raise ParseError(f"unknown ELF class {ei_class} (expected 1 = 32-bit or 2 = 64-bit)")
    if ei_data not in (1, 2):
        raise ParseError(f"unknown byte order {ei_data} (expected 1 = little or 2 = big endian)")
    r.e = "<" if ei_data == 1 else ">"
    bits = 32 if ei_class == 1 else 64
    fmt = "HHIIIIIHHHHHH" if bits == 32 else "HHIQQQIHHHHHH"
    (etype, machine, version, entry, phoff, shoff, flags, ehsize,
     phentsize, phnum, shentsize, shnum, shstrndx) = r.unpack(fmt, 16)
    if ei_version != 1 or version != 1:
        res["warnings"].append(f"unusual ELF version (ident {ei_version}, header {version})")
    res["bits"] = bits
    res["header"] = {
        "class": f"ELF{bits}", "bits": bits, "endian": "little" if ei_data == 1 else "big",
        "osabi": OSABI.get(ei_osabi, f"unknown ({ei_osabi})"), "abi_version": ei_abiver,
        "type": etype, "type_name": TYPES.get(etype, f"unknown ({etype:#x})"),
        "machine": machine, "machine_name": MACHINES.get(machine, f"unknown ({machine})"),
        "entry_point": entry, "phoff": phoff, "shoff": shoff, "flags": flags, "ehsize": ehsize,
        "phentsize": phentsize, "phnum": phnum, "shentsize": shentsize, "shnum": shnum,
        "shstrndx": shstrndx,
    }
    # Extended numbering: very large counts are stored in section header 0.
    if shoff and (shnum == 0 or shstrndx == 0xFFFF or phnum == 0xFFFF):
        try:
            s0 = _read_shdr(r, res, 0)
            if shnum == 0:
                res["header"]["shnum"] = s0["size"]
            if shstrndx == 0xFFFF:
                res["header"]["shstrndx"] = s0["link"]
            if phnum == 0xFFFF:
                res["header"]["phnum"] = s0["info"]
        except ParseError as exc:
            res["warnings"].append(f"extended section numbering could not be read: {exc}")


# --- segments ----------------------------------------------------------------------

def _flag_text(flags: int) -> str:
    return ("R" if flags & 4 else "-") + ("W" if flags & 2 else "-") + ("X" if flags & 1 else "-")


def _parse_segments(r: _Reader, res: dict):
    h = res["header"]
    res["segments"] = []   # segments read before a time-out are real and are kept
    res["program_headers_complete"] = False   # G17: True only when every declared header was read
    if not h["phoff"] or not h["phnum"]:
        res["program_headers_complete"] = True
        return
    need = 32 if res["bits"] == 32 else 56
    if h["phentsize"] < need:
        raise ParseError(f"program header size {h['phentsize']} is smaller than {need}")
    complete = True
    if h["phnum"] > MAX_SEGMENTS:
        res["warnings"].append(f"{h['phnum']} program headers declared; only {MAX_SEGMENTS} read")
        complete = False
    for i in range(min(h["phnum"], MAX_SEGMENTS)):
        r.tick()
        off = h["phoff"] + i * h["phentsize"]
        try:
            if res["bits"] == 32:
                ptype, poff, vaddr, _pa, filesz, memsz, flags, align = r.unpack("IIIIIIII", off)
            else:
                ptype, flags, poff, vaddr, _pa, filesz, memsz, align = r.unpack("IIQQQQQQ", off)
        except ParseError:
            res["warnings"].append(f"program header table cut short: read {i} of {h['phnum']}")
            complete = False
            break
        avail = max(0, min(filesz, len(r.data) - poff))
        seg = {
            "type": ptype, "type_name": _type_name(PT, PT_BY_MACHINE, res["header"]["machine"], ptype), "offset": poff, "vaddr": vaddr,
            "filesz": filesz, "memsz": memsz, "flags": _flag_text(flags), "align": align,
            "readable": bool(flags & 4), "writable": bool(flags & 2), "executable": bool(flags & 1),
            "entropy": r.entropy(poff, avail) if ptype == PT_LOAD and avail else None,
        }
        res["segments"].append(seg)
        if ptype == PT_LOAD:
            r.loads.append((vaddr, avail, poff))
        if ptype == PT_INTERP and avail:
            try:
                res["interpreter"] = r.cstring(poff, end=poff + filesz)
            except ParseError:
                res["warnings"].append("interpreter path could not be read")
    res["program_headers_complete"] = complete


# --- sections -----------------------------------------------------------------------

def _read_shdr(r: _Reader, res: dict, index: int) -> dict:
    h = res["header"]
    off = h["shoff"] + index * h["shentsize"]
    if res["bits"] == 32:
        name, stype, flags, addr, soff, size, link, info, align, entsize = r.unpack("IIIIIIIIII", off)
    else:
        name, stype, flags, addr, soff, size, link, info, align, entsize = r.unpack("IIQQQQIIQQ", off)
    return {"name_offset": name, "type": stype, "flags_value": flags, "addr": addr, "offset": soff,
            "size": size, "link": link, "info": info, "addralign": align, "entsize": entsize}


def _parse_sections(r: _Reader, res: dict):
    h = res["header"]
    res["sections"] = []
    res["section_headers_complete"] = False   # G17: True only when every declared header was read
    if not h["shoff"] or not h["shnum"]:
        res["section_headers_complete"] = True   # the file really has no section table
        return
    need = 40 if res["bits"] == 32 else 64
    if h["shentsize"] < need:
        raise ParseError(f"section header size {h['shentsize']} is smaller than {need}")
    complete = True
    if h["shnum"] > MAX_SECTIONS:
        res["warnings"].append(f"{h['shnum']} sections declared; only {MAX_SECTIONS} read")
        complete = False
    secs = []
    for i in range(min(h["shnum"], MAX_SECTIONS)):
        r.tick()
        try:
            secs.append(_read_shdr(r, res, i))
        except ParseError:
            res["warnings"].append(f"section header table cut short: read {i} of {h['shnum']}")
            complete = False
            break

    strtab = secs[h["shstrndx"]] if h["shstrndx"] < len(secs) else None
    if strtab is None and secs:
        res["warnings"].append("section name table index is invalid; section names are unknown")
    for s in secs:
        name = ""
        if strtab is not None:
            try:
                name = r.cstring(strtab["offset"] + s["name_offset"], end=strtab["offset"] + strtab["size"])
            except ParseError:
                name = "<unreadable>"
        f = s["flags_value"]
        nobits = s["type"] == SHT_NOBITS
        avail = 0 if nobits else max(0, min(s["size"], len(r.data) - s["offset"]))
        s.update({
            "name": name, "type_name": _type_name(SHT, SHT_BY_MACHINE, res["header"]["machine"], s["type"]),
            "writable": bool(f & 1), "alloc": bool(f & 2), "executable": bool(f & 4),
            "flags": ("W" if f & 1 else "") + ("A" if f & 2 else "") + ("X" if f & 4 else ""),
            "truncated": (not nobits) and s["size"] > 0 and s["offset"] + s["size"] > len(r.data),
            "entropy": r.entropy(s["offset"], avail) if avail else None,
        })
        res["sections"].append(s)
    res["section_headers_complete"] = complete


# --- dynamic section ----------------------------------------------------------------------

def _parse_dynamic(r: _Reader, res: dict):
    dyn = {"needed": [], "soname": None, "rpath": None, "runpath": None, "bind_now": False,
           "flags": 0, "flags_1": 0, "textrel": False, "debug": False, "tags": {}}
    res["dynamic"] = None
    secs = res.get("sections", [])
    table = next((s for s in secs if s["type"] == SHT_DYNAMIC), None)
    strtab = None
    if table is not None:
        off, size = table["offset"], table["size"]
        if table["link"] < len(secs):
            strtab = (secs[table["link"]]["offset"], secs[table["link"]]["size"])
    else:
        seg = next((s for s in res.get("segments", []) if s["type"] == PT_DYNAMIC), None)
        if seg is None:
            return
        off, size = seg["offset"], seg["filesz"]
    res["dynamic"] = dyn

    entsize = 8 if res["bits"] == 32 else 16
    fmt = "iI" if res["bits"] == 32 else "qQ"
    entries = []
    for i in range(min(size // entsize, MAX_DYNAMIC)):
        r.tick()
        try:
            tag, val = r.unpack(fmt, off + i * entsize)
        except ParseError as exc:
            res["warnings"].append(f"dynamic table cut short at entry {i}: {exc}")
            break
        if tag == DT_NULL:
            break
        entries.append((tag, val))
        dyn["tags"].setdefault(tag, val)

    if strtab is None and DT_STRTAB in dyn["tags"]:
        so = r.vaddr_to_off(dyn["tags"][DT_STRTAB])
        if so is not None:
            strtab = (so, dyn["tags"].get(DT_STRSZ, MAX_NAME * 64))
    if strtab is None:
        res["warnings"].append("dynamic string table not found; library names unknown")

    def text(v):
        if strtab is None:
            return None
        try:
            return r.cstring(strtab[0] + v, end=strtab[0] + strtab[1])
        except ParseError:
            return "<unreadable>"

    for tag, val in entries:
        if tag == DT_NEEDED:
            dyn["needed"].append(text(val))
        elif tag == DT_SONAME:
            dyn["soname"] = text(val)
        elif tag == DT_RPATH:
            dyn["rpath"] = text(val)
        elif tag == DT_RUNPATH:
            dyn["runpath"] = text(val)
        elif tag == DT_BIND_NOW:
            dyn["bind_now"] = True
        elif tag == DT_FLAGS:
            dyn["flags"] = val
        elif tag == DT_FLAGS_1:
            dyn["flags_1"] = val
        elif tag == DT_TEXTREL:
            dyn["textrel"] = True
        elif tag == DT_DEBUG:
            dyn["debug"] = True
    if dyn["flags"] & DF_BIND_NOW or dyn["flags_1"] & DF_1_NOW:
        dyn["bind_now"] = True
    if dyn["flags"] & DF_TEXTREL:
        dyn["textrel"] = True
    dyn["tags"] = {str(k): v for k, v in dyn["tags"].items()}  # JSON-friendly keys


# --- symbols ----------------------------------------------------------------------------

def _read_symbols(r: _Reader, res: dict, off: int, count: int, entsize: int, strtab: tuple, budget: list):
    out = []
    fmt = "IIIBBH" if res["bits"] == 32 else "IBBHQQ"
    for i in range(count):
        r.tick()
        if budget[0] <= 0:
            res["warnings"].append(f"symbol reading capped at {MAX_SYMBOLS}")
            break
        budget[0] -= 1
        try:
            if res["bits"] == 32:
                name_off, value, size, info, other, shndx = r.unpack(fmt, off + i * entsize)
            else:
                name_off, info, other, shndx, value, size = r.unpack(fmt, off + i * entsize)
        except ParseError as exc:
            res["warnings"].append(f"symbol table cut short at {i}: {exc}")
            break
        try:
            name = r.cstring(strtab[0] + name_off, end=strtab[0] + strtab[1]) if name_off else ""
        except ParseError:
            name = "<unreadable>"
        out.append({"name": name, "value": value, "size": size,
                    "type": SYM_TYPES.get(info & 0xF, str(info & 0xF)),
                    "bind": SYM_BINDS.get(info >> 4, str(info >> 4)),
                    "defined": shndx != 0})
    return out


def _parse_symbols(r: _Reader, res: dict):
    secs = res.get("sections", [])
    default_ent = 16 if res["bits"] == 32 else 24
    budget = [MAX_SYMBOLS]
    dynsyms, statsyms, estimated = [], [], False
    for s in secs:
        if s["type"] not in (SHT_DYNSYM, SHT_SYMTAB):
            continue
        ent = s["entsize"] if s["entsize"] >= default_ent else default_ent
        if s["link"] >= len(secs):
            res["warnings"].append(f"symbol table {s['name']} has no valid string table")
            continue
        st = secs[s["link"]]
        syms = _read_symbols(r, res, s["offset"], s["size"] // ent, ent, (st["offset"], st["size"]), budget)
        (dynsyms if s["type"] == SHT_DYNSYM else statsyms).extend(syms)

    # No section table: find the dynamic symbols through the dynamic section instead.
    dyn = res.get("dynamic") or {}
    tags = {int(k): v for k, v in dyn.get("tags", {}).items()}
    if not secs and DT_SYMTAB in tags and DT_STRTAB in tags:
        sym_off, str_off = r.vaddr_to_off(tags[DT_SYMTAB]), r.vaddr_to_off(tags[DT_STRTAB])
        ent = tags.get(DT_SYMENT, default_ent) or default_ent
        count = 0
        if DT_HASH in tags and r.vaddr_to_off(tags[DT_HASH]) is not None:
            (_nbucket, count) = r.unpack("II", r.vaddr_to_off(tags[DT_HASH]))
        elif tags[DT_STRTAB] > tags[DT_SYMTAB]:
            count = (tags[DT_STRTAB] - tags[DT_SYMTAB]) // ent  # usual layout: symbols, then strings
            estimated = True
        if sym_off is not None and str_off is not None and count:
            dynsyms = _read_symbols(r, res, sym_off, min(count, MAX_SYMBOLS), ent,
                                    (str_off, tags.get(DT_STRSZ, 1 << 20)), budget)

    res["symbols"] = {
        "dynamic_count": len(dynsyms), "static_count": len(statsyms),
        "stripped": not statsyms, "estimated": estimated,
    }
    source = dynsyms or statsyms
    res["imports"] = [{"name": s["name"], "type": s["type"], "bind": s["bind"]}
                      for s in source if not s["defined"] and s["name"] and s["bind"] in ("GLOBAL", "WEAK")]
    res["exports"] = [{"name": s["name"], "type": s["type"], "bind": s["bind"], "value": s["value"]}
                      for s in dynsyms if s["defined"] and s["name"] and s["bind"] in ("GLOBAL", "WEAK", "UNIQUE")
                      and s["type"] in ("FUNC", "OBJECT", "IFUNC", "TLS", "NOTYPE")]
    names = sorted({s["name"] for s in dynsyms + statsyms if s["name"]})
    res["_all_symbol_names"] = names
    res["functions"] = sorted({s["name"] for s in statsyms if s["type"] in ("FUNC", "IFUNC") and s["defined"]
                               and s["name"]})[:MAX_FUNCTION_NAMES]


# --- notes -------------------------------------------------------------------------------

def _parse_notes(r: _Reader, res: dict):
    res["notes"], res["build_id"], res["abi_tag"] = [], None, None
    regions = [(s["offset"], s["size"], max(4, s["addralign"] if s["addralign"] in (4, 8) else 4))
               for s in res.get("sections", []) if s["type"] == SHT_NOTE]
    if not res.get("sections"):
        regions = [(s["offset"], s["filesz"], 8 if s["align"] == 8 else 4)
                   for s in res.get("segments", []) if s["type"] == PT_NOTE]
    for start, size, align in regions:
        off, end = start, min(start + size, len(r.data))
        while off + 12 <= end and len(res["notes"]) < MAX_NOTES:
            r.tick()
            namesz, descsz, ntype = r.unpack("III", off)
            name_off = off + 12
            desc_off = name_off + _align(namesz, align)
            nxt = desc_off + _align(descsz, align)
            if nxt > end or nxt <= off:
                break
            name = r.data[name_off:name_off + namesz].rstrip(b"\x00").decode("utf-8", errors="replace")
            desc = r.data[desc_off:desc_off + descsz]
            res["notes"].append({"name": name, "type": ntype, "size": descsz})
            if name == "GNU" and ntype == 3:
                res["build_id"] = desc.hex()
            elif name == "GNU" and ntype == 1 and descsz >= 16:
                os_id, a, b, c = struct.unpack_from(r.e + "IIII", desc)
                res["abi_tag"] = f"{ {0: 'Linux', 1: 'GNU', 2: 'Solaris', 3: 'FreeBSD'}.get(os_id, os_id)} {a}.{b}.{c}"
            off = nxt


# --- overlay ------------------------------------------------------------------------------

def _parse_overlay(r: _Reader, res: dict):
    n, h = len(r.data), res["header"]
    ends = [h["ehsize"]]
    ends.append(h["phoff"] + h["phnum"] * h["phentsize"])
    ends.append(h["shoff"] + h["shnum"] * h["shentsize"])
    ends += [s["offset"] + s["filesz"] for s in res.get("segments", [])]
    ends += [s["offset"] + s["size"] for s in res.get("sections", []) if s["type"] != SHT_NOBITS]
    last = max([e for e in ends if e <= n] or [0])
    res["overlay"] = None
    if n > last:
        res["overlay"] = {"offset": last, "size": n - last, "entropy": r.entropy(last, n - last)}


# --- hardening ------------------------------------------------------------------------------

def _hardening(res: dict):
    h = res["header"]
    segs = res.get("segments", [])
    dyn = res.get("dynamic") or {}
    names = res.get("_all_symbol_names", [])
    out = {"applicable": h["type"] in (2, 3), "notes": []}
    res["hardening"] = out
    if not out["applicable"]:
        out["notes"].append("hardening checks apply to executables and shared objects only")
        return
    # G17: what was found is real; what was NOT found only counts when the table holding it was read in full.
    incomplete = res.get("incomplete_steps", {})
    ph_ok = res.get("program_headers_complete", False)
    dyn_ok = "dynamic section" not in incomplete
    sym_ok = res.get("section_headers_complete", False) and "symbols" not in incomplete

    stack = next((s for s in segs if s["type"] == PT_GNU_STACK), None)
    if stack is not None:
        out["nx"] = "no" if stack["executable"] else "yes"
    elif not ph_ok:
        out["nx"] = "unknown"
        out["notes"].append(f"NX {ELF_NOT_EVALUATED.format(what=PH_TABLE)}")
    else:
        out["nx"] = "no"
        out["notes"].append("no GNU_STACK header: the stack may be executable (depends on the system)")

    interp = bool(res.get("interpreter"))
    if h["type"] == 2:
        out["pie"] = "no"
    elif dyn.get("flags_1", 0) & DF_1_PIE or interp:
        out["pie"] = "yes"
    elif not (ph_ok and dyn_ok):
        out["pie"] = "unknown"
        out["notes"].append("PIE not evaluated because the program headers or the dynamic section "
                            "were not read completely")
    else:
        out["pie"] = "dso"
        out["notes"].append("shared library (DSO): position independent by design")

    relro = any(s["type"] == PT_GNU_RELRO for s in segs)
    if relro and dyn_ok:
        out["relro"] = "full" if dyn.get("bind_now") else "partial"
    elif relro or not ph_ok:
        out["relro"] = "unknown"
        out["notes"].append("RELRO not evaluated because the program headers or the dynamic section "
                            "were not read completely")
    else:
        out["relro"] = "none"

    canary = any(n in ("__stack_chk_fail", "__stack_chk_guard", "__intel_security_cookie") for n in names)
    fortified = sorted(n for n in names if n.startswith("__") and n.endswith("_chk"))
    if not names or not sym_ok:
        out["canary"] = "yes" if canary else "unknown"
        out["fortify"] = "yes" if fortified else "unknown"
        out["fortified_functions"] = fortified
        out["notes"].append("no symbols in the file, so canary and fortify cannot be checked" if sym_ok else
                            "canary and fortify: only a 'yes' is reported, because the symbol tables "
                            "were not read completely")
    else:
        out["canary"] = "yes" if canary else "no"
        out["fortify"] = "yes" if fortified else "no"
        out["fortified_functions"] = fortified
        if res["symbols"]["stripped"] and res.get("linking") == "static":
            out["notes"].append("stripped static program: 'no' may only mean the names were removed")
    out["rpath"] = dyn.get("rpath")
    out["runpath"] = dyn.get("runpath")


# --- anomalies ------------------------------------------------------------------------------

def _anomaly(res, aid, severity, text):
    res["anomalies"].append({"id": aid, "severity": severity, "text": text})


PH_TABLE, SH_TABLE = "program header table", "section header table"
ELF_NOT_EVALUATED = "not evaluated because the {what} was not read completely"


def _not_evaluated(res, check: str, what: str):
    """G17: record a skipped check. It goes to warnings (shown under 'Not checked'), never to anomalies."""
    res["warnings"].append(f"{check} {ELF_NOT_EVALUATED.format(what=what)}")


def _section_name_known(name: str) -> bool:
    return name in KNOWN_SECTIONS or name.startswith(KNOWN_SECTION_PREFIXES) or name == ""


def _find_anomalies(res: dict):
    h = res["header"]
    secs, segs = res.get("sections", []), res.get("segments", [])
    program = h["type"] in (2, 3)
    # G6 6e-6 (O1): an object file that is not a kernel module is not a finished program; its section names
    # follow its own build conventions (GRUB modules, compiler start files), so the odd-name check is skipped.
    # Kernel modules keep the check.
    names_checked = not (h["type"] == 1 and not ({s["name"] for s in secs} & KERNEL_MODULE_SECTIONS))
    ph_ok = res.get("program_headers_complete", False)
    sh_ok = res.get("section_headers_complete", False)

    if program and not secs and not sh_ok:
        _not_evaluated(res, "section table presence", SH_TABLE)   # G17: there may be one we did not read
    elif program and not secs:
        _anomaly(res, "no_section_table", "medium",
                 "The section table is missing (removed with tools such as sstrip; common in malware "
                 "and in some embedded builds).")
    for s in segs:
        if s["type"] == PT_LOAD and s["writable"] and s["executable"]:
            _anomaly(res, "writable_executable_segment", "medium",
                     f"A loaded segment at {s['vaddr']:#x} is both writable and executable.")
        if s["type"] == PT_GNU_STACK and s["executable"]:
            _anomaly(res, "executable_stack", "medium", "The stack is marked executable.")
    if not secs:
        for s in segs:
            e = s["entropy"]
            if s["type"] == PT_LOAD and e is not None and e >= HIGH and s["filesz"] >= 512:
                _anomaly(res, "high_entropy_segment", "medium",
                         f"Loaded segment at {s['vaddr']:#x} has high entropy ({e:.2f}/8): packed?")
    for s in secs:
        e = s["entropy"]
        if e is not None and e >= HIGH and s["size"] >= 512 and not s["name"].startswith((".debug", ".zdebug")):
            # G6 6e-5 (E2, owner decision 2026-12-12): on Ubuntu all 84 notes were on data sections (tables,
            # compressed resources); the highest entropy of a code section was 6.83. Data sections: low note.
            if s["executable"]:
                _anomaly(res, "high_entropy_section", "medium",
                         f"Section '{s['name']}' has high entropy ({e:.2f}/8): packed, compressed or encrypted?")
            else:
                _anomaly(res, "high_entropy_section", "low",
                         f"Section '{s['name']}' has high entropy ({e:.2f}/8): compressed or encrypted data "
                         f"(not code; also normal for tables and resources)")
        if s["writable"] and s["executable"]:
            _anomaly(res, "writable_executable_section", "medium",
                     f"Section '{s['name']}' is both writable and executable.")
        if s["truncated"]:
            _anomaly(res, "section_truncated", "medium",
                     f"Section '{s['name']}' runs past the end of the file (file may be cut short).")
        if names_checked and not _section_name_known(s["name"]):
            _anomaly(res, "odd_section_name", "low",
                     f"Section name '{s['name']}' is not one a normal toolchain produces.")

    if program and h["entry_point"] and not ph_ok:
        _not_evaluated(res, "entry point location", PH_TABLE)     # G17: it may be in a segment not read
    elif program and h["entry_point"]:
        ep = h["entry_point"]
        loads = [s for s in segs if s["type"] == PT_LOAD]
        holder = next((s for s in loads if s["vaddr"] <= ep < s["vaddr"] + max(s["memsz"], s["filesz"])), None)
        if loads and holder is None:
            _anomaly(res, "entry_outside_segments", "medium", f"Entry point {ep:#x} is outside every loaded segment.")
        elif holder is not None and not holder["executable"]:
            _anomaly(res, "entry_not_executable", "medium",
                     f"Entry point {ep:#x} is in a segment that is not executable.")

    if b"UPX!" in res.pop("_upx_probe", b""):
        _anomaly(res, "packer_upx", "medium", "UPX packer marker 'UPX!' found: the real code is compressed.")

    dyn = res.get("dynamic") or {}
    for label in ("rpath", "runpath"):
        value = dyn.get(label)
        if value:
            parts = value.split(":")
            risky = [p for p in parts if p == "" or p == "." or not p.startswith(("/", "$ORIGIN"))
                     or p.startswith(("/tmp", "/var/tmp", "/dev/shm"))]
            if risky:
                _anomaly(res, f"risky_{label}", "medium",
                         f"{label.upper()} '{value}' includes relative or world-writable folders: "
                         "a planted library could be loaded.")
    if dyn.get("textrel"):
        _anomaly(res, "textrel", "low", "Text relocations: code pages are patched at load time.")
    ov = res.get("overlay")
    if ov:
        sev = "medium" if (ov["entropy"] or 0) >= HIGH else "low"
        _anomaly(res, "overlay", sev, f"{ov['size']} bytes of extra data after the last structure.")


# --- public API -------------------------------------------------------------------------------

_STEPS = (
    ("program headers", _parse_segments),
    ("section headers", _parse_sections),
    ("dynamic section", _parse_dynamic),
    ("symbols", _parse_symbols),
    ("notes", _parse_notes),
    ("overlay", _parse_overlay),
)
_DATA_ERRORS = (ParseError, struct.error, ValueError, IndexError, OverflowError, TypeError)


def is_elf(data: bytes) -> bool:
    return len(data) >= 16 and data[:4] == b"\x7fELF" and data[4] in (1, 2) and data[5] in (1, 2)


def parse(data: bytes, time_limit: float = TIME_LIMIT) -> dict:
    """Parse ELF bytes. Never raises for bad data (see pe.parse for the result contract)."""
    res = {"format": "elf", "ok": False, "error": None, "warnings": [], "anomalies": [],
           "file_size": len(data)}
    r = _Reader(data, time.monotonic() + time_limit)
    try:
        _parse_header(r, res)
    except ParseError as exc:
        res["error"] = f"could not parse: {exc}"
        return res
    except _DATA_ERRORS as exc:
        res["error"] = f"could not parse: unexpected structure ({type(exc).__name__}: {exc})"
        return res
    except Exception as exc:  # last line of defence: a bug must not crash the case
        res["error"] = f"could not parse: internal error ({type(exc).__name__}: {exc})"
        return res
    res["ok"] = True

    # G17: every step that did not finish is listed here (label -> "time limit", "error" or "skipped").
    incomplete = res["incomplete_steps"] = {}
    res["program_headers_complete"] = res["section_headers_complete"] = False
    for label, step in _STEPS:
        if label == "overlay" and not (res["program_headers_complete"] and res["section_headers_complete"]):
            # The overlay is "what lies after the last known structure": it needs both tables in full.
            incomplete[label] = "skipped"
            _not_evaluated(res, label, PH_TABLE if not res["program_headers_complete"] else SH_TABLE)
            continue
        try:
            step(r, res)
        except TimeLimit:
            incomplete[label] = "time limit"
            res["warnings"].append(f"could not parse {label}: time limit of {time_limit}s reached")
        except _DATA_ERRORS as exc:
            incomplete[label] = "error"
            res["warnings"].append(f"could not parse {label}: {exc}")
        except Exception as exc:
            incomplete[label] = "error"
            res["warnings"].append(f"could not parse {label}: internal error ({type(exc).__name__}: {exc})")
    for key, empty in (("segments", []), ("sections", []), ("imports", []), ("exports", []),
                       ("functions", []), ("notes", [])):
        res.setdefault(key, empty)
    res.setdefault("dynamic", None)
    res.setdefault("interpreter", None)
    res.setdefault("overlay", None)
    # stripped None = not known (the symbol step did not finish), never a guessed "stripped".
    res.setdefault("symbols", {"dynamic_count": 0, "static_count": 0, "stripped": None, "estimated": False})
    if res["symbols"]["stripped"] and not res["section_headers_complete"]:
        res["symbols"]["stripped"] = None   # the static symbol table may be in a section that was not read
    res["libraries"] = [n for n in (res["dynamic"] or {}).get("needed", []) if n]
    if res["interpreter"] or res["dynamic"]:
        res["linking"] = "dynamic"
    elif not res["program_headers_complete"] or "dynamic section" in incomplete:
        res["linking"] = "unknown"   # G17: the loader path or dynamic table may be in what was not read
    else:
        res["linking"] = "static"
    res["entropy"] = r.entropy(0, len(data)) or 0.0
    res["_upx_probe"] = data[:4096] + data[-4096:]
    for label, step in (("hardening checks", _hardening), ("anomaly checks", _find_anomalies)):
        try:
            step(res)
        except Exception as exc:
            res["warnings"].append(f"could not finish {label}: internal error ({type(exc).__name__}: {exc})")
    res.pop("_all_symbol_names", None)
    res.pop("_upx_probe", None)
    return res


def parse_file(path, max_bytes: int = MAX_FILE, time_limit: float = TIME_LIMIT) -> dict:
    """Open a file read-only ('rb') and parse it. Files above max_bytes are refused, not guessed."""
    with open(path, "rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        return {"format": "elf", "ok": False, "warnings": [], "anomalies": [], "file_size": None,
                "error": f"could not parse: file is larger than the {max_bytes}-byte limit"}
    return parse(data, time_limit)
