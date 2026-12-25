"""PE parser: reads Windows programs (.exe, .dll, .sys) without running them.

Analogy: a PE file is like a book with a table of contents. The DOS header
says where the real header starts; the headers say what kind of program it
is and list its chapters (sections); the data directories point to special
pages such as the import list (which Windows functions it asks for), the
export list (what it offers to others), resources (icons, manifests) and
the digital signature.

Safety rules (from CLAUDE.md, section 4):
  * read-only: we only read bytes, we never run the program;
  * fail safely: damaged or unknown data gives "could not parse ...",
    never a crash or a hang (caps on every list, loop guards, time limit);
  * honest: anomalies are indicators, not proof.

Standard library only. Checked in the lab against pefile (oracle), never
as a product dependency.
"""
from __future__ import annotations

import functools
import hashlib
import json
import struct
from pathlib import Path
import time
from datetime import datetime, timezone

from collections import Counter

from .entropy import HIGH, ByteCounts, counts_entropy, shannon

# --- guards -----------------------------------------------------------------
MAX_FILE = 512 * 1024 * 1024    # parse_file refuses bigger files
TIME_LIMIT = 10.0               # seconds per file
MAX_SECTIONS = 1024             # Windows allows up to 96 on old systems, more on new
MAX_DLLS = 4096
MAX_FUNCS_PER_DLL = 20_000
MAX_IMPORTS_TOTAL = 100_000
MAX_EXPORTS = 100_000
MAX_RESOURCES = 10_000
MAX_DEBUG = 64
MAX_NAME = 512

# --- lookup tables ------------------------------------------------------------
MACHINES = {
    0x0: "UNKNOWN", 0x14C: "I386", 0x8664: "AMD64", 0x1C0: "ARM", 0x1C4: "ARMNT",
    0xAA64: "ARM64", 0xA641: "ARM64EC", 0xA64E: "ARM64X", 0x200: "IA64", 0x1C2: "THUMB",
    0x5032: "RISCV32", 0x5064: "RISCV64", 0xEBC: "EBC",
}
SUBSYSTEMS = {
    1: "NATIVE", 2: "WINDOWS_GUI", 3: "WINDOWS_CUI", 5: "OS2_CUI", 7: "POSIX_CUI",
    9: "WINDOWS_CE_GUI", 10: "EFI_APPLICATION", 11: "EFI_BOOT_SERVICE_DRIVER",
    12: "EFI_RUNTIME_DRIVER", 13: "EFI_ROM", 14: "XBOX", 16: "WINDOWS_BOOT_APPLICATION",
}
COFF_FLAGS = {
    0x0001: "RELOCS_STRIPPED", 0x0002: "EXECUTABLE_IMAGE", 0x0020: "LARGE_ADDRESS_AWARE",
    0x0100: "32BIT_MACHINE", 0x0200: "DEBUG_STRIPPED", 0x1000: "SYSTEM", 0x2000: "DLL",
}
DLL_FLAGS = {
    0x0020: "HIGH_ENTROPY_VA", 0x0040: "DYNAMIC_BASE", 0x0080: "FORCE_INTEGRITY",
    0x0100: "NX_COMPAT", 0x0200: "NO_ISOLATION", 0x0400: "NO_SEH", 0x0800: "NO_BIND",
    0x1000: "APPCONTAINER", 0x2000: "WDM_DRIVER", 0x4000: "GUARD_CF",
    0x8000: "TERMINAL_SERVER_AWARE",
}
DIRECTORIES = (
    "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC", "DEBUG",
    "ARCHITECTURE", "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT", "IAT",
    "DELAY_IMPORT", "CLR_RUNTIME", "RESERVED",
)
SEC_CODE, SEC_IDATA, SEC_UDATA = 0x20, 0x40, 0x80
SEC_EXEC, SEC_READ, SEC_WRITE = 0x20000000, 0x40000000, 0x80000000
RESOURCE_TYPES = {
    1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG", 6: "STRING",
    7: "FONTDIR", 8: "FONT", 9: "ACCELERATOR", 10: "RCDATA", 11: "MESSAGETABLE",
    12: "GROUP_CURSOR", 14: "GROUP_ICON", 16: "VERSION", 17: "DLGINCLUDE",
    19: "PLUGPLAY", 20: "VXD", 21: "ANICURSOR", 22: "ANIICON", 23: "HTML", 24: "MANIFEST",
}
DEBUG_TYPES = {
    1: "COFF", 2: "CODEVIEW", 3: "FPO", 4: "MISC", 5: "EXCEPTION", 6: "FIXUP",
    9: "BORLAND", 12: "VC_FEATURE", 13: "POGO", 14: "ILTCG", 16: "REPRO",
    17: "EMBEDDED_PORTABLE_PDB", 19: "PDBCHECKSUM", 20: "EX_DLLCHARACTERISTICS",
}
CERT_TYPES = {1: "X509", 2: "PKCS_SIGNED_DATA (Authenticode)", 3: "RESERVED_1", 4: "TS_STACK_SIGNED"}

# Section names produced by normal compilers and linkers.
KNOWN_SECTIONS = frozenset("""
.text .data .rdata .bss .idata .edata .rsrc .reloc .pdata .tls .crt .xdata .didat
.gfids .giats .gljmp .gehcont .00cfg .retplne .voltbl .debug .sdata .orpc .textbss
.msvcjmc .itext .rodata .eh_fram .fptable .mrdata .wpp_sf .imrsiv .tbss .ndata
.a64xrm .detourc .detourd .cormeta .sxdata .buildid .apiset fothk page init paged
code data bss const .ctors .dtors .rodata1 .stab .stabstr .data1 .text1 .idata$2
gfids _rdata _wpp_sf .no_bbt nonpage nonpaged initcons initdata almostro
""".split())
# The second line above and the prefix below were added in rule tuning G6 (proposal P3, normal names only):
# Microsoft linker and compiler names, and Windows kernel and driver conventions. Every name starting with
# "page" is the documented kernel convention for pageable code (PAGE, PAGEDATA, PAGELK, PAGEcjaw ...).
# Known risk: a section named "PAGEevil" gets no low-severity "odd name" note. Packer names are checked first.
KNOWN_SECTION_PREFIXES = ("page",)
# Section names left by well-known packers. Presence suggests packing, not malice.
PACKER_SECTIONS = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".upx": "UPX", ".aspack": "ASPack",
    ".adata": "ASPack", ".petite": "Petite", ".themida": "Themida", ".winlice": "WinLicense",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect", ".mpress1": "MPRESS",
    ".mpress2": "MPRESS", ".nsp0": "NsPack", ".nsp1": "NsPack", ".nsp2": "NsPack",
    "pec1": "PECompact", "pec2": "PECompact", "pecompact": "PECompact", ".enigma1": "Enigma",
    ".enigma2": "Enigma", ".packed": "generic packer", ".perplex": "Perplex", ".yp": "Y0da",
    "mew": "MEW", ".spack": "Simple Pack", ".svkp": "SVKP", "fsg!": "FSG",
}
ORDINAL_TABLE_DLLS = ("ws2_32.dll", "wsock32.dll", "oleaut32.dll")
# G2: names of functions imported by number, from the format pack "ordinal-names" (lab/make_ordinal_pack.py).
ORDINAL_PACK = Path(__file__).resolve().parents[3] / "packs" / "format_packs" / "ordinal-names" / "ordinals.json"


@functools.lru_cache(maxsize=1)
def _ordinal_tables() -> dict:
    """{dll (lower case): {number: name}}; empty when the pack is missing or damaged (numbers then stay numbers)."""
    try:
        doc = json.loads(ORDINAL_PACK.read_text(encoding="utf-8"))
        return {dll.lower(): {int(n): str(name) for n, name in table.items()}
                for dll, table in doc["tables"].items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


def _name_ordinals(res: dict):
    tables = _ordinal_tables()
    for entry in res.get("imports", []) + res.get("delay_imports", []):
        table = tables.get(entry["dll"].lower(), {})
        for f in entry["functions"]:
            if f.get("name") is None and f.get("ordinal") in table:
                f["name"], f["name_from"] = table[f["ordinal"]], "ordinal table"

_OPT32 = "<HBB" + "I" * 9 + "H" * 6 + "I" * 4 + "HH" + "I" * 6
_OPT64 = "<HBB" + "I" * 5 + "Q" + "II" + "H" * 6 + "I" * 4 + "HH" + "Q" * 4 + "II"
_OPT32_NAMES = (
    "magic", "major_linker", "minor_linker", "size_of_code", "size_of_init_data",
    "size_of_uninit_data", "entry_point", "base_of_code", "base_of_data", "image_base",
    "section_alignment", "file_alignment", "major_os", "minor_os", "major_image",
    "minor_image", "major_subsystem", "minor_subsystem", "win32_version", "size_of_image",
    "size_of_headers", "checksum", "subsystem", "dll_characteristics", "stack_reserve",
    "stack_commit", "heap_reserve", "heap_commit", "loader_flags", "number_of_rva_and_sizes",
)
_OPT64_NAMES = tuple(n for n in _OPT32_NAMES if n != "base_of_data")


class ParseError(Exception):
    """The bytes do not form the structure we expected."""


class TimeLimit(ParseError):
    """The per-file time limit was reached."""


def _flags(value: int, table: dict) -> list:
    return [name for bit, name in table.items() if value & bit]


def _utc(ts: int):
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


class _Reader:
    """Bounds-checked reading. Every read either succeeds or raises ParseError."""

    def __init__(self, data: bytes, deadline: float):
        self.data = data
        self.deadline = deadline
        self.sections = []      # (va, span, raw, raw_size), sorted by va
        self.first_va = None
        self.counted = ByteCounts(data)

    def entropy(self, offset: int, size: int):
        """Counting bytes takes time that only depends on the file size: it is not taken from the parser's limit (G9)."""
        start = time.monotonic()
        try:
            return self.counted.entropy(offset, size)
        finally:
            self.deadline += time.monotonic() - start

    def unpack(self, fmt: str, off: int):
        size = struct.calcsize(fmt)
        if off is None or off < 0 or off + size > len(self.data):
            raise ParseError(f"needs {size} bytes at offset {off if off is None else hex(off)}, "
                             f"file is {len(self.data)} bytes")
        return struct.unpack_from(fmt, self.data, off)

    def cstring(self, off, limit: int = MAX_NAME) -> str:
        if off is None or off < 0 or off >= len(self.data):
            raise ParseError("text pointer outside the file")
        end = self.data.find(b"\x00", off, off + limit)
        if end == -1:
            end = min(off + limit, len(self.data))
        return self.data[off:end].decode("utf-8", errors="replace")

    def tick(self):
        if time.monotonic() > self.deadline:
            raise TimeLimit("time limit reached")

    def rva_to_off(self, rva):
        """Turn an in-memory address (RVA) into a file offset, or None if it is not in the file."""
        if rva is None or rva < 0:
            return None
        for va, span, raw, raw_size in self.sections:
            if va <= rva < va + span:
                delta = rva - va
                if delta >= raw_size:
                    return None  # memory that is zero-filled at load time, not stored in the file
                off = raw + delta
                return off if off < len(self.data) else None
        if self.first_va is None or rva < self.first_va:
            return rva if rva < len(self.data) else None  # inside the headers
        return None


# --- headers ------------------------------------------------------------------

def _parse_headers(r: _Reader, res: dict):
    d = r.data
    if len(d) < 64:
        raise ParseError("file too small for a DOS header (needs 64 bytes)")
    if d[:2] != b"MZ":
        raise ParseError("no MZ signature: not a PE file")
    (e_lfanew,) = r.unpack("<I", 0x3C)
    res["dos"] = {"e_lfanew": e_lfanew}
    if e_lfanew + 4 > len(d):
        raise ParseError(f"e_lfanew ({e_lfanew:#x}) points past the end of the file")
    if d[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ParseError("no PE signature at e_lfanew (maybe a plain DOS program)")

    coff_off = e_lfanew + 4
    machine, nsec, ts, _symptr, _nsym, opt_size, chars = r.unpack("<HHIIIHH", coff_off)
    res["coff"] = {
        "machine": machine,
        "machine_name": MACHINES.get(machine, f"unknown ({machine:#x})"),
        "number_of_sections": nsec,
        "timestamp": ts,
        "timestamp_utc": _utc(ts),
        "size_of_optional_header": opt_size,
        "characteristics": chars,
        "flags": _flags(chars, COFF_FLAGS),
    }
    res["is_dll"] = bool(chars & 0x2000)

    opt_off = coff_off + 20
    (magic,) = r.unpack("<H", opt_off)
    if magic == 0x10B:
        fmt, names, kind, bits = _OPT32, _OPT32_NAMES, "PE32", 32
    elif magic == 0x20B:
        fmt, names, kind, bits = _OPT64, _OPT64_NAMES, "PE32+", 64
    else:
        raise ParseError(f"unknown optional header magic {magic:#x} (expected 0x10b or 0x20b)")
    fixed = struct.calcsize(fmt)
    if opt_size < fixed:
        res["warnings"].append(f"SizeOfOptionalHeader ({opt_size}) is smaller than a normal {kind} header ({fixed})")
    opt = dict(zip(names, r.unpack(fmt, opt_off)))
    opt["type"] = kind
    opt["subsystem_name"] = SUBSYSTEMS.get(opt["subsystem"], f"unknown ({opt['subsystem']})")
    opt["dll_flags"] = _flags(opt["dll_characteristics"], DLL_FLAGS)
    res["optional"] = opt
    res["bits"] = bits

    dc = opt["dll_characteristics"]
    res["security"] = {
        "aslr": bool(dc & 0x0040),
        "high_entropy_va": bool(dc & 0x0020),
        "dep": bool(dc & 0x0100),
        "cfg": bool(dc & 0x4000),
        "no_seh": bool(dc & 0x0400),
        "force_integrity": bool(dc & 0x0080),
        "appcontainer": bool(dc & 0x1000),
    }

    count = opt["number_of_rva_and_sizes"]
    if count > 16:
        res["warnings"].append(f"NumberOfRvaAndSizes is {count}; only the 16 defined directories were read")
    dirs = []
    dd_off = opt_off + fixed
    for i in range(min(count, 16)):
        try:
            rva, size = r.unpack("<II", dd_off + 8 * i)
        except ParseError:
            res["warnings"].append(f"data directory table cut short after {i} entries")
            break
        dirs.append({"index": i, "name": DIRECTORIES[i], "rva": rva, "size": size})
    res["data_directories"] = dirs
    res["is_dotnet"] = _dir(res, 14)[1] > 0
    res["_section_table"] = opt_off + opt_size


def _dir(res: dict, index: int):
    for d in res.get("data_directories", []):
        if d["index"] == index:
            return d["rva"], d["size"]
    return 0, 0


# --- sections -------------------------------------------------------------------

def _adjust_raw(value: int, file_alignment: int) -> int:
    # Windows rounds raw pointers down to 512 bytes when FileAlignment >= 512 (pefile does the same).
    if file_alignment < 0x200:
        return value
    return (value // 0x200) * 0x200


def _adjust_va(value: int, section_alignment: int, file_alignment: int) -> int:
    if section_alignment < 0x1000:
        section_alignment = file_alignment
    if section_alignment and value % section_alignment:
        return section_alignment * (value // section_alignment)
    return value


def _parse_sections(r: _Reader, res: dict):
    opt = res["optional"]
    nsec = res["coff"]["number_of_sections"]
    # G17: False until every declared section was read. A time-out, an error, a table cut short by the end
    # of the file or the MAX_SECTIONS cap all leave it False; checks that need the whole table are skipped.
    res["section_table_complete"] = False
    complete = True
    if nsec > MAX_SECTIONS:
        res["warnings"].append(f"{nsec} sections declared; only the first {MAX_SECTIONS} were read")
        complete = False
    table = res.pop("_section_table")
    sections, spans = [], []
    res["sections"] = sections  # sections read before a time-out are real and are kept
    for i in range(min(nsec, MAX_SECTIONS)):
        r.tick()
        try:
            raw_name, vsize, va, rsize, rptr, _r1, _r2, _n1, _n2, chars = r.unpack("<8sIIIIIIHHI", table + 40 * i)
        except ParseError:
            res["warnings"].append(f"section table cut short: read {i} of {nsec} sections")
            complete = False
            break
        name = raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        raw_adj = _adjust_raw(rptr, opt["file_alignment"])
        va_adj = _adjust_va(va, opt["section_alignment"], opt["file_alignment"])
        avail = max(0, min(rsize, len(r.data) - raw_adj))
        sec = {
            "name": name,
            "virtual_address": va,
            "virtual_size": vsize,
            "raw_offset": rptr,
            "raw_size": rsize,
            "characteristics": chars,
            "readable": bool(chars & SEC_READ),
            "writable": bool(chars & SEC_WRITE),
            "executable": bool(chars & SEC_EXEC),
            "contains_code": bool(chars & SEC_CODE),
            "uninitialized": bool(chars & SEC_UDATA),
            "truncated": rsize > 0 and raw_adj + rsize > len(r.data),
            "entropy": r.entropy(raw_adj, avail) if avail else None,
        }
        sections.append(sec)
        spans.append([va_adj, max(vsize, rsize), raw_adj, avail])
    res["section_table_complete"] = complete

    # Clamp each span so it does not swallow the next section, then index for RVA lookups.
    spans.sort(key=lambda s: s[0])
    for a, b in zip(spans, spans[1:]):
        if b[0] > a[0]:
            a[1] = min(a[1], b[0] - a[0])
    r.sections = [tuple(s) for s in spans]
    r.first_va = spans[0][0] if spans else None


# --- imports ----------------------------------------------------------------------

def _read_thunks(r: _Reader, res: dict, rva: int, budget: list) -> list:
    bits = res["bits"]
    fmt, size, ord_flag = ("<I", 4, 0x80000000) if bits == 32 else ("<Q", 8, 1 << 63)
    off = r.rva_to_off(rva)
    if off is None:
        raise ParseError(f"import name table RVA {rva:#x} is not inside the file")
    funcs = []
    for j in range(MAX_FUNCS_PER_DLL):
        r.tick()
        if budget[0] <= 0:
            res["warnings"].append(f"import list capped at {MAX_IMPORTS_TOTAL} functions")
            break
        (val,) = r.unpack(fmt, off + j * size)
        if val == 0:
            break
        budget[0] -= 1
        if val & ord_flag:
            funcs.append({"name": None, "ordinal": val & 0xFFFF, "hint": None})
            continue
        hn = r.rva_to_off(val & 0x7FFFFFFF)
        if hn is None:
            funcs.append({"name": None, "ordinal": None, "hint": None, "error": "name pointer outside file"})
            continue
        (hint,) = r.unpack("<H", hn)
        funcs.append({"name": r.cstring(hn + 2), "ordinal": None, "hint": hint})
    else:
        res["warnings"].append(f"one import list was capped at {MAX_FUNCS_PER_DLL} functions")
    return funcs


def _parse_imports(r: _Reader, res: dict):
    res["imports"] = []
    rva, _size = _dir(res, 1)
    if not rva:
        return
    off = r.rva_to_off(rva)
    if off is None:
        raise ParseError("import directory RVA is not inside the file")
    budget = [MAX_IMPORTS_TOTAL]
    for i in range(MAX_DLLS):
        r.tick()
        try:
            oft, _ts, _fwd, name_rva, ft = r.unpack("<IIIII", off + 20 * i)
        except ParseError as exc:
            res["warnings"].append(f"import descriptor {i} could not be read: {exc}")
            break
        if not (oft or name_rva or ft):
            break
        try:
            dll = r.cstring(r.rva_to_off(name_rva))
        except ParseError:
            dll = "<unreadable name>"
        start = oft if oft and r.rva_to_off(oft) is not None else ft
        try:
            funcs = _read_thunks(r, res, start, budget)
        except TimeLimit:
            raise
        except ParseError as exc:
            res["warnings"].append(f"imports of {dll} could not be fully read: {exc}")
            funcs = []
        res["imports"].append({"dll": dll, "functions": funcs, "slots_rva": ft})
    else:
        res["warnings"].append(f"import descriptors capped at {MAX_DLLS}")


def _parse_delay_imports(r: _Reader, res: dict):
    res["delay_imports"] = []
    rva, _size = _dir(res, 13)
    if not rva:
        return
    off = r.rva_to_off(rva)
    if off is None:
        raise ParseError("delay import directory RVA is not inside the file")
    base = res["optional"]["image_base"]
    budget = [MAX_IMPORTS_TOTAL]
    for i in range(MAX_DLLS):
        r.tick()
        try:
            attrs, name_rva, _h, iat, int_rva, _b, _u, _ts = r.unpack("<IIIIIIII", off + 32 * i)
        except ParseError as exc:
            res["warnings"].append(f"delay import descriptor {i} could not be read: {exc}")
            break
        if not (name_rva or int_rva):
            break
        if not attrs & 1:  # very old format stores addresses, not RVAs
            name_rva = name_rva - base if name_rva >= base else name_rva
            int_rva = int_rva - base if int_rva >= base else int_rva
            iat = iat - base if iat >= base else iat
        try:
            dll = r.cstring(r.rva_to_off(name_rva))
        except ParseError:
            dll = "<unreadable name>"
        try:
            funcs = _read_thunks(r, res, int_rva, budget)
        except TimeLimit:
            raise
        except ParseError as exc:
            res["warnings"].append(f"delay imports of {dll} could not be fully read: {exc}")
            funcs = []
        res["delay_imports"].append({"dll": dll, "functions": funcs, "slots_rva": iat})


def imphash(imports: list):
    """Import hash, computed the same way as pefile's get_imphash (our own code).

    Returns (hash or None, note). Ordinal imports from ws2_32, wsock32 and
    oleaut32 are named from our format pack "ordinal-names" (G2); a number that
    is not in it stays "ordN", so the note says when our value may differ.
    """
    parts, differs = [], False
    for entry in imports:
        lib = entry["dll"].lower()
        pieces = lib.rsplit(".", 1)
        if len(pieces) > 1 and pieces[1] in ("ocx", "sys", "dll"):
            lib = pieces[0]
        for f in entry["functions"]:
            if f.get("name"):
                fname = f["name"]   # a name from the ordinal table is the name pefile's own table gives
            elif f.get("ordinal") is not None:
                fname = f"ord{f['ordinal']}"
                if entry["dll"].lower() in ORDINAL_TABLE_DLLS:
                    differs = True
            else:
                continue
            parts.append(f"{lib}.{fname.lower()}")
    if not parts:
        return None, "no imports, so no import hash"
    digest = hashlib.md5(",".join(parts).encode("utf-8"), usedforsecurity=False).hexdigest()
    note = ("may differ from pefile: an ordinal import from ws2_32/wsock32/oleaut32 is not "
            "in our ordinal table") if differs else "computed like pefile get_imphash"
    return digest, note


# --- exports ------------------------------------------------------------------------

def _parse_exports(r: _Reader, res: dict):
    res["exports"] = None
    rva, size = _dir(res, 0)
    if not rva:
        return
    off = r.rva_to_off(rva)
    if off is None:
        raise ParseError("export directory RVA is not inside the file")
    (_c, ts, _maj, _min, name_rva, base, nfuncs, nnames,
     funcs_rva, names_rva, ords_rva) = r.unpack("<IIHHIIIIIII", off)
    try:
        dll_name = r.cstring(r.rva_to_off(name_rva))
    except ParseError:
        dll_name = None
    out = {"dll_name": dll_name, "timestamp": ts, "ordinal_base": base,
           "declared_functions": nfuncs, "declared_names": nnames, "functions": []}
    res["exports"] = out
    if nfuncs > MAX_EXPORTS or nnames > MAX_EXPORTS:
        res["warnings"].append(f"export table declares {nfuncs} functions; capped at {MAX_EXPORTS}")

    names = {}
    names_off, ords_off = r.rva_to_off(names_rva), r.rva_to_off(ords_rva)
    if nnames and (names_off is None or ords_off is None):
        res["warnings"].append("export name table is not inside the file")
    elif nnames:
        for i in range(min(nnames, MAX_EXPORTS)):
            r.tick()
            try:
                (name_ptr,) = r.unpack("<I", names_off + 4 * i)
                (idx,) = r.unpack("<H", ords_off + 2 * i)
                names[idx] = r.cstring(r.rva_to_off(name_ptr))
            except ParseError as exc:
                res["warnings"].append(f"export names cut short at {i}: {exc}")
                break

    funcs_off = r.rva_to_off(funcs_rva)
    if nfuncs and funcs_off is None:
        res["warnings"].append("export address table is not inside the file")
        return
    for i in range(min(nfuncs, MAX_EXPORTS)):
        r.tick()
        try:
            (frva,) = r.unpack("<I", funcs_off + 4 * i)
        except ParseError as exc:
            res["warnings"].append(f"export addresses cut short at {i}: {exc}")
            break
        if frva == 0:
            continue
        forwarder = None
        if rva <= frva < rva + size:  # address inside the export table = "use another DLL's function"
            try:
                forwarder = r.cstring(r.rva_to_off(frva))
            except ParseError:
                forwarder = "<unreadable>"
        out["functions"].append({"ordinal": base + i, "name": names.get(i), "rva": frva,
                                 "forwarder": forwarder})


# --- resources ----------------------------------------------------------------------

class _Cap(Exception):
    pass


def _res_name(r: _Reader, rva: int) -> str:
    off = r.rva_to_off(rva)
    (length,) = r.unpack("<H", off)
    length = min(length, 256)
    raw = r.data[off + 2: off + 2 + 2 * length]
    return raw.decode("utf-16-le", errors="replace")


def _parse_resources(r: _Reader, res: dict):
    res["resources"] = []
    base, _size = _dir(res, 2)
    if not base:
        return
    if r.rva_to_off(base) is None:
        raise ParseError("resource directory RVA is not inside the file")
    out, seen = res["resources"], set()

    def walk(rel: int, level: int, path: list):
        if rel in seen:
            res["warnings"].append("resource directory loop detected and skipped")
            return
        seen.add(rel)
        *_, nnamed, nids = r.unpack("<IIHHHH", r.rva_to_off(base + rel))
        dir_off = r.rva_to_off(base + rel)
        for k in range(nnamed + nids):
            r.tick()
            if len(out) >= MAX_RESOURCES:
                raise _Cap
            name_field, data_field = r.unpack("<II", dir_off + 16 + 8 * k)
            if name_field & 0x80000000:
                key = _res_name(r, base + (name_field & 0x7FFFFFFF))
            else:
                key = name_field & 0xFFFF
            if data_field & 0x80000000:
                if level >= 2:
                    res["warnings"].append("resource tree deeper than 3 levels; extra levels skipped")
                    continue
                walk(data_field & 0x7FFFFFFF, level + 1, path + [key])
                continue
            full = path + [key]
            drva, dsize, _cp, _res = r.unpack("<IIII", r.rva_to_off(base + data_field))
            doff = r.rva_to_off(drva)
            rtype = full[0]
            out.append({
                "type": RESOURCE_TYPES.get(rtype, rtype) if isinstance(rtype, int) else rtype,
                "name": full[1] if len(full) > 1 else None,
                "lang": full[2] if len(full) > 2 else None,
                "rva": drva,
                "size": dsize,
                "offset": doff,
                "entropy": r.entropy(doff, dsize) if doff is not None else None,
            })

    try:
        walk(0, 0, [])
    except _Cap:
        res["warnings"].append(f"resource list capped at {MAX_RESOURCES} entries")


# --- .NET (CLR) header ------------------------------------------------------------------

CLR_HEADER_SIZE = 0x48   # the CLR header (IMAGE_COR20_HEADER) is 72 bytes; its first field repeats that size


def _clr_unknown(res: dict) -> dict:
    return {"present": _dir(res, 14)[1] > 0, "valid": False, "runtime": None,
            "problem": "the CLR header was not read completely"}


def _parse_clr(r: _Reader, res: dict):
    """G6 6d-2 (Q3 safeguard): is the .NET directory a real CLR header, not just a filled-in directory entry?

    Valid = the header is inside the file, its size field is 72, the runtime major version is 2 (every
    .NET version since 2.0 writes 2.x), and its metadata is inside the file and starts with "BSJB".
    Checked on 8,632 real .NET files in System32 and Program Files (all valid, 2026-12-11).
    Used by entry_point_zero (Q3), tiny_import_table (G21) and the capability fact is_dotnet (G21, 6e-1).
    res["is_dotnet"] (directory present) is kept as it was: the summary, the pefile oracle check and the
    capability fact has_clr_directory use it.
    """
    rva, size = _dir(res, 14)
    clr = {"present": size > 0, "valid": False, "runtime": None, "problem": None}
    res["clr"] = clr
    if not size:
        return
    if size < CLR_HEADER_SIZE:
        clr["problem"] = f"the CLR directory is {size} bytes, smaller than a CLR header (72)"
        return
    off = r.rva_to_off(rva)
    if off is None or off + CLR_HEADER_SIZE > len(r.data):
        clr["problem"] = "the CLR header is not inside the file"
        return
    cb, major, minor, md_rva, md_size = r.unpack("<IHHII", off)
    if cb != CLR_HEADER_SIZE:
        clr["problem"] = f"the CLR header's size field is {cb}, not 72"
        return
    if major != 2:
        clr["problem"] = f"the CLR header gives runtime version {major}.{minor}, not 2.x"
        return
    clr["runtime"] = f"{major}.{minor}"
    md_off = r.rva_to_off(md_rva) if md_size else None
    if md_off is None or md_off + md_size > len(r.data):
        clr["problem"] = "the .NET metadata is not inside the file"
        return
    if r.data[md_off:md_off + 4] != b"BSJB":
        clr["problem"] = "the .NET metadata does not start with its 'BSJB' signature"
        return
    clr["valid"] = True
    res_rva, res_size = r.unpack("<II", off + 24)                         # embedded resources (G20)
    res_off = r.rva_to_off(res_rva) if res_size else None
    if res_off is not None and res_off + res_size <= len(r.data):
        clr["resources"] = {"offset": res_off, "size": res_size}
        for s in res.get("sections", []):
            start, stop = _adjust_raw(s["raw_offset"], res["optional"]["file_alignment"]), s["raw_offset"] + s["raw_size"]
            if start <= res_off and res_off + res_size <= stop:
                s["entropy_without_resources"] = round(shannon(r.data[start:res_off] + r.data[res_off + res_size:stop]), 4)


# --- certificate, debug, overlay ------------------------------------------------------

OID_SIGNED_DATA = bytes.fromhex("06092a864886f70d010702")   # 1.2.840.113549.1.7.2, PKCS#7 signedData
LARGE_SIGNATURE = 1 << 20   # 1 MiB. Real signatures: median 10 KB, 99.9 % under 0.8 MB, a few Intel drivers
                            # and MRT.exe up to 3.9 MB (System32 + Program Files survey, 2026-12-11)


def _der_size(head: bytes):
    """Total size of the DER SEQUENCE starting at head[0], or None if head does not start one."""
    if len(head) < 2 or head[0] != 0x30:
        return None
    n = head[1]
    if n < 0x80:
        return 2 + n
    k = n & 0x7F
    if k == 0 or k > 4 or len(head) < 2 + k:
        return None
    return 2 + k + int.from_bytes(head[2:2 + k], "big")


def _signature_problem(data: bytes, off: int, size: int):
    """G6 6d-2 (Q5 safeguard): None if the certificate table is a valid signature STRUCTURE, else why not.

    Structure only, like the real files: one or more WIN_CERTIFICATE entries (revision 1.0 or 2.0, type
    PKCS#7 signed data), each holding one complete DER structure with the signedData OID, followed by at
    most 7 zero bytes of padding (entries are 8-byte aligned). Checked on 14,270 real signed files in
    System32 and Program Files: all valid, padding always 0 to 7 zero bytes. Nothing is verified
    cryptographically; this only decides whether the bytes can be left out of the overlay measurement.
    """
    end, pos = off + size, off
    while pos < end:
        if end - pos < 8:
            return "a certificate entry header is cut short"
        length, revision, ctype = struct.unpack_from("<IHH", data, pos)
        if length < 8 or pos + length > end:
            return f"a certificate entry claims {length} bytes, which does not fit the table"
        if revision not in (0x100, 0x200):
            return f"unknown certificate revision {revision:#x}"
        if ctype != 2:
            return f"certificate type {ctype} is not a PKCS#7 signature"
        body, body_size = pos + 8, length - 8
        der = _der_size(data[body:body + 8])
        if der is None or der > body_size:
            return "the certificate entry does not hold one complete DER structure"
        if OID_SIGNED_DATA not in data[body:body + 40]:
            return "the certificate entry is not PKCS#7 signedData"
        slack = body_size - der
        if slack > 7:
            return (f"{slack} bytes after the signature inside its table entry "
                    "(at most 7 bytes of padding are normal)")
        if data[body + der:body + body_size].strip(b"\x00"):
            return "the padding after the signature is not zero bytes"
        pos += (length + 7) & ~7
    return None


def _parse_certificate(r: _Reader, res: dict):
    off, size = _dir(res, 4)  # this directory holds a FILE OFFSET, not an RVA
    cert = {"present": bool(size), "verified": False,
            "note": "signature presence only; the signature was not verified"}
    res["certificate"] = cert
    if not size:
        cert["note"] = ("no embedded signature; system files are often signed through a "
                        "catalog instead, so this does not mean unsigned")
        return
    cert.update({"offset": off, "size": size, "in_file": off > 0 and off + size <= len(r.data),
                 "structure_valid": False, "structure_problem": "the certificate table is not inside the file"})
    if cert["in_file"] and size >= 8:
        _len, revision, ctype = r.unpack("<IHH", off)
        cert["revision"] = revision
        cert["type"] = CERT_TYPES.get(ctype, f"unknown ({ctype})")
    if cert["in_file"]:
        cert["structure_problem"] = _signature_problem(r.data, off, size)
        cert["structure_valid"] = cert["structure_problem"] is None


def _parse_debug(r: _Reader, res: dict):
    info = {"entries": [], "pdb_path": None, "reproducible": False}
    res["debug"] = info
    rva, size = _dir(res, 6)
    if not rva or not size:
        return
    off = r.rva_to_off(rva)
    if off is None:
        raise ParseError("debug directory RVA is not inside the file")
    for i in range(min(size // 28, MAX_DEBUG)):
        r.tick()
        _c, _ts, _maj, _min, dtype, dsize, _addr, ptr = r.unpack("<IIHHIIII", off + 28 * i)
        info["entries"].append(DEBUG_TYPES.get(dtype, f"type {dtype}"))
        if dtype == 16:
            info["reproducible"] = True
        if dtype == 2 and ptr and r.data[ptr:ptr + 4] == b"RSDS":
            try:
                info["pdb_path"] = r.cstring(ptr + 24)
            except ParseError:
                pass


def _parse_overlay(r: _Reader, res: dict):
    """Data after the end of the program image, found the same way as pefile."""
    n = len(r.data)
    largest = 0

    def consider(off, size):
        nonlocal largest
        if off is not None and off + size <= n:
            largest = max(largest, off + size)

    opt_off = res["dos"]["e_lfanew"] + 24
    consider(opt_off, res["coff"]["size_of_optional_header"])
    for s in res.get("sections", []):
        consider(s["raw_offset"], s["raw_size"])
    for d in res.get("data_directories", []):
        if d["index"] == 4:  # the certificate is counted as overlay, like pefile
            continue
        consider(r.rva_to_off(d["rva"]), d["size"])
    res["overlay"] = None
    if n > largest:
        cert = res.get("certificate") or {}
        cert_inside = bool(cert.get("in_file") and cert["offset"] >= largest)
        # G6 6d-2 (Q5, gap G19): the signature is left out only if its table is a valid signature structure.
        # Bytes after the table, and every byte of a fake or oversized table, are counted and measured.
        excluded = cert_inside and bool(cert.get("structure_valid"))
        if excluded:
            c_start, c_end = cert["offset"], cert["offset"] + cert["size"]
            counts = r.counted.counts(largest, c_start) + r.counted.counts(c_end, n)
            whole = counts + r.counted.counts(c_start, c_end)
            without = counts_entropy(counts)
            entropy = counts_entropy(whole)
        else:
            entropy = r.entropy(largest, n - largest)
            without = entropy
        extra = n - largest - (cert["size"] if excluded else 0)
        res["overlay"] = {
            "offset": largest,
            "size": n - largest,
            "contains_certificate": cert_inside,
            "certificate_excluded": excluded,
            "size_without_certificate": max(extra, 0),
            "entropy": entropy,                                   # the whole overlay, signature included
            "entropy_without_certificate": without if extra > 0 else None,
        }


# --- anomalies ------------------------------------------------------------------------

def _anomaly(res, aid, severity, text):
    res["anomalies"].append({"id": aid, "severity": severity, "text": text})


SECTION_TABLE = "section table"


def _not_evaluated(res, check: str, what: str):
    """G17: record a skipped check. It goes to warnings (shown under 'Not checked'), never to anomalies."""
    res["warnings"].append(f"{check} not evaluated because the {what} was not read completely")


def _find_anomalies(res: dict):
    coff, opt = res["coff"], res["optional"]
    sections = res.get("sections", [])
    now = time.time()

    ts = coff["timestamp"]
    repro = res.get("debug", {}).get("reproducible")
    if repro:
        res["timestamp_note"] = ("reproducible build: the timestamp field holds a hash, not a date, "
                                 "so it is not used as evidence")
    elif ts == 0:
        _anomaly(res, "timestamp_zero", "low", "Compile timestamp is zero (removed or never set).")
    elif "debug directory" in res.get("incomplete_steps", {}):
        # G17: a reproducible build stores a hash here, and only the debug directory says which it is.
        _not_evaluated(res, "compile timestamp check", "debug directory")
    elif ts > now + 86400:
        # rx-26, Q4 decided by the owner (2026-12-22): without a REPRO entry it is a low sign, two causes are named
        _anomaly(res, "timestamp_future", "low",
                 f"Compile timestamp is in the future ({coff['timestamp_utc']}): it may have been changed, or the PC clock was wrong "
                 "when the program was built.")
    elif ts < 694224000:  # before 1992
        _anomaly(res, "timestamp_old", "low",
                 f"Compile timestamp is very old ({coff['timestamp_utc']}); some compilers (e.g. old "
                 "Delphi) write fixed dates, others are faked.")

    if coff["number_of_sections"] == 0:
        _anomaly(res, "no_sections", "medium", "The file declares no sections.")
    elif coff["number_of_sections"] > 96:
        _anomaly(res, "many_sections", "low", f"{coff['number_of_sections']} sections (unusual, above 96).")

    for s in sections:
        nm = s["name"]
        packer = PACKER_SECTIONS.get(nm.lower())
        if packer:
            _anomaly(res, "packer_section_name", "medium",
                     f"Section '{nm}' is a name used by the {packer} packer.")
        elif nm.lower() not in KNOWN_SECTIONS and not nm.lower().startswith(KNOWN_SECTION_PREFIXES):
            _anomaly(res, "odd_section_name", "low",
                     f"Section name '{nm}' is not one a normal compiler produces.")
        if s["writable"] and s["executable"]:
            _anomaly(res, "writable_executable_section", "medium",
                     f"Section '{nm}' is both writable and executable (common in packed or "
                     "self-modifying code).")
        if s["raw_size"] == 0 and s["virtual_size"] > 0 and (s["executable"] or not s["uninitialized"]):
            _anomaly(res, "raw_size_zero", "medium" if s["executable"] else "low",
                     f"Section '{nm}' has no data in the file but {s['virtual_size']} bytes in memory "
                     "(filled at run time, typical of unpacking stubs).")
        if s["truncated"]:
            _anomaly(res, "section_truncated", "medium",
                     f"Section '{nm}' runs past the end of the file (file may be cut short).")
        e = s["entropy"]
        if e is not None and e >= HIGH and s["raw_size"] >= 512:
            sev = "low" if nm.lower() == ".rsrc" else "medium"
            rest = s.get("entropy_without_resources")
            if rest is not None and rest < HIGH:                          # G20: compressed resources, not the code
                _anomaly(res, "high_entropy_section", "low",
                         f"Section '{nm}' has high entropy ({e:.2f}/8) because of the embedded .NET resources "
                         f"({res['clr']['resources']['size']} bytes; {rest:.2f}/8 without them). Usually pictures or tables; "
                         "another program can be hidden there too.")
                continue
            _anomaly(res, "high_entropy_section", sev,
                     f"Section '{nm}' has high entropy ({e:.2f}/8): packed, compressed or encrypted data?")

    ep = opt["entry_point"]
    clr = res.get("clr") or {}
    if ep == 0:
        if res["is_dll"]:
            pass                      # a DLL without DllMain is normal
        elif clr.get("valid"):        # G6 6d-2 (Q3): only a VALID CLR header explains entry point 0
            res["entry_point_note"] = (f".NET program (valid CLR header, runtime {clr['runtime']}): Windows "
                                       "starts the .NET runtime itself, so entry point 0 is normal")
        else:
            _anomaly(res, "entry_point_zero", "medium", "Program entry point is zero.")
            if clr.get("present"):
                res["warnings"].append(f"entry point 0 kept as a note: the file has a .NET directory, but "
                                       f"{clr.get('problem') or 'its CLR header is not valid'}")
    elif not res.get("section_table_complete"):
        # G17: the entry point may lie in a section that was never read. Do not guess.
        _not_evaluated(res, "entry point location", SECTION_TABLE)
    else:
        holder = None
        for s in sections:
            if s["virtual_address"] <= ep < s["virtual_address"] + max(s["virtual_size"], s["raw_size"]):
                holder = s
                break
        if holder is None:
            _anomaly(res, "entry_outside_sections", "medium",
                     f"Entry point {ep:#x} is outside every section.")
        elif not (holder["executable"] or holder["contains_code"]):
            _anomaly(res, "entry_outside_code", "medium",
                     f"Entry point {ep:#x} is in section '{holder['name']}', which is not marked as code.")

    named = sum(len(d["functions"]) for d in res.get("imports", []))
    if "imports" in res.get("incomplete_steps", {}):
        _not_evaluated(res, "tiny import table check", "import list")
    elif not clr.get("valid") and not res["is_dll"] and named < 5:
        # G21 (owner decision 2026-12-12): like Q3, only a VALID CLR header explains a tiny import table.
        _anomaly(res, "tiny_import_table", "medium",
                 f"Only {named} imported functions: packed programs often import very little and "
                 "load the rest at run time.")
        if clr.get("present"):
            res["warnings"].append(f"tiny import table note kept: the file has a .NET directory, but "
                                   f"{clr.get('problem') or 'its CLR header is not valid'}")

    cert = res.get("certificate") or {}
    if cert.get("present") and not cert.get("in_file"):
        _anomaly(res, "certificate_outside_file", "medium",
                 "The signature directory points outside the file.")
    if cert.get("structure_valid") and cert["size"] > LARGE_SIGNATURE:
        _anomaly(res, "certificate_large", "low",
                 f"The embedded signature is unusually large ({cert['size']:,} bytes; most are under 60 KB). "
                 "A signature can carry extra data; some real ones are this large (a few Intel drivers, MRT.exe).")
    ov = res.get("overlay")
    if ov and ov["size_without_certificate"] > 0:
        # G6 6d-2 (Q5): measured without a valid signature (G19), with every byte of an invalid one
        sev = "medium" if (ov.get("entropy_without_certificate") or 0) >= HIGH else "low"
        text = (f"{ov['size_without_certificate']} bytes of extra data after the program image "
                "(installers do this; so do droppers).")
        if ov["contains_certificate"] and not ov["certificate_excluded"]:
            text += (f" The signature table is not a valid signature ({cert.get('structure_problem')}), "
                     f"so its {cert['size']} bytes are counted and measured as extra data.")
        _anomaly(res, "overlay", sev, text)


# --- public API -------------------------------------------------------------------------

# What each step needs (G17):
#   None     - nothing beyond the headers (the certificate directory holds a file offset, not an RVA);
#   "map"    - the section step finished, so in-memory addresses (RVAs) can be turned into file offsets;
#   "table"  - every declared section was read (the overlay is "what lies after the last section").
_STEPS = (
    ("sections", _parse_sections, None),
    ("imports", _parse_imports, "map"),
    ("delay imports", _parse_delay_imports, "map"),
    ("exports", _parse_exports, "map"),
    ("resources", _parse_resources, "map"),
    ("clr header", _parse_clr, "map"),
    ("certificate", _parse_certificate, None),
    ("debug directory", _parse_debug, "map"),
    ("overlay", _parse_overlay, "table"),
)
_DATA_ERRORS = (ParseError, struct.error, ValueError, IndexError, OverflowError, TypeError)


def is_pe(data: bytes) -> bool:
    if len(data) < 64 or data[:2] != b"MZ":
        return False
    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    return data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00"


def parse(data: bytes, time_limit: float = TIME_LIMIT) -> dict:
    """Parse PE bytes. Never raises for bad data.

    Result keys always present: format, ok, error, warnings, anomalies, file_size.
    ok=False means the headers could not be read ("could not parse: ...").
    ok=True with warnings means some parts were damaged and skipped.
    """
    res = {"format": "pe", "ok": False, "error": None, "warnings": [], "anomalies": [],
           "file_size": len(data)}
    r = _Reader(data, time.monotonic() + time_limit)
    try:
        _parse_headers(r, res)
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
    res["section_table_complete"] = False
    for label, step, needs in _STEPS:
        if (needs == "map" and "sections" in incomplete) or (needs == "table" and not res["section_table_complete"]):
            incomplete[label] = "skipped"
            _not_evaluated(res, label, SECTION_TABLE)
            continue
        try:
            step(r, res)
        except TimeLimit:
            incomplete[label] = "time limit"
            res["warnings"].append(f"could not parse {label}: time limit of {time_limit}s reached")
        except _DATA_ERRORS as exc:
            incomplete[label] = "error"
            res["warnings"].append(f"could not parse {label}: {exc}")
        except Exception as exc:  # see above
            incomplete[label] = "error"
            res["warnings"].append(f"could not parse {label}: internal error ({type(exc).__name__}: {exc})")
    res.pop("_section_table", None)
    res.setdefault("sections", [])
    res.setdefault("imports", [])
    res.setdefault("delay_imports", [])
    res.setdefault("overlay", None)
    if "clr header" in incomplete or "clr" not in res:
        res["clr"] = _clr_unknown(res)

    _name_ordinals(res)
    res["imphash"], res["imphash_note"] = imphash(res["imports"])
    res["entropy"] = r.entropy(0, len(data)) or 0.0
    try:
        _find_anomalies(res)
    except Exception as exc:
        res["warnings"].append(f"could not finish anomaly checks: internal error ({type(exc).__name__}: {exc})")
    return res


def parse_file(path, max_bytes: int = MAX_FILE, time_limit: float = TIME_LIMIT) -> dict:
    """Open a file read-only ('rb') and parse it. Files above max_bytes are refused, not guessed."""
    with open(path, "rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        return {"format": "pe", "ok": False, "warnings": [], "anomalies": [], "file_size": None,
                "error": f"could not parse: file is larger than the {max_bytes}-byte limit"}
    return parse(data, time_limit)
