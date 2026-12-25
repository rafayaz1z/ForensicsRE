"""Build tiny, harmless program files byte by byte for tests.

These files are never run. They only exist so the parsers can be tested
against bytes whose every field we know exactly.
"""
import struct

FA, SA, HDR = 0x200, 0x1000, 0x400  # file alignment, section alignment, header size


def _align(n, a):
    return (n + a - 1) // a * a


OID_SIGNED_DATA = bytes.fromhex("06092a864886f70d010702")   # 1.2.840.113549.1.7.2, PKCS#7 signedData


def _der_len(n):
    return bytes([n]) if n < 0x80 else b"\x82" + n.to_bytes(2, "big") if n < 0x10000 else \
        b"\x83" + n.to_bytes(3, "big")


def signature_blob(body_size=2000, padding=0, pad_byte=0, seed=1):
    """A blob SHAPED like an Authenticode signature (DER SEQUENCE holding the signedData OID).

    Not a real signature: nothing can verify it. body_size random-looking bytes stand in for the
    certificates (real signatures look random too), then `padding` bytes of pad_byte follow the
    DER structure inside the same table entry (real files: 0 to 7 zero bytes).
    """
    state, body = seed, bytearray()
    while len(body) < body_size:                      # small LCG: deterministic, high entropy
        state = (state * 6364136223846793005 + 1442695040888963407) % (1 << 64)
        body += state.to_bytes(8, "little")
    content = b"\xa0" + _der_len(body_size) + bytes(body[:body_size])
    inner = OID_SIGNED_DATA + content
    return b"\x30" + _der_len(len(inner)) + inner + bytes([pad_byte]) * padding


def _clr_blob(base, kind):
    """A .NET (CLR) header at RVA `base`: "valid" (size 0x48, runtime 2.5, metadata 'BSJB' inside the
    file) or "fake" (the directory entry exists but points at bytes that are not a CLR header)."""
    if kind == "fake":
        return b"\xab" * 0x80, 0x48
    header = struct.pack("<IHHII", 0x48, 2, 5, base + 0x48, 0x20).ljust(0x48, b"\x00")
    return header + b"BSJB" + b"\x00" * 0x1C, 0x48


def _imports_blob(base, imports, bits):
    """imports: list of (dll_name, [function name or int ordinal])."""
    tsize = 4 if bits == 32 else 8
    fmt = "<I" if bits == 32 else "<Q"
    blob = bytearray(20 * (len(imports) + 1))
    descs = []
    for dll, funcs in imports:
        ilt = len(blob)
        blob += bytes(tsize * (len(funcs) + 1))
        iat = len(blob)
        blob += bytes(tsize * (len(funcs) + 1))
        for k, f in enumerate(funcs):
            if isinstance(f, int):
                val = (1 << (bits - 1)) | f
            else:
                hn = len(blob)
                blob += struct.pack("<H", k) + f.encode() + b"\x00"
                if len(blob) % 2:
                    blob += b"\x00"
                val = base + hn
            struct.pack_into(fmt, blob, ilt + k * tsize, val)
            struct.pack_into(fmt, blob, iat + k * tsize, val)
        name = len(blob)
        blob += dll.encode() + b"\x00"
        descs.append((base + ilt, base + name, base + iat))
    for i, (ilt, name, iat) in enumerate(descs):
        struct.pack_into("<IIIII", blob, 20 * i, ilt, 0, 0, name, iat)
    return bytes(blob), len(blob)


def _exports_blob(base, dll_name, entries):
    """entries: list of (name, target) where target is an RVA (int) or a forwarder string."""
    n = len(entries)
    blob = bytearray(40)
    funcs = len(blob)
    blob += bytes(4 * n)
    names = len(blob)
    blob += bytes(4 * n)
    ords = len(blob)
    blob += bytes(2 * n)
    dll = len(blob)
    blob += dll_name.encode() + b"\x00"
    for i, (name, target) in enumerate(entries):
        so = len(blob)
        blob += name.encode() + b"\x00"
        struct.pack_into("<I", blob, names + 4 * i, base + so)
        struct.pack_into("<H", blob, ords + 2 * i, i)
        if isinstance(target, str):
            fo = len(blob)
            blob += target.encode() + b"\x00"
            target = base + fo
        struct.pack_into("<I", blob, funcs + 4 * i, target)
    struct.pack_into("<IIHHIIIIIII", blob, 0, 0, 0, 0, 0, base + dll, 1, n, n,
                     base + funcs, base + names, base + ords)
    return bytes(blob), len(blob)


def _resources_blob(base, data, loop=False):
    """One RT_MANIFEST (type 24), id 1, language 1033. loop=True makes the root point at itself."""
    blob = bytearray(0x58)
    struct.pack_into("<IIHHHH", blob, 0x00, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", blob, 0x10, 24, 0x80000000 | (0x00 if loop else 0x18))
    struct.pack_into("<IIHHHH", blob, 0x18, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", blob, 0x28, 1, 0x80000000 | 0x30)
    struct.pack_into("<IIHHHH", blob, 0x30, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", blob, 0x40, 1033, 0x48)
    struct.pack_into("<IIII", blob, 0x48, base + 0x58, len(data), 0, 0)
    blob += data
    return bytes(blob), len(blob)


def resources_blob(base, items):
    """A resource tree from (type, name, language, bytes); type and name may be numbers or texts."""
    tree = {}
    for kind, name, lang, data in items:
        tree.setdefault(kind, {}).setdefault(name, {})[lang] = data
    blob = bytearray()

    def text(value):
        at = len(blob)
        blob.extend(struct.pack("<H", len(value)) + value.encode("utf-16-le"))
        return 0x80000000 | at

    def folder(node, level):
        at = len(blob)
        named = [k for k in node if isinstance(k, str)]
        keys = named + [k for k in node if not isinstance(k, str)]
        blob.extend(struct.pack("<IIHHHH", 0, 0, 0, 0, len(named), len(keys) - len(named)) + bytes(8 * len(keys)))
        for i, key in enumerate(keys):
            name = text(key) if isinstance(key, str) else key
            if level < 2:
                target = 0x80000000 | folder(node[key], level + 1)
            else:
                target, data = len(blob), node[key]
                blob.extend(struct.pack("<IIII", base + target + 16, len(data), 0, 0) + data)
            struct.pack_into("<II", blob, at + 16 + 8 * i, name, target)
        return at

    folder(tree, 0)
    return bytes(blob), len(blob)


def build_pe(bits=32, sections=None, imports=None, exports=None, manifest=None, resource_loop=False,
             timestamp=0x5F5E1000, dll=False, dll_chars=0x8140, subsystem=3, entry=None,
             overlay=b"", cert=None, debug_types=None, pdb_path=None, machine=None,
             number_of_sections=None, clr=None, resources=None):
    """Return the bytes of a small PE file.

    sections: list of dicts {name, data, chars, [vsize], [rawsize]}.
    Default: one .text section with 'ret' instructions, readable + executable code.
    clr: None, "valid" or "fake": adds a .NET (CLR) header directory (see _clr_blob).
    cert: the bytes inside one WIN_CERTIFICATE entry (see signature_blob for a valid-shaped one).
    """
    secs = [dict(s) for s in (sections if sections is not None else
                              [{"name": ".text", "data": b"\xc3" * 0x100, "chars": 0x60000020}])]
    dirs = [(0, 0)] * 16
    pos = {"va": SA, "raw": HDR}

    def place(sec):
        sec["va"], sec["raw"] = pos["va"], pos["raw"]
        sec.setdefault("vsize", len(sec["data"]))
        sec.setdefault("rawsize", _align(len(sec["data"]), FA))
        pos["va"] += _align(max(sec["vsize"], 1), SA)
        pos["raw"] += sec["rawsize"]

    for s in secs:
        place(s)
    if imports:
        blob, size = _imports_blob(pos["va"], imports, bits)
        dirs[1] = (pos["va"], size)
        s = {"name": ".idata", "data": blob, "chars": 0xC0000040}
        place(s)
        secs.append(s)
    if exports:
        blob, size = _exports_blob(pos["va"], exports[0], exports[1])
        dirs[0] = (pos["va"], size)
        s = {"name": ".edata", "data": blob, "chars": 0x40000040}
        place(s)
        secs.append(s)
    if manifest is not None or resources is not None:
        blob, size = (resources_blob(pos["va"], resources) if resources is not None else
                      _resources_blob(pos["va"], manifest, resource_loop))
        dirs[2] = (pos["va"], size)
        s = {"name": ".rsrc", "data": blob, "chars": 0x40000040}
        place(s)
        secs.append(s)
    if clr is not None:
        blob, size = _clr_blob(pos["va"], clr)
        dirs[14] = (pos["va"], size)
        s = {"name": ".rdata", "data": blob, "chars": 0x40000040}
        place(s)
        secs.append(s)
    if debug_types:
        va, raw = pos["va"], pos["raw"]
        n = len(debug_types)
        blob = bytearray(28 * n)
        rsds = len(blob)
        blob += b"RSDS" + bytes(16) + struct.pack("<I", 1) + (pdb_path or "x.pdb").encode() + b"\x00"
        for i, t in enumerate(debug_types):
            ptr = raw + rsds if t == 2 else 0
            struct.pack_into("<IIHHIIII", blob, 28 * i, 0, 0, 0, 0, t, len(blob) - rsds, 0, ptr)
        dirs[6] = (va, 28 * n)
        s = {"name": ".rdata", "data": bytes(blob), "chars": 0x40000040}
        place(s)
        secs.append(s)

    body_end = pos["raw"]
    tail = b""
    if cert is not None:
        cblob = struct.pack("<IHH", 8 + len(cert), 0x200, 2) + cert
        dirs[4] = (body_end, len(cblob))
        tail += cblob
    tail += overlay

    entry = secs[0]["va"] if entry is None and secs else (entry or 0)
    machine = machine or (0x14C if bits == 32 else 0x8664)
    opt_size = 224 if bits == 32 else 240
    chars = (0x0102 if bits == 32 else 0x0022) | (0x2000 if dll else 0)
    code_size = sum(s["rawsize"] for s in secs if s["chars"] & 0x20)
    nsec = len(secs) if number_of_sections is None else number_of_sections

    out = bytearray(HDR)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, 0x80)
    out[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", out, 0x84, machine, nsec, timestamp, 0, 0, opt_size, chars)
    stack = (0x100000, 0x1000, 0x100000, 0x1000)
    if bits == 32:
        struct.pack_into("<HBB" + "I" * 9 + "H" * 6 + "I" * 4 + "HH" + "I" * 6, out, 0x98,
                         0x10B, 14, 0, code_size, 0, 0, entry, SA, 0, 0x400000, SA, FA,
                         6, 0, 0, 0, 6, 0, 0, pos["va"], HDR, 0, subsystem, dll_chars, *stack, 0, 16)
        dd = 0x98 + 96
    else:
        struct.pack_into("<HBB" + "I" * 5 + "Q" + "II" + "H" * 6 + "I" * 4 + "HH" + "Q" * 4 + "II", out, 0x98,
                         0x20B, 14, 0, code_size, 0, 0, entry, SA, 0x140000000, SA, FA,
                         6, 0, 0, 0, 6, 0, 0, pos["va"], HDR, 0, subsystem, dll_chars, *stack, 0, 16)
        dd = 0x98 + 112
    for i, (rva, size) in enumerate(dirs):
        struct.pack_into("<II", out, dd + 8 * i, rva, size)
    table = 0x98 + opt_size
    for i, s in enumerate(secs):
        struct.pack_into("<8sIIIIIIHHI", out, table + 40 * i, s["name"].encode()[:8], s["vsize"],
                         s["va"], s["rawsize"], s["raw"], 0, 0, 0, 0, s["chars"])
    for s in secs:
        assert len(out) == s["raw"], "builder layout error"
        out += s["data"][:s["rawsize"]].ljust(s["rawsize"], b"\x00")
    out += tail
    return bytes(out)


# --- ELF -------------------------------------------------------------------------------

class _StrTab:
    def __init__(self):
        self.blob = bytearray(b"\x00")
        self.index = {"": 0}

    def add(self, text):
        if text not in self.index:
            self.index[text] = len(self.blob)
            self.blob += text.encode() + b"\x00"
        return self.index[text]


def build_elf(bits=64, endian="little", etype=3, machine=62, interp="/lib64/ld-linux-x86-64.so.2",
              needed=("libc.so.6",), imports=("puts", "__stack_chk_fail", "__printf_chk"),
              exports=(), static_symbols=None, gnu_stack="RW", relro=True, bind_now=True,
              pie_flag=True, rpath=None, runpath=None, build_id=bytes(range(20)),
              with_sections=True, text=None, overlay=b"", wx_load=False, entry=None, dynamic=True, rodata=None,
              extra_sections=()):
    """Return the bytes of a small ELF file.

    exports: list of (name, offset inside .text).
    static_symbols: None = stripped, or list of (name, "FUNC"/"OBJECT") defined in .text.
    gnu_stack: "RW", "RWX" or None (no GNU_STACK header).
    rodata: None (no .rodata section) or bytes for a read-only, not executable .rodata section placed right after
            .text (G6 6e-5: entropy tests). None keeps the file byte for byte as before.
    extra_sections: list of (name, bytes, flags) for more sections after .text/.rodata (G6 6e-6: section-name
            tests); flags are the ELF section flags (2 = allocated, 3 = writable + allocated). Empty keeps the file
            byte for byte as before.
    """
    e = "<" if endian == "little" else ">"
    ehsize, phent, shent = (52, 32, 40) if bits == 32 else (64, 56, 64)
    symsz = 16 if bits == 32 else 24
    word = bits // 8
    base = 0x400000 if etype == 2 else 0
    text = text if text is not None else b"\x90" * 64 + b"\xc3"

    def sym(name, value, size, info, shndx):
        if bits == 32:
            return struct.pack(e + "IIIBBH", name, value, size, info, 0, shndx)
        return struct.pack(e + "IBBHQQ", name, info, 0, shndx, value, size)

    # Section order decides indexes.
    order = [""]
    if interp:
        order.append(".interp")
    if build_id:
        order.append(".note.gnu.build-id")
    if dynamic:
        order += [".dynsym", ".dynstr"]
    order.append(".text")
    if rodata is not None:
        order.append(".rodata")
    order += [name for name, _blob, _flags in extra_sections]
    if dynamic:
        order.append(".dynamic")
    if with_sections and static_symbols is not None:
        order += [".symtab", ".strtab"]
    if with_sections:
        order.append(".shstrtab")
    idx = {name: i for i, name in enumerate(order)}

    phdr_types = ([3] if interp else []) + [1, 1] + ([2] if dynamic else []) + ([4] if build_id else []) \
        + ([0x6474E551] if gnu_stack else []) + ([0x6474E552] if relro else [])
    pos = {"off": ehsize + len(phdr_types) * phent}
    pieces = {}

    def put(name, blob, align=1):
        pos["off"] = _align(pos["off"], align)
        pieces[name] = [pos["off"], bytes(blob)]
        pos["off"] += len(blob)

    if interp:
        put(".interp", interp.encode() + b"\x00")
    if build_id:
        note = struct.pack(e + "III", 4, len(build_id), 3) + b"GNU\x00" + build_id.ljust(_align(len(build_id), 4), b"\x00")
        put(".note.gnu.build-id", note, 4)
    dynstr = _StrTab()
    if dynamic:
        for lib in needed:
            dynstr.add(lib)
        for text_value in (rpath, runpath):
            if text_value:
                dynstr.add(text_value)
        for name in imports:
            dynstr.add(name)
        for name, _o in exports:
            dynstr.add(name)
        put(".dynsym", bytes(symsz * (1 + len(imports) + len(exports))), 8)
        put(".dynstr", dynstr.blob)
    put(".text", text, 16)
    text_off = pieces[".text"][0]
    if rodata is not None:
        put(".rodata", rodata, 16)
    for name, blob, _flags in extra_sections:
        put(name, blob, 8)
    text_end = pos["off"]
    if dynamic:
        syms = sym(0, 0, 0, 0, 0)
        for name in imports:
            syms += sym(dynstr.index[name], 0, 0, (1 << 4) | 2, 0)                  # GLOBAL FUNC, undefined
        for name, o in exports:
            syms += sym(dynstr.index[name], base + text_off + o, 1, (1 << 4) | 2, idx[".text"])
        pieces[".dynsym"][1] = syms

    pos["off"] = _align(pos["off"], 16)
    data_start = pos["off"]
    if dynamic:
        ents = [(1, dynstr.index[lib]) for lib in needed]
        if rpath:
            ents.append((15, dynstr.index[rpath]))
        if runpath:
            ents.append((29, dynstr.index[runpath]))
        ents += [(5, base + pieces[".dynstr"][0]), (6, base + pieces[".dynsym"][0]),
                 (10, len(dynstr.blob)), (11, symsz)]
        if bind_now:
            ents.append((30, 0x8))
        if pie_flag:
            ents.append((0x6FFFFFFB, 0x08000000 | (0x1 if bind_now else 0)))
        if etype == 2:
            ents.append((21, 0))
        ents.append((0, 0))
        put(".dynamic", b"".join(struct.pack(e + ("iI" if bits == 32 else "qQ"), t, v) for t, v in ents), 8)
    data_end = max(pos["off"], data_start)

    strtab = _StrTab()
    if ".symtab" in idx:
        blob = sym(0, 0, 0, 0, 0)
        for name, kind in static_symbols:
            blob += sym(strtab.add(name), base + text_off, 1, (1 << 4) | (2 if kind == "FUNC" else 1), idx[".text"])
        for name in imports:
            blob += sym(strtab.add(name), 0, 0, (1 << 4) | 2, 0)
        put(".symtab", blob, 8)
        put(".strtab", strtab.blob)
    shstr = _StrTab()
    if with_sections:
        for name in order:
            shstr.add(name)
        put(".shstrtab", shstr.blob)
    shoff = _align(pos["off"], 8) if with_sections else 0
    end = shoff + shent * len(order) if with_sections else pos["off"]

    out = bytearray(end)
    for off, blob in pieces.values():
        out[off:off + len(blob)] = blob

    entry = base + text_off if entry is None else entry
    ident = b"\x7fELF" + bytes([1 if bits == 32 else 2, 1 if endian == "little" else 2, 1, 0, 0]) + bytes(7)
    shnum, shstrndx = (len(order), idx[".shstrtab"]) if with_sections else (0, 0)
    fmt = e + ("HHIIIIIHHHHHH" if bits == 32 else "HHIQQQIHHHHHH")
    out[0:ehsize] = ident + struct.pack(fmt, etype, machine, 1, entry, ehsize, shoff, 0, ehsize, phent,
                                        len(phdr_types), shent, shnum, shstrndx)

    def phdr(ptype, off, size, flags, align=8):
        if bits == 32:
            return struct.pack(e + "IIIIIIII", ptype, off, base + off, base + off, size, size, flags, align)
        return struct.pack(e + "IIQQQQQQ", ptype, flags, off, base + off, base + off, size, size, align)

    ph = b""
    first_load = True
    for t in phdr_types:
        if t == 3:
            ph += phdr(3, pieces[".interp"][0], len(pieces[".interp"][1]), 4, 1)
        elif t == 1 and first_load:  # code segment: headers + .text, read + execute
            first_load = False
            ph += phdr(1, 0, text_end, 7 if wx_load else 5, 0x1000)
        elif t == 1:  # data segment: .dynamic, read + write
            ph += phdr(1, data_start, data_end - data_start, 6, 0x1000)
        elif t == 2:
            ph += phdr(2, pieces[".dynamic"][0], len(pieces[".dynamic"][1]), 6)
        elif t == 4:
            ph += phdr(4, pieces[".note.gnu.build-id"][0], len(pieces[".note.gnu.build-id"][1]), 4, 4)
        elif t == 0x6474E551:
            ph += phdr(t, 0, 0, 7 if gnu_stack == "RWX" else 6, 16)
        elif t == 0x6474E552:
            ph += phdr(t, data_start, data_end - data_start, 4, 1)
    out[ehsize:ehsize + len(ph)] = ph

    if with_sections:
        def shdr(name, stype, flags, piece, link=0, info=0, align=1, entsize=0):
            off, blob = pieces[piece] if piece else (0, b"")
            addr = base + off if flags & 2 else 0
            if bits == 32:
                return struct.pack(e + "IIIIIIIIII", shstr.index[name], stype, flags, addr, off, len(blob),
                                   link, info, align, entsize)
            return struct.pack(e + "IIQQQQIIQQ", shstr.index[name], stype, flags, addr, off, len(blob),
                               link, info, align, entsize)

        spec = {
            "": (0, 0, None),
            ".interp": (1, 2, ".interp"),
            ".note.gnu.build-id": (7, 2, ".note.gnu.build-id"),
            ".dynsym": (11, 2, ".dynsym"),
            ".dynstr": (3, 2, ".dynstr"),
            ".text": (1, 6, ".text"),
            ".rodata": (1, 2, ".rodata"),
            ".dynamic": (6, 3, ".dynamic"),
            ".symtab": (2, 0, ".symtab"),
            ".strtab": (3, 0, ".strtab"),
            ".shstrtab": (3, 0, ".shstrtab"),
        }
        for name, _blob, flags in extra_sections:
            spec[name] = (1, flags, name)
        table = b""
        for name in order:
            stype, flags, piece = spec[name]
            link = info = entsize = 0
            align = 1
            if name == ".dynsym":
                link, info, entsize, align = idx[".dynstr"], 1, symsz, 8
            elif name == ".dynamic":
                link, entsize, align = idx[".dynstr"], 2 * word, 8
            elif name == ".symtab":
                link, info, entsize, align = idx[".strtab"], 1, symsz, 8
            elif name == ".note.gnu.build-id":
                align = 4
            elif name == ".text":
                align = 16
            table += shdr(name, stype, flags, piece, link, info, align, entsize)
        out[shoff:shoff + len(table)] = table
    return bytes(out) + overlay
