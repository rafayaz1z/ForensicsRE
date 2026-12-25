"""LAB ONLY. A small, general PDF text reader written from scratch for the 3e check (decision D5, docs/OVERNIGHT_LOG.md).

It does NOT import forensicsre.report.pdf. It reads a PDF the way a viewer would: startxref -> xref table -> trailer
/Root -> page tree (/Kids, nested) -> each page's /Contents (one stream or an array; /Length direct or indirect;
/FlateDecode supported) -> text operators (Tj, TJ, ', ") with their positions (Tm, Td, TD, T*, TL).
Strings may be literal (with escapes and nesting) or hex. Bytes are decoded as WinAnsi (cp1252).

Limit (said plainly): the same author wrote this reader and the writer, so this is NOT an independent oracle.
The real lab-tool check (pdftotext, two PDF readers) is listed for the morning in docs/OVERNIGHT_LOG.md.
Used by lab/stage3_proof_3e.py. Reads only the bytes it is given.
"""
import re
import zlib

WS = b" \t\r\n\f\x00"
DELIM = b"()<>[]{}/%"


def _objects(pdf: bytes) -> tuple:
    m = re.search(rb"startxref\s+(\d+)\s+%%EOF\s*$", pdf)
    if not m:
        raise ValueError("no startxref at the end")
    pos = int(m.group(1))
    if pdf[pos:pos + 4] != b"xref":
        raise ValueError("startxref does not point at an xref table")
    pos += 4
    objs = {}
    while True:
        sub = re.match(rb"\s*(\d+)\s+(\d+)\s*\r?\n", pdf[pos:])
        if not sub:
            break
        first, count = int(sub.group(1)), int(sub.group(2))
        pos += sub.end()
        for i in range(count):
            entry = pdf[pos:pos + 20]
            pos += 20
            if entry[17:18] == b"n":
                off = int(entry[:10])
                head = re.match(rb"(\d+)\s+(\d+)\s+obj", pdf[off:])
                if not head or int(head.group(1)) != first + i:
                    raise ValueError(f"xref offset of object {first + i} is wrong")
                end = pdf.index(b"endobj", off)
                objs[first + i] = pdf[off + head.end():end]
    trailer = re.search(rb"trailer\s*<<(.*?)>>\s*startxref", pdf[pos:], re.S)
    if not trailer:
        raise ValueError("no trailer after the xref table")
    return objs, trailer.group(1)


def _ref(body: bytes, key: bytes):
    m = re.search(rb"/" + key + rb"\s+(\d+)\s+\d+\s+R", body)
    return int(m.group(1)) if m else None


def _stream(objs: dict, body: bytes) -> bytes:
    m = re.search(rb"stream\r?\n", body)
    if not m:
        raise ValueError("object has no stream")
    head = body[:m.start()]
    lm = re.search(rb"/Length\s+(\d+)(\s+\d+\s+R)?", head)
    if lm.group(2):
        length = int(objs[int(lm.group(1))].strip())
    else:
        length = int(lm.group(1))
    data = body[m.end():m.end() + length]
    if not body[m.end() + length:].lstrip().startswith(b"endstream"):
        raise ValueError("stream /Length does not end at endstream")
    if b"/FlateDecode" in head:
        data = zlib.decompress(data)
    return data


def _page_ids(objs: dict, node: int) -> list:
    body = objs[node]
    if re.search(rb"/Type\s*/Page\b(?!s)", body):
        return [node]
    kids = re.search(rb"/Kids\s*\[(.*?)\]", body, re.S)
    out = []
    for k in re.findall(rb"(\d+)\s+\d+\s+R", kids.group(1)):
        out += _page_ids(objs, int(k))
    return out


def _literal(data: bytes, pos: int) -> tuple:
    out, depth, i = bytearray(), 1, pos + 1
    escapes = {ord("n"): b"\n", ord("r"): b"\r", ord("t"): b"\t", ord("b"): b"\b", ord("f"): b"\f",
               ord("("): b"(", ord(")"): b")", ord("\\"): b"\\"}
    while i < len(data):
        c = data[i]
        if c == 0x5C:
            nxt = data[i + 1]
            if nxt in escapes:
                out += escapes[nxt]
                i += 2
            elif 0x30 <= nxt <= 0x37:
                m = re.match(rb"[0-7]{1,3}", data[i + 1:i + 4])
                out.append(int(m.group(0), 8) & 0xFF)
                i += 1 + len(m.group(0))
            elif nxt in b"\r\n":
                i += 2
            else:
                out.append(nxt)
                i += 2
            continue
        if c == 0x28:
            depth += 1
        elif c == 0x29:
            depth -= 1
            if depth == 0:
                return bytes(out), i + 1
        out.append(c)
        i += 1
    raise ValueError("unterminated literal string")


def _tokens(data: bytes):
    i, n = 0, len(data)
    while i < n:
        c = data[i:i + 1]
        if c in (b" ", b"\t", b"\r", b"\n", b"\f", b"\x00"):
            i += 1
        elif c == b"%":
            while i < n and data[i:i + 1] not in (b"\r", b"\n"):
                i += 1
        elif c == b"(":
            s, i = _literal(data, i)
            yield ("str", s)
        elif c == b"<" and data[i + 1:i + 2] != b"<":
            end = data.index(b">", i)
            h = re.sub(rb"\s", b"", data[i + 1:end])
            if len(h) % 2:
                h += b"0"
            yield ("str", bytes.fromhex(h.decode("ascii")))
            i = end + 1
        elif c in (b"[", b"]"):
            yield (c.decode(), None)
            i += 1
        elif data[i:i + 2] in (b"<<", b">>"):
            yield (data[i:i + 2].decode(), None)
            i += 2
        elif c == b"/":
            m = re.match(rb"/[^\s()<>\[\]{}/%]*", data[i:])
            yield ("name", m.group(0))
            i += m.end()
        else:
            m = re.match(rb"[+-]?(\d+\.?\d*|\.\d+)", data[i:])
            if m:
                yield ("num", float(m.group(0)))
                i += m.end()
                continue
            m = re.match(rb"[^\s()<>\[\]{}/%]+", data[i:])
            yield ("op", m.group(0).decode("latin-1"))
            i += m.end()


def _page_text(stream: bytes) -> list:
    """Return [(y, x, text)] for every text-showing operator, in drawing order."""
    items, operands, array = [], [], None
    x = y = lx = ly = 0.0
    leading = 0.0
    for kind, value in _tokens(stream):
        if kind == "[":
            array = []
            continue
        if kind == "]":
            operands.append(("array", array))
            array = None
            continue
        if array is not None:
            array.append((kind, value))
            continue
        if kind != "op":
            operands.append((kind, value))
            continue
        nums = [v for k, v in operands if k == "num"]
        if value == "BT":
            x = y = lx = ly = 0.0
        elif value == "Tm" and len(nums) >= 6:
            x = lx = nums[-2]
            y = ly = nums[-1]
        elif value in ("Td", "TD") and len(nums) >= 2:
            lx += nums[-2]
            ly += nums[-1]
            x, y = lx, ly
            if value == "TD":
                leading = -nums[-1]
        elif value == "TL" and nums:
            leading = nums[-1]
        elif value == "T*":
            ly -= leading
            x, y = lx, ly
        elif value in ("Tj", "'", '"'):
            if value != "Tj":
                ly -= leading
                x, y = lx, ly
            strings = [v for k, v in operands if k == "str"]
            if strings:
                items.append((y, x, strings[-1].decode("cp1252", errors="replace")))
        elif value == "TJ":
            arr = next((v for k, v in reversed(operands) if k == "array"), [])
            parts = []
            for k, v in arr:
                if k == "str":
                    parts.append(v.decode("cp1252", errors="replace"))
                elif k == "num" and v < -200:
                    parts.append(" ")
            items.append((y, x, "".join(parts)))
        operands = []
    return items


def extract_pages(pdf: bytes) -> list:
    """Text lines of each page, top to bottom (list of lists of str)."""
    objs, trailer = _objects(pdf)
    root = objs[_ref(trailer, b"Root")]
    out = []
    for page_id in _page_ids(objs, _ref(root, b"Pages")):
        body = objs[page_id]
        arr = re.search(rb"/Contents\s*\[(.*?)\]", body, re.S)
        ids = [int(k) for k in re.findall(rb"(\d+)\s+\d+\s+R", arr.group(1))] if arr else [_ref(body, b"Contents")]
        items = []
        for cid in ids:
            items += _page_text(_stream(objs, objs[cid]))
        items.sort(key=lambda t: (-t[0], t[1]))
        out.append([t for _, _, t in items])
    return out


def self_check() -> list:
    """Tiny hand-written PDFs that use features our writer never uses (literal strings, TJ, T*, Flate, indirect length,
    nested page tree), so the reader is tested beyond the one writer. Returns a list of (label, ok)."""
    def build(objects, trailer_extra=b""):
        out = bytearray(b"%PDF-1.4\n")
        offs = []
        for i, body in enumerate(objects, start=1):
            offs.append(len(out))
            out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
        x = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
        for o in offs:
            out += b"%010d 00000 n \n" % o
        out += b"trailer\n<< /Size %d /Root 1 0 R %s>>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, trailer_extra, x)
        return bytes(out)

    content = b"BT /F1 9 Tf 12 TL 50 700 Td (Hello \\(world\\)) Tj T* [(Spa) -300 (ced)] TJ (next \\101) ' ET"
    flate = zlib.compress(b"BT 1 0 0 1 50 600 Tm <436166E9> Tj ET")
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 2 >>",
            b"<< /Type /Pages /Kids [4 0 R 5 0 R] /Count 2 >>",
            b"<< /Type /Page /Contents 6 0 R >>",
            b"<< /Type /Page /Contents [7 0 R] >>",
            b"<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream",
            b"<< /Length 8 0 R /Filter /FlateDecode >>\nstream\n" + flate + b"\nendstream",
            b"%d" % len(flate)]
    pages = extract_pages(build(objs))
    return [("literal string with escapes", pages[0][0] == "Hello (world)"),
            ("TJ array with a wide gap becomes a space", pages[0][1] == "Spa ced"),
            ("quote operator moves to the next line, octal escape", pages[0][2] == "next A"),
            ("nested page tree, Flate stream, indirect length, hex WinAnsi", pages[1] == ["Café"])]
