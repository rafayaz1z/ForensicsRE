"""Menus, dialogs, text tables, shortcuts, tool bars and message tables in the resources of a Windows program (reva-final-10, gap G14). Nothing is run.

These parts have no sign of their own at the start, so the label of the resource says which form to try; the whole content must then fit that form to the last byte
(only zero bytes may be left over). When it does not fit, it stays "unknown".

Analogy: a form with fields. The label says "tax form"; only when every field is where a tax form has it, it is called one.
"""
from __future__ import annotations

import struct

MAX_TEXTS = 5000
CLASSES = {0x80: "button", 0x81: "edit", 0x82: "static", 0x83: "list box", 0x84: "scroll bar", 0x85: "combo box"}


class _Bad(ValueError):
    """The content does not fit the form."""


class _Reader:
    def __init__(self, blob: bytes):
        self.b, self.at = blob, 0

    def take(self, form: str):
        size = struct.calcsize("<" + form)
        if self.at + size > len(self.b):
            raise _Bad
        got = struct.unpack_from("<" + form, self.b, self.at)
        self.at += size
        return got if len(got) > 1 else got[0]

    def text(self) -> str:
        """UTF-16 up to a zero."""
        end = self.at
        while True:
            end = self.b.find(b"\0\0", end)
            if end < 0:
                raise _Bad
            if not (end - self.at) & 1:
                break
            end += 1
        raw, self.at = self.b[self.at:end], end + 2
        return self.decode(raw)

    @staticmethod
    def decode(raw: bytes) -> str:
        return raw.decode("utf-16-le", "replace")

    def name(self):
        """Nothing, a number after 0xFFFF, or a text."""
        first = self.take("H")
        if first == 0xFFFF:
            return self.take("H")
        self.at -= 2
        return self.text()

    def align(self):
        self.at = self.at + 3 & ~3

    def done(self):
        if self.b[self.at:].strip(b"\0"):
            raise _Bad


def _strings(r: _Reader) -> tuple:
    texts = []
    for _ in range(16):
        n = r.take("H")
        if r.at + 2 * n > len(r.b):
            raise _Bad
        if n:
            texts.append(r.decode(r.b[r.at:r.at + 2 * n]))
        r.at += 2 * n
    r.done()
    return "text-table", texts


def _menu(r: _Reader) -> tuple:
    version, head = r.take("HH")
    texts, deep = [], [0]
    if version == 0:
        r.at += head
        while deep:
            flags = r.take("H")
            if not flags & 0x10:
                r.take("H")
            text = r.text()
            texts += [text] if text else []
            if flags & 0x80:
                deep.pop() if not flags & 0x10 else deep.__setitem__(-1, 1)
            if flags & 0x10:
                deep.append(0)
            while len(deep) > 1 and not flags & 0x10 and deep[-1]:         # the menu above was at its last entry too
                deep.pop()
            if len(deep) == 1 and deep[0] and not flags & 0x10:
                break
            if len(texts) > MAX_TEXTS or len(deep) > 50:
                raise _Bad
    elif version == 1:
        r.at = 4 + head
        open_menus = [False]                                               # was the last entry of each open menu reached?
        while open_menus:
            r.align()
            _type, _state, _number, flags = r.take("IIIH")
            text = r.text()
            texts += [text] if text else []
            open_menus[-1] = bool(flags & 0x80)
            if flags & 1:
                r.align()
                r.take("I")
                open_menus.append(False)
            while open_menus and open_menus[-1]:
                open_menus.pop()
            if len(texts) > MAX_TEXTS or len(open_menus) > 50:
                raise _Bad
    else:
        raise _Bad
    r.done()
    return "menu", texts


def _dialog(r: _Reader) -> tuple:
    new = r.b[:4] == b"\x01\0\xff\xff"
    if new:
        r.at = 4
        _help, _wide, style, count = r.take("IIIH")
    else:
        style, _wide, count = r.take("IIH")
    r.take("hhhh")
    r.name(), r.name()
    texts = [r.text()]
    if style & 0x40:
        size = r.take("H")
        if not new and size == 0x7FFF:
            pass
        else:
            if new:
                r.take("HBB")
            r.text()
    if count > 1000:
        raise _Bad
    for _ in range(count):
        r.align()
        if new:
            r.take("III"), r.take("hhhh"), r.take("I")
        else:
            r.take("II"), r.take("hhhh"), r.take("H")
        r.name()
        title = r.name()
        extra = r.take("H")
        if new:
            if r.at + extra > len(r.b):
                raise _Bad
            r.at += extra
        elif extra:
            r.at += extra - 2 if extra > 2 else 0
        if isinstance(title, str) and title:
            texts.append(title)
    r.done()
    return "dialog", [t for t in texts if t]


def _shortcuts(r: _Reader) -> tuple:
    if not r.b or len(r.b) % 8:
        raise _Bad
    keys = 0
    while True:
        flags, _key, _number, rest = r.take("HHHH")
        if flags & ~0x9F or rest:
            raise _Bad
        keys += 1
        if flags & 0x80:
            break
    r.done()
    return "shortcuts", []


def _messages(r: _Reader) -> tuple:
    blocks = r.take("I")
    if not 0 < blocks < 100_000:
        raise _Bad
    texts, end = [], 0
    for low, high, start in [r.take("III") for _ in range(blocks)]:
        if high < low:
            raise _Bad
        r.at = start
        for _ in range(high - low + 1):
            size, flags = r.take("HH")
            if size < 4 or size & 3 or flags > 2 or r.at + size - 4 > len(r.b):
                raise _Bad
            raw = r.b[r.at:r.at + size - 4]
            r.at += size - 4
            if len(texts) < MAX_TEXTS:
                texts.append((r.decode(raw) if flags == 1 else raw.decode("utf-8" if flags == 2 else "latin-1", "replace")).split("\0")[0])
        end = max(end, r.at)
    r.at = end
    r.done()
    return "message-table", texts


def _toolbar(r: _Reader) -> tuple:
    version, _wide, _high, count = r.take("HHHH")
    if version != 1 or len(r.b) != 8 + 2 * count:
        raise _Bad
    return "tool-bar", []


def _start_texts(r: _Reader) -> tuple:
    """RT_DLGINIT: the entries a dialog's lists begin with."""
    texts = []
    while (number := r.take("H")):
        message, size = r.take("HI")
        if not message or r.at + size > len(r.b):
            raise _Bad
        texts.append(r.b[r.at:r.at + size].rstrip(b"\0").decode("latin-1"))
        r.at += size
    r.done()
    return "dialog-start-texts", texts


FORMS = {"MENU": _menu, "DIALOG": _dialog, "STRING": _strings, "ACCELERATOR": _shortcuts, "MESSAGETABLE": _messages, "DLGINIT": _start_texts, 240: _start_texts, "TOOLBAR": _toolbar, 241: _toolbar}


def read(blob: bytes, label) -> tuple | None:
    """(kind, texts) when the content fits the form that the label names; None when it does not."""
    form = FORMS.get(label)
    if not form:
        return None
    try:
        return form(_Reader(blob))
    except (_Bad, struct.error, IndexError):
        return None
