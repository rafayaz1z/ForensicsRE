"""LAB ONLY (reva-final-10, G14, Windows): our reading of text tables, message tables and menus against Windows' own functions (LoadString, FormatMessage, GetMenuItemInfo).
The files are loaded as data (LOAD_LIBRARY_AS_DATAFILE): nothing in them is run.   py -3.14 lab/oracle_restext.py HOW-MANY FOLDER..."""
import ctypes as c
import re
import sys
from collections import Counter
from ctypes import wintypes as w
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import pe, resources, restext  # noqa: E402

k, u = c.WinDLL("kernel32", use_last_error=True), c.WinDLL("user32", use_last_error=True)
k.LoadLibraryExW.restype = w.HMODULE
k.LoadLibraryExW.argtypes = w.LPCWSTR, w.HANDLE, w.DWORD
k.FreeLibrary.argtypes = (w.HMODULE,)
k.FormatMessageW.argtypes = w.DWORD, w.HMODULE, w.DWORD, w.DWORD, w.LPWSTR, w.DWORD, w.LPVOID
k.FindResourceExW.restype = w.HANDLE
k.FindResourceExW.argtypes = w.HMODULE, c.c_void_p, c.c_void_p, w.WORD
k.LoadResource.restype = w.HANDLE
k.LoadResource.argtypes = w.HMODULE, w.HANDLE
k.LockResource.restype = c.c_void_p
k.LockResource.argtypes = (w.HANDLE,)
u.LoadMenuIndirectW.restype = w.HMENU
u.LoadMenuIndirectW.argtypes = (c.c_void_p,)
u.GetMenuStringW.argtypes = w.HMENU, w.UINT, w.LPWSTR, c.c_int, w.UINT
u.GetSubMenu.restype = w.HMENU
u.GetSubMenu.argtypes = w.HMENU, c.c_int
u.GetMenuItemCount.argtypes = (w.HMENU,)
u.DestroyMenu.argtypes = (w.HMENU,)
u.LoadStringW.argtypes = w.HMODULE, w.UINT, c.c_void_p, c.c_int


def menu_texts(menu) -> list:
    out, room = [], c.create_unicode_buffer(4096)
    for i in range(u.GetMenuItemCount(menu)):
        n = u.GetMenuStringW(menu, i, room, 4096, 0x400)
        out += [room.value] if n else []
        sub = u.GetSubMenu(menu, i)
        out += menu_texts(sub) if sub else []
    return out


def expanded(text: str) -> str:
    """The short codes that FormatMessage always replaces; we show the text as it is stored."""
    text = re.sub(r"(?s)(?<!%)((?:%%)*)%0(?!\d).*", r"\1", text)
    text = re.sub(r"(?s)%(?![1-9])(.)", lambda m: {"n": "\r\n", "t": "\t", "r": "\r", "b": " ", " ": " ", ".": ".", "!": "!"}.get(m[1], m[0]), text)
    text = re.sub(r"(%\d+)!s!", r"\1", text)
    return re.sub(r"(?<!\r)\n", "\r\n", text)


def main(most, folders):
    files = [f for d in folders for f in sorted(Path(d).iterdir()) if f.suffix.lower() in (".dll", ".exe", ".mui", ".cpl", ".ocx") and f.stat().st_size < 12 << 20]
    files = files[::max(1, len(files) // most)]
    fit, not_fit, same, other, unknown, shown = Counter(), Counter(), Counter(), Counter(), Counter(), 0
    for f in files:
        try:
            data = f.read_bytes()
        except OSError:
            continue
        found = [x for x in pe.parse(data, 20).get("resources") or [] if x["offset"]]
        module = k.LoadLibraryExW(str(f), None, 2)
        langs = Counter((x["type"], x["name"]) for x in found)
        for x in found:
            blob = data[x["offset"]:x["offset"] + x["size"]]
            got = restext.read(blob, x["type"])
            if x["type"] not in restext.FORMS:
                if resources.content_kind(blob) == "unknown":
                    unknown[str(x["type"])] += 1
                continue
            (fit if got else not_fit)[str(x["type"])] += 1
            if not got:
                print("does not fit:", f.name, x["type"], x["name"], blob[:40].hex())
                continue
            if not module or langs[x["type"], x["name"]] > 1:
                continue
            want = None
            if x["type"] == "STRING":
                want = []
                for i in range(16):
                    p = c.c_void_p()
                    n = u.LoadStringW(module, (x["name"] - 1) * 16 + i, c.byref(p), 0)
                    want += [c.string_at(p.value, 2 * n).decode("utf-16-le", "replace")] if n > 0 else []
            elif x["type"] == "MESSAGETABLE":
                want, ids = [], []
                for b in range(int.from_bytes(blob[:4], "little")):
                    low, high = (int.from_bytes(blob[4 + 12 * b + j:8 + 12 * b + j], "little") for j in (0, 4))
                    ids += range(low, high + 1)
                for i in ids[:len(got[1])]:
                    room = c.create_unicode_buffer(32768)
                    n = k.FormatMessageW(0x800 | 0x200, module, i, x["lang"] or 0, room, 32768, None)
                    want.append(room[:n])
                got = got[0], [expanded(t) for t in got[1]]
            elif x["type"] == "MENU":
                res = k.LockResource(k.LoadResource(module, k.FindResourceExW(module, c.c_void_p(4), c.cast(c.c_wchar_p(x["name"]), c.c_void_p) if isinstance(x["name"], str) else c.c_void_p(x["name"]), x["lang"])))
                menu = res and u.LoadMenuIndirectW(res)
                want = menu_texts(menu) if menu else None
                if menu:
                    u.DestroyMenu(menu)
            if want is None:
                continue
            if x["type"] == "MESSAGETABLE":
                a, b = ([t for t in s] for s in (got[1], want))
                ok = sum(p == q or not q for p, q in zip(a, b))
                same["messages"] += ok
                other["messages"] += len(a) - ok
                for p, q in zip(a, b):
                    if p != q and q and shown < 4:
                        shown += 1
                        print("message:", f.name, repr(p[:90]), repr(q[:90]))
            elif sorted(got[1]) == sorted(want):
                same[x["type"]] += 1
            else:
                other[x["type"]] += 1
                print("different:", f.name, x["type"], x["name"], got[1][:3], want[:3])
        if module:
            k.FreeLibrary(module)
    print("files", len(files), "| fit", dict(fit), "| do not fit", dict(not_fit), "| same as Windows", dict(same), "| different", dict(other), "| other types, unknown content", unknown.most_common(14))


main(int(sys.argv[1]), sys.argv[2:])
