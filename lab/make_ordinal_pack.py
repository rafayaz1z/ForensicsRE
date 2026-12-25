"""Lab: build the format pack "ordinal-names" (gap G2) from the export tables of this PC's own system DLLs, read with
our own PE reader. Some programs import functions of ws2_32, wsock32 and oleaut32 only by number (ordinal); the table
gives the name back.

Only numbers that mean the same function in the 64-bit (System32) and the 32-bit (SysWOW64) copy are kept. For ws2_32
only the classic Winsock numbers are kept (1-23, 51-57, 101-116, 151, 500): its higher numbers differ between Windows
builds (ws2_32 number 24 is FreeAddrInfoEx here and WSApSetPostRoutine in older builds).

    py -3.14 lab/make_ordinal_pack.py OUTDIR       writes OUTDIR/ordinals.json (the files read and their SHA-256 inside)
"""
import hashlib
import json
import platform
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import pe  # noqa: E402

DLLS = ("ws2_32.dll", "wsock32.dll", "oleaut32.dll")
WINSOCK_FIXED = set(range(1, 24)) | set(range(51, 58)) | set(range(101, 117)) | {151, 500}


def main():
    out, sources, tables = Path(sys.argv[1]), [], {}
    for dll in DLLS:
        both = []
        for folder in ("System32", "SysWOW64"):
            data = (Path("C:/Windows") / folder / dll).read_bytes()
            fs = pe.parse(data)["exports"]["functions"]
            sources.append({"file": f"{folder}\\{dll}", "sha256": hashlib.sha256(data).hexdigest(), "exports": len(fs)})
            both.append({f["ordinal"]: f["name"] for f in fs if f["name"]})
        keep = {n: name for n, name in both[0].items() if both[1].get(n) == name}
        if dll == "ws2_32.dll":
            keep = {n: name for n, name in keep.items() if n in WINSOCK_FIXED}
        tables[dll] = {str(n): keep[n] for n in sorted(keep)}
    doc = {"format": "forensicsre-ordinals/1", "made_from": f"Windows {platform.version()}, System32 and SysWOW64",
           "rule": "a number is kept only when both copies give it the same name; ws2_32: classic Winsock numbers only",
           "sources": sources, "tables": tables}
    (out / "ordinals.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8", newline="\n")
    print({k: len(v) for k, v in tables.items()})


if __name__ == "__main__":
    main()
