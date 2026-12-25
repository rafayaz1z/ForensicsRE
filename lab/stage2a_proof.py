"""LAB ONLY. Proof for Stage 2a (picture containers): runs forensicsre.engines.image.parse on hand-built files
(tests/image_builders.py) and hostile variants, and prints what each reader found. Reads nothing outside the project
and writes only the --out file.

    py -3.14 lab/stage2a_proof.py [--out docs/oracle/<name>.txt]       (python3 on Ubuntu)
"""
import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
lines = []


def out(t=""):
    lines.append(t)
    print(t.encode(sys.stdout.encoding or "utf-8", "backslashreplace").decode(sys.stdout.encoding or "utf-8"))


def main():
    import image_builders as B
    from forensicsre.engines import image
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    a = ap.parse_args()
    thumb = B.jpeg(width=16, height=12, comment=None)
    samples = {
        "jpeg full (EXIF all IFDs, thumbnail, XMP, JUMBF, PE appended)": (B.jpeg(
            exif=B.tiff(**B.EXIF_FULL, thumbnail=thumb), xmp="<x:xmpmeta>CreatorTool</x:xmpmeta>",
            jumbf=b"JP\x00\x00jumbc2pa.manifest", appended=b"MZ\x90\x00" + bytes(100)), "photo.jpg"),
        "jpeg progressive, big-endian EXIF": (B.jpeg(progressive=True, exif=B.tiff(order="MM", **B.EXIF_FULL)), "p.jpg"),
        "png text chunks, eXIf, tIME, ZIP appended": (B.png(texts=[("Software", "TestPaint 3")],
                                                            itexts=[("parameters", "a cat")], exif=B.tiff(),
                                                            time=(2026, 12, 1, 10, 0, 0),
                                                            appended=b"PK\x03\x04" + bytes(40)), "x.png"),
        "png bad CRC, PLTE after IDAT": (B.png(bad_crc=True, plte_after_idat=True), "y.png"),
        "gif comment, script appended": (B.gif(comment=b"hello", appended=b"#!/bin/sh\n"), "g.gif"),
        "bmp": (B.bmp(), "b.bmp"), "webp EXIF+XMP": (B.webp(exif=B.tiff(), xmp="<x:xmpmeta/>"), "w.webp"),
        "tiff file": (B.tiff(ifd0=[(0x0100, 3, [300]), (0x0101, 3, [200]), (0x010F, 2, "T")]), "t.tif"),
        "HOSTILE: IFD loop (IFD1 -> IFD0)": (B.jpeg(exif=B.tiff(**dict(B.EXIF_FULL, ifd1=[(0x100, 3, [1])]),
                                                                  loop="ifd1_next")), "loop.jpg"),
        "HOSTILE: Interop pointer back to IFD0": (B.jpeg(exif=B.tiff(**B.EXIF_FULL, loop="interop_to_ifd0")),
                                                  "loop2.jpg"),
        "HOSTILE: 65535 IFD entries claimed": (B.jpeg(exif=B.tiff(huge_count=True)), "huge.jpg"),
        "HOSTILE: value 2 GB outside the block": (B.jpeg(exif=B.tiff(outside_value=True)), "out.jpg"),
        "HOSTILE: PNG chunk claims 2 GB": (B.png()[:33] + B.chunk(b"tEXt", b"k\x00v", length=0x7FFFFFF0)
                                          + B.png()[33:], "big.png"),
        "HOSTILE: name .jpg, content PE": (b"MZ\x90\x00" + bytes(300), "invoice.jpg"),
        "HOSTILE: JPEG cut in half": (B.jpeg(exif=B.tiff(**B.EXIF_FULL))[:300], "half.jpg"),
    }
    for label, (data, name) in samples.items():
        t0 = time.monotonic()
        r = image.parse(data, name=name)
        ms = (time.monotonic() - t0) * 1000
        out(f"== {label}  ({len(data)} bytes, name {name}, {ms:.1f} ms)")
        out(f"   detected {r['detected']}, ok {r['ok']}, size {r['width']}x{r['height']}, error {r['error']}")
        for ex in r["exif"]:
            out(f"   EXIF ({ex['byte_order']}): IFDs {sorted(ex['ifds'])}, Make {ex['tags'].get('IFD0.Make')!r}, "
                f"DateTimeOriginal {ex['tags'].get('EXIF.DateTimeOriginal')!r}, thumbnail {ex['thumbnail']}")
        for key in ("frame", "progressive", "restart_markers", "thumbnail", "c2pa", "crc_errors", "order_problems",
                    "time"):
            if key in r and r[key] not in (None, [], False, 0):
                out(f"   {key}: {r[key]}")
        if r["texts"]:
            out("   texts: " + ", ".join(f"{t['chunk']} {t['keyword']}={t['text'][:30]!r}" for t in r["texts"]))
        if r["xmp"]:
            out(f"   XMP packets: {len(r['xmp'])}")
        if r["appended"]:
            out(f"   appended: {r['appended']}")
        if r["name_check"]:
            out(f"   name check: {r['name_check']}")
        for w in r["warnings"][:4]:
            out(f"   warning: {w}")
        for s in r["incomplete_steps"][:4]:
            out(f"   incomplete: {s}")
    if a.out:
        Path(a.out).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
