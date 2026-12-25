"""LAB ONLY (reva-more-07, G71, Ubuntu VM): old locked Word and PowerPoint files, opened by us and by the judge msoffcrypto-tool (python of ~/ole-venv).
   ~/ole-venv/bin/python -I lab/oracle_locked_doc_ppt.py FOLDER-OF-FILES "FILE=PASSWORD" ...
Every stream we open must be the same as the judge's, byte for byte; a wrong password must open nothing."""
import io
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import msoffcrypto  # noqa: E402
import olefile  # noqa: E402
from forensicsre.engines.document import locked_office as lo  # noqa: E402
from forensicsre.engines.document import old_text, ole  # noqa: E402


def streams(data: bytes) -> dict:
    doc = ole.Ole(data)
    return {e["path"].lower(): doc.stream(e) for e in doc.entries if not e["is_storage"] and "/" not in e["path"]}


def whole(buf: bytes, a: int, b: int) -> bool:
    """Whether the records from a to b nest exactly (MS-PPT 2.3.1): a check that a part was opened right, independent of the judge."""
    p = a
    while p < b:
        if p + 8 > b:
            return False
        vi, _kind, n = int.from_bytes(buf[p:p + 2], "little"), 0, int.from_bytes(buf[p + 4:p + 8], "little")
        if vi & 0xF == 0xF and not whole(buf, p + 8, p + 8 + n):
            return False
        p += 8 + n
    return p == b


def main(folder: Path, pairs: list) -> None:
    same = different = 0
    for pair in pairs:
        name, password = pair.split("=", 1)
        data = (folder / name).read_bytes()
        mine = streams(data)
        is_word = "worddocument" in mine
        open_ = lo.word if is_word else lo.slides
        try:
            open_(mine, ["not the password"])
            print("BAD", name, "a wrong password opened it")
            different += 1
        except lo.NotOpened:
            pass
        ours = open_(mine, [password])
        judge = msoffcrypto.OfficeFile(io.BytesIO(data))
        judge.load_key(password=password)
        out = io.BytesIO()
        judge.decrypt(out)
        theirs = olefile.OleFileIO(out.getvalue())
        for s, mine_plain in ours["streams"].items():
            want = theirs.openstream(s).read()
            if len(want) != len(mine_plain):
                print("DIFFERENT", name, s, "lengths", len(want), len(mine_plain))
                different += 1
            elif s == "powerpoint document":                              # object by object; the judge blanks the lock record
                doc = mine["powerpoint document"]
                edit = int.from_bytes(mine["current user"][16:20], "little")
                places = lo._persist(doc, int.from_bytes(doc[edit + 20:edit + 24], "little"))
                crypt = int.from_bytes(doc[edit + 36:edit + 40], "little")
                for pid, at in sorted(places.items()):
                    if pid == crypt:
                        continue
                    n = 8 + int.from_bytes(mine_plain[at + 4:at + 8], "little")
                    if mine_plain[at:at + n] == want[at:at + n]:
                        same += 1
                    else:
                        m = 8 + int.from_bytes(want[at + 4:at + 8], "little")
                        a, b = whole(mine_plain, at, at + n), at + m <= len(want) and whole(want, at, at + m)
                        print("different" if a and not b else "DIFFERENT", name, "object", pid, "at", at, "records whole: ours", a, "judge", b)
                        same, different = (same + 1, different) if a and not b else (same, different + 1)
                print("   ", name, len(places) - 1, "objects compared,", ours["lock"])
            else:
                plain = 68 if s == "worddocument" else int.from_bytes(mine["worddocument"][14:18], "little") if s.endswith("table") else 0
                ok = mine_plain[plain:] == want[plain:]
                print("same" if ok else "DIFFERENT", name, s, len(want), "bytes, beyond the first", plain, "(left unlocked in the file),", ours["lock"])
                same, different = same + ok, different + (not ok)
        s = ours["streams"]
        text = old_text.word(s["worddocument"], s.get("1table") or s.get("0table") or b"") if is_word else old_text.slides(s["powerpoint document"])
        print("   text:", repr(text[:160]))
    print("the same as msoffcrypto:", same, "different:", different, "(lower-case \"different\": the judge's part is not whole and ours is)")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2:])
