"""Lab only: compare our signature check with the list written by lab/oracle_signature.ps1 (Windows' own answer).
  py -3.14 lab/oracle_signature.py compare LIST
  py -3.14 lab/oracle_signature.py copies LIST FOLDER   (changed copies of 40 listed files; originals only read)"""
import collections
import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import authenticode, pe  # noqa: E402

EXPECTED = {"Valid": "match", "HashMismatch": "mismatch"}


def rows(path):
    for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
        yield line.split("\t", 3)


def compare(path):
    table, names, different = collections.Counter(), collections.Counter(), []
    for kind, status, cn, file in rows(path):
        try:
            data = pathlib.Path(file).read_bytes()
        except OSError:
            table[(status, "file not readable")] += 1
            continue
        res = authenticode.check(data, pe.parse(data)) or {"status": "not a PE file", "reason": ""}
        table[(status, res["status"])] += 1
        if EXPECTED.get(status) != res["status"]:
            different.append(f"{status} / {res['status']} ({res['reason']}): {file}")
        if cn and res.get("signer_name"):
            names["equal" if cn == res["signer_name"] else "different"] += 1
    print("Windows says / ForensicsRE says: files")
    for (a, b), n in sorted(table.items()):
        print(f"  {a} / {b}: {n}")
    print("signer name:", dict(names))
    print("not equal:", len(different))
    for line in different[:40]:
        print("  " + line)


def copies(path, folder):
    out = pathlib.Path(folder)
    out.mkdir(parents=True)
    picked = [pathlib.Path(r[3]) for r in rows(path) if r[1] == "Valid" and pathlib.Path(r[3]).stat().st_size < 1 << 20][::20][:40]
    for i, src in enumerate(picked):
        data = src.read_bytes()
        opt = struct.unpack_from("<I", data, 0x3C)[0] + 24
        ent = opt + (112 if struct.unpack_from("<H", data, opt)[0] == 0x20B else 96) + 32
        off = struct.unpack_from("<I", data, ent)[0]
        variants = {"same": data, "byte": data[:0x4E] + bytes([data[0x4E] ^ 0x20]) + data[0x4F:],
                    "last": data[:off - 1] + bytes([data[off - 1] ^ 1]) + data[off:],
                    "checksum": data[:opt + 64] + bytes([data[opt + 64] ^ 0xFF]) + data[opt + 65:],
                    "added": data + b"12345678"}
        for label, blob in variants.items():
            (out / f"{i:02d}-{label}{src.suffix}.bin").write_bytes(blob)
    print(len(picked), "files,", len(picked) * 5, "copies")


if __name__ == "__main__":
    compare(sys.argv[2]) if sys.argv[1] == "compare" else copies(sys.argv[2], sys.argv[3])
