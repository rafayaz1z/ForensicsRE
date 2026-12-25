"""Lab only: compare our .NET listing with the dump of lab/oracle_dotnet.ps1, line by line.
  py -3.14 lab/oracle_dotnet.py LIST DUMPFOLDER"""
import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import dotnet, pe  # noqa: E402

dotnet.code_text = lambda text, **_: text      # raw texts on both sides; the visible codes are tested elsewhere
dotnet.MAX_TEXT = 1 << 24


def esc(text):
    raw = text.encode("utf-16-le", "surrogatepass")
    return "".join(chr(c) if 0x20 <= c <= 0x7E and c != 0x5C else f"\\u{c:04x}" for c in struct.unpack(f"<{len(raw) // 2}H", raw))


def ours(path):
    data = pathlib.Path(path).read_bytes()
    p = dotnet.read(data, pe.parse(data), time_limit=600, max_methods=10 ** 7)
    for item in sorted((m for t in p.types for m in t["methods"]), key=lambda m: m["token"]):
        yield f"M {int(item['token'], 16):08x} {esc(p._member(6, item['owner'][1]))}"
        if not item["rva"] or item["impl"] & 3:
            continue
        try:
            for at, name, shown, value in p.instructions(item):
                name = name.split(" ")[0]
                if name.startswith("ldarg.") and name[-1].isdigit():
                    text = ""
                elif name == "ldstr":
                    text = f" {value:08x} {esc(shown[1:-1])}"
                elif name in ("ldc.r4", "ldc.r8"):
                    f, i, w = ("<f", "<I", 8) if name == "ldc.r4" else ("<d", "<Q", 16)
                    text = f" {struct.unpack(i, struct.pack(f, value))[0]:0{w}x}"
                elif name == "switch":
                    text = " " + ",".join(map(str, value)) if value else ""
                elif shown and isinstance(value, int) and dict(dotnet.ONE.values()).get(name, dict(dotnet.TWO.values()).get(name)) == "t":
                    text = f" {value:08x} {esc(shown)}"
                else:
                    text = f" {value}" if value is not None else ""
                yield f"I {at} {name}{text}"
            for flags, t0, tn, h0, hn, extra in p._body(item["rva"])[2]:
                yield f"E {flags} {t0} {tn} {h0} {hn}" + (f" {esc(p._token(extra, ''))}" if flags == 0 else f" {extra}" if flags == 1 else "")
        except dotnet.NotReadable as exc:
            yield f"could not be decoded: {exc}"


def main(listing, folder):
    total = methods = instructions = equal_files = files = 0
    for i, path in enumerate(pathlib.Path(listing).read_text(encoding="utf-8").splitlines()):
        want = (pathlib.Path(folder) / f"{i:03d}.txt").read_text(encoding="utf-8").split("\n")[:-1]
        try:
            got = list(ours(path))
        except dotnet.NotReadable as exc:
            print(f"NOT READ {path}: {exc}")
            continue
        files += 1
        different = [(a, b) for a, b in zip(want, got) if a != b]
        total += len(want)
        methods += sum(1 for x in want if x[:2] == "M ")
        instructions += sum(1 for x in want if x[:2] == "I ")
        if not different and len(want) == len(got):
            equal_files += 1
        else:
            print(f"DIFFERENT {path}: {len(different)} lines, {len(want)} against {len(got)}")
            for a, b in different[:3]:
                print(f"   .NET: {a[:230]}\n   ours: {b[:230]}")
    print(f"files equal: {equal_files} of {files}; lines compared {total}; methods {methods}; instructions {instructions}")


if __name__ == "__main__":
    main(*sys.argv[1:3])
