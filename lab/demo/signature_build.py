"""Demo scenario 5, signature part: two copies of a harmless signed Windows program in lab/demo (git-ignored).
  program_signed.bin    an exact copy
  program_changed.bin   the same copy with ONE changed byte (one letter of the old "This program ..." text)
The original is only read, nothing is run, and an existing copy is never overwritten (Windows updates may change the
original later, so the hashes of the copies are kept in lab/demo/programs.sha256).
  py -3.14 lab/demo/signature_build.py [SOURCE]"""
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = r"C:\Windows\System32\SndVol.exe"
TEXT = b"This program cannot be run in DOS mode"


def changed(data: bytes) -> tuple:
    """(copy with one byte changed, offset): the T of the DOS text becomes t."""
    pos = data.find(TEXT, 0, 0x400)
    if pos < 0:
        raise ValueError("the DOS text was not found; nothing was written")
    return data[:pos] + b"t" + data[pos + 1:], pos


def build(source, folder) -> list:
    data = Path(source).read_bytes()
    other, pos = changed(data)
    lines = []
    for name, blob in (("program_signed.bin", data), ("program_changed.bin", other)):
        with open(Path(folder) / name, "xb") as handle:      # x: refuse to overwrite
            handle.write(blob)
        lines.append(f"{hashlib.sha256(blob).hexdigest()}  {name}")
    with open(Path(folder) / "programs.sha256", "x", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")
    return lines + [f"changed byte: offset {pos} (T to t), {len(data)} bytes in both"]


if __name__ == "__main__":
    print("\n".join(build(sys.argv[1] if len(sys.argv) > 1 else SOURCE, HERE)))
