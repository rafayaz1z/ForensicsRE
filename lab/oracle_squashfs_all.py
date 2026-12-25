"""LAB ONLY (reva-final-11, Ubuntu VM): every file of a squashfs image, read by us, against the folder mksquashfs made it from.   python3 lab/oracle_squashfs_all.py IMAGE FOLDER ..."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.disk import squashfs  # noqa: E402

for image, folder in zip(sys.argv[1::2], sys.argv[2::2]):
    with open(image, "rb") as handle:
        box, same, bad, size = squashfs.Image(handle), 0, 0, 0
        for here, _dirs, files in os.walk(folder):
            for name in files:
                path = Path(here) / name
                if path.is_symlink() or not path.is_file():
                    continue
                want = path.read_bytes()
                ok = box.read(path.relative_to(folder).as_posix()) == want
                same, bad, size = same + ok, bad + (not ok), size + len(want)
        print(Path(image).name, box.kind, "files the same", same, "different", bad, "bytes", size)
