"""Lab: write the SHA-256 values of lab/demo_files/files.sha256 again after sample files were rebuilt; prints what changed.   py -3.14 lab/update_sums.py"""
import hashlib
from pathlib import Path

listing = Path(__file__).resolve().parent / "demo_files" / "files.sha256"
rows = []
for line in listing.read_text(encoding="utf-8").splitlines():
    old, name = line.split("  ", 1)
    new = hashlib.sha256((listing.parent / name).read_bytes()).hexdigest()
    rows.append(f"{new}  {name}")
    if new != old:
        print("changed:", name)
listing.write_text("\n".join(rows) + "\n", encoding="utf-8", newline="\n")
