"""LAB ONLY: self-check of the ELF file selection in lab/falsealarm_scan.py (6e-1). Run on Linux first.

Not part of the product. Builds a small throw-away tree in a temporary folder (hand-built ELF files from
tests/builders.py, a text file, a hard link, a FIFO and symbolic links), runs walk_elf_files() on it, and
checks every count. Nothing outside the temporary folder is read or written; the folder is deleted at the end.

    python3 lab/elf_scan_selfcheck.py

Prints PASS or FAIL per check and exits 1 if any check fails. On Windows a normal user cannot create symbolic
links (WinError 1314) or FIFOs, so those checks are printed as SKIPPED there.
"""
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "lab")]

from builders import build_elf  # noqa: E402
import falsealarm_scan as scan  # noqa: E402

results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))


def skipped(name, why):
    print(f"SKIPPED  {name}  ({why})")


def try_symlink(target, link, is_dir=False):
    try:
        os.symlink(target, link, target_is_directory=is_dir)
        return True
    except (OSError, NotImplementedError):
        return False


def main():
    base = Path(os.path.realpath(tempfile.mkdtemp(prefix="forensicsre-elfcheck-")))
    try:
        tree, outside = base / "tree", base / "outside"
        (tree / "sub").mkdir(parents=True)
        outside.mkdir()
        elf = build_elf()
        for p in (tree / "a.so", tree / "noname", tree / "sub" / "c", outside / "o"):
            p.write_bytes(elf)
        (tree / "notes.txt").write_text("not a program\n")
        os.link(tree / "a.so", tree / "a_hardlink")

        fifo = hasattr(os, "mkfifo")
        if fifo:
            os.mkfifo(tree / "a_fifo")
        links = all([try_symlink(tree / "a.so", tree / "link_to_a"),
                     try_symlink(tree / "link_to_a", tree / "link_chain"),
                     try_symlink(outside / "o", tree / "link_outside"),
                     try_symlink(tree / "gone", tree / "link_broken"),
                     try_symlink(outside, tree / "sub" / "dirlink", is_dir=True),
                     try_symlink(tree, base / "tree_link", is_dir=True)])

        files, denied, sel = scan.walk_elf_files([tree], excludes=[])
        real = {os.path.realpath(f) for f in files}
        inodes = {(os.stat(f).st_dev, os.stat(f).st_ino) for f in files}
        print(f"Candidates: {sorted(os.path.relpath(f, base) for f in files)}")
        print(f"Selection: {sel}\n")

        check("3 candidates: a.so (or its hard link), noname, sub/c", len(files) == 3 and len(inodes) == 3,
              f"{len(files)} files, {len(inodes)} real files")
        check("hard link counted once", sel.get("hard_link_already_counted") == 1, str(sel.get("hard_link_already_counted")))
        check("text file not taken (no ELF magic)", sel.get("not_elf") == 1, str(sel.get("not_elf")))
        check("nothing from the outside folder", not any(r.startswith(os.path.realpath(outside)) for r in real))
        check("no folder could not be listed", not denied, str(denied))
        if fifo:
            check("FIFO skipped without hanging", sel.get("not_a_regular_file") == 1, str(sel.get("not_a_regular_file")))
        else:
            skipped("FIFO skipped without hanging", "os.mkfifo is not available on this system")
        if links:
            check("4 file links seen (the folder link is not a file link)", sel.get("links_seen") == 4, str(sel.get("links_seen")))
            check("link and link chain to a counted file skipped", sel.get("link_to_counted_file") == 2,
                  str(sel.get("link_to_counted_file")))
            check("link to a file outside the folders skipped", sel.get("link_outside_folders") == 1,
                  str(sel.get("link_outside_folders")))
            check("broken link skipped", sel.get("link_broken") == 1, str(sel.get("link_broken")))
            check("linked folder not entered", not any("dirlink" in f for f in files))
            check("no link followed (every target was counted or outside)", sel.get("link_followed_once", 0) == 0,
                  str(sel.get("link_followed_once", 0)))
            files2, _, sel2 = scan.walk_elf_files([tree, base / "tree_link"], excludes=[])
            check("a second folder that is a link to the first adds nothing (like /usr/sbin -> bin)",
                  len(files2) == 3 and sel2.get("top_folder_already_covered") == 1,
                  f"{len(files2)} files, {sel2.get('top_folder_already_covered')}")
        else:
            skipped("symbolic link checks (7)", "this system does not let a normal user create symbolic links")

        # 6e-3: the record of one ELF file keeps exports, sections, indicator values and the ELF facts.
        rec_file = base / "record_check.so"
        rec_file.write_bytes(build_elf(imports=("dlsym", "puts"), exports=[("readdir", 0), ("fopen", 8)],
                                       text=b"\x90" * 16 + b"see http://example.org/help and 10.1.2.3\x00"))
        scan._init_worker()
        rec = scan.analyze_one(str(rec_file))
        print(f"\nRecord keys: {sorted(rec)}")
        check("record analyzed", rec.get("status") == "analyzed", rec.get("status"))
        check("exports saved", rec.get("exports") == ["fopen", "readdir"] and rec.get("exports_total") == 2,
              str(rec.get("exports")))
        names = [s["name"] for s in rec.get("sections", [])]
        check("section names, flags and entropy saved", ".text" in names and
              all({"name", "size", "flags", "entropy"} <= set(s) for s in rec.get("sections", [])), str(names))
        ind = rec.get("indicators", {})
        check("indicator values saved", "http://example.org/help" in ind.get("values", {}).get("url", []) and
              "10.1.2.3" in ind.get("values", {}).get("ip", []), str(ind.get("values")))
        check("ELF facts saved", rec.get("elf", {}).get("machine") is not None and
              rec.get("elf", {}).get("stripped") is not None and "incomplete_steps" in rec, str(rec.get("elf")))
    finally:
        shutil.rmtree(base, ignore_errors=True)
    failed = results.count(False)
    print(f"\nSELF-CHECK: {len(results) - failed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
