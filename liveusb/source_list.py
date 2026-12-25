"""The Debian packages in one live ISO, the sources they were made from, and the offer of these sources (docs/LIVEUSB_SOURCES.md).

    source_list.py --boot-packages BUILD-LOG                        prints NAME=VERSION of the boot loader packages
    source_list.py QUERY LISTED SHOW ISO-NAME RELEASE [--markdown]  prints the list (plain text, or the tables of the document)

QUERY is the output of dpkg-query in the finished system with FORMAT below (tab separated), LISTED the ISO's live/filesystem.packages, SHOW the output of `apt-cache show` for the boot
loader packages: live-build installs those, copies their files into the ISO and removes them again, so dpkg does not know them afterwards.
build.sh calls both. A row that cannot be read stops the build: a list with holes would be a wrong promise."""
import re
import sys
from pathlib import Path
from urllib.parse import quote

FORMAT = r"${Package}\t${Version}\t${source:Package}\t${source:Version}\t${Built-Using}\t${Static-Built-Using}\n"
BOOT = ("isolinux", "syslinux-common", "grub-common", "grub-efi-amd64-bin", "grub-efi-amd64-unsigned", "grub-efi-amd64-signed", "shim-signed", "shim-unsigned", "shim-helpers-amd64-signed")
OFFER = """The live ISO contains programs of the Debian project. Many of them are under the GNU General Public License (GPL),
version 2 or 3, or the GNU Lesser General Public License (LGPL). They were not changed: they are the packages that Debian built.

You have the right to their complete source code:

1. Download it at no charge from the Debian snapshot archive. The list names the exact source version and its link.
2. Or ask for it. This written offer is valid for at least three years from the day you received the ISO, and for as long as
   ForensicsRE offers this ISO or support for it. Anybody who has the ISO or this text may use it: write to the address in SECURITY.md
   (in the ISO: /opt/forensicsre/SECURITY.md) and name the ISO. You get the complete corresponding source code of the GPL and LGPL
   programs in it, by download or on a usual data medium, for no more than the cost of copying and sending it.

ForensicsRE itself is under the Apache License 2.0; its source is the ISO's folder /opt/forensicsre. In the running live system the licence
of each package stands in /usr/share/doc/PACKAGE/copyright and the texts of the GPL and LGPL in /usr/share/common-licenses; the licences of
the boot loader packages stand in debian/copyright of their sources. The programs come without any warranty."""


def parse_query(text: str) -> list:
    """(package, version, source, source version, built-using) of every line."""
    rows = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) != 6 or not all(parts[:4]):
            raise ValueError(f"not a package line: {line!r}")
        rows.append((*parts[:4], ", ".join(p for p in parts[4:] if p)))
    if not rows:
        raise ValueError("no packages")
    return rows


def only(rows: list, listed: str) -> list:
    """The rows of the packages that are in the ISO's file system (live/filesystem.packages: name, version)."""
    names = dict(line.replace(":amd64", "").split("\t")[:2] for line in listed.splitlines() if line.strip())
    got = [r for r in rows if names.get(r[0]) == r[1]]
    if not names or len(got) != len(names):
        raise ValueError(f"packages of the ISO without a source: {sorted(set(names) - {r[0] for r in got})}")
    return got


def parse_show(text: str) -> list:
    """The same rows from `apt-cache show` (one paragraph for each package)."""
    rows = []
    for block in re.split(r"\n\s*\n", text.strip()):
        f = dict(re.findall(r"(?m)^([A-Za-z-]+): (.*)$", block))
        if not f.get("Package") or not f.get("Version"):
            raise ValueError(f"not a package paragraph: {block[:80]!r}")
        source, version = re.fullmatch(r"(\S+)(?: \((\S+)\))?", f.get("Source", f["Package"])).groups()
        rows.append((f["Package"], f["Version"], source, version or f["Version"], ", ".join(f[k] for k in ("Built-Using", "Static-Built-Using") if k in f)))
    return rows


def boot_packages(log: str) -> list:
    """NAME=VERSION of the boot loader packages that the build log says were set up."""
    seen = {m[1]: m[2] for m in re.finditer(r"(?m)^Setting up ([^\s:]+)(?::\S+)? \((\S+)\) \.\.\.", log)}
    got = [f"{n}={seen[n]}" for n in BOOT if n in seen]
    if not got:
        raise ValueError("no boot loader package in the build log")
    return got


def sources(rows: list) -> dict:
    """(source, version): the packages made from it, or built with parts of it."""
    out = {}
    for package, _, source, version, using in rows:
        out.setdefault((source, version), set()).add(package)
        for name, ver in re.findall(r"(\S+) \(= (\S+)\)", using):
            out.setdefault((name, ver), set()).add(f"{package} (built with it)")
    return {k: sorted(v) for k, v in sorted(out.items())}


def link(source: str, version: str) -> str:
    return f"https://snapshot.debian.org/package/{quote(source, safe='~')}/{quote(version, safe='~')}/"


def page(system: list, boot: list, iso: str, release: str) -> str:
    out = [f"Debian packages and sources of {iso}", "", *release.split(), "", OFFER, "", f"== Packages in the live system ({len(system)}): package, version, source, source version", ""]
    out += ["\t".join(r[:4]) for r in sorted(system)]
    out += ["", f"== Boot loader packages, files copied into the ISO ({len(boot)})", ""] + ["\t".join(r[:4]) for r in sorted(boot)]
    src = sources(system + boot)
    out += ["", f"== Sources ({len(src)}): source, version, link, used for", ""]
    out += ["\t".join((s, v, link(s, v), ", ".join(p))) for (s, v), p in src.items()]
    return "\n".join(out) + "\n"


def markdown(system: list, boot: list) -> str:
    src = sources(system + boot)
    out = [f"## Sources ({len(src)})", "", "| Source | Version | Used for | Source files |", "|---|---|---|---|"]
    out += [f"| {s} | {v} | {', '.join(p)} | [link]({link(s, v)}) |" for (s, v), p in src.items()]
    for title, rows in ((f"## Packages in the live system ({len(system)})", system), (f"## Boot loader packages, files copied into the ISO ({len(boot)})", boot)):
        out += ["", title, "", "| Package | Version | Source | Source version |", "|---|---|---|---|"] + ["| " + " | ".join(r[:4]) + " |" for r in sorted(rows)]
    return "\n".join(out) + "\n"


def main(argv: list) -> int:
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    if argv[:1] == ["--boot-packages"]:
        print("\n".join(boot_packages(Path(argv[1]).read_text(encoding="utf-8", errors="replace"))))
        return 0
    query, listed, show, release = (Path(argv[i]).read_text(encoding="utf-8") for i in (0, 1, 2, 4))
    system, boot = only(parse_query(query), listed), parse_show(show)
    print(markdown(system, boot) if "--markdown" in argv else page(system, boot, argv[3], release), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
