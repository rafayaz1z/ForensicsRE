"""The Ubuntu packages inside snaps (vx-05, gap G58). A snap is a sealed box; its maker writes into snap/manifest.yaml which packages of which Ubuntu
release were put in, and the base snaps (core22, core24 ...) carry the whole list in usr/share/snappy/dpkg.list.

Analogy: reading the list of ingredients on each sealed meal and comparing it with the recall notices for exactly that year's ingredients.
Read from the mounted snap, or out of the .snap file on a copy of a disk (engines/disk/squashfs.py). Nothing is started or mounted.
"""
from __future__ import annotations

import json
import os
import re
import struct
from pathlib import Path

from ..disk import squashfs

RELEASES = {"16.04": "xenial", "18.04": "bionic", "20.04": "focal", "22.04": "jammy", "24.04": "noble", "26.04": "resolute"}
# snaps whose own version is the version of a well-known program
KNOWN = {"firefox": ("mozilla", "firefox"), "thunderbird": ("mozilla", "thunderbird"), "chromium": ("google", "chrome"), "snapd": ("canonical", "snapd"), "vlc": ("videolan", "vlc_media_player"),
         "gimp": ("gimp", "gimp"), "cups": ("openprinting", "cups"), "node": ("nodejs", "node.js"), "lxd": ("canonical", "lxd"), "docker": ("docker", "docker"), "nextcloud": ("nextcloud", "nextcloud_server")}
MANIFEST, LIST, ABOUT = "snap/manifest.yaml", "usr/share/snappy/dpkg.list", "meta/snap.yaml"
MAX_TEXT = 8 << 20


def packages(manifest: str, listed: str) -> dict:
    """{package: [(version, processor, source)]} from the two texts."""
    out = {}
    for line in listed.splitlines():
        found = re.match(r"ii\s+([a-z0-9][a-z0-9+.-]*)(?::\w+)?\s+(\S+)\s+(\w+)", line)
        if found:
            out.setdefault(found[1], []).append((found[2], found[3], found[1]))
    inside = False
    for line in manifest.splitlines():
        if re.match(r"\S", line) and not line.startswith("-"):
            inside = line.startswith("primed-stage-packages:")
        elif inside and (found := re.fullmatch(r"\s*-\s*['\"]?([a-z0-9][a-z0-9+.-]*)(?::\w+)?=([^'\"\s]+)['\"]?\s*", line)):
            row = (found[2], "", found[1])
            if row[0] not in [v[0] for v in out.get(found[1], [])]:
                out.setdefault(found[1], []).append(row)
    return out


def _value(text: str, key: str) -> str:
    found = re.search(rf"(?m)^{key}:[ \t]*['\"]?([^'\"\r\n]*?)['\"]?[ \t]*\r?$", text)
    return found[1] if found else ""


def describe(read) -> dict:
    """read(path) -> text or None, for one snap."""
    about, manifest, listed = (read(p) or "" for p in (ABOUT, MANIFEST, LIST))
    base = _value(about, "base") or _value(manifest, "base")
    number = _value(manifest, "snapcraft-os-release-version-id") or (f"{found[1]}.04" if (found := re.fullmatch(r"core(\d\d)", base)) else "")
    return {"version": _value(about, "version"), "base": base if base != "null" else "", "release": RELEASES.get(number, number), "packages": packages(manifest, listed),
            "named": "manifest and package list" if listed and manifest else "package list" if listed else "manifest" if "primed-stage-packages:" in manifest else ""}


def _folder(folder: Path):
    def read(path):
        try:
            with open(folder / path, "rb") as handle:
                return handle.read(MAX_TEXT).decode("utf-8", "replace")
        except OSError:
            return None
    return read


def _active(system: Path) -> dict:
    """{name: revision} of the revisions in use: the links under /snap, or the state file of snapd when it can be read."""
    out = {}
    for link in sorted((system / "snap").glob("*/current")):
        try:
            out[link.parent.name] = link.read_text(encoding="utf-8").strip() if link.is_file() and not link.is_symlink() else Path(os.readlink(link)).name
        except OSError:
            continue
    try:
        state = json.loads((system / "var/lib/snapd/state.json").read_text(encoding="utf-8"))
        for name, row in state.get("data", {}).get("snaps", {}).items():
            if isinstance(row, dict) and row.get("current") not in (None, "unset"):
                out.setdefault(name, str(row["current"]))
    except (OSError, ValueError, AttributeError):
        pass
    return out


def read(system) -> tuple:
    """([{"name", "revision", "version", "base", "release", "packages", "from"}], notes) of the snaps in use on the system under this folder."""
    system, out, notes = Path(system), [], []
    active, files = _active(system), {}
    for path in (system / "var/lib/snapd/snaps").glob("*.snap") if (system / "var/lib/snapd/snaps").is_dir() else ():
        name, _, revision = path.stem.rpartition("_")
        files.setdefault(name, {})[revision] = path
    for name in sorted({*active, *files}):
        revision, guessed = active.get(name, ""), False
        if not revision:
            revision, guessed = max(files[name], key=lambda r: int(r) if r.isdigit() else 0), True
        row = {"name": name, "revision": revision, "version": "", "base": "", "release": "", "packages": {}, "named": "", "from": ""}
        folder, packed = system / "snap" / name / revision, files.get(name, {}).get(revision)
        if (folder / ABOUT).is_file():
            row.update(describe(_folder(folder)), **{"from": "mounted snap"})
        elif packed:
            try:
                with open(packed, "rb") as handle:
                    image = squashfs.Image(handle)
                    row.update(describe(lambda p: None if (data := image.read(p)) is None else data[:MAX_TEXT].decode("utf-8", "replace")), **{"from": f"file {packed.name}"})
            except (OSError, ValueError, struct.error, IndexError) as exc:
                notes.append(f"the snap {name} could not be read: {getattr(exc, 'strerror', None) or exc}")
        else:
            notes.append(f"the snap {name} is neither mounted here nor there as a file, so its version is not known")
        if guessed:
            notes.append(f"which revision of {name} is in use is not recorded here; the highest one ({revision}) was read")
        out.append(row)
    return out, notes
