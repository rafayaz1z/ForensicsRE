"""LAB ONLY, runs in the Ubuntu VM: shellbags of hive files as JSON, read with hivexml (libhivex) and pyfwsi (libfwsi). None of our code.
  python3 oracle_shellbags_vm.py HIVE ... > out.json"""
import base64
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

import pyfwsi


def kids(node):
    return {n.get("name"): n for n in node.findall("node")}


def when(item, name):
    try:
        found = getattr(item, "get_" + name)()
        return found.isoformat() if found else None
    except (OSError, AttributeError):
        return None


def one(raw):
    found = pyfwsi.item_list()
    try:
        found.copy_from_byte_stream(raw + b"\0\0", ascii_codepage="cp1252")
    except OSError as exc:
        return {"class": "not read by libfwsi", "error": str(exc)[-120:]}
    item = found.get_item(0)
    row = {"class": type(item).__name__}
    for name in ("name", "location", "shell_folder_identifier", "identifier", "category", "known_folder_identifier"):
        try:
            row[name] = getattr(item, name)
        except (AttributeError, OSError):
            pass
    row["modified"] = when(item, "modification_time")
    for block in getattr(item, "extension_blocks", []):
        if type(block).__name__ == "file_entry_extension":
            row.update(long=block.long_name, created=when(block, "creation_time"), accessed=when(block, "access_time"), file=block.file_reference)
    return row


def main():
    out = {}
    for path in sys.argv[1:]:
        root = ET.fromstring(subprocess.run(["hivexml", path], capture_output=True, check=True).stdout).find("node")
        rows = {}
        def walk(node, bag):
            below = kids(node)
            for value in node.findall("value"):
                n = value.get("key") or ""
                if re.fullmatch(r"\d{1,9}", n):
                    text = value.get("value") or ""
                    raw = base64.b64decode(text) if value.get("encoding") == "base64" else text.encode()
                    child = below.get(n)
                    mtime = child.find("mtime") if child is not None else None
                    rows[f"{bag}\\{n}"] = {**one(raw[:int.from_bytes(raw[:2], "little")]), "written": mtime.text if mtime is not None else None}
                    if child is not None:
                        walk(child, f"{bag}\\{n}")
        for lead in ("", "Local Settings\\"):
            for shell in ("Shell", "ShellNoRoam"):
                node = root
                for part in f"{lead}Software\\Microsoft\\Windows\\{shell}\\BagMRU".split("\\"):
                    node = {k.lower(): v for k, v in kids(node).items()}.get(part.lower()) if node is not None else None
                if node is not None:
                    walk(node, "BagMRU")
        out[path.rsplit("/", 1)[-1]] = rows
    json.dump(out, sys.stdout)


main()
