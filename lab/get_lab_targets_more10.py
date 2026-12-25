"""LAB ONLY (reva-more-10, Ubuntu VM): lab targets for item 10, unpacked in FOLDER, nothing installed, never run on the host.
   python3 -I lab/get_lab_targets_more10.py FOLDER
ISC dhcrelay (Debian package isc-dhcp-relay), official MongoDB server builds 8.0, 4.0 and 3.4 (generic). Prints each download's SHA-256."""
import hashlib
import io
import re
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path


def get(url: str) -> bytes:
    data = urllib.request.urlopen(url, timeout=600).read()
    print(f"{hashlib.sha256(data).hexdigest()}  {url.rsplit('/', 1)[1]}  {len(data):,} bytes")
    return data


def deb_into(data: bytes, root: Path) -> None:
    at = 8
    while at < len(data):
        size = int(data[at + 48:at + 58])
        if data[at:at + 8] == b"data.tar":
            with tarfile.open(fileobj=io.BytesIO(data[at + 60:at + 60 + size]), mode="r:*") as box:
                box.extractall(root, filter="data")
        at += 60 + size + (size & 1)


def main(folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    pool = "https://deb.debian.org/debian/pool/main/i/isc-dhcp/"
    page = urllib.request.urlopen(pool, timeout=120).read().decode()
    name = sorted(re.findall(r'href="(isc-dhcp-relay_[^"]*_amd64\.deb)"', page))[-1]
    deb_into(get(pool + name), folder / "relay")
    for url in ("https://fastdl.mongodb.org/linux/mongodb-linux-x86_64-ubuntu2404-8.0.4.tgz",
                "https://fastdl.mongodb.org/linux/mongodb-linux-x86_64-4.0.28.tgz", "https://fastdl.mongodb.org/linux/mongodb-linux-x86_64-3.4.24.tgz"):
        with tarfile.open(fileobj=io.BytesIO(get(url)), mode="r:gz") as box:
            box.extractall(folder, filter="data")
    print(subprocess.run(["find", str(folder), "-name", "dhcrelay", "-o", "-name", "mongod"], capture_output=True, text=True).stdout)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
