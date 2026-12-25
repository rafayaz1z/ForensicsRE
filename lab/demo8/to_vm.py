"""LAB ONLY. Demo scenario 8: puts a copy of the tool into the Ubuntu VM (ssh name forensicsre-vm, folder ~/par2/show8), because the
live collector must run on the computer it lists, and that is the VM, never this PC. Only the program is sent, no case and no evidence.
Usage: py -3.14 lab/demo8/to_vm.py"""
import io
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PARTS = ("run.py", "forensicsre", "addons", "packs", "plugins", "connectors", "workers", "validators")


def main():
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as tar:
        for part in PARTS:
            tar.add(ROOT / part, part, filter=lambda t: None if "__pycache__" in t.name else t)
        count = len(tar.getnames())
    try:
        p = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "forensicsre-vm", "mkdir -p par2/show8 && tar -xf - -C par2/show8"],
                           input=data.getvalue(), capture_output=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"The VM did not answer ({type(exc).__name__}). Is the Ubuntu VM running?")
        return 1
    if p.returncode:
        print("The VM did not take the files:", p.stderr.decode("utf-8", "replace").strip()[:300])
        return 1
    print(f"The tool is in the VM: {count} files and folders in ~/par2/show8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
