"""lab/find_usb.py: list removable disks only, never write (owner request 2026-12-15, real-PC boot test).

Windows: the output of the read-only query `Get-Disk | Select-Object ... | ConvertTo-Json` is parsed; a disk is
listed when its bus is USB, SD or MMC, and never when Windows marks it as the system or boot disk.
Linux: /sys/block/<name>/removable = 1, or the disk hangs off a USB bus; loop, ram, zram and optical devices and
disks holding the running system's root are left out. Output: number (Windows) or device name (Linux), size, model.
The script holds no call that writes, formats, cleans or changes a disk.
"""
import importlib.util
import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("find_usb", ROOT / "lab" / "find_usb.py")
fu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fu)

WIN = [{"Number": 0, "FriendlyName": "Samsung SSD 980", "Size": 1000204886016, "BusType": "NVMe",
        "IsBoot": True, "IsSystem": True},
       {"Number": 1, "FriendlyName": "SanDisk Ultra USB 3.0", "Size": 30752636928, "BusType": "USB",
        "IsBoot": False, "IsSystem": False},
       {"Number": 2, "FriendlyName": "Generic SD Card", "Size": 15931539456, "BusType": "SD",
        "IsBoot": False, "IsSystem": False},
       {"Number": 3, "FriendlyName": "WD Passport (booted from)", "Size": 2000398934016, "BusType": "USB",
        "IsBoot": True, "IsSystem": False},
       {"Number": 4, "FriendlyName": "ST1000 SATA", "Size": 1000204886016, "BusType": "SATA",
        "IsBoot": False, "IsSystem": False}]


class FindUsbTests(unittest.TestCase):
    def test_windows_filter(self):
        rows = fu.windows_rows(json.dumps(WIN))
        self.assertEqual([r["id"] for r in rows], ["1", "2"])
        self.assertEqual(rows[0]["model"], "SanDisk Ultra USB 3.0")
        self.assertEqual(rows[0]["size"], 30752636928)
        self.assertEqual(fu.windows_rows(json.dumps(WIN[1])), [fu.windows_rows(json.dumps([WIN[1]]))[0]])
        self.assertEqual(fu.windows_rows(""), [])

    def test_linux_filter(self):
        base = Path(tempfile.mkdtemp())
        try:
            def disk(name, removable, size_sectors, model="", usb=False):
                d = base / name
                (d / "device").mkdir(parents=True)
                (d / "removable").write_text(f"{removable}\n")
                (d / "size").write_text(f"{size_sectors}\n")
                if model:
                    (d / "device" / "model").write_text(model + "   \n")
                (d / "uevent").write_text("DEVTYPE=disk\n")
                (d / "path").write_text("/devices/pci0000:00/usb2/2-1/host6/target6:0:0" if usb else "/devices/pci/ata1")
            disk("sda", 0, 1953525168, "Samsung SSD")
            disk("sdb", 1, 60062500, "Ultra USB 3.0", usb=True)
            disk("sdc", 0, 3907029168, "Passport", usb=True)
            disk("loop0", 0, 100)
            disk("sr0", 1, 100, "DVD")
            disk("zram0", 0, 100)
            rows = fu.linux_rows(base, root_disks={"sda"}, link=lambda d: (d / "path").read_text())
            self.assertEqual([r["id"] for r in rows], ["sdb", "sdc"])
            self.assertEqual(rows[0]["size"], 60062500 * 512)
            self.assertEqual(rows[0]["model"], "Ultra USB 3.0")
            rows = fu.linux_rows(base, root_disks={"sdb"}, link=lambda d: (d / "path").read_text())
            self.assertEqual([r["id"] for r in rows], ["sdc"])
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_format_size(self):
        self.assertEqual(fu.human(30752636928), "28.6 GiB")
        self.assertEqual(fu.human(2000398934016), "1.82 TiB")

    def test_never_writes(self):
        code = (ROOT / "lab" / "find_usb.py").read_text(encoding="utf-8")
        for word in ("diskpart", "Clear-Disk", "Initialize-Disk", "Format-Volume", "Set-Disk", "New-Partition",
                     "Remove-Partition", "dd ", "mkfs", "wipefs", "shell=True", ".write(", "write_text", "write_bytes",
                     "os.remove", "unlink", "rmtree"):
            self.assertNotIn(word, code)
        self.assertIsNone(re.search(r"open\([^)]*['\"][wax+]", code))


if __name__ == "__main__":
    unittest.main()
