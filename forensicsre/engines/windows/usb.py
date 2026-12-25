"""USB storage history from a SYSTEM registry hive (branch registry-usb).

Sources, all in the hive: Enum\\USBSTOR (devices, names, dates), Enum\\USB (vendor and product number), MountedDevices
(drive letters). The dates are the device properties InstallDate (0064), FirstInstallDate (0065), LastArrivalDate (0066)
and LastRemovalDate (0067). They say when Windows noted a connection, not what was copied.
"""
from __future__ import annotations

from .regf import Hive, Key, NotReadable, iso

DATES = "Properties\\{83da6326-97a6-4088-9453-a1923f573b29}"
FIELDS = {"0064": "installed", "0065": "first_installed", "0066": "last_connected", "0067": "last_removed"}
MAX_DEVICES = 500


class NotSystemHive(NotReadable):
    """A registry hive, but not a usable SYSTEM hive."""


def _below(key: Key | None, path: str) -> Key | None:
    for part in path.split("\\"):
        key = key.subkey(part) if key else None
    return key


def _text(key: Key | None, name: str) -> str | None:
    value = key.value(name) if key else None
    found = value.value() if value else None
    return found if isinstance(found, str) and found else None


def _parts(model: str) -> dict:
    """Disk&Ven_X&Prod_Y&Rev_Z to its three names."""
    out = {"vendor": "", "product": "", "revision": ""}
    for part in model.split("&"):
        for start, field in (("ven_", "vendor"), ("prod_", "product"), ("rev_", "revision")):
            if part.lower().startswith(start):
                out[field] = part[len(start):].strip()
    return out


def _letters(hive: Hive) -> list:
    """(drive letter, the device text it points to, in lower case)."""
    out, key = [], hive.key("MountedDevices")
    for value in key.values() if key else []:
        if value.name.lower().startswith("\\dosdevices\\"):
            out.append((value.name[12:], value.data[:len(value.data) & ~1].decode("utf-16-le", "replace").lower()))
    return out


def history(hive: Hive) -> dict:
    select = hive.key("Select")
    current = select.value("Current") if select else None
    number = current.value() if current else None
    if not isinstance(number, int):
        raise NotSystemHive("this registry file is not a SYSTEM hive (no Select key); only SYSTEM holds the USB storage list")
    name = f"ControlSet{number:03d}"
    control = hive.root.subkey(name)
    if control is None:
        raise NotSystemHive(f"the SYSTEM hive names {name} as current, but that key is not in the file")
    ids = {}
    usb = _below(control, "Enum\\USB")
    for model in usb.subkeys() if usb else []:
        for instance in model.subkeys():
            ids.setdefault(instance.name.lower(), model.name)
    letters, devices = _letters(hive), []
    storage = _below(control, "Enum\\USBSTOR")
    for model in storage.subkeys() if storage else []:
        for instance in model.subkeys():
            if len(devices) >= MAX_DEVICES:
                hive.note(f"only the first {MAX_DEVICES} USB storage devices were listed")
                break
            serial = instance.name.rsplit("&", 1)[0] if "&" in instance.name else instance.name
            device = {"key": f"{name}\\Enum\\USBSTOR\\{model.name}\\{instance.name}", "model": model.name, **_parts(model.name),
                      "instance": instance.name, "serial": serial,
                      "serial_from_device": instance.name[1:2] != "&",       # "7&..." = made up by Windows
                      "name": _text(instance, "FriendlyName") or model.name, "usb_id": ids.get(serial.lower()),
                      "drive_letters": sorted(letter for letter, target in letters
                                              if f"#{model.name}#{instance.name}#".lower() in target),
                      "key_written": iso(instance.written), **{field: None for field in FIELDS.values()}}
            dates = _below(instance, DATES)
            for entry in dates.subkeys() if dates else []:
                field, value = FIELDS.get(entry.name.zfill(4)), entry.value("")
                if field and value and len(value.data) == 8:
                    device[field] = iso(int.from_bytes(value.data, "little"))
            devices.append(device)
    return {"control_set": name, "computer_name": _text(_below(control, "Control\\ComputerName\\ComputerName"), "ComputerName"),
            "usbstor_present": storage is not None, "devices": devices}
