"""Live facts of Windows (see live.py): functions of Windows, called with ctypes and winreg. Nothing here writes."""
from __future__ import annotations

import ctypes
import platform
import socket
import struct
import winreg
from ctypes import wintypes as w
from datetime import datetime, timezone

from ..engines.windows import traces
from ..engines.windows.regf import Value, iso

kernel = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")
advapi = ctypes.WinDLL("advapi32", use_last_error=True)
iphlp = ctypes.WinDLL("iphlpapi")
wts = ctypes.WinDLL("wtsapi32", use_last_error=True)
HANDLE = ctypes.c_void_p
NO_HANDLE = HANDLE(-1).value
TCP = {1: "closed", 2: "listening", 3: "syn sent", 4: "syn received", 5: "established", 6: "fin wait 1", 7: "fin wait 2", 8: "close wait",
       9: "closing", 10: "last ack", 11: "time wait", 12: "delete"}
SESSION = {0: "active", 1: "connected", 2: "connecting", 3: "shadow", 4: "disconnected", 5: "idle", 6: "listening", 7: "reset", 8: "down", 9: "init"}
SERVICE = {1: "stopped", 2: "starting", 3: "stopping", 4: "running", 5: "continuing", 6: "pausing", 7: "paused"}
DRIVE = {0: "unknown", 1: "no root folder", 2: "removable", 3: "fixed", 4: "network", 5: "CD or DVD", 6: "RAM disk"}


class Entry(ctypes.Structure):
    _fields_ = [("size", w.DWORD), ("usage", w.DWORD), ("pid", w.DWORD), ("heap", ctypes.c_size_t), ("module", w.DWORD), ("threads", w.DWORD),
                ("parent", w.DWORD), ("priority", ctypes.c_long), ("flags", w.DWORD), ("name", w.WCHAR * 260)]


class ServiceRow(ctypes.Structure):
    _fields_ = [("name", w.LPWSTR), ("display", w.LPWSTR)] + [(n, w.DWORD) for n in (
        "kind", "state", "controls", "exit", "own_exit", "check", "wait", "pid", "flags")]


class SessionRow(ctypes.Structure):
    _fields_ = [("id", w.DWORD), ("station", w.LPWSTR), ("state", ctypes.c_int)]


kernel.CreateToolhelp32Snapshot.argtypes, kernel.CreateToolhelp32Snapshot.restype = [w.DWORD, w.DWORD], HANDLE
kernel.Process32FirstW.argtypes = kernel.Process32NextW.argtypes = [HANDLE, ctypes.POINTER(Entry)]
kernel.OpenProcess.argtypes, kernel.OpenProcess.restype = [w.DWORD, w.BOOL, w.DWORD], HANDLE
kernel.CloseHandle.argtypes = [HANDLE]
kernel.QueryFullProcessImageNameW.argtypes = [HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)]
kernel.GetProcessTimes.argtypes = [HANDLE] + [ctypes.POINTER(ctypes.c_uint64)] * 4
kernel.GetTickCount64.restype = ctypes.c_uint64
ntdll.NtQueryInformationProcess.argtypes = [HANDLE, ctypes.c_int, ctypes.c_void_p, w.ULONG, ctypes.POINTER(w.ULONG)]
ntdll.NtQueryInformationProcess.restype = ctypes.c_long
advapi.OpenSCManagerW.argtypes, advapi.OpenSCManagerW.restype = [w.LPCWSTR, w.LPCWSTR, w.DWORD], HANDLE
advapi.CloseServiceHandle.argtypes = [HANDLE]
advapi.EnumServicesStatusExW.argtypes = [HANDLE, ctypes.c_int, w.DWORD, w.DWORD, ctypes.c_void_p, w.DWORD] + [ctypes.POINTER(w.DWORD)] * 3 + [w.LPCWSTR]
wts.WTSEnumerateSessionsW.argtypes = [HANDLE, w.DWORD, w.DWORD, ctypes.POINTER(ctypes.POINTER(SessionRow)), ctypes.POINTER(w.DWORD)]
wts.WTSQuerySessionInformationW.argtypes = [HANDLE, w.DWORD, ctypes.c_int, ctypes.POINTER(w.LPWSTR), ctypes.POINTER(w.DWORD)]
wts.WTSFreeMemory.argtypes = [ctypes.c_void_p]


def is_admin() -> bool:
    return bool(ctypes.WinDLL("shell32").IsUserAnAdmin())


def _error(what):
    return OSError(f"{what}: {ctypes.FormatError(ctypes.get_last_error()).strip()}")


def system():
    up = kernel.GetTickCount64() // 1000
    now = datetime.now(timezone.utc)
    v = platform.win32_ver()
    row = {"computer": socket.gethostname(), "system": f"Windows {v[0]} {v[1]}", "machine": platform.machine(), "time_utc": now.isoformat(timespec="seconds"),
           "time_local": now.astimezone().isoformat(timespec="seconds"), "running_seconds": up,
           "started_about": datetime.fromtimestamp(now.timestamp() - up, timezone.utc).isoformat(timespec="seconds")}
    return [row], ["computer name, Windows version, clock and time since start (GetTickCount64)"], []


def _command(handle):
    need = w.ULONG(0)
    ntdll.NtQueryInformationProcess(handle, 60, None, 0, ctypes.byref(need))
    if not 16 <= need.value <= 1 << 20:
        return None
    buffer = ctypes.create_string_buffer(need.value)
    if ntdll.NtQueryInformationProcess(handle, 60, buffer, need.value, ctypes.byref(need)) < 0:
        return None
    length = struct.unpack_from("<H", buffer)[0]                             # a UNICODE_STRING, its text behind it
    head = 16 if ctypes.sizeof(ctypes.c_void_p) == 8 else 8
    return buffer.raw[head:head + length].decode("utf-16-le", "replace")


def processes():
    snapshot = kernel.CreateToolhelp32Snapshot(2, 0)
    if snapshot in (None, NO_HANDLE):
        raise _error("list of processes")
    rows, closed, entry = [], 0, Entry(size=ctypes.sizeof(Entry))
    try:
        more = kernel.Process32FirstW(snapshot, ctypes.byref(entry))
        while more:
            row = {"pid": entry.pid, "parent": entry.parent, "name": entry.name, "threads": entry.threads, "program": None, "command": None,
                   "started": None}
            handle = kernel.OpenProcess(0x1000, False, entry.pid) if entry.pid else None       # limited information only
            if handle:
                path, size = ctypes.create_unicode_buffer(32768), w.DWORD(32768)
                if kernel.QueryFullProcessImageNameW(handle, 0, path, ctypes.byref(size)):
                    row["program"] = path.value
                t = [ctypes.c_uint64() for _ in range(4)]
                if kernel.GetProcessTimes(handle, *map(ctypes.byref, t)):
                    row["started"] = iso(t[0].value)
                row["command"] = _command(handle)
                kernel.CloseHandle(handle)
            elif entry.pid:
                closed += 1
            rows.append(row)
            more = kernel.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel.CloseHandle(snapshot)
    return rows, ["process list (CreateToolhelp32Snapshot)", f"{len(rows) - closed} processes opened with the right PROCESS_QUERY_LIMITED_INFORMATION "
                  "(path, start time, command line)"], [f"{closed} processes could not be opened: no path, time and command"] if closed else []


def _port(number):
    return socket.ntohs(number & 0xFFFF)


def _table(function, *args):
    size = w.DWORD(0)
    code = function(None, ctypes.byref(size), *args)
    for _ in range(5):                                                      # the table can grow between two calls
        buffer = ctypes.create_string_buffer(max(size.value, 4))
        code = function(buffer, ctypes.byref(size), *args)
        if code != 122:
            break
    if code == 232:                                                         # no data
        return b"\0\0\0\0"
    if code:
        raise OSError(ctypes.FormatError(code).strip())
    return buffer.raw


def connections():
    rows, problems = [], []
    for name, function, kind, family in (("TCP", iphlp.GetExtendedTcpTable, 5, 2), ("TCP", iphlp.GetExtendedTcpTable, 5, 23),
                                         ("UDP", iphlp.GetExtendedUdpTable, 1, 2), ("UDP", iphlp.GetExtendedUdpTable, 1, 23)):
        try:
            raw = _table(function, False, family, kind, 0)
        except OSError as exc:
            problems.append(f"{name} table, family {family}: {exc}")
            continue
        four, tcp = family == 2, name == "TCP"
        layout = struct.Struct(("<I4sI4sII" if four else "<16sII16sIIII") if tcp else ("<4sII" if four else "<16sIII"))
        for n in range(struct.unpack_from("<I", raw)[0]):
            f = layout.unpack_from(raw, 4 + n * layout.size)

            def end(address, port, scope=0):
                text = socket.inet_ntop(socket.AF_INET if four else socket.AF_INET6, address)
                return f"{text}:{_port(port)}" if four else f"[{text}{f'%{scope}' if scope else ''}]:{_port(port)}"
            if tcp and four:
                state, local, remote, pid = f[0], end(f[1], f[2]), end(f[3], f[4]), f[5]
            elif tcp:
                state, local, remote, pid = f[6], end(f[0], f[2], f[1]), end(f[3], f[5], f[4]), f[7]
            else:
                state, local, remote, pid = None, end(f[0], f[1]) if four else end(f[0], f[2], f[1]), None, f[-1]
            if state == 2:
                remote = None
            rows.append({"protocol": name, "local": local, "remote": remote, "state": TCP.get(state, state) if tcp else None, "pid": pid})
    return rows, ["TCP and UDP tables (GetExtendedTcpTable, GetExtendedUdpTable)"], problems


def services():
    manager = advapi.OpenSCManagerW(None, None, 0x5)
    if not manager:
        raise _error("list of services")
    rows = []
    try:
        need, count, resume = w.DWORD(0), w.DWORD(0), w.DWORD(0)
        for _ in range(100):
            buffer = ctypes.create_string_buffer(256 * 1024)
            good = advapi.EnumServicesStatusExW(manager, 0, 0x3B, 3, buffer, len(buffer), *map(ctypes.byref, (need, count, resume)), None)
            if not good and ctypes.get_last_error() != 234:
                raise _error("list of services")
            for r in (ServiceRow * count.value).from_buffer(buffer):
                rows.append({"name": r.name, "title": r.display, "kind": "driver" if r.kind & 0xB else "service",
                             "state": SERVICE.get(r.state, r.state), "pid": r.pid or None})
            if good:
                break
    finally:
        advapi.CloseServiceHandle(manager)
    return rows, ["service list (EnumServicesStatusEx)"], []


def sessions():
    table, count = ctypes.POINTER(SessionRow)(), w.DWORD(0)
    if not wts.WTSEnumerateSessionsW(None, 0, 1, ctypes.byref(table), ctypes.byref(count)):
        raise _error("list of sessions")
    rows = []

    def ask(number, what):
        text, size = w.LPWSTR(), w.DWORD(0)
        if not wts.WTSQuerySessionInformationW(None, number, what, ctypes.byref(text), ctypes.byref(size)):
            return None
        value = text.value
        wts.WTSFreeMemory(text)
        return value or None
    for n in range(count.value):
        s = table[n]
        rows.append({"session": s.id, "station": s.station, "state": SESSION.get(s.state, s.state), "user": ask(s.id, 5), "domain": ask(s.id, 7)})
    wts.WTSFreeMemory(table)
    return rows, ["logon sessions (WTSEnumerateSessions)"], []


def volumes():
    rows, touched, bits = [], ["drive letters (GetLogicalDrives, GetDriveType)"], kernel.GetLogicalDrives()
    for n in range(26):
        if not bits >> n & 1:
            continue
        root = f"{chr(65 + n)}:\\"
        kind = DRIVE.get(kernel.GetDriveTypeW(root), "unknown")
        row = {"drive": root[:2], "kind": kind, "label": None, "serial": None, "file_system": None}
        if kind in ("fixed", "removable", "RAM disk"):
            label, system_, serial = ctypes.create_unicode_buffer(261), ctypes.create_unicode_buffer(261), w.DWORD(0)
            if kernel.GetVolumeInformationW(root, label, 261, ctypes.byref(serial), None, None, system_, 261):
                row.update(label=label.value or None, serial=f"{serial.value >> 16:04X}-{serial.value & 0xFFFF:04X}", file_system=system_.value)
            touched.append(f"name and serial number of volume {root[:2]} (GetVolumeInformation)")
        rows.append(row)
    return rows, touched, []


def neighbours():
    raw = _table(lambda b, s, *_: iphlp.GetIpNetTable(b, s, False))
    rows = []
    for n in range(struct.unpack_from("<I", raw)[0]):
        index, length, address, ip, kind = struct.unpack_from("<II8s4sI", raw, 4 + 24 * n)
        rows.append({"address": socket.inet_ntoa(ip), "hardware": address[:min(length, 8)].hex("-"), "interface": index,
                     "kind": {1: "other", 2: "invalid", 3: "dynamic", 4: "static"}.get(kind, kind)})
    return rows, ["neighbour table (GetIpNetTable, IPv4)"], []


class LiveKey:
    """A key of the running registry with the same questions as regf.Key, opened for reading only."""

    def __init__(self, root, path="", touched=None):
        self.where, self.path, self.touched = root, path, touched if touched is not None else []
        self.name = path.rsplit("\\", 1)[-1]
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ) as k:
            self._keys, self._values, self.written = winreg.QueryInfoKey(k)

    def subkey(self, name):
        try:
            return LiveKey(self.where, f"{self.path}\\{name}" if self.path else name, self.touched)
        except OSError:
            return None

    def subkeys(self):
        with winreg.OpenKey(self.where, self.path, 0, winreg.KEY_READ) as k:
            names = [winreg.EnumKey(k, n) for n in range(self._keys)]
        return [x for x in map(self.subkey, names) if x]

    def values(self):
        self.touched.append(self.path)
        out = []
        with winreg.OpenKey(self.where, self.path, 0, winreg.KEY_READ) as k:
            for n in range(self._values):
                try:
                    out.append(_LiveValue(*winreg.EnumValue(k, n)))
                except OSError:
                    break
        return out

    def value(self, name):
        try:
            with winreg.OpenKey(self.where, self.path, 0, winreg.KEY_READ) as k:
                return _LiveValue(name, *winreg.QueryValueEx(k, name))
        except OSError:
            return None


class _LiveValue(Value):
    def __init__(self, name, data, kind):
        super().__init__(name, kind, data if isinstance(data, bytes) else b"")
        self.found = data

    def value(self):
        return self.data if isinstance(self.found, bytes) else self.found


def autostart():
    rows, touched, problems = [], [], []
    for label, root, path, prefix in (("computer", winreg.HKEY_LOCAL_MACHINE, "SOFTWARE", ""), ("user", winreg.HKEY_CURRENT_USER, "Software", "")):
        seen = []
        try:
            rows += [dict(r, whose=label) for r in traces.autostart(LiveKey(root, path, seen), prefix)]
        except OSError as exc:
            problems.append(f"{label}: {exc}")
        touched += [f"registry key ({label}) {p}" for p in seen]
    return rows, touched or ["registry run keys: none there"], problems


PARTS = {"system": system, "processes": processes, "connections": connections, "services": services, "sessions": sessions, "volumes": volumes,
         "neighbours": neighbours, "autostart": autostart}
