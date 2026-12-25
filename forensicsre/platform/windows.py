"""Windows: one ping with IcmpSendEcho, and SIO_TCP_INFO for a connection. Functions of the system itself, called with ctypes; no administrator rights."""
from __future__ import annotations

import ctypes
import socket
import struct

SIO_TCP_INFO = 0xD8000027


def disk_facts(path: str) -> None:
    """Copying a disk is not built for Windows: there is no read-only guard here (G50)."""
    return None


def echo(address: str, seconds: float) -> dict | None:
    if ":" in address:
        return None
    lib = ctypes.WinDLL("iphlpapi")
    lib.IcmpCreateFile.restype = ctypes.c_void_p
    lib.IcmpSendEcho.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint16, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32]
    lib.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
    handle = lib.IcmpCreateFile()
    if handle in (None, ctypes.c_void_p(-1).value):
        return None
    room = ctypes.create_string_buffer(256)
    try:
        count = lib.IcmpSendEcho(handle, struct.unpack("<I", socket.inet_aton(address))[0], b"ForensicsRE", 11, None, room, len(room), max(1, int(seconds * 1000)))
    finally:
        lib.IcmpCloseHandle(handle)
    if not count or struct.unpack_from("<I", room.raw, 4)[0]:
        return None
    return {"ttl": room.raw[16 + ctypes.sizeof(ctypes.c_void_p)], "ms": struct.unpack_from("<I", room.raw, 8)[0]}


def connection(address: str, port: int, seconds: float) -> dict | None:
    lib = ctypes.WinDLL("ws2_32")
    lib.WSAIoctl.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    try:
        with socket.create_connection((address, port), seconds) as link:
            version, room, got = ctypes.c_uint32(0), ctypes.create_string_buffer(256), ctypes.c_uint32(0)
            if lib.WSAIoctl(link.fileno(), SIO_TCP_INFO, ctypes.byref(version), 4, room, len(room), ctypes.byref(got), None, None) or got.value < 44:
                return None
    except OSError:
        return None
    return {"window": struct.unpack_from("<I", room.raw, 36)[0], "timestamps": bool(room.raw[16]), "mss": struct.unpack_from("<I", room.raw, 4)[0]}
