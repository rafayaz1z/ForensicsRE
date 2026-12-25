"""What a Windows file share service (SMB) says about itself before anybody signs in (vx-04, gap G58).

Analogy: the porter asks "who are you?" and, while asking, tells his own name. We never answer the question: the version offer and the FIRST of the two
sign-in messages are sent (it holds no name and no password), the porter's question is read, and the connection is closed.
SMB 1 (Samba 3, old Windows) puts its program name into that question; SMB 2 and 3 put the Windows build number there; newer Samba a fixed number.
"""
from __future__ import annotations

import contextlib
import socket
import struct
import time

NTLM1 = b"NTLMSSP\0" + struct.pack("<II", 1, 0x00088207) + bytes(16)       # "negotiate": no name of a user, computer or domain


def _part(kind: int, body: bytes) -> bytes:
    return bytes([kind, len(body)]) + body


TOKEN = _part(0x60, bytes.fromhex("06062b0601050502") + _part(0xA0, _part(0x30, _part(0xA0, _part(0x30, bytes.fromhex("060a2b06010401823702020a"))) + _part(0xA2, _part(4, NTLM1)))))


def _smb1(command: int, parameters: bytes, data: bytes) -> bytes:
    head = b"\xffSMB" + bytes([command]) + bytes(4) + b"\x18" + struct.pack("<H", 0xC801) + bytes(12) + struct.pack("<HHHH", 0xFFFF, 0x4652, 0, 1)
    return head + bytes([len(parameters) // 2]) + parameters + struct.pack("<H", len(data)) + data


def _smb2(command: int, number: int, body: bytes) -> bytes:
    return b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 0, 0, command, 31, 0, 0, number, 0x4652, 0, 0) + bytes(16) + body


def _send(link, body: bytes, end: float, kind: int = 0) -> bytes:
    link.sendall(struct.pack("!I", kind << 24 | len(body)) + body)

    def take(count: int) -> bytes:
        got = b""
        while len(got) < count:
            link.settimeout(max(0.05, end - time.monotonic()))
            more = link.recv(count - len(got))
            if not more:
                raise ValueError("the connection was closed")
            got += more
        return got
    size = struct.unpack("!I", take(4))[0] & 0xFFFFFF
    if size > 1 << 17:
        raise ValueError("the answer is too large")
    return take(size)


def challenge(data: bytes) -> dict:
    """{"build", "computer", "domain", "dns"} from the server's question (NTLM challenge) wherever it lies in the answer."""
    at = data.find(b"NTLMSSP\0\2\0\0\0")
    if at < 0:
        return {}
    note, out = data[at:], {}
    flags = struct.unpack_from("<I", note, 20)[0]
    size, _, start = struct.unpack_from("<HHI", note, 40)
    if flags & 0x02000000 and len(note) >= 56 and start >= 56:
        major, minor, build = struct.unpack_from("<BBH", note, 48)
        out["build"] = f"{major}.{minor}.{build}"
    info = note[start:start + size]
    while len(info) >= 4:
        kind, length = struct.unpack_from("<HH", info)
        if not kind or 4 + length > len(info):
            break
        if kind in (1, 2, 3):
            out[{1: "computer", 2: "domain", 3: "dns"}[kind]] = info[4:4 + length].decode("utf-16-le", "replace")[:100]
        info = info[4 + length:]
    return out


def texts(answer: bytes) -> list:
    """The readable texts behind the sign-in token of an SMB 1 answer: system, program, group of computers."""
    if answer[4:5] != b"\x73" or answer[32] != 4:
        return []
    token, at = struct.unpack_from("<H", answer, 39)[0], 43
    at += token
    if struct.unpack_from("<H", answer, 10)[0] & 0x8000:
        at += at & 1
        return [t for t in answer[at:at + 2000].decode("utf-16-le", "replace").split("\0")][:3]
    return answer[at:at + 1000].decode("latin-1").split("\0")[:3]


def _greet(address: str, port: int, seconds: float, body: bytes):
    link, end = socket.create_connection((address, port), seconds), time.monotonic() + 3 * seconds + 12
    try:
        if port == 139:                                                   # the older door wants to be called by a general name first
            caller = b"".join(b"\x20" + b"".join(bytes([65 + (c >> 4), 65 + (c & 15)]) for c in name.ljust(15).encode() + last) + b"\0" for name, last in (("*SMBSERVER", b"\x20"), ("FORENSICSRE", b"\0")))
            _send(link, caller, end, 0x81)
        return link, end, _send(link, body, end)
    except BaseException:
        link.close()
        raise


def ask(address: str, port: int, seconds: float = 3.0) -> dict:
    """{"smb1": bool, "dialect", "signing", "program", "system", "group", "build", "computer", ...}; nobody signs in."""
    out: dict = {"smb1": False}
    try:
        link, end, answer = _greet(address, port, seconds, _smb1(0x72, b"", b"\x02NT LM 0.12\0"))
    except (ValueError, ConnectionError):                                 # SMB 1 is switched off: many systems just hang up
        link, answer = contextlib.nullcontext(), b""
    with link:
        if answer[:5] == b"\xffSMB\x72" and answer[32] == 17 and struct.unpack_from("<H", answer, 33)[0] == 0:
            out.update(smb1=True, signing={0: "off", 1: "possible"}.get(answer[35] >> 2 & 3, "required"))
            if struct.unpack_from("<I", answer, 52)[0] & 0x80000000:
                parameters = b"\xff\0" + struct.pack("<HHHHIHII", 0, 4356, 2, 1, 0, len(TOKEN), 0, 0x800000D4)
                reply = _send(link, _smb1(0x73, parameters, TOKEN + b"\0" * (1 + len(TOKEN) % 2) + b"\0\0\0\0"), end)
                system, program, group, *_ = [*texts(reply), "", "", ""]
                out.update(system=system[:100], program=program[:100], group=group[:100], **challenge(reply))
                return out
    body = struct.pack("<HHHHI", 36, 4, 1, 0, 0) + b"ForensicsRE-lab!" + bytes(8) + struct.pack("<4H", 0x0202, 0x0210, 0x0300, 0x0302)
    link, end, answer = _greet(address, port, seconds, _smb2(0, 0, body))
    with link:
        if answer[:4] != b"\xfeSMB" or struct.unpack_from("<I", answer, 8)[0]:
            if out["smb1"]:
                return out
            raise ValueError("no SMB answer")
        out.update(signing="required" if answer[66] & 2 else "possible", dialect=f"{answer[69]}.{answer[68] >> 4}" + (f".{answer[68] & 15}" if answer[68] & 15 else ""))
        reply = _send(link, _smb2(1, 1, struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(TOKEN), 0) + TOKEN), end)
        out.update(challenge(reply))
    return out


def named(facts: dict) -> dict:
    """{"product", "version", "extra"} for the list of services."""
    program, extra = facts.get("program", ""), ["SMB 1" if facts["smb1"] else f"SMB {facts.get('dialect', '2 or later')}"]
    product, version = "", ""
    if program.startswith("Samba"):
        product, version = "Samba smbd", program[5:].strip()
    elif facts.get("build") == "6.1.0":
        product = "Samba smbd"
        extra.append("Samba 4 or late Samba 3, by the fixed number 6.1 build 0")
    elif program.startswith("Windows") or facts.get("build", "6.1.0") != "6.1.0":          # Samba always says 6.1, build 0
        product, version = "Microsoft Windows SMB", facts.get("build", "")
        extra += [facts["system"]] if facts.get("system") else []
    extra += [f"group {facts['group']}"] if facts.get("group") else []
    return {"product": product, "version": version, "extra": ", ".join(extra)}
