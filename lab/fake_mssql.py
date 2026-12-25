"""LAB ONLY (vx-16): a stand-in for Microsoft SQL Server that only answers PRELOGIN (TCP) and the browser question (UDP), so that
vuln services and nmap's ms-sql-info can be compared on the same answers. It knows no login and no SQL; nothing is stored.
    python3 lab/fake_mssql.py TCP-PORT UDP-PORT VERSION ENCRYPTION SECONDS     e.g. 14330 14340 15.0.2000.5 2 120
ENCRYPTION: 0 off, 1 on, 2 not supported, 3 required. Listens on 127.0.0.1 only and stops by itself after SECONDS."""
import socket
import struct
import sys
import threading
import time

tcp_port, udp_port, version, encryption, seconds = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), float(sys.argv[5])
major, minor, build, sub = (int(x) for x in version.split("."))


def prelogin_answer() -> bytes:
    options = [(0, struct.pack(">BBHH", major, minor, build, sub)), (1, bytes([encryption])), (2, b"\0"), (3, b""), (4, b"\0")]
    at, table, body = 5 * len(options) + 1, b"", b""
    for kind, value in options:
        table += struct.pack(">BHH", kind, at, len(value))
        body += value
        at += len(value)
    payload = table + b"\xff" + body
    return struct.pack(">BBHHBB", 4, 1, 8 + len(payload), 0, 1, 0) + payload


def serve_tcp(door):
    while True:
        try:
            link, _ = door.accept()
        except OSError:
            return
        with link:
            link.settimeout(3)
            try:
                head = link.recv(4096)
                if head[:1] == b"\x12":
                    link.sendall(prelogin_answer())
                    time.sleep(0.3)
            except OSError:
                pass


def serve_udp(box):
    text = f"ServerName;LABSQL;InstanceName;MSSQLSERVER;IsClustered;No;Version;{version};tcp;{tcp_port};;".encode()
    while True:
        try:
            data, who = box.recvfrom(512)
        except OSError:
            return
        if data[:1] in (b"\x02", b"\x03"):
            box.sendto(b"\x05" + struct.pack("<H", len(text)) + text, who)


door = socket.create_server(("127.0.0.1", tcp_port))
box = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
box.bind(("127.0.0.1", udp_port))
for target, arg in ((serve_tcp, door), (serve_udp, box)):
    threading.Thread(target=target, args=(arg,), daemon=True).start()
print("ready", flush=True)
time.sleep(seconds)
door.close()
box.close()
