"""Make recordings of our own test services (lab only, Linux). Run in a network namespace of its own, so nothing else is
recorded or reached:   sudo unshare -n python3 lab/net_oracle_make.py OUTDIR
Services: HTTP (IPv4, IPv6), TLS and a small DNS server, all in this program, on addresses that exist only here."""
import http.client
import http.server
import os
import random
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

WEB, WEB6, NAMES, ME = "10.77.0.80", "fd77::80", "10.77.0.53", "10.77.0.5"
R = random.Random(77)


def sh(*a):
    subprocess.run(a, check=True)


class Web(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.headers.get("Transfer-Encoding") == "chunked":
            while (n := int(self.rfile.readline().split(b";")[0], 16)):
                self.rfile.read(n + 2)
            self.rfile.readline()
        else:
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
        body = b"hello " * R.randrange(1, 4000)
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Set-Cookie", "sid=GEHEIM")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
    do_POST = do_PUT = do_HEAD = do_DELETE = do_OPTIONS = do_GET

    def log_message(self, *a):
        pass


class Web6(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6


def answer(q):
    end = q.index(b"\0", 12) + 5
    qtype = struct.unpack(">H", q[end - 4:end - 2])[0]
    name = q[12:end]
    if b"nothere" in name:
        return q[:2] + b"\x81\x83" + q[4:6] + bytes(6) + name
    data = {1: socket.inet_aton(WEB), 28: socket.inet_pton(socket.AF_INET6, WEB6), 16: b"\4text",
            15: b"\0\5\4mail\xc0\x0c", 5: b"\5other\xc0\x0c"}.get(qtype)
    if data is None:
        return q[:2] + b"\x81\x80" + q[4:6] + bytes(6) + name
    return (q[:2] + b"\x81\x80" + q[4:6] + b"\0\1\0\0\0\0" + name + b"\xc0\x0c" + struct.pack(">HHIH", qtype, 1, 60, len(data))
            + data)


class DnsUdp(socketserver.BaseRequestHandler):
    def handle(self):
        self.request[1].sendto(answer(self.request[0]), self.client_address)


class DnsTcp(socketserver.StreamRequestHandler):
    def handle(self):
        while (n := self.rfile.read(2)):
            a = answer(self.rfile.read(int.from_bytes(n, "big")))
            self.wfile.write(len(a).to_bytes(2, "big") + a)


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def query(name, qtype):
    return (struct.pack(">HHHHHH", R.randrange(65536), 0x100, 1, 0, 0, 0)
            + b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0" + struct.pack(">HH", qtype, 1))


def ask(name, qtype, tcp=False):
    q = query(name, qtype)
    if tcp:
        with socket.create_connection((NAMES, 53), source_address=(ME, 0)) as s:
            for x in (q, query("second." + name, 1)):
                s.sendall(len(x).to_bytes(2, "big") + x)
                s.recv(4096)
        return
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(2)
        s.sendto(q, (NAMES, 53))
        s.recv(4096)


def web(host, port, count, name):
    c = http.client.HTTPConnection(host, port)
    for i in range(count):
        kind = R.randrange(6)
        head = {"Host": name, "User-Agent": "lab"}
        if kind == 1:
            head["Cookie"] = "sid=GEHEIM"
        if kind == 2:
            head["Authorization"] = "Basic R0VIRUlN"
        if kind == 3:
            c.request("POST", f"/up/{i}", b"GET /no HTTP/1.1\r\n\r\n" * R.randrange(1, 3000), head)
        elif kind == 4:
            c.request("PUT", f"/chunk/{i}?password=GEHEIM&n={i}", iter([b"x" * R.randrange(1, 5000) for _ in range(5)]), head,
                      encode_chunked=True)
        elif kind == 5:
            c.request("HEAD", f"/h/{i};v=1", headers=head)
        else:
            c.request("GET", f"/page/{i}?token=GEHEIM&q=a%20b", headers=head)
        c.getresponse().read()
    c.close()


def tls(ctx, name):
    try:
        with socket.create_connection((WEB, 443)) as s, ctx.wrap_socket(s, server_hostname=name) as t:
            t.sendall(b"GET / HTTP/1.1\r\nHost: hidden\r\n\r\n")
            t.recv(100)
    except OSError as exc:
        print("tls client:", exc)


def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True)
    sh("ip", "link", "set", "lo", "mtu", "1500", "up")
    for a in (WEB, NAMES, ME):
        sh("ip", "addr", "add", a + "/24", "dev", "lo")
    sh("ip", "-6", "addr", "add", WEB6 + "/64", "dev", "lo", "nodad")
    key, crt = out / "key.pem", out / "crt.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt, "-subj",
                    "/CN=lab.test", "-days", "2"], check=True, capture_output=True)
    serve(http.server.ThreadingHTTPServer((WEB, 80), Web))
    serve(http.server.ThreadingHTTPServer((WEB, 8081), Web))
    serve(Web6((WEB6, 80), Web))
    secure = http.server.ThreadingHTTPServer((WEB, 443), Web)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    secure.socket = ctx.wrap_socket(secure.socket, server_side=True)
    secure.handle_error = lambda *a: None
    serve(secure)
    serve(socketserver.ThreadingUDPServer((NAMES, 53), DnsUdp))
    serve(socketserver.ThreadingTCPServer((NAMES, 53), DnsTcp))
    jobs = [["tcpdump", "-q", "-i", "lo", "-U", "-w", out / "full.pcap"],
            ["tcpdump", "-q", "-i", "any", "-U", "-w", out / "any.pcap"],
            ["tcpdump", "-q", "-i", "lo", "-U", "-s", "200", "-w", out / "short.pcap"],
            ["tcpdump", "-q", "-i", "lo", "-U", "--time-stamp-precision=nano", "-w", out / "nano.pcap"]]
    procs = [subprocess.Popen([*map(str, j), "-Z", "root", "-B", "65536"], stderr=subprocess.DEVNULL) for j in jobs]
    time.sleep(3)
    client = ssl.create_default_context()
    client.check_hostname, client.verify_mode = False, ssl.CERT_NONE
    plain = ssl.create_default_context()
    plain.check_hostname, plain.verify_mode = False, ssl.CERT_NONE
    plain.maximum_version = ssl.TLSVersion.TLSv1_2
    client.set_alpn_protocols(["h2", "http/1.1"])
    work = []
    for i in range(12):
        host, port = [(WEB, 80), (WEB, 8081), (WEB6, 80)][i % 3]
        work.append(threading.Thread(target=web, args=(host, port, 15, f"site{i % 5}.lab.test")))
    for i in range(20):
        work.append(threading.Thread(target=tls, args=(plain if i % 3 == 0 else client, None if i == 7 else
                                                       f"tls{i % 6}.lab.test")))
    for i in range(60):
        name = f"{'nothere' if i % 9 == 0 else 'name'}{i % 25}.lab.test"
        work.append(threading.Thread(target=ask, args=(name, [1, 28, 16, 15, 5, 6][i % 6], i % 10 == 0)))
    R.shuffle(work)
    for t in work:
        t.start()
    for t in work:
        t.join(30)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for n in (10, 1400, 5000, 20000):
            s.sendto(os.urandom(n), (WEB, 9999))                    # larger ones are cut into IP fragments
    for port in range(7000, 7020):                                  # closed ports: SYN and RST
        with socket.socket() as s:
            s.connect_ex((WEB, port))
    subprocess.run(["ping", "-c", "2", WEB6], stdout=subprocess.DEVNULL)
    time.sleep(2)
    for p in procs:
        p.terminate()
    for p in procs:
        p.wait()
    for f in out.iterdir():
        f.chmod(0o644)
    print("made:", ", ".join(f"{p.name} {p.stat().st_size:,}" for p in sorted(out.glob("*.pcap*"))))


if __name__ == "__main__":
    main()
