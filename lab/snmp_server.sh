#!/bin/bash
# LAB ONLY (Ubuntu VM, va-20): an snmpd of our own on 127.0.0.1:47161 with test names, and test services with logins from a manual.   start FOLDER | stop FOLDER
set -uo pipefail
if [ "$1" = stop ]; then for f in "$2"/*.pid; do sudo kill "$(cat "$f")" && echo "stopped $f"; done; exit 0; fi
mkdir "$2" || exit 1; cd "$2"; D=$PWD; mkdir p
cat > s.conf <<C
agentaddress udp:127.0.0.1:47161
rocommunity public 127.0.0.1
rocommunity labtest 127.0.0.1
sysDescr Lab agent
sysContact lab
sysName labname
createUser labnone
createUser labmd5 MD5 labpassword1
createUser labsha SHA labpassword1
createUser labsha256 SHA-256 labpassword1
rouser labnone noauth
rouser labmd5 auth
rouser labsha auth
rouser labsha256 auth
C
SNMP_PERSISTENT_DIR=$D/p /usr/sbin/snmpd -C -c s.conf -Lf s.log -p "$D/snmpd.pid" -I -smux
cat > t.py <<'P'
import base64,http.server,os,socketserver,sys,threading
open("tests.pid","w").write(str(os.getpid()))
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ok=self.headers.get("Authorization")=="Basic "+base64.b64encode(b"tomcat:tomcat").decode()
        self.send_response(200 if ok else 401)
        if not ok: self.send_header("WWW-Authenticate","Basic realm=lab")
        self.send_header("Content-Length","0"); self.end_headers()
    do_OPTIONS=do_GET
    def log_message(self,f,*a): print("http",self.headers.get("Authorization"),flush=True)
class F(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 lab FTP\r\n"); user=b""
        for l in self.rfile:
            print("ftp",l,flush=True)
            if l.startswith(b"USER"): user=l; self.wfile.write(b"331 word\r\n")
            elif l.startswith(b"PASS"): self.wfile.write(b"230 in\r\n" if b"anonymous" in user else b"530 no\r\n")
            elif l.startswith(b"QUIT"): self.wfile.write(b"221 bye\r\n"); return
            else: self.wfile.write(b"500 ?\r\n")
class R(socketserver.StreamRequestHandler):
    def handle(self):
        for l in self.rfile: self.wfile.write(b"+PONG\r\n" if l==b"PING\r\n" else b"-ERR unknown command\r\n")
for p,h in ((47162,H),(47163,F),(47164,R)): threading.Thread(target=socketserver.ThreadingTCPServer(("127.0.0.1",p),h).serve_forever).start()
P
nohup python3 -B t.py > t.log 2>&1 & sleep 1; ss -lntu | grep -c ":4716"
