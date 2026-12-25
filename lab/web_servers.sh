#!/bin/bash
# LAB ONLY (Ubuntu VM, va-19): nginx and Apache unpacked from their Ubuntu packages (not installed, no service), on 127.0.0.1:47080 to 47084.   start FOLDER | stop FOLDER
set -uo pipefail
if [ "$1" = stop ]; then for f in "$2"/*.pid; do kill "$(cat "$f")" && echo "stopped $f"; done; exit 0; fi
mkdir "$2" || exit 1; cd "$2"; D=$PWD
mkdir deb root www good; cd deb; apt-get download nginx apache2-bin libapr1t64 libaprutil1t64 2>&1 | tail -4; sha256sum *.deb; for f in *.deb; do dpkg -x "$f" ../root; done; cd ..
mkdir -p www/files www/.git logs tmp; echo "ref: refs/heads/main" > www/.git/HEAD; echo hello > www/files/a.txt; echo "<html><title>Welcome to nginx!</title></html>" > www/index.html; echo "<html><title>Own page</title></html>" > good/index.html
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -subj "/CN=web.lab.test" -addext subjectAltName=DNS:web.lab.test 2>/dev/stdout | tail -1
cat > n.conf <<C
pid $D/nginx.pid; error_log $D/logs/e.log; events {}
http { access_log $D/logs/a.log; client_body_temp_path $D/tmp; proxy_temp_path $D/tmp; fastcgi_temp_path $D/tmp; uwsgi_temp_path $D/tmp; scgi_temp_path $D/tmp;
 server { listen 127.0.0.1:47080; root $D/www; autoindex on; add_header Set-Cookie "sid=1; Path=/"; add_header X-Powered-By "PHP/7.4.3"; }
 server { listen 127.0.0.1:47081 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; server_tokens off; root $D/good; add_header Strict-Transport-Security "max-age=31536000" always; add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'" always;
   add_header X-Content-Type-Options nosniff always; add_header Referrer-Policy no-referrer always; add_header Set-Cookie "sid=1; Secure; HttpOnly; SameSite=Lax" always; }
 server { listen 127.0.0.1:47082; return 301 https://127.0.0.1:47081\$request_uri; }
 server { listen 127.0.0.1:47083 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; root $D/www; } }
C
root/usr/sbin/nginx -p "$D" -c "$D/n.conf" 2>&1
M=$D/root/usr/lib/apache2/modules
cat > a.conf <<C
ServerRoot $D
PidFile $D/apache.pid
ServerName 127.0.0.1
Listen 127.0.0.1:47084
ErrorLog $D/logs/ae.log
$(for m in mpm_event authz_core autoindex dir mime status; do [ -f "$M/mod_$m.so" ] && echo "LoadModule ${m}_module $M/mod_$m.so"; done)
TypesConfig /etc/mime.types
DocumentRoot $D/www/files
TraceEnable On
<Directory $D/www/files>
Options Indexes
</Directory>
<Location /server-status>
SetHandler server-status
</Location>
C
LD_LIBRARY_PATH=$D/root/usr/lib/x86_64-linux-gnu root/usr/sbin/apache2 -f "$D/a.conf" 2>&1
sleep 1; ss -ltn | grep -c ":4708"
