#!/bin/bash
# LAB ONLY (va-07, in the Ubuntu VM): test servers from Ubuntu packages, unpacked only (not installed), listening on the VM's own address for as long as the
# comparison takes, then stopped by their process ids.   bash lab/live_services.sh ADDRESS NEWFOLDER
set -uo pipefail
A=$1; [ ! -e "$2" ] || { echo "REFUSED: give a new folder"; exit 2; }
here=$(cd "$(dirname "$0")" && pwd); mkdir "$2"; cd "$2"; W=$PWD; mkdir deb root www; cd deb
apt-get download -q nginx lighttpd dropbear-bin libtomcrypt1 libtommath1 2>&1 | grep -v "^Get\|^Fetched"; sha256sum *.deb > ../packages.sha256
for d in *.deb; do dpkg-deb -x "$d" ../root; done; cd ..
export LD_LIBRARY_PATH=$W/root/usr/lib/x86_64-linux-gnu; echo hello > www/index.html
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 -subj "/CN=lab" 2> openssl.log
cat > n.conf <<C
daemon off; pid $W/n.pid; error_log $W/n.log; events {}
http { access_log off; client_body_temp_path $W/t1; proxy_temp_path $W/t2; fastcgi_temp_path $W/t3; uwsgi_temp_path $W/t4; scgi_temp_path $W/t5;
 server { listen $A:8081; root $W/www; } server { listen $A:8443 ssl; ssl_certificate $W/c.pem; ssl_certificate_key $W/k.pem; root $W/www; } }
C
printf 'server.document-root="%s"\nserver.port=8082\nserver.bind="%s"\nserver.modules=()\n' "$W/www" "$A" > l.conf
P=()
root/usr/sbin/nginx -c "$W/n.conf" > s1.log 2>&1 & P+=($!)
root/usr/sbin/lighttpd -D -f "$W/l.conf" -m root/usr/lib/lighttpd > s2.log 2>&1 & P+=($!)
python3 -m http.server 8083 --bind "$A" --directory www > s3.log 2>&1 & P+=($!)
root/usr/sbin/dropbear -F -E -R -r "$W/db.key" -p "$A:8022" > s4.log 2>&1 & P+=($!)
sleep 2; ss -tln | grep -F "$A"
PORTS=22,80,8022,8081,8082,8083,8443
nmap -sV -Pn -p $PORTS -oX theirs.xml "$A" | grep -E "^[0-9]+/"
cd "$here/.."; python3 -B run.py --help > /dev/null; C=VA07-$$
python3 -B run.py init --case-id $C --examiner lab --authorized 2>&1 | tail -2
python3 -B run.py vuln services --case $C --target "$A" --ports $PORTS --authorized
echo "command ended with $?"; python3 -B lab/oracle_services.py "$W/theirs.xml"
kill "${P[@]}"; wait; echo "still listening on the address:"; ss -tln | grep -F "$A" || echo none
