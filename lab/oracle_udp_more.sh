#!/bin/bash
# LAB ONLY (vx-07, in the Ubuntu VM): our UDP questions and nmap -sU -sV against real servers.   bash lab/oracle_udp_more.sh NEWFOLDER
# The servers come from packages that are only unpacked; they run in a network area of their own (unshare -n) on 10.9.9.1 and end with it.
set -uo pipefail
[ ! -e "$1" ] || { echo "REFUSED: give a new folder"; exit 2; }
here=$(cd "$(dirname "$0")/.." && pwd); mkdir "$1"; cd "$1"; W=$PWD; mkdir root debs tftp; cd debs
apt-get download -q kamailio coturn minidlna miniupnpd strongswan-charon strongswan-starter libstrongswan strongswan-libcharon openvpn memcached atftpd krb5-kdc rpcbind openipmi libopenipmi0t64 libcoap3-bin wsdd frr xinetd dnsmasq-base \
  $(apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts --no-breaks --no-replaces --no-enhances kamailio coturn minidlna miniupnpd strongswan-charon openvpn memcached atftpd krb5-kdc rpcbind openipmi libcoap3-bin frr xinetd \
  | grep "^[a-z]" | sort -u | while read -r p; do dpkg -s "$p" 2>&1 | grep -q "^Status: install ok" || apt-cache show "$p" 2>&1 | grep -q "^Filename" && ! dpkg -s "$p" 2>&1 | grep -q "^Status: install ok" && echo "$p"; done) 2>&1 | grep -v "^Get\|^Fetched"
sha256sum *.deb > ../debs.sha256; ls | wc -l; du -sh . ; for d in *.deb; do dpkg-deb -x "$d" ../root; done
cd "$W"; sudo unshare -nmpf --mount-proc bash "$here/lab/oracle_udp_more_inner.sh" "$W" "$here"
