#!/bin/bash
# LAB ONLY (va-08, in the Ubuntu VM): our UDP questions against nmap -sU -sV on the same ports of one address.   bash lab/udp_services.sh ADDRESS NEWFOLDER
# dnsmasq (unpacked only) and a second chronyd are started as root for it on ports 53 and 123 of that address and stopped again by their process ids.
set -uo pipefail
A=$1; [ ! -e "$2" ] || { echo "REFUSED: give a new folder"; exit 2; }
here=$(cd "$(dirname "$0")/.." && pwd); mkdir "$2"; cd "$2"; W=$PWD; mkdir root
apt-get download -q dnsmasq-base 2>&1 | grep -v "^Get\|^Fetched"; sha256sum *.deb; dpkg-deb -x dnsmasq-base*.deb root
sudo root/usr/sbin/dnsmasq -k -p 53 -a "$A" -z -R -h -C /dev/null --pid-file="$W/d.pid" -u "$USER" > d.log 2>&1 &
sudo /usr/sbin/chronyd -x -d "port 123" "bindaddress $A" "allow" "local stratum 5" "cmdport 0" "pidfile /run/chrony/chronyd-lab.pid" > c.log 2>&1 &
sleep 2; P=53,123,161,5353,9999
sudo nmap -sU -sV --version-intensity 2 --max-retries 2 -Pn -p $P -oX theirs.xml "$A" | grep "/udp"
cd "$here"; K=VA08-$$; python3 -B run.py init --case-id $K --examiner lab --authorized | tail -1
python3 -B run.py vuln services --case $K --target "$A" --udp $P --authorized; echo "command ended with $?"
sudo kill "$(sudo cat "$W/d.pid")" "$(sudo cat /run/chrony/chronyd-lab.pid)"; wait; tail -n 2 "$W/d.log" "$W/c.log"
