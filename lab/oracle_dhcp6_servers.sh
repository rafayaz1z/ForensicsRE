#!/bin/bash
# LAB ONLY (reva-final-11, Ubuntu VM): DHCPv6 question of the tool against ISC dhcpd 4.4.3 and Kea 3.0.3, unpacked in FOLDER/root (nothing installed), in their own
# network.   sudo unshare --net --mount --pid --fork --kill-child bash lab/oracle_dhcp6_servers.sh FOLDER
R=$1/root; HERE=$(cd "$(dirname "$0")/.." && pwd); mount -t tmpfs tmpfs /run; mount -t tmpfs tmpfs /tmp; mount -t proc proc /proc
export LD_LIBRARY_PATH=$R/usr/lib/x86_64-linux-gnu:$R/usr/lib/x86_64-linux-gnu/kea
mkdir -p /run/netns; ip netns add srv; ip link set lo up
ip link add c0 type veth peer name s0 netns srv; ip link set c0 up; ip netns exec srv ip link set s0 up; ip netns exec srv ip link set lo up
ip netns exec srv ip -6 addr add fd00:6::1/64 dev s0 nodad; ip -6 addr add fd00:6::2/64 dev c0 nodad; sleep 3
LL=$(ip netns exec srv ip -6 -o addr show dev s0 scope link | awk '{print $4}' | cut -d/ -f1)
cat > /tmp/isc.conf <<C
option dhcp6.name-servers fd00:6::53; option dhcp6.domain-search "lab6.test"; option dhcp6.sntp-servers fd00:6::123; option dhcp6.info-refresh-time 3600;
subnet6 fd00:6::/64 { range6 fd00:6::100 fd00:6::200; }
C
cat > /tmp/kea.json <<C
{"Dhcp6": {"interfaces-config": {"interfaces": ["s0", "s0/fd00:6::1"]}, "lease-database": {"type": "memfile", "persist": false},
 "option-data": [{"name": "dns-servers", "data": "fd00:6::53"}, {"name": "domain-search", "data": "lab6.test"}, {"name": "sntp-servers", "data": "fd00:6::123"}, {"name": "information-refresh-time", "data": "3600"}],
 "subnet6": [{"id": 1, "subnet": "fd00:6::/64", "interface": "s0", "pools": [{"pool": "fd00:6::100-fd00:6::200"}]}]}}
C
ask() { cd $HERE; python3 - "$LL%c0" fd00:6::1 <<'P'
import sys
from forensicsre.engines.scan import moreask
for a in sys.argv[1:]:
    r = moreask.ask_dhcp6(a, 3.0)
    print(a.split("%")[0][:8], "|", r["state"], "|", r["asked"][:110], "|", r["extra"][:230], "|", r["greeting"].encode("latin-1").hex())
P
timeout 40 nmap -6 --script broadcast-dhcp6-discover -e c0 2>&1 | grep "|"; }
echo "== ISC"; touch /tmp/l6; ip netns exec srv $R/usr/sbin/dhcpd -6 -f -d -cf /tmp/isc.conf -lf /tmp/l6 -pf /tmp/p6 s0 > /tmp/isc.log 2>&1 & sleep 4; ask; kill %1; tail -n 5 /tmp/isc.log
echo "== Kea"; mkdir -p /run/kea; KEA_DHCP_DATA_DIR=/run/kea KEA_PIDFILE_DIR=/run/kea KEA_LOCKFILE_DIR=none ip netns exec srv $R/usr/sbin/kea-dhcp6 -c /tmp/kea.json > /tmp/kea.log 2>&1 & sleep 5; ask; grep -iE "error|inform|fatal" /tmp/kea.log | tail -n 5
