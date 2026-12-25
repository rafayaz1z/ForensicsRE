#!/bin/bash
# LAB ONLY (reva-more-10, Ubuntu VM): the tool's DHCPv6 question through a relay. Client c0 | relay r0, r1 | server s1, each in its own network,
# nothing installed: relays ISC dhcrelay 4.4.3 (lab/get_lab_targets_more10.py) and dnsmasq; servers dnsmasq, ISC dhcpd 4.4.3 and Kea 3.0.3
# (unpacked in KEA-ROOT). Judge: nmap broadcast-dhcp6-discover on c0. Files go to /run (RAM).
#    sudo unshare --net --mount --pid --fork --kill-child bash lab/oracle_dhcp6_relay.sh RELAY-ROOT KEA-ROOT
REL=$1; R=$2; HERE=$(cd "$(dirname "$0")/.." && pwd); mount -t tmpfs tmpfs /run; mount -t proc proc /proc; W=/run/fre; mkdir -p $W /run/netns /run/kea
export LD_LIBRARY_PATH=$R/usr/lib/x86_64-linux-gnu:$R/usr/lib/x86_64-linux-gnu/kea
ip link set lo up; ip netns add rel; ip netns add srv
ip link add c0 type veth peer name r0 netns rel; ip netns exec rel ip link add r1 type veth peer name s1 netns srv
ip link set c0 up; ip netns exec rel ip link set r0 up; ip netns exec rel ip link set r1 up; ip netns exec srv ip link set s1 up
ip netns exec rel ip link set lo up; ip netns exec srv ip link set lo up
ip -6 addr add fd00:7::2/64 dev c0 nodad; ip netns exec rel ip -6 addr add fd00:7::1/64 dev r0 nodad
ip netns exec rel ip -6 addr add fd00:8::1/64 dev r1 nodad; ip netns exec srv ip -6 addr add fd00:8::2/64 dev s1 nodad
ip netns exec srv ip -6 route add fd00:7::/64 via fd00:8::1; ip netns exec rel sysctl -qw net.ipv6.conf.all.forwarding=1; sleep 3
LL=$(ip netns exec rel ip -6 -o addr show dev r0 scope link | awk '{print $4}' | cut -d/ -f1)
SLL=$(ip netns exec srv ip -6 -o addr show dev s1 scope link | awk '{print $4}' | cut -d/ -f1)
echo "relay link-local $LL; server link-local $SLL"
cat > $W/isc.conf <<C
option dhcp6.name-servers fd00:6::53; option dhcp6.domain-search "lab6.test"; option dhcp6.sntp-servers fd00:6::123; option dhcp6.info-refresh-time 3600;
subnet6 fd00:8::/64 { } subnet6 fd00:7::/64 { range6 fd00:7::100 fd00:7::200; }
C
cat > $W/kea.json <<C
{"Dhcp6": {"interfaces-config": {"interfaces": ["s1/fd00:8::2"]}, "lease-database": {"type": "memfile", "persist": false},
 "option-data": [{"name": "dns-servers", "data": "fd00:6::53"}, {"name": "domain-search", "data": "lab6.test"}, {"name": "sntp-servers", "data": "fd00:6::123"}, {"name": "information-refresh-time", "data": "3600"}],
 "subnet6": [{"id": 1, "subnet": "fd00:7::/64", "pools": [{"pool": "fd00:7::100-fd00:7::200"}]}]}}
C
server() {
  case $1 in
    dnsmasq) ip netns exec srv dnsmasq -d --port=0 --interface=s1 --dhcp-leasefile=$W/dm.leases --pid-file=$W/dm.pid --dhcp-range=fd00:7::100,fd00:7::200,64 \
               --dhcp-option=option6:dns-server,[fd00:6::53] --dhcp-option=option6:domain-search,lab6.test --dhcp-option=option6:sntp-server,[fd00:6::123] > $W/srv.log 2>&1 & ;;
    isc) touch $W/l6; ip netns exec srv $R/usr/sbin/dhcpd -6 -f -d -cf $W/isc.conf -lf $W/l6 -pf $W/p6 s1 > $W/srv.log 2>&1 & ;;
    kea) KEA_DHCP_DATA_DIR=/run/kea KEA_PIDFILE_DIR=/run/kea KEA_LOCKFILE_DIR=none ip netns exec srv $R/usr/sbin/kea-dhcp6 -c $W/kea.json > $W/srv.log 2>&1 & ;;
  esac; SP=$!; }
relay() {
  case $1 in
    dhcrelay) ip netns exec rel $REL/usr/sbin/dhcrelay -6 -d -pf $W/rel.pid -l r0 -u fd00:8::2%r1 > $W/rel.log 2>&1 & ;;
    dnsmasq) ip netns exec rel dnsmasq -d --port=0 --interface=r0 --pid-file=$W/rel.pid --dhcp-relay=fd00:7::1,fd00:8::2 > $W/rel.log 2>&1 & ;;
  esac; RP=$!; }
ask() { cd $HERE; python3 -I - "$LL%c0" fd00:7::1 <<'P'
import sys
sys.path.insert(0, ".")
from forensicsre.engines.scan import moreask
for a in sys.argv[1:]:
    r = moreask.ask_dhcp6(a, 3.0)
    print("  ours", a.split("%")[0][:10], "|", r["state"], "|", r["extra"][:330])
    print("  server id", (r.get("dhcp6") or {}).get("server id", ""))
P
timeout 40 nmap -6 --script broadcast-dhcp6-discover -e c0 2>&1 | grep -E "\|" | sed 's/^/  nmap /'; }
for s in dnsmasq isc kea; do for r in dhcrelay dnsmasq; do
  echo "== server $s, relay $r"; server $s; sleep 4; relay $r; sleep 3; ask; kill $RP $SP; wait $RP $SP; sleep 1
  grep -iE "error|fail|relay" $W/rel.log | head -n 3 | sed 's/^/  relay log: /'
  grep -vE "WARN|INFO  \[kea-dhcp6.(dhcpsrv|commands|hosts|database)" $W/srv.log | tail -n 4 | cut -c1-260 | sed 's/^/  server log: /'
done; done
echo "== without a relay, the server asked on its own link (its identifier against its own card)"
ip link add c9 type veth peer name s9 netns srv; ip link set c9 up; ip netns exec srv ip link set s9 up; ip netns exec srv ip -6 addr add fd00:9::1/64 dev s9 nodad; sleep 3
S9=$(ip netns exec srv ip -6 -o addr show dev s9 scope link | awk '{print $4}' | cut -d/ -f1)
ip netns exec srv dnsmasq -d --port=0 --interface=s9 --dhcp-leasefile=$W/dm9.leases --pid-file=$W/dm9.pid --dhcp-range=fd00:9::100,fd00:9::200,64 --dhcp-option=option6:dns-server,[fd00:6::53] > $W/s9.log 2>&1 & P9=$!; sleep 4
grep -iE "error|fail|warn|fatal|bad" $W/s9.log | head -n 3 | sed 's/^/  server log: /'
(cd $HERE; python3 -I -c "
import sys; sys.path.insert(0, '.')
from forensicsre.engines.scan import moreask
r = moreask.ask_dhcp6('$S9%c9', 3.0); print('  ours', r['state'], '|', r['extra'][:300])"); kill $P9; wait $P9
echo "== without a relay, a server with only one card"
ip netns add one; ip link add c8 type veth peer name o8 netns one; ip link set c8 up; ip netns exec one ip link set lo up; ip netns exec one ip link set o8 up
ip netns exec one ip -6 addr add fd00:a::1/64 dev o8 nodad; sleep 3
O8=$(ip netns exec one ip -6 -o addr show dev o8 scope link | awk '{print $4}' | cut -d/ -f1)
ip netns exec one dnsmasq -d --port=0 --interface=o8 --dhcp-leasefile=$W/dm8.leases --pid-file=$W/dm8.pid --dhcp-range=fd00:a::100,fd00:a::200,64 --dhcp-option=option6:dns-server,[fd00:6::53] > $W/s8.log 2>&1 & P8=$!; sleep 4
(cd $HERE; python3 -I -c "
import sys; sys.path.insert(0, '.')
from forensicsre.engines.scan import moreask
r = moreask.ask_dhcp6('$O8%c8', 3.0); print('  ours', r['state'], '|', r['extra'][:300])"); kill $P8; wait $P8
