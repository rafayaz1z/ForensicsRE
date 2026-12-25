#!/bin/bash
# LAB ONLY (vx-20): our own DHCPv6 test service for run.py vuln services --udp 547. dnsmasq runs in its own network namespace
# (unshare -n, no name, so nothing is left under /run/netns), joined to this computer by one veth pair; no system configuration
# is read (-C /dev/null), the lease file is in W. When dnsmasq stops, its namespace and both veth ends go away by themselves.
#   bash dhcp6_lab.sh start W      prints the pid of dnsmasq
#   bash dhcp6_lab.sh stop W
set -u
W=$2
case "$1" in
start)
  mkdir -p "$W"
  sudo ip link add fr6v0 type veth peer name fr6v1 || exit 1
  sudo unshare -n sh -c "echo \$\$ > $W/ns.pid; until ip -o link | grep -q fr6v1; do sleep 0.2; done; ip link set lo up; \
    ip addr add fd00:6:20::1/64 dev fr6v1 nodad; ip link set fr6v1 up; \
    exec dnsmasq -d -C /dev/null --port=0 --interface=fr6v1 --bind-interfaces --dhcp-leasefile=$W/leases --pid-file= \
      --dhcp-range=fd00:6:20::100,fd00:6:20::1ff,64,1h --dhcp-option=option6:dns-server,[fd00:6:20::53] \
      --dhcp-option=option6:domain-search,lab6.test --dhcp-option=option6:sntp-server,[fd00:6:20::123] \
      --dhcp-option=option6:information-refresh-time,3600 --log-dhcp" > "$W/dnsmasq.log" 2>&1 &
  while [ ! -s "$W/ns.pid" ]; do sleep 0.2; done
  sudo ip link set fr6v1 netns "$(cat "$W/ns.pid")"
  sudo ip addr add fd00:6:20::2/64 dev fr6v0 nodad
  sudo ip link set fr6v0 up
  sleep 2
  cat "$W/ns.pid" ;;
stop)
  sudo kill "$(cat "$W/ns.pid")"
  sleep 1
  ip link show fr6v0 || echo "fr6v0 gone" ;;
esac
