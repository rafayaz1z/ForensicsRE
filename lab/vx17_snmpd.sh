#!/bin/bash
# LAB ONLY (vx-17): our own net-snmp 5.9.4 snmpd, built with --enable-blumenthal-aes so that it knows Cisco's AES-192/256 (AES192C, AES256C).
# Ubuntu's snmpd package does not have these forms. Made-up test users and passwords, for the tour step of vx-17 only.
#   bash vx17_snmpd.sh build TARBALL   (net-snmp-5.9.4.tar.gz, SHA-256 8b4de013...0b544; builds in /tmp/vx17, about 3 minutes)
#   bash vx17_snmpd.sh start | stop     (UDP port 16163 of the VM; the files of a run stay in /run/user/$UID/vx17snmpd)
SRC=/tmp/vx17/net-snmp-5.9.4
RUN=/run/user/$(id -u)/vx17snmpd
case "$1" in
build)
    mkdir -p /tmp/vx17 && tar -xzf "$2" -C /tmp/vx17 && cd "$SRC" || exit 1
    ./configure -q --prefix=/tmp/vx17/ns --enable-blumenthal-aes --disable-embedded-perl --without-perl-modules --disable-manuals \
        --disable-scripts --disable-shared --enable-static --with-defaults > ../conf.log 2>&1 || exit 1
    make -j4 -C snmplib > ../make1.log 2>&1 && make -j4 -C apps snmpget > ../make2.log 2>&1 && make -j4 -C agent > ../make3.log 2>&1 && echo "built: $SRC/agent/snmpd"
    ;;
start)
    [ -x "$SRC/agent/snmpd" ] || { echo "NOT started: $SRC/agent/snmpd is missing (lost when the VM restarts); run: bash vx17_snmpd.sh build TARBALL"; exit 1; }
    mkdir -p "$RUN/p"
    cat > "$RUN/snmpd.conf" <<CONF
agentAddress udp:16163
sysDescr ForensicsRE vx-17 test agent (net-snmp 5.9.4, Cisco AES forms)
sysName vx17-test
sysContact nobody
sysLocation lab
createUser fre17aes256c SHA vx11-auth-pass AES256C vx11-priv-pass
createUser fre17aes192c MD5 vx11-auth-pass AES192C vx11-priv-pass
rouser fre17aes256c priv
rouser fre17aes192c priv
CONF
    SNMP_PERSISTENT_DIR="$RUN/p" "$SRC/agent/snmpd" -C -c "$RUN/snmpd.conf" -Lf "$RUN/snmpd.log" -p "$RUN/snmpd.pid" -M /dev/null -m "" || exit 1
    sleep 1; [ -s "$RUN/snmpd.pid" ] && echo "started, pid $(cat "$RUN/snmpd.pid"), UDP 16163" || { echo "NOT started:"; tail -3 "$RUN/snmpd.log"; exit 1; }
    ;;
stop)
    pid=$(cat "$RUN/snmpd.pid" 2>&1) && kill "$pid" && echo "stopped, pid $pid" || echo "was not running"          # snmpd removes its pid file itself
    ;;
*)
    echo "use: build TARBALL | start | stop"; exit 2
    ;;
esac
