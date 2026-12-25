#!/bin/bash
# vx-11 (lab only, Ubuntu VM): our own snmpd on port 16161 with made-up test users, one per kind of encryption.
# start: bash vx11_snmpd.sh start   stop: bash vx11_snmpd.sh stop   check with net-snmp's own snmpget: bash vx11_snmpd.sh oracle
# The passwords below are made up for this test only.
B=~/vx11; mkdir -p $B/persist
case "$1" in
start)
  cat > $B/snmpd.conf <<'EOF'
agentAddress udp:0.0.0.0:16161
sysLocation ForensicsRE vx-11 test room
sysContact nobody@forensicsre.invalid
createUser fretestdes SHA "vx11-auth-pass" DES "vx11-priv-pass"
createUser fretestmd5 MD5 "vx11-auth-pass" DES "vx11-priv-pass"
createUser fretestaes SHA "vx11-auth-pass" AES "vx11-priv-pass"
createUser fretestaes192 SHA "vx11-auth-pass" AES192 "vx11-priv-pass"
createUser fretestaes256 SHA-256 "vx11-auth-pass" AES256 "vx11-priv-pass"
createUser fretestaes256b SHA-512 "vx11-auth-pass" AES256 "vx11-priv-pass"
createUser fretestauth SHA "vx11-auth-pass"
rouser fretestdes priv
rouser fretestmd5 priv
rouser fretestaes priv
rouser fretestaes192 priv
rouser fretestaes256 priv
rouser fretestaes256b priv
rouser fretestauth auth
EOF
  snmpd -C -c $B/snmpd.conf -p $B/snmpd.pid -Lf $B/snmpd.log --persistentDir=$B/persist
  sleep 1; cat $B/snmpd.pid; echo; tail -3 $B/snmpd.log ;;
stop)
  kill "$(cat $B/snmpd.pid)" && echo stopped ;;
oracle)
  for u in fretestdes:SHA:DES fretestmd5:MD5:DES fretestaes:SHA:AES fretestaes192:SHA:AES-192 fretestaes256:SHA-256:AES-256 fretestaes256b:SHA-512:AES-256; do
    IFS=: read n a p <<< "$u"
    echo "== $n $a $p"; snmpget -v3 -l authPriv -u $n -a $a -A vx11-auth-pass -x ${p/-/} -X vx11-priv-pass 127.0.0.1:16161 1.3.6.1.2.1.1.6.0 1.3.6.1.2.1.1.4.0 2>&1
  done ;;
esac
