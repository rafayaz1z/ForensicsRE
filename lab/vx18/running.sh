#!/bin/bash
# LAB ONLY (vx-18): what auditctl -l prints for the rules of 50-cis.rules, for the answer key of the running-rules check. auditctl and
# libauparse are UNPACKED from Ubuntu's packages (apt-get download, dpkg -x), not installed; no audit daemon is started. The rules are
# loaded into the kernel for a moment and removed again (auditctl -D); the -e line is NEVER loaded (-e 2 would lock them until a reboot).
#   bash running.sh WORKDIR      (WORKDIR holds x/ from dpkg -x of auditd and libauparse0t64)
set -u
cd "$1" || exit 1
A="sudo -n env LD_LIBRARY_PATH=$PWD/x/usr/lib/x86_64-linux-gnu $PWD/x/usr/sbin/auditctl"
R=$(dirname "$0")/50-cis.rules
[ "$($A -l)" = "No rules" ] || { echo "the kernel holds audit rules already: nothing loaded"; exit 1; }
grep -v '^-e' "$R" | grep -v '^#' > same.rules                                     # 1: the same rules as the file
grep -v '^-e' "$R" | grep -v '^#' | grep -v 'time-change' > other.rules             # 2: the time rules left out, one more watch
echo '-w /etc/motd -p wa -k extra' >> other.rules
for k in same other; do
    $A -R $k.rules > load-$k.txt 2>&1
    $A -l > auditctl-l-$k.txt
    $A -s > auditctl-s-$k.txt
    $A -D > /dev/null
done
$A -l
