#!/bin/bash
# LAB ONLY (reva-final-11, Ubuntu VM, root): real servers from Ubuntu's own packages, unpacked in a folder (nothing is installed), each started in its own
# network and file view (unshare, overlay), asked by us and by nmap -sV.   sudo unshare --net --mount --pid --fork --uts --kill-child bash lab/oracle_tcp_versions.sh FOLDER   (FOLDER/root: the packages)
B=$1; HERE=$(cd "$(dirname "$0")/.." && pwd)
L=$(mktemp -d /run/lab-XXXX); mount -t tmpfs tmpfs $L; mkdir $L/{sq,up,work,m}
[ -f $B/root.sq ] || mksquashfs $B/root $B/root.sq -comp lz4 -quiet -no-progress
mount -o loop,ro $B/root.sq $L/sq; mount -t overlay overlay -o lowerdir=$L/sq:/,upperdir=$L/up,workdir=$L/work $L/m || exit 1
D=$B; B=$L
for d in proc sys dev; do mount --rbind /$d $B/m/$d; done
mount -t tmpfs tmpfs $B/m/dev/shm; mount -t tmpfs tmpfs $B/m/tmp; mount -t tmpfs tmpfs $B/m/run
ip link set lo up; mount -t proc proc /proc
mkdir -p $B/m/tmp/{redis,zk,mq,mpd,svn,news,gps}; chmod 777 $B/m/tmp/*
echo '127.0.0.1 localhost labvm' > $B/m/etc/hosts; hostname labvm
cat > $B/m/tmp/start.sh <<'S'
cd /tmp; export HOME=/tmp LANG=C.UTF-8; ldconfig
for u in memcache gearman news cyrus proxy icecast2 mpd rabbitmq asterisk beanstalkd munin; do getent passwd $u > /dev/null || echo "$u:x:$((RANDOM+2000)):65534::/tmp:/bin/sh" >> /etc/passwd; done
memcached -u nobody -p 11211 -l 127.0.0.1 > mc.log 2>&1 &
beanstalkd -l 127.0.0.1 -p 11300 > bs.log 2>&1 &
gearmand --listen 127.0.0.1 -p 4730 -l /tmp/gm.log > gm2.log 2>&1 &
printf 'listener 1883 127.0.0.1\nallow_anonymous true\nuser root\n' > mq.conf; mosquitto -c mq.conf > mq.log 2>&1 &
nats-server -a 127.0.0.1 -p 4222 > nats.log 2>&1 &
CP=$(ls /usr/share/java/*.jar | grep -v jcl-over | tr '\n' ':'); printf 'tickTime=2000\ndataDir=/tmp/zk\nclientPort=2181\nadmin.enableServer=false\n' > zoo.cfg
java -cp "$CP" org.apache.zookeeper.server.ZooKeeperServerMain zoo.cfg > zk.log 2>&1 &
mkdir -p /etc/rabbitmq; echo '[].' > /etc/rabbitmq/advanced.config; epmd -daemon 2>&1; HOME=/tmp RABBITMQ_NODENAME=lab@localhost RABBITMQ_MNESIA_BASE=/tmp/rm RABBITMQ_LOG_BASE=/tmp/rl RABBITMQ_NODE_IP_ADDRESS=127.0.0.1 /usr/lib/rabbitmq/bin/rabbitmq-server > rm.log 2>&1 &
printf 'http_port 127.0.0.1:3128\npid_filename /tmp/sq.pid\ncache_log /tmp/sq.log\naccess_log none\ncoredump_dir /tmp\nshutdown_lifetime 1 second\nhttp_access deny all\n' > sq.conf; echo "cache_effective_user nobody" >> sq.conf; touch sq.log; chmod 666 sq.*; $(ls /usr/sbin/squid* | head -1) -N -f sq.conf > sq2.log 2>&1 &
printf 'Port 8888\nListen 127.0.0.1\n' > tp.conf; tinyproxy -d -c tp.conf > tp.log 2>&1 &
sed 's/<!--.*-->//' /etc/icecast2/icecast.xml > ice.xml; sed -i 's#<port>8000#<bind-address>127.0.0.1</bind-address><port>8000#; s#/var/log/icecast2#/tmp#' ice.xml; su nobody -s /bin/sh -c 'icecast2 -c /tmp/ice.xml' > ice.log 2>&1 &
pure-ftpd -S 127.0.0.1,2121 -e > pf.log 2>&1 &
gpsd -N -n -S 2947 -F /tmp/gps.sock > gps.log 2>&1 &
printf 'bind_to_address "127.0.0.1"\nport "6600"\ndb_file "/tmp/mpd/db"\nmusic_directory "/tmp/mpd"\n' > mpd.conf; mpd --no-daemon mpd.conf > mpd.log 2>&1 &
svnadmin create svn/r; svnserve -d --foreground --listen-host 127.0.0.1 -r svn > svn.log 2>&1 &
printf '[x]\npath=/tmp\n' > rs.conf; rsync --daemon --no-detach --address 127.0.0.1 --config rs.conf > rs.log 2>&1 &
printf 'host 127.0.0.1\nport 4949\nallow ^127\\.0\\.0\\.1$\nbackground 0\nsetsid 0\nlog_file /tmp/mn.log\npid_file /tmp/mn.pid\nhost_name labvm\n' > mn.conf; munin-node --config /tmp/mn.conf > mn2.log 2>&1 &
mkdir -p /run/asterisk; cp -r /etc/asterisk ast; printf '[general]\nenabled=yes\nport=5038\nbindaddr=127.0.0.1\n' > ast/manager.conf; sed -i 's#^astetcdir.*#astetcdir => /tmp/ast#; s#^;*runuser.*##; s#^;*rungroup.*##' ast/asterisk.conf; asterisk -f -C /tmp/ast/asterisk.conf > as.log 2>&1 &
sleep 260
S
chroot $B/m bash /tmp/start.sh &
sleep 35
cd $HERE
python3 - <<'P'
import json, sys
from forensicsre.engines.scan import services, versions
for port in (873, 1883, 2121, 2181, 2947, 3128, 3690, 4222, 4730, 4949, 5038, 5672, 6600, 8000, 8888, 11211, 11300):
    r = services.look("127.0.0.1", port, 3.0, 6.0)
    print(port, r["state"], "|", r["service"], "|", r["product"], "|", r["version"], "|", r["extra"][:150], "|", versions.programs(r))
    probe = next((x for x in services.PROBES if x[0] == r["asked"] or port in x[1]), None)
    raw = services._ask("127.0.0.1", port, probe[2]() if probe else b"HEAD / HTTP/1.0\r\n\r\n" if port in (3128, 8000, 8888) else b"", 3.0)
    print("  RAW", json.dumps({str(port): [r["service"], r["product"], r["version"], raw[:1500].hex()]}))
P
for p in 873 1883 2121 2181 2947 3128 3690 4222 4730 4949 5038 5672 6600 8000 8888 11211 11300; do (timeout 100 nmap -n -sV -Pn -p $p 127.0.0.1 | grep "/tcp" || echo "$p nmap: no answer within 100 s") & done; sleep 101
cp $B/m/tmp/*.log $D/logs/
