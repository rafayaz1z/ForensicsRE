# runs as root inside its own network and mount area; $1 = folder of the oracle script, $2 = folder of ForensicsRE
W=$1; cd "$W"; mkdir -p box all; mount -t tmpfs t box; mkdir box/up box/wk; cp -a root box/root      # overlapping folders are refused, so everything lies in memory
ip link set lo up; unshare -n sleep 600 & H=$!; sleep 0.5; ip link add d0 type veth peer name p0; ip link set p0 netns $H; ASK="nsenter -n -t $H"; $ASK ip addr add 10.9.9.2/24 dev p0; $ASK ip link set p0 up; $ASK ip link set lo up
 ip addr add 10.9.9.1/24 dev d0; ip link set d0 up multicast on; ip route add 239.0.0.0/8 dev d0
mount -t overlay overlay -o "lowerdir=$W/box/root:/,upperdir=$W/box/up,workdir=$W/box/wk" all || exit 3
mount -t proc proc all/proc; mount --bind /dev all/dev; mkdir -p all/run all/tmp all/srv/tftp; mount -t tmpfs t all/run; mount -t tmpfs t all/tmp; mount --bind "$2" all/mnt
IN="chroot all"; A=10.9.9.1
cat > all/tmp/kam.cfg <<K
#!KAMAILIO
children=1
listen=udp:$A:5060
loadmodule "sl.so"
loadmodule "pv.so"
loadmodule "xlog.so"
request_route { sl_send_reply("200","OK"); exit; }
K
$IN /usr/sbin/kamailio -DD -E -f /tmp/kam.cfg -u root -g root > log.kam 2>&1 &
$IN /usr/bin/turnserver -n -L $A -p 3478 --no-tls --no-dtls --no-cli --log-file stdout > log.turn 2>&1 &
mkdir -p all/tmp/media all/tmp/db; printf 'port=8200\nnetwork_interface=d0\nmedia_dir=/tmp/media\ndb_dir=/tmp/db\nlog_dir=/tmp/db\nfriendly_name=lab\n' > all/tmp/dlna.conf
$IN /usr/sbin/minidlnad -S -f /tmp/dlna.conf -P /tmp/dlna.pid > log.dlna 2>&1 &
$IN /usr/bin/memcached -u root -U 11211 -p 11211 -l $A > log.mem 2>&1 &
$IN /usr/sbin/atftpd --daemon --no-fork --bind-address $A --user root --group root /srv/tftp > log.tftp 2>&1 &
$IN /usr/sbin/rpcbind -f > log.rpc 2>&1 &
printf 'defaults\n{\n only_from = 0.0.0.0/0\n}\n' > all/tmp/x.conf
for s in echo:7 daytime:13 chargen:19 time:37; do printf 'service %s\n{\n type = INTERNAL UNLISTED\n id = %s-dgram\n socket_type = dgram\n protocol = udp\n user = root\n wait = yes\n port = %s\n}\n' ${s%:*} ${s%:*} ${s#*:} >> all/tmp/x.conf; done
$IN /usr/sbin/xinetd -dontfork -f /tmp/x.conf > log.xinetd 2>&1 &
openssl req -x509 -newkey rsa:2048 -nodes -keyout all/tmp/k.pem -out all/tmp/c.pem -subj /CN=lab -days 30 2> log.key
$IN /usr/sbin/openvpn --dev null --ifconfig-noexec --mode server --tls-server --local $A --port 1194 --proto udp --ca /tmp/c.pem --cert /tmp/c.pem --key /tmp/k.pem --dh none --verb 3 > log.ovpn 2>&1 &
printf 'config setup\nconn lab\n left=%s\n right=%%any\n authby=secret\n keyexchange=ikev1\n ike=aes128-sha1-modp1024!\n auto=add\n' $A > all/etc/ipsec.conf; echo ': PSK "lab-only"' > all/etc/ipsec.secrets
($IN /usr/sbin/ipsec start --nofork > log.ike 2>&1) &
printf '[libdefaults]\n default_realm = LAB.TEST\n' > all/etc/krb5.conf; mkdir -p all/etc/krb5kdc all/var/lib/krb5kdc
printf '[kdcdefaults]\n kdc_listen = 88\n[realms]\n LAB.TEST = { database_name = /tmp/principal\n key_stash_file = /tmp/stash }\n' > all/etc/krb5kdc/kdc.conf
$IN /usr/sbin/kdb5_util create -s -r LAB.TEST -P lab-only > log.kdb 2>&1; $IN /usr/sbin/krb5kdc -n > log.kdc 2>&1 &
cat > all/tmp/lan.conf <<K
name "lab"
set_working_mc 0x20
  startlan 1
    addr $A 623
    priv_limit admin
    allowed_auths_callback none md2 md5 straight
    allowed_auths_user none md2 md5 straight
    allowed_auths_operator none md2 md5 straight
    allowed_auths_admin none md2 md5 straight
    guid a123456789abcdefa123456789abcdef
  endlan
  user 1 true "" "" user 10 none md2 md5 straight
  user 2 true "lab" "lab-only" admin 10 none md2 md5 straight
K
printf 'mc_setbmc 0x20\nmc_add 0x20 0 no-device-sdrs 0x23 9 8 0x9f 0x1291 0xf02 persist_sdr\nmc_enable 0x20\n' > all/tmp/emu
$IN /usr/bin/ipmi_sim -c /tmp/lan.conf -f /tmp/emu -n -s /tmp > log.ipmi 2>&1 < /dev/null &
$IN /usr/bin/coap-server-notls -A $A > log.coap 2>&1 &
$IN python3 /usr/bin/wsdd -i d0 -v > log.wsdd 2>&1 &
mkdir -p all/run/frr all/etc/frr all/run/rpcbind; echo 'frrvty:x:990:root' >> all/etc/group; printf 'router rip\n network 10.9.9.0/24\n redistribute connected\n' > all/etc/frr/ripd.conf; : > all/etc/frr/zebra.conf
$IN /usr/lib/frr/zebra -u root -g root -i /run/z.pid > log.zebra 2>&1 & sleep 1; $IN /usr/lib/frr/ripd -u root -g root -i /run/r.pid > log.rip 2>&1 & sleep 1
$IN /usr/lib/frr/mgmtd -u root -g root -i /run/m.pid > log.mgmt 2>&1 & sleep 2; $IN /usr/bin/vtysh -c 'configure terminal' -c 'router rip' -c 'network d0' -c 'route 10.77.0.0/16' -c end > log.vty 2>&1
ip link add d1 type dummy; ip addr add 203.0.113.7/24 dev d1; ip link set d1 up
printf 'ext_ifname=d1\nlistening_ip=d0\nenable_natpmp=yes\nenable_upnp=yes\nsecure_mode=yes\nuuid=00000000-0000-0000-0000-000000000001\nallow 1024-65535 10.9.9.0/24 1024-65535\n' > all/tmp/upnp.conf
U=$(ls all/usr/sbin | grep miniupnpd | head -1); $IN /usr/sbin/$U -d -f /tmp/upnp.conf > log.upnp 2>&1 &
printf '[server]\nhost-name=labhost\nuse-ipv6=no\nenable-dbus=no\n[publish]\npublish-addresses=yes\n' > all/tmp/avahi.conf; mkdir -p all/etc/avahi/services all/run/avahi-daemon
printf '<?xml version="1.0"?><service-group><name>lab</name><service><type>_ssh._tcp</type><port>22</port></service></service-group>' > all/etc/avahi/services/lab.service
$IN /usr/sbin/avahi-daemon --no-drop-root --no-chroot -f /tmp/avahi.conf > log.avahi 2>&1 &
$IN /usr/lib/frr/zebra -u root -g root --log stdout -i /run/z.pid -z /run/frr/z.api > log.zebra 2>&1 & sleep 1; $IN /usr/lib/frr/ripd -u root -g root -f /tmp/ripd.conf -z /run/frr/z.api -i /run/r.pid > log.rip 2>&1 &
mkdir -p all/tmp/smb all/run/samba; printf '[global]\nworkgroup = LABGROUP\nnetbios name = LABHOST\nprivate dir = /tmp/smb\nncalrpc dir = /tmp/smb/nc\nlock directory = /tmp/smb\nstate directory = /tmp/smb\ncache directory = /tmp/smb\npid directory = /tmp/smb\ninterfaces = 10.9.9.1/24\nbind interfaces only = no\nserver min protocol = NT1\n' > all/tmp/smb.conf
$IN /usr/sbin/nmbd -F --no-process-group -s /tmp/smb.conf -l /tmp/smb --debug-stdout > log.nmbd 2>&1 &
sleep 8; ss -ulnp | awk '{print $4,$6}' | cut -c1-80
P=7,13,17,19,37,53,69,88,111,123,137,161,177,389,443,500,520,623,1194,1434,1900,2049,3478,3702,5060,5351,5353,5683,11211
echo "== nmap"; $ASK nmap -sU -sV --version-intensity 5 --max-retries 2 -Pn -n -p $P -oX theirs.xml $A | grep udp
echo "== ours"; cd "$2"; $ASK python3 -B - <<K
from forensicsre.engines.scan import services
rows = services.scan_udp("$A",[int(p) for p in "$P".split(",")],2.0)
import json; open("$W/answers.json","w").write(json.dumps({r["asked"]: r["greeting"].encode("latin-1").hex() for r in rows if r["state"]=="open"},indent=1))
for r in rows: print(r["port"],r["state"],r["service"],"|",r["product"],r["version"],"|",r["extra"][:230], "" if r["service"] or r["state"]!="open" else repr(r["greeting"][:80]))
K
cd "$W"; for j in $(jobs -p); do [ -d /proc/$j ] && kill $j; done; sleep 1
