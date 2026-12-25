#!/bin/bash
# LAB ONLY (Ubuntu VM, va-17): test TLS servers of our own on 127.0.0.1, ports 47001 to 47008. bash lab/tls_servers.sh start FOLDER | stop FOLDER
set -uo pipefail
if [ "$1" = stop ]; then while read -r p; do kill "$p" && echo "stopped $p"; done < "$2/pids"; exit 0; fi
mkdir "$2" || exit 1; cd "$2"
new() { openssl req -x509 -newkey "$2" -nodes -keyout "$1.key" -out "$1.pem" -subj "/CN=$1.lab.test" "${@:3}" 2>>log; }
new good rsa:2048 -days 365 -addext "subjectAltName=DNS:good.lab.test,DNS:*.wild.test"
new small rsa:1024 -days 10 -sha1
new ec ec:<(openssl ecparam -name prime256v1) -days 365 -addext "subjectAltName=IP:127.0.0.1"
new old rsa:2048 -not_before 20200101000000Z -not_after 20210101000000Z
new future rsa:2048 -not_before 20400101000000Z -not_after 20410101000000Z
new ca rsa:2048 -days 900
openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=leaf.lab.test" 2>>log; openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 200 -extfile <(echo subjectAltName=DNS:leaf.lab.test) -out leaf.pem 2>>log
openssl dhparam -out dh1024.pem 1024 2>>log
serve() { port=$1; shift; openssl s_server -accept 127.0.0.1:$port -quiet "$@" >>log 2>&1 & echo $! >> pids; }
serve 47001 -cert good.pem -key good.key
serve 47002 -cert small.pem -key small.key -cipher 'ALL:COMPLEMENTOFALL:@SECLEVEL=0' -min_protocol TLSv1 -dhparam dh1024.pem
serve 47003 -cert ec.pem -key ec.key -tls1_3
serve 47004 -cert old.pem -key old.key -cipher 'AES128-SHA:@SECLEVEL=0' -tls1_1
serve 47005 -cert leaf.pem -key leaf.key -cert_chain ca.pem
serve 47006 -cert leaf.pem -key leaf.key -tls1_2
serve 47007 -cert future.pem -key future.key -ciphersuites TLS_AES_128_GCM_SHA256 -cipher ECDHE-RSA-AES256-GCM-SHA384
serve 47008 -cert good.pem -key good.key -no_tls1_3 -legacy_renegotiation -cipher 'ADH-AES128-SHA256:AES256-GCM-SHA384:@SECLEVEL=0'
sleep 1; wc -l < pids
