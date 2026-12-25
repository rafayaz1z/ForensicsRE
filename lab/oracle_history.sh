#!/bin/bash
# Lab only, Ubuntu VM: rows of a COPY of a browser History file as JSON, read by the sqlite3 program. Usage: oracle_history.sh FOLDER
cd "$1" || exit 1
db='file:History?mode=ro&immutable=1'
sqlite3 -json "$db" 'select v.id, v.visit_time, v.transition, u.url, u.title from visits v left join urls u on u.id = v.url' > visits.json
sqlite3 -json "$db" 'select d.*, (select c.url from downloads_url_chains c where c.id = d.id order by c.chain_index desc limit 1) as url from downloads d' > downloads.json
sqlite3 -json "$db" 'select k.term, u.url from keyword_search_terms k left join urls u on u.id = k.url_id' > terms.json
wc -c visits.json downloads.json terms.json
