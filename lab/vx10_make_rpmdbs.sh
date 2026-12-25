#!/bin/bash
# vx-10 (lab only, Ubuntu VM): RPM databases in three forms, made from small packages we build ourselves.
# Nothing is installed on the system: rpm writes only into the given --dbpath folders (--justdb, no files).
# Usage: bash vx10_make_rpmdbs.sh COUNT [FOLDER]   -> FOLDER (default ~/vx10)/{sqlite,ndb,bdb,bdb16k}/ and expected.txt
set -e
N=${1:-300}
B=${2:-~/vx10}; mkdir -p $B/build $B/rpms
cd $B
for i in $(seq 1 $N); do
  cat > build/p$i.spec <<EOF
Name: fre-test-$i
Version: 1.$((i % 7)).$i
Release: $((i % 3 + 1)).el7
Epoch: $((i % 4))
Summary: ForensicsRE vx-10 test package $i
License: MIT
BuildArch: noarch
%description
Test package $i for the RPM database reader of ForensicsRE. $(head -c $(( (i * 37) % 3000 )) /dev/zero | tr '\0' 'x')
%files
EOF
done
for i in $(seq 1 $N); do
  rpmbuild -bb --define "_buildhost labhost" --define "_topdir $B/build/top" --define "_rpmdir $B/rpms" --quiet build/p$i.spec > /dev/null
done
mkdir -p sqlite
rpm --initdb --dbpath $B/sqlite
rpm -i --justdb --nodeps --noscripts --dbpath $B/sqlite $B/rpms/noarch/*.rpm
rpm -qa --dbpath $B/sqlite --qf '%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE} %{ARCH}\n' | sort > expected.txt
mkdir -p ndb && cp sqlite/rpmdb.sqlite ndb/
rpmdb --rebuilddb --dbpath $B/ndb --define '_db_backend ndb'
ls -la ndb
# Berkeley DB: the same heads as key (package number, little-endian) and value, written with db5.3_load
python3 - "$B" <<'EOF'
import sqlite3, struct, sys
base = sys.argv[1]
with sqlite3.connect(base + "/sqlite/rpmdb.sqlite") as db:
    rows = db.execute("select hnum, blob from Packages").fetchall()
for name, size in (("bdb", 4096), ("bdb16k", 16384)):
    with open(f"{base}/{name}.dump", "w") as out:
        out.write(f"VERSION=3\nformat=bytevalue\ntype=hash\ndb_pagesize={size}\nHEADER=END\n")
        for hnum, blob in rows:
            out.write(" " + struct.pack("<I", hnum).hex() + "\n " + bytes(blob).hex() + "\n")
        out.write("DATA=END\n")
EOF
for name in bdb bdb16k; do
  mkdir -p $name; db5.3_load -f $name.dump $name/Packages
  rpm -qa --dbpath $B/$name --define '_db_backend bdb_ro' --qf '%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE} %{ARCH}\n' | sort > $name-rpm.txt
  cmp $name-rpm.txt expected.txt && echo "$name: rpm bdb_ro reads the same $(wc -l < expected.txt) packages"
done
rpm -qa --dbpath $B/ndb --define '_db_backend ndb' --qf '%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE} %{ARCH}\n' | sort > ndb-rpm.txt
cmp ndb-rpm.txt expected.txt && echo "ndb: rpm reads the same $(wc -l < expected.txt) packages"
sha256sum sqlite/rpmdb.sqlite ndb/Packages.db bdb/Packages bdb16k/Packages
