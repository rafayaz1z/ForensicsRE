#!/bin/bash
# LAB ONLY (rx-12), in the Ubuntu VM: runs Python's own tests on the standard library as it is, and once more with our rebuilt modules in front of it.
# Only modules of which every function was rebuilt are put in front. Equal results mean: the rebuilt source behaves like the original in these tests.
# bash oracle_python_suite.sh VERSION FULLVERSION osmall-VERSION.pkl [NUMBER OF THE TRY]      tests: github.com/python/cpython, tag vFULLVERSION, PSF licence
v=$1; full=$2; box=$HOME/rx12/suite-$v; over=over${4:-1}
mkdir -p "$box/run" "$box/tests" && mkdir "$box/$over" || exit 1
~/pys/3.14/python/bin/python3 - "$full" "$box" "$3" "$over" <<'P'
import hashlib, io, pickle, sys, tarfile, urllib.request
full, box, ours, over = sys.argv[1:]
import os
raw = b'' if os.listdir(box + '/tests') else urllib.request.urlopen(f"https://codeload.github.com/python/cpython/tar.gz/refs/tags/v{full}", timeout=100).read()
raw and print("source", full, len(raw), "bytes, SHA-256", hashlib.sha256(raw).hexdigest())
with tarfile.open(fileobj=io.BytesIO(raw)) if raw else open(os.devnull) as t:
    for m in t if raw else ():
        part = m.name.split("/", 1)[-1]
        if m.isfile() and part.startswith("Lib/test/") and not part.endswith((".zip", ".whl")) and m.size < 3_000_000:
            m.name = part[4:]
            t.extract(m, box + "/tests", filter="data")
n = 0
for f, text in pickle.load(open(ours, "rb")):
    name = f.split("/")[-1]
    if text and "not rebuilt as source" not in text and name not in ("site.py", "sitecustomize.py"):
        open(f"{box}/{over}/{name}", "w", encoding="utf-8").write(text)
        n += 1
print(n, "rebuilt modules in front")
P
names="argparse textwrap difflib statistics fractions dataclasses enum ast configparser csv shlex string tokenize heapq bisect calendar contextlib copy pprint random sched optparse getopt gettext fileinput fnmatch glob pickle pickletools queue tarfile zipfile shutil tempfile uuid weakref functools decimal datetime struct base64 cmd code codeop quopri posixpath ntpath genericpath plistlib netrc mailbox selectors secrets linecache operator abc hmac ipaddress numbers colorsys timeit keyword reprlib graphlib types stat compileall py_compile zipimport bdb pdb socketserver ftplib smtplib poplib imaplib nntplib telnetlib mimetypes webbrowser zipapp symtable tabnanny pyclbr"
cd "$box/run"
for what in plain $over; do
  [ $what = plain ] && [ -s "$box/plain.txt" ] && continue
  path=$box/tests; [ $what = plain ] || path=$box/$over:$box/tests
  one() { t=$1
    [ -e "$box/tests/test/test_$t.py" ] || [ -d "$box/tests/test/test_$t" ] || return
    echo "$t $(PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=$path timeout 100 ~/pys/$v/python/bin/python3 -W ignore -m unittest test.test_$t < /dev/null 2>&1 | tee "$box/$what-$t.log" | grep -aE '^(Ran|OK|FAILED)' | sed 's/ in .*//' | tr '\n' ' ')"
  }
  for t in $names; do one $t; done > "$box/$what.txt"
done
echo "$v: $(wc -l < "$box/plain.txt") test files; different results:"; diff "$box/plain.txt" "$box/$over.txt"
awk '{for(i=1;i<NF;i++) if($i=="Ran") n+=$(i+1)} END {print n, "tests"}' "$box/$over.txt"
