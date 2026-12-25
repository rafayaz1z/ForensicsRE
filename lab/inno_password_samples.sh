#!/bin/bash
# LAB ONLY (Ubuntu VM, rx-20): Inno Setup 5 installers with their own password (Encryption=yes), built with the official compiler under
# wine, for lab/oracle_inno_password.py. Our own text files only; nothing is run but the compiler.
#   bash lab/inno_password_samples.sh OUT TEXTFILE PREFIX[=COMPILERFOLDER]...   (a wine folder; the compiler in C:\is* there, or in COMPILERFOLDER, with ISCrypt.dll)
set -uo pipefail
OUT=$1; TEXT=$2; shift 2; mkdir -p "$OUT/src/sub"; cd "$OUT"
head -c 60000 "$TEXT" > src/history.txt; seq 1 20000 > src/numbers.txt; printf 'x' > src/one.txt
head -c 30000 /dev/urandom > src/random.bin; tail -c 20000 "$TEXT" > src/sub/tail.txt
export WINEDEBUG=-all
for prefix in "$@"; do
  folder=${prefix#*=}; [ "$folder" = "$prefix" ] && folder=""; prefix=${prefix%%=*}
  v=$(basename "$prefix" | sed 's/wine-inno-//; s/wine-inno//')
  if [ -n "$folder" ]; then iscc="$folder/ISCC.exe"; else iscc=$(ls "$prefix"/drive_c/is*/ISCC.exe | head -1); fi
  for comp in lzma zip bzip; do
    for solid in yes no; do
      name="pw-$v-$comp-solid$solid"
      cat > "$name.iss" <<ISS
[Setup]
AppName=rx20 lab
AppVersion=1.0
AppVerName=rx20 lab 1.0
DefaultDirName={pf}\\rx20lab
OutputDir=.
OutputBaseFilename=$name
Password=rx20-lab-password
Encryption=yes
Compression=$comp
SolidCompression=$solid
[Files]
Source: "src\\history.txt"; DestDir: "{app}"
Source: "src\\numbers.txt"; DestDir: "{app}"
Source: "src\\one.txt"; DestDir: "{app}"
Source: "src\\random.bin"; DestDir: "{app}"
Source: "src\\sub\\tail.txt"; DestDir: "{app}\\sub"
ISS
      WINEPREFIX="$prefix" timeout 120 wine "$iscc" /Q "$name.iss" > "$name.log" 2>&1 || echo "FAILED: $name $(tail -2 $name.log | tr '\n' ' ')"
    done
  done
done
ls *.exe 2>/dev/null | wc -l
