#!/bin/bash
# LAB ONLY (Ubuntu VM, rx-27): one Inno Setup installer with its own password whose encrypted chunk is larger than 64 MiB (70 MiB of noise,
# which packing cannot make smaller), built by the official 5.5.8 compiler under wine, for lab/oracle_inno_password.py. Nothing is run
# but the compiler.   bash lab/inno_big_password_sample.sh OUT WINEPREFIX COMPILERFOLDER   (OUT must not exist)
set -uo pipefail
OUT=$1; PREFIX=$2; FOLDER=$3; mkdir "$OUT"; mkdir -p "$OUT/src"; cd "$OUT"
head -c 73400320 /dev/urandom > src/noise.bin; seq 1 20000 > src/numbers.txt
cat > pw-big.iss <<ISS
[Setup]
AppName=rx27 lab
AppVersion=1.0
DefaultDirName={pf}\\rx27lab
OutputDir=.
OutputBaseFilename=pw-big
Password=rx27-lab-password
Encryption=yes
Compression=lzma
SolidCompression=yes
[Files]
Source: "src\\noise.bin"; DestDir: "{app}"
Source: "src\\numbers.txt"; DestDir: "{app}"
ISS
WINEDEBUG=-all WINEPREFIX="$PREFIX" timeout 900 wine "$FOLDER/ISCC.exe" /Q pw-big.iss > pw-big.log 2>&1 || echo "FAILED: $(tail -2 pw-big.log | tr '\n' ' ')"
ls -la pw-big.exe; sha256sum src/* > src.sha256
