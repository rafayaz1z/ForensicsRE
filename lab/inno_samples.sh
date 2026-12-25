#!/bin/bash
# LAB ONLY (rx-07), in the Ubuntu VM: own small installers with .bin files, built by old official Inno Setup compilers (unpacked with innoextract) under wine.
# Arguments: folder of the compilers, output folder, versions, length of a .bin file, packing methods. 20 to 30 MB each, so a few at a time.
# Nothing that is built here is ever run.   bash inno_samples.sh ~/rx07i ~/rx07b
export WINEPREFIX=$HOME/rx07w WINEDEBUG=-all; IN=$1; OUT=$2; mkdir -p $OUT/src; cd $OUT
python3 -c "
import random; r=random.Random(5)
open('src/random.bin','wb').write(r.randbytes(900000)); open('src/note.txt','w').write('a harmless test file\n'*5000)
open('src/mixed.dat','wb').write(b''.join(r.choice([b'one ',b'two ',r.randbytes(40)]) for _ in range(40000)))"
cp $IN/innosetup-5.6.1/app/ISCmplr.dll src/program.dll
VERSIONS=${3:-"isetup-2.0.19 isetup-3.0.7 isetup-4.0.8 isetup-4.2.7 isetup-5.1.4 isetup-5.1.14 isetup-5.3.3-unicode isetup-5.4.3 innosetup-5.6.1 innosetup-5.6.1-unicode innosetup-6.2.2"}; SLICE=${4:-300000}; PACKS=${5:-"zip bzip/9 lzma lzma2 none"}
for v in $VERSIONS; do
 c=$IN/$v/app/ISCC.exe; [ -f $c ] || { echo "$v: no command line compiler"; continue; }
 for pack in $PACKS; do for per in 1 3; do
  n=$v-${pack%/*}-$per; mkdir -p $n
  { printf '[Setup]\r\nAppName=Harmless\r\nAppVerName=Harmless 1\r\nDefaultDirName={pf}\\Harmless\r\nOutputDir=%s\r\nOutputBaseFilename=setup\r\n' $n
    printf 'DiskSpanning=yes\r\n%s\r\nCompression=%s\r\n%s' "$(case $v in isetup-[23]*) printf "DiskSize=$SLICE";; *) printf "DiskSliceSize=$SLICE\r\nSlicesPerDisk=$per";; esac)" $pack "$(case $v in isetup-[23]*) ;; *) printf "SolidCompression=$([ $per = 3 ] && echo yes || echo no)\r\n";; esac)"
    printf '[Files]\r\nSource: "src\\*.*"; DestDir: "{app}\\sub"\r\n'; } > $n.iss
  timeout 60 wine $c $n.iss < /dev/null > $n.log 2>&1; mv $n.iss $n/script.txt
  if [ -f $n/setup.exe ]; then mkdir -p $n/x; timeout 60 innoextract -e -s -d $n/x $n/setup.exe > $n/ie.log 2>&1; echo "$n: $(ls $n/*.bin | wc -l) bin files, innoextract $? $(find $n/x -type f | wc -l) files"; (cd $n/x; find . -type f -exec sha256sum {} +) > $n/sums.txt
  else echo "$n: not built: $(grep -i error $n.log | head -2 | tr -d '\r' | tr '\n' ' ' | cut -c1-120)"; fi
 done; done; done
