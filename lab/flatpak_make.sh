#!/bin/bash
# LAB ONLY (vx-14): a small flatpak repository of our own (no network): one runtime, four apps, installed for one user and for the system.
# bash lab/flatpak_make.sh WORK FLATPAK   (WORK: a new, empty folder; FLATPAK: the flatpak program)
set -e
W=$1; FP=$2; mkdir -p $W; cd $W
export FLATPAK_USER_DIR=$W/user FLATPAK_SYSTEM_DIR=$W/system
mkdir -p rt/usr/bin rt/files
printf "[Runtime]\nname=org.test.Platform\n" > rt/metadata
echo hi > rt/usr/bin/hello
$FP build-export --runtime repo rt stable >/dev/null
mk() { id=$1; br=$2; ver=$3; name=$4; lic=$5
  d=app-$id-$br; mkdir -p $d/files/bin
  printf "[Application]\nname=$id\nruntime=org.test.Platform/x86_64/stable\nsdk=org.test.Platform/x86_64/stable\n" > $d/metadata
  printf '#!/bin/sh\n' > $d/files/bin/hello
  if [ -n "$ver" ]; then
    mkdir -p $d/files/share/app-info/xmls
    printf '<?xml version="1.0"?>\n<components version="0.8" origin="flatpak">\n<component type="desktop-application"><id>%s</id><name>%s</name><summary>A test app</summary><project_license>%s</project_license><releases><release version="%s" timestamp="1767312000"/><release version="0.9" timestamp="1735689600"/></releases></component>\n</components>\n' "$id" "$name" "$lic" "$ver" | gzip > $d/files/share/app-info/xmls/$id.xml.gz
  fi
  $FP build-finish --command=hello $d >/dev/null
  $FP build-export ${6:+--end-of-life="$6"} repo $d $br >/dev/null
}
mk org.test.Hello stable 1.2.3 "Hello Test" MIT
mk org.test.Hello beta 2.0rc1 "Hello Test" MIT
mk org.test.Plain stable "" "" ""
mk com.example.Viewer stable 3.4.5 "Example Viewer" GPL-3.0-or-later
mk org.test.Old stable 0.1 "Old Test" MIT "no longer kept up; use org.test.Hello"
$FP build-update-repo repo >/dev/null
$FP remote-add --user --no-gpg-verify test file://$W/repo
$FP install -y --user --noninteractive test org.test.Platform//stable org.test.Hello//stable org.test.Hello//beta org.test.Plain//stable org.test.Old//stable
sudo env LD_LIBRARY_PATH=$LD_LIBRARY_PATH FLATPAK_SYSTEM_DIR=$W/system $FP remote-add --system --no-gpg-verify test file://$W/repo
sudo env LD_LIBRARY_PATH=$LD_LIBRARY_PATH FLATPAK_SYSTEM_DIR=$W/system $FP install -y --system --noninteractive test org.test.Platform//stable com.example.Viewer//stable
