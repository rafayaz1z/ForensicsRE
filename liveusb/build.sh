#!/bin/bash
# Build the ForensicsRE live ISO (Debian 13 trixie, live-build, command line only). Runs in the Ubuntu lab VM.
#
#   liveusb/build.sh SRC_ZIP COMMIT OUTDIR [TAG]
#
# SRC_ZIP is `git archive --format=zip` of the commit to put on the stick; it is unpacked to /opt/forensicsre in the
# live system together with a RELEASE file (tag, commit and the zip's SHA-256; release_file.sh). Ubuntu's own live-build package is an old
# fork that cannot build Debian 13, so a Debian 13 build chroot is made once with debootstrap and Debian's own
# live-build runs inside it. Needs sudo and network (deb.debian.org). Every build uses a new, dated folder; nothing
# is deleted. The ISO, its SHA-256 and the list of its Debian packages with their sources are copied to OUTDIR.
set -euo pipefail

SRC_ZIP=$(readlink -f "$1")
COMMIT=$2
OUTDIR=$(readlink -f "$3")
TAG=${4:-}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${FRE_LIVE_WORK:-$HOME/forensicsre-6e3/live-build}
CHROOT=$WORK/debian-trixie-builder
MIRROR=http://deb.debian.org/debian
STAMP=$(date +%Y%m%d-%H%M%S)
PROJ=/build/fre-$STAMP
LABEL=$(bash "$HERE/medium_label.sh" "$COMMIT")        # one live-medium label per build, e.g. FRE-69976DB
APPEND="$(sed -e "s/@LABEL@/$LABEL/g" "$HERE/bootappend.txt")"
ZIP_SHA=$(sha256sum "$SRC_ZIP" | cut -d' ' -f1)
RELEASE=$(bash "$HERE/release_file.sh" "$COMMIT" "$ZIP_SHA" "$STAMP" "$TAG")   # stops here when the tag is not usable
unzip -Z1 "$SRC_ZIP" run.py >/dev/null ||                # a zip made with --prefix puts the tool in the wrong place
    { echo "run.py is not at the top of $SRC_ZIP: make it with git archive --format=zip, without --prefix" >&2; exit 2; }
mkdir -p "$WORK" "$OUTDIR"
# Keep the desktop file indexer (GNOME localsearch) out of the build folder: on 2026-12-16 a build stopped because
# debootstrap's /sys mount stayed in the new chroot while the indexer was reading there (likely cause, not proven).
touch "$WORK/.trackerignore"
LOG=$OUTDIR/build-$STAMP.log
exec > >(tee -a "$LOG") 2>&1

echo "== build $STAMP, tag ${TAG:-none}, commit $COMMIT, label $LABEL, zip $ZIP_SHA"

# 1. Debian 13 build chroot with live-build (once).
if [ ! -x "$CHROOT/usr/bin/lb" ]; then
    echo "== debootstrap trixie into $CHROOT"
    sudo debootstrap --include=ca-certificates trixie "$CHROOT" "$MIRROR"
    sudo chroot "$CHROOT" apt-get update
    sudo chroot "$CHROOT" env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        live-build debootstrap squashfs-tools xorriso cpio mtools dosfstools \
        grub-pc-bin grub-efi-amd64-bin grub-efi-amd64-signed shim-signed syslinux syslinux-common isolinux \
        ca-certificates unzip
fi
echo "== live-build $(sudo chroot "$CHROOT" dpkg-query -W -f='${Version}' live-build)"

# 2. Mounts for the build (undone on exit).
mounted=()
cleanup() {
    for ((i=${#mounted[@]}-1; i>=0; i--)); do sudo umount -l "${mounted[$i]}" || true; done
}
trap cleanup EXIT
for m in proc sys dev dev/pts; do
    sudo mount --bind "/$m" "$CHROOT/$m"; mounted+=("$CHROOT/$m")
done

# 3. A new live-build project.
sudo mkdir -p "$CHROOT$PROJ"
sudo chroot "$CHROOT" /bin/sh -c "cd $PROJ && lb config \
    --distribution trixie --archive-areas main --architectures amd64 \
    --binary-images iso-hybrid --debian-installer none --memtest none \
    --apt-recommends false --firmware-binary false --firmware-chroot false \
    --mirror-bootstrap $MIRROR --mirror-chroot $MIRROR --mirror-binary $MIRROR \
    --iso-application ForensicsRE --iso-volume $LABEL --iso-publisher ForensicsRE \
    --bootappend-live '$APPEND' \
    --bootappend-live-failsafe '$APPEND noapic noapm nodma nomce nosmp nosplash'"
sudo cp -r "$HERE/config/includes.chroot/." "$CHROOT$PROJ/config/includes.chroot/"
# Only our own hooks are copied and made executable (lb config also puts absolute symlinks to Debian's default
# hooks there; they only resolve inside the chroot).
for hook in "$HERE/config/hooks/normal/"*.hook.chroot; do
    sudo install -m 0755 "$hook" "$CHROOT$PROJ/config/hooks/normal/$(basename "$hook")"
done
# The label for live-boot (read from /etc/live/boot/* by live-boot, copied into the initramfs by its hook).
sudo mkdir -p "$CHROOT$PROJ/config/includes.chroot/etc/live/boot"
printf 'FRE_MEDIUM_LABEL=%s\n' "$LABEL" | sudo tee "$CHROOT$PROJ/config/includes.chroot/etc/live/boot/forensicsre-label.conf" >/dev/null
grep -v '^#' "$HERE/packages.list" | sudo tee "$CHROOT$PROJ/config/package-lists/forensicsre.list.chroot" >/dev/null

# 4. ForensicsRE itself, read from the zip, with a RELEASE file.
sudo mkdir -p "$CHROOT$PROJ/config/includes.chroot/opt/forensicsre"
sudo cp "$SRC_ZIP" "$CHROOT$PROJ/src.zip"
sudo chroot "$CHROOT" unzip -q "$PROJ/src.zip" -d "$PROJ/config/includes.chroot/opt/forensicsre"
printf '%s\n' "$RELEASE" | sudo tee "$CHROOT$PROJ/config/includes.chroot/opt/forensicsre/RELEASE" >/dev/null

# 5. Build.
sudo chroot "$CHROOT" /bin/sh -c "cd $PROJ && lb build"

# 6. Copy out.
ISO=$(ls "$CHROOT$PROJ"/*.iso | head -1)
NAME=forensicsre-live-$COMMIT-$STAMP.iso
cp "$ISO" "$OUTDIR/$NAME"
(cd "$OUTDIR" && sha256sum "$NAME" | tee "$NAME.sha256")

# 7. The Debian packages in it with their exact versions, their sources and the source offer (docs/LIVEUSB_SOURCES.md).
FORMAT=$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import source_list; print(source_list.FORMAT)' "$HERE")
sudo chroot "$CHROOT$PROJ/chroot" dpkg-query -W -f="$FORMAT" > "$OUTDIR/$NAME.query"
python3 "$HERE/source_list.py" --boot-packages "$LOG" > "$OUTDIR/$NAME.boot"
# live-build itself: its boot menus and pictures are in the ISO
{ xargs sudo chroot "$CHROOT$PROJ/chroot" apt-cache --no-all-versions show < "$OUTDIR/$NAME.boot"; echo
  sudo chroot "$CHROOT" apt-cache --no-all-versions show "live-build=$(sudo chroot "$CHROOT" dpkg-query -W -f='${Version}' live-build)"; } > "$OUTDIR/$NAME.show"
python3 "$HERE/source_list.py" "$OUTDIR/$NAME.query" "$CHROOT$PROJ/binary/live/filesystem.packages" "$OUTDIR/$NAME.show" \
    "$NAME" "$CHROOT$PROJ/config/includes.chroot/opt/forensicsre/RELEASE" > "$OUTDIR/$NAME.packages.txt"
echo "== package list $OUTDIR/$NAME.packages.txt"
echo "== ISO $OUTDIR/$NAME"
