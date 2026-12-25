#!/bin/bash
# medium_label.sh COMMIT: print the live-medium label for one build, FRE-<COMMIT in upper case>.
# The label is the ISO volume name, the live-media= boot option and the only device live-boot will mount
# (usr/lib/live/boot/9999-forensicsre-label). One label per build, so a disk carrying another ForensicsRE
# build's label (or the old fixed FORENSICSRE) is never taken for this medium.
# ISO 9660 allows at most 32 characters; only letters, digits and "-" are accepted. Anything else: exit 2, no output.
set -euo pipefail
c=${1:-}
export LC_ALL=C
if [ -z "$c" ] || [ "${#c}" -gt 28 ] || [[ "$c" == *[!A-Za-z0-9-]* ]]; then
    echo "medium_label.sh: not a short commit id: '$c'" >&2
    exit 2
fi
echo "FRE-${c^^}"
