#!/bin/bash
# release_file.sh COMMIT ZIP_SHA256 BUILT [TAG]: print the RELEASE file of the live system (/opt/forensicsre/RELEASE).
# With a tag the first line is tag=<TAG>. A tag may hold letters, digits, ".", "_" and "-" (at most 40, not "-" first).
# The medium label does not use the tag: it allows no dots (medium_label.sh). Anything else: exit 2, no output.
set -euo pipefail
export LC_ALL=C
tag=${4:-}
if [ "${#tag}" -gt 40 ] || [[ "$tag" == *[!A-Za-z0-9._-]* ]] || [[ "$tag" == -* ]]; then
    echo "release_file.sh: not a usable tag name: '$tag'" >&2
    exit 2
fi
if [ -n "$tag" ]; then printf 'tag=%s\n' "$tag"; fi
printf 'commit=%s\nsha256=%s\nbuilt=%s\n' "$1" "$2" "$3"
