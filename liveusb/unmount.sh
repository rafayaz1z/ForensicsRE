#!/bin/bash
# Unmount a test disk that was mounted a moment ago:  liveusb/unmount.sh DIR
# Another program of the computer can look at a new disk for a moment; umount then says "target is busy". So try again, up to
# 100 times with 0.1 s between them (10 to 15 seconds). Never forced or "lazy": if it stays busy, the last error of umount is shown and returned.
set -euo pipefail
tries=${UNMOUNT_TRIES:-100}
for ((i = 1; i <= tries; i++)); do
    message=$(sudo umount "$1" 2>&1) && exit 0
    code=$?
    sleep "${UNMOUNT_WAIT:-0.1}"
done
echo "$message" >&2
echo "still busy after $tries tries: $1" >&2
exit "$code"
