# ForensicsRE live system: blockdev, dmesg helpers and other disk tools are in sbin, which Debian leaves out of the PATH
# of ordinary users (found on a real PC, 2026-12-16). Changing anything still needs sudo.
case ":$PATH:" in *:/usr/sbin:*) ;; *) PATH="$PATH:/usr/sbin:/sbin"; export PATH ;; esac
# Start the menu on the first console after automatic login (once per login shell).
if [ "$(tty 2>/dev/null)" = "/dev/tty1" ] && [ -z "${FRE_MENU:-}" ]; then
    export FRE_MENU=1
    /usr/local/bin/forensicsre-menu
fi
