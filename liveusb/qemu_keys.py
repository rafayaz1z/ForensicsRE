#!/usr/bin/env python3
"""Type text into a QEMU guest through the monitor socket (sendkey), one key at a time.

    qemu_keys.py SOCKET TEXT [DELAY]

A newline in TEXT ("\\n" as two characters is also accepted) presses Enter. Only the characters needed for GRUB
command lines are mapped; any other character stops with an error before anything is sent.
"""
import socket
import sys
import time

NAMED = {" ": "spc", "-": "minus", "=": "equal", ".": "dot", ",": "comma", "/": "slash", "\n": "ret",
         "_": "shift-minus", "$": "shift-4", "{": "shift-bracket_left", "}": "shift-bracket_right",
         ":": "shift-semicolon", "'": "apostrophe", '"': "shift-apostrophe", "+": "shift-equal", ";": "semicolon",
         "(": "shift-9", ")": "shift-0", "~": "shift-grave_accent", "|": "shift-backslash", ">": "shift-dot"}


def key_names(text):
    names = []
    for ch in text:
        if ch in NAMED:
            names.append(NAMED[ch])
        elif "a" <= ch <= "z" or "0" <= ch <= "9":
            names.append(ch)
        elif "A" <= ch <= "Z":
            names.append("shift-" + ch.lower())
        else:
            raise SystemExit(f"qemu_keys: no key for {ch!r}")
    return names


def main(argv):
    sock_path, text = argv[1], argv[2].replace("\\n", "\n")
    delay = float(argv[3]) if len(argv) > 3 else 0.12
    names = key_names(text)
    s = socket.socket(socket.AF_UNIX)
    s.connect(sock_path)
    time.sleep(0.3)
    for name in names:
        s.sendall(f"sendkey {name}\n".encode())
        time.sleep(delay)
    time.sleep(0.3)
    s.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
