"""LAB ONLY (Ubuntu VM, rx-06): small Go programs of our own for many systems and Go versions, with symbols (answer key) and stripped twins.
    python3 -I lab/go_samples.py NEWFOLDER TOOLS     TOOLS = folder for the official Go toolchains (go.dev/dl, BSD licence, SHA-256 from the same page's list)
Nothing that is built is run."""
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

SOURCE = '''package main

import (
\t"fmt"
\t"os"
\t"strings"
)

type box struct{ size int }

func (b *box) Grow(n int) int { b.size += n; return b.size }

//go:noinline
func lantern(text string) string { return strings.ToUpper(text) + "!" }

func main() {
\tb := &box{len(os.Args)}
\tgo func() { b.Grow(3) }()
\tfmt.Println(lantern("falcon"), b.Grow(2))
}
'''
VERSIONS = {"1.11.13": "", "1.15.15": "", "1.17.13": "", "1.19.13": "", "1.22.12": ""}
SYSTEMS = ["linux/amd64", "linux/386", "linux/arm", "linux/arm64", "linux/mips", "linux/mipsle", "linux/mips64le", "windows/amd64", "windows/386"]


def main():
    out, tools = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir()
    tools.mkdir(exist_ok=True)
    (out / "src").mkdir()
    (out / "src" / "main.go").write_text(SOURCE)
    (out / "src" / "go.mod").write_text("module example.org/lantern\n\ngo 1.11\n")
    index = {r["version"]: r for r in json.loads(urllib.request.urlopen("https://go.dev/dl/?mode=json&include=all").read())}
    programs = {"system": "go"}
    for v in VERSIONS:
        name = f"go{v}.linux-amd64.tar.gz"
        want = next(f["sha256"] for f in index["go" + v]["files"] if f["filename"] == name)
        folder = tools / v
        if not folder.exists():
            data = urllib.request.urlopen("https://go.dev/dl/" + name).read()
            got = hashlib.sha256(data).hexdigest()
            print(name, len(data), got, got == want, flush=True)
            if got != want:
                continue
            import io
            with tarfile.open(fileobj=io.BytesIO(data)) as box:
                folder.mkdir()
                box.extractall(folder, [m for m in box if not m.name.startswith("go/pkg/linux_amd64_race") and not m.name.startswith(("go/test", "go/doc", "go/api"))], filter="data")
        programs[v] = str(folder / "go" / "bin" / "go")
    for v, go in programs.items():
        for system in SYSTEMS:
            goos, arch = system.split("/")
            env = {**os.environ, "GOOS": goos, "GOARCH": arch, "CGO_ENABLED": "0", "GOTOOLCHAIN": "local", "GOFLAGS": "-mod=mod", "GO111MODULE": "on",
                   "GOCACHE": str(out / ("cache-" + v))}
            env.pop("GOROOT", None)
            for kind, flags in (("full", ""), ("stripped", "-s -w")):
                path = out / kind / f"{v}-{goos}-{arch}"
                done = subprocess.run([go, "build", "-ldflags", flags, "-o", str(path.resolve()), "."], cwd=out / "src", env=env, capture_output=True, text=True)
                if done.returncode:
                    print("FAILED", v, system, done.stderr[-300:])
        print(v, "done", flush=True)


main()
