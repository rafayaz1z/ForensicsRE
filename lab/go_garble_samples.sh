#!/bin/bash
# LAB ONLY (Ubuntu VM, rx-19): Go programs of our own, each built plainly, stripped, and with garble 0.17 (names replaced on purpose). Nothing is run.
#   bash lab/go_garble_samples.sh NEWFOLDER        needs go 1.26 and garble 0.17 in ~/go/bin17
set -euo pipefail
[ $# -eq 1 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name"; exit 2; }
mkdir "$1"; out=$(cd "$1" && pwd); export PATH=$PATH:$HOME/go/bin17
for p in beacon walker server; do mkdir -p "$out/src/$p"; done
cat > "$out/src/beacon/main.go" <<'GO'
package main

import ("crypto/sha256"; "fmt"; "net/http"; "os"; "strings")

type Beacon struct{ Host string }

func (b Beacon) Send(data string) error { _, err := http.Post("http://"+b.Host+"/up", "text/plain", strings.NewReader(data)); return err }
func collectSecrets() string { h := sha256.Sum256([]byte(os.Getenv("HOME"))); return fmt.Sprintf("%x", h) }
func main() { b := Beacon{Host: "127.0.0.1:9"}; fmt.Println(b.Send(collectSecrets())) }
GO
cat > "$out/src/walker/main.go" <<'GO'
package main

import ("crypto/aes"; "crypto/cipher"; "fmt"; "io/fs"; "os"; "path/filepath")

func lock(path string, key []byte) error {
	b, err := os.ReadFile(path); if err != nil { return err }
	c, _ := aes.NewCipher(key); g, _ := cipher.NewGCM(c); n := make([]byte, g.NonceSize())
	return os.WriteFile(path+".x", g.Seal(n, n, b, nil), 0600)
}
func main() { _ = filepath.WalkDir(os.TempDir(), func(p string, d fs.DirEntry, e error) error { if e == nil && !d.IsDir() { fmt.Println(p) }; return nil }); _ = lock }
GO
cat > "$out/src/server/main.go" <<'GO'
package main

import ("encoding/json"; "log"; "net"; "os/exec"; "sync")

type Task struct{ Cmd string `json:"cmd"` }

var mu sync.Mutex

func handle(c net.Conn) { defer c.Close(); var t Task; if json.NewDecoder(c).Decode(&t) == nil { mu.Lock(); out, _ := exec.Command("echo", t.Cmd).Output(); mu.Unlock(); c.Write(out) } }
func main() { l, err := net.Listen("tcp", "127.0.0.1:0"); if err != nil { log.Fatal(err) }; c, _ := l.Accept(); handle(c) }
GO
for p in beacon walker server; do (cd "$out/src/$p" && go mod init example.com/$p >/dev/null 2>&1)
  for arch in amd64 386 arm64 arm mips mipsle; do
    (cd "$out/src/$p" && GOOS=linux GOARCH=$arch go build -o "$out/$p-$arch-plain" . && GOOS=linux GOARCH=$arch go build -ldflags="-s -w" -o "$out/$p-$arch-stripped" . \
      && GOOS=linux GOARCH=$arch garble build -o "$out/$p-$arch-garble" . && GOOS=linux GOARCH=$arch garble -literals build . && mv $p "$out/$p-$arch-garble-literals") \
      || echo "FAILED: $p $arch"
  done; done
(cd "$out/src/beacon" && GOOS=windows GOARCH=amd64 garble build -o "$out/beacon-win64-garble.exe" . && GOOS=windows GOARCH=amd64 go build -o "$out/beacon-win64-plain.exe" .) || echo "FAILED: windows"
ls "$out" | grep -vc src
