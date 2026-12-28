// SPDX-License-Identifier: BSD-2-Clause

package sandbox

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

// Le mode capacité est sans retour : essayé dans un processus à part.
func TestEnter(t *testing.T) {
	if os.Getenv("SANDBOX_CHILD") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestEnter$")
		cmd.Env = append(os.Environ(), "SANDBOX_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	dir, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := NoTrace(); err != nil {
		t.Fatal(err)
	}
	if err := Enter(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Open("/etc/passwd"); !errors.Is(err, syscall.Errno(94)) { // ECAPMODE
		t.Fatalf("ouverture par un chemin : %v", err)
	}
	if err := dir.WriteFile("x", []byte("y"), 0o600); err != nil {
		t.Fatalf("écriture sous un répertoire ouvert : %v", err)
	}
	if err := dir.Rename("x", "z"); err != nil {
		t.Fatalf("renommage : %v", err)
	}
	if fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0); err == nil {
		sa := &syscall.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 1}}
		if err := syscall.Connect(fd, sa); !errors.Is(err, syscall.Errno(94)) {
			t.Fatalf("connexion réseau : %v", err)
		}
	}
	os.Exit(0)
}
