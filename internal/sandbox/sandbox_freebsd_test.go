// SPDX-License-Identifier: BSD-2-Clause

package sandbox

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"unsafe"
)

// L'interdiction de tracer survit au lancement d'un autre programme.
func TestNoTraceAll(t *testing.T) {
	switch os.Getenv("NOTRACE_STEP") {
	case "":
		cmd := exec.Command(os.Args[0], "-test.run=^TestNoTraceAll$")
		cmd.Env = append(os.Environ(), "NOTRACE_STEP=pose")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	case "pose":
		if s := traceStatus(t); s != 0 {
			t.Fatalf("témoin : état %d avant l'interdiction", s)
		}
		if err := NoTraceAll(); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestNoTraceAll$")
		cmd.Env = append(os.Environ(), "NOTRACE_STEP=enfant")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	case "enfant":
		if s := traceStatus(t); s != -1 {
			t.Fatalf("programme lancé traçable : état %d", s)
		}
	}
}

func traceStatus(t *testing.T) int32 {
	var s int32
	const procTraceStatus = 8 // PROC_TRACE_STATUS
	if _, _, errno := syscall.Syscall6(sysProcctl, pPID, uintptr(os.Getpid()), procTraceStatus,
		uintptr(unsafe.Pointer(&s)), 0, 0); errno != 0 {
		t.Fatal(errno)
	}
	return s
}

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
