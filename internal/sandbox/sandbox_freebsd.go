// SPDX-License-Identifier: BSD-2-Clause

// Package sandbox enferme un processus qui n'a plus rien à ouvrir : mode capacité
// de Capsicum, ni traçage ni vidage mémoire.
package sandbox

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// Numéros et constantes de FreeBSD : <sys/syscall.h>, <sys/procctl.h>, <sys/wait.h>.
const (
	sysCapEnter          = 516
	sysProcctl           = 544
	pPID                 = 0 // P_PID
	procTraceCtl         = 7 // PROC_TRACE_CTL
	procTraceCtlDisabled = 2 // PROC_TRACE_CTL_DISABLE
	procTraceCtlExec     = 3 // PROC_TRACE_CTL_DISABLE_EXEC
)

// Kind nomme le cloisonnement du système.
const Kind = "capsicum"

// Enter passe en mode capacité (Capsicum) : plus aucun accès aux espaces de noms
// globaux (fichiers, réseau, processus). Seuls les descripteurs déjà ouverts servent
// encore, et les fichiers situés sous un répertoire déjà ouvert. Sans retour.
func Enter() error {
	if _, _, errno := syscall.Syscall(sysCapEnter, 0, 0, 0); errno != 0 {
		return errno
	}
	return nil
}

// NoTrace interdit de tracer le processus (ptrace, ktrace, lecture de sa mémoire par
// /proc) et de vider sa mémoire sur disque.
func NoTrace() error {
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}); err != nil {
		return fmt.Errorf("RLIMIT_CORE : %w", err)
	}
	return traceCtl(procTraceCtlDisabled)
}

// NoTraceAll interdit de tracer le processus et tous ceux qu'il lancera, execve compris :
// une commande de l'hôte exécutée dans une jail n'y est pas à la merci de la jail.
func NoTraceAll() error { return traceCtl(procTraceCtlExec) }

func traceCtl(arg int32) error {
	if _, _, errno := syscall.Syscall6(sysProcctl, pPID, uintptr(os.Getpid()), procTraceCtl,
		uintptr(unsafe.Pointer(&arg)), 0, 0); errno != 0 {
		return fmt.Errorf("procctl(PROC_TRACE_CTL) : %w", errno)
	}
	return nil
}
