// SPDX-License-Identifier: BSD-2-Clause

package cinit

import "syscall"

// sysCapEnter : numéro de l'appel système cap_enter(2) de FreeBSD.
const sysCapEnter = 516

// enterSandbox passe en mode capacité (Capsicum) : plus aucun accès aux espaces
// de noms globaux (fichiers, réseau, processus). Seuls stdin et stdout, déjà
// ouverts, restent utilisables.
func enterSandbox() error {
	if _, _, errno := syscall.Syscall(sysCapEnter, 0, 0, 0); errno != 0 {
		return errno
	}
	return nil
}

// SandboxKind nomme le cloisonnement du processus d'analyse.
const SandboxKind = "capsicum"
