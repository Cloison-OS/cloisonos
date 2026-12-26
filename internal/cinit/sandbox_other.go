// SPDX-License-Identifier: BSD-2-Clause

//go:build !freebsd

package cinit

// enterSandbox : hors FreeBSD (développement, CI), seul le changement
// d'utilisateur protège le processus d'analyse.
func enterSandbox() error { return nil }

// SandboxKind nomme le cloisonnement du processus d'analyse.
const SandboxKind = "none"
