// SPDX-License-Identifier: BSD-2-Clause

//go:build !e2e

package cli

// Binaire livré : la saisie des identifiants hors terminal n'est pas compilée
// (ADR-0018, révision du 2026-12-24). L'option -stdin n'existe pas.
const (
	stdinCompiled = false
	buildNote     = ""
)
