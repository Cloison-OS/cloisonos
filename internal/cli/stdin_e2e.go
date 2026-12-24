// SPDX-License-Identifier: BSD-2-Clause

//go:build e2e

package cli

// Binaire de test (étiquette e2e) : l'option -stdin lit les identifiants sur
// l'entrée standard hors terminal, pour les tests de bout en bout. Jamais livré ;
// « cloison version » le signale.
const (
	stdinCompiled = true
	buildNote     = " (binaire de test : saisie hors terminal compilée)"
)
