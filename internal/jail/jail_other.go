// SPDX-License-Identifier: BSD-2-Clause

//go:build !freebsd

// Package jail fait entrer le processus courant dans une jail de FreeBSD ; ailleurs,
// il rend une erreur.
package jail

import "errors"

var errUnsupported = errors.New("jails : FreeBSD seulement")

// ID : sans objet hors FreeBSD.
func ID(string) (int, error) { return 0, errUnsupported }

// Attach : sans objet hors FreeBSD.
func Attach(int) error { return errUnsupported }
