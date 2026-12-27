// SPDX-License-Identifier: BSD-2-Clause

//go:build unix && !freebsd

package main

import (
	"errors"
	"os"
)

// attachTTY : la console de l'appliance n'existe que sous FreeBSD.
func attachTTY(string) (*os.File, error) { return nil, errors.New("FreeBSD seulement") }

// ttyOf : inconnu hors FreeBSD.
func ttyOf(*os.File) string { return "" }

// loginName : FreeBSD seulement.
func loginName() (string, error) { return "", errors.New("FreeBSD seulement") }
