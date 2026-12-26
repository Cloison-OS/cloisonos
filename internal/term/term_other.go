// SPDX-License-Identifier: BSD-2-Clause

//go:build !(linux || freebsd || darwin || windows)

package term

import "os"

// IsTerminal : plateforme non prise en charge.
func IsTerminal(*os.File) bool { return false }

// NoEcho : plateforme non prise en charge.
func NoEcho(*os.File) (func(), error) { return nil, ErrNotTerminal }
