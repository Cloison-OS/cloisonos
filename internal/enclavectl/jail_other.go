// SPDX-License-Identifier: BSD-2-Clause

//go:build !freebsd

package enclavectl

import "errors"

func enterJail(string) error { return errors.New("jails : FreeBSD seulement") }
