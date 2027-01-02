// SPDX-License-Identifier: BSD-2-Clause

//go:build !freebsd

package enclavectl

import "errors"

func dirEvents(string) (func() error, error) {
	return nil, errors.New("surveillance de la configuration : FreeBSD seulement")
}
