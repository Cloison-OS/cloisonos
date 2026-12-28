// SPDX-License-Identifier: BSD-2-Clause

//go:build !freebsd && !linux

package lockmem

import "errors"

// mapLocked : les systèmes de la CLI ne tiennent aucune clé de l'appliance.
func mapLocked(n int, must bool) ([]byte, error) {
	if must {
		return nil, errors.New("verrouillage non pris en charge sur ce système")
	}
	return make([]byte, n), nil
}
