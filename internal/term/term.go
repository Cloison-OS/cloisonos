// SPDX-License-Identifier: BSD-2-Clause

// Package term coupe l'écho du terminal pendant la saisie d'un secret (phrase de
// passe, code TOTP, code de secours), sans dépendance externe.
package term

import "errors"

// ErrNotTerminal : le descripteur n'est pas un terminal, ou la plateforme n'est
// pas prise en charge.
var ErrNotTerminal = errors.New("pas un terminal")
