// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"errors"
	"strconv"

	"github.com/Cloison-OS/cloisonos/internal/jail"
)

// nobody : compte du relevé, une fois dans la jail.
const nobody = 65534

func enterJail(s string) error {
	jid, err := strconv.Atoi(s)
	if err != nil || jid <= 0 {
		return errors.New("jail invalide")
	}
	if err := jail.Attach(jid); err != nil {
		return err
	}
	return jail.Become(nobody, nobody)
}
