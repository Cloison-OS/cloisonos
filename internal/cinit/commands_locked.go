// SPDX-License-Identifier: BSD-2-Clause

//go:build locked

package cinit

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/cinit/plan"
)

// commandsCompiled : ce binaire Locked ne sait pas exécuter de commande.
const commandsCompiled = false

func runCommand(context.Context, plan.Command, string, time.Duration, io.Writer) (int, error) {
	return -1, errors.New("exécution de commandes absente de ce binaire (Locked)")
}
