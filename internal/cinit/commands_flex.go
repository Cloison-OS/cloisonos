// SPDX-License-Identifier: BSD-2-Clause

//go:build !locked

package cinit

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/cinit/plan"
)

// commandsCompiled : l'exécution de bootcmd et runcmd existe dans ce binaire. Un
// binaire Locked (étiquette « locked ») ne la contient pas : ce qui n'est pas
// compilé ne peut pas être activé.
const commandsCompiled = true

// runCommand exécute une commande par /bin/sh, sous root, avec un environnement
// minimal. La sortie va dans out. Il rend le code de sortie.
func runCommand(ctx context.Context, c plan.Command, instance string, timeout time.Duration, out io.Writer) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var cmd *exec.Cmd
	if c.Shell != "" {
		cmd = exec.CommandContext(ctx, "/bin/sh", "-c", c.Shell)
	} else {
		// Liste d'arguments : exécutée telle quelle, sans réinterprétation par le shell.
		cmd = exec.CommandContext(ctx, "/bin/sh", append([]string{"-c", `exec "$@"`, "sh"}, c.Argv...)...)
	}
	cmd.Env = []string{
		"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin",
		"HOME=/root",
		"INSTANCE_ID=" + instance,
	}
	cmd.Dir = "/"
	cmd.Stdout, cmd.Stderr = out, out
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &ee):
		if ctx.Err() != nil {
			return ee.ExitCode(), errors.New("timeout")
		}
		return ee.ExitCode(), nil
	}
	return -1, err
}
