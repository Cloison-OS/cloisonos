// SPDX-License-Identifier: BSD-2-Clause

// cloison : CLI minimale de CloisonOS (squelette v0, cloisonos#21) : login,
// whoami, status, logout, et les profils d'appliance (cloisonos#64). Elle tourne
// sur le poste de l'administrateur et joint l'API par le relais de mgmt ; son
// certificat est vérifié jusqu'à la racine de l'appliance, épinglée par empreinte.
package main

import (
	"crypto/fips140"
	"fmt"
	"os"
	"os/signal"

	"github.com/Cloison-OS/cloisonos/internal/cli"
	"github.com/Cloison-OS/cloisonos/internal/term"
)

// version est fixée à la compilation (-ldflags "-X main.version=…").
var version = "dev"

func main() {
	// Profil TLS (ADR-0009) : module FIPS 140-3 inscrit dans go.mod ; refus de
	// joindre l'API s'il a été désactivé au lancement (GODEBUG).
	if !fips140.Enabled() {
		fmt.Fprintln(os.Stderr, "cloison : module FIPS 140-3 inactif (GODEBUG fips140) : refus de démarrer")
		os.Exit(cli.ExitFailure)
	}
	noCoreDump()

	env := cli.Env{Args: os.Args[1:], Getenv: os.Getenv, Stdin: os.Stdin, Stdout: os.Stdout,
		Stderr: os.Stderr, Version: version}
	if term.IsTerminal(os.Stdin) {
		env.NoEcho = func() (func(), error) { return term.NoEcho(os.Stdin) }
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, stopSignals...)
	env.Signals = sig
	os.Exit(cli.Run(env))
}
