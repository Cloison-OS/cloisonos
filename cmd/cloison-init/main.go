// SPDX-License-Identifier: BSD-2-Clause

// cloison-init : agent d'initialisation de CloisonOS, compatible cloud-init
// (ADR-0014, cloisonos#8). Lancé par rc à chaque démarrage, il n'intervient qu'au
// démarrage initial de l'appliance : une fois l'initialisation faite, il ne
// rejoue plus rien. Le seul rejeu est une réinitialisation demandée depuis la
// console, qui efface les disques.
//
//	cloison-init local                      avant le réseau : datasource, interfaces, réseau, nom d'hôte
//	cloison-init final                      après le réseau : journal, runcmd, déclaration cloison:
//	cloison-init lease-check <if> <adresse> crochet de dhclient : contrôle d'un bail
//	cloison-init version
//
// Il ne porte aucun secret : mots de passe, clés et comptes fournis par
// cloud-init sont refusés et journalisés (ADR-0014, ADR-0018).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/cinit"
	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
	"github.com/Cloison-OS/cloisonos/internal/cinit/plan"
	"github.com/Cloison-OS/cloisonos/internal/cinit/source"
	"github.com/Cloison-OS/cloisonos/internal/flavor"
)

// version est fixée à la compilation (-ldflags "-X main.version=…").
var version = "dev"

func main() { os.Exit(run(os.Args[1:])) }

func usage() int {
	fmt.Fprintln(os.Stderr, "usage : cloison-init [options] local | final | lease-check <interface> <adresse> | version")
	return 2
}

func run(args []string) int {
	// Processus d'analyse : aucun autre argument, aucune option.
	if len(args) == 1 && args[0] == cinit.ParseArg {
		return cinit.ParseChild(os.Stdin, os.Stdout)
	}
	fs := flag.NewFlagSet("cloison-init", flag.ContinueOnError)
	var (
		stateDir   = fs.String("state", cinit.DefaultStateDir, "répertoire d'état (0700)")
		rcConfDir  = fs.String("rcconf", cinit.DefaultRcConfDir, "répertoire rc.conf.d")
		flavorFile = fs.String("flavor", flavor.DefaultFile, "fichier de flavor (Flex ou Locked ; Locked s'il est absent)")
		devDir     = fs.String("dev", "/dev", "répertoire des périphériques")
		outputLog  = fs.String("output", cinit.DefaultOutputLog, "sortie de bootcmd et runcmd")
		apiSocket  = fs.String("api", cinit.DefaultAPISocket, "socket de l'API")
		enclaves   = fs.Bool("enclaves", false, "le réseau est dans les Enclaves (cloison-enclave) : l'hôte n'en reçoit aucun")
	)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return usage()
	}
	if rest[0] == "version" {
		fmt.Println("cloison-init", version)
		return 0
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "cloison-init: doit être lancé par root (script rc)")
		return 1
	}
	// Droits des fichiers et répertoires créés : indépendants de l'umask de l'appelant.
	syscall.Umask(0o022)
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "cloison-init:", err)
		return 1
	}
	r := &cinit.Runner{
		Version:    version,
		StateDir:   *stateDir,
		RcConfDir:  *rcConfDir,
		FlavorFile: *flavorFile,
		OutputLog:  *outputLog,
		Enclaves:   *enclaves,
		Source: &source.Volumes{
			DevDir:     *devDir,
			MountPoint: filepath.Join(*stateDir, "mnt"),
			Mount:      source.SystemMount,
			Unmount:    source.SystemUnmount,
		},
		Parse: func(ctx context.Context, in plan.Input) (*plan.Plan, error) {
			return cinit.ParseSandboxed(ctx, exe, in)
		},
		Interfaces: ifsel.SystemInterfaces,
		Applier:    &cinit.APISocket{Socket: *apiSocket},
		Console:    os.Stderr,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	switch {
	case rest[0] == "local" && len(rest) == 1:
		// Avant le réseau : syslogd n'est pas démarré, le journal attend l'étape finale.
		err = r.Local(ctx)
	case rest[0] == "final" && len(rest) == 1:
		if l, serr := audit.NewSyslog("cloison-init"); serr == nil {
			r.Syslog = l
		}
		err = r.Final(ctx)
	case rest[0] == "lease-check" && len(rest) == 3:
		if l, serr := audit.NewSyslog("cloison-init"); serr == nil {
			r.Syslog = l
		}
		err = r.LeaseCheck(rest[1], rest[2])
	default:
		return usage()
	}
	switch {
	case err == nil:
		return 0
	case errors.Is(err, cinit.ErrRefused):
		return 1
	}
	fmt.Fprintln(os.Stderr, "cloison-init:", err)
	return 1
}
