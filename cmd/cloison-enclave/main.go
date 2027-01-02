// SPDX-License-Identifier: BSD-2-Clause

// cloison-enclave : crée les Enclaves par défaut de l'appliance, les jails VNET mgmt
// et edge (ADR-0025, révision du 2026-12-28 ; cloisonos#38). Lancé en root par rc, une
// fois, après cloison-init et avant le réseau ; seul watch reste, sous daemon(8).
//
//	cloison-enclave [options] up        crée les Enclaves, ou relève leur état si elles sont en place
//	cloison-enclave [options] down      les défait : interfaces rendues à l'hôte, désactivées
//	cloison-enclave [options] refresh   relève leur état et contrôle pf (cron, chaque minute)
//	cloison-enclave [options] watch     lance refresh dès que l'API change la configuration (service cloison_watch)
//	cloison-enclave [options] devd      expose à mgmt le socket de devd (avant le démon de temps)
//	cloison-enclave [options] rules     affiche les règles pf, sans rien appliquer
//	cloison-enclave version
//
// Code de sortie : 0, Enclaves en place ; 1, échec, dont la cause est dans l'état, sur
// la console et au journal ; 2, erreur d'usage.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/cinit"
	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
	"github.com/Cloison-OS/cloisonos/internal/enclavectl"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/jail"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
	"github.com/Cloison-OS/cloisonos/internal/sandbox"
)

// version est fixée à la compilation (-ldflags "-X main.version=…").
var version = "dev"

func main() { os.Exit(run(os.Args[1:])) }

var serviceName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

func run(args []string) int {
	// Processus de relevé, lancé par l'outil : aucune option.
	if len(args) == 2 && args[0] == enclavectl.ProbeArg {
		if err := enclavectl.ProbeChild(args[1], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "cloison-enclave: relevé :", err)
			return 1
		}
		return 0
	}
	fs := flag.NewFlagSet("cloison-enclave", flag.ContinueOnError)
	var (
		stateDir = fs.String("state", cinit.DefaultStateDir, "répertoire d'état de cloison-init (interfaces.json)")
		out      = fs.String("enclaves", enclavestate.Path, "fichier d'état des Enclaves")
		roots    = fs.String("roots", enclavectl.DefaultRoots, "racines minimales des jails : <roots>/mgmt et <roots>/edge")
		runDir   = fs.String("run", enclavectl.DefaultRun, "répertoire des sockets de l'hôte")
		anchors  = fs.String("anchors", enclavectl.DefaultAnchors, "ancres DNSSEC d'unbound, monté dans mgmt")
		config   = fs.String("config", netclass.DefaultConfig, "configuration enregistrée par l'API : alias et cases des interfaces")
		group    = fs.String("group", enclavectl.DefaultGroup, "groupe qui lit l'état")
		restart  = fs.String("restart", "", "services rc relancés par refresh quand les adresses d'administration changent, séparés par des virgules")
	)
	wait := fs.Bool("wait", false, "refresh attend la fin d'une opération en cours, au lieu de lui laisser la place")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage : cloison-enclave [options] up | down | refresh | watch | devd | rules | version")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	if fs.Arg(0) == "version" {
		fmt.Println("cloison-enclave", version)
		return 0
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "cloison-enclave: doit être lancé par root")
		return 1
	}
	if err := sandbox.NoTraceAll(); err != nil {
		fmt.Fprintln(os.Stderr, "cloison-enclave:", err)
		return 1
	}
	syscall.Umask(0o022)
	var services []string
	for s := range strings.SplitSeq(*restart, ",") {
		if s == "" {
			continue
		}
		if !serviceName.MatchString(s) {
			fmt.Fprintf(os.Stderr, "cloison-enclave: service %q invalide\n", s)
			return 2
		}
		services = append(services, s)
	}
	if fs.Arg(0) == "watch" {
		// Un processus par relevé, le même que celui de cron. Il survit à l'arrêt de watch : une
		// application commencée va à son terme.
		refresh := append(slices.Clone(args[:len(args)-1]), "-wait", "refresh")
		exe, err := os.Executable() // une fois : le chemin reste bon si le binaire est remplacé
		if err == nil {
			err = enclavectl.Watch(*config, func() {
				cmd := exec.Command(exe, refresh...)
				cmd.Stderr = os.Stderr
				// Un relevé en échec a dit pourquoi lui-même.
				if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
					fmt.Fprintln(os.Stderr, "cloison-enclave: relevé :", err)
				}
			})
		}
		fmt.Fprintln(os.Stderr, "cloison-enclave: surveillance :", err)
		return 1
	}
	// Au démarrage, syslogd ne tourne pas encore : les événements attendent dans le
	// journal de cloison-init, que son étape finale rejoue.
	j := &cinit.Journal{Pending: cinit.PendingJournal(*stateDir), Tag: "cloison-enclave"}
	if l, err := audit.NewSyslog("cloison-enclave"); err == nil {
		j.Sys = l
	}
	cmd := fs.Arg(0)
	if cmd != "refresh" {
		j.Console = os.Stderr
	}
	t := &enclavectl.Tool{StateDir: *stateDir, StateFile: *out, Roots: *roots, Run: *runDir, Anchors: *anchors,
		Group: *group, Config: *config, Audit: j, Restart: services, Exec: enclavectl.SystemExec, Interfaces: ifsel.SystemInterfaces,
		JailID: jail.ID, BootID: enclavestate.KernelBootID, HasIface: func(n string) bool { _, err := net.InterfaceByName(n); return err == nil }}
	// Un arrêt pendant la création ne laisse rien d'à moitié fait : l'échec est défait
	// avec un contexte neuf.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer stop()

	var op func(context.Context) error
	switch cmd {
	case "up":
		op = t.Up
	case "down":
		op = t.Down
	case "refresh":
		op = t.Refresh
	case "devd":
		op = t.MountDevd
	case "rules":
		op = func(context.Context) error { return t.Rules(os.Stdout) }
	default:
		fs.Usage()
		return 2
	}
	if cmd != "rules" {
		unlock, ok, err := t.Lock(cmd != "refresh" || *wait)
		if err != nil {
			fmt.Fprintln(os.Stderr, "cloison-enclave: verrou :", err)
			return 1
		}
		if !ok {
			return 0 // une autre opération est en cours : le prochain relevé suivra
		}
		defer unlock()
	}
	if err := op(ctx); err != nil {
		// Relevé périodique : la cause est déjà dans l'état et au journal.
		if cmd != "refresh" || !errors.Is(err, enclavectl.ErrFailed) {
			fmt.Fprintln(os.Stderr, "cloison-enclave:", err)
		}
		return 1
	}
	return 0
}
