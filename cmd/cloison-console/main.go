// SPDX-License-Identifier: BSD-2-Clause

//go:build unix

// cloison-console : console de l'appliance (B29, cloisonos#17).
//
//	cloison-console [options] getty <type> <tty>   à la place de getty, dans /etc/ttys
//	cloison-console [options] firstboot            parcours sur le terminal courant (root)
//	cloison-console [options] menu                 menu du compte initial (son shell)
//
// Lancé par init(8) à la place de getty sur chaque console (/etc/ttys) : tant que
// l'appliance n'est pas initialisée (marqueur absent), il déroule sur cette console
// le parcours du premier démarrage, qui crée le compte initial ; sinon, il passe
// aussitôt la main à getty(8), et la console revient à la connexion normale (phrase
// de passe puis TOTP ou code de secours, rôle totp). Plusieurs consoles (série et
// vidéo) : la première où l'on appuie sur Entrée prend le verrou, les autres
// attendent la fin du parcours.
//
// Le compte initial a ce binaire pour shell (argv[0] « -cloison-console », mis par
// login(1)) : il arrive dans un premier menu minimal, sans shell.
package main

import (
	"context"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/console"
	"github.com/Cloison-OS/cloisonos/internal/flavor"
	"github.com/Cloison-OS/cloisonos/internal/initstate"
	"github.com/Cloison-OS/cloisonos/internal/pki"
	"github.com/Cloison-OS/cloisonos/internal/status"
)

// version est fixée à la compilation (-ldflags "-X main.version=…").
var version = "dev"

type options struct {
	account    string
	marker     string
	lock       string
	totp       string
	pw         string
	getty      string
	shell      string
	home       string
	flavorFile string
	apiRoot    string
	apiSocket  string
}

func main() {
	var o options
	flag.StringVar(&o.account, "account", console.DefaultAccount, "nom du compte initial")
	flag.StringVar(&o.marker, "marker", initstate.DefaultMarker, "marqueur de l'appliance initialisée")
	flag.StringVar(&o.lock, "lock", filepath.Join(initstate.Dir, "lock"), "verrou entre consoles")
	flag.StringVar(&o.totp, "totp", "/usr/local/sbin/cloison-totp", "outil d'enrôlement TOTP (dépôt helpers)")
	flag.StringVar(&o.pw, "pw", "/usr/sbin/pw", "pw(8)")
	flag.StringVar(&o.getty, "getty", "/usr/libexec/getty", "getty(8), lancé une fois l'appliance initialisée")
	flag.StringVar(&o.shell, "shell", "/usr/local/libexec/cloison-console", "shell du compte initial (ce binaire, en menu)")
	flag.StringVar(&o.home, "home", "/var/empty", "répertoire du compte initial (aucun fichier à lui)")
	flag.StringVar(&o.flavorFile, "flavor", flavor.DefaultFile, "fichier de flavor")
	flag.StringVar(&o.apiRoot, "api-root", "/var/db/cloison-api/root.crt", "racine publique de l'appliance, écrite par l'API")
	flag.StringVar(&o.apiSocket, "api-socket", "/var/run/cloison/api/api.sock", "socket de l'API")
	showVer := flag.Bool("version", false, "affiche la version")
	flag.Parse()
	log.SetFlags(0)
	log.SetPrefix("cloison-console: ")
	if *showVer {
		fmt.Println("cloison-console", version)
		return
	}
	// Shell de connexion : login(1) met « - » devant argv[0].
	if strings.HasPrefix(filepath.Base(os.Args[0]), "-") {
		os.Exit(runMenu(o))
	}
	switch flag.Arg(0) {
	case "getty":
		os.Exit(runGetty(o, flag.Args()[1:]))
	case "firstboot":
		os.Exit(runFirstboot(o, os.Stdin, "terminal"))
	case "menu":
		os.Exit(runMenu(o))
	default:
		fmt.Fprintln(os.Stderr, "usage : cloison-console [options] getty <type> <tty> | firstboot | menu")
		os.Exit(2)
	}
}

func product(o options) (string, string) {
	fl, _ := flavor.Read(o.flavorFile)
	return "CloisonOS " + string(fl), string(fl)
}

// runGetty : point d'entrée d'init(8). Appliance initialisée (marqueur présent,
// même douteux) : getty, tout de suite. Sinon, parcours sur cette console.
func runGetty(o options, args []string) int {
	if len(args) == 0 {
		log.Print("getty : console manquante")
		return 2
	}
	tty := args[len(args)-1]
	if !initstate.Absent(o.marker) {
		argv := append([]string{"getty"}, args...)
		err := syscall.Exec(o.getty, argv, os.Environ())
		log.Printf("getty : %v", err)
		time.Sleep(30 * time.Second)
		return 1
	}
	if os.Geteuid() != 0 {
		log.Print("réservé à root (lancé par init)")
		return 1
	}
	in, err := attachTTY(tty)
	if err != nil {
		log.Printf("console %s : %v", tty, err)
		time.Sleep(30 * time.Second)
		return 1
	}
	return runFirstboot(o, in, tty)
}

// runFirstboot : accueil, verrou entre consoles, parcours.
func runFirstboot(o options, in *os.File, tty string) int {
	if os.Geteuid() != 0 {
		log.Print("réservé à root")
		return 1
	}
	signal.Ignore(syscall.SIGTSTP, syscall.SIGTTIN, syscall.SIGTTOU)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGQUIT,
		syscall.SIGHUP, syscall.SIGTERM)
	defer stop()

	aud, err := audit.NewSyslog("cloison-console")
	if err != nil {
		log.Printf("journal : %v", err)
		time.Sleep(10 * time.Second)
		return 1
	}
	term := newTTYTerm(in, os.Stdout)
	name, _ := product(o)
	fb := &console.Firstboot{
		Term:    term,
		Sys:     &system{pw: o.pw, totp: o.totp, shell: o.shell, home: o.home, tty: in},
		Audit:   aud,
		Rand:    rand.Reader,
		Clock:   console.Clock{Now: time.Now, Sync: status.KernelSync},
		Account: o.account,
		Marker:  o.marker,
		TTY:     tty,
		Product: name,
		RootFingerprint: func() (string, bool) {
			return rootFingerprint(o.apiRoot)
		},
	}

	// Accueil : Entrée, ou fin du parcours sur une autre console.
	fb.Welcome()
	if !waitEnter(ctx, term, o.marker) {
		return 0
	}
	unlock, ok, err := tryLock(o.lock)
	if err != nil {
		fmt.Fprintf(term, "\nVerrou %s : %v\n", o.lock, err)
		time.Sleep(10 * time.Second)
		return 1
	}
	if !ok {
		fmt.Fprintf(term, "\nInitialisation en cours sur une autre console : cette console passera à\n")
		fmt.Fprintf(term, "l'invite de connexion quand elle sera finie.\n")
		waitOther(ctx, o.marker, o.lock)
		return 0
	}
	defer unlock()
	if !initstate.Absent(o.marker) {
		return 0 // initialisée entre-temps
	}
	err = fb.Run(ctx)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, console.ErrAborted):
		fmt.Fprintf(term, "\nAbandon : rien n'a été gardé. Le parcours reprend au début.\n")
	default:
		fmt.Fprintf(term, "\nÉchec : %v\nRien n'a été gardé. Le parcours reprend au début.\n", err)
		aud.Event("console.firstboot.failed", "tty", tty, "error", err.Error())
	}
	// Laisse lire le message ; évite aussi la relance trop rapide par init.
	time.Sleep(5 * time.Second)
	return 1
}

// waitEnter attend Entrée ; faux si le parcours a été fait ailleurs, ou abandonné.
func waitEnter(ctx context.Context, term *ttyTerm, marker string) bool {
	line := make(chan error, 1)
	go func() {
		_, err := term.ReadLine(context.Background())
		line <- err
	}()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case err := <-line:
			return err == nil
		case <-ctx.Done():
			return false
		case <-t.C:
			if !initstate.Absent(marker) {
				return false
			}
		}
	}
}

// waitOther attend la fin du parcours mené sur une autre console : marqueur posé
// (connexion), ou verrou libéré (abandon : retour à l'accueil).
func waitOther(ctx context.Context, marker, lock string) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !initstate.Absent(marker) {
				return
			}
			if unlock, ok, err := tryLock(lock); err == nil && ok {
				unlock()
				return
			}
		}
	}
}

// rootFingerprint : empreinte SHA-256 de la racine publique écrite par l'API.
func rootFingerprint(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return "", false
	}
	return pki.Fingerprint(blk.Bytes), true
}

// runMenu : session du compte initial à la console.
func runMenu(o options) int {
	signal.Ignore(syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTSTP)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGTERM)
	defer stop()
	aud, err := audit.NewSyslog("cloison-console")
	if err != nil {
		log.Printf("journal : %v", err)
		return 1
	}
	user := os.Getenv("USER")
	if user == "" {
		user = fmt.Sprint(os.Getuid())
	}
	tty := "?"
	if p, err := os.Readlink("/dev/fd/0"); err == nil {
		tty = filepath.Base(p)
	}
	name, fl := product(o)
	m := &console.Menu{
		Term: newTTYTerm(os.Stdin, os.Stdout), Audit: aud, User: user, TTY: tty, Product: name,
		Status: console.StatusInfo{
			Version: version, Flavor: fl, Marker: o.marker,
			Hostname: func() string { h, _ := os.Hostname(); return h },
			Clock:    console.Clock{Now: time.Now, Sync: status.KernelSync},
			APISocket: func() bool {
				fi, err := os.Stat(o.apiSocket)
				return err == nil && fi.Mode()&os.ModeSocket != 0
			},
		},
	}
	m.Run(ctx)
	return 0
}
