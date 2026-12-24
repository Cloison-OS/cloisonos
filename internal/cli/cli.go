// SPDX-License-Identifier: BSD-2-Clause

// Package cli porte la CLI cloison minimale (squelette v0, cloisonos#21) :
// login, whoami, status, logout. Lecture seule, aucune commande de configuration.
//
// Le jeton de session ne vit que dans la mémoire du processus : il n'est jamais
// écrit sur disque, ni passé en argument, ni placé dans l'environnement. D'où deux
// formes d'usage :
//   - « cloison login » ouvre une session et garde la main : whoami, status et
//     logout se tapent à son invite, et la session est fermée à la sortie ;
//   - « cloison whoami » et « cloison status » demandent les identifiants, font
//     leur requête, puis ferment la session.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/apiclient"
)

// Codes de sortie.
const (
	ExitOK        = 0
	ExitFailure   = 1
	ExitUsage     = 2
	ExitInterrupt = 130
)

// maxLine borne une ligne saisie (la phrase de passe est bornée à 256 par l'API).
const maxLine = 1024

// Env regroupe ce que la CLI reçoit du système ; les tests le remplacent.
type Env struct {
	Args    []string // sans le nom du programme
	Getenv  func(string) string
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer // invites et messages : la sortie standard reste exploitable
	Version string
	// NoEcho coupe l'écho du terminal d'entrée et renvoie la fonction qui le
	// rétablit ; nil si l'entrée n'est pas un terminal.
	NoEcho func() (restore func(), err error)
	// Signals reçoit les demandes d'arrêt (SIGINT, SIGTERM, SIGHUP).
	Signals <-chan os.Signal
	Now     func() time.Time
}

const usage = `Usage : cloison [options] <commande>

Commandes :
  login     ouvre une session et garde la main (whoami, status, logout à l'invite)
  whoami    compte, second facteur et expiration de la session
  status    état de l'appliance, en lecture seule
  logout    ferme la session (à l'invite de « cloison login »)
  version   version de la CLI

Le jeton de session reste dans la mémoire du processus : « whoami » et « status »
lancés seuls demandent les identifiants, puis ferment leur session.

Options :
`

var (
	errInterrupted = errors.New("interrompu")
	errExpired     = errors.New("session expirée")
)

type lineResult struct {
	s   string
	err error
}

type app struct {
	Env
	client  *apiclient.Client
	json    bool
	timeout time.Duration

	req chan struct{}
	res chan lineResult

	token   string
	expires <-chan time.Time
}

// Run exécute la CLI et renvoie son code de sortie.
func Run(e Env) int {
	if e.Now == nil {
		e.Now = time.Now
	}
	if e.Getenv == nil {
		e.Getenv = func(string) string { return "" }
	}
	a := &app{Env: e, req: make(chan struct{}), res: make(chan lineResult)}

	fs := flag.NewFlagSet("cloison", flag.ContinueOnError)
	fs.SetOutput(e.Stderr)
	fs.Usage = func() { fmt.Fprint(e.Stderr, usage); fs.PrintDefaults() }
	var (
		api     = fs.String("api", e.Getenv("CLOISON_API"), "adresse de l'API, « hôte » ou « hôte:port » (ou CLOISON_API)")
		pin     = fs.String("fingerprint", e.Getenv("CLOISON_FINGERPRINT"), "empreinte SHA-256 du certificat de l'API, lue sur la console (ou CLOISON_FINGERPRINT)")
		user    = fs.String("user", e.Getenv("CLOISON_USER"), "compte local (ou CLOISON_USER ; demandé sinon)")
		asJSON  = fs.Bool("json", false, "réponses de whoami et status en JSON")
		stdin   = fs.Bool("stdin", false, "lit phrase de passe et code sur l'entrée standard quand ce n'est pas un terminal")
		timeout = fs.Duration("timeout", 30*time.Second, "délai d'une requête")
	)
	if err := fs.Parse(e.Args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	a.json, a.timeout = *asJSON, *timeout
	if fs.NArg() != 1 {
		fs.Usage()
		return ExitUsage
	}
	cmd := fs.Arg(0)
	switch cmd {
	case "version":
		fmt.Fprintln(e.Stdout, "cloison", e.Version)
		return ExitOK
	case "help":
		fs.Usage()
		return ExitOK
	case "logout":
		fmt.Fprintln(e.Stderr, "Aucune session à fermer : le jeton ne vit que dans le processus qui l'a obtenu.\n"+
			"« logout » se tape à l'invite de « cloison login ».")
		return ExitOK
	case "login", "whoami", "status":
	default:
		fmt.Fprintf(e.Stderr, "cloison : commande inconnue : %s\n\n", clean(cmd))
		fs.Usage()
		return ExitUsage
	}

	if *api == "" || *pin == "" {
		fmt.Fprintln(e.Stderr, "cloison : -api et -fingerprint sont obligatoires (ou CLOISON_API et CLOISON_FINGERPRINT).\n"+
			"L'empreinte du certificat de l'API se lit sur la console de l'appliance ; sans elle, aucune connexion n'est tentée.")
		return ExitUsage
	}
	if *timeout <= 0 || *timeout > 5*time.Minute {
		fmt.Fprintln(e.Stderr, "cloison : -timeout hors de ]0, 5 min]")
		return ExitUsage
	}
	fp, err := apiclient.ParseFingerprint(*pin)
	if err != nil {
		fmt.Fprintln(e.Stderr, "cloison :", err)
		return ExitUsage
	}
	if a.client, err = apiclient.New(*api, fp, *timeout); err != nil {
		fmt.Fprintln(e.Stderr, "cloison :", err)
		return ExitUsage
	}
	if e.NoEcho == nil && !*stdin {
		fmt.Fprintln(e.Stderr, "cloison : l'entrée n'est pas un terminal, la saisie sans écho est impossible.\n"+
			"Option -stdin pour lire phrase de passe et code sur l'entrée standard.")
		return ExitUsage
	}

	go a.reader()
	code := a.run(cmd, *user)
	return code
}

// reader lit l'entrée ligne par ligne, octet par octet (rien n'est lu au-delà de
// la ligne demandée), à la demande de line.
func (a *app) reader() {
	buf := make([]byte, 0, 128)
	one := make([]byte, 1)
	for range a.req {
		buf = buf[:0]
		var err error
		for {
			var n int
			n, err = a.Stdin.Read(one)
			if n == 1 {
				if one[0] == '\n' {
					err = nil
					break
				}
				if len(buf) >= maxLine {
					err = errors.New("ligne trop longue")
					break
				}
				buf = append(buf, one[0])
			}
			if err != nil {
				if err == io.EOF && len(buf) > 0 {
					err = nil
				}
				break
			}
		}
		s := strings.TrimSuffix(string(buf), "\r")
		clear(buf)
		a.res <- lineResult{s, err}
	}
}

// line affiche l'invite et lit une ligne ; secret coupe l'écho du terminal. Une
// demande d'arrêt ou l'expiration de la session interrompt l'attente.
func (a *app) line(prompt string, secret bool) (string, error) {
	fmt.Fprint(a.Stderr, prompt)
	restore := func() {}
	if secret && a.NoEcho != nil {
		r, err := a.NoEcho()
		if err != nil {
			return "", fmt.Errorf("écho du terminal : %w", err)
		}
		// L'écho coupé, le retour à la ligne saisi n'est pas affiché.
		restore = func() { r(); fmt.Fprintln(a.Stderr) }
	}
	defer restore()
	a.req <- struct{}{}
	select {
	case r := <-a.res:
		return r.s, r.err
	case <-a.Signals:
		return "", errInterrupted
	case <-a.expires:
		return "", errExpired
	}
}

func (a *app) ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), a.timeout)
}

// logout ferme la session côté serveur et oublie le jeton.
func (a *app) logout() error {
	if a.token == "" {
		return nil
	}
	ctx, cancel := a.ctx()
	defer cancel()
	err := a.client.Logout(ctx, a.token)
	a.token = ""
	return err
}

func (a *app) run(cmd, user string) int {
	var err error
	if user == "" {
		if user, err = a.line("Compte : ", false); err != nil {
			return a.fail(err)
		}
	}
	pass, err := a.line("Phrase de passe : ", true)
	if err != nil {
		return a.fail(err)
	}
	code, err := a.line("Code TOTP ou code de secours : ", true)
	if err != nil {
		return a.fail(err)
	}
	if user == "" || pass == "" || code == "" {
		fmt.Fprintln(a.Stderr, "cloison : compte, phrase de passe et code sont tous requis.")
		return ExitFailure
	}
	ctx, cancel := a.ctx()
	sess, err := a.client.Login(ctx, user, pass, strings.TrimSpace(code))
	cancel()
	if err != nil {
		return a.fail(err)
	}
	a.token = sess.Token
	left := sess.ExpiresAt.Sub(a.Now())
	if left > 0 {
		t := time.NewTimer(left)
		defer t.Stop()
		a.expires = t.C
	}
	factor := "TOTP"
	if sess.SecondFactor == "recovery" {
		factor = "code de secours"
	}
	fmt.Fprintf(a.Stderr, "Session ouverte pour %s jusqu'à %s (%s). Second facteur : %s.\n",
		clean(user), sess.ExpiresAt.Local().Format("15:04:05"), remaining(left), factor)
	if sess.RecoveryCodesLeft != nil {
		fmt.Fprintf(a.Stderr, "Code de secours consommé : il en reste %d.\n", *sess.RecoveryCodesLeft)
	}

	if cmd != "login" {
		err := a.exec(cmd)
		if lerr := a.logout(); err == nil && lerr != nil {
			fmt.Fprintln(a.Stderr, "cloison : fermeture de la session :", describe(lerr))
		}
		if err != nil {
			return a.fail(err)
		}
		return ExitOK
	}

	fmt.Fprintln(a.Stderr, "Commandes : whoami, status, logout.")
	for {
		l, err := a.line("cloison> ", false)
		if err != nil {
			if err == io.EOF {
				fmt.Fprintln(a.Stderr)
				return a.close()
			}
			return a.fail(err)
		}
		switch l = strings.TrimSpace(l); l {
		case "":
		case "whoami", "status":
			if err := a.exec(l); err != nil {
				var ae *apiclient.Error
				if errors.As(err, &ae) && ae.Status == 401 {
					// Jeton refusé : la session n'existe plus, inutile de garder la main.
					a.token = ""
					return a.fail(err)
				}
				fmt.Fprintln(a.Stderr, "cloison :", describe(err))
			}
		case "logout", "exit", "quit":
			return a.close()
		case "help", "?":
			fmt.Fprintln(a.Stderr, "Commandes : whoami, status, logout.")
		default:
			fmt.Fprintln(a.Stderr, "Commande inconnue. Commandes : whoami, status, logout.")
		}
	}
}

// close ferme la session à la demande de l'utilisateur.
func (a *app) close() int {
	if err := a.logout(); err != nil {
		fmt.Fprintln(a.Stderr, "cloison : fermeture de la session :", describe(err))
		return ExitFailure
	}
	fmt.Fprintln(a.Stderr, "Session fermée.")
	return ExitOK
}

// fail rend compte d'une erreur ; une session encore ouverte est fermée d'abord.
func (a *app) fail(err error) int {
	switch {
	case errors.Is(err, errExpired):
		a.token = ""
		fmt.Fprintln(a.Stderr, "\nSession expirée.")
		return ExitFailure
	case errors.Is(err, errInterrupted):
		fmt.Fprintln(a.Stderr)
		if a.token != "" {
			if a.logout() == nil {
				fmt.Fprintln(a.Stderr, "Session fermée.")
			}
		}
		return ExitInterrupt
	}
	_ = a.logout()
	fmt.Fprintln(a.Stderr, "cloison :", describe(err))
	return ExitFailure
}

func (a *app) exec(cmd string) error {
	ctx, cancel := a.ctx()
	defer cancel()
	switch cmd {
	case "whoami":
		w, raw, err := a.client.Whoami(ctx, a.token)
		if err != nil {
			return err
		}
		if a.json {
			return a.raw(raw)
		}
		factor := "TOTP"
		if w.SecondFactor == "recovery" {
			factor = "code de secours"
		}
		fmt.Fprintf(a.Stdout, "Compte         : %s\nSecond facteur : %s\n", clean(w.User), factor)
		if w.RecoveryCodesLeft != nil {
			fmt.Fprintf(a.Stdout, "Codes restants : %d\n", *w.RecoveryCodesLeft)
		}
		fmt.Fprintf(a.Stdout, "Expiration     : %s (%s)\n", w.ExpiresAt.Local().Format("15:04:05"),
			remaining(w.ExpiresAt.Sub(a.Now())))
	case "status":
		s, raw, err := a.client.Status(ctx, a.token)
		if err != nil {
			return err
		}
		if a.json {
			return a.raw(raw)
		}
		fmt.Fprintf(a.Stdout, "Produit : %s %s (%s)\nFreeBSD : %s\nHeure   : %s, %s\nDNS     : %s (sonde : %s)\n",
			orDash(s.Product), orDash(s.Version), orDash(s.Flavor), orDash(s.FreeBSD),
			s.Time.UTC().Format(time.RFC3339), label(timeSync, s.TimeSync),
			label(dnsState, s.DNS.State), orDash(s.DNS.Probe))
	}
	return nil
}

func (a *app) raw(b []byte) error {
	_, err := fmt.Fprintln(a.Stdout, strings.TrimSpace(string(b)))
	return err
}

var (
	timeSync = map[string]string{"synchronized": "synchronisée", "unsynchronized": "non synchronisée",
		"unknown": "synchronisation inconnue"}
	dnsState = map[string]string{"validated": "réponse validée par DNSSEC", "unvalidated": "réponse non validée",
		"failing": "résolveur en échec", "unreachable": "résolveur injoignable"}
)

func label(m map[string]string, v string) string {
	if l, ok := m[v]; ok {
		return l
	}
	return orDash(v)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return clean(s)
}

// clean neutralise les caractères de contrôle avant affichage sur le terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}

func remaining(d time.Duration) string {
	if d <= 0 {
		return "expirée"
	}
	if d < time.Minute {
		return fmt.Sprintf("%d s", int(d.Seconds()))
	}
	return fmt.Sprintf("%d min", int(d.Round(time.Minute).Minutes()))
}

// describe traduit une erreur pour l'utilisateur.
func describe(err error) string {
	var pe *apiclient.PinError
	var ae *apiclient.Error
	var ue *url.Error
	switch {
	case errors.As(err, &pe):
		return "empreinte du certificat de l'API inattendue.\n" +
			"  Reçue : " + apiclient.FormatFingerprint(pe.Got) + "\n" +
			"  Comparez-la à celle de la console de l'appliance ; si elles diffèrent, n'allez pas plus loin."
	case errors.As(err, &ae):
		switch {
		case ae.Kind == "invalid_token":
			return "session expirée ou fermée."
		case ae.Status == 429 && ae.RetryAfter > 0:
			return fmt.Sprintf("%s Nouvel essai possible dans %d s.", clean(ae.Error()), int(ae.RetryAfter.Seconds()))
		}
		return clean(ae.Error())
	case errors.As(err, &ue):
		if ue.Timeout() {
			return "API injoignable : délai dépassé."
		}
		return "API injoignable : " + clean(ue.Err.Error())
	}
	return clean(err.Error())
}
