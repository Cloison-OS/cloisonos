// SPDX-License-Identifier: BSD-2-Clause

// Package console porte la console de l'appliance : le parcours du premier
// démarrage, qui crée le compte initial (B29, cloisonos#17), un premier menu
// minimal du compte initial, et la création d'un compte d'administration depuis
// ce menu (admin.go, cloisonos#23), à étendre en console fermée (#12).
//
// Parcours du premier démarrage, tant que l'appliance n'est pas initialisée
// (marqueur absent, paquet initstate) :
//
//  1. phrase de passe générée (alphabet de B29, 6 groupes de 5 lettres), affichée
//     une seule fois, confirmée par une saisie sans écho, avec ou sans les espaces
//     d'origine (passphrase.Ungroup, helpers#16) ;
//  2. compte initial créé verrouillé, haché par pw(8) selon login.conf ;
//  3. enrôlement TOTP par cloison-totp (dépôt helpers) : QR code texte (couleurs
//     imposées, autre rendu au choix), graine base32, vérification d'un premier
//     code, puis codes de secours ;
//  4. compte déverrouillé, puis marqueur posé d'un seul coup : l'API s'ouvre.
//
// Rien n'est à moitié créé : en cas d'abandon (confirmation manquée, code TOTP
// refusé trois fois, Ctrl-C, coupure), le compte et sa graine sont retirés, et un
// compte resté d'un parcours interrompu (coupure de courant) est retiré au
// parcours suivant, avant toute chose. Le marqueur, posé en dernier, fait foi.
//
// Aucun secret n'est écrit sur disque ni au journal : la phrase de passe passe à
// pw(8) par un tube et n'existe qu'en mémoire, effacée dès que le compte est créé ;
// la graine et les codes de secours ne quittent pas cloison-totp.
package console

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/initstate"
	"github.com/Cloison-OS/cloisonos/internal/passphrase"
)

// DefaultAccount : nom proposé du compte initial (à arbitrer).
const DefaultAccount = "cloisonos"

// AccountComment : commentaire (GECOS) du compte initial. Il signe un compte
// créé par ce parcours : un compte du même nom qui ne le porte pas n'est jamais
// retiré.
const AccountComment = "CloisonOS compte initial (console)"

// ErrAborted : le parcours est abandonné ; rien n'a été gardé.
var ErrAborted = errors.New("parcours abandonné")

// Terminal est la console : lignes saisies avec ou sans écho.
type Terminal interface {
	io.Writer
	// ReadLine lit une ligne, fin de ligne retirée.
	ReadLine(ctx context.Context) (string, error)
	// ReadSecret lit une ligne sans écho ; l'appelant efface le résultat.
	ReadSecret(ctx context.Context) ([]byte, error)
	// Clear efface l'écran (les secrets affichés ne restent pas à l'écran).
	Clear()
}

// Account décrit un compte existant.
type Account struct {
	Exists  bool
	Comment string
	Groups  []string
}

// NewAccount décrit un compte à créer.
type NewAccount struct {
	Name    string
	Comment string
	// Shell : vide pour le shell de la console (menu du compte initial).
	Shell string
	// Groups : groupes supplémentaires ; le compte a aussi un groupe à lui seul.
	Groups []string
}

// System regroupe les opérations privilégiées, exécutées en root.
type System interface {
	LookupAccount(name string) (Account, error)
	// GroupExists dit si un groupe de ce nom existe.
	GroupExists(name string) (bool, error)
	// CreateAccount crée le compte, verrouillé, avec la phrase de passe hachée par
	// le système ; la phrase ne passe que par un tube.
	CreateAccount(a NewAccount, pass []byte) error
	UnlockAccount(name string) error
	DeleteAccount(name string) error
	// EnrollTOTP lance l'enrôlement interactif sur la console (QR code, graine,
	// premier code, codes de secours) ; une erreur si l'enrôlement échoue.
	EnrollTOTP(ctx context.Context, name string) error
	// RemoveTOTP retire graine, état et codes de secours du compte.
	RemoveTOTP(name string) error
}

// Clock : heure et état de synchronisation du noyau (ADR-0029 § 3).
type Clock struct {
	Now  func() time.Time
	Sync func() (synced, known bool)
}

func (c Clock) line() string {
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	state := "inconnu"
	if c.Sync != nil {
		if synced, known := c.Sync(); known && synced {
			state = "synchronisée"
		} else if known {
			state = "NON synchronisée"
		}
	}
	return fmt.Sprintf("Heure système (UTC) : %s ; horloge %s", now().UTC().Format("2006-01-02 15:04:05"), state)
}

// Firstboot déroule le parcours du premier démarrage.
type Firstboot struct {
	Term    Terminal
	Sys     System
	Audit   audit.Logger
	Rand    io.Reader
	Clock   Clock
	Account string // DefaultAccount si vide
	Marker  string // initstate.DefaultMarker si vide
	TTY     string // nom de la console, pour l'audit
	Product string // « CloisonOS Flex »
	// RootFingerprint rend l'empreinte SHA-256 de la racine de l'appliance, si
	// l'API l'a déjà publiée (affichée à la fin, pour la CLI).
	RootFingerprint func() (string, bool)
	// Notices : lignes à montrer à l'accueil (Enclave en échec, par exemple).
	Notices func() []string
}

// Forbidden : groupes dont le compte initial n'est jamais membre (ADR-0018,
// A13) : administration de l'API, élévation.
var Forbidden = []string{"wheel", "cloison-admin", "operator"}

func (f *Firstboot) account() string {
	if f.Account == "" {
		return DefaultAccount
	}
	return f.Account
}

func (f *Firstboot) marker() string {
	if f.Marker == "" {
		return initstate.DefaultMarker
	}
	return f.Marker
}

func (f *Firstboot) printf(format string, a ...any) { fmt.Fprintf(f.Term, format, a...) }

// Welcome affiche l'écran d'accueil de l'appliance non initialisée.
func (f *Firstboot) Welcome() {
	f.Term.Clear()
	f.printf("%s : premier démarrage, appliance NON INITIALISÉE\n\n", f.Product)
	f.printf("L'API reste fermée tant que le compte initial n'est pas créé, ici, sur la\n")
	f.printf("console. Le compte « %s » ne sert qu'à la console, jamais à l'API.\n\n", f.account())
	f.printf("  1. phrase de passe, générée et affichée une seule fois ;\n")
	f.printf("  2. second facteur TOTP : QR code ou graine base32, vérifié par un code ;\n")
	f.printf("  3. codes de secours à usage unique, affichés une seule fois ;\n")
	f.printf("  4. ouverture de l'API.\n\n")
	f.printf("Prévoir une application TOTP compatible SHA-256 et de quoi noter hors ligne.\n")
	f.printf("Le journal de la console série de l'hyperviseur, s'il existe, garde tout\n")
	f.printf("ce qui s'affiche ici : le désactiver ou l'effacer après le parcours.\n\n")
	f.printf("%s\n", f.Clock.line())
	if f.Notices != nil {
		for _, n := range f.Notices() {
			f.printf("%s\n", n)
		}
	}
	f.printf("Entrée pour commencer. ")
}

// Run déroule le parcours ; ErrAborted si l'opérateur l'abandonne. Le verrou
// entre consoles est pris par l'appelant.
func (f *Firstboot) Run(ctx context.Context) (err error) {
	name := f.account()
	if !initstate.Absent(f.marker()) {
		return errors.New("l'appliance est déjà initialisée (marqueur présent)")
	}
	f.Audit.Event("console.firstboot.started", "tty", f.TTY, "account", name)
	if err := f.cleanup(name); err != nil {
		return err
	}

	// 1. Phrase de passe.
	pass, err := passphrase.Generate(f.Rand)
	if err != nil {
		return fmt.Errorf("génération de la phrase de passe : %w", err)
	}
	defer passphrase.Wipe(pass)
	if err := f.confirmPassphrase(ctx, name, pass); err != nil {
		f.abort(name, "passphrase", err, false)
		return err
	}

	// 2. Compte, verrouillé tant que le parcours n'est pas fini.
	created, step := false, "account"
	defer func() {
		if err != nil && created {
			f.abort(name, step, err, true)
		}
	}()
	if err := f.Sys.CreateAccount(NewAccount{Name: name, Comment: AccountComment}, pass); err != nil {
		return fmt.Errorf("création du compte %s : %w", name, err)
	}
	created = true
	passphrase.Wipe(pass)
	acc, err := f.Sys.LookupAccount(name)
	if err != nil {
		return err
	}
	if !acc.Exists {
		return fmt.Errorf("compte %s introuvable après sa création", name)
	}
	for _, g := range acc.Groups {
		for _, bad := range Forbidden {
			if g == bad {
				return fmt.Errorf("compte %s membre de %s : refusé (console seulement)", name, g)
			}
		}
	}
	f.Audit.Event("console.account.created", "account", name, "state", "locked")
	// Une graine restée d'un compte du même nom ne doit pas servir.
	if err := f.Sys.RemoveTOTP(name); err != nil {
		return fmt.Errorf("graine TOTP antérieure : %w", err)
	}

	// 3. TOTP et codes de secours (cloison-totp).
	step = "totp"
	if err := f.enrollTOTP(ctx, name); err != nil {
		return err
	}

	// 4. Ouverture : compte déverrouillé, puis marqueur, en dernier.
	step = "open"
	if err := ctx.Err(); err != nil {
		return ErrAborted
	}
	if err := f.Sys.UnlockAccount(name); err != nil {
		return fmt.Errorf("déverrouillage du compte : %w", err)
	}
	m := initstate.Marker{Version: initstate.Version, Account: name, InitializedAt: f.now().UTC().Truncate(time.Second)}
	if err := initstate.Write(f.marker(), m); err != nil {
		return fmt.Errorf("marqueur d'initialisation : %w", err)
	}
	f.Audit.Event("console.firstboot.completed", "tty", f.TTY, "account", name)
	f.Audit.Event("console.api.opened", "account", name)
	f.done(ctx, name)
	return nil
}

func (f *Firstboot) now() time.Time {
	if f.Clock.Now != nil {
		return f.Clock.Now()
	}
	return time.Now()
}

// cleanup retire un compte initial resté d'un parcours interrompu : le marqueur,
// posé en dernier, est absent, donc ce compte n'a jamais été complet.
func (f *Firstboot) cleanup(name string) error {
	acc, err := f.Sys.LookupAccount(name)
	if err != nil {
		return err
	}
	if !acc.Exists {
		return nil
	}
	if acc.Comment != AccountComment {
		return fmt.Errorf("un compte %s existe, qui n'a pas été créé par ce parcours : "+
			"retirez-le, ou choisissez un autre nom", name)
	}
	if err := f.Sys.RemoveTOTP(name); err != nil {
		return fmt.Errorf("retrait de la graine restée : %w", err)
	}
	if err := f.Sys.DeleteAccount(name); err != nil {
		return fmt.Errorf("retrait du compte resté : %w", err)
	}
	audit.Alert(f.Audit, "console.firstboot.cleanup", "account", name, "reason", "incomplete_account")
	return nil
}

// abort retire ce qui a été créé et le journalise.
func (f *Firstboot) abort(name, step string, cause error, created bool) {
	reason := "error"
	if errors.Is(cause, ErrAborted) {
		reason = "aborted"
	}
	if created {
		if err := f.Sys.RemoveTOTP(name); err != nil {
			f.Audit.Event("console.firstboot.rollback_failed", "account", name, "what", "totp", "error", err.Error())
		}
		if err := f.Sys.DeleteAccount(name); err != nil {
			f.Audit.Event("console.firstboot.rollback_failed", "account", name, "what", "account", "error", err.Error())
		}
	}
	f.Audit.Event("console.firstboot.aborted", "tty", f.TTY, "account", name, "step", step, "reason", reason)
}

func (f *Firstboot) secrets() *secrets {
	return &secrets{Term: f.Term, Sys: f.Sys, Audit: f.Audit, Clock: f.Clock, Words: firstbootWords}
}

// firstbootWords : textes du parcours du compte initial (invites du README, à garder).
var firstbootWords = words{
	Pass:     "Étape 1/4 : phrase de passe du compte initial « %s »",
	TOTP:     "Étape 2/4 : second facteur TOTP du compte « %s »",
	Recovery: "Étape 3/4 : codes de secours ci-dessus, affichés une seule fois.",
	Retry:    "rien n'est gardé et le parcours reprend au début",
}

func (f *Firstboot) confirmPassphrase(ctx context.Context, name string, pass []byte) error {
	return f.secrets().confirmPassphrase(ctx, name, pass)
}

func (f *Firstboot) enrollTOTP(ctx context.Context, name string) error {
	return f.secrets().enrollTOTP(ctx, name)
}

func (f *Firstboot) done(ctx context.Context, name string) {
	f.printf("Étape 4/4 : appliance initialisée, API ouverte.\n\n")
	f.printf("  Compte initial : %s, console seulement (jamais l'API ni le web)\n", name)
	f.printf("  Connexion      : phrase de passe, puis code TOTP ou code de secours\n")
	printFingerprint(f.Term, f.RootFingerprint)
	f.printf("\nL'API n'admet que les membres du groupe cloison-admin, dont le compte initial\n")
	f.printf("n'est jamais membre : un compte d'administration se crée depuis la console.\n\n")
	f.printf("Entrée pour revenir à l'invite de connexion. ")
	_, _ = f.Term.ReadLine(ctx)
	f.Term.Clear()
}

// printFingerprint affiche l'empreinte de la racine de l'appliance, si l'API l'a
// publiée, 16 octets par ligne (80 colonnes).
func printFingerprint(w io.Writer, root func() (string, bool)) {
	if root == nil {
		return
	}
	fp, ok := root()
	if !ok {
		return
	}
	fmt.Fprintf(w, "  Racine de l'appliance, empreinte SHA-256 (cloison -fingerprint) :\n")
	parts := strings.Split(fp, ":")
	for len(parts) > 16 {
		fmt.Fprintf(w, "    %s\n", strings.Join(parts[:16], ":"))
		parts = parts[16:]
	}
	fmt.Fprintf(w, "    %s\n", strings.Join(parts, ":"))
}
