// SPDX-License-Identifier: BSD-2-Clause

package console

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/initstate"
	"github.com/Cloison-OS/cloisonos/internal/passphrase"
)

// Création d'un compte d'administration depuis le menu du compte initial
// (cloisonos#23, squelette v0). Le compte initial est refusé à l'API (ADR-0018,
// A13) : ce compte, membre de cloison-admin, est le seul accès à l'API, à
// l'interface web et à la CLI. Même parcours que le compte initial (phrase de
// passe B29, TOTP vérifié, codes de secours), même garantie : rien d'à moitié
// créé.

// AdminComment : commentaire (GECOS) d'un compte d'administration créé à la
// console. Il signe le compte : un parcours interrompu ne retire qu'un compte qui
// le porte.
const AdminComment = "CloisonOS compte d'administration (console)"

// AdminGroup : groupe des comptes admis à l'API (cloison-authd, ADR-0018).
const AdminGroup = "cloison-admin"

// AdminShell : pas de shell. Le compte d'administration passe par l'API, la CLI
// et le web ; la console reste au compte initial (brise-glace, ADR-0029).
const AdminShell = "/usr/sbin/nologin"

// DefaultAdminPending : parcours en cours (nom du compte, sans secret), posé
// avant la création du compte et retiré après son déverrouillage ou son retrait.
// Présent au parcours suivant : le compte nommé n'a jamais été complet.
const DefaultAdminPending = initstate.Dir + "/admin-pending"

// adminName : règles de nom des objets (31 caractères au plus, minuscules,
// chiffres, « - », « _ », commence par une lettre).
var adminName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,30}$`)

// reservedNames : noms refusés en plus des comptes et groupes existants (comptes
// système compris) : root et son double, noms attendus par les robots (ADR-0018,
// mise en œuvre du 2026-12-27, point 1).
var reservedNames = []string{"root", "toor", "admin", "administrator"}

// ErrNameRefused : nom du compte refusé (motif dans le message).
var ErrNameRefused = errors.New("nom refusé")

// nameError : refus d'un nom, avec un motif ASCII pour l'audit.
type nameError struct {
	code, msg string
}

func (e *nameError) Error() string        { return ErrNameRefused.Error() + " : " + e.msg }
func (e *nameError) Is(target error) bool { return target == ErrNameRefused }

func refused(code, format string, a ...any) error {
	return &nameError{code: code, msg: fmt.Sprintf(format, a...)}
}

// CheckAdminName vérifie la forme du nom et les noms réservés ; l'existence d'un
// compte ou d'un groupe du même nom est vérifiée à part (System).
func CheckAdminName(name, initial string) error {
	switch {
	case name == "":
		return refused("empty", "vide")
	case !adminName.MatchString(name):
		return refused("format", "31 caractères au plus, minuscules, chiffres, « - » et « _ », "+
			"en commençant par une lettre")
	case slices.Contains(reservedNames, name), name == initial, name == DefaultAccount,
		strings.HasPrefix(name, "cloison"):
		return refused("reserved", "nom réservé (root, admin, compte initial, cloison…)")
	}
	return nil
}

// AdminCreate déroule la création d'un compte d'administration, en root, sur la
// console où le compte initial a ouvert sa session.
type AdminCreate struct {
	Term    Terminal
	Sys     System
	Audit   audit.Logger
	Rand    io.Reader
	Clock   Clock
	Initial string // compte initial, appelant (audit, nom réservé)
	TTY     string
	Product string
	Pending string // DefaultAdminPending si vide
	// RootFingerprint et Addresses : écran final (racine pour la CLI, adresses
	// de l'interface d'administration).
	RootFingerprint func() (string, bool)
	Addresses       func() []string
}

func (a *AdminCreate) pending() string {
	if a.Pending == "" {
		return DefaultAdminPending
	}
	return a.Pending
}

func (a *AdminCreate) printf(format string, v ...any) { fmt.Fprintf(a.Term, format, v...) }

var adminWords = words{
	Pass:     "Étape 1/4 : phrase de passe du compte d'administration « %s »",
	TOTP:     "Étape 2/4 : second facteur TOTP du compte « %s »",
	Recovery: "Étape 3/4 : codes de secours ci-dessus, affichés une seule fois.",
	Retry:    "rien n'est gardé et la console revient au menu",
}

// Run déroule le parcours ; ErrAborted si l'opérateur l'abandonne (rien n'est
// gardé). Le verrou entre consoles est pris par l'appelant.
func (a *AdminCreate) Run(ctx context.Context) (err error) {
	a.Audit.Event("console.admin.started", "user", a.Initial, "tty", a.TTY)
	if err := a.cleanup(); err != nil {
		return err
	}
	a.intro()
	name, err := a.askName(ctx)
	if err != nil {
		a.Audit.Event("console.admin.aborted", "user", a.Initial, "tty", a.TTY, "step", "name", "reason", reason(err))
		return err
	}

	pass, err := passphrase.Generate(a.Rand)
	if err != nil {
		return fmt.Errorf("génération de la phrase de passe : %w", err)
	}
	defer passphrase.Wipe(pass)
	sec := &secrets{Term: a.Term, Sys: a.Sys, Audit: a.Audit, Clock: a.Clock, Words: adminWords}
	if err := sec.confirmPassphrase(ctx, name, pass); err != nil {
		a.abort(name, "passphrase", err, false)
		return err
	}

	// Compte verrouillé tant que le parcours n'est pas fini ; le parcours en cours
	// est noté avant, pour qu'une coupure ne laisse rien derrière elle.
	created, step := false, "account"
	defer func() {
		if err != nil {
			a.abort(name, step, err, created)
		}
	}()
	if err := atomicfile.Write(a.pending(), []byte(name+"\n"), 0o600); err != nil {
		return fmt.Errorf("parcours en cours : %w", err)
	}
	created = true // dès ici, l'abandon retire ce qui a pu être créé
	if err := a.Sys.CreateAccount(NewAccount{Name: name, Comment: AdminComment, Shell: AdminShell,
		Groups: []string{AdminGroup}}, pass); err != nil {
		return fmt.Errorf("création du compte %s : %w", name, err)
	}
	passphrase.Wipe(pass)
	acc, err := a.Sys.LookupAccount(name)
	if err != nil {
		return err
	}
	if !acc.Exists || acc.Comment != AdminComment {
		return fmt.Errorf("compte %s introuvable après sa création", name)
	}
	// Membre de cloison-admin et de son groupe à lui, de rien d'autre : ni wheel
	// (élévation), ni operator.
	if !slices.Contains(acc.Groups, AdminGroup) {
		return fmt.Errorf("compte %s hors de %s", name, AdminGroup)
	}
	for _, g := range acc.Groups {
		if g != name && g != AdminGroup {
			return fmt.Errorf("compte %s membre de %s : refusé", name, g)
		}
	}
	a.Audit.Event("console.admin.account.created", "user", a.Initial, "account", name, "group", AdminGroup, "state", "locked")
	if err := a.Sys.RemoveTOTP(name); err != nil {
		return fmt.Errorf("graine TOTP antérieure : %w", err)
	}

	step = "totp"
	if err := sec.enrollTOTP(ctx, name); err != nil {
		return err
	}

	step = "open"
	if err := ctx.Err(); err != nil {
		return ErrAborted
	}
	if err := a.Sys.UnlockAccount(name); err != nil {
		return fmt.Errorf("déverrouillage du compte : %w", err)
	}
	if err := os.Remove(a.pending()); err != nil {
		// Le compte est complet : le laisser noté le ferait retirer plus tard.
		return fmt.Errorf("fin du parcours : %w", err)
	}
	a.Audit.Event("console.admin.completed", "user", a.Initial, "tty", a.TTY, "account", name, "group", AdminGroup)
	a.done(ctx, name)
	return nil
}

func reason(err error) string {
	if errors.Is(err, ErrAborted) {
		return "aborted"
	}
	return "error"
}

// cleanup retire le compte d'un parcours interrompu (coupure de courant) : noté
// en cours, il n'a jamais été déverrouillé. Un compte du même nom qui ne porte
// pas la signature n'est jamais touché.
func (a *AdminCreate) cleanup() error {
	b, err := os.ReadFile(a.pending())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("parcours en cours : %w", err)
	}
	name := strings.TrimSpace(string(b))
	if adminName.MatchString(name) {
		acc, err := a.Sys.LookupAccount(name)
		if err != nil {
			return err
		}
		if acc.Exists && acc.Comment == AdminComment {
			if err := a.Sys.RemoveTOTP(name); err != nil {
				return fmt.Errorf("retrait de la graine restée : %w", err)
			}
			if err := a.Sys.DeleteAccount(name); err != nil {
				return fmt.Errorf("retrait du compte resté : %w", err)
			}
			audit.Alert(a.Audit, "console.admin.cleanup", "account", name, "reason", "incomplete_account")
		}
	}
	if err := os.Remove(a.pending()); err != nil {
		return fmt.Errorf("parcours en cours : %w", err)
	}
	return nil
}

// abort retire ce qui a été créé et le journalise.
func (a *AdminCreate) abort(name, step string, cause error, created bool) {
	if created {
		if acc, err := a.Sys.LookupAccount(name); err == nil && acc.Exists && acc.Comment == AdminComment {
			if err := a.Sys.RemoveTOTP(name); err != nil {
				a.Audit.Event("console.admin.rollback_failed", "account", name, "what", "totp", "error", err.Error())
			}
			if err := a.Sys.DeleteAccount(name); err != nil {
				a.Audit.Event("console.admin.rollback_failed", "account", name, "what", "account", "error", err.Error())
			}
		}
		if err := os.Remove(a.pending()); err != nil && !errors.Is(err, os.ErrNotExist) {
			a.Audit.Event("console.admin.rollback_failed", "account", name, "what", "pending", "error", err.Error())
		}
	}
	a.Audit.Event("console.admin.aborted", "user", a.Initial, "tty", a.TTY, "account", name, "step", step,
		"reason", reason(cause))
}

func (a *AdminCreate) intro() {
	a.Term.Clear()
	a.printf("%s : créer un compte d'administration\n\n", a.Product)
	a.printf("Le compte d'administration ouvre l'API, l'interface web et la CLI (groupe\n")
	a.printf("%s) ; il n'a pas de shell et ne sert pas à la console, qui reste au\n", AdminGroup)
	a.printf("compte initial. Comme pour le compte initial :\n\n")
	a.printf("  1. phrase de passe, générée et affichée une seule fois ;\n")
	a.printf("  2. second facteur TOTP : QR code ou graine base32, vérifié par un code ;\n")
	a.printf("  3. codes de secours à usage unique, affichés une seule fois ;\n")
	a.printf("  4. compte ouvert.\n\n")
	a.printf("Abandon (Ctrl-C, confirmation ou codes refusés) : rien n'est gardé. Le journal\n")
	a.printf("de la console série de l'hyperviseur, s'il existe, garde ce qui s'affiche ici.\n\n")
}

// askName lit le nom du compte ; Entrée seule annule.
func (a *AdminCreate) askName(ctx context.Context) (string, error) {
	for try := 1; try <= maxTries; try++ {
		a.printf("Nom du compte (minuscules, chiffres, - et _ ; Entrée seule : annuler) : ")
		line, err := a.Term.ReadLine(ctx)
		if err != nil {
			return "", ErrAborted
		}
		name := strings.TrimSpace(line)
		if name == "" {
			return "", ErrAborted
		}
		err = CheckAdminName(name, a.Initial)
		if err == nil {
			err = a.available(name)
		}
		if err == nil {
			return name, nil
		}
		var ne *nameError
		if !errors.As(err, &ne) {
			return "", err
		}
		a.Audit.Event("console.admin.name_refused", "user", a.Initial, "reason", ne.code)
		a.printf("%s (%d/%d).\n", upperFirst(err.Error()), try, maxTries)
	}
	return "", ErrAborted
}

// available refuse un nom déjà pris par un compte ou un groupe (comptes système
// compris) : pw créerait le groupe du compte sous ce nom.
func (a *AdminCreate) available(name string) error {
	acc, err := a.Sys.LookupAccount(name)
	if err != nil {
		return err
	}
	if acc.Exists {
		return refused("account_exists", "un compte %s existe déjà", name)
	}
	g, err := a.Sys.GroupExists(name)
	if err != nil {
		return err
	}
	if g {
		return refused("group_exists", "un groupe %s existe déjà", name)
	}
	return nil
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	r := []rune(s)
	return strings.ToUpper(string(r[0])) + string(r[1:])
}

func (a *AdminCreate) done(ctx context.Context, name string) {
	a.printf("Étape 4/4 : compte d'administration « %s » ouvert.\n\n", name)
	a.printf("  Groupe    : %s (API, interface web, CLI), sans shell ni console\n", AdminGroup)
	a.printf("  Connexion : phrase de passe, puis code TOTP ou code de secours\n")
	if a.Addresses != nil {
		for _, ad := range a.Addresses() {
			a.printf("  Adresse d'administration : %s\n", ad)
		}
	}
	printFingerprint(a.Term, a.RootFingerprint)
	a.printf("\nConnectez-vous à l'interface web ou à la CLI avec ce compte :\n")
	a.printf("  cloison -api <adresse> -fingerprint <empreinte ci-dessus> -user %s login\n\n", name)
	a.printf("Entrée pour revenir au menu. ")
	_, _ = a.Term.ReadLine(ctx)
	a.Term.Clear()
}
