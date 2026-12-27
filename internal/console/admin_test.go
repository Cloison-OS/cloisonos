// SPDX-License-Identifier: BSD-2-Clause

package console

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/passphrase"
)

func newAdmin(t *testing.T, term *fakeTerm, sys *fakeSys) (*AdminCreate, *audit.Memory) {
	t.Helper()
	aud := &audit.Memory{}
	return &AdminCreate{
		Term: term, Sys: sys, Audit: aud, Rand: fixedRand(), TTY: "ttyu0", Product: "CloisonOS Flex",
		Initial: DefaultAccount, Pending: filepath.Join(t.TempDir(), "admin-pending"),
		Clock: Clock{Now: func() time.Time { return time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC) },
			Sync: func() (bool, bool) { return true, true }},
		RootFingerprint: func() (string, bool) {
			return strings.TrimSuffix(strings.Repeat("AB:", 32), ":"), true
		},
		Addresses: func() []string { return []string{"https://10.0.3.15/"} },
	}, aud
}

func TestCheckAdminName(t *testing.T) {
	for _, ok := range []string{"alice", "a", "ops-1", "j_dupont", strings.Repeat("a", 31)} {
		if err := CheckAdminName(ok, DefaultAccount); err != nil {
			t.Errorf("%q refusé : %v", ok, err)
		}
	}
	for _, bad := range []string{"", "Alice", "1abc", "-abc", "_abc", "a.b", "a b", "é", strings.Repeat("a", 32),
		"root", "toor", "admin", "administrator", "cloisonos", "cloison-admin", "cloisonapi", "initial"} {
		if err := CheckAdminName(bad, "initial"); !errors.Is(err, ErrNameRefused) {
			t.Errorf("%q admis", bad)
		}
	}
}

func TestAdminSuccess(t *testing.T) {
	term := &fakeTerm{lines: []string{"alice", wantPass, "", "", ""}}
	sys := newSys()
	a, aud := newAdmin(t, term, sys)
	if err := a.Run(context.Background()); err != nil {
		t.Fatalf("parcours : %v\n%s", err, term.out.String())
	}
	if got := strings.Join(sys.calls, ","); got != "create,removetotp,enroll,unlock" {
		t.Errorf("appels : %s", got)
	}
	acc := sys.accounts["alice"]
	if acc == nil || acc.Comment != AdminComment || strings.Join(acc.Groups, ",") != "alice,"+AdminGroup {
		t.Fatalf("compte %+v", acc)
	}
	if sys.shells["alice"] != AdminShell || sys.locked["alice"] || sys.pass["alice"] != wantPass {
		t.Errorf("shell %q, verrouillé %v", sys.shells["alice"], sys.locked["alice"])
	}
	if _, err := os.Stat(a.Pending); !errors.Is(err, os.ErrNotExist) {
		t.Error("parcours resté noté en cours")
	}
	out := term.out.String()
	grouped := string(passphrase.Grouped([]byte(wantPass)))
	if strings.Count(out, grouped) != 1 {
		t.Errorf("phrase affichée %d fois", strings.Count(out, grouped))
	}
	for _, want := range []string{"compte d'administration « alice »", "Étape 2/4", "Étape 3/4",
		"Étape 4/4 : compte d'administration « alice » ouvert.", "https://10.0.3.15/", "AB:AB",
		"Connectez-vous à l'interface web ou à la CLI avec ce compte", "-user alice login", "revenir au menu"} {
		if !strings.Contains(out, want) {
			t.Errorf("affichage sans %q", want)
		}
	}
	for _, e := range []string{"console.admin.started", "console.admin.account.created", "console.totp.enrolled",
		"console.admin.completed"} {
		if !hasEvent(aud, e) {
			t.Errorf("événement %s absent : %v", e, aud.Snapshot())
		}
	}
	checkAudit(t, aud)

	// Un second compte : le premier est pris, un autre nom passe.
	term = &fakeTerm{lines: []string{"alice", "bob", wantPass, "", "", ""}}
	a2, aud2 := newAdmin(t, term, sys)
	a2.Rand = fixedRand()
	if err := a2.Run(context.Background()); err != nil {
		t.Fatalf("second compte : %v", err)
	}
	if sys.accounts["alice"] == nil || sys.accounts["bob"] == nil {
		t.Error("deux comptes d'administration attendus")
	}
	if !strings.Contains(term.out.String(), "un compte alice existe déjà (1/3)") || !hasEvent(aud2, "console.admin.name_refused") {
		t.Errorf("nom pris non signalé :\n%s", term.out.String())
	}
}

func TestAdminNameRefused(t *testing.T) {
	term := &fakeTerm{lines: []string{"root", "Alice", "wheel"}}
	sys := newSys()
	sys.existingGroups = []string{"wheel"}
	a, aud := newAdmin(t, term, sys)
	if err := a.Run(context.Background()); !errors.Is(err, ErrAborted) {
		t.Fatalf("erreur %v", err)
	}
	if len(sys.calls) != 0 {
		t.Errorf("appels : %v", sys.calls)
	}
	out := term.out.String()
	for _, want := range []string{"Nom refusé : nom réservé", "Nom refusé : 31 caractères", "un groupe wheel existe déjà (3/3)"} {
		if !strings.Contains(out, want) {
			t.Errorf("affichage sans %q :\n%s", want, out)
		}
	}
	if !hasEvent(aud, "console.admin.aborted") {
		t.Error("abandon non journalisé")
	}
}

func TestAdminCancel(t *testing.T) {
	term := &fakeTerm{lines: []string{""}}
	sys := newSys()
	a, _ := newAdmin(t, term, sys)
	if err := a.Run(context.Background()); !errors.Is(err, ErrAborted) || len(sys.calls) != 0 {
		t.Fatalf("annulation : %v, %v", err, sys.calls)
	}
}

func TestAdminConfirmationFails(t *testing.T) {
	term := &fakeTerm{lines: []string{"alice", "x", "y", "z"}}
	sys := newSys()
	a, aud := newAdmin(t, term, sys)
	if err := a.Run(context.Background()); !errors.Is(err, ErrAborted) {
		t.Fatalf("erreur %v", err)
	}
	if len(sys.calls) != 0 || sys.accounts["alice"] != nil {
		t.Errorf("appels malgré l'abandon : %v", sys.calls)
	}
	checkAudit(t, aud)
}

func TestAdminTOTPFailsRollsBack(t *testing.T) {
	term := &fakeTerm{lines: []string{"alice", wantPass, ""}}
	sys := newSys()
	sys.enrollOK = false
	a, aud := newAdmin(t, term, sys)
	if err := a.Run(context.Background()); !errors.Is(err, ErrAborted) {
		t.Fatalf("erreur %v", err)
	}
	if sys.accounts["alice"] != nil || sys.totp["alice"] {
		t.Error("compte ou graine gardés")
	}
	if _, err := os.Stat(a.Pending); !errors.Is(err, os.ErrNotExist) {
		t.Error("parcours resté noté en cours")
	}
	if got := strings.Join(sys.calls, ","); got != "create,removetotp,enroll,removetotp,delete" {
		t.Errorf("appels : %s", got)
	}
	if !hasEvent(aud, "console.admin.aborted") || !hasEvent(aud, "console.totp.failed") {
		t.Errorf("journal : %v", aud.Snapshot())
	}
	checkAudit(t, aud)
}

// Ctrl-C pendant l'enrôlement : contexte annulé, rien n'est gardé.
func TestAdminInterruptedRollsBack(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	term := &fakeTerm{lines: []string{"alice", wantPass, "", ""}}
	sys := newSys()
	sys.onEnroll = cancel
	a, _ := newAdmin(t, term, sys)
	if err := a.Run(ctx); !errors.Is(err, ErrAborted) {
		t.Fatalf("erreur %v", err)
	}
	if sys.accounts["alice"] != nil {
		t.Error("compte gardé")
	}
	for _, c := range sys.calls {
		if c == "unlock" {
			t.Error("compte déverrouillé malgré l'interruption")
		}
	}
}

// Groupe inattendu (wheel) : refusé, compte retiré.
func TestAdminForbiddenGroupRollsBack(t *testing.T) {
	term := &fakeTerm{lines: []string{"alice", wantPass}}
	sys := newSys()
	sys.groups = []string{"wheel"}
	a, _ := newAdmin(t, term, sys)
	if err := a.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "wheel") {
		t.Fatalf("erreur %v", err)
	}
	if sys.accounts["alice"] != nil {
		t.Error("compte membre de wheel gardé")
	}
}

// Parcours interrompu par une coupure : le compte noté en cours, signé, est
// retiré au parcours suivant ; un compte non signé n'est jamais touché.
func TestAdminCleanup(t *testing.T) {
	sys := newSys()
	sys.accounts["alice"] = &Account{Exists: true, Comment: AdminComment, Groups: []string{"alice", AdminGroup}}
	sys.totp["alice"] = true
	term := &fakeTerm{lines: []string{""}}
	a, aud := newAdmin(t, term, sys)
	if err := os.WriteFile(a.Pending, []byte("alice\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = a.Run(context.Background())
	if sys.accounts["alice"] != nil || sys.totp["alice"] {
		t.Error("compte resté non retiré")
	}
	if !hasEvent(aud, "console.admin.cleanup") {
		t.Error("retrait non journalisé")
	}
	if _, err := os.Stat(a.Pending); !errors.Is(err, os.ErrNotExist) {
		t.Error("parcours resté noté en cours")
	}

	sys.accounts["bob"] = &Account{Exists: true, Comment: "autre"}
	if err := os.WriteFile(a.Pending, []byte("bob\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	term.lines = []string{""}
	_ = a.Run(context.Background())
	if sys.accounts["bob"] == nil {
		t.Error("compte non signé retiré")
	}
}
