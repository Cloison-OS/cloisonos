// SPDX-License-Identifier: BSD-2-Clause

package console

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/initstate"
	"github.com/Cloison-OS/cloisonos/internal/passphrase"
)

// fakeTerm rejoue des saisies et garde l'affichage.
type fakeTerm struct {
	out     bytes.Buffer
	lines   []string // réponses à ReadLine et ReadSecret, dans l'ordre
	clears  int
	secrets int
	screens []string // affichage entre deux effacements
	last    int
}

func (t *fakeTerm) Write(p []byte) (int, error) { return t.out.Write(p) }
func (t *fakeTerm) Clear() {
	t.clears++
	t.screens = append(t.screens, t.out.String()[t.last:])
	t.last = t.out.Len()
}

func (t *fakeTerm) next(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if len(t.lines) == 0 {
		return "", io.EOF
	}
	l := t.lines[0]
	t.lines = t.lines[1:]
	return l, nil
}

// ReadLine : la console fait l'écho de la saisie, fin de ligne comprise.
func (t *fakeTerm) ReadLine(ctx context.Context) (string, error) {
	l, err := t.next(ctx)
	if err == nil {
		t.out.WriteString(l + "\n")
	}
	return l, err
}
func (t *fakeTerm) ReadSecret(ctx context.Context) ([]byte, error) {
	t.secrets++
	l, err := t.next(ctx)
	return []byte(l), err
}

// fakeSys simule les comptes et cloison-totp.
type fakeSys struct {
	accounts map[string]*Account
	pass     map[string]string
	locked   map[string]bool
	totp     map[string]bool
	calls    []string
	enrollOK bool
	groups   []string
	onEnroll func()
	// existingGroups : groupes présents (GroupExists) ; shells : shell de chaque compte créé.
	existingGroups []string
	shells         map[string]string
}

func newSys() *fakeSys {
	return &fakeSys{accounts: map[string]*Account{}, pass: map[string]string{}, locked: map[string]bool{},
		totp: map[string]bool{}, enrollOK: true, shells: map[string]string{}}
}

func (s *fakeSys) LookupAccount(name string) (Account, error) {
	if a, ok := s.accounts[name]; ok {
		return *a, nil
	}
	return Account{}, nil
}

func (s *fakeSys) GroupExists(name string) (bool, error) {
	for _, g := range s.existingGroups {
		if g == name {
			return true, nil
		}
	}
	return false, nil
}

func (s *fakeSys) CreateAccount(a NewAccount, pass []byte) error {
	s.calls = append(s.calls, "create")
	groups := append(append([]string{a.Name}, a.Groups...), s.groups...)
	s.accounts[a.Name] = &Account{Exists: true, Comment: a.Comment, Groups: groups}
	s.shells[a.Name] = a.Shell
	s.pass[a.Name] = string(pass)
	s.locked[a.Name] = true
	return nil
}

func (s *fakeSys) UnlockAccount(name string) error {
	s.calls = append(s.calls, "unlock")
	s.locked[name] = false
	return nil
}

func (s *fakeSys) DeleteAccount(name string) error {
	s.calls = append(s.calls, "delete")
	delete(s.accounts, name)
	return nil
}

func (s *fakeSys) EnrollTOTP(ctx context.Context, name string) error {
	s.calls = append(s.calls, "enroll")
	if s.onEnroll != nil {
		s.onEnroll()
	}
	if !s.enrollOK {
		return errors.New("exit status 1")
	}
	s.totp[name] = true
	return nil
}

func (s *fakeSys) RemoveTOTP(name string) error {
	s.calls = append(s.calls, "removetotp")
	delete(s.totp, name)
	return nil
}

// Source fixe : octets 0..16 en boucle, soit l'alphabet dans l'ordre.
func fixedRand() io.Reader {
	b := make([]byte, 4096)
	for i := range b {
		b[i] = byte(i % 17)
	}
	return bytes.NewReader(b)
}

var wantPass = (passphrase.Alphabet + passphrase.Alphabet)[:passphrase.Len]

func newFlow(t *testing.T, term *fakeTerm, sys *fakeSys) (*Firstboot, *audit.Memory) {
	t.Helper()
	aud := &audit.Memory{}
	return &Firstboot{
		Term: term, Sys: sys, Audit: aud, Rand: fixedRand(), TTY: "ttyu0", Product: "CloisonOS Flex",
		Marker: filepath.Join(t.TempDir(), "initialized"),
		Clock: Clock{Now: func() time.Time { return time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC) },
			Sync: func() (bool, bool) { return true, true }},
		RootFingerprint: func() (string, bool) {
			return strings.TrimSuffix(strings.Repeat("AB:", 32), ":"), true
		},
	}, aud
}

// Aucun secret ne doit atteindre le journal d'audit.
func checkAudit(t *testing.T, aud *audit.Memory) {
	t.Helper()
	for _, e := range aud.Snapshot() {
		if strings.Contains(e, wantPass) || strings.Contains(e, wantPass[:10]) {
			t.Errorf("secret dans le journal : %s", e)
		}
	}
}

func hasEvent(aud *audit.Memory, name string) bool {
	for _, e := range aud.Snapshot() {
		if strings.HasPrefix(e, "event="+name+" ") || e == "event="+name {
			return true
		}
	}
	return false
}

func TestFirstbootSuccess(t *testing.T) {
	term := &fakeTerm{lines: []string{wantPass, "", "", ""}}
	sys := newSys()
	f, aud := newFlow(t, term, sys)
	if err := f.Run(context.Background()); err != nil {
		t.Fatalf("parcours : %v\n%s", err, term.out.String())
	}
	if got := strings.Join(sys.calls, ","); got != "create,removetotp,enroll,unlock" {
		t.Errorf("appels : %s", got)
	}
	if sys.pass[DefaultAccount] != wantPass {
		t.Error("phrase de passe du compte différente de celle affichée")
	}
	if sys.locked[DefaultAccount] {
		t.Error("compte resté verrouillé")
	}
	m, reason := initstate.Read(f.Marker)
	if reason != "" || m.Account != DefaultAccount {
		t.Fatalf("marqueur %+v (%s)", m, reason)
	}
	out := term.out.String()
	grouped := string(passphrase.Grouped([]byte(wantPass)))
	if strings.Count(out, grouped) != 1 || !strings.Contains(out, "Phrase de passe : "+grouped) {
		t.Errorf("phrase affichée %d fois", strings.Count(out, grouped))
	}
	if strings.Contains(out, wantPass) {
		t.Error("phrase affichée d'un seul tenant (seulement en groupes)")
	}
	for _, want := range []string{"Étape 1/4", "Étape 2/4", "Étape 3/4", "Étape 4/4", "AZERTY", "pavé numérique",
		"horloge synchronisée", "AB:AB", "cloison-admin"} {
		if !strings.Contains(out, want) {
			t.Errorf("affichage sans %q", want)
		}
	}
	for _, e := range []string{"console.firstboot.started", "console.account.created", "console.totp.enrolled",
		"console.firstboot.completed", "console.api.opened"} {
		if !hasEvent(aud, e) {
			t.Errorf("événement %s absent : %v", e, aud.Snapshot())
		}
	}
	if term.secrets != 1 {
		t.Errorf("%d saisies sans écho", term.secrets)
	}
	checkAudit(t, aud)
	// Rejouer est refusé : l'appliance est initialisée.
	if err := f.Run(context.Background()); err == nil {
		t.Error("parcours rejoué sur une appliance initialisée")
	}
}

func TestFirstbootConfirmationFails(t *testing.T) {
	term := &fakeTerm{lines: []string{"mauvais", strings.ToUpper(wantPass), wantPass[:29]}}
	sys := newSys()
	f, aud := newFlow(t, term, sys)
	if err := f.Run(context.Background()); !errors.Is(err, ErrAborted) {
		t.Fatalf("erreur %v", err)
	}
	if len(sys.calls) != 0 {
		t.Errorf("appels malgré l'abandon : %v", sys.calls)
	}
	if !initstate.Absent(f.Marker) {
		t.Error("marqueur posé")
	}
	if !hasEvent(aud, "console.firstboot.aborted") {
		t.Error("abandon non journalisé")
	}
	if !strings.Contains(term.out.String(), "Verr. Maj") {
		t.Error("pas d'indication sur la casse")
	}
	checkAudit(t, aud)
}

// Saisie acceptée avec ou sans les espaces d'origine ; d'autres espaces sont
// refusés en le disant (helpers#16).
func TestFirstbootSpacesThenOK(t *testing.T) {
	grouped := string(passphrase.Grouped([]byte(wantPass)))
	for _, typed := range []string{grouped, wantPass} {
		term := &fakeTerm{lines: []string{strings.Replace(grouped, " ", "  ", 1), typed, "", "", ""}}
		sys := newSys()
		f, aud := newFlow(t, term, sys)
		if err := f.Run(context.Background()); err != nil {
			t.Fatalf("%q : %v", typed, err)
		}
		if !strings.Contains(term.out.String(), "espaces mal placés") || !strings.Contains(term.out.String(), "(1/3)") {
			t.Error("espaces mal placés non signalés")
		}
		if sys.pass[DefaultAccount] != wantPass {
			t.Error("phrase du compte : les 30 lettres attendues")
		}
		checkAudit(t, aud)
	}
}

// Chaque écran, entre deux effacements, tient en 80 × 24 (console série).
func TestScreensFit80x24(t *testing.T) {
	check := func(name string, term *fakeTerm) {
		t.Helper()
		term.Clear()
		for i, sc := range term.screens {
			lines := strings.Split(strings.TrimSuffix(sc, "\n"), "\n")
			if len(lines) > 24 {
				t.Errorf("%s, écran %d : %d lignes", name, i, len(lines))
			}
			for _, l := range lines {
				if n := len([]rune(l)); n > 80 {
					t.Errorf("%s, écran %d : %d colonnes : %q", name, i, n, l)
				}
			}
		}
	}
	term := &fakeTerm{lines: []string{"x", "y", wantPass, "", "", ""}}
	f, _ := newFlow(t, term, newSys())
	f.Welcome()
	if err := f.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	check("compte initial", term)
	term = &fakeTerm{lines: []string{"root", "alice", "x", wantPass, ""}}
	sys := newSys()
	sys.enrollOK = false
	a, _ := newAdmin(t, term, sys)
	_ = a.Run(context.Background())
	out := term.out.String()
	if !strings.Contains(out, "vérifiez que l'application gère SHA-256") || !strings.Contains(out, "Yubico Authenticator") {
		t.Error("rappel SHA-256 absent de l'échec")
	}
	check("compte d'administration, échec", term)
	term = &fakeTerm{lines: []string{"alice", wantPass, "", "", ""}}
	a, _ = newAdmin(t, term, newSys())
	if err := a.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	check("compte d'administration", term)
}

func TestFirstbootTOTPFailsRollsBack(t *testing.T) {
	term := &fakeTerm{lines: []string{wantPass, ""}}
	sys := newSys()
	sys.enrollOK = false
	f, aud := newFlow(t, term, sys)
	if err := f.Run(context.Background()); !errors.Is(err, ErrAborted) {
		t.Fatalf("erreur %v", err)
	}
	if got := strings.Join(sys.calls, ","); got != "create,removetotp,enroll,removetotp,delete" {
		t.Errorf("appels : %s", got)
	}
	if _, ok := sys.accounts[DefaultAccount]; ok {
		t.Error("compte resté après l'abandon")
	}
	// Écran effacé dès l'échec : ni QR code ni graine ne restent affichés.
	rest := term.out.String()[term.last:]
	if !strings.HasPrefix(rest, "Enrôlement TOTP non abouti") {
		t.Errorf("écran non effacé après l'échec de l'enrôlement :\n%s", rest)
	}
	if !initstate.Absent(f.Marker) {
		t.Error("marqueur posé")
	}
	for _, e := range []string{"console.totp.failed", "console.firstboot.aborted"} {
		if !hasEvent(aud, e) {
			t.Errorf("%s non journalisé", e)
		}
	}
	checkAudit(t, aud)
}

// Ctrl-C ou coupure pendant l'enrôlement : retrait complet.
func TestFirstbootCanceledDuringTOTP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	term := &fakeTerm{lines: []string{wantPass, "", "", ""}}
	sys := newSys()
	sys.onEnroll = cancel
	f, _ := newFlow(t, term, sys)
	if err := f.Run(ctx); !errors.Is(err, ErrAborted) {
		t.Fatalf("erreur %v", err)
	}
	if _, ok := sys.accounts[DefaultAccount]; ok || !initstate.Absent(f.Marker) {
		t.Error("état à moitié créé")
	}
}

func TestFirstbootCleansLeftover(t *testing.T) {
	term := &fakeTerm{lines: []string{wantPass, "", "", ""}}
	sys := newSys()
	sys.accounts[DefaultAccount] = &Account{Exists: true, Comment: AccountComment}
	sys.totp[DefaultAccount] = true
	f, aud := newFlow(t, term, sys)
	if err := f.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(sys.calls, ","); !strings.HasPrefix(got, "removetotp,delete,create") {
		t.Errorf("appels : %s", got)
	}
	if !hasEvent(aud, "console.firstboot.cleanup") {
		t.Error("nettoyage non journalisé")
	}
}

func TestFirstbootRefusesForeignAccount(t *testing.T) {
	term := &fakeTerm{lines: []string{wantPass}}
	sys := newSys()
	sys.accounts[DefaultAccount] = &Account{Exists: true, Comment: "quelqu'un d'autre"}
	f, _ := newFlow(t, term, sys)
	if err := f.Run(context.Background()); err == nil || errors.Is(err, ErrAborted) {
		t.Fatalf("erreur %v", err)
	}
	if len(sys.calls) != 0 {
		t.Errorf("compte étranger touché : %v", sys.calls)
	}
}

func TestFirstbootRefusesPrivilegedGroup(t *testing.T) {
	for _, g := range Forbidden {
		term := &fakeTerm{lines: []string{wantPass, "", "", ""}}
		sys := newSys()
		sys.groups = []string{g}
		f, _ := newFlow(t, term, sys)
		if err := f.Run(context.Background()); err == nil {
			t.Fatalf("compte membre de %s accepté", g)
		}
		if _, ok := sys.accounts[DefaultAccount]; ok || !initstate.Absent(f.Marker) {
			t.Errorf("%s : compte resté ou marqueur posé", g)
		}
	}
}

func TestFirstbootMarkerPresent(t *testing.T) {
	sys := newSys()
	f, _ := newFlow(t, &fakeTerm{}, sys)
	// Un marqueur douteux (illisible ici : répertoire) n'est pas « absent ».
	if err := os.Mkdir(f.Marker, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := f.Run(context.Background()); err == nil {
		t.Error("parcours lancé malgré un marqueur présent")
	}
	if len(sys.calls) != 0 {
		t.Errorf("appels : %v", sys.calls)
	}
}

func TestWelcome(t *testing.T) {
	term := &fakeTerm{}
	f, _ := newFlow(t, term, newSys())
	f.Welcome()
	out := term.out.String()
	for _, want := range []string{"NON INITIALISÉE", "API reste fermée", "Entrée pour commencer", "2026-12-27 10:00:00"} {
		if !strings.Contains(out, want) {
			t.Errorf("accueil sans %q", want)
		}
	}
	for i, l := range strings.Split(out, "\n") {
		if n := len([]rune(l)); n > 80 {
			t.Errorf("ligne %d de %d colonnes", i, n)
		}
	}
}

func TestMenu(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "initialized")
	if err := initstate.Write(marker, initstate.Marker{Version: 1, Account: "cloisonos", InitializedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	term := &fakeTerm{lines: []string{"x", "1", "Q"}}
	aud := &audit.Memory{}
	m := &Menu{Term: term, Audit: aud, User: "cloisonos", TTY: "ttyu0", Product: "CloisonOS Flex",
		Status: StatusInfo{Version: "dev", Flavor: "Flex", Hostname: func() string { return "cloisonos" },
			Marker: marker, APISocket: func() bool { return true }}}
	m.Run(context.Background())
	out := term.out.String()
	for _, want := range []string{"Choix inconnu", "compte initial cloisonos", "socket présent", "Quitter"} {
		if !strings.Contains(out, want) {
			t.Errorf("menu sans %q", want)
		}
	}
	ev := aud.Snapshot()
	if len(ev) == 0 || !strings.Contains(ev[0], "event=console.session.opened level=alert") {
		t.Errorf("session non alertée : %v", ev)
	}
	if !strings.Contains(strings.Join(ev, "\n"), "event=console.menu user=cloisonos entry=status") {
		t.Errorf("entrée du menu mal journalisée : %v", ev)
	}
	if !hasEvent(aud, "console.session.closed") {
		t.Error("fin de session non journalisée")
	}
}

// Toutes les lignes affichées par le parcours tiennent en 80 colonnes.
func TestFirstbootFits80Columns(t *testing.T) {
	term := &fakeTerm{lines: []string{"x", wantPass, "", "", ""}}
	f, _ := newFlow(t, term, newSys())
	if err := f.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	for i, l := range strings.Split(term.out.String(), "\n") {
		if n := len([]rune(l)); n > 80 {
			t.Errorf("ligne %d de %d colonnes : %s", i, n, l)
		}
	}
}

// L'écran qui précède le QR code tient en 80 × 24, annonce le changement de rendu
// et ne suppose plus un terminal à fond sombre (couleurs imposées par cloison-totp).
func TestFirstbootTOTPScreen(t *testing.T) {
	term := &fakeTerm{lines: []string{"", wantPass, "", "", ""}}
	f, _ := newFlow(t, term, newSys())
	if err := f.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	var screen string
	for _, sc := range term.screens {
		if strings.Contains(sc, "Étape 2/4") {
			screen = sc
		}
	}
	if screen == "" {
		t.Fatalf("écran de l'étape 2 absent :\n%s", term.out.String())
	}
	if n := strings.Count(screen, "\n") + 1; n > 24 {
		t.Errorf("écran de l'étape 2 sur %d lignes :\n%s", n, screen)
	}
	for _, want := range []string{"blanc sur noir", "« r » puis Entrée", "sans UTF-8", "base32",
		"Entrée pour afficher le QR code."} {
		if !strings.Contains(screen, want) {
			t.Errorf("écran de l'étape 2 sans %q", want)
		}
	}
	if strings.Contains(screen, "fond sombre") {
		t.Error("écran de l'étape 2 : terminal à fond sombre encore demandé")
	}
}

// Nom d'hôte de 31 caractères (la limite, nom court sans domaine) : l'écran d'état
// tient en 80 colonnes. Le QR code du même pire cas (cloisonos@ + 31 caractères) est
// vérifié par test_qr.c du dépôt helpers : 45 × 23 sur 80 × 24.
func TestMenuLongHostnameFits80Columns(t *testing.T) {
	const host = "pare-feu-siege-region-nord-0001"
	if len(host) != 31 {
		t.Fatalf("nom d'hôte de %d caractères", len(host))
	}
	term := &fakeTerm{lines: []string{"1", "q"}}
	m := &Menu{Term: term, Audit: &audit.Memory{}, User: DefaultAccount, TTY: "ttyu0", Product: "CloisonOS Flex",
		Status: StatusInfo{Version: "dev", Flavor: "Flex", Hostname: func() string { return host },
			Marker: filepath.Join(t.TempDir(), "absent"), APISocket: func() bool { return false }}}
	m.Run(context.Background())
	out := term.out.String()
	if !strings.Contains(out, "nom d'hôte "+host) {
		t.Errorf("nom d'hôte absent de l'état :\n%s", out)
	}
	for i, l := range strings.Split(out, "\n") {
		if n := len([]rune(l)); n > 80 {
			t.Errorf("ligne %d de %d colonnes : %s", i, n, l)
		}
	}
}
