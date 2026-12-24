// SPDX-License-Identifier: BSD-2-Clause

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/api"
	"github.com/Cloison-OS/cloisonos/internal/apiclient"
	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/authd"
	"github.com/Cloison-OS/cloisonos/internal/ratelimit"
	"github.com/Cloison-OS/cloisonos/internal/session"
	"github.com/Cloison-OS/cloisonos/internal/status"
	"github.com/Cloison-OS/cloisonos/internal/tlscert"
)

const (
	goodPass = "phrase-de-passe-de-test"
	goodCode = "123456"
	recovery = "bcde fghj knpr stuv"
)

// Faux cloison-authd : accepte alice avec goodPass et goodCode ou recovery.
type fakeAuth struct{ calls atomic.Int32 }

func (f *fakeAuth) Check(_ context.Context, user, pass, code, _ string) authd.Result {
	f.calls.Add(1)
	switch {
	case user == "alice" && pass == goodPass && code == goodCode:
		return authd.Result{Outcome: authd.Accepted}
	case user == "alice" && pass == goodPass && code == recovery:
		return authd.Result{Outcome: authd.Accepted, Recovery: true, RecoveryLeft: 4}
	}
	return authd.Result{Outcome: authd.Refused}
}

// syncBuffer : sorties écrites par la CLI et lues par le test pendant qu'elle tourne.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// bench : la vraie API (routes, sessions, limitation, audit) derrière son profil
// TLS et un certificat provisoire, avec un faux cloison-authd.
type bench struct {
	addr, pin string
	auth      *fakeAuth
	store     *session.Store
	audit     *audit.Memory
	now       func() time.Time // horloge du poste (nil : time.Now)
}

func newBench(t *testing.T, ttl time.Duration) *bench {
	t.Helper()
	dir := t.TempDir()
	cert, fp, _, err := tlscert.LoadOrCreate(filepath.Join(dir, "api.crt"), filepath.Join(dir, "api.key"), []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	store, err := session.New(ttl)
	if err != nil {
		t.Fatal(err)
	}
	b := &bench{pin: fp, auth: &fakeAuth{}, store: store, audit: &audit.Memory{}}
	srv := &api.Server{
		Auth: b.auth, Sessions: store,
		PerOrigin: ratelimit.New(3, 5*time.Minute), PerUser: ratelimit.New(10, 5*time.Minute),
		Status: &status.Source{OSRelease: filepath.Join(dir, "os-release"), DNSProbe: "fdn.fr",
			ProbeFunc: func(context.Context, string, string) status.DNSResult {
				return status.DNSResult{State: "validated", Probe: "fdn.fr"}
			},
			SyncFunc: func() (bool, bool) { return true, true }},
		Audit: b.audit,
	}
	if err := os.WriteFile(filepath.Join(dir, "os-release"),
		[]byte("NAME=CloisonOS\nVERSION_ID=0.0.1\nVARIANT=Flex\nFREEBSD_VERSION=15.2-RELEASE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = hs.Serve(ln) }()
	t.Cleanup(func() { _ = hs.Close() })
	b.addr = ln.Addr().String()
	return b
}

type result struct {
	code        int
	out, errOut string
}

// run lance la CLI comme depuis un tube (-stdin), avec les lignes données en entrée.
func (b *bench) run(input string, args ...string) result {
	var out, errOut syncBuffer
	code := Run(Env{Args: append([]string{"-api", b.addr, "-fingerprint", b.pin, "-stdin"}, args...),
		Stdin: strings.NewReader(input), Stdout: &out, Stderr: &errOut, Version: "test"})
	return result{code, out.String(), errOut.String()}
}

func (b *bench) audited(t *testing.T, want ...string) {
	t.Helper()
	log := strings.Join(b.audit.Snapshot(), "\n")
	for _, w := range want {
		if !strings.Contains(log, w) {
			t.Errorf("audit sans %q :\n%s", w, log)
		}
	}
	for _, secret := range []string{goodPass, goodCode, recovery} {
		if strings.Contains(log, secret) {
			t.Errorf("secret dans l'audit")
		}
	}
}

func TestLoginSession(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	r := b.run(goodPass+"\n"+goodCode+"\nwhoami\nstatus\n\ninconnue\nlogout\n", "-user", "alice", "login")
	if r.code != ExitOK {
		t.Fatalf("code %d\n%s", r.code, r.errOut)
	}
	for _, want := range []string{"Compte         : alice", "Second facteur : TOTP", "Expiration     : ",
		"Produit : CloisonOS 0.0.1 (Flex)", "FreeBSD : 15.2-RELEASE", ", synchronisée",
		"DNS     : réponse validée par DNSSEC (sonde : fdn.fr)"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("sortie sans %q :\n%s", want, r.out)
		}
	}
	for _, want := range []string{"Phrase de passe : ", "Code TOTP ou code de secours : ",
		"Session ouverte pour alice jusqu'à ", "(15 min). Second facteur : TOTP.", "Commande inconnue.", "Session fermée."} {
		if !strings.Contains(r.errOut, want) {
			t.Errorf("messages sans %q :\n%s", want, r.errOut)
		}
	}
	if strings.Contains(r.errOut, "Compte : ") {
		t.Error("compte demandé malgré -user")
	}
	if b.store.Len() != 0 {
		t.Fatal("session encore ouverte côté serveur après logout")
	}
	if all := r.out + r.errOut; strings.Contains(all, goodPass) || strings.Contains(all, goodCode) {
		t.Fatal("secret affiché")
	}
	b.audited(t, "event=session.opened user=alice", "factor=totp", "event=session.closed user=alice")
}

func TestOneShotJSON(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	// Compte saisi à l'invite ; code de secours comme second facteur.
	r := b.run("alice\n"+goodPass+"\n"+recovery+"\n", "-json", "whoami")
	if r.code != ExitOK {
		t.Fatalf("code %d\n%s", r.code, r.errOut)
	}
	var w map[string]any
	if err := json.Unmarshal([]byte(r.out), &w); err != nil {
		t.Fatalf("sortie non JSON : %v\n%s", err, r.out)
	}
	if w["user"] != "alice" || w["second_factor"] != "recovery" || w["recovery_codes_left"] != float64(4) {
		t.Fatalf("%v", w)
	}
	if _, ok := w["token"]; ok {
		t.Fatal("jeton dans la sortie")
	}
	if !strings.Contains(r.errOut, "Compte : ") || !strings.Contains(r.errOut, "Code de secours consommé : il en reste 4.") {
		t.Errorf("messages :\n%s", r.errOut)
	}
	// La commande seule ferme sa session.
	if b.store.Len() != 0 {
		t.Fatal("session encore ouverte après une commande seule")
	}
	b.audited(t, "event=session.opened user=alice", "factor=recovery", "event=session.closed user=alice")

	r = b.run(goodPass+"\n"+goodCode+"\n", "-user", "alice", "-json", "status")
	var s map[string]any
	if r.code != ExitOK || json.Unmarshal([]byte(r.out), &s) != nil || s["time_sync"] != "synchronized" {
		t.Fatalf("code %d\n%s\n%s", r.code, r.out, r.errOut)
	}
	if b.store.Len() != 0 {
		t.Fatal("session encore ouverte après status")
	}
}

func TestRefusedThenLimited(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	for _, in := range []string{"fausse\n" + goodCode + "\n", goodPass + "\n000000\n", goodPass + "\n" + goodCode + "\n"} {
		user := "alice"
		if strings.HasPrefix(in, goodPass+"\n"+goodCode) {
			user = "inconnu"
		}
		r := b.run(in, "-user", user, "status")
		if r.code != ExitFailure || !strings.Contains(r.errOut, "cloison : Identifiants refusés.") || r.out != "" {
			t.Fatalf("code %d\n%s", r.code, r.errOut)
		}
	}
	// Quatrième essai de la même origine : limitation, sans interroger cloison-authd.
	calls := b.auth.calls.Load()
	r := b.run(goodPass+"\n"+goodCode+"\n", "-user", "alice", "login")
	if r.code != ExitFailure || !strings.Contains(r.errOut, "Trop d'essais.") || !strings.Contains(r.errOut, "Nouvel essai possible dans ") {
		t.Fatalf("code %d\n%s", r.code, r.errOut)
	}
	if b.auth.calls.Load() != calls || b.store.Len() != 0 {
		t.Fatal("essai transmis malgré la limitation")
	}
	b.audited(t, "event=session.refused user=alice", "event=session.refused user=inconnu", "event=session.limited user=alice")
}

func TestPinMismatch(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	fp, _ := apiclient.ParseFingerprint(b.pin)
	good := b.pin
	fp[5] ^= 0x40
	b.pin = apiclient.FormatFingerprint(fp)
	r := b.run(goodPass+"\n"+goodCode+"\n", "-user", "alice", "login")
	if r.code != ExitFailure || !strings.Contains(r.errOut, "empreinte du certificat de l'API inattendue") ||
		!strings.Contains(r.errOut, "Reçue : "+good) {
		t.Fatalf("code %d\n%s", r.code, r.errOut)
	}
	if b.auth.calls.Load() != 0 {
		t.Fatal("identifiants envoyés à un serveur dont l'empreinte diffère")
	}
}

func TestUsage(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	run := func(noEcho func() (func(), error), args ...string) result {
		var out, errOut syncBuffer
		code := Run(Env{Args: args, Stdin: strings.NewReader(goodPass + "\n" + goodCode + "\n"),
			Stdout: &out, Stderr: &errOut, Version: "test", NoEcho: noEcho})
		return result{code, out.String(), errOut.String()}
	}
	tty := func() (func(), error) { return func() {}, nil }
	for name, c := range map[string]struct {
		args []string
		want string
		code int
	}{
		"sans commande":     {nil, "Usage : cloison", ExitUsage},
		"commande inconnue": {[]string{"configure"}, "commande inconnue", ExitUsage},
		"sans empreinte":    {[]string{"-api", b.addr, "login"}, "-api et -fingerprint sont obligatoires", ExitUsage},
		"sans adresse":      {[]string{"-fingerprint", b.pin, "login"}, "-api et -fingerprint sont obligatoires", ExitUsage},
		"empreinte tronquée": {[]string{"-api", b.addr, "-fingerprint", b.pin[:20], "login"},
			"empreinte invalide", ExitUsage},
		"adresse invalide": {[]string{"-api", "https://" + b.addr, "-fingerprint", b.pin, "login"}, "adresse de l'API invalide", ExitUsage},
		"option inconnue":  {[]string{"-token", "x", "login"}, "flag provided but not defined", ExitUsage},
		"logout seul":      {[]string{"logout"}, "Aucune session à fermer", ExitOK},
	} {
		r := run(tty, c.args...)
		if r.code != c.code || !strings.Contains(r.errOut, c.want) {
			t.Errorf("%s : code %d\n%s", name, r.code, r.errOut)
		}
	}
	if r := run(tty, "version"); r.code != ExitOK || r.out != "cloison test\n" {
		t.Errorf("version : %d %q", r.code, r.out)
	}
	// Entrée hors terminal sans -stdin : refus avant toute connexion.
	r := run(nil, "-api", b.addr, "-fingerprint", b.pin, "-user", "alice", "login")
	if r.code != ExitUsage || !strings.Contains(r.errOut, "n'est pas un terminal") || b.auth.calls.Load() != 0 {
		t.Errorf("hors terminal : code %d\n%s", r.code, r.errOut)
	}
}

// Sur un terminal, l'écho est coupé pour la phrase de passe et le code, et pour
// eux seuls ; il est rétabli après chaque saisie.
func TestNoEchoForSecrets(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	var errOut syncBuffer
	var off, events []string
	echo := true
	env := Env{Args: []string{"-api", b.addr, "-fingerprint", b.pin, "whoami"},
		Stdin: strings.NewReader("alice\n" + goodPass + "\n" + goodCode + "\n"), Stdout: io.Discard, Stderr: &errOut,
		NoEcho: func() (func(), error) {
			echo = false
			off = append(off, errOut.String())
			events = append(events, "coupé")
			return func() { echo = true; events = append(events, "rétabli") }, nil
		}}
	if code := Run(env); code != ExitOK {
		t.Fatalf("code %d\n%s", code, errOut.String())
	}
	if len(off) != 2 || !strings.HasSuffix(off[0], "Compte : Phrase de passe : ") ||
		!strings.HasSuffix(off[1], "\nCode TOTP ou code de secours : ") {
		t.Fatalf("écho coupé après : %q", off)
	}
	if strings.Join(events, ",") != "coupé,rétabli,coupé,rétabli" || !echo {
		t.Fatalf("écho : %v", events)
	}
}

// start lance « cloison login » avec une entrée qui reste ouverte, et attend
// l'ouverture de la session.
func (b *bench) start(t *testing.T, signals <-chan os.Signal) (*io.PipeWriter, *syncBuffer, <-chan int) {
	t.Helper()
	pr, pw := io.Pipe()
	t.Cleanup(func() { pw.Close() })
	errOut := &syncBuffer{}
	done := make(chan int, 1)
	go func() {
		done <- Run(Env{Args: []string{"-api", b.addr, "-fingerprint", b.pin, "-stdin", "-user", "alice", "login"},
			Stdin: pr, Stdout: io.Discard, Stderr: errOut, Signals: signals, Now: b.now})
	}()
	go func() { _, _ = io.WriteString(pw, goodPass+"\n"+goodCode+"\n") }()
	for i := 0; b.store.Len() == 0; i++ {
		if i > 500 {
			t.Fatalf("session jamais ouverte\n%s", errOut.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	return pw, errOut, done
}

func wait(t *testing.T, done <-chan int) int {
	t.Helper()
	select {
	case code := <-done:
		return code
	case <-time.After(10 * time.Second):
		t.Fatal("la CLI ne rend pas la main")
		return -1
	}
}

func TestSignalClosesSession(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	sig := make(chan os.Signal, 1)
	_, errOut, done := b.start(t, sig)
	sig <- os.Interrupt
	if code := wait(t, done); code != ExitInterrupt || !strings.Contains(errOut.String(), "Session fermée.") {
		t.Fatalf("code %d\n%s", code, errOut.String())
	}
	if b.store.Len() != 0 {
		t.Fatal("session encore ouverte après interruption")
	}
	b.audited(t, "event=session.closed user=alice")
}

func TestEndOfInputClosesSession(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	pw, errOut, done := b.start(t, nil)
	pw.Close()
	if code := wait(t, done); code != ExitOK || !strings.Contains(errOut.String(), "Session fermée.") {
		t.Fatalf("code %d\n%s", code, errOut.String())
	}
	if b.store.Len() != 0 {
		t.Fatal("session encore ouverte après la fin de l'entrée")
	}
}

func TestExpiryEndsSession(t *testing.T) {
	b := newBench(t, 400*time.Millisecond)
	_, errOut, done := b.start(t, nil)
	if code := wait(t, done); code != ExitFailure || !strings.Contains(errOut.String(), "Session expirée.") {
		t.Fatalf("code %d\n%s", code, errOut.String())
	}
}

// Jeton refusé en cours de session (expirée côté serveur, horloge du poste en
// retard) : la CLI l'apprend à la requête suivante et rend la main.
func TestRefusedTokenEndsSession(t *testing.T) {
	b := newBench(t, 300*time.Millisecond)
	b.now = func() time.Time { return time.Now().Add(-time.Hour) }
	pw, errOut, done := b.start(t, nil)
	time.Sleep(400 * time.Millisecond)
	_, _ = io.WriteString(pw, "whoami\n")
	if code := wait(t, done); code != ExitFailure || !strings.Contains(errOut.String(), "session expirée ou fermée.") {
		t.Fatalf("code %d\n%s", code, errOut.String())
	}
}

func TestUnreachable(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.addr = "127.0.0.1:1"
	r := b.run(goodPass+"\n"+goodCode+"\n", "-user", "alice", "-timeout", "5s", "status")
	if r.code != ExitFailure || !strings.Contains(r.errOut, "cloison : API injoignable : ") || strings.Contains(r.errOut, "/v0/") {
		t.Fatalf("code %d\n%s", r.code, r.errOut)
	}
}

func TestClean(t *testing.T) {
	if got := clean("a\x1b[31mb\r\nc\u009b"); got != "a?[31mb??c?" {
		t.Fatalf("%q", got)
	}
	if got := sha256.Sum256(nil); apiclient.FormatFingerprint(got)[:5] != "E3:B0" {
		t.Fatal("forme de l'empreinte")
	}
}
