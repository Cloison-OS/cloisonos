// SPDX-License-Identifier: BSD-2-Clause

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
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
	"github.com/Cloison-OS/cloisonos/internal/netapply"
	"github.com/Cloison-OS/cloisonos/internal/pki"
	"github.com/Cloison-OS/cloisonos/internal/ratelimit"
	"github.com/Cloison-OS/cloisonos/internal/seal"
	"github.com/Cloison-OS/cloisonos/internal/session"
	"github.com/Cloison-OS/cloisonos/internal/status"
	"github.com/Cloison-OS/cloisonos/internal/tokenstore"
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
// TLS et un certificat de la mini-PKI (chaîne servie jusqu'à la racine, comme
// cloison-apid), avec un faux cloison-authd.
type bench struct {
	network   *netapply.Manager
	pf        fakePF
	addr, pin string       // pin : empreinte de la racine, forme de la console
	ca        string       // fichier de la racine (-ca au lieu de -fingerprint si non vide)
	server    string       // -server-name
	rootFile  string       // racine écrite par le banc, comme <data>/root.crt
	stop      func()       // arrête l'API
	noPin     bool         // ni -fingerprint ni -ca : racine enregistrée seule
	conns     atomic.Int32 // connexions TCP reçues par l'API
	auth      *fakeAuth
	store     *session.Store
	audit     *audit.Memory
	now       func() time.Time // horloge du poste (nil : time.Now)
	dir       string           // répertoire des sessions du poste
	enclaves  string           // fichier d'état des Enclaves de l'API, absent au départ
	profile   string           // profil créé au premier login (nom du certificat)
	tty       bool             // l'entrée est un terminal
	bare      bool             // ni adresse ni ancre passées : profil seul
	vars      map[string]string
}

func newBench(t *testing.T, ttl time.Duration) *bench {
	t.Helper()
	dir := t.TempDir()
	f, err := seal.NewOperatorFactor([]byte("banc"), seal.Argon2Params{Time: 2, Memory: 19 * 1024, Threads: 1})
	if err != nil {
		t.Fatal(err)
	}
	sd, err := seal.OpenDir(filepath.Join(dir, "seal"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sd.Close() })
	sealed, err := seal.Create(sd, "essai", f)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sealed.Close)
	ca, err := pki.Init(sealed, []string{"127.0.0.1", "localhost"}, pki.Options{})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.GenerateServer([]string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	cert.Certificate = append(cert.Certificate, ca.Root().Raw)
	if err := os.WriteFile(filepath.Join(dir, "root.crt"), ca.RootPEM(), 0o644); err != nil {
		t.Fatal(err)
	}
	fp := ca.RootFingerprint()
	store, err := session.New(ttl)
	if err != nil {
		t.Fatal(err)
	}
	b := &bench{pin: fp, rootFile: filepath.Join(dir, "root.crt"), auth: &fakeAuth{}, store: store, audit: &audit.Memory{},
		enclaves: filepath.Join(dir, "enclaves.json"),
		dir:      filepath.Join(t.TempDir(), "cloison"), profile: "localhost", tty: true}
	srv := &api.Server{
		Auth: b.auth, Sessions: store,
		PerOrigin: ratelimit.New(3, 5*time.Minute), PerUser: ratelimit.New(10, 5*time.Minute),
		Status: &status.Source{OSRelease: filepath.Join(dir, "os-release"), DNSProbe: "fdn.fr",
			ProbeFunc: func(context.Context, string, string) status.DNSResult {
				return status.DNSResult{State: "validated", Probe: "fdn.fr"}
			},
			SyncFunc: func() (bool, bool) { return true, true },
			HostFunc: func() (string, error) { return "gw1.exemple.internal", nil }},
		Audit: b.audit, EnclavesFile: b.enclaves,
		Network: &netapply.Manager{Path: filepath.Join(dir, "network.json"), Published: filepath.Join(dir, "published.json"), PF: &b.pf, Audit: b.audit},
	}
	b.network = srv.Network
	go srv.Network.Run(t.Context())
	if err := os.WriteFile(filepath.Join(dir, "os-release"),
		[]byte("NAME=CloisonOS\nVERSION_ID=0.0.1\nVARIANT=Flex\nFREEBSD_VERSION=15.2-RELEASE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	// Au premier contact, la CLI ouvre d'abord une poignée de main qu'elle refuse
	// (racine tirée de la chaîne) : le journal du serveur en est muet ici.
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0),
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateNew {
				b.conns.Add(1)
			}
		}}
	go func() { _ = hs.Serve(ln) }()
	b.stop = func() { _ = hs.Close() }
	t.Cleanup(b.stop)
	b.addr = ln.Addr().String()
	return b
}

type result struct {
	code        int
	out, errOut string
}

// env prépare un lancement de la CLI ; b.tty simule un terminal en entrée.
func (b *bench) env(stdin io.Reader, out, errOut io.Writer, args ...string) Env {
	e := Env{Args: append(b.trust(), args...),
		Stdin: stdin, Stdout: out, Stderr: errOut, Version: "test", Now: b.now, TokenDir: b.dir,
		Getenv: func(k string) string { return b.vars[k] }}
	if b.tty {
		e.NoEcho = func() (func(), error) { return func() {}, nil }
	}
	return e
}

// trust : adresse et ancre de confiance passées à la CLI.
func (b *bench) trust() []string {
	if b.bare {
		return nil
	}
	args := []string{"-api", b.addr}
	switch {
	case b.ca != "":
		args = append(args, "-ca", b.ca)
	case !b.noPin:
		args = append(args, "-fingerprint", b.pin)
	}
	if b.server != "" {
		args = append(args, "-server-name", b.server)
	}
	return args
}

// run lance la CLI avec les lignes données en entrée.
func (b *bench) run(input string, args ...string) result {
	var out, errOut syncBuffer
	code := Run(b.env(strings.NewReader(input), &out, &errOut, args...))
	return result{code, out.String(), errOut.String()}
}

func (b *bench) login(t *testing.T) {
	t.Helper()
	if r := b.run(goodPass+"\n"+goodCode+"\n", "-user", "alice", "login"); r.code != ExitOK {
		t.Fatalf("login : code %d\n%s", r.code, r.errOut)
	}
}

// file renvoie le fichier de session du poste pour l'appliance du banc, dans le
// répertoire de son profil.
func (b *bench) file(t *testing.T) string {
	t.Helper()
	fp, err := apiclient.ParseFingerprint(b.pin)
	if err != nil {
		t.Fatal(err)
	}
	c, err := apiclient.New(b.addr, apiclient.Trust{Pin: &fp, Server: b.server}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return tokenstore.Store{Dir: b.dir}.Profile(b.profile).Path(sessionKey(c))
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return !errors.Is(err, os.ErrNotExist)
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

// Parcours nominal : login écrit le jeton, whoami et status le réutilisent sans
// rien redemander, logout le révoque et supprime le fichier.
func TestLoginReuseLogout(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	r := b.run(goodPass+"\n"+goodCode+"\n", "-user", "alice", "login")
	if r.code != ExitOK || r.out != "" {
		t.Fatalf("code %d\n%s", r.code, r.errOut)
	}
	for _, want := range []string{"Phrase de passe : ", "Code TOTP ou code de secours : ",
		"Session ouverte pour alice jusqu'à ", "(15 min). Second facteur : TOTP."} {
		if !strings.Contains(r.errOut, want) {
			t.Errorf("messages sans %q :\n%s", want, r.errOut)
		}
	}
	if strings.Contains(r.errOut, "Compte : ") {
		t.Error("compte demandé malgré -user")
	}
	// Fichier en 0600 dans un répertoire en 0700 ; ni phrase de passe ni code dedans.
	fi, err := os.Stat(b.file(t))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("fichier de session : %v %v", fi, err)
	}
	if di, _ := os.Stat(b.dir); di.Mode().Perm() != 0o700 {
		t.Fatalf("répertoire en %v", di.Mode().Perm())
	}
	raw, _ := os.ReadFile(b.file(t))
	var kept map[string]any
	if json.Unmarshal(raw, &kept) != nil || len(kept) != 2 || kept["token"] == nil || kept["expires_at"] == nil {
		t.Fatalf("contenu du fichier : %d champs", len(kept))
	}
	for _, secret := range []string{goodPass, goodCode, "alice"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("identifiant écrit dans le fichier de session")
		}
	}
	token, _ := kept["token"].(string)

	// Sans terminal : la session gardée suffit, rien n'est demandé.
	b.tty = false
	calls := b.auth.calls.Load()
	r = b.run("", "whoami")
	if r.code != ExitOK || r.errOut != "" {
		t.Fatalf("whoami : code %d\n%s", r.code, r.errOut)
	}
	for _, want := range []string{"Compte         : alice", "Second facteur : TOTP", "Expiration     : "} {
		if !strings.Contains(r.out, want) {
			t.Errorf("whoami sans %q :\n%s", want, r.out)
		}
	}
	r = b.run("", "status")
	if r.code != ExitOK || r.errOut != "" {
		t.Fatalf("status : code %d\n%s", r.code, r.errOut)
	}
	for _, want := range []string{"État    : sain (DNS : sain, heure : sain)", "Nom     : gw1\n", "Machine : ", "UUID VM : ",
		"Produit : CloisonOS 0.0.1 (Flex)", "FreeBSD : 15.2-RELEASE", ", synchronisée",
		"DNS     : réponse validée par DNSSEC (sonde : fdn.fr)"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("status sans %q :\n%s", want, r.out)
		}
	}
	r = b.run("", "-json", "status")
	var st map[string]any
	if r.code != ExitOK || json.Unmarshal([]byte(r.out), &st) != nil || st["time_sync"] != "synchronized" {
		t.Fatalf("status -json : code %d\n%s", r.code, r.out)
	}
	if b.auth.calls.Load() != calls || b.store.Len() != 1 {
		t.Fatal("nouvelle connexion alors qu'une session était gardée")
	}

	// logout : jeton révoqué côté API, fichier supprimé.
	r = b.run("", "logout")
	if r.code != ExitOK || !strings.Contains(r.errOut, "Session fermée.") {
		t.Fatalf("logout : code %d\n%s", r.code, r.errOut)
	}
	if exists(b.file(t)) {
		t.Fatal("fichier de session encore présent après logout")
	}
	if _, ok := b.store.Get(token); ok || b.store.Len() != 0 {
		t.Fatal("jeton encore valide côté API après logout")
	}
	b.audited(t, "event=session.opened user=alice", "factor=totp", "event=session.closed user=alice")

	// Plus de session : sans terminal, rien n'est tenté.
	r = b.run("", "whoami")
	if r.code != ExitFailure || !strings.Contains(r.errOut, "aucune session ouverte") || r.out != "" {
		t.Fatalf("whoami sans session : code %d\n%s", r.code, r.errOut)
	}
	if r = b.run("", "logout"); r.code != ExitOK || !strings.Contains(r.errOut, "Aucune session ouverte.") {
		t.Fatalf("second logout : code %d\n%s", r.code, r.errOut)
	}
}

// -public : état minimal, sans session, sans identifiants demandés, sans rien
// garder ; refusé pour une autre commande.
func TestPublicStatus(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.tty = false
	r := b.run("", "-public", "status")
	if r.code != ExitOK || r.out != "État    : sain (DNS : sain, heure : sain)\nNom     : gw1\n" {
		t.Fatalf("code %d\n%s\n%s", r.code, r.out, r.errOut)
	}
	r = b.run("", "-public", "-json", "status")
	if r.code != ExitOK || strings.TrimSpace(r.out) != `{"status":"healthy","name":"gw1","components":{"dns":"healthy","ntp":"healthy"}}` {
		t.Fatalf("code %d\n%s", r.code, r.out)
	}
	if b.auth.calls.Load() != 0 || b.store.Len() != 0 {
		t.Fatal("connexion pour un état public")
	}
	if r = b.run("", "-public", "whoami"); r.code != ExitUsage {
		t.Fatalf("-public whoami : code %d", r.code)
	}
}

// Sans session, whoami et status demandent les identifiants, puis gardent le jeton.
func TestReadAsksWhenNoSession(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	r := b.run("alice\n"+goodPass+"\n"+recovery+"\n", "-json", "whoami")
	var w map[string]any
	if r.code != ExitOK || json.Unmarshal([]byte(r.out), &w) != nil {
		t.Fatalf("code %d\n%s\n%s", r.code, r.out, r.errOut)
	}
	if w["user"] != "alice" || w["second_factor"] != "recovery" || w["recovery_codes_left"] != float64(4) || w["token"] != nil {
		t.Fatalf("%v", w)
	}
	if !strings.Contains(r.errOut, "Compte : ") || !strings.Contains(r.errOut, "Code de secours consommé : il en reste 4.") {
		t.Errorf("messages :\n%s", r.errOut)
	}
	if !exists(b.file(t)) {
		t.Fatal("jeton non gardé")
	}
	if r = b.run("", "status"); r.code != ExitOK || r.errOut != "" || b.store.Len() != 1 {
		t.Fatalf("status : code %d\n%s", r.code, r.errOut)
	}
}

// Fichier expiré : supprimé, et les identifiants sont redemandés.
func TestExpiredFile(t *testing.T) {
	b := newBench(t, 2*time.Second)
	b.login(t)
	time.Sleep(2100 * time.Millisecond)
	calls := b.auth.calls.Load()
	r := b.run(goodPass+"\n"+goodCode+"\n", "-user", "alice", "whoami")
	if r.code != ExitOK || !strings.Contains(r.errOut, "Phrase de passe : ") || b.auth.calls.Load() != calls+1 {
		t.Fatalf("code %d\n%s", r.code, r.errOut)
	}
	time.Sleep(2100 * time.Millisecond)
	b.tty = false
	if r = b.run("", "status"); r.code != ExitFailure || !strings.Contains(r.errOut, "aucune session ouverte") {
		t.Fatalf("code %d\n%s", r.code, r.errOut)
	}
	if exists(b.file(t)) {
		t.Fatal("fichier expiré non supprimé")
	}
	if r = b.run("", "logout"); r.code != ExitOK || !strings.Contains(r.errOut, "Aucune session ouverte.") {
		t.Fatalf("logout : code %d\n%s", r.code, r.errOut)
	}
}

// Jeton refusé par l'API alors que le fichier le croit valide (horloge du poste
// en retard, API redémarrée) : fichier supprimé, identifiants redemandés.
func TestTokenRefusedByAPI(t *testing.T) {
	b := newBench(t, 2*time.Second)
	b.now = func() time.Time { return time.Now().Add(-time.Hour) }
	b.login(t)
	time.Sleep(2100 * time.Millisecond)
	r := b.run(goodPass+"\n"+recovery+"\n", "-user", "alice", "whoami")
	if r.code != ExitOK || !strings.Contains(r.errOut, "Session expirée ou fermée.") ||
		!strings.Contains(r.errOut, "Phrase de passe : ") || !strings.Contains(r.out, "code de secours") {
		t.Fatalf("code %d\n%s", r.code, r.errOut)
	}
	time.Sleep(2100 * time.Millisecond)
	// logout d'un jeton déjà refusé : rien à révoquer, fichier supprimé.
	if r = b.run("", "logout"); r.code != ExitOK || exists(b.file(t)) {
		t.Fatalf("logout : code %d\n%s", r.code, r.errOut)
	}
}

// Droits trop larges : rien n'est lu, rien n'est écrit, rien n'est envoyé.
func TestUnsafeStorageRefused(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.login(t)
	calls := b.auth.calls.Load()
	refused := func(what string, r result) {
		t.Helper()
		if r.code != ExitFailure || !strings.Contains(r.errOut, "stockage de session refusé") ||
			!strings.Contains(r.errOut, "accessible à d'autres") || r.out != "" {
			t.Fatalf("%s : code %d\n%s", what, r.code, r.errOut)
		}
		if strings.Contains(r.errOut, "Phrase de passe") || b.auth.calls.Load() != calls || b.store.Len() != 1 {
			t.Fatalf("%s : identifiants demandés ou requête envoyée", what)
		}
	}
	if err := os.Chmod(b.file(t), 0o640); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"whoami", "status", "logout", "login"} {
		refused(cmd+", fichier en 0640", b.run(goodPass+"\n"+goodCode+"\n", "-user", "alice", cmd))
	}
	if !exists(b.file(t)) {
		t.Fatal("fichier refusé supprimé")
	}
	_ = os.Chmod(b.file(t), 0o600)
	if err := os.Chmod(b.dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"whoami", "status", "logout", "login"} {
		refused(cmd+", répertoire en 0750", b.run(goodPass+"\n"+goodCode+"\n", "-user", "alice", cmd))
	}
	// Droits corrigés : la session reprend.
	_ = os.Chmod(b.dir, 0o700)
	if r := b.run("", "whoami"); r.code != ExitOK {
		t.Fatalf("après correction : code %d\n%s", r.code, r.errOut)
	}
}

// Un nouveau login remplace la session : l'ancien jeton est révoqué.
func TestLoginReplacesSession(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.login(t)
	first, _ := os.ReadFile(b.file(t))
	b.login(t)
	second, _ := os.ReadFile(b.file(t))
	if bytes.Equal(first, second) || b.store.Len() != 1 {
		t.Fatalf("%d session(s) côté API après deux login", b.store.Len())
	}
}

// API injoignable au logout : le jeton quitte quand même le poste, et c'est dit.
func TestLogoutUnreachable(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.login(t)
	b.stop() // même adresse, plus d'API : même fichier de session
	r := b.run("", "-timeout", "5s", "logout")
	if r.code != ExitFailure || !strings.Contains(r.errOut, "API injoignable") || !strings.Contains(r.errOut, "pas révoqué côté API") {
		t.Fatalf("code %d\n%s", r.code, r.errOut)
	}
	if exists(b.file(t)) {
		t.Fatal("fichier gardé après logout")
	}
}

func TestRefusedThenLimited(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	for _, c := range [][3]string{{"alice", "fausse", goodCode}, {"alice", goodPass, "000000"}, {"inconnu", goodPass, goodCode}} {
		r := b.run(c[1]+"\n"+c[2]+"\n", "-user", c[0], "login")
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
	if b.auth.calls.Load() != calls || b.store.Len() != 0 || exists(b.file(t)) {
		t.Fatal("essai transmis ou jeton écrit malgré la limitation")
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
	if r.code != ExitFailure || !strings.Contains(r.errOut, "racine de l'appliance inattendue") ||
		!strings.Contains(r.errOut, "Présentée : "+good) {
		t.Fatalf("code %d\n%s", r.code, r.errOut)
	}
	if b.auth.calls.Load() != 0 || exists(b.file(t)) {
		t.Fatal("identifiants envoyés à un serveur dont la racine diffère")
	}
}

// Racine fournie par fichier (root.crt de l'appliance, profil), seule ou avec
// l'empreinte, qui doit alors concorder.
func TestRootFile(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.ca = b.rootFile
	b.login(t)
	if !exists(b.file(t)) {
		t.Fatal("session non gardée avec -ca")
	}
	if r := b.run("", "-fingerprint", b.pin, "whoami"); r.code != ExitOK || !strings.Contains(r.out, "alice") {
		t.Fatalf("-ca et -fingerprint concordants : code %d\n%s", r.code, r.errOut)
	}
	other := "00" + b.pin[2:]
	if b.pin[:2] == "00" {
		other = "FF" + b.pin[2:]
	}
	calls := b.auth.calls.Load()
	if r := b.run("", "-fingerprint", other, "whoami"); r.code != ExitFailure || !strings.Contains(r.errOut, "diffère de celle enregistrée") {
		t.Fatalf("-ca et -fingerprint discordants : code %d\n%s", r.code, r.errOut)
	}
	bad := filepath.Join(t.TempDir(), "root.crt")
	_ = os.WriteFile(bad, []byte("pas une racine"), 0o644)
	b.ca = bad
	if r := b.run("", "whoami"); r.code != ExitUsage || !strings.Contains(r.errOut, "racine illisible") {
		t.Fatalf("racine illisible : code %d\n%s", r.code, r.errOut)
	}
	if b.auth.calls.Load() != calls {
		t.Fatal("identifiants envoyés malgré une racine refusée")
	}
}

// Le nom vérifié doit figurer dans le certificat de l'API.
func TestServerName(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.server = "localhost"
	b.login(t)
	b.server = "autre.example"
	r := b.run(goodPass+"\n"+goodCode+"\n", "-user", "alice", "login")
	if r.code != ExitFailure || !strings.Contains(r.errOut, "ne porte pas le nom « autre.example »") {
		t.Fatalf("code %d\n%s", r.code, r.errOut)
	}
	if b.auth.calls.Load() != 1 {
		t.Fatal("identifiants envoyés malgré un nom absent du certificat")
	}
}

// Un jeton n'est rendu qu'à l'API qui l'a émis : autre racine, autre adresse ou
// autre nom vérifié, autre fichier (les nœuds d'un cluster partagent la racine).
func TestSessionBoundToAPI(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.login(t)
	first := b.file(t)
	b.tty = false
	good, addr := b.pin, b.addr
	fp, _ := apiclient.ParseFingerprint(b.pin)
	fp[0] ^= 1
	b.pin = apiclient.FormatFingerprint(fp)
	if b.file(t) == first {
		t.Fatal("même fichier pour deux racines")
	}
	b.pin = good
	b.addr = strings.Replace(addr, "127.0.0.1", "localhost", 1)
	if b.file(t) == first {
		t.Fatal("même fichier pour deux adresses")
	}
	if r := b.run("", "whoami"); r.code != ExitFailure || !strings.Contains(r.errOut, "aucune session ouverte") {
		t.Fatalf("autre adresse : code %d\n%s", r.code, r.errOut)
	}
	b.addr, b.server = addr, "localhost"
	if b.file(t) == first {
		t.Fatal("même fichier pour deux noms vérifiés")
	}
	b.addr, b.server = addr, ""
	if r := b.run("", "whoami"); r.code != ExitOK {
		t.Fatalf("même API : code %d\n%s", r.code, r.errOut)
	}
}

func TestUsage(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	run := func(args ...string) result {
		var out, errOut syncBuffer
		e := b.env(strings.NewReader(goodPass+"\n"+goodCode+"\n"), &out, &errOut)
		e.Args = args
		return result{Run(e), out.String(), errOut.String()}
	}
	for name, c := range map[string]struct {
		args []string
		want string
		code int
	}{
		"sans commande":     {nil, "Usage : cloison", ExitUsage},
		"commande inconnue": {[]string{"configure"}, "commande inconnue", ExitUsage},
		"sans empreinte":    {[]string{"-api", b.addr, "login"}, "-fingerprint (ou -ca) est obligatoire", ExitUsage},
		"sans adresse":      {[]string{"-fingerprint", b.pin, "logout"}, "-api est obligatoire", ExitUsage},
		"racine absente":    {[]string{"-api", b.addr, "-ca", b.rootFile + ".absent", "login"}, "racine : ", ExitUsage},
		"empreinte tronquée": {[]string{"-api", b.addr, "-fingerprint", b.pin[:20], "login"},
			"empreinte invalide", ExitUsage},
		"adresse invalide": {[]string{"-api", "https://" + b.addr, "-fingerprint", b.pin, "login"}, "adresse de l'API invalide", ExitUsage},
		"option inconnue":  {[]string{"-token", "x", "login"}, "flag provided but not defined", ExitUsage},
	} {
		r := run(c.args...)
		if r.code != c.code || !strings.Contains(r.errOut, c.want) {
			t.Errorf("%s : code %d\n%s", name, r.code, r.errOut)
		}
	}
	if b.auth.calls.Load() != 0 {
		t.Error("connexion tentée malgré une erreur d'usage")
	}
}

// Sur un terminal, l'écho est coupé pour la phrase de passe et le code, et pour
// eux seuls ; il est rétabli après chaque saisie.
func TestNoEchoForSecrets(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	var errOut syncBuffer
	var off, events []string
	echo := true
	env := b.env(strings.NewReader("alice\n"+goodPass+"\n"+goodCode+"\n"), io.Discard, &errOut, "whoami")
	env.NoEcho = func() (func(), error) {
		echo = false
		off = append(off, errOut.String())
		events = append(events, "coupé")
		return func() { echo = true; events = append(events, "rétabli") }, nil
	}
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

// Interruption pendant la saisie : écho rétabli, rien d'envoyé.
func TestSignalDuringPrompt(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	pr, pw := io.Pipe()
	defer pw.Close()
	var errOut syncBuffer
	sig := make(chan os.Signal, 1)
	var restored atomic.Bool
	env := b.env(pr, io.Discard, &errOut, "-user", "alice", "login")
	env.Signals = sig
	env.NoEcho = func() (func(), error) { return func() { restored.Store(true) }, nil }
	done := make(chan int, 1)
	go func() { done <- Run(env) }()
	for i := 0; !strings.Contains(errOut.String(), "Phrase de passe : "); i++ {
		if i > 500 {
			t.Fatal("invite jamais affichée")
		}
		time.Sleep(10 * time.Millisecond)
	}
	sig <- os.Interrupt
	select {
	case code := <-done:
		if code != ExitInterrupt || !restored.Load() || b.auth.calls.Load() != 0 {
			t.Fatalf("code %d, écho rétabli : %v", code, restored.Load())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("la CLI ne rend pas la main")
	}
}

func TestUnreachable(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.addr = "127.0.0.1:1"
	r := b.run(goodPass+"\n"+goodCode+"\n", "-user", "alice", "-timeout", "5s", "status")
	if r.code != ExitFailure || !strings.Contains(r.errOut, "cloison : API injoignable : ") || strings.Contains(r.errOut, "/api/v0/") {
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

// Racine enregistrée après la première vérification : les commandes suivantes
// s'en servent seule, en une poignée de main ; logout la garde.
func TestRootStored(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	before := b.conns.Load()
	r := b.run(goodPass+"\n"+goodCode+"\n", "-user", "alice", "login")
	if r.code != ExitOK || !strings.Contains(r.errOut, "Racine de l'appliance enregistrée pour 127.0.0.1 (empreinte "+b.pin+")") {
		t.Fatalf("login : code %d\n%s", r.code, r.errOut)
	}
	if n := b.conns.Load() - before; n != 2 {
		t.Fatalf("premier contact : %d connexions, 2 attendues", n)
	}
	files, _ := filepath.Glob(filepath.Join(b.dir, "profiles", "*", "root-*.pem"))
	if len(files) != 1 {
		t.Fatalf("%d racines enregistrées", len(files))
	}
	fi, err := os.Stat(files[0])
	raw, _ := os.ReadFile(files[0])
	pemRoot, _ := os.ReadFile(b.rootFile)
	if err != nil || fi.Mode().Perm() != 0o600 || !bytes.Equal(raw, pemRoot) {
		t.Fatalf("racine enregistrée : %v %v", fi.Mode(), err)
	}
	b.noPin = true
	before = b.conns.Load()
	if r := b.run("", "whoami"); r.code != ExitOK || r.errOut != "" || !strings.Contains(r.out, "alice") {
		t.Fatalf("whoami sans empreinte : code %d\n%s", r.code, r.errOut)
	}
	if n := b.conns.Load() - before; n != 1 {
		t.Fatalf("racine enregistrée : %d connexions, 1 attendue", n)
	}
	// Même empreinte ou même racine données : admises.
	b.noPin = false
	if r := b.run("", "whoami"); r.code != ExitOK || r.errOut != "" {
		t.Fatalf("même empreinte : code %d\n%s", r.code, r.errOut)
	}
	if r := b.run("", "-ca", b.rootFile, "whoami"); r.code != ExitOK {
		t.Fatalf("même racine : code %d\n%s", r.code, r.errOut)
	}
	if r := b.run("", "logout"); r.code != ExitOK {
		t.Fatalf("logout : code %d\n%s", r.code, r.errOut)
	}
	if !exists(files[0]) {
		t.Fatal("racine oubliée par logout")
	}
}

// Une autre racine donnée n'en remplace jamais une enregistrée.
func TestRootStoredMismatch(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.login(t)
	files, _ := filepath.Glob(filepath.Join(b.dir, "profiles", "*", "root-*.pem"))
	kept, _ := os.ReadFile(files[0])
	other := newBench(t, session.DefaultTTL) // autre autorité
	calls, conns := b.auth.calls.Load(), b.conns.Load()
	for name, args := range map[string][]string{
		"autre empreinte": {"-fingerprint", other.pin},
		"autre racine":    {"-ca", other.rootFile},
	} {
		r := b.run(goodPass+"\n"+goodCode+"\n", append(args, "-user", "alice", "login")...)
		if r.code != ExitFailure || !strings.Contains(r.errOut, "diffère de celle enregistrée") ||
			!strings.Contains(r.errOut, "Enregistrée : "+b.pin) || !strings.Contains(r.errOut, "cloison forget-root") {
			t.Fatalf("%s : code %d\n%s", name, r.code, r.errOut)
		}
	}
	if raw, _ := os.ReadFile(files[0]); !bytes.Equal(raw, kept) || b.auth.calls.Load() != calls || b.conns.Load() != conns {
		t.Fatal("racine remplacée, ou connexion tentée")
	}
}

// L'API présente un certificat d'une autre autorité que la racine enregistrée
// (appliance réinstallée, ou interception) : refus, rien d'envoyé.
func TestRootStoredServerChanged(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	other := newBench(t, session.DefaultTTL)
	b.login(t)
	files, _ := filepath.Glob(filepath.Join(b.dir, "profiles", "*", "root-*.pem"))
	pemOther, _ := os.ReadFile(other.rootFile)
	if err := os.WriteFile(files[0], pemOther, 0o600); err != nil {
		t.Fatal(err)
	}
	b.noPin = true
	calls, conns := b.auth.calls.Load(), b.conns.Load()
	// Racine enregistrée qui n'a plus l'empreinte du profil : refus avant toute connexion.
	r := b.run(goodPass+"\n"+goodCode+"\n", "-user", "alice", "login")
	if r.code != ExitFailure || !strings.Contains(r.errOut, "n'a pas l'empreinte du profil") || b.conns.Load() != conns {
		t.Fatalf("code %d\n%s", r.code, r.errOut)
	}
	// Profil et racine de l'autre autorité, l'API présente toujours la sienne.
	b.editProfile(t, func(p *tokenstore.Profile) { p.Fingerprint = other.pin })
	r = b.run(goodPass+"\n"+goodCode+"\n", "-user", "alice", "login")
	if r.code != ExitFailure || !strings.Contains(r.errOut, "certificat de l'API refusé") || !strings.Contains(r.errOut, "forget-root") {
		t.Fatalf("code %d\n%s", r.code, r.errOut)
	}
	if b.auth.calls.Load() != calls {
		t.Fatal("identifiants envoyés à une API d'une autre autorité")
	}
}

// editProfile modifie le profil du banc dans le fichier de profils.
func (b *bench) editProfile(t *testing.T, fn func(*tokenstore.Profile)) {
	t.Helper()
	s := tokenstore.Store{Dir: b.dir}
	pf, err := s.LoadProfiles()
	if err != nil {
		t.Fatal(err)
	}
	p, ok := pf.Profiles[b.profile]
	if !ok {
		t.Fatalf("profil %s absent", b.profile)
	}
	fn(&p)
	pf.Profiles[b.profile] = p
	if err := s.SaveProfiles(pf); err != nil {
		t.Fatal(err)
	}
}

// forget-root oublie la racine et la session locale ; le premier contact
// redemande alors l'empreinte.
func TestForgetRoot(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.noPin = true
	if r := b.run("", "forget-root"); r.code != ExitOK || !strings.Contains(r.errOut, "Aucune racine enregistrée") {
		t.Fatalf("sans racine : code %d\n%s", r.code, r.errOut)
	}
	b.noPin = false
	b.login(t)
	b.noPin = true
	r := b.run("", "forget-root")
	if r.code != ExitOK || !strings.Contains(r.errOut, "Racine oubliée pour https://"+b.addr) || !strings.Contains(r.errOut, b.pin) {
		t.Fatalf("code %d\n%s", r.code, r.errOut)
	}
	if files, _ := filepath.Glob(filepath.Join(b.dir, "profiles", "*", "*")); len(files) != 0 || b.auth.calls.Load() != 1 {
		t.Fatalf("restent %v", files)
	}
	if r := b.run("", "whoami"); r.code != ExitUsage || !strings.Contains(r.errOut, "aucune racine enregistrée pour cette API") {
		t.Fatalf("après forget-root : code %d\n%s", r.code, r.errOut)
	}
}

// Racine enregistrée aux droits trop larges, ou illisible : refus, rien d'envoyé.
func TestRootStoredUnsafe(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.login(t)
	files, _ := filepath.Glob(filepath.Join(b.dir, "profiles", "*", "root-*.pem"))
	b.noPin = true
	conns := b.conns.Load()
	_ = os.Chmod(files[0], 0o644)
	if r := b.run("", "whoami"); r.code != ExitFailure || !strings.Contains(r.errOut, "stockage de session refusé") {
		t.Fatalf("0644 : code %d\n%s", r.code, r.errOut)
	}
	if r := b.run("", "forget-root"); r.code != ExitFailure || !exists(files[0]) {
		t.Fatalf("forget-root malgré des droits trop larges : code %d\n%s", r.code, r.errOut)
	}
	_ = os.Chmod(files[0], 0o600)
	_ = os.WriteFile(files[0], []byte("abîmée"), 0o600)
	if r := b.run("", "whoami"); r.code != ExitFailure || !strings.Contains(r.errOut, "forget-root") {
		t.Fatalf("illisible : code %d\n%s", r.code, r.errOut)
	}
	if b.conns.Load() != conns {
		t.Fatal("connexion tentée malgré une racine enregistrée refusée")
	}
	if r := b.run("", "forget-root"); r.code != ExitOK || !strings.Contains(r.errOut, "illisible oubliée") || exists(files[0]) {
		t.Fatalf("forget-root d'une racine illisible : code %d\n%s", r.code, r.errOut)
	}
}
