// SPDX-License-Identifier: BSD-2-Clause

//go:build e2e && freebsd

// Parcours de la CLI à travers le relais (cloisonos#24) : le binaire cloison,
// lancé sans privilège, joint cloison-relayd en TCP ; le relais transmet au socket
// de cloison-apid, qui termine le TLS et interroge le vrai cloison-authd.
//
// E2E_CLI est un binaire de test (go build -tags e2e ./cmd/cloison) : lui seul lit
// les identifiants hors terminal (-stdin ; ADR-0018, révision du 2026-12-24).
// E2E_CLI_SHIPPED, facultatif, est le binaire livré : le test vérifie qu'il refuse.
package e2e

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/certinfo"
	"github.com/Cloison-OS/cloisonos/internal/relay"
)

// mgmtAddr renvoie une interface du banc qui porte une adresse IPv4 des plages
// d'administration compilées, et cette adresse.
func mgmtAddr(t *testing.T) (string, netip.Addr) {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, ifi := range ifs {
		addrs, _ := ifi.Addrs()
		for _, ip := range relay.ListenAddrs(addrs, ifi.Name) {
			if ip.Is4() {
				return ifi.Name, ip
			}
		}
	}
	t.Skip("aucune interface avec une adresse IPv4 des plages d'administration")
	return "", netip.Addr{}
}

type cliRun struct {
	code        int
	out, errOut string
	elapsed     time.Duration
}

// cliBench lance la CLI sous l'utilisateur nobody, avec un répertoire de
// configuration à lui (XDG_CONFIG_HOME) pour son fichier de session.
//
// Le certificat de l'API ne porte que localhost (-hosts) : la CLI joint le relais
// par l'adresse d'administration et vérifie le nom localhost (-server-name).
type cliBench struct {
	addr, cfg   string
	fingerprint string // empreinte de la racine, forme de la console
	ca          string // fichier de la racine : -ca au lieu de -fingerprint si non vide
	server      string // -server-name
	noPin       bool   // ni -fingerprint ni -ca : racine enregistrée seule
	bare        bool   // aucune option de connexion : profil seul
	uid, gid    int
}

// cli lance bin ; les identifiants éventuels passent par l'entrée standard :
// rien de secret en argument ni dans l'environnement.
func (b *cliBench) cli(t *testing.T, bin, input string, args ...string) cliRun {
	t.Helper()
	trust := []string{"-api", b.addr, "-server-name", b.server}
	switch {
	case b.bare:
		trust = nil
	case b.ca != "":
		trust = append(trust, "-ca", b.ca)
	case !b.noPin:
		trust = append(trust, "-fingerprint", b.fingerprint)
	}
	cmd := exec.Command(bin, append(trust, args...)...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "XDG_CONFIG_HOME=" + b.cfg}
	cmd.Dir = "/"
	cmd.Stdin = strings.NewReader(input)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(b.uid), Gid: uint32(b.gid)}}
	start := time.Now()
	err := cmd.Run()
	r := cliRun{out: out.String(), errOut: errOut.String(), elapsed: time.Since(start)}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		r.code = ee.ExitCode()
	case err != nil:
		t.Fatalf("cloison : %v", err)
	}
	return r
}

// sessionFiles renvoie les fichiers de session du poste (un par API dans le
// répertoire de son profil, nommés par un condensat de la racine, de l'adresse
// et du nom vérifié).
func (b *cliBench) sessionFiles() []string {
	m, _ := filepath.Glob(filepath.Join(b.cfg, "cloison", "profiles", "*", "session-*.json"))
	return m
}

// roots renvoie les racines enregistrées du poste.
func (b *cliBench) roots() []string {
	m, _ := filepath.Glob(filepath.Join(b.cfg, "cloison", "profiles", "*", "root-*.pem"))
	return m
}

func TestCLIThroughRelay(t *testing.T) {
	relayd, bin := os.Getenv("E2E_RELAYD"), os.Getenv("E2E_CLI")
	if relayd == "" || bin == "" {
		t.Skip("E2E_RELAYD et E2E_CLI requis pour le parcours de la CLI")
	}
	// Seules les traces de ce parcours comptent : le journal garde celles des essais passés.
	var logStart int64
	if fi, err := os.Stat("/var/log/auth.log"); err == nil {
		logStart = fi.Size()
	}
	e := setup(t)
	iface, ip := mgmtAddr(t)

	// Port libre sur l'adresse d'administration, puis relais devant le socket de l'API.
	probe, err := net.Listen("tcp", netip.AddrPortFrom(ip, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	probe.Close()
	rd := exec.Command(relayd, "-interface", iface, "-port", port, "-user", relayer,
		"-upstream", filepath.Join(e.dir, "run", "api.sock"))
	e.start(t, rd)
	for i := 0; ; i++ {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			c.Close()
			break
		}
		if i > 100 {
			t.Fatalf("relais injoignable sur %s", addr)
		}
		time.Sleep(100 * time.Millisecond)
	}

	nobody, err := user.Lookup("nobody")
	if err != nil {
		t.Fatal(err)
	}
	b := &cliBench{addr: addr, fingerprint: certinfo.Fingerprint(e.root.Raw), server: "localhost",
		cfg: filepath.Join(e.dir, "config-nobody")}
	b.uid, _ = strconv.Atoi(nobody.Uid)
	b.gid, _ = strconv.Atoi(nobody.Gid)
	if err := os.Mkdir(b.cfg, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chown(b.cfg, b.uid, b.gid)
	// Racine fournie à la CLI (-ca), copiée de <data>/root.crt, comme par un profil.
	rootFile := filepath.Join(b.cfg, "root.crt")
	pemBytes, err := os.ReadFile(filepath.Join(e.dir, "api", "root.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootFile, pemBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	// Vérification standard pour les appels du test sans la CLI : chaîne jusqu'à la
	// racine, nom localhost.
	verified := func(min, max uint16) *tls.Config {
		return &tls.Config{MinVersion: min, MaxVersion: max, RootCAs: e.roots, ServerName: "localhost"}
	}

	// run : binaire de test, identifiants sur l'entrée standard (-stdin).
	run := func(t *testing.T, input string, args ...string) cliRun {
		t.Helper()
		return b.cli(t, bin, input, append([]string{"-stdin"}, args...)...)
	}
	creds := func(pass, code string) string { return pass + "\n" + code + "\n" }
	// bearer interroge l'API à travers le relais avec un jeton, sans la CLI.
	bearer := func(t *testing.T, token string) int {
		t.Helper()
		hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
			TLSClientConfig: verified(tls.VersionTLS13, 0)}}
		req, _ := http.NewRequest("GET", "https://"+addr+"/api/v0/whoami", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// Tout refus rend le même message, après le délai plancher.
	var refusal string
	refused := func(t *testing.T, r cliRun) {
		t.Helper()
		if r.code != 1 || !strings.Contains(r.errOut, "cloison : Identifiants refusés.") || r.out != "" {
			t.Fatalf("code %d, refus attendu", r.code)
		}
		if r.elapsed < 1500*time.Millisecond {
			t.Fatalf("refus en %v, sous le plancher", r.elapsed)
		}
		if refusal == "" {
			refusal = r.errOut
		} else if r.errOut != refusal {
			t.Fatal("message de refus différent selon le motif")
		}
	}

	// Attendre une période TOTP neuve (le code d'enrôlement a servi) et son début.
	enrolled := time.Now().Unix() / 30
	for time.Now().Unix()/30 <= enrolled || time.Now().Unix()%30 > 15 {
		time.Sleep(time.Second)
	}

	t.Run("le relais ne détient aucune clé", func(t *testing.T) {
		out := strings.Fields(run0(t, "ps", "-o", "uid=", "-o", "ruid=", "-p", strconv.Itoa(rd.Process.Pid)))
		ru, _ := user.Lookup(relayer)
		if len(out) != 2 || out[0] != ru.Uid || out[1] != ru.Uid {
			t.Fatalf("identité du relais : %v", out)
		}
		// Cache scellé (clés de la PKI) et KEK locale : à cloison-secretd seul, hors de
		// portée du relais.
		au, _ := user.Lookup(secretUser)
		for _, f := range []string{filepath.Join("secretd-key", "kek"), filepath.Join("secretd", "seal", "keystore.json")} {
			path := filepath.Join(e.dir, f)
			fi, err := os.Stat(path)
			if err != nil || fi.Mode().Perm()&0o077 != 0 || strconv.Itoa(int(fi.Sys().(*syscall.Stat_t).Uid)) != au.Uid {
				t.Fatalf("droits de %s : %v", f, err)
			}
			if exec.Command("su", "-m", relayer, "-c", "cat "+path).Run() == nil {
				t.Fatalf("%s lisible par l'utilisateur du relais", f)
			}
		}
	})
	t.Run("TLS 1.2 refusé à travers le relais", func(t *testing.T) {
		pinned := func(min, max uint16) error {
			c, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, verified(min, max))
			if err == nil {
				c.Close()
			}
			return err
		}
		// Le refus vient de l'API (alerte TLS), pas d'une coupure du relais.
		if err := pinned(tls.VersionTLS12, tls.VersionTLS12); err == nil || !strings.Contains(err.Error(), "protocol version") {
			t.Fatalf("TLS 1.2 : %v", err)
		}
		// Le certificat vu à travers le relais est bien celui de l'API, émis par la racine.
		if err := pinned(tls.VersionTLS13, 0); err != nil {
			t.Fatalf("TLS 1.3 : %v", err)
		}
	})
	t.Run("binaire livré : secrets sur un terminal seulement", func(t *testing.T) {
		if v := b.cli(t, bin, "", "version"); !strings.Contains(v.out, "binaire de test") {
			t.Fatalf("E2E_CLI n'est pas un binaire de test : %q", v.out)
		}
		shipped := os.Getenv("E2E_CLI_SHIPPED")
		if shipped == "" {
			t.Skip("E2E_CLI_SHIPPED absent")
		}
		if v := b.cli(t, shipped, "", "version"); v.code != 0 || strings.Contains(v.out, "binaire de test") {
			t.Fatalf("E2E_CLI_SHIPPED est un binaire de test : %q", v.out)
		}
		in := creds(e.pass[alice], e.recovery[alice][9])
		r := b.cli(t, shipped, in, "-stdin", "-user", alice, "login")
		if r.code != 2 || !strings.Contains(r.errOut, "flag provided but not defined: -stdin") {
			t.Fatalf("-stdin accepté par le binaire livré : code %d", r.code)
		}
		r = b.cli(t, shipped, in, "-user", alice, "login")
		if r.code != 1 || !strings.Contains(r.errOut, "l'entrée n'est pas un terminal") || strings.Contains(r.errOut, "Phrase de passe") {
			t.Fatalf("identifiants lus hors terminal par le binaire livré : code %d", r.code)
		}
		if len(b.sessionFiles()) != 0 {
			t.Fatal("session ouverte par le binaire livré hors terminal")
		}
	})
	t.Run("empreinte inattendue", func(t *testing.T) {
		good := b.fingerprint
		defer func() { b.fingerprint = good }()
		b.fingerprint = "00" + good[2:]
		if strings.HasPrefix(good, "00") {
			b.fingerprint = "FF" + good[2:]
		}
		r := run(t, creds(e.pass[alice], e.recovery[alice][9]), "-user", alice, "login")
		if r.code != 1 || !strings.Contains(r.errOut, "racine de l'appliance inattendue") ||
			!strings.Contains(r.errOut, "Présentée : "+good) {
			t.Fatalf("code %d", r.code)
		}
		if len(b.sessionFiles()) != 0 {
			t.Fatal("fichier de session écrit malgré l'empreinte inattendue")
		}
	})
	t.Run("nom absent du certificat", func(t *testing.T) {
		defer func() { b.server = "localhost" }()
		// L'adresse d'administration n'est pas un nom du certificat (-hosts localhost).
		b.server = ""
		r := run(t, creds(e.pass[alice], e.recovery[alice][9]), "-user", alice, "login")
		if r.code != 1 || !strings.Contains(r.errOut, "ne porte pas le nom « "+ip.String()+" »") {
			t.Fatalf("code %d", r.code)
		}
		if len(b.sessionFiles()) != 0 {
			t.Fatal("fichier de session écrit malgré un nom absent du certificat")
		}
	})
	t.Run("login, whoami, status, logout", func(t *testing.T) {
		r := run(t, creds(e.pass[alice], totpCode(e.secret[alice], time.Now())), "-user", alice, "login")
		if r.code != 0 || !strings.Contains(r.errOut, "Session ouverte pour "+alice) ||
			!strings.Contains(r.errOut, "Racine de l'appliance enregistrée pour localhost (empreinte "+b.fingerprint+")") ||
			!strings.Contains(r.errOut, "Profil localhost créé et devenu le profil courant (API "+addr+", nom vérifié localhost, compte "+alice+")") {
			t.Fatalf("login : code %d", r.code)
		}
		// Profil créé au premier login : 0600, à l'utilisateur, sans secret ni jeton.
		pfile := filepath.Join(b.cfg, "cloison", "profiles.json")
		if fi, err := os.Lstat(pfile); err != nil || fi.Mode() != 0o600 || int(fi.Sys().(*syscall.Stat_t).Uid) != b.uid {
			t.Fatalf("fichier de profils : %v", err)
		}
		praw, _ := os.ReadFile(pfile)
		var pf struct {
			Current  string                       `json:"current"`
			Profiles map[string]map[string]string `json:"profiles"`
		}
		if json.Unmarshal(praw, &pf) != nil || pf.Current != "localhost" || pf.Profiles["localhost"]["user"] != alice ||
			pf.Profiles["localhost"]["fingerprint"] != b.fingerprint || bytes.Contains(praw, []byte(e.pass[alice])) ||
			bytes.Contains(praw, []byte("token")) {
			t.Fatal("contenu du fichier de profils")
		}
		// Racine enregistrée : 0600, à l'utilisateur, identique à root.crt.
		roots := b.roots()
		if len(roots) != 1 {
			t.Fatalf("%d racines enregistrées", len(roots))
		}
		if fi, err := os.Lstat(roots[0]); err != nil || fi.Mode() != 0o600 || int(fi.Sys().(*syscall.Stat_t).Uid) != b.uid {
			t.Fatalf("racine enregistrée : %v", err)
		}
		if raw, _ := os.ReadFile(roots[0]); !bytes.Equal(raw, pemBytes) {
			t.Fatal("racine enregistrée différente de root.crt")
		}
		if r.elapsed < 1500*time.Millisecond {
			t.Errorf("connexion en %v, sous le plancher", r.elapsed)
		}
		// Fichier de session : à l'utilisateur, 0600 dans un répertoire 0700, le
		// jeton et son expiration seulement.
		files := b.sessionFiles()
		if len(files) != 1 {
			t.Fatalf("%d fichiers de session", len(files))
		}
		file := files[0]
		fi, err := os.Lstat(file)
		if err != nil || fi.Mode() != 0o600 || int(fi.Sys().(*syscall.Stat_t).Uid) != b.uid {
			t.Fatalf("fichier de session : %v", err)
		}
		for _, d := range []string{filepath.Dir(file), filepath.Dir(filepath.Dir(file)), filepath.Join(b.cfg, "cloison")} {
			if di, err := os.Lstat(d); err != nil || di.Mode().Perm() != 0o700 || !di.IsDir() {
				t.Fatalf("répertoire des sessions : %v", err)
			}
		}
		raw, _ := os.ReadFile(file)
		var kept map[string]string
		if json.Unmarshal(raw, &kept) != nil || len(kept) != 2 || kept["token"] == "" || kept["expires_at"] == "" {
			t.Fatalf("contenu du fichier de session : %d champs", len(kept))
		}
		if bytes.Contains(raw, []byte(e.pass[alice])) || bytes.Contains(raw, []byte(alice)) {
			t.Fatal("identifiant écrit dans le fichier de session")
		}

		// Commandes suivantes : aucune saisie, le jeton gardé suffit.
		r = run(t, "", "whoami")
		if r.code != 0 || r.errOut != "" || !strings.Contains(r.out, "Compte         : "+alice) ||
			!strings.Contains(r.out, "Second facteur : TOTP") {
			t.Fatalf("whoami : code %d", r.code)
		}
		r = run(t, "", "status")
		if r.code != 0 || r.errOut != "" {
			t.Fatalf("status : code %d", r.code)
		}
		for _, want := range []string{"Produit : ", "Heure   : ", "DNS     : "} {
			if !strings.Contains(r.out, want) {
				t.Errorf("status sans %q", want)
			}
		}

		for cmd, want := range map[string]string{"enclave list": "1   mgmt    en place  vtnet1", "enclave show edge": "Identifiant : 2",
			"interface list": "10.0.3.15/24", "interface show vtnet1": "Enclave   : mgmt (1)", "-json interface list": `{"items":[{"uuid":"` + e2eIfUUID + `","name":"vtnet1"`,
			"interface show " + e2eIfUUID: "Sélecteur : byOrder: 0"} {
			if r = run(t, "", strings.Fields(cmd)...); r.code != 0 || r.errOut != "" || !strings.Contains(r.out, want) {
				t.Errorf("%s : code %d\n%s", cmd, r.code, r.out)
			}
		}

		// Profil seul, sans aucune option : même API, même session.
		b.bare = true
		for _, cmd := range []string{"whoami", "status"} {
			if r = run(t, "", cmd); r.code != 0 || r.errOut != "" || r.out == "" {
				t.Fatalf("%s sans option : code %d", cmd, r.code)
			}
		}
		b.bare = false

		// Racine enregistrée seule, sans -fingerprint : même API, même session.
		b.noPin = true
		r = run(t, "", "whoami")
		b.noPin = false
		if r.code != 0 || r.errOut != "" || !strings.Contains(r.out, "Compte         : "+alice) {
			t.Fatalf("whoami avec la racine enregistrée : code %d", r.code)
		}
		// Autre empreinte que la racine enregistrée : refus, rien de remplacé.
		good := b.fingerprint
		b.fingerprint = "00" + good[2:]
		if strings.HasPrefix(good, "00") {
			b.fingerprint = "FF" + good[2:]
		}
		r = run(t, "", "whoami")
		b.fingerprint = good
		if r.code != 1 || !strings.Contains(r.errOut, "diffère de celle enregistrée") || r.out != "" {
			t.Fatalf("autre empreinte : code %d", r.code)
		}

		// Racine fournie par fichier au lieu de l'empreinte : même API, même session.
		b.ca = rootFile
		r = run(t, "", "whoami")
		b.ca = ""
		if r.code != 0 || r.errOut != "" || !strings.Contains(r.out, "Compte         : "+alice) {
			t.Fatalf("whoami avec -ca : code %d", r.code)
		}

		// Droits élargis : la CLI refuse de lire, et n'envoie rien.
		_ = os.Chmod(file, 0o640)
		if r = run(t, "", "whoami"); r.code != 1 || !strings.Contains(r.errOut, "stockage de session refusé") || r.out != "" {
			t.Fatalf("fichier en 0640 : code %d", r.code)
		}
		_ = os.Chmod(file, 0o600)

		// logout : jeton révoqué côté API, fichier supprimé.
		if code := bearer(t, kept["token"]); code != 200 {
			t.Fatalf("jeton avant logout : %d", code)
		}
		if r = run(t, "", "logout"); r.code != 0 || !strings.Contains(r.errOut, "Session fermée.") {
			t.Fatalf("logout : code %d", r.code)
		}
		if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("fichier de session encore présent après logout")
		}
		if code := bearer(t, kept["token"]); code != 401 {
			t.Fatalf("jeton accepté après logout : %d", code)
		}
		if _, err := os.Lstat(roots[0]); err != nil {
			t.Fatal("racine oubliée par logout")
		}
		// Plus de session : whoami redemande les identifiants (entrée vide : échec).
		if r = run(t, "", "whoami"); r.code != 1 || r.out != "" {
			t.Fatalf("whoami sans session : code %d", r.code)
		}
	})
	t.Run("code de secours", func(t *testing.T) {
		// Le compte du profil, sans le demander ; whoami ouvre la session faute de jeton gardé.
		r := run(t, creds(e.pass[alice], e.recovery[alice][0]), "-json", "whoami")
		var w map[string]any
		if r.code != 0 || json.Unmarshal([]byte(r.out), &w) != nil {
			t.Fatalf("code %d", r.code)
		}
		if w["user"] != alice || w["second_factor"] != "recovery" || w["recovery_codes_left"] != float64(9) || w["token"] != nil {
			t.Fatalf("whoami : %v", w)
		}
		if !strings.Contains(r.errOut, "il en reste 9.") {
			t.Error("codes restants non annoncés")
		}
		if strings.Contains(r.errOut, "Compte : ") || !strings.Contains(r.errOut, "Compte du profil localhost : "+alice) {
			t.Error("compte du profil non repris")
		}
		if r = run(t, "", "logout"); r.code != 0 {
			t.Fatalf("logout : code %d", r.code)
		}
	})
	t.Run("profils : commandes sans option, list, show, use, rm", func(t *testing.T) {
		b.bare = true
		defer func() { b.bare = false }()
		r := run(t, "", "profile", "list")
		if r.code != 0 || !strings.Contains(r.out, "* localhost") || !strings.Contains(r.out, "aucune") {
			t.Fatalf("list : code %d\n%s", r.code, r.out)
		}
		r = run(t, creds(e.pass[alice], e.recovery[alice][3]), "login")
		if r.code != 0 || strings.Contains(r.errOut, "Compte : ") || !strings.Contains(r.errOut, "Session ouverte pour "+alice) {
			t.Fatalf("login sans option : code %d", r.code)
		}
		for _, cmd := range []string{"whoami", "status"} {
			if r = run(t, "", cmd); r.code != 0 || r.errOut != "" {
				t.Fatalf("%s sans option : code %d", cmd, r.code)
			}
		}
		if r = run(t, "", "profile", "show"); r.code != 0 || !strings.Contains(r.out, "Profil      : localhost (profil courant)") ||
			!strings.Contains(r.out, "Session     : ouverte jusqu'à") {
			t.Fatalf("show : code %d\n%s", r.code, r.out)
		}
		files := b.sessionFiles()
		if len(files) != 1 {
			t.Fatalf("%d fichiers de session", len(files))
		}
		raw, _ := os.ReadFile(files[0])
		var kept map[string]string
		_ = json.Unmarshal(raw, &kept)
		if bearer(t, kept["token"]) != 200 {
			t.Fatal("jeton refusé avant rm")
		}
		// Second profil, même API : ajouté sans connexion, puis courant.
		r = run(t, "", "profile", "add", "autre", "-api", addr, "-server-name", "localhost", "-fingerprint", b.fingerprint)
		if r.code != 0 || !strings.Contains(r.errOut, "Profil courant inchangé (localhost)") {
			t.Fatalf("add : code %d", r.code)
		}
		if r = run(t, "", "profile", "use", "autre"); r.code != 0 {
			t.Fatalf("use : code %d", r.code)
		}
		// Profil courant sans session : rien n'est rendu de l'autre profil.
		if r = run(t, "", "whoami"); r.code != 1 || r.out != "" {
			t.Fatalf("whoami sur le profil sans session : code %d", r.code)
		}
		if r = run(t, "", "-profile", "localhost", "whoami"); r.code != 0 || r.errOut != "" {
			t.Fatalf("whoami -profile : code %d", r.code)
		}
		if r = run(t, "", "profile", "rm", "autre"); r.code != 0 {
			t.Fatalf("rm sans session : code %d", r.code)
		}
		// rm, appliance joignable : session révoquée, jeton et racine effacés.
		r = run(t, "", "profile", "rm", "localhost")
		if r.code != 0 || !strings.Contains(r.errOut, "Session fermée.") || !strings.Contains(r.errOut, "Profil localhost supprimé") {
			t.Fatalf("rm : code %d", r.code)
		}
		if bearer(t, kept["token"]) != 401 {
			t.Fatal("jeton accepté après rm")
		}
		if len(b.sessionFiles()) != 0 || len(b.roots()) != 0 {
			t.Fatal("session ou racine restée après rm")
		}
		if r = run(t, "", "whoami"); r.code != 2 || !strings.Contains(r.errOut, "aucun profil courant") {
			t.Fatalf("whoami sans profil : code %d", r.code)
		}
		// Premier login de nouveau : profil recréé, racine enregistrée (suite : forget-root).
		b.bare = false
		r = run(t, creds(e.pass[alice], e.recovery[alice][4]), "-user", alice, "login")
		if r.code != 0 || !strings.Contains(r.errOut, "Profil localhost créé et devenu le profil courant") || len(b.roots()) != 1 {
			t.Fatalf("login après rm : code %d", r.code)
		}
		if r = run(t, "", "logout"); r.code != 0 {
			t.Fatalf("logout : code %d", r.code)
		}
	})
	t.Run("code de secours rejoué", func(t *testing.T) {
		refused(t, run(t, creds(e.pass[alice], e.recovery[alice][0]), "-user", alice, "login"))
	})
	t.Run("phrase fausse", func(t *testing.T) {
		refused(t, run(t, creds("fausse", e.recovery[alice][1]), "-user", alice, "login"))
	})
	t.Run("TOTP faux", func(t *testing.T) {
		refused(t, run(t, creds(e.pass[alice], "000000"), "-user", alice, "login"))
	})
	t.Run("compte inconnu", func(t *testing.T) {
		refused(t, run(t, creds("x", "123456"), "-user", "zte2einconnu", "login"))
	})
	t.Run("hors du groupe", func(t *testing.T) {
		// Comme le compte initial : identifiants valides, mais pas membre de cloison-admin.
		refused(t, run(t, creds(e.pass[bob], totpCode(e.secret[bob], time.Now())), "-user", bob, "login"))
	})
	t.Run("limitation par origine", func(t *testing.T) {
		// Cinq refus plus haut ; cinq de plus, puis même des identifiants valides sont limités.
		for i := 0; i < 5; i++ {
			refused(t, run(t, creds("x", "000000"), "-user", "zte2epersonne", "login"))
		}
		r := run(t, creds(e.pass[alice], e.recovery[alice][2]), "-user", alice, "login")
		if r.code != 1 || !strings.Contains(r.errOut, "Trop d'essais.") || !strings.Contains(r.errOut, "Nouvel essai possible dans ") {
			t.Fatalf("code %d, limitation attendue", r.code)
		}
	})
	t.Run("forget-root", func(t *testing.T) {
		b.noPin = true
		defer func() { b.noPin = false }()
		r := run(t, "", "forget-root")
		if r.code != 0 || !strings.Contains(r.errOut, "Racine oubliée pour https://"+addr) ||
			!strings.Contains(r.errOut, "Profil localhost gardé, sans empreinte") {
			t.Fatalf("forget-root : code %d", r.code)
		}
		if len(b.roots()) != 0 || len(b.sessionFiles()) != 0 {
			t.Fatal("racine ou session restée après forget-root")
		}
		// Premier contact de nouveau : l'empreinte est exigée.
		if r = run(t, "", "whoami"); r.code != 2 || !strings.Contains(r.errOut, "aucune racine enregistrée pour cette API") {
			t.Fatalf("whoami après forget-root : code %d", r.code)
		}
	})
	t.Run("audit sans secret", func(t *testing.T) {
		time.Sleep(time.Second)
		logb, err := os.ReadFile("/var/log/auth.log")
		if err != nil {
			t.Skip("journal auth.log illisible")
		}
		if int64(len(logb)) >= logStart { // sinon : journal tourné pendant l'essai
			logb = logb[logStart:]
		}
		log := string(logb)
		org := " origin=" + ip.String()
		for _, want := range []string{
			"event=relay.started",
			"event=session.opened user=" + alice + org + " factor=totp",
			"event=session.closed user=" + alice + org,
			"event=session.opened user=" + alice + org + " factor=recovery",
			"event=recovery_code.used user=" + alice + org,
			"event=session.refused user=" + bob + org,
			"event=session.refused user=zte2einconnu" + org,
			"event=session.limited user=" + alice + org,
		} {
			if !strings.Contains(log, want) {
				t.Errorf("audit sans %q", want)
			}
		}
		for _, secret := range []string{e.pass[alice], e.pass[bob], e.recovery[alice][0], e.recovery[alice][1], e.recovery[alice][2]} {
			if strings.Contains(log, secret) {
				t.Fatal("secret présent dans le journal")
			}
		}
	})
}

// run0 lance une commande du système sans entrée.
func run0(t *testing.T, name string, args ...string) string {
	t.Helper()
	return run(t, "", name, args...)
}
