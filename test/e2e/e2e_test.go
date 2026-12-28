// SPDX-License-Identifier: BSD-2-Clause

//go:build e2e && freebsd

// Test de bout en bout de l'API v0 minimale (cloisonos#19) avec le vrai
// cloison-authd, PAM, pam_cloison_totp et de vrais comptes. En root, sur un
// FreeBSD de test (builder du banc, CI), jamais sur l'appliance :
//
//	E2E_HELPERS=/chemin/helpers (compilé) E2E_APID=/chemin/cloison-apid \
//	  E2E_SECRETD=/chemin/cloison-secretd \
//	  E2E_RELAYD=/chemin/cloison-relayd E2E_CLI=/chemin/cloison \
//	  go test -tags e2e -count=1 -v ./test/e2e
//
// E2E_RELAYD et E2E_CLI servent au parcours de la CLI à travers le relais
// (cli_test.go, cloisonos#24) ; sans eux, ce parcours est sauté. E2E_CLI est un
// binaire de test (go build -tags e2e ./cmd/cloison).
//
// Comptes, phrases de passe, graines TOTP et codes de secours de test sont
// générés ici, gardés en mémoire, jamais affichés ; tout est supprimé à la fin.
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/apispec"
	"github.com/Cloison-OS/cloisonos/internal/apiv0"
	"github.com/Cloison-OS/cloisonos/internal/certinfo"
	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
	"github.com/Cloison-OS/cloisonos/internal/enclavectl"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/initstate"
	"github.com/Cloison-OS/cloisonos/internal/proxyproto"
)

const (
	group      = "cloison-admin"
	apiUser    = "zte2eapi"
	secretUser = "zte2esecret" // utilisateur de cloison-secretd
	relayer    = "zte2erelay"  // utilisateur du relais ; son groupe est celui du socket de l'API
	alice      = "zte2ealice"  // membre de cloison-admin
	bob        = "zte2ebob"    // hors du groupe (comme le compte initial)
	pamSvc     = "cloison-api-e2e"
	totpDir    = "/var/db/cloison/totp"
	// UUID SMBIOS donné à l'API comme le fait son script rc.
	e2eVMUUID = "1b4e28ba-2fa1-41d2-883f-0016d3cca427"
	// UUID de l'état des Enclaves.
	e2eMgmtUUID = "019b59e8-2c41-7e82-8a19-3c7b5d0f2a41"
	e2eIfUUID   = "019b59e8-2c42-7109-b4d2-6e9a1f8c3b75"
)

type env struct {
	dir, helpers, apid string
	secretd            string
	pass               map[string]string
	secret             map[string]string
	recovery           map[string][]string
	roots              *x509.CertPool // racine de l'appliance, seule ancre de confiance
	root               *x509.Certificate
	enclaves           string // fichier d'état des Enclaves
	created            []func()
}

func run(t *testing.T, stdin string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s : %v", name, strings.Join(args, " "), err)
	}
	return string(out)
}

func randomPass() string {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
}

func totpCode(secret string, at time.Time) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		panic(err)
	}
	var ctr [8]byte
	binary.BigEndian.PutUint64(ctr[:], uint64(at.Unix()/30))
	m := hmac.New(sha256.New, key)
	m.Write(ctr[:])
	d := m.Sum(nil)
	o := d[len(d)-1] & 15
	v := binary.BigEndian.Uint32(d[o:o+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1000000)
}

var (
	reSecret   = regexp.MustCompile(`Secret\s*:\s*([A-Z2-7]+)`)
	reRecovery = regexp.MustCompile(`(?m)^\s*\d+\.\s+([a-z]{4} [a-z]{4} [a-z]{4} [a-z]{4})\s*$`)
)

// enroll enrôle user par cloison-totp, en répondant au premier code ; la graine et
// les codes de secours restent en mémoire.
func (e *env) enroll(t *testing.T, user string) {
	t.Helper()
	cmd := exec.Command(filepath.Join(e.helpers, "pam_cloison_totp/cloison-totp"), "enroll", user)
	in, _ := cmd.StdinPipe()
	outPipe, _ := cmd.StdoutPipe()
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(outPipe)
	var head bytes.Buffer
	for !strings.Contains(head.String(), "Premier code") {
		b, err := r.ReadByte()
		if err != nil {
			t.Fatalf("enrôlement de %s interrompu", user)
		}
		head.WriteByte(b)
	}
	m := reSecret.FindStringSubmatch(head.String())
	if m == nil {
		t.Fatalf("graine de %s introuvable", user)
	}
	e.secret[user] = m[1]
	fmt.Fprintln(in, totpCode(m[1], time.Now()))
	in.Close()
	rest, _ := io.ReadAll(r)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("enrôlement de %s refusé", user)
	}
	for _, c := range reRecovery.FindAllStringSubmatch(string(rest), -1) {
		e.recovery[user] = append(e.recovery[user], c[1])
	}
	if len(e.recovery[user]) != 10 {
		t.Fatalf("%d codes de secours pour %s", len(e.recovery[user]), user)
	}
}

func setup(t *testing.T) *env {
	if os.Geteuid() != 0 {
		t.Skip("à lancer en root sur un FreeBSD de test")
	}
	e := &env{helpers: os.Getenv("E2E_HELPERS"), apid: os.Getenv("E2E_APID"), secretd: os.Getenv("E2E_SECRETD"),
		pass: map[string]string{}, secret: map[string]string{}, recovery: map[string][]string{}}
	if e.helpers == "" || e.apid == "" || e.secretd == "" {
		t.Fatal("E2E_HELPERS, E2E_APID et E2E_SECRETD requis")
	}
	if _, err := user.LookupGroup(group); err == nil {
		t.Fatalf("le groupe %s existe déjà : machine de test seulement", group)
	}
	t.Cleanup(func() {
		for i := len(e.created) - 1; i >= 0; i-- {
			e.created[i]()
		}
	})
	// Répertoire traversable par l'utilisateur de l'API (t.TempDir() est en 0700).
	dir, err := os.MkdirTemp("", "cloison-e2e-")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dir, 0o755)
	e.dir = dir
	e.created = append(e.created, func() { _ = os.RemoveAll(dir) })

	run(t, "", "pw", "groupadd", group)
	e.created = append(e.created, func() { _ = exec.Command("pw", "groupdel", group).Run() })
	for _, u := range []string{relayer, apiUser, secretUser, alice, bob} {
		args := []string{"useradd", u, "-m", "-s", "/usr/sbin/nologin"}
		switch u {
		case alice:
			args = append(args, "-G", group)
		case apiUser:
			// Membre du groupe du relais, pour lui ouvrir le socket de l'API.
			args = append(args, "-G", relayer)
		}
		run(t, "", "pw", args...)
		u := u
		e.created = append(e.created, func() {
			_ = exec.Command("pw", "userdel", u, "-r").Run()
			for _, s := range []string{"", ".state", ".recovery", ".pending"} {
				_ = os.Remove(filepath.Join(totpDir, u+s))
			}
		})
		e.pass[u] = randomPass()
		run(t, e.pass[u]+"\n", "pw", "usermod", u, "-h", "0")
	}
	if _, err := os.Stat(totpDir); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(totpDir, 0o700); err != nil {
			t.Fatal(err)
		}
		e.created = append(e.created, func() { _ = os.RemoveAll("/var/db/cloison") })
	}

	// Module PAM root:wheel (OpenPAM refuse un module d'un autre propriétaire).
	mod := filepath.Join(e.dir, "pam_cloison_totp.so")
	run(t, "", "install", "-o", "root", "-g", "wheel", "-m", "0444",
		filepath.Join(e.helpers, "pam_cloison_totp/pam_cloison_totp.so"), mod)
	pam := "/etc/pam.d/" + pamSvc
	if err := os.WriteFile(pam, []byte("auth required pam_unix.so no_warn\nauth required "+mod+
		"\naccount required pam_unix.so\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.created = append(e.created, func() { _ = os.Remove(pam) })

	e.enroll(t, alice)
	e.enroll(t, bob)

	au, _ := user.Lookup(apiUser)
	uid, _ := strconv.Atoi(au.Uid)
	gid, _ := strconv.Atoi(au.Gid)
	ru, _ := user.Lookup(relayer)
	relayGid, _ := strconv.Atoi(ru.Gid)
	authdSock := filepath.Join(e.dir, "authd.sock")
	e.start(t, exec.Command(filepath.Join(e.helpers, "cloison_authd/cloison-authd"),
		"-u", apiUser, "-s", authdSock, "-p", pamSvc))

	apiDir := filepath.Join(e.dir, "api")
	_ = os.Mkdir(apiDir, 0o700)
	_ = os.Chown(apiDir, uid, gid)
	// Socket de l'API dans un répertoire à l'utilisateur de l'API, distinct de celui
	// de cloison-authd (seul ce répertoire sera monté dans mgmt).
	runDir := filepath.Join(e.dir, "run")
	_ = os.Mkdir(runDir, 0o755)
	_ = os.Chown(runDir, uid, gid)
	// Flavor : une seule source, le fichier de flavor (à root, lisible par l'API).
	// Sans lui, cloison-secretd se croit Locked et refuse la KEK locale.
	flavorFile := filepath.Join(e.dir, "flavor")
	if err := os.WriteFile(flavorFile, []byte("Flex\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Certificat de l'API : émis par cloison-secretd, lancé en root comme par rc(8).
	e.start(t, e.secretdCmd("-flavor", flavorFile, "-hosts", "localhost", "-os-release", "/var/run/os-release"))
	// Appliance initialisée (compte initial créé sur la console, B29) : sans ce
	// marqueur, l'API répond 503 not_initialized à toute requête.
	marker := filepath.Join(e.dir, "initialized")
	if err := initstate.Write(marker, initstate.Marker{Version: initstate.Version, Account: "zte2einit",
		InitializedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	// État des Enclaves, écrit par root comme le fait l'outil de création, lisible par le
	// groupe de l'API seulement : le code servi le lit sans privilège.
	enclDir := filepath.Join(e.dir, "enclaves")
	e.enclaves = filepath.Join(enclDir, "state.json")
	_ = os.Mkdir(enclDir, 0o750)
	_ = os.Chown(enclDir, 0, gid)
	if err := enclavestate.Write(e.enclaves, &enclavestate.File{Version: enclavestate.Version, UpdatedAt: time.Now(),
		BootID: enclavectl.KernelBootID(), Enclaves: []enclavestate.Enclave{{ID: 0, Name: enclavestate.System, Status: enclavestate.Up},
			{ID: 1, UUID: e2eMgmtUUID, Name: enclavestate.Mgmt, Status: enclavestate.Up, Interfaces: []enclavestate.Interface{{Name: "vtnet1",
				UUID: e2eIfUUID, Selector: &ifsel.Selector{Kind: ifsel.ByOrder}, Source: "default",
				MAC: "52:54:00:12:34:57", Up: true, Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.3.15/24")}}}},
			{ID: 2, Name: enclavestate.Edge, Status: enclavestate.Up}}}); err != nil {
		t.Fatal(err)
	}
	apid := exec.Command(e.apid, "-enclaves", e.enclaves, "-socket", filepath.Join(runDir, "api.sock"), "-socket-group", relayer, "-authd", authdSock,
		"-data", apiDir, "-flavor", flavorFile, "-initialized", marker,
		"-secretd", e.secretSock(), "-os-release", "/var/run/os-release", "-vm-uuid", strings.ToUpper(e2eVMUUID))
	apid.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid),
		Groups: []uint32{uint32(gid), uint32(relayGid)}}}
	e.start(t, apid)
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(filepath.Join(runDir, "api.sock")); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, err := os.Stat(filepath.Join(runDir, "api.sock")); err != nil {
		t.Fatal("cloison-apid n'a pas ouvert son socket")
	}
	// Racine publique écrite par l'API ; sa clé reste chez cloison-secretd.
	pemBytes, err := os.ReadFile(filepath.Join(apiDir, "root.crt"))
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(pemBytes)
	root, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("empreinte de la racine : %s", certinfo.Fingerprint(root.Raw))
	e.root, e.roots = root, x509.NewCertPool()
	e.roots.AddCert(root)
	return e
}

// start lance un démon du banc ; il est arrêté à la fin du test.
func (e *env) start(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	e.created = append(e.created, func() { _ = cmd.Process.Signal(syscall.SIGTERM); _ = cmd.Wait() })
}

// client renvoie un client HTTP qui passe par le socket, comme le relais : en-tête
// PROXY v2 avec l'origine voulue, puis TLS, chaîne vérifiée depuis la racine.
func (e *env) client(origin string, minTLS uint16, maxTLS uint16) *http.Client {
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			c, err := d.DialContext(ctx, "unix", filepath.Join(e.dir, "run", "api.sock"))
			if err != nil {
				return nil, err
			}
			hdr := proxyproto.Encode(netip.AddrPortFrom(netip.MustParseAddr(origin), 40000), netip.MustParseAddrPort("10.0.0.1:443"))
			if _, err := c.Write(hdr); err != nil {
				return nil, err
			}
			tc := tls.Client(c, &tls.Config{
				MinVersion: minTLS, MaxVersion: maxTLS,
				// Vérification standard : chaîne jusqu'à la racine et nom d'hôte (A23 § 7).
				RootCAs: e.roots, ServerName: "localhost",
				VerifyConnection: func(cs tls.ConnectionState) error {
					// Racine en dernier : la CLI l'en tire par son empreinte.
					if len(cs.PeerCertificates) != 3 || !cs.PeerCertificates[2].Equal(e.root) {
						return fmt.Errorf("chaîne de %d certificats, feuille, intermédiaire et racine attendus", len(cs.PeerCertificates))
					}
					return nil
				},
			})
			if err := tc.HandshakeContext(ctx); err != nil {
				c.Close()
				return nil, err
			}
			return tc, nil
		},
	}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

type reply struct {
	code    int
	ctype   string
	header  http.Header
	body    map[string]any
	elapsed time.Duration
}

// rawBody : corps envoyé tel quel, sans passer par encoding/json.
type rawBody []byte

func (e *env) call(t *testing.T, c *http.Client, method, path, token string, body any) reply {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, ok := body.(rawBody)
		if !ok {
			b, _ = json.Marshal(body)
		}
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "https://cloisonos"+apiv0.Base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	start := time.Now()
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s : %v", method, path, err)
	}
	defer resp.Body.Close()
	r := reply{code: resp.StatusCode, ctype: resp.Header.Get("Content-Type"), header: resp.Header, elapsed: time.Since(start)}
	_ = json.NewDecoder(resp.Body).Decode(&r.body)
	return r
}

func login(user, pass, code string) map[string]string {
	return map[string]string{"user": user, "password": pass, "code": code}
}

func TestEndToEnd(t *testing.T) {
	e := setup(t)
	c := e.client("10.20.30.40", tls.VersionTLS13, 0)

	// Attendre une période TOTP neuve (le code d'enrôlement a servi) et son début.
	enrolled := time.Now().Unix() / 30
	for time.Now().Unix()/30 <= enrolled || time.Now().Unix()%30 > 15 {
		time.Sleep(time.Second)
	}

	t.Run("sans session", func(t *testing.T) {
		if r := e.call(t, c, "GET", "/whoami", "", nil); r.code != 401 || r.body["code"] != apiv0.CodeUnauthenticated ||
			r.ctype != apiv0.ProblemType {
			t.Fatalf("%d %s %v", r.code, r.ctype, r.body)
		}
		// État minimal, public (A38.2) : au démarrage, jamais unhealthy, quel que soit
		// l'état du résolveur et de l'heure de la machine de test.
		host, _ := os.Hostname()
		short, _, _ := strings.Cut(host, ".")
		r := e.call(t, c, "GET", "/status", "", nil)
		if r.code != 200 || (r.body["status"] != "healthy" && r.body["status"] != "degraded") || r.body["name"] != short ||
			len(r.body) != 3 || r.header.Get("Cache-Control") != "no-store" {
			t.Fatalf("status : %d %v %v", r.code, r.header, r.body)
		}
		if r := e.call(t, c, "GET", "/status", "inconnu", nil); r.code != 401 || r.body["code"] != apiv0.CodeInvalidToken {
			t.Fatalf("status, jeton inconnu : %d %v", r.code, r.body)
		}
	})
	t.Run("erreurs RFC 9457", func(t *testing.T) {
		for _, c2 := range []struct {
			method, path string
			body         any
			code         int
			kind         string
		}{
			{"GET", "/inconnu", nil, 404, apiv0.CodeNotFound},
			{"PUT", apiv0.PathStatus, nil, 405, apiv0.CodeMethodNotAllowed},
			{"POST", apiv0.PathAutomatic, nil, 405, apiv0.CodeMethodNotAllowed},
			{"POST", apiv0.PathSession, map[string]string{"user": strings.Repeat("a", 5000)}, 413, apiv0.CodePayloadTooLarge},
			{"PUT", "/inconnu", map[string]string{"x": strings.Repeat("a", 64<<10)}, 413, apiv0.CodePayloadTooLarge},
			{"POST", apiv0.PathSession, map[string]string{"user": "a", "transport": "autre"}, 400, apiv0.CodeInvalidField},
		} {
			r := e.call(t, c, c2.method, c2.path, "", c2.body)
			if r.code != c2.code || r.body["code"] != c2.kind || r.ctype != apiv0.ProblemType ||
				r.body["status"] != float64(c2.code) || r.body["type"] != apiv0.TypeOf(c2.kind) {
				t.Errorf("%s %s : %d %s %v", c2.method, c2.path, r.code, r.ctype, r.body)
			}
			if c2.code == 405 && r.header.Get("Allow") == "" {
				t.Errorf("%s %s : sans Allow", c2.method, c2.path)
			}
		}
	})
	t.Run("en-têtes CloisonOS-* (A43)", func(t *testing.T) {
		// Expect: 100-continue avec un corps : le client attend la réponse avant
		// d'envoyer le corps, qu'un 413 ne lit jamais (pas d'écriture coupée).
		tr := c.Transport.(*http.Transport).Clone()
		tr.ExpectContinueTimeout = 10 * time.Second
		c := &http.Client{Transport: tr, Timeout: c.Timeout}
		raw := func(method, path string, body []byte, hdr ...string) (*http.Response, map[string]any) {
			t.Helper()
			req, _ := http.NewRequest(method, "https://cloisonos"+path, bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			if len(body) > 0 {
				req.Header.Set("Expect", "100-continue")
			}
			for i := 0; i+1 < len(hdr); i += 2 {
				req.Header[hdr[i]] = append(req.Header[hdr[i]], hdr[i+1]) // nom tel quel sur le fil
			}
			resp, err := c.Do(req)
			if err != nil {
				t.Fatalf("%s %s : %v", method, path, err)
			}
			defer resp.Body.Close()
			var m map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&m)
			return resp, m
		}
		for _, h := range [][]string{{"CloisonOS-Inconnu", "1"}, {"cloisonos-api-inconnu", "1"},
			{"CloisonOS-ALLOY-Test", "1"}, {"CloisonOS-HTTP-Test", "1"}, {"CloisonOS-API-Version", "2026-12"},
			{"CloisonOS_API_Force_Create", "true"}} {
			for _, path := range []string{apiv0.Base + apiv0.PathStatus, "/"} {
				resp, m := raw("GET", path, nil, h...)
				errs, _ := m["errors"].([]any)
				if resp.StatusCode != 400 || m["code"] != apiv0.CodeInvalidHeader || len(errs) != 1 {
					t.Errorf("%s sur %s : %d %v", h[0], path, resp.StatusCode, m)
				}
			}
		}
		big := []byte(`{"x":"` + strings.Repeat("a", 64<<10) + `"}`)
		// Ancien nom : sans effet, la limite reste 64 Kio ; nouveau nom, casse
		// indifférente : limite ouverte (chemin inconnu ensuite : 404).
		for _, h := range [][]string{{"X-Force-Create", "true"}, {"X-Force-Delete", "true"}} {
			if resp, m := raw("PUT", "/api/inconnu", big, h...); resp.StatusCode != 413 || m["max_bytes"] != float64(64<<10) {
				t.Errorf("%s : %d %v", h[0], resp.StatusCode, m["code"])
			}
		}
		if resp, m := raw("PUT", "/api/inconnu", big, "cloisonos-api-force-create", "TRUE"); resp.StatusCode != 404 {
			t.Errorf("nouveau nom : %d %v", resp.StatusCode, m["code"])
		}
		// CORS jamais ouvert, jamais Vary: Origin, aucune compression (le client
		// demande gzip de lui-même).
		for _, rq := range [][2]string{{"OPTIONS", apiv0.Base + apiv0.PathSession}, {"GET", apiv0.Base + apiv0.PathStatus},
			{"GET", "/"}, {"OPTIONS", "/"}} {
			resp, _ := raw(rq[0], rq[1], nil, "Origin", "https://attaquant.example", "Access-Control-Request-Method", "POST")
			for k := range resp.Header {
				if strings.HasPrefix(strings.ToLower(k), "access-control-") {
					t.Errorf("%s %s : %s", rq[0], rq[1], k)
				}
			}
			if v := strings.ToLower(strings.Join(resp.Header.Values("Vary"), ",")); strings.Contains(v, "origin") ||
				resp.Uncompressed || resp.Header.Get("Content-Encoding") != "" {
				t.Errorf("%s %s : Vary %q, compressé %v", rq[0], rq[1], v, resp.Uncompressed)
			}
			if rq[0] == "OPTIONS" && resp.StatusCode < 400 {
				t.Errorf("préflight %s : %d", rq[1], resp.StatusCode)
			}
		}
	})
	// Corps refusés avant le compteur d'échecs, cloison-authd et le délai plancher
	// (ADR-0041, cloisonos#66) ; plus de dix : la limite des échecs n'est pas touchée.
	t.Run("JSON strict (ADR-0041)", func(t *testing.T) {
		for name, c2 := range map[string]struct{ body, kind, pointer string }{
			"clé en double":      {`{"user":"a","user":"` + alice + `","password":"x","code":"0"}`, apiv0.CodeInvalidBody, "#/user"},
			"clé échappée":       {`{"user":"a","\u0075ser":"b","password":"x","code":"0"}`, apiv0.CodeInvalidBody, "#/user"},
			"UTF-8 invalide":     {"{\"user\":\"a\xff\",\"password\":\"x\",\"code\":\"0\"}", apiv0.CodeInvalidBody, "#/user"},
			"octet nul":          {`{"user":"a\u0000","password":"x","code":"0"}`, apiv0.CodeInvalidBody, "#/user"},
			"champ inconnu":      {`{"user":"a","password":"x","code":"0","admin":true}`, apiv0.CodeInvalidBody, "#/admin"},
			"prototype":          {`{"user":"a","password":"x","code":"0","__proto__":{}}`, apiv0.CodeInvalidBody, "#/__proto__"},
			"profondeur":         {`{"user":` + strings.Repeat("[", 1500) + strings.Repeat("]", 1500) + `}`, apiv0.CodeInvalidBody, "#/user" + strings.Repeat("/0", 15)},
			"null":               {`{"user":null,"password":"x","code":"0"}`, apiv0.CodeInvalidField, "#/user"},
			"nombre":             {`{"user":1,"password":"x","code":"0"}`, apiv0.CodeInvalidField, "#/user"},
			"phrase absente":     {`{"user":"` + alice + `","code":"0"}`, apiv0.CodeInvalidField, "#/password"},
			"phrase trop longue": {`{"user":"` + alice + `","password":"` + strings.Repeat("é", 129) + `","code":"0"}`, apiv0.CodeInvalidField, "#/password"},
			"compte de 33":       {`{"user":"` + strings.Repeat("a", 33) + `","password":"x","code":"0"}`, apiv0.CodeInvalidField, "#/user"},
		} {
			r := e.call(t, c, "POST", apiv0.PathSession, "", rawBody(c2.body))
			errs, _ := r.body["errors"].([]any)
			if r.code != 400 || r.body["code"] != c2.kind || len(errs) != 1 || errs[0].(map[string]any)["pointer"] != c2.pointer ||
				r.elapsed > time.Second {
				t.Errorf("%s : %d %v en %v", name, r.code, r.body, r.elapsed)
			}
		}
	})
	t.Run("TLS 1.2 refusé", func(t *testing.T) {
		_, err := e.client("10.20.30.40", tls.VersionTLS12, tls.VersionTLS12).Get("https://cloisonos" + apiv0.Base + apiv0.PathStatus)
		if err == nil {
			t.Fatal("poignée de main TLS 1.2 acceptée")
		}
	})
	t.Run("origine hors des plages d'administration", func(t *testing.T) {
		for _, o := range []string{"198.51.100.9", "2001:db8::9"} {
			if _, err := e.client(o, tls.VersionTLS13, 0).Get("https://cloisonos" + apiv0.Base + apiv0.PathStatus); err == nil {
				t.Fatalf("%s : connexion acceptée", o)
			}
		}
	})
	t.Run("sans en-tête PROXY", func(t *testing.T) {
		conn, err := net.Dial("unix", filepath.Join(e.dir, "run", "api.sock"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		tc := tls.Client(conn, &tls.Config{RootCAs: e.roots, ServerName: "localhost", MinVersion: tls.VersionTLS13})
		_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
		if err := tc.Handshake(); err == nil {
			t.Fatal("TLS sans en-tête PROXY accepté")
		}
	})

	var token string
	code := totpCode(e.secret[alice], time.Now())
	t.Run("membre, TOTP", func(t *testing.T) {
		r := e.call(t, c, "POST", "/session", "", login(alice, e.pass[alice], code))
		if r.code != 201 || r.body["second_factor"] != "totp" {
			t.Fatalf("%d %v", r.code, r.body["code"])
		}
		if r.elapsed < 1500*time.Millisecond {
			t.Fatalf("réponse en %v, sous le plancher", r.elapsed)
		}
		token, _ = r.body["token"].(string)
	})
	t.Run("whoami et status", func(t *testing.T) {
		r := e.call(t, c, "GET", "/whoami", token, nil)
		if r.code != 200 || r.body["user"] != alice {
			t.Fatalf("whoami %d %v", r.code, r.body)
		}
		r = e.call(t, c, "GET", "/status", token, nil)
		if r.code != 200 || r.body["time_sync"] == nil || r.body["dns"] == nil || r.body["components"] == nil {
			t.Fatalf("status %d %v", r.code, r.body)
		}
		if id, err := os.ReadFile("/etc/machine-id"); err == nil && r.body["machine_id"] != strings.TrimSpace(string(id)) {
			t.Fatalf("machine_id %v", r.body["machine_id"])
		}
		if r.body["vm_uuid"] != e2eVMUUID {
			t.Fatalf("vm_uuid %v", r.body["vm_uuid"])
		}
	})
	t.Run("Enclaves et interfaces", func(t *testing.T) {
		if fi, err := os.Stat(e.enclaves); err != nil || fi.Mode().Perm() != 0o640 {
			t.Fatalf("fichier d'état : %v %v", fi, err)
		}
		r := e.call(t, c, "GET", "/enclaves", token, nil)
		if items, _ := r.body["items"].([]any); r.code != 200 || len(items) != 3 {
			t.Fatalf("%d %v", r.code, r.body)
		}
		r = e.call(t, c, "GET", "/enclaves/"+strings.ToUpper(strings.ReplaceAll(e2eMgmtUUID, "-", "")), token, nil)
		if st, _ := r.body["status"].(map[string]any); r.code != 200 || r.body["name"] != "mgmt" || r.body["uuid"] != e2eMgmtUUID || st["state"] != "up" {
			t.Fatalf("%d %v", r.code, r.body)
		}
		r = e.call(t, c, "GET", "/interfaces/"+e2eIfUUID, token, nil)
		if enc, _ := r.body["enclave"].(map[string]any); r.code != 200 || enc["name"] != "mgmt" || r.body["name"] != "vtnet1" {
			t.Fatalf("%d %v", r.code, r.body)
		}
		st, _ := r.body["status"].(map[string]any)
		if sel, _ := st["selector"].(map[string]any); len(sel) != 1 || fmt.Sprint(sel["by_order"]) != "0" || st["source"] != "default" {
			t.Fatalf("%v", r.body)
		}
		for _, p := range []string{"/enclaves", "/enclaves/mgmt", "/interfaces", "/interfaces/vtnet1"} {
			if r := e.call(t, c, "GET", p, "", nil); r.code != 401 {
				t.Errorf("%s sans session : %d", p, r.code)
			}
			if r := e.call(t, c, "DELETE", p, token, nil); r.code != 405 || r.header.Get("Allow") != "GET, HEAD" {
				t.Errorf("DELETE %s : %d %v", p, r.code, r.header)
			}
		}
		r = e.call(t, c, "GET", "/status", token, nil)
		if comp, _ := r.body["components"].(map[string]any); comp["enclaves"] != "healthy" {
			t.Errorf("status : %v", r.body)
		}
		// Fichier retiré, puis invalide : jamais une liste d'interfaces vide.
		good, err := os.ReadFile(e.enclaves)
		if err != nil {
			t.Fatal(err)
		}
		_ = os.Rename(e.enclaves, e.enclaves+".hors")
		if r := e.call(t, c, "GET", "/interfaces", token, nil); r.code != 503 || r.body["code"] != apiv0.CodeEnclavesUnavailable {
			t.Errorf("sans fichier : %d %v", r.code, r.body)
		}
		if r := e.call(t, c, "GET", "/enclaves", token, nil); r.code != 200 {
			t.Errorf("sans fichier : %d %v", r.code, r.body)
		}
		_ = os.Rename(e.enclaves+".hors", e.enclaves)
		_ = os.WriteFile(e.enclaves, []byte("{"), 0o640)
		if r := e.call(t, c, "GET", "/enclaves", token, nil); r.code != 503 || r.body["code"] != apiv0.CodeEnclavesUnavailable {
			t.Errorf("fichier invalide : %d %v", r.code, r.body)
		}
		// Fichier d'un autre démarrage, reconnu au kern.boot_id lu par l'API sans privilège.
		boot := enclavectl.KernelBootID()
		if boot == "" {
			t.Fatal("kern.boot_id illisible")
		}
		_ = os.WriteFile(e.enclaves, bytes.Replace(good, []byte(boot), []byte(strings.Repeat("0", 32)), 1), 0o640)
		if r := e.call(t, c, "GET", "/interfaces", token, nil); r.code != 503 || r.body["code"] != apiv0.CodeEnclavesUnavailable {
			t.Errorf("fichier périmé : %d %v", r.code, r.body)
		}
		if r := e.call(t, c, "GET", "/enclaves/mgmt", token, nil); r.code != 200 || fmt.Sprint(r.body["status"]) != "map[state:unknown]" || r.body["uuid"] != nil {
			t.Errorf("fichier périmé : %d %v", r.code, r.body)
		}
		_ = os.WriteFile(e.enclaves, good, 0o640)
	})
	t.Run("spécification OpenAPI", func(t *testing.T) {
		if r := e.call(t, c, "GET", apiv0.PathOpenAPI, "", nil); r.code != 401 || r.body["code"] != apiv0.CodeUnauthenticated {
			t.Fatalf("sans session : %d %v", r.code, r.body)
		}
		req, _ := http.NewRequest("GET", "https://cloisonos"+apiv0.Base+apiv0.PathOpenAPI, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-store" || !bytes.Equal(b, apispec.OpenAPIJSON) {
			t.Fatalf("%d %q, %d octets", resp.StatusCode, resp.Header.Get("Cache-Control"), len(b))
		}
	})

	refused := func(t *testing.T, r reply) {
		t.Helper()
		if r.code != 401 || r.body["code"] != apiv0.CodeAuthenticationFailed || r.ctype != apiv0.ProblemType {
			t.Fatalf("%d %v", r.code, r.body)
		}
		if r.elapsed < 1500*time.Millisecond {
			t.Fatalf("refus en %v, sous le plancher", r.elapsed)
		}
	}
	t.Run("TOTP rejoué", func(t *testing.T) {
		refused(t, e.call(t, c, "POST", "/session", "", login(alice, e.pass[alice], code)))
	})
	t.Run("phrase fausse", func(t *testing.T) {
		refused(t, e.call(t, c, "POST", "/session", "", login(alice, "fausse", totpCode(e.secret[alice], time.Now().Add(30*time.Second)))))
	})
	t.Run("code de secours", func(t *testing.T) {
		r := e.call(t, c, "POST", "/session", "", login(alice, e.pass[alice], e.recovery[alice][0]))
		if r.code != 201 || r.body["second_factor"] != "recovery" || r.body["recovery_codes_left"] != float64(9) {
			t.Fatalf("%d %v", r.code, r.body)
		}
		refused(t, e.call(t, c, "POST", "/session", "", login(alice, e.pass[alice], e.recovery[alice][0])))
	})
	t.Run("hors du groupe", func(t *testing.T) {
		before := run(t, "", filepath.Join(e.helpers, "pam_cloison_totp/cloison-totp"), "status", bob)
		refused(t, e.call(t, c, "POST", "/session", "", login(bob, e.pass[bob], totpCode(e.secret[bob], time.Now()))))
		if after := run(t, "", filepath.Join(e.helpers, "pam_cloison_totp/cloison-totp"), "status", bob); after != before {
			t.Fatal("second facteur du compte hors groupe modifié")
		}
	})
	t.Run("compte inconnu", func(t *testing.T) {
		refused(t, e.call(t, c, "POST", "/session", "", login("zte2einconnu", "x", "123456")))
	})
	t.Run("déconnexion", func(t *testing.T) {
		if r := e.call(t, c, "DELETE", "/session", token, nil); r.code != 204 {
			t.Fatalf("%d", r.code)
		}
		if r := e.call(t, c, "GET", "/whoami", token, nil); r.code != 401 {
			t.Fatalf("jeton accepté après déconnexion : %d", r.code)
		}
	})
	t.Run("limitation par origine", func(t *testing.T) {
		other := e.client("172.16.5.6", tls.VersionTLS13, 0)
		for i := 0; i < 10; i++ {
			e.call(t, other, "POST", "/session", "", login("zte2epersonne", "x", "000000"))
		}
		if r := e.call(t, other, "POST", "/session", "", login(alice, e.pass[alice], e.recovery[alice][1])); r.code != 429 {
			t.Fatalf("11e essai de la même origine : %d", r.code)
		}
		if r := e.call(t, c, "POST", "/session", "", login(alice, e.pass[alice], e.recovery[alice][1])); r.code != 201 {
			t.Fatalf("autre origine bloquée : %d", r.code)
		}
	})
	t.Run("audit sans secret", func(t *testing.T) {
		time.Sleep(time.Second)
		logb, err := os.ReadFile("/var/log/auth.log")
		if err != nil {
			t.Skip("journal auth.log illisible")
		}
		log := string(logb)
		for _, want := range []string{"event=session.opened user=" + alice + " origin=10.20.30.40 factor=totp",
			"event=request.refused cause=duplicate_key route=\"POST /session\" origin=10.20.30.40",
			"event=request.refused cause=unknown_field", "event=request.refused cause=nul_byte",
			"event=recovery_code.used user=" + alice, "event=session.refused user=" + bob,
			"event=session.limited user=" + alice + " origin=172.16.5.6", "event=session.closed user=" + alice} {
			if !strings.Contains(log, want) {
				t.Errorf("audit sans %q", want)
			}
		}
		for _, secret := range []string{e.pass[alice], e.pass[bob], e.recovery[alice][0], token} {
			if secret != "" && strings.Contains(log, secret) {
				t.Fatal("secret présent dans le journal")
			}
		}
	})
	t.Run("refus sans module FIPS", func(t *testing.T) {
		cmd := exec.Command(e.apid, "-socket", filepath.Join(e.dir, "fips.sock"))
		cmd.Env = append(os.Environ(), "GODEBUG=fips140=off")
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "FIPS 140-3 inactif") {
			t.Fatalf("%v %s", err, out)
		}
	})
	t.Run("refus de tourner en root", func(t *testing.T) {
		out, err := exec.Command(e.apid, "-socket", filepath.Join(e.dir, "root.sock")).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "refus de tourner en root") {
			t.Fatalf("%v %s", err, out)
		}
	})
}
