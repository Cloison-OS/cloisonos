// SPDX-License-Identifier: BSD-2-Clause

//go:build e2e && freebsd

// Parcours de la CLI à travers le relais (cloisonos#24) : le vrai binaire cloison,
// lancé sans privilège, joint cloison-relayd en TCP ; le relais transmet au socket
// de cloison-apid, qui termine le TLS et interroge le vrai cloison-authd.
package e2e

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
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

	"github.com/Cloison-OS/cloisonos/internal/relay"
	"github.com/Cloison-OS/cloisonos/internal/tlscert"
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

// cli lance le binaire cloison sous l'utilisateur nobody, identifiants sur
// l'entrée standard (-stdin) : rien de secret en argument ni dans l'environnement.
func cli(t *testing.T, bin, addr, fingerprint, input string, args ...string) cliRun {
	t.Helper()
	nobody, err := user.Lookup("nobody")
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.Atoi(nobody.Uid)
	gid, _ := strconv.Atoi(nobody.Gid)
	cmd := exec.Command(bin, append([]string{"-api", addr, "-fingerprint", fingerprint, "-stdin"}, args...)...)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.Dir = "/"
	cmd.Stdin = strings.NewReader(input)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	start := time.Now()
	err = cmd.Run()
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

	run := func(t *testing.T, input string, args ...string) cliRun {
		t.Helper()
		return cli(t, bin, addr, e.fingerprint, input, args...)
	}
	creds := func(pass, code string) string { return pass + "\n" + code + "\n" }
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
		// La clé TLS n'est lisible que par l'utilisateur de l'API.
		key := filepath.Join(e.dir, "api", "api.key")
		fi, err := os.Stat(key)
		au, _ := user.Lookup(apiUser)
		if err != nil || fi.Mode().Perm() != 0o600 || strconv.Itoa(int(fi.Sys().(*syscall.Stat_t).Uid)) != au.Uid {
			t.Fatalf("droits de la clé TLS : %v %v", fi.Mode(), err)
		}
		if exec.Command("su", "-m", relayer, "-c", "cat "+key).Run() == nil {
			t.Fatal("clé TLS lisible par l'utilisateur du relais")
		}
	})
	t.Run("TLS 1.2 refusé à travers le relais", func(t *testing.T) {
		pinned := func(min, max uint16) error {
			c, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, &tls.Config{
				MinVersion: min, MaxVersion: max, InsecureSkipVerify: true, // épinglage ci-dessous
				VerifyConnection: func(cs tls.ConnectionState) error {
					if tlscert.Fingerprint(cs.PeerCertificates[0].Raw) != e.fingerprint {
						return errors.New("empreinte inattendue")
					}
					return nil
				}})
			if err == nil {
				c.Close()
			}
			return err
		}
		// Le refus vient de l'API (alerte TLS), pas d'une coupure du relais.
		if err := pinned(tls.VersionTLS12, tls.VersionTLS12); err == nil || !strings.Contains(err.Error(), "protocol version") {
			t.Fatalf("TLS 1.2 : %v", err)
		}
		// Le certificat vu à travers le relais est bien celui de l'API.
		if err := pinned(tls.VersionTLS13, 0); err != nil {
			t.Fatalf("TLS 1.3 : %v", err)
		}
	})
	t.Run("empreinte inattendue", func(t *testing.T) {
		other := "00" + e.fingerprint[2:]
		if strings.HasPrefix(e.fingerprint, "00") {
			other = "FF" + e.fingerprint[2:]
		}
		r := cli(t, bin, addr, other, creds(e.pass[alice], e.recovery[alice][9]), "-user", alice, "status")
		if r.code != 1 || !strings.Contains(r.errOut, "empreinte du certificat de l'API inattendue") ||
			!strings.Contains(r.errOut, e.fingerprint) {
			t.Fatalf("code %d", r.code)
		}
	})
	t.Run("session : whoami, status, logout", func(t *testing.T) {
		r := run(t, creds(e.pass[alice], totpCode(e.secret[alice], time.Now()))+"whoami\nstatus\nlogout\n", "-user", alice, "login")
		if r.code != 0 {
			t.Fatalf("code %d", r.code)
		}
		for _, want := range []string{"Compte         : " + alice, "Second facteur : TOTP", "Produit : ", "Heure   : ", "DNS     : "} {
			if !strings.Contains(r.out, want) {
				t.Errorf("sortie sans %q", want)
			}
		}
		if !strings.Contains(r.errOut, "Session ouverte pour "+alice) || !strings.Contains(r.errOut, "Session fermée.") {
			t.Error("ouverture ou fermeture non annoncée")
		}
		if r.elapsed < 1500*time.Millisecond {
			t.Errorf("connexion en %v, sous le plancher", r.elapsed)
		}
	})
	t.Run("commande seule, code de secours", func(t *testing.T) {
		// Le compte saisi à l'invite ; le code de secours sert de second facteur.
		r := run(t, alice+"\n"+creds(e.pass[alice], e.recovery[alice][0]), "-json", "whoami")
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
	})
	t.Run("code de secours rejoué", func(t *testing.T) {
		refused(t, run(t, creds(e.pass[alice], e.recovery[alice][0]), "-user", alice, "status"))
	})
	t.Run("phrase fausse", func(t *testing.T) {
		refused(t, run(t, creds("fausse", e.recovery[alice][1]), "-user", alice, "status"))
	})
	t.Run("TOTP faux", func(t *testing.T) {
		refused(t, run(t, creds(e.pass[alice], "000000"), "-user", alice, "status"))
	})
	t.Run("compte inconnu", func(t *testing.T) {
		refused(t, run(t, creds("x", "123456"), "-user", "zte2einconnu", "status"))
	})
	t.Run("hors du groupe", func(t *testing.T) {
		// Comme le compte initial : identifiants valides, mais pas membre de cloison-admin.
		refused(t, run(t, creds(e.pass[bob], totpCode(e.secret[bob], time.Now())), "-user", bob, "status"))
	})
	t.Run("limitation par origine", func(t *testing.T) {
		// Cinq refus plus haut ; cinq de plus, puis même des identifiants valides sont limités.
		for i := 0; i < 5; i++ {
			refused(t, run(t, creds("x", "000000"), "-user", "zte2epersonne", "status"))
		}
		r := run(t, creds(e.pass[alice], e.recovery[alice][2]), "-user", alice, "status")
		if r.code != 1 || !strings.Contains(r.errOut, "Trop d'essais.") || !strings.Contains(r.errOut, "Nouvel essai possible dans ") {
			t.Fatalf("code %d, limitation attendue", r.code)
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
