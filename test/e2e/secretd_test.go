// SPDX-License-Identifier: BSD-2-Clause

//go:build e2e && freebsd

package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io/fs"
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

	"github.com/Cloison-OS/cloisonos/internal/proxyproto"
)

func (e *env) secretSock() string { return filepath.Join(e.dir, "secretd.sock") }

// secretdCmd prépare cloison-secretd, à lancer en root ; ses répertoires sont créés à
// son utilisateur, comme par l'image.
func (e *env) secretdCmd(args ...string) *exec.Cmd {
	uid, gid := ids(secretUser)
	for _, d := range []string{"secretd", "secretd-key"} {
		p := filepath.Join(e.dir, d)
		if os.Mkdir(p, 0o700) == nil {
			_ = os.Chown(p, uid, gid)
		}
	}
	return exec.Command(e.secretd, append([]string{"-socket", e.secretSock(), "-api-user", apiUser, "-user", secretUser,
		"-data", filepath.Join(e.dir, "secretd"), "-local-key-dir", filepath.Join(e.dir, "secretd-key")}, args...)...)
}

func ids(name string) (uid, gid int) {
	u, err := user.Lookup(name)
	if err != nil {
		return -1, -1
	}
	uid, _ = strconv.Atoi(u.Uid)
	gid, _ = strconv.Atoi(u.Gid)
	return uid, gid
}

func as(cmd *exec.Cmd, uid, gid int) *exec.Cmd {
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{uint32(gid)}}}
	return cmd
}

// ask parle au socket sous une identité donnée, par nc(1).
func (e *env) ask(uid, gid int, req string) string {
	cmd := as(exec.Command("/usr/bin/nc", "-N", "-w", "10", "-U", e.secretSock()), uid, gid)
	cmd.Stdin = strings.NewReader(req)
	out, _ := cmd.CombinedOutput()
	return string(out)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 400 {
		if ok() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("attente dépassée : %s", what)
}

// served rend la chaîne servie par l'API, nil si elle ne répond pas.
func (e *env) served() []*x509.Certificate {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := new(net.Dialer).DialContext(ctx, "unix", filepath.Join(e.dir, "run", "api.sock"))
	if err != nil {
		return nil
	}
	defer c.Close()
	_, _ = c.Write(proxyproto.Encode(netip.MustParseAddrPort("10.0.0.2:4000"), netip.MustParseAddrPort("10.0.0.1:443")))
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true}) // la chaîne est contrôlée par l'appelant
	if tc.HandshakeContext(ctx) != nil {
		return nil
	}
	return tc.ConnectionState().PeerCertificates
}

// cloison-secretd et cloison-apid séparés (cloisonos#9) : droits, identité du pair,
// fichiers, pannes et reprises, dans tous les ordres.
func TestSecretd(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("à lancer en root sur un FreeBSD de test")
	}
	e := &env{apid: os.Getenv("E2E_APID"), secretd: os.Getenv("E2E_SECRETD")}
	if e.apid == "" || e.secretd == "" {
		t.Fatal("E2E_APID et E2E_SECRETD requis")
	}
	t.Cleanup(func() {
		for i := len(e.created) - 1; i >= 0; i-- {
			e.created[i]()
		}
	})
	dir, err := os.MkdirTemp("", "cloison-e2e-")
	if err != nil {
		t.Fatal(err)
	}
	e.dir = dir
	_ = os.Chmod(dir, 0o755)
	e.created = append(e.created, func() { _ = os.RemoveAll(dir) })
	for _, u := range []string{apiUser, secretUser} {
		run(t, "", "pw", "useradd", u, "-d", "/nonexistent", "-s", "/usr/sbin/nologin")
		e.created = append(e.created, func() { _ = exec.Command("pw", "userdel", u).Run() })
	}
	apiUID, apiGID := ids(apiUser)
	secUID, secGID := ids(secretUser)
	for _, d := range []string{"api", "run"} {
		_ = os.Mkdir(filepath.Join(dir, d), 0o700)
		_ = os.Chown(filepath.Join(dir, d), apiUID, apiGID)
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Écriture interrompue : effacée au démarrage de l'API (contrôle « fichiers »).
	orphan := write("api/.tmp-1234567890", "{")
	_ = os.Chown(orphan, apiUID, apiGID)
	flavorFile := write("flavor", "Flex\n")
	osRelease := write("os-release", "VERSION_ID=\"1.0\"\n")
	apiArgs := []string{"-socket", filepath.Join(dir, "run", "api.sock"), "-data", filepath.Join(dir, "api"), "-flavor", flavorFile,
		"-secretd", e.secretSock(), "-initialized", filepath.Join(dir, "absent"), "-os-release", osRelease}

	launch := func(cmd *exec.Cmd) *exec.Cmd {
		t.Helper()
		e.start(t, cmd)
		return cmd
	}
	secretd := func() *exec.Cmd {
		return launch(e.secretdCmd("-flavor", flavorFile, "-hosts", "localhost,192.0.2.0/24", "-os-release", osRelease))
	}
	api := func() *exec.Cmd { return launch(as(exec.Command(e.apid, apiArgs...), apiUID, apiGID)) }
	kill := func(c *exec.Cmd, s syscall.Signal) { _ = c.Process.Signal(s); _ = c.Wait() }

	// L'API d'abord : elle attend, sans ouvrir son socket.
	a := api()
	time.Sleep(1500 * time.Millisecond)
	if _, err := os.Stat(filepath.Join(dir, "run", "api.sock")); err == nil {
		t.Fatal("API ouverte sans certificat")
	}
	s := secretd()
	waitFor(t, "API servie", func() bool { return e.served() != nil })
	first := e.served()
	if len(first) != 3 || strings.Join(first[0].DNSNames, ",") != "localhost" {
		t.Fatalf("chaîne servie : %d certificats", len(first))
	}
	if d := first[0].NotAfter.Sub(first[0].NotBefore); d != 7*24*time.Hour {
		t.Fatalf("durée du certificat de l'API : %v", d)
	}

	t.Run("processus", func(t *testing.T) {
		out := strings.Fields(run(t, "", "ps", "-o", "uid=", "-o", "svuid=", "-o", "gid=", "-o", "state=", "-p", strconv.Itoa(s.Process.Pid)))
		if len(out) != 4 || out[0] != strconv.Itoa(secUID) || out[1] != out[0] || out[2] != strconv.Itoa(secGID) || !strings.Contains(out[3], "C") {
			t.Fatalf("uid, uid sauvé, gid, état : %v (C : mode capacité)", out)
		}
		if out := run(t, "", "procstat", "-f", strconv.Itoa(s.Process.Pid)); strings.Contains(out, "TCP") || strings.Contains(out, "UDP") {
			t.Fatalf("descripteur réseau :\n%s", out)
		}
	})
	t.Run("socket", func(t *testing.T) {
		fi, err := os.Stat(e.secretSock())
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		if fi.Mode().Perm() != 0o660 || st.Uid != 0 || int(st.Gid) != apiGID {
			t.Fatalf("%v %d:%d", fi.Mode(), st.Uid, st.Gid)
		}
		chain := "CLOISON-SECRETD/1 API-CHAIN 0\n"
		if got := e.ask(65534, 65534, chain); strings.Contains(got, "CLOISON-SECRETD") {
			t.Fatalf("nobody a joint le démon : %q", got)
		}
		// Passé les droits du fichier (root, ou un autre uid du groupe) : le noyau dit qui parle.
		for _, uid := range []int{0, 65534, secUID} {
			if got := e.ask(uid, apiGID, chain); got != "CLOISON-SECRETD/1 REFUSED denied\n" {
				t.Fatalf("uid %d : %q", uid, got)
			}
		}
		if got := e.ask(apiUID, apiGID, chain); !strings.HasPrefix(got, "CLOISON-SECRETD/1 OK ") {
			t.Fatalf("API : %q", got)
		}
		for _, op := range []string{"KEK", "DEK", "CA-KEY", "SIGN"} {
			if got := e.ask(apiUID, apiGID, "CLOISON-SECRETD/1 "+op+" 0\n"); got != "CLOISON-SECRETD/1 REFUSED operation\n" {
				t.Fatalf("%s : %q", op, got)
			}
		}
	})
	t.Run("fichiers", func(t *testing.T) {
		for root, uid := range map[string]int{"secretd": secUID, "secretd-key": secUID, "api": apiUID} {
			_ = filepath.WalkDir(filepath.Join(dir, root), func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					t.Fatal(err)
				}
				fi, _ := d.Info()
				if int(fi.Sys().(*syscall.Stat_t).Uid) != uid {
					t.Errorf("%s n'est pas à %d", p, uid)
				}
				if d.IsDir() {
					return nil
				}
				if d.Name() != "root.crt" && (root == "api" || fi.Mode().Perm() != 0o600) {
					t.Errorf("%s inattendu, ou en %o", p, fi.Mode().Perm())
				}
				b, _ := os.ReadFile(p)
				if d.Name() != "root.crt" && (bytes.Contains(b, []byte("PRIVATE KEY")) || bytes.Contains(b, []byte("\x06\x05\x2b\x81\x04\x00\x22"))) {
					t.Errorf("%s : clé en clair", p)
				}
				return nil
			})
		}
		if as(exec.Command("/bin/ls", filepath.Join(dir, "secretd")), apiUID, apiGID).Run() == nil {
			t.Error("l'API lit le répertoire de cloison-secretd")
		}
	})
	t.Run("panne et reprise", func(t *testing.T) {
		kill(s, syscall.SIGKILL)
		if c := e.served(); len(c) != 3 || !c[0].Equal(first[0]) {
			t.Fatal("API muette sans cloison-secretd")
		}
		// Relance de l'API pendant la panne : elle attend, puis reprend seule.
		kill(a, syscall.SIGTERM)
		a = api()
		time.Sleep(1200 * time.Millisecond)
		if e.served() != nil {
			t.Fatal("API servie sans certificat")
		}
		// Le vieux socket est remplacé.
		s = secretd()
		waitFor(t, "reprise", func() bool { return e.served() != nil })
		c := e.served()
		if !c[2].Equal(first[2]) || !c[1].Equal(first[1]) || c[0].Equal(first[0]) {
			t.Fatal("racine ou intermédiaire changés, ou certificat non renouvelé")
		}
	})
	t.Run("rotation", func(t *testing.T) {
		kill(s, syscall.SIGTERM)
		write("os-release", "VERSION_ID=\"1.1\"\n")
		s = secretd()
		ks := filepath.Join(dir, "secretd", "seal", "keystore.json")
		waitFor(t, "rotation", func() bool { b, _ := os.ReadFile(ks); return bytes.Contains(b, []byte(`"generation": 2`)) })
		waitFor(t, "service", func() bool {
			return strings.HasPrefix(e.ask(apiUID, apiGID, "CLOISON-SECRETD/1 API-CHAIN 0\n"), "CLOISON-SECRETD/1 OK ")
		})
		b, _ := os.ReadFile(filepath.Join(dir, "secretd", "root.crt"))
		blk, _ := pem.Decode(b)
		if blk == nil || !bytes.Equal(blk.Bytes, first[2].Raw) {
			t.Fatal("racine changée par la rotation")
		}
	})
	t.Run("Locked", func(t *testing.T) {
		kill(s, syscall.SIGTERM)
		cmd := e.secretdCmd("-flavor", write("flavor-locked", "Locked\n"), "-hosts", "localhost", "-os-release", osRelease)
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "KEK locale refusée en Locked") {
			t.Fatalf("%v : %s", err, out)
		}
	})
}
