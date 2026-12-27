// SPDX-License-Identifier: BSD-2-Clause

package cli

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/session"
	"github.com/Cloison-OS/cloisonos/internal/tokenstore"
)

func (b *bench) profiles(t *testing.T) tokenstore.Profiles {
	t.Helper()
	pf, err := tokenstore.Store{Dir: b.dir}.LoadProfiles()
	if err != nil {
		t.Fatal(err)
	}
	return pf
}

func (b *bench) profileFile() string { return filepath.Join(b.dir, "profiles.json") }

func (b *bench) profileDir(name string) string { return filepath.Join(b.dir, "profiles", name) }

func noSecret(t *testing.T, raw []byte) {
	t.Helper()
	for _, secret := range []string{goodPass, goodCode, recovery, "token", "Bearer"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("secret ou jeton dans le fichier de profils :\n%s", raw)
		}
	}
}

// Premier login réussi avec -api et -fingerprint : profil créé, nommé d'après le
// certificat, devenu courant, compte par défaut gardé ; ensuite, aucune option.
func TestProfileCreatedAtFirstLogin(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	r := b.run(goodPass+"\n"+goodCode+"\n", "-user", "alice", "login")
	want := "Profil localhost créé et devenu le profil courant (API " + b.addr + ", nom vérifié 127.0.0.1, compte alice)"
	if r.code != ExitOK || !strings.Contains(r.errOut, want) {
		t.Fatalf("login : code %d\n%s", r.code, r.errOut)
	}
	// Le profil est annoncé en dernier, après la session et la racine.
	if i, j := strings.Index(r.errOut, "Racine de l'appliance enregistrée"), strings.Index(r.errOut, "Profil localhost créé"); i < 0 || j < i {
		t.Fatalf("ordre des messages :\n%s", r.errOut)
	}
	fi, err := os.Stat(b.profileFile())
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("fichier de profils : %v %v", fi, err)
	}
	if di, _ := os.Stat(b.profileDir("localhost")); di == nil || di.Mode().Perm() != 0o700 {
		t.Fatal("répertoire du profil absent ou ouvert")
	}
	raw, _ := os.ReadFile(b.profileFile())
	noSecret(t, raw)
	var got struct {
		Version  int                       `json:"version"`
		Current  string                    `json:"current"`
		Profiles map[string]map[string]any `json:"profiles"`
	}
	if json.Unmarshal(raw, &got) != nil || got.Version != 1 || got.Current != "localhost" || len(got.Profiles) != 1 {
		t.Fatalf("fichier de profils :\n%s", raw)
	}
	p := got.Profiles["localhost"]
	if len(p) != 4 || p["api"] != b.addr || p["server_name"] != "127.0.0.1" || p["fingerprint"] != b.pin || p["user"] != "alice" {
		t.Fatalf("profil : %v", p)
	}
	if !exists(b.file(t)) {
		t.Fatal("session hors du répertoire du profil")
	}
	if files, _ := filepath.Glob(filepath.Join(b.dir, "session-*")); len(files) != 0 {
		t.Fatalf("session rangée par adresse : %v", files)
	}

	// Ensuite : ni -api, ni -fingerprint, ni -user ; hors terminal, la session suffit.
	b.bare, b.tty = true, false
	for _, cmd := range []string{"whoami", "status"} {
		if r = b.run("", cmd); r.code != ExitOK || r.errOut != "" {
			t.Fatalf("%s sans option : code %d\n%s", cmd, r.code, r.errOut)
		}
	}
	// Nouveau login : compte du profil, sans le demander.
	b.tty = true
	r = b.run(goodPass+"\n"+goodCode+"\n", "login")
	if r.code != ExitOK || strings.Contains(r.errOut, "Compte : ") || !strings.Contains(r.errOut, "Compte du profil localhost : alice") ||
		strings.Contains(r.errOut, "créé") {
		t.Fatalf("login sans option : code %d\n%s", r.code, r.errOut)
	}
	if r = b.run("", "logout"); r.code != ExitOK {
		t.Fatalf("logout : code %d\n%s", r.code, r.errOut)
	}
	// Le profil survit à logout.
	if pf := b.profiles(t); pf.Current != "localhost" {
		t.Fatalf("profil perdu après logout : %+v", pf)
	}
}

// Premier contact refusé : aucun profil n'est créé.
func TestProfileNotCreatedOnFailure(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	if r := b.run("fausse\n"+goodCode+"\n", "-user", "alice", "login"); r.code != ExitFailure {
		t.Fatalf("code %d\n%s", r.code, r.errOut)
	}
	if exists(b.profileFile()) || exists(filepath.Join(b.dir, "profiles")) {
		t.Fatal("profil créé malgré un refus")
	}
	b.bare = true
	r := b.run("", "status")
	if r.code != ExitUsage || !strings.Contains(r.errOut, "-api est obligatoire") || !strings.Contains(r.errOut, "crée le profil") {
		t.Fatalf("sans profil : code %d\n%s", r.code, r.errOut)
	}
}

// Deux appliances, deux profils : sessions séparées, priorité des sources,
// profile use.
func TestProfilesPriority(t *testing.T) {
	one := newBench(t, session.DefaultTTL)
	two := newBench(t, session.DefaultTTL)
	two.dir, two.profile = one.dir, "localhost-2"
	one.login(t)
	two.login(t)
	pf := one.profiles(t)
	if len(pf.Profiles) != 2 || pf.Current != "localhost-2" || pf.Profiles["localhost-2"].API != two.addr {
		t.Fatalf("profils : %+v", pf)
	}
	if !exists(one.file(t)) || !exists(two.file(t)) {
		t.Fatal("une session par profil attendue")
	}
	// run lance une commande sans adresse ni ancre, hors terminal, et compte les
	// connexions reçues par chaque API.
	run := func(vars map[string]string, args ...string) (int32, int32, result) {
		t.Helper()
		c1, c2 := one.conns.Load(), two.conns.Load()
		one.bare, one.tty, one.vars = true, false, vars
		defer func() { one.bare, one.tty, one.vars = false, true, nil }()
		r := one.run("", args...)
		return one.conns.Load() - c1, two.conns.Load() - c2, r
	}
	check := func(what string, wantOne bool, vars map[string]string, args ...string) {
		t.Helper()
		n1, n2, r := run(vars, args...)
		if r.code != ExitOK || (wantOne && (n1 != 1 || n2 != 0)) || (!wantOne && (n1 != 0 || n2 != 1)) {
			t.Fatalf("%s : code %d, connexions %d et %d\n%s", what, r.code, n1, n2, r.errOut)
		}
	}
	check("profil courant", false, nil, "whoami")
	check("CLOISON_PROFILE", true, map[string]string{"CLOISON_PROFILE": "localhost"}, "whoami")
	check("-profile avant CLOISON_PROFILE", false, map[string]string{"CLOISON_PROFILE": "localhost"}, "-profile", "localhost-2", "whoami")
	check("-api désigne son profil", true, nil, "-api", one.addr, "whoami")
	check("CLOISON_API avant le profil courant", true, map[string]string{"CLOISON_API": one.addr}, "whoami")
	check("-api avant CLOISON_API", false, map[string]string{"CLOISON_API": one.addr}, "-api", two.addr, "status")

	// Profil choisi et adresse d'une autre API : refus, rien d'envoyé.
	n1, n2, r := run(nil, "-profile", "localhost-2", "-api", one.addr, "whoami")
	if r.code != ExitUsage || !strings.Contains(r.errOut, "n'est pas celle du profil localhost-2") || n1+n2 != 0 {
		t.Fatalf("profil et autre adresse : code %d\n%s", r.code, r.errOut)
	}
	n1, n2, r = run(map[string]string{"CLOISON_PROFILE": "inconnu"}, "whoami")
	if r.code != ExitUsage || !strings.Contains(r.errOut, "profil inconnu : inconnu") || n1+n2 != 0 {
		t.Fatalf("profil inconnu : code %d\n%s", r.code, r.errOut)
	}

	// profile use : le profil courant change, le fichier aussi.
	if _, _, r = run(nil, "profile", "use", "localhost"); r.code != ExitOK || !strings.Contains(r.errOut, "Profil courant : localhost (API "+one.addr) {
		t.Fatalf("use : code %d\n%s", r.code, r.errOut)
	}
	check("après use", true, nil, "whoami")

	// logout d'un profil : l'autre session reste.
	if _, _, r = run(nil, "logout"); r.code != ExitOK || exists(one.file(t)) || !exists(two.file(t)) {
		t.Fatalf("logout : code %d\n%s", r.code, r.errOut)
	}
	check("autre profil intact", false, nil, "-profile", "localhost-2", "whoami")
}

// Reprise de l'existant : racine et session rangées par adresse (avant les
// profils) reprises dans le profil, au premier usage, sans redemander l'empreinte.
func TestProfileAdoptsLegacy(t *testing.T) {
	legacy := func(t *testing.T) *bench {
		t.Helper()
		b := newBench(t, session.DefaultTTL)
		b.login(t)
		// Rangement d'avant les profils : fichiers à la racine du répertoire, pas de profils.
		files, _ := filepath.Glob(filepath.Join(b.profileDir("localhost"), "*"))
		for _, f := range files {
			if err := os.Rename(f, filepath.Join(b.dir, filepath.Base(f))); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.RemoveAll(filepath.Join(b.dir, "profiles")); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(b.profileFile()); err != nil {
			t.Fatal(err)
		}
		return b
	}
	t.Run("première commande", func(t *testing.T) {
		b := legacy(t)
		b.noPin, b.tty = true, false
		calls := b.auth.calls.Load()
		r := b.run("", "whoami")
		if r.code != ExitOK || !strings.Contains(r.out, "alice") || b.auth.calls.Load() != calls ||
			!strings.Contains(r.errOut, "Profil localhost créé et devenu le profil courant") ||
			!strings.Contains(r.errOut, "Racine et session déjà enregistrées pour cette adresse reprises") {
			t.Fatalf("code %d\n%s", r.code, r.errOut)
		}
		if left, _ := filepath.Glob(filepath.Join(b.dir, "*-*")); len(left) != 0 {
			t.Fatalf("restent par adresse : %v", left)
		}
		if p := b.profiles(t).Profiles["localhost"]; p.Fingerprint != b.pin || p.User != "" {
			t.Fatalf("profil repris : %+v", p)
		}
		b.bare = true
		if r = b.run("", "status"); r.code != ExitOK || r.errOut != "" {
			t.Fatalf("status sans option : code %d\n%s", r.code, r.errOut)
		}
		// Premier login par le profil : le compte saisi devient le compte par défaut.
		b.tty = true
		r = b.run("alice\n"+goodPass+"\n"+goodCode+"\n", "login")
		if r.code != ExitOK || !strings.Contains(r.errOut, "Compte par défaut du profil localhost : alice.") {
			t.Fatalf("login : code %d\n%s", r.code, r.errOut)
		}
	})
	t.Run("profile add", func(t *testing.T) {
		b := legacy(t)
		b.bare = true
		r := b.run("", "profile", "add", "demo0", "-api", b.addr)
		if r.code != ExitOK || !strings.Contains(r.errOut, "Profil demo0 ajouté") || !strings.Contains(r.errOut, "Il est devenu le profil courant.") ||
			!strings.Contains(r.errOut, "reprises dans le profil") {
			t.Fatalf("code %d\n%s", r.code, r.errOut)
		}
		b.profile, b.tty = "demo0", false
		if !exists(b.file(t)) {
			t.Fatal("session non reprise")
		}
		if r = b.run("", "whoami"); r.code != ExitOK || r.errOut != "" {
			t.Fatalf("whoami : code %d\n%s", r.code, r.errOut)
		}
	})
	t.Run("autre empreinte refusée", func(t *testing.T) {
		b := legacy(t)
		other := newBench(t, session.DefaultTTL)
		b.bare = true
		r := b.run("", "profile", "add", "demo0", "-api", b.addr, "-fingerprint", other.pin)
		if r.code != ExitFailure || !strings.Contains(r.errOut, "diffère de celle enregistrée") || exists(b.profileFile()) {
			t.Fatalf("code %d\n%s", r.code, r.errOut)
		}
	})
	t.Run("profil existant sans racine", func(t *testing.T) {
		b := legacy(t)
		// Profil ajouté par un binaire plus récent, racine restée par adresse.
		s := tokenstore.Store{Dir: b.dir}
		pf, _ := s.LoadProfiles()
		pf.Profiles["localhost"] = tokenstore.Profile{API: b.addr, ServerName: "127.0.0.1", User: "alice"}
		pf.Current = "localhost"
		if err := s.SaveProfiles(pf); err != nil {
			t.Fatal(err)
		}
		b.bare, b.tty = true, false
		r := b.run("", "whoami")
		if r.code != ExitOK || !strings.Contains(r.errOut, "reprises dans le profil localhost") {
			t.Fatalf("code %d\n%s", r.code, r.errOut)
		}
		if p := b.profiles(t).Profiles["localhost"]; p.Fingerprint != b.pin {
			t.Fatalf("empreinte non reprise : %+v", p)
		}
	})
}

// profile add, list, show : rien n'est joint ; le login suivant utilise le profil.
func TestProfileAddListShow(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.bare = true
	if r := b.run("", "profile", "list"); r.code != ExitOK || !strings.Contains(r.errOut, "Aucun profil.") {
		t.Fatalf("liste vide : code %d\n%s", r.code, r.errOut)
	}
	conns := b.conns.Load()
	r := b.run("", "profile", "add", "demo0", "-api", b.addr, "-server-name", "localhost", "-fingerprint", b.pin, "-user", "alice")
	if r.code != ExitOK || !strings.Contains(r.errOut, "Profil demo0 ajouté (API "+b.addr+", nom vérifié localhost, empreinte "+b.pin+", compte alice). Il est devenu le profil courant.") {
		t.Fatalf("add : code %d\n%s", r.code, r.errOut)
	}
	if b.conns.Load() != conns {
		t.Fatal("connexion tentée par profile add")
	}
	for name, c := range map[string]struct {
		args []string
		want string
		code int
	}{
		"existe déjà":    {[]string{"add", "demo0", "-api", b.addr, "-fingerprint", b.pin}, "existe déjà", ExitFailure},
		"nom invalide":   {[]string{"add", "Demo0", "-api", b.addr, "-fingerprint", b.pin}, "nom de profil invalide", ExitUsage},
		"nom réservé":    {[]string{"add", "con", "-api", b.addr, "-fingerprint", b.pin}, "nom de profil réservé", ExitUsage},
		"sans adresse":   {[]string{"add", "demo1", "-fingerprint", b.pin}, "-api est obligatoire", ExitUsage},
		"sans empreinte": {[]string{"add", "demo1", "-api", "127.0.0.1:1"}, "-fingerprint (ou -ca) est obligatoire", ExitUsage},
		"ancres":         {[]string{"add", "demo1", "-api", b.addr, "-fingerprint", otherPin(b.pin), "-ca", b.rootFile}, "deux racines différentes", ExitUsage},
		"inconnu":        {[]string{"use", "demo9"}, "profil inconnu : demo9", ExitFailure},
		"sous-commande":  {[]string{"edit", "demo0"}, "commande de profil inconnue", ExitUsage},
		"sans nom":       {[]string{"rm"}, "Usage : cloison profile", ExitUsage},
	} {
		if r := b.run("", append([]string{"profile"}, c.args...)...); r.code != c.code || !strings.Contains(r.errOut, c.want) {
			t.Errorf("%s : code %d\n%s", name, r.code, r.errOut)
		}
	}
	// Second profil par -ca, options avant le nom : le profil courant ne change pas.
	r = b.run("", "profile", "add", "-ca", b.rootFile, "demo1", "-api", "127.0.0.1:1")
	if r.code != ExitOK || !strings.Contains(r.errOut, "Profil courant inchangé (demo0)") {
		t.Fatalf("add -ca : code %d\n%s", r.code, r.errOut)
	}

	// Premier login par le profil : compte du profil, nom vérifié du profil.
	b.profile = "demo0"
	r = b.run(goodPass+"\n"+goodCode+"\n", "login")
	if r.code != ExitOK || strings.Contains(r.errOut, "Compte : ") || strings.Contains(r.errOut, "créé") ||
		!strings.Contains(r.errOut, "Racine de l'appliance enregistrée pour localhost") {
		t.Fatalf("login : code %d\n%s", r.code, r.errOut)
	}
	b.server = "localhost"
	if !exists(b.file(t)) {
		t.Fatal("session hors du profil")
	}
	r = b.run("", "profile", "list")
	lines := strings.Split(strings.TrimRight(r.out, "\n"), "\n")
	if r.code != ExitOK || len(lines) != 3 || !strings.HasPrefix(lines[0], "  PROFIL") ||
		!strings.HasPrefix(lines[1], "* demo0") || !strings.Contains(lines[1], "ouverte jusqu'à") ||
		!strings.HasPrefix(lines[2], "  demo1") || !strings.HasSuffix(lines[2], "aucune") {
		t.Fatalf("list : code %d\n%s", r.code, r.out)
	}
	r = b.run("", "-json", "profile", "show")
	var j map[string]any
	if r.code != ExitOK || json.Unmarshal([]byte(r.out), &j) != nil || j["name"] != "demo0" || j["current"] != true ||
		j["root_saved"] != true || j["session_expires_at"] == nil || j["user"] != "alice" || j["token"] != nil {
		t.Fatalf("show -json : code %d\n%s", r.code, r.out)
	}
	r = b.run("", "profile", "show", "demo1")
	if r.code != ExitOK || !strings.Contains(r.out, "Racine      : à obtenir au premier contact") || !strings.Contains(r.out, "Compte      : -") {
		t.Fatalf("show demo1 : code %d\n%s", r.code, r.out)
	}
	r = b.run("", "profile", "list", "-json")
	var all []map[string]any
	if r.code != ExitOK || json.Unmarshal([]byte(r.out), &all) != nil || len(all) != 2 {
		t.Fatalf("list -json : code %d\n%s", r.code, r.out)
	}
	noSecret(t, []byte(r.out))
}

// profile set : compte par défaut, adresse ; l'empreinte enregistrée ne change
// qu'après forget-root.
func TestProfileSet(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.login(t)
	other := newBench(t, session.DefaultTTL)
	b.bare = true
	r := b.run("", "profile", "set", "localhost", "-user", "bob")
	if r.code != ExitOK || !strings.Contains(r.errOut, "compte par défaut bob") || b.profiles(t).Profiles["localhost"].User != "bob" {
		t.Fatalf("set -user : code %d\n%s", r.code, r.errOut)
	}
	// -user de la ligne de commande passe avant le compte du profil, sans le changer.
	r = b.run(goodPass+"\n"+goodCode+"\n", "-user", "alice", "login")
	if r.code != ExitOK || strings.Contains(r.errOut, "Compte du profil") || b.profiles(t).Profiles["localhost"].User != "bob" {
		t.Fatalf("-user : code %d\n%s", r.code, r.errOut)
	}
	if r = b.run("", "profile", "set", "localhost"); r.code != ExitUsage || !strings.Contains(r.errOut, "rien à modifier") {
		t.Fatalf("set vide : code %d\n%s", r.code, r.errOut)
	}
	r = b.run("", "profile", "set", "localhost", "-fingerprint", other.pin)
	if r.code != ExitFailure || !strings.Contains(r.errOut, "a déjà une empreinte ("+b.pin+")") || !strings.Contains(r.errOut, "-profile localhost forget-root") {
		t.Fatalf("set -fingerprint : code %d\n%s", r.code, r.errOut)
	}
	if b.profiles(t).Profiles["localhost"].Fingerprint != b.pin {
		t.Fatal("empreinte remplacée")
	}
	// Même empreinte : admise.
	if r = b.run("", "profile", "set", "localhost", "-fingerprint", b.pin); r.code != ExitOK {
		t.Fatalf("même empreinte : code %d\n%s", r.code, r.errOut)
	}
	// Nom vérifié changé : la racine suit, la session locale est supprimée.
	sess := b.file(t)
	r = b.run("", "profile", "set", "localhost", "-server-name", "localhost")
	if r.code != ExitOK || !strings.Contains(r.errOut, "session locale éventuelle est supprimée") || exists(sess) {
		t.Fatalf("set -server-name : code %d\n%s", r.code, r.errOut)
	}
	b.tty = false
	if r = b.run("", "whoami"); r.code != ExitFailure || !strings.Contains(r.errOut, "aucune session ouverte") || strings.Contains(r.errOut, "-fingerprint") {
		t.Fatalf("après set : code %d\n%s", r.code, r.errOut)
	}
	b.tty = true
	if r = b.run(goodPass+"\n"+goodCode+"\n", "-user", "alice", "login"); r.code != ExitOK || strings.Contains(r.errOut, "Racine de l'appliance enregistrée") {
		t.Fatalf("login après set : code %d\n%s", r.code, r.errOut)
	}
	// forget-root : le profil reste, sans empreinte ; l'empreinte se donne de nouveau.
	if r = b.run("", "forget-root"); r.code != ExitOK || !strings.Contains(r.errOut, "Profil localhost gardé, sans empreinte") {
		t.Fatalf("forget-root : code %d\n%s", r.code, r.errOut)
	}
	if p := b.profiles(t).Profiles["localhost"]; p.Fingerprint != "" || p.User != "bob" {
		t.Fatalf("profil après forget-root : %+v", p)
	}
	if r = b.run("", "profile", "set", "localhost", "-fingerprint", other.pin); r.code != ExitOK {
		t.Fatalf("set après forget-root : code %d\n%s", r.code, r.errOut)
	}
	// L'API présente toujours l'ancienne racine : refusée, rien d'envoyé.
	calls := b.auth.calls.Load()
	if r = b.run(goodPass+"\n"+goodCode+"\n", "-user", "alice", "login"); r.code != ExitFailure || !strings.Contains(r.errOut, "racine de l'appliance inattendue") {
		t.Fatalf("autre racine : code %d\n%s", r.code, r.errOut)
	}
	if b.auth.calls.Load() != calls {
		t.Fatal("identifiants envoyés")
	}
	// Ancre donnée qui diffère de l'empreinte du profil : refus, même message que pour une racine.
	b.bare = false
	b.server = "localhost"
	if r = b.run("", "whoami"); r.code != ExitFailure || !strings.Contains(r.errOut, "diffère de celle enregistrée") ||
		!strings.Contains(r.errOut, "profil localhost") || !strings.Contains(r.errOut, "Enregistrée : "+other.pin) {
		t.Fatalf("ancre et profil : code %d\n%s", r.code, r.errOut)
	}
}

// profile rm, appliance joignable : session révoquée, jeton, racine et profil
// effacés ; le profil courant disparaît.
func TestProfileRmOnline(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.login(t)
	b.bare = true
	sess := b.file(t)
	r := b.run("", "profile", "rm", "localhost")
	if r.code != ExitOK || !strings.Contains(r.errOut, "Session fermée.") || !strings.Contains(r.errOut, "Profil localhost supprimé") ||
		!strings.Contains(r.errOut, "Il n'y a plus de profil courant") {
		t.Fatalf("code %d\n%s", r.code, r.errOut)
	}
	if b.store.Len() != 0 {
		t.Fatal("jeton encore valide côté API")
	}
	if exists(sess) || exists(b.profileDir("localhost")) {
		t.Fatal("fichiers du profil restés")
	}
	if pf := b.profiles(t); len(pf.Profiles) != 0 || pf.Current != "" {
		t.Fatalf("profils : %+v", pf)
	}
	b.audited(t, "event=session.closed user=alice")
	// Le premier contact redemande l'empreinte.
	if r = b.run("", "-api", b.addr, "whoami"); r.code != ExitUsage || !strings.Contains(r.errOut, "-fingerprint (ou -ca) est obligatoire") {
		t.Fatalf("après rm : code %d\n%s", r.code, r.errOut)
	}
}

// profile rm, appliance injoignable : le jeton quitte quand même le poste, et
// c'est dit ; sans session, rien n'est joint.
func TestProfileRmOffline(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.login(t)
	b.stop()
	b.bare = true
	r := b.run("", "-timeout", "3s", "profile", "rm", "localhost")
	if r.code != ExitFailure || !strings.Contains(r.errOut, "API injoignable") || !strings.Contains(r.errOut, "pas révoqué côté API") ||
		!strings.Contains(r.errOut, "Profil localhost supprimé") {
		t.Fatalf("code %d\n%s", r.code, r.errOut)
	}
	if exists(b.profileDir("localhost")) || len(b.profiles(t).Profiles) != 0 {
		t.Fatal("profil gardé")
	}
	// Profil sans session : suppression sans connexion.
	if r = b.run("", "profile", "add", "demo0", "-api", "127.0.0.1:1", "-fingerprint", b.pin); r.code != ExitOK {
		t.Fatalf("add : code %d\n%s", r.code, r.errOut)
	}
	start := time.Now()
	if r = b.run("", "profile", "rm", "demo0"); r.code != ExitOK || strings.Contains(r.errOut, "Session") || time.Since(start) > 2*time.Second {
		t.Fatalf("rm sans session : code %d\n%s", r.code, r.errOut)
	}
}

// Fichier de profils corrompu ou aux droits trop larges : refus, rien n'est
// envoyé, rien n'est remplacé.
func TestProfileFileRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("droits Unix")
	}
	b := newBench(t, session.DefaultTTL)
	b.login(t)
	kept, _ := os.ReadFile(b.profileFile())
	conns := b.conns.Load()
	for name, content := range map[string]string{
		"JSON illisible":   "{pas du JSON",
		"champ inconnu":    `{"version":1,"profiles":{},"token":"x"}`,
		"version inconnue": `{"version":2,"profiles":{}}`,
		"nom invalide":     `{"version":1,"profiles":{"../x":{"api":"h"}}}`,
		"courant inconnu":  `{"version":1,"current":"x","profiles":{}}`,
		"profil incomplet": `{"version":1,"profiles":{"x":{"api":""}}}`,
	} {
		if err := os.WriteFile(b.profileFile(), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"whoami"}, {"profile", "list"}, {"-user", "alice", "login"}} {
			r := b.run(goodPass+"\n"+goodCode+"\n", args...)
			if r.code != ExitFailure || !strings.Contains(r.errOut, "fichier de profils invalide") {
				t.Fatalf("%s, %v : code %d\n%s", name, args, r.code, r.errOut)
			}
		}
		if raw, _ := os.ReadFile(b.profileFile()); string(raw) != content {
			t.Fatalf("%s : fichier remplacé", name)
		}
	}
	if b.conns.Load() != conns {
		t.Fatal("connexion tentée malgré un fichier de profils refusé")
	}
	_ = os.WriteFile(b.profileFile(), kept, 0o600)
	refused := func(what string) {
		t.Helper()
		for _, args := range [][]string{{"whoami"}, {"profile", "list"}, {"profile", "rm", "localhost"}} {
			r := b.run("", args...)
			if r.code != ExitFailure || !strings.Contains(r.errOut, "stockage de session refusé") || !strings.Contains(r.errOut, "accessible à d'autres") {
				t.Fatalf("%s, %v : code %d\n%s", what, args, r.code, r.errOut)
			}
		}
		if b.conns.Load() != conns || !exists(b.file(t)) {
			t.Fatalf("%s : connexion tentée ou session supprimée", what)
		}
	}
	_ = os.Chmod(b.profileFile(), 0o644)
	refused("fichier de profils en 0644")
	_ = os.Chmod(b.profileFile(), 0o600)
	_ = os.Chmod(filepath.Join(b.dir, "profiles"), 0o755)
	refused("répertoire des profils en 0755")
	_ = os.Chmod(filepath.Join(b.dir, "profiles"), 0o700)
	_ = os.Chmod(b.profileDir("localhost"), 0o750)
	refused("répertoire du profil en 0750")
	_ = os.Chmod(b.profileDir("localhost"), 0o700)
	if r := b.run("", "whoami"); r.code != ExitOK {
		t.Fatalf("après correction : code %d\n%s", r.code, r.errOut)
	}
}

// Aide : cloison -h et cloison profile -h.
func TestProfileHelp(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.bare = true
	r := b.run("", "-h")
	for _, want := range []string{"profile   profils d'appliance", "-profile", "CLOISON_PROFILE", "cloison status", "profil courant"} {
		if r.code != ExitOK || !strings.Contains(r.errOut, want) {
			t.Errorf("cloison -h sans %q", want)
		}
	}
	for _, args := range [][]string{{"profile", "-h"}, {"profile", "help"}, {"profile", "add", "-h"}} {
		r = b.run("", args...)
		for _, want := range []string{"Usage : cloison profile", "add <nom>", "set <nom>", "list", "show", "use <nom>", "rm <nom>", "forget-root"} {
			if r.code != ExitOK || !strings.Contains(r.errOut, want) {
				t.Errorf("%v sans %q (code %d)", args, want, r.code)
			}
		}
	}
	if r = b.run("", "profile"); r.code != ExitUsage {
		t.Errorf("profile seul : code %d", r.code)
	}
}

// Nom du profil : nom vérifié s'il n'est pas une adresse, sinon le nom
// d'hôte porté par le certificat ; jamais le domaine interne.
func TestApplianceName(t *testing.T) {
	leaf := &x509.Certificate{DNSNames: []string{"api.cloison.internal", "Demo0.example.org", "demo0"}}
	for _, c := range []struct {
		server string
		leaf   *x509.Certificate
		want   string
	}{
		{"10.0.3.15", leaf, "demo0"},
		{"fd00::1", leaf, "demo0"},
		{"Pare-Feu.example.org.", leaf, "pare-feu"},
		{"api.cloison.internal", &x509.Certificate{}, "appliance"},
		{"10.0.3.15", nil, "appliance"},
		{"10.0.3.15", &x509.Certificate{DNSNames: []string{"*.example.org", "9lives", "srv_é"}}, "srv_--"},
		{strings.Repeat("a", 40) + ".example", nil, strings.Repeat("a", 31)},
		{"con", nil, "appliance"},
	} {
		if got := applianceName(c.server, c.leaf); got != c.want {
			t.Errorf("%q : %q, attendu %q", c.server, got, c.want)
		}
	}
	pf := tokenstore.Profiles{Profiles: map[string]tokenstore.Profile{"demo0": {}, "demo0-2": {}, strings.Repeat("b", 31): {}}}
	if got := freeName(pf, "demo0"); got != "demo0-3" {
		t.Errorf("freeName : %q", got)
	}
	if got := freeName(pf, strings.Repeat("b", 31)); got != strings.Repeat("b", 29)+"-2" {
		t.Errorf("freeName long : %q", got)
	}
}

// otherPin renvoie une autre empreinte de même forme.
func otherPin(pin string) string {
	if strings.HasPrefix(pin, "00") {
		return "FF" + pin[2:]
	}
	return "00" + pin[2:]
}
