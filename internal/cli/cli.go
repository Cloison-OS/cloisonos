// SPDX-License-Identifier: BSD-2-Clause

// Package cli porte la CLI cloison minimale (squelette v0, cloisonos#21) :
// login, whoami, status, enclave, interface, alias, logout,
// forget-root, profile. Seules commandes de configuration : alias set, alias reset et
// interface set et confirm (ADR-0037, J4).
//
// Session (ADR-0018, révision du 2026-12-24) : « cloison login » ouvre la session
// et range son jeton dans un fichier propre à l'utilisateur (paquet tokenstore) ;
// « whoami » et « status » le réutilisent, et ne redemandent les identifiants que
// s'il manque, a expiré ou est refusé ; « logout » révoque le jeton côté API puis
// supprime le fichier. Chaque commande rend la main, comme le font les outils
// équivalents : pas d'invite gardée.
//
// Profils (ADR-0018, révision du 2026-12-27, cloisonos#64) : le premier login
// réussi crée le profil de l'appliance (adresse, nom vérifié, empreinte, compte
// par défaut ; aucun secret), devenu le profil courant ; les commandes suivantes
// n'ont plus besoin d'options. Voir profile.go.
//
// Confiance (ADR-0026, révision du 2026-12-25, point 7) : l'empreinte SHA-256 de
// la racine de l'appliance, lue à la console (-fingerprint), ou la racine
// elle-même (-ca, fichier root.crt ou profil) ; le certificat de l'API est
// vérifié par la vérification standard de TLS, nom d'hôte compris.
//
// Les identifiants ne se lisent que sur un terminal, sans écho. La lecture hors
// terminal (-stdin) n'existe que dans les binaires de test (étiquette e2e).
package cli

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/apiclient"
	"github.com/Cloison-OS/cloisonos/internal/tokenstore"
)

// Codes de sortie.
const (
	ExitOK        = 0
	ExitFailure   = 1
	ExitUsage     = 2
	ExitInterrupt = 130
)

// maxLine borne une ligne saisie (la phrase de passe est bornée à 256 par l'API).
const maxLine = 1024

// Env regroupe ce que la CLI reçoit du système ; les tests le remplacent.
type Env struct {
	Args    []string // sans le nom du programme
	Getenv  func(string) string
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer // invites et messages : la sortie standard reste exploitable
	Version string
	// NoEcho coupe l'écho du terminal d'entrée et renvoie la fonction qui le
	// rétablit ; nil si l'entrée n'est pas un terminal.
	NoEcho func() (restore func(), err error)
	// Signals reçoit les demandes d'arrêt (SIGINT, SIGTERM, SIGHUP).
	Signals <-chan os.Signal
	Now     func() time.Time
	// TokenDir : répertoire des sessions ; vide, celui de l'utilisateur
	// (tokenstore.DefaultDir).
	TokenDir string
}

const usage = `Usage : cloison [options] <commande>

Commandes :
  login     ouvre une session (compte, phrase de passe, TOTP ou code de secours)
  whoami    compte, second facteur et expiration de la session
  status    état de l'appliance, en lecture seule ; « cloison -public status » :
            état de santé seul, sans session
  enclave   Enclaves : list, show <Enclave>, rules <Enclave>
  interface interfaces réseau : list, show <interface>, set <interface> <case>=true|false…
  perimeter qui joint quoi, par quel tunnel : list, show, rules, create, set, delete
            (« cloison perimeter -h »)
  alias     groupes de réseaux : list, show, set, reset (« cloison alias -h »)
  logout    révoque la session et supprime son jeton
  forget-root
            oublie la racine enregistrée pour cette API (et sa session locale)
  profile   profils d'appliance : add, set, list, show, use, rm (« cloison profile -h »)
  version   version de la CLI

Premier contact, puis commandes sans option :

  cloison -api 10.0.3.15 -fingerprint AA:BB:… login
  cloison status

Le premier login réussi crée le profil de l'appliance, nommé d'après le nom que
porte son certificat, et en fait le profil courant : adresse, nom vérifié,
empreinte de la racine et compte par défaut y sont gardés, sans aucun secret.
Chaque réglage se prend, dans l'ordre : options, variables d'environnement,
profil choisi (-profile ou CLOISON_PROFILE), profil courant. Une adresse donnée
(-api) désigne le profil qui la porte.

Le jeton de session (15 min par défaut) est gardé dans un fichier propre à
l'utilisateur, en 0600, dans le répertoire du profil ; ni phrase de passe ni
code n'y sont écrits.

Confiance : au premier contact, l'empreinte SHA-256 de la racine de
l'appliance, affichée à sa console (-fingerprint), ou la racine elle-même
(-ca root.crt). Le certificat de l'API est vérifié jusqu'à cette racine, nom
d'hôte compris ; la racine est alors enregistrée dans le profil, et sert seule
aux commandes suivantes. Une autre racine est refusée : pour la remplacer,
« cloison forget-root », puis -fingerprint ou -ca.

Options :
`

var errInterrupted = errors.New("interrompu")

type lineResult struct {
	s   string
	err error
}

type app struct {
	Env
	client  *apiclient.Client
	base    tokenstore.Store // répertoire des sessions : fichier de profils, rangement par adresse d'avant les profils
	store   tokenstore.Store // rangement de la session et de la racine : celui du profil en vigueur, sinon base
	ep      apiclient.Endpoint
	key     [sha256.Size]byte // racine, adresse et nom de l'API : une session par API
	rootKey [sha256.Size]byte // adresse et nom de l'API : sa racine enregistrée
	user    string
	json    bool
	public  bool // status sans session
	stdin   bool
	timeout time.Duration
	object  string         // enclave, interface, alias, perimeter : désignation ; vide : list
	action  string         // list, show, rules, set, reset
	enc     string         // alias : Enclave d'où il est vu ; perimeter : la sienne
	members []string       // alias set
	spec    map[string]any // interface set, perimeter create et set
	dry     bool           // set, reset : essai, rien n'est écrit

	name            string             // profil en vigueur ; vide : aucun (premier contact)
	prof            tokenstore.Profile // son contenu
	recorded        *[sha256.Size]byte // empreinte du profil, s'il en a une
	userFromProfile bool               // compte par défaut du profil
	notes           []string           // messages de fin : profil créé, racine et session reprises

	req chan struct{}
	res chan lineResult
}

// Run exécute la CLI et renvoie son code de sortie.
func Run(e Env) int {
	if e.Now == nil {
		e.Now = time.Now
	}
	if e.Getenv == nil {
		e.Getenv = func(string) string { return "" }
	}
	a := &app{Env: e, req: make(chan struct{}), res: make(chan lineResult)}

	fs := flag.NewFlagSet("cloison", flag.ContinueOnError)
	fs.SetOutput(e.Stderr)
	fs.Usage = func() { fmt.Fprint(e.Stderr, usage); fs.PrintDefaults() }
	var (
		prof    = fs.String("profile", e.Getenv("CLOISON_PROFILE"), "profil d'appliance (ou CLOISON_PROFILE ; à défaut, le profil courant)")
		api     = fs.String("api", e.Getenv("CLOISON_API"), "adresse de l'API, « hôte » ou « hôte:port » (ou CLOISON_API ; à défaut, celle du profil)")
		pin     = fs.String("fingerprint", e.Getenv("CLOISON_FINGERPRINT"), "empreinte SHA-256 de la racine de l'appliance, lue sur la console (ou CLOISON_FINGERPRINT)")
		caFile  = fs.String("ca", e.Getenv("CLOISON_CA"), "racine de l'appliance en PEM (root.crt, profil), au lieu de -fingerprint ou avec lui (ou CLOISON_CA)")
		server  = fs.String("server-name", e.Getenv("CLOISON_SERVER_NAME"), "nom vérifié dans le certificat de l'API, si -api n'en est pas un (ou CLOISON_SERVER_NAME)")
		user    = fs.String("user", e.Getenv("CLOISON_USER"), "compte local (ou CLOISON_USER ; à défaut, le compte du profil ; demandé sinon)")
		asJSON  = fs.Bool("json", false, "réponses de whoami, status, enclave, interface, perimeter, alias, profile list et profile show en JSON")
		public  = fs.Bool("public", false, "status : état de santé minimal, sans session ni identifiants")
		timeout = fs.Duration("timeout", 30*time.Second, "délai d'une requête")
	)
	if stdinCompiled {
		fs.BoolVar(&a.stdin, "stdin", false, "binaire de test : lit phrase de passe et code sur l'entrée standard hors terminal")
	}
	if err := fs.Parse(e.Args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	a.json, a.public, a.timeout, a.user = *asJSON, *public, *timeout, *user
	object := fs.Arg(0) == "enclave" || fs.Arg(0) == "interface" || fs.Arg(0) == "alias" || fs.Arg(0) == "perimeter"
	if fs.NArg() == 0 || (fs.Arg(0) != "profile" && !object && fs.NArg() != 1) {
		fs.Usage()
		return ExitUsage
	}
	cmd := fs.Arg(0)
	switch cmd {
	case "version":
		fmt.Fprintln(e.Stdout, "cloison", e.Version+buildNote)
		return ExitOK
	case "help":
		fs.Usage()
		return ExitOK
	case "login", "whoami", "status", "logout", "forget-root", "profile":
	case "enclave", "interface", "alias", "perimeter":
		parse := a.parseObject
		if cmd == "perimeter" {
			parse = a.parsePerimeter
		}
		if err := parse(cmd, fs.Args()[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return ExitOK
			}
			fmt.Fprintln(e.Stderr, "cloison :", clean(err.Error()))
			return ExitUsage
		}
	default:
		fmt.Fprintf(e.Stderr, "cloison : commande inconnue : %s\n\n", clean(cmd))
		fs.Usage()
		return ExitUsage
	}
	if a.public && cmd != "status" {
		fmt.Fprintln(e.Stderr, "cloison : -public ne vaut que pour status")
		return ExitUsage
	}
	if *timeout <= 0 || *timeout > 5*time.Minute {
		fmt.Fprintln(e.Stderr, "cloison : -timeout hors de ]0, 5 min]")
		return ExitUsage
	}
	var err error
	a.base.Dir = e.TokenDir
	if a.base.Dir == "" {
		if a.base.Dir, err = tokenstore.DefaultDir(); err != nil {
			fmt.Fprintln(e.Stderr, "cloison : répertoire des sessions introuvable :", err)
			return ExitFailure
		}
	}
	if cmd == "profile" {
		// Seules les options données avant « profile » valent pour add et set ;
		// les variables d'environnement n'y entrent pas.
		explicit := map[string]string{}
		fs.Visit(func(f *flag.Flag) { explicit[f.Name] = f.Value.String() })
		return a.cmdProfile(fs.Args()[1:], explicit)
	}

	// Profil en vigueur, puis chaque réglage : options > variables d'environnement >
	// profil choisi (-profile, CLOISON_PROFILE) > profil courant.
	pf, err := a.base.LoadProfiles()
	if err != nil {
		return a.fail(err)
	}
	if a.name, err = pickProfile(pf, *prof, *api, *server); err != nil {
		fmt.Fprintln(e.Stderr, "cloison :", clean(err.Error()))
		return ExitUsage
	}
	addr, name := *api, *server
	if a.name != "" {
		a.prof = pf.Profiles[a.name]
		if addr == "" {
			addr = a.prof.API
		}
		if name == "" {
			name = a.prof.ServerName
		}
		if a.user == "" && a.prof.User != "" {
			a.user, a.userFromProfile = a.prof.User, true
		}
	}
	if addr == "" {
		fmt.Fprintln(e.Stderr, "cloison : -api est obligatoire (ou CLOISON_API) : aucun profil courant.\n"+
			"  Premier contact : « cloison -api <adresse> -fingerprint <empreinte> login » crée le profil de l'appliance.")
		return ExitUsage
	}
	if a.ep, err = apiclient.ParseEndpoint(addr, name); err != nil {
		fmt.Fprintln(e.Stderr, "cloison :", err)
		return ExitUsage
	}
	if a.name != "" {
		own, err := apiclient.ParseEndpoint(a.prof.API, a.prof.ServerName)
		if err != nil {
			fmt.Fprintf(e.Stderr, "cloison : profil %s invalide : %v\n", a.name, err)
			return ExitFailure
		}
		if own.Base != a.ep.Base || own.Server != a.ep.Server {
			fmt.Fprintf(e.Stderr, "cloison : l'API désignée (%s, nom vérifié %s) n'est pas celle du profil %s (%s, nom vérifié %s).\n"+
				"  Omettez -profile, ou « cloison profile set %s » pour modifier le profil.\n",
				clean(a.ep.Base), clean(a.ep.Server), a.name, clean(own.Base), clean(own.Server), a.name)
			return ExitUsage
		}
		if a.prof.Fingerprint != "" {
			fp, err := apiclient.ParseFingerprint(a.prof.Fingerprint)
			if err != nil {
				fmt.Fprintf(e.Stderr, "cloison : profil %s invalide : %v\n", a.name, err)
				return ExitFailure
			}
			a.recorded = &fp
		}
	}
	trust := apiclient.Trust{Server: a.ep.Server}
	if *pin != "" {
		fp, err := apiclient.ParseFingerprint(*pin)
		if err != nil {
			fmt.Fprintln(e.Stderr, "cloison :", err)
			return ExitUsage
		}
		trust.Pin = &fp
	}
	if *caFile != "" {
		if trust.Root, err = readRoot(*caFile); err != nil {
			fmt.Fprintln(e.Stderr, "cloison :", clean(err.Error()))
			return ExitUsage
		}
	}
	a.rootKey = rootKey(a.ep)
	a.store = a.base
	if a.name != "" {
		a.store = a.base.Profile(a.name)
		if err := a.adopt(); err != nil {
			return a.fail(err)
		}
	}
	stored, err := a.storedRoot()
	if cmd == "forget-root" {
		return a.cmdForgetRoot(stored, err)
	}
	if err != nil {
		return a.fail(err)
	}
	switch {
	case stored != nil:
		// La racine enregistrée fait foi ; une ancre donnée doit lui être identique.
		fp := apiclient.RootFingerprint(stored)
		if a.recorded != nil && *a.recorded != fp {
			fmt.Fprintf(e.Stderr, "cloison : la racine enregistrée du profil %s n'a pas l'empreinte du profil (%s) : rien n'est envoyé.\n"+
				"  Lancez « cloison forget-root », puis reprenez avec -fingerprint ou -ca.\n", a.name, a.prof.Fingerprint)
			return ExitFailure
		}
		if (trust.Root != nil && !trust.Root.Equal(stored)) || (trust.Pin != nil && *trust.Pin != fp) {
			return a.refuseOther(fp)
		}
		trust.Root, trust.Pin = stored, nil
	case a.recorded != nil:
		// Empreinte du profil, racine pas encore obtenue : même règle.
		if (trust.Root != nil && apiclient.RootFingerprint(trust.Root) != *a.recorded) ||
			(trust.Pin != nil && *trust.Pin != *a.recorded) {
			return a.refuseOther(*a.recorded)
		}
		if trust.Root == nil {
			trust.Pin = a.recorded
		}
	case trust.Pin == nil && trust.Root == nil:
		fmt.Fprintln(e.Stderr, "cloison : aucune racine enregistrée pour cette API : -fingerprint (ou -ca) est obligatoire\n"+
			"au premier contact (ou CLOISON_FINGERPRINT, CLOISON_CA). L'empreinte de la racine de l'appliance\n"+
			"se lit sur sa console ; sans elle, aucune connexion n'est tentée.")
		return ExitUsage
	}
	if a.client, err = apiclient.New(a.ep.Addr, trust, *timeout); err != nil {
		fmt.Fprintln(e.Stderr, "cloison :", describe(err))
		return ExitUsage
	}
	a.key = sessionKey(a.client)

	go a.reader()
	var code int
	switch cmd {
	case "login":
		code = a.cmdLogin()
	case "logout":
		code = a.cmdLogout()
	default:
		code = a.cmdRead(cmd)
	}
	// Session rangée par adresse, d'avant les profils, reprise avec succès : le
	// profil de l'appliance est créé, et la reprend. Une sonde (-public) n'en crée pas.
	if a.name == "" && code == ExitOK && cmd != "logout" && !a.public && a.client.Verified() {
		if err := a.ensureProfile(""); err != nil {
			code = a.fail(err)
		}
	}
	if stored == nil && a.name != "" && a.client.Verified() {
		a.saveRoot()
	}
	for _, n := range a.notes {
		fmt.Fprintln(e.Stderr, n)
	}
	return code
}

// refuseOther refuse une ancre donnée qui diffère de celle enregistrée : rien
// n'est remplacé sans « forget-root ».
func (a *app) refuseOther(fp [sha256.Size]byte) int {
	where := ""
	if a.name != "" {
		where = ", profil " + a.name
	}
	fmt.Fprintf(a.Stderr, "cloison : la racine donnée diffère de celle enregistrée pour %s (nom vérifié : %s%s).\n"+
		"  Enregistrée : %s\n"+
		"  Rien n'est remplacé. Si l'appliance a vraiment changé de racine (vérifiez à sa console),\n"+
		"  lancez « cloison forget-root », puis reprenez avec -fingerprint ou -ca.\n",
		clean(a.ep.Base), clean(a.ep.Server), where, apiclient.FormatFingerprint(fp))
	return ExitFailure
}

// rootKey nomme le fichier de la racine enregistrée : adresse et nom vérifié.
func rootKey(ep apiclient.Endpoint) [sha256.Size]byte {
	return sha256.Sum256([]byte("cloison/root/v1\x00" + ep.Base + "\x00" + ep.Server))
}

// errBadRoot : fichier de racine enregistrée illisible comme racine.
var errBadRoot = errors.New("racine enregistrée illisible")

// storedRoot renvoie la racine enregistrée pour cette API, ou nil. Un fichier
// présent mais illisible comme racine est refusé, pas remplacé.
func (a *app) storedRoot() (*x509.Certificate, error) {
	return loadRoot(a.store, a.rootKey)
}

func loadRoot(s tokenstore.Store, key [sha256.Size]byte) (*x509.Certificate, error) {
	raw, ok, err := s.LoadRoot(key)
	if !ok || err != nil {
		return nil, err
	}
	c, err := apiclient.ParseRoot(raw)
	if err != nil {
		return nil, fmt.Errorf("%w (%s) : %v ; « cloison forget-root » l'oublie", errBadRoot, s.RootPath(key), err)
	}
	return c, nil
}

// saveRoot enregistre la racine après une première connexion vérifiée, et son
// empreinte dans le profil s'il n'en avait pas.
func (a *app) saveRoot() {
	root := a.client.Root()
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})
	if err := a.store.SaveRoot(a.rootKey, pemBytes); err != nil {
		fmt.Fprintln(a.Stderr, "cloison : racine non enregistrée :", describe(err))
		return
	}
	fp := apiclient.RootFingerprint(root)
	fmt.Fprintf(a.Stderr, "Racine de l'appliance enregistrée pour %s (empreinte %s) : -fingerprint n'est plus nécessaire.\n",
		clean(a.client.Server()), apiclient.FormatFingerprint(fp))
	if a.prof.Fingerprint == "" {
		a.prof.Fingerprint = apiclient.FormatFingerprint(fp)
		if err := a.saveProfile(); err != nil {
			fmt.Fprintln(a.Stderr, "cloison : empreinte non enregistrée dans le profil :", describe(err))
		}
	}
}

// cmdForgetRoot oublie la racine enregistrée, et la session locale qui lui est
// liée (son jeton n'est pas révoqué : il expire de lui-même). Le profil est
// gardé, sans empreinte : la connexion suivante redemande -fingerprint ou -ca.
// Ce qui restait rangé par adresse pour cette API est oublié aussi.
func (a *app) cmdForgetRoot(stored *x509.Certificate, err error) int {
	ep := a.ep
	switch {
	case errors.Is(err, errBadRoot):
		// Illisible : pas d'empreinte, donc pas de session à retrouver.
		if err := a.store.DeleteRoot(a.rootKey); err != nil {
			return a.fail(err)
		}
		if err := a.clearFingerprint(); err != nil {
			return a.fail(err)
		}
		fmt.Fprintf(a.Stderr, "Racine enregistrée illisible oubliée pour %s (nom vérifié : %s).\n", clean(ep.Base), clean(ep.Server))
		return ExitOK
	case err != nil:
		return a.fail(err) // droits trop larges : rien n'est touché
	case stored == nil && a.recorded == nil:
		fmt.Fprintln(a.Stderr, "Aucune racine enregistrée pour cette API.")
		return ExitOK
	}
	var fp [sha256.Size]byte
	if stored != nil {
		fp = apiclient.RootFingerprint(stored)
	} else {
		fp = *a.recorded
	}
	stores := []tokenstore.Store{a.store}
	if a.name != "" {
		stores = append(stores, a.base)
	}
	for _, s := range stores {
		if err := s.Delete(sessionKeyFor(fp, ep.Base, ep.Server)); err != nil {
			return a.fail(err)
		}
		if err := s.DeleteRoot(a.rootKey); err != nil {
			return a.fail(err)
		}
	}
	if err := a.clearFingerprint(); err != nil {
		return a.fail(err)
	}
	fmt.Fprintf(a.Stderr, "Racine oubliée pour %s (nom vérifié : %s, empreinte %s), avec la session locale éventuelle.\n",
		clean(ep.Base), clean(ep.Server), apiclient.FormatFingerprint(fp))
	if a.name != "" {
		fmt.Fprintf(a.Stderr, "Profil %s gardé, sans empreinte : la prochaine connexion demande -fingerprint ou -ca.\n", a.name)
	}
	return ExitOK
}

// readRoot lit la racine fournie par l'administrateur (-ca).
func readRoot(path string) (*x509.Certificate, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("racine : %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRoot+1))
	if err != nil {
		return nil, fmt.Errorf("racine : %w", err)
	}
	if len(b) > maxRoot {
		return nil, fmt.Errorf("racine : %s trop long", path)
	}
	return apiclient.ParseRoot(b)
}

// maxRoot borne le fichier de la racine.
const maxRoot = 64 << 10

// sessionKey nomme le fichier de session : racine, adresse et nom vérifié. Dans
// un cluster, les nœuds partagent la racine mais pas leurs sessions ; un jeton
// n'est ainsi rendu qu'à l'API qui l'a émis.
func sessionKey(c *apiclient.Client) [sha256.Size]byte {
	return sessionKeyFor(c.Pin(), c.Base(), c.Server())
}

func sessionKeyFor(pin [sha256.Size]byte, base, server string) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte("cloison/session/v1\x00"))
	h.Write(pin[:])
	h.Write([]byte("\x00" + base + "\x00" + server))
	var k [sha256.Size]byte
	h.Sum(k[:0])
	return k
}

// reader lit l'entrée ligne par ligne, octet par octet (rien n'est lu au-delà de
// la ligne demandée), à la demande de line.
func (a *app) reader() {
	buf := make([]byte, 0, 128)
	one := make([]byte, 1)
	for range a.req {
		buf = buf[:0]
		var err error
		for {
			var n int
			n, err = a.Stdin.Read(one)
			if n == 1 {
				if one[0] == '\n' {
					err = nil
					break
				}
				if len(buf) >= maxLine {
					err = errors.New("ligne trop longue")
					break
				}
				buf = append(buf, one[0])
			}
			if err != nil {
				if err == io.EOF && len(buf) > 0 {
					err = nil
				}
				break
			}
		}
		s := strings.TrimSuffix(string(buf), "\r")
		clear(buf)
		a.res <- lineResult{s, err}
	}
}

// line affiche l'invite et lit une ligne ; secret coupe l'écho du terminal. Une
// demande d'arrêt interrompt l'attente, écho rétabli.
func (a *app) line(prompt string, secret bool) (string, error) {
	fmt.Fprint(a.Stderr, prompt)
	restore := func() {}
	if secret && a.NoEcho != nil {
		r, err := a.NoEcho()
		if err != nil {
			return "", fmt.Errorf("écho du terminal : %w", err)
		}
		// L'écho coupé, le retour à la ligne saisi n'est pas affiché.
		restore = func() { r(); fmt.Fprintln(a.Stderr) }
	}
	defer restore()
	a.req <- struct{}{}
	select {
	case r := <-a.res:
		return r.s, r.err
	case <-a.Signals:
		return "", errInterrupted
	}
}

func (a *app) ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), a.timeout)
}

// stored renvoie la session gardée pour cette appliance, si elle vaut encore.
func (a *app) stored() (tokenstore.Session, bool, error) {
	return a.store.Load(a.key, a.Now())
}

// authenticate demande les identifiants, ouvre une session et range son jeton.
func (a *app) authenticate() (tokenstore.Session, error) {
	var none tokenstore.Session
	if a.NoEcho == nil && !a.stdin {
		return none, errors.New("l'entrée n'est pas un terminal : les identifiants ne se saisissent que sur un terminal, sans écho.")
	}
	user, err := a.user, error(nil)
	if a.userFromProfile {
		fmt.Fprintf(a.Stderr, "Compte du profil %s : %s (-user pour un autre)\n", a.name, clean(user))
	}
	if user == "" {
		if user, err = a.line("Compte : ", false); err != nil {
			return none, err
		}
	}
	pass, err := a.line("Phrase de passe : ", true)
	if err != nil {
		return none, err
	}
	code, err := a.line("Code TOTP ou code de secours : ", true)
	if err != nil {
		return none, err
	}
	if user == "" || pass == "" || code == "" {
		return none, errors.New("compte, phrase de passe et code sont tous requis.")
	}
	ctx, cancel := a.ctx()
	sess, err := a.client.Login(ctx, user, pass, strings.TrimSpace(code))
	cancel()
	if err != nil {
		return none, err
	}
	kept := tokenstore.Session{Token: sess.Token, ExpiresAt: sess.ExpiresAt}
	// Premier login réussi : le profil de l'appliance est créé (ou reçoit son
	// compte par défaut), et la session y est rangée.
	if err := a.ensureProfile(user); err != nil {
		a.revoke(sess.Token)
		return none, err
	}
	if err := a.store.Save(a.key, kept); err != nil {
		// Jeton impossible à garder : il est révoqué plutôt que laissé sans maître.
		a.revoke(sess.Token)
		return none, err
	}
	factor := "TOTP"
	if sess.SecondFactor == "recovery" {
		factor = "code de secours"
	}
	fmt.Fprintf(a.Stderr, "Session ouverte pour %s jusqu'à %s (%s). Second facteur : %s.\n",
		clean(user), sess.ExpiresAt.Local().Format("15:04:05"), remaining(sess.ExpiresAt.Sub(a.Now())), factor)
	if sess.RecoveryCodesLeft != nil {
		fmt.Fprintf(a.Stderr, "Code de secours consommé : il en reste %d.\n", *sess.RecoveryCodesLeft)
	}
	return kept, nil
}

// revoke ferme une session côté API ; un jeton déjà refusé est déjà révoqué.
func (a *app) revoke(token string) error {
	ctx, cancel := a.ctx()
	defer cancel()
	err := a.client.Logout(ctx, token)
	if refusedToken(err) {
		return nil
	}
	return err
}

func refusedToken(err error) bool {
	var ae *apiclient.Error
	return errors.As(err, &ae) && ae.Status == 401
}

func (a *app) cmdLogin() int {
	// Contrôle du stockage avant toute saisie ; une session encore valide est
	// révoquée, pour ne pas laisser un jeton sans fichier.
	old, ok, err := a.stored()
	if err != nil {
		return a.fail(err)
	}
	if _, err := a.authenticate(); err != nil {
		return a.fail(err)
	}
	if ok {
		_ = a.revoke(old.Token)
	}
	return ExitOK
}

// cmdRead : whoami, status, enclave, interface, perimeter ou alias, avec la session gardée ; les identifiants ne sont
// demandés que si elle manque, a expiré ou est refusée par l'API.
func (a *app) cmdRead(cmd string) int {
	if a.public {
		if err := a.exec(cmd, ""); err != nil {
			return a.fail(err)
		}
		return ExitOK
	}
	sess, ok, err := a.stored()
	if err != nil {
		return a.fail(err)
	}
	if ok {
		if err = a.exec(cmd, sess.Token); err == nil {
			return ExitOK
		}
		if !refusedToken(err) {
			return a.fail(err)
		}
		_ = a.store.Delete(a.key)
		fmt.Fprintln(a.Stderr, "Session expirée ou fermée.")
	}
	if a.NoEcho == nil && !a.stdin {
		fmt.Fprintln(a.Stderr, "cloison : aucune session ouverte. Lancez « cloison login » depuis un terminal.")
		return ExitFailure
	}
	if sess, err = a.authenticate(); err != nil {
		return a.fail(err)
	}
	if err := a.exec(cmd, sess.Token); err != nil {
		return a.fail(err)
	}
	return ExitOK
}

// cmdLogout révoque le jeton côté API, puis supprime le fichier. Le fichier est
// supprimé même si l'API est injoignable : le jeton ne reste alors nulle part
// sur le poste, et expire de lui-même.
func (a *app) cmdLogout() int {
	sess, ok, err := a.stored()
	if err != nil {
		return a.fail(err)
	}
	if !ok {
		fmt.Fprintln(a.Stderr, "Aucune session ouverte.")
		return ExitOK
	}
	rerr := a.revoke(sess.Token)
	if err := a.store.Delete(a.key); err != nil {
		return a.fail(err)
	}
	if rerr != nil {
		fmt.Fprintf(a.Stderr, "cloison : %s\nJeton supprimé du poste, mais pas révoqué côté API : il expire à %s.\n",
			describe(rerr), sess.ExpiresAt.Local().Format("15:04:05"))
		return ExitFailure
	}
	fmt.Fprintln(a.Stderr, "Session fermée.")
	return ExitOK
}

// fail rend compte d'une erreur.
func (a *app) fail(err error) int {
	if errors.Is(err, errInterrupted) {
		fmt.Fprintln(a.Stderr)
		return ExitInterrupt
	}
	fmt.Fprintln(a.Stderr, "cloison :", describe(err))
	return ExitFailure
}

func (a *app) exec(cmd, token string) error {
	ctx, cancel := a.ctx()
	defer cancel()
	switch cmd {
	case "enclave":
		return a.enclave(ctx, token)
	case "interface":
		return a.iface(ctx, token)
	case "alias":
		return a.alias(ctx, token)
	case "perimeter":
		return a.perimeter(ctx, token)
	case "whoami":
		w, raw, err := a.client.Whoami(ctx, token)
		if err != nil {
			return err
		}
		if a.json {
			return a.raw(raw)
		}
		factor := "TOTP"
		if w.SecondFactor == "recovery" {
			factor = "code de secours"
		}
		fmt.Fprintf(a.Stdout, "Compte         : %s\nSecond facteur : %s\n", clean(w.User), factor)
		if w.RecoveryCodesLeft != nil {
			fmt.Fprintf(a.Stdout, "Codes restants : %d\n", *w.RecoveryCodesLeft)
		}
		fmt.Fprintf(a.Stdout, "Expiration     : %s (%s)\n", w.ExpiresAt.Local().Format("15:04:05"),
			remaining(w.ExpiresAt.Sub(a.Now())))
	case "status":
		s, raw, err := a.client.Status(ctx, token)
		if err != nil {
			return err
		}
		if a.json {
			return a.raw(raw)
		}
		encl := ""
		if v := s.Components["enclaves"]; v != "" { // absent sans session, ou image sans Enclaves
			encl = ", Enclaves : " + label(health, v)
		}
		fmt.Fprintf(a.Stdout, "État    : %s (DNS : %s, heure : %s%s)\nNom     : %s\n", label(health, s.Status),
			label(health, s.Components["dns"]), label(health, s.Components["ntp"]), encl, orDash(s.Name))
		if token == "" {
			return nil
		}
		fmt.Fprintf(a.Stdout, "Produit : %s %s (%s)\nFreeBSD : %s\nHeure   : %s, %s\nDNS     : %s (sonde : %s)\n",
			orDash(s.Product), orDash(s.Version), orDash(s.Flavor), orDash(s.FreeBSD),
			s.Time.UTC().Format(time.RFC3339), label(timeSync, s.TimeSync),
			label(dnsState, s.DNS.State), orDash(s.DNS.Probe))
		fmt.Fprintf(a.Stdout, "Machine : %s\nUUID VM : %s\n", orDash(s.MachineID), orDash(s.VMUUID))
	}
	return nil
}

func (a *app) raw(b []byte) error {
	_, err := fmt.Fprintln(a.Stdout, strings.TrimSpace(string(b)))
	return err
}

var (
	health   = map[string]string{"healthy": "sain", "degraded": "dégradé", "unhealthy": "en défaut"}
	timeSync = map[string]string{"synchronized": "synchronisée", "unsynchronized": "non synchronisée",
		"unknown": "synchronisation inconnue"}
	dnsState = map[string]string{"validated": "réponse validée par DNSSEC", "unvalidated": "réponse non validée",
		"failing": "résolution en échec", "unreachable": "résolveur local injoignable"}
)

func label(m map[string]string, v string) string {
	if l, ok := m[v]; ok {
		return l
	}
	return orDash(v)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return clean(s)
}

// clean neutralise les caractères de contrôle avant affichage sur le terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}

func remaining(d time.Duration) string {
	if d <= 0 {
		return "expirée"
	}
	if d < time.Minute {
		return fmt.Sprintf("%d s", int(d.Seconds()))
	}
	return fmt.Sprintf("%d min", int(d.Round(time.Minute).Minutes()))
}

// describe traduit une erreur pour l'utilisateur.
func describe(err error) string {
	var pe *apiclient.PinError
	var ae *apiclient.Error
	var ve *tls.CertificateVerificationError
	var he x509.HostnameError
	var ue *url.Error
	switch {
	case errors.Is(err, tokenstore.ErrUnsafe):
		return clean(err.Error()) + ".\n  Rien n'y est lu ni écrit. Corrigez ses droits ou supprimez-le, puis relancez « cloison login »."
	case errors.As(err, &pe) && !pe.Presented:
		return "l'API ne présente pas de racine dont vérifier l'empreinte.\n" +
			"  Fournissez la racine de l'appliance par -ca (fichier root.crt de l'appliance ou profil)."
	case errors.As(err, &pe):
		return "racine de l'appliance inattendue.\n" +
			"  Présentée : " + apiclient.FormatFingerprint(pe.Got) + "\n" +
			"  Comparez-la à l'empreinte de la console de l'appliance ; si elles diffèrent, n'allez pas plus loin."
	case errors.As(err, &he):
		return "le certificat de l'API ne porte pas le nom « " + clean(he.Host) + " ».\n" +
			"  Joignez l'API par un nom qu'il porte, ou indiquez ce nom par -server-name."
	case errors.As(err, &ve):
		return "certificat de l'API refusé : " + clean(ve.Err.Error()) + "\n" +
			"  Il n'est pas émis par la racine enregistrée ou donnée, ou n'est pas valable : n'allez pas plus loin.\n" +
			"  Si l'appliance a vraiment changé de racine (vérifiez à sa console), « cloison forget-root », puis -fingerprint."
	case errors.As(err, &ae):
		switch {
		case ae.Kind == "invalid_token":
			return "session expirée ou fermée."
		case ae.Status == 429 && ae.RetryAfter > 0:
			return fmt.Sprintf("%s Nouvel essai possible dans %d s.", clean(ae.Error()), int(ae.RetryAfter.Seconds()))
		}
		return clean(ae.Error())
	case errors.As(err, &ue):
		if ue.Timeout() {
			return "API injoignable : délai dépassé."
		}
		return "API injoignable : " + clean(ue.Err.Error())
	}
	return clean(err.Error())
}
