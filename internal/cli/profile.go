// SPDX-License-Identifier: BSD-2-Clause

package cli

// Profils d'appliance (ADR-0018, révision du 2026-12-27, cloisonos#64) : une
// appliance = un profil (adresse de l'API, nom vérifié, empreinte de la racine,
// compte par défaut ; aucun secret), dans profiles.json à côté des sessions. Le
// premier login réussi crée le profil et en fait le profil courant ; la session
// et la racine sont rangées dans le répertoire du profil. Ce qui était rangé par
// adresse avant les profils y est repris au premier usage.

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/apiclient"
	"github.com/Cloison-OS/cloisonos/internal/tokenstore"
)

// internalDomain : domaine interne de la mini-PKI (pki.InternalDomain), dont les
// noms ne désignent pas une appliance en particulier.
const internalDomain = "cloison.internal"

const profileUsage = `Usage : cloison profile <commande> [<nom>] [options]

Un profil désigne une appliance : adresse de l'API, nom vérifié, empreinte de
la racine et compte par défaut. Aucun secret n'y est écrit. Le premier login
réussi en crée un, nommé d'après l'appliance, devenu le profil courant.

Commandes :
  add <nom> -api … [-server-name …] -fingerprint … | -ca … [-user …]
            ajoute un profil, sans se connecter ; il devient le profil courant
            s'il n'y en avait pas
  set <nom> [-api …] [-server-name …] [-fingerprint … | -ca …] [-user …]
            modifie un profil ; une empreinte enregistrée ne se change qu'après
            « cloison -profile <nom> forget-root »
  list      profils enregistrés (* : profil courant)
  show [<nom>]
            détail d'un profil (par défaut, le profil courant)
  use <nom> en fait le profil courant
  rm <nom>  révoque sa session si l'appliance est joignable, puis supprime le
            profil, son jeton et sa racine enregistrée

Choix du profil d'une commande : -profile <nom> ou CLOISON_PROFILE, sinon le
profil qui porte l'adresse donnée (-api), sinon le profil courant.

Options :
`

// pickProfile désigne le profil en vigueur : celui choisi (-profile,
// CLOISON_PROFILE), sinon celui qui porte l'adresse donnée, sinon le profil
// courant. Vide : aucun.
func pickProfile(pf tokenstore.Profiles, sel, api, server string) (string, error) {
	if sel != "" {
		if err := tokenstore.ValidProfileName(sel); err != nil {
			return "", err
		}
		if _, ok := pf.Profiles[sel]; !ok {
			return "", fmt.Errorf("profil inconnu : %s (« cloison profile list »)", sel)
		}
		return sel, nil
	}
	if api == "" {
		return pf.Current, nil
	}
	ep, err := apiclient.ParseEndpoint(api, server)
	if err != nil {
		return "", err
	}
	var found []string
	for _, n := range pf.Names() {
		p := pf.Profiles[n]
		pe, err := apiclient.ParseEndpoint(p.API, p.ServerName)
		if err == nil && pe.Base == ep.Base && (server == "" || pe.Server == ep.Server) {
			found = append(found, n)
		}
	}
	switch {
	case len(found) == 0:
		return "", nil
	case len(found) == 1:
		return found[0], nil
	case slices.Contains(found, pf.Current):
		return pf.Current, nil
	}
	return "", fmt.Errorf("plusieurs profils pour %s : %s ; précisez -profile", ep.Base, strings.Join(found, ", "))
}

// editProfiles relit le fichier de profils, le modifie par fn et l'écrit.
func (a *app) editProfiles(fn func(*tokenstore.Profiles) error) error {
	pf, err := a.base.LoadProfiles()
	if err != nil {
		return err
	}
	if err := fn(&pf); err != nil {
		return err
	}
	return a.base.SaveProfiles(pf)
}

// saveProfile écrit le profil en vigueur.
func (a *app) saveProfile() error {
	return a.editProfiles(func(pf *tokenstore.Profiles) error {
		if _, ok := pf.Profiles[a.name]; !ok {
			return fmt.Errorf("profil %s supprimé entre-temps", a.name)
		}
		pf.Profiles[a.name] = a.prof
		return nil
	})
}

// clearFingerprint retire l'empreinte du profil en vigueur (forget-root).
func (a *app) clearFingerprint() error {
	if a.name == "" || a.prof.Fingerprint == "" {
		return nil
	}
	a.prof.Fingerprint, a.recorded = "", nil
	return a.saveProfile()
}

// adopt reprend dans le profil en vigueur la racine et la session rangées par
// adresse avant les profils, si le profil n'a pas encore de racine et que
// l'empreinte concorde. Une racine qui diffère n'est pas reprise.
func (a *app) adopt() error {
	if _, ok, err := a.store.LoadRoot(a.rootKey); ok || err != nil {
		return err
	}
	legacy, err := loadRoot(a.base, a.rootKey)
	if errors.Is(err, errBadRoot) || legacy == nil {
		return nil // rien à reprendre ; une racine illisible reste à sa place
	}
	if err != nil {
		return err
	}
	fp := apiclient.RootFingerprint(legacy)
	if a.recorded != nil && *a.recorded != fp {
		return nil
	}
	if _, err := a.base.Move(a.store, sessionKeyFor(fp, a.ep.Base, a.ep.Server), a.rootKey); err != nil {
		return err
	}
	if a.recorded == nil {
		a.recorded = &fp
		a.prof.Fingerprint = apiclient.FormatFingerprint(fp)
		if err := a.saveProfile(); err != nil {
			return err
		}
	}
	a.notes = append(a.notes, fmt.Sprintf("Racine et session déjà enregistrées pour %s reprises dans le profil %s.",
		clean(a.ep.Base), a.name))
	return nil
}

// ensureProfile crée le profil de l'appliance après une connexion vérifiée
// (premier login réussi, ou reprise d'une session rangée par adresse), nommé
// d'après le nom vérifié ou le certificat de l'API, et en fait le profil
// courant. Si un profil est déjà en vigueur, il reçoit seulement son compte par
// défaut s'il n'en avait pas.
func (a *app) ensureProfile(user string) error {
	if a.name != "" {
		if a.prof.User == "" && user != "" {
			a.prof.User = user
			if err := a.saveProfile(); err != nil {
				return err
			}
			a.notes = append(a.notes, fmt.Sprintf("Compte par défaut du profil %s : %s.", a.name, clean(user)))
		}
		return nil
	}
	p := tokenstore.Profile{API: a.ep.Addr, ServerName: a.ep.Server, User: user}
	if root := a.client.Root(); root != nil {
		p.Fingerprint = apiclient.FormatFingerprint(apiclient.RootFingerprint(root))
	}
	var name string
	err := a.editProfiles(func(pf *tokenstore.Profiles) error {
		name = freeName(*pf, applianceName(a.ep.Server, a.client.Leaf()))
		pf.Profiles[name] = p
		pf.Current = name
		return nil
	})
	if err != nil {
		return err
	}
	legacy := a.store
	a.name, a.prof, a.store = name, p, a.base.Profile(name)
	if p.Fingerprint != "" {
		fp := apiclient.RootFingerprint(a.client.Root())
		a.recorded = &fp
	}
	moved, err := legacy.Move(a.store, a.key, a.rootKey)
	if err != nil {
		return err
	}
	msg := fmt.Sprintf("Profil %s créé et devenu le profil courant (API %s, nom vérifié %s", name, clean(p.API), clean(p.ServerName))
	if user != "" {
		msg += ", compte " + clean(user)
	}
	msg += ") : les commandes suivantes n'ont plus besoin d'options."
	if moved {
		msg += "\nRacine et session déjà enregistrées pour cette adresse reprises dans le profil."
	}
	a.notes = append(a.notes, msg)
	return nil
}

// applianceName tire un nom de profil du nom vérifié, s'il n'est pas une adresse,
// sinon des noms du certificat de l'API (le nom d'hôte de l'appliance y figure) :
// premier label, hors domaine interne de la mini-PKI. À défaut : « appliance ».
func applianceName(server string, leaf *x509.Certificate) string {
	var names []string
	if net.ParseIP(server) == nil {
		names = append(names, server)
	}
	if leaf != nil {
		names = append(names, leaf.DNSNames...)
	}
	for _, n := range names {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		if n == "" || n == internalDomain || strings.HasSuffix(n, "."+internalDomain) || strings.HasPrefix(n, "*") {
			continue
		}
		label, _, _ := strings.Cut(n, ".")
		b := []byte(label)
		for i, c := range b {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				b[i] = '-'
			}
		}
		if len(b) > 31 {
			b = b[:31]
		}
		if tokenstore.ValidProfileName(string(b)) == nil {
			return string(b)
		}
	}
	return "appliance"
}

// freeName renvoie name, ou name-2, name-3… s'il est pris.
func freeName(pf tokenstore.Profiles, name string) string {
	if _, ok := pf.Profiles[name]; !ok {
		return name
	}
	for i := 2; ; i++ {
		suffix := "-" + strconv.Itoa(i)
		n := name
		if len(n)+len(suffix) > 31 {
			n = n[:31-len(suffix)]
		}
		if _, ok := pf.Profiles[n+suffix]; !ok {
			return n + suffix
		}
	}
}

// profileOpts : options des sous-commandes de profile.
type profileOpts struct {
	api, server, pin, ca, user *string
	json                       *bool
	set                        map[string]bool // options données
}

// parseInterleaved lit options et arguments mêlés (« add demo0 -api … »).
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if args = fs.Args(); len(args) == 0 {
			return pos, nil
		}
		pos, args = append(pos, args[0]), args[1:]
	}
}

// cmdProfile : cloison profile <add|set|list|show|use|rm>. globals : options
// données avant « profile ».
func (a *app) cmdProfile(args []string, globals map[string]string) int {
	fs := flag.NewFlagSet("cloison profile", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	fs.Usage = func() { fmt.Fprint(a.Stderr, profileUsage); fs.PrintDefaults() }
	o := profileOpts{
		api:    fs.String("api", globals["api"], "add, set : adresse de l'API, « hôte » ou « hôte:port »"),
		server: fs.String("server-name", globals["server-name"], "add, set : nom vérifié dans le certificat de l'API (par défaut, l'hôte de -api)"),
		pin:    fs.String("fingerprint", globals["fingerprint"], "add, set : empreinte SHA-256 de la racine de l'appliance, lue sur la console"),
		ca:     fs.String("ca", globals["ca"], "add, set : racine de l'appliance en PEM, au lieu de -fingerprint"),
		user:   fs.String("user", globals["user"], "add, set : compte par défaut"),
		json:   fs.Bool("json", a.json, "list, show : sortie JSON"),
		set:    map[string]bool{},
	}
	if len(args) == 0 {
		fs.Usage()
		return ExitUsage
	}
	sub := args[0]
	switch sub {
	case "-h", "-help", "--help", "help":
		fs.Usage()
		return ExitOK
	}
	pos, err := parseInterleaved(fs, args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	for k := range globals {
		o.set[k] = true
	}
	fs.Visit(func(f *flag.Flag) { o.set[f.Name] = true })
	want := map[string][2]int{"add": {1, 1}, "set": {1, 1}, "list": {0, 0}, "show": {0, 1}, "use": {1, 1}, "rm": {1, 1}}
	n, ok := want[sub]
	if !ok {
		fmt.Fprintf(a.Stderr, "cloison : commande de profil inconnue : %s\n\n", clean(sub))
		fs.Usage()
		return ExitUsage
	}
	if len(pos) < n[0] || len(pos) > n[1] {
		fs.Usage()
		return ExitUsage
	}
	name := ""
	if len(pos) == 1 {
		name = pos[0]
		if err := tokenstore.ValidProfileName(name); err != nil {
			fmt.Fprintln(a.Stderr, "cloison :", clean(err.Error()))
			return ExitUsage
		}
	}
	pf, err := a.base.LoadProfiles()
	if err != nil {
		return a.fail(err)
	}
	if sub != "add" && name != "" {
		if _, ok := pf.Profiles[name]; !ok {
			fmt.Fprintf(a.Stderr, "cloison : profil inconnu : %s (« cloison profile list »)\n", name)
			return ExitFailure
		}
	}
	switch sub {
	case "add":
		return a.profileAdd(pf, name, o)
	case "set":
		return a.profileSet(pf, name, o)
	case "list":
		return a.profileList(pf, *o.json)
	case "show":
		return a.profileShow(pf, name, *o.json)
	case "use":
		if err := a.editProfiles(func(pf *tokenstore.Profiles) error {
			if _, ok := pf.Profiles[name]; !ok {
				return fmt.Errorf("profil %s supprimé entre-temps", name)
			}
			pf.Current = name
			return nil
		}); err != nil {
			return a.fail(err)
		}
		p := pf.Profiles[name]
		fmt.Fprintf(a.Stderr, "Profil courant : %s (API %s, nom vérifié %s).\n", name, clean(p.API), clean(p.ServerName))
		return ExitOK
	default:
		return a.profileRm(pf, name)
	}
}

// anchor lit l'ancre donnée (-fingerprint, -ca) ; nil si aucune. Données
// ensemble, elles doivent concorder.
func anchor(pin, caFile string) (*[sha256.Size]byte, error) {
	var fp *[sha256.Size]byte
	if pin != "" {
		p, err := apiclient.ParseFingerprint(pin)
		if err != nil {
			return nil, err
		}
		fp = &p
	}
	if caFile != "" {
		root, err := readRoot(caFile)
		if err != nil {
			return nil, err
		}
		r := apiclient.RootFingerprint(root)
		if fp != nil && *fp != r {
			return nil, errors.New("-fingerprint et -ca désignent deux racines différentes")
		}
		fp = &r
	}
	return fp, nil
}

func validUser(u string) error {
	if len(u) > 64 || clean(u) != u || strings.TrimSpace(u) != u {
		return errors.New("compte invalide")
	}
	return nil
}

// profileAdd ajoute un profil sans se connecter ; il reprend la racine et la
// session rangées par adresse pour cette API, si elles concordent.
func (a *app) profileAdd(pf tokenstore.Profiles, name string, o profileOpts) int {
	if _, ok := pf.Profiles[name]; ok {
		fmt.Fprintf(a.Stderr, "cloison : le profil %s existe déjà (« cloison profile set %s … » pour le modifier).\n", name, name)
		return ExitFailure
	}
	if *o.api == "" {
		fmt.Fprintln(a.Stderr, "cloison : -api est obligatoire pour ajouter un profil.")
		return ExitUsage
	}
	ep, err := apiclient.ParseEndpoint(*o.api, *o.server)
	if err != nil {
		fmt.Fprintln(a.Stderr, "cloison :", err)
		return ExitUsage
	}
	fp, err := anchor(*o.pin, *o.ca)
	if err != nil {
		fmt.Fprintln(a.Stderr, "cloison :", clean(err.Error()))
		return ExitUsage
	}
	if err := validUser(*o.user); err != nil {
		fmt.Fprintln(a.Stderr, "cloison :", err)
		return ExitUsage
	}
	a.ep, a.rootKey, a.name = ep, rootKey(ep), name
	legacy, err := loadRoot(a.base, a.rootKey)
	if err != nil && !errors.Is(err, errBadRoot) {
		return a.fail(err)
	}
	switch {
	case legacy != nil:
		lfp := apiclient.RootFingerprint(legacy)
		if fp != nil && *fp != lfp {
			return a.refuseOther(lfp)
		}
		fp = &lfp
	case fp == nil:
		fmt.Fprintln(a.Stderr, "cloison : -fingerprint (ou -ca) est obligatoire : aucune racine enregistrée pour cette API.\n"+
			"  L'empreinte de la racine de l'appliance se lit sur sa console.")
		return ExitUsage
	}
	p := tokenstore.Profile{API: ep.Addr, ServerName: ep.Server, Fingerprint: apiclient.FormatFingerprint(*fp), User: *o.user}
	current := ""
	if err := a.editProfiles(func(pf *tokenstore.Profiles) error {
		if _, ok := pf.Profiles[name]; ok {
			return fmt.Errorf("le profil %s existe déjà", name)
		}
		pf.Profiles[name] = p
		if pf.Current == "" {
			pf.Current = name
		}
		current = pf.Current
		return nil
	}); err != nil {
		return a.fail(err)
	}
	moved := false
	if legacy != nil {
		if moved, err = a.base.Move(a.base.Profile(name), sessionKeyFor(*fp, ep.Base, ep.Server), a.rootKey); err != nil {
			return a.fail(err)
		}
	}
	msg := fmt.Sprintf("Profil %s ajouté (API %s, nom vérifié %s, empreinte %s", name, clean(p.API), clean(p.ServerName), p.Fingerprint)
	if p.User != "" {
		msg += ", compte " + clean(p.User)
	}
	msg += ")."
	if current == name {
		msg += " Il est devenu le profil courant."
	} else {
		msg += fmt.Sprintf(" Profil courant inchangé (%s) : « cloison profile use %s » pour en changer.", current, name)
	}
	fmt.Fprintln(a.Stderr, msg)
	if moved {
		fmt.Fprintln(a.Stderr, "Racine et session déjà enregistrées pour cette adresse reprises dans le profil.")
	}
	return ExitOK
}

// profileSet modifie un profil. Une empreinte enregistrée (ou une racine) ne
// change pas : « forget-root » d'abord. Si l'adresse ou le nom vérifié changent,
// la racine suit le profil et la session locale est supprimée (elle était liée
// à l'ancienne adresse).
func (a *app) profileSet(pf tokenstore.Profiles, name string, o profileOpts) int {
	old := pf.Profiles[name]
	p := old
	changed := false
	for _, k := range []string{"api", "server-name", "fingerprint", "ca", "user"} {
		changed = changed || o.set[k]
	}
	if !changed {
		fmt.Fprintln(a.Stderr, "cloison : rien à modifier : -api, -server-name, -fingerprint, -ca ou -user.")
		return ExitUsage
	}
	oldEP, err := apiclient.ParseEndpoint(old.API, old.ServerName)
	if err != nil {
		fmt.Fprintf(a.Stderr, "cloison : profil %s invalide : %v\n", name, err)
		return ExitFailure
	}
	ep := oldEP
	if o.set["api"] || o.set["server-name"] {
		addr, server := old.API, old.ServerName
		if o.set["api"] {
			addr, server = *o.api, "" // nom vérifié : l'hôte de la nouvelle adresse, sauf -server-name
		}
		if o.set["server-name"] {
			server = *o.server
		}
		if ep, err = apiclient.ParseEndpoint(addr, server); err != nil {
			fmt.Fprintln(a.Stderr, "cloison :", err)
			return ExitUsage
		}
		p.API, p.ServerName = ep.Addr, ep.Server
	}
	ps := a.base.Profile(name)
	stored, err := loadRoot(ps, rootKey(oldEP))
	if err != nil {
		return a.fail(err)
	}
	if o.set["fingerprint"] || o.set["ca"] {
		fp, err := anchor(*o.pin, *o.ca)
		if err != nil || fp == nil {
			if err == nil {
				err = errors.New("empreinte vide")
			}
			fmt.Fprintln(a.Stderr, "cloison :", clean(err.Error()))
			return ExitUsage
		}
		cur := old.Fingerprint
		if stored != nil {
			cur = apiclient.FormatFingerprint(apiclient.RootFingerprint(stored))
		}
		if cur != "" && cur != apiclient.FormatFingerprint(*fp) {
			fmt.Fprintf(a.Stderr, "cloison : le profil %s a déjà une empreinte (%s) : elle ne se change pas ici.\n"+
				"  Si l'appliance a vraiment changé de racine (vérifiez à sa console), lancez\n"+
				"  « cloison -profile %s forget-root », puis reprenez avec -fingerprint ou -ca.\n", name, cur, name)
			return ExitFailure
		}
		p.Fingerprint = apiclient.FormatFingerprint(*fp)
	}
	if o.set["user"] {
		if err := validUser(*o.user); err != nil {
			fmt.Fprintln(a.Stderr, "cloison :", err)
			return ExitUsage
		}
		p.User = *o.user
	}
	moved := ep.Base != oldEP.Base || ep.Server != oldEP.Server
	if moved {
		// La racine désigne toujours l'appliance : elle suit le profil. La session,
		// liée à l'ancienne adresse, est supprimée du poste.
		if stored != nil {
			pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: stored.Raw})
			if err := ps.SaveRoot(rootKey(ep), pemBytes); err != nil {
				return a.fail(err)
			}
			if err := ps.Delete(sessionKeyFor(apiclient.RootFingerprint(stored), oldEP.Base, oldEP.Server)); err != nil {
				return a.fail(err)
			}
			if err := ps.DeleteRoot(rootKey(oldEP)); err != nil {
				return a.fail(err)
			}
		} else if old.Fingerprint != "" {
			if fp, err := apiclient.ParseFingerprint(old.Fingerprint); err == nil {
				if err := ps.Delete(sessionKeyFor(fp, oldEP.Base, oldEP.Server)); err != nil {
					return a.fail(err)
				}
			}
		}
	}
	if err := a.editProfiles(func(pf *tokenstore.Profiles) error {
		if _, ok := pf.Profiles[name]; !ok {
			return fmt.Errorf("profil %s supprimé entre-temps", name)
		}
		pf.Profiles[name] = p
		return nil
	}); err != nil {
		return a.fail(err)
	}
	user := p.User
	if user == "" {
		user = "aucun"
	}
	fp := p.Fingerprint
	if fp == "" {
		fp = "aucune"
	}
	fmt.Fprintf(a.Stderr, "Profil %s modifié : API %s, nom vérifié %s, empreinte %s, compte par défaut %s.\n",
		name, clean(p.API), clean(p.ServerName), fp, clean(user))
	if moved {
		fmt.Fprintln(a.Stderr, "Adresse changée : la session locale éventuelle est supprimée (non révoquée, elle expire d'elle-même) ;\n"+
			"relancez « cloison login ».")
	}
	return ExitOK
}

// profileState : ce que le poste garde pour un profil.
type profileState struct {
	ep        apiclient.Endpoint
	root      *x509.Certificate
	pin       *[sha256.Size]byte
	sess      tokenstore.Session
	hasSess   bool
	sessKey   [sha256.Size]byte
	rootKey   [sha256.Size]byte
	directory string
}

func (a *app) profileState(name string, p tokenstore.Profile) (profileState, error) {
	var st profileState
	ep, err := apiclient.ParseEndpoint(p.API, p.ServerName)
	if err != nil {
		return st, fmt.Errorf("profil %s invalide : %v", name, err)
	}
	ps := a.base.Profile(name)
	st.ep, st.rootKey, st.directory = ep, rootKey(ep), ps.Dir
	if st.root, err = loadRoot(ps, st.rootKey); err != nil {
		return st, err
	}
	switch {
	case st.root != nil:
		fp := apiclient.RootFingerprint(st.root)
		st.pin = &fp
	case p.Fingerprint != "":
		fp, err := apiclient.ParseFingerprint(p.Fingerprint)
		if err != nil {
			return st, fmt.Errorf("profil %s invalide : %v", name, err)
		}
		st.pin = &fp
	}
	if st.pin != nil {
		st.sessKey = sessionKeyFor(*st.pin, ep.Base, ep.Server)
		if st.sess, st.hasSess, err = ps.Load(st.sessKey, a.Now()); err != nil {
			return st, err
		}
	}
	return st, nil
}

// profileJSON : profil en JSON (list, show) ; jamais de jeton.
type profileJSON struct {
	Name           string     `json:"name"`
	Current        bool       `json:"current"`
	API            string     `json:"api"`
	ServerName     string     `json:"server_name"`
	Fingerprint    string     `json:"fingerprint,omitempty"`
	User           string     `json:"user,omitempty"`
	RootSaved      bool       `json:"root_saved"`
	SessionExpires *time.Time `json:"session_expires_at,omitempty"`
}

func (a *app) describeProfile(pf tokenstore.Profiles, name string) (profileJSON, error) {
	p := pf.Profiles[name]
	st, err := a.profileState(name, p)
	j := profileJSON{Name: name, Current: pf.Current == name, API: p.API, ServerName: p.ServerName,
		Fingerprint: p.Fingerprint, User: p.User, RootSaved: st.root != nil}
	if st.hasSess {
		exp := st.sess.ExpiresAt
		j.SessionExpires = &exp
	}
	return j, err
}

func (a *app) sessionLabel(j profileJSON) string {
	if j.SessionExpires == nil {
		return "aucune"
	}
	return fmt.Sprintf("ouverte jusqu'à %s (%s)", j.SessionExpires.Local().Format("15:04:05"), remaining(j.SessionExpires.Sub(a.Now())))
}

func (a *app) profileList(pf tokenstore.Profiles, asJSON bool) int {
	names := pf.Names()
	all := make([]profileJSON, 0, len(names))
	for _, n := range names {
		j, err := a.describeProfile(pf, n)
		if err != nil {
			return a.fail(err)
		}
		all = append(all, j)
	}
	if asJSON {
		return a.printJSON(all)
	}
	if len(all) == 0 {
		fmt.Fprintln(a.Stderr, "Aucun profil. Le premier « cloison -api <adresse> -fingerprint <empreinte> login » réussi en crée un.")
		return ExitOK
	}
	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  PROFIL\tAPI\tNOM VÉRIFIÉ\tCOMPTE\tSESSION")
	for _, j := range all {
		mark := " "
		if j.Current {
			mark = "*"
		}
		fmt.Fprintf(tw, "%s %s\t%s\t%s\t%s\t%s\n", mark, j.Name, clean(j.API), clean(j.ServerName), orDash(j.User), a.sessionLabel(j))
	}
	tw.Flush()
	return ExitOK
}

func (a *app) profileShow(pf tokenstore.Profiles, name string, asJSON bool) int {
	if name == "" {
		if name = pf.Current; name == "" {
			fmt.Fprintln(a.Stderr, "cloison : aucun profil courant (« cloison profile list », « cloison profile use <nom> »).")
			return ExitFailure
		}
	}
	j, err := a.describeProfile(pf, name)
	if err != nil {
		return a.fail(err)
	}
	if asJSON {
		return a.printJSON(j)
	}
	cur, root := "", "à obtenir au premier contact"
	if j.Current {
		cur = " (profil courant)"
	}
	if j.RootSaved {
		root = "enregistrée"
	}
	fmt.Fprintf(a.Stdout, "Profil      : %s%s\nAPI         : %s\nNom vérifié : %s\nEmpreinte   : %s\nRacine      : %s\nCompte      : %s\nSession     : %s\nRépertoire  : %s\n",
		j.Name, cur, clean(j.API), clean(j.ServerName), orDash(j.Fingerprint), root, orDash(j.User), a.sessionLabel(j),
		clean(a.base.Profile(name).Dir))
	return ExitOK
}

func (a *app) printJSON(v any) int {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return a.fail(err)
	}
	fmt.Fprintln(a.Stdout, string(b))
	return ExitOK
}

// profileRm révoque la session du profil si l'appliance est joignable, efface le
// jeton local dans tous les cas, puis la racine enregistrée et le profil. Si la
// révocation échoue, la suppression a lieu quand même et la CLI le dit, comme
// logout.
func (a *app) profileRm(pf tokenstore.Profiles, name string) int {
	p := pf.Profiles[name]
	st, err := a.profileState(name, p)
	if err != nil {
		return a.fail(err) // droits trop larges, racine illisible : rien n'est supprimé
	}
	var rerr error
	if st.hasSess {
		trust := apiclient.Trust{Root: st.root, Server: st.ep.Server}
		if st.root == nil {
			trust.Pin = st.pin
		}
		if a.client, err = apiclient.New(st.ep.Addr, trust, a.timeout); err != nil {
			rerr = err
		} else {
			rerr = a.revoke(st.sess.Token)
		}
	}
	ps := a.base.Profile(name)
	if err := ps.Clear(); err != nil {
		return a.fail(err)
	}
	wasCurrent := false
	if err := a.editProfiles(func(pf *tokenstore.Profiles) error {
		delete(pf.Profiles, name)
		if pf.Current == name {
			pf.Current, wasCurrent = "", true
		}
		return nil
	}); err != nil {
		return a.fail(err)
	}
	if st.hasSess {
		if rerr != nil {
			fmt.Fprintf(a.Stderr, "cloison : %s\nJeton supprimé du poste, mais pas révoqué côté API : il expire à %s.\n",
				describe(rerr), st.sess.ExpiresAt.Local().Format("15:04:05"))
		} else {
			fmt.Fprintln(a.Stderr, "Session fermée.")
		}
	}
	msg := fmt.Sprintf("Profil %s supprimé, avec sa racine enregistrée et son jeton.", name)
	if wasCurrent {
		msg += " Il n'y a plus de profil courant : « cloison profile use <nom> »."
	}
	fmt.Fprintln(a.Stderr, msg)
	if rerr != nil {
		return ExitFailure
	}
	return ExitOK
}
