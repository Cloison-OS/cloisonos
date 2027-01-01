// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/cinit"
	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
	"github.com/Cloison-OS/cloisonos/internal/tunnelrules"
)

// Emplacements par défaut.
const (
	// DefaultRoots : racines minimales des jails, une par Enclave, construites avec
	// l'image et montées en lecture seule.
	DefaultRoots = "/usr/local/share/cloison/enclaves"
	// DefaultRun : répertoire de l'hôte où vivent les sockets de CloisonOS.
	DefaultRun = "/var/run/cloison"
	// DefaultAnchors : ancres DNSSEC tenues à jour par unbound (RFC 5011), dans data.
	DefaultAnchors = "/var/db/cloison-unbound"
	// DefaultGroup : lecteurs de l'état.
	DefaultGroup = "cloisonapi"
)

// inJail : répertoire de l'outil dans chaque jail, en lecture seule.
const inJail = "/var/run/cloison"

// ruleset : jeu de règles devfs des jails, périphériques de base seulement. bpf n'en
// fait pas partie : startDHCP l'ouvre le temps de lancer dhclient.
const ruleset = "20"

var devices = []string{"null", "zero", "random", "urandom", "stdin", "stdout", "stderr", "fd", "fd/*"}

// Comptes de la base FreeBSD.
const (
	uidUnbound = 59
	uidNTP     = 123
)

// limits : ressources de chaque Enclave, bornées par l'hôte (rctl(8), sujet jail). Écrites
// comme rctl les relit : tailles en octets. swapuse compte la mémoire anonyme et partagée
// réservée, même sans swap ; memoryuse, la mémoire résidente, dont le noyau ignore deny.
var limits = map[string][]string{
	enclavestate.Edge: {
		fmt.Sprint("memoryuse:sigkill=", 256<<20), fmt.Sprint("swapuse:deny=", 256<<20),
		"maxproc:deny=128", "openfiles:deny=2048"},
	enclavestate.Mgmt: {
		fmt.Sprint("memoryuse:sigkill=", 1536<<20), fmt.Sprint("swapuse:deny=", 1536<<20),
		"maxproc:deny=256", "openfiles:deny=4096"},
}

const (
	cmdTimeout  = 30 * time.Second
	dhcpTimeout = 45 * time.Second
	// Lancement de dhclient : attente du lien, puis de l'ouverture de bpf.
	carrierTimeout = 10 * time.Second
	openTimeout    = 5 * time.Second
	pollDelay      = 20 * time.Millisecond
	devdPipe       = "devd.seqpacket.pipe"
)

// ErrFailed : une Enclave n'est pas en place ; la cause est dans l'état.
var ErrFailed = errors.New("Enclaves non créées : administration fermée")

// Tool crée, relève et défait les Enclaves.
type Tool struct {
	StateDir  string // répertoire d'état de cloison-init (interfaces.json)
	StateFile string // enclavestate.Path
	Roots     string
	Run       string
	Anchors   string
	Group     string
	Config    string // configuration enregistrée des alias et des cases (netclass.DefaultConfig)
	Audit     audit.Logger
	// Restart : services rc relancés par Refresh quand les adresses d'administration
	// changent (certificat, écoute du relais).
	Restart []string
	// Tunnels rend les tunnels que les Perimeters peuvent citer ; nil : aucun.
	Tunnels func() ([]netclass.Tunnel, error)

	// Remplaçables dans les essais.
	Exec       func(ctx context.Context, c Command) ([]byte, error)
	Interfaces func() ([]ifsel.Interface, error)
	JailID     func(name string) (int, error)
	HasIface   func(name string) bool
	Now        func() time.Time
	// BootID rend kern.boot_id en hexadécimal, ou une chaîne vide.
	BootID func() string
	// Chown vaut faux dans les essais sans root.
	NoChown bool
}

// Command est une commande de la base à lancer.
type Command struct {
	// Stdin, Stdout, Stderr : fichiers ouverts en lecture et écriture à la place de
	// l'entrée ou d'une sortie.
	Stdin, Stdout, Stderr string
	Input                 []byte // entrée standard, à défaut de Stdin
	Timeout               time.Duration
	Args                  []string
}

// SystemExec lance la commande, sans environnement hérité. L'erreur porte la fin de
// sa sortie d'erreur.
func SystemExec(ctx context.Context, c Command) ([]byte, error) {
	if c.Timeout == 0 {
		c.Timeout = cmdTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Args[0], c.Args[1:]...)
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin", "LC_ALL=C"}
	cmd.Dir = "/"
	// Un démon lancé par la commande garde ses sorties ouvertes : ne pas l'attendre.
	cmd.WaitDelay = 2 * time.Second
	var out, errb limited
	cmd.Stdout, cmd.Stderr = &out, &errb
	if c.Input != nil {
		cmd.Stdin = bytes.NewReader(c.Input)
	}
	for i, path := range []string{c.Stdin, c.Stdout, c.Stderr} {
		if path == "" {
			continue
		}
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		switch i {
		case 0:
			cmd.Stdin = f
		case 1:
			cmd.Stdout = f
		case 2:
			cmd.Stderr = f
		}
	}
	err := cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) {
		err = nil
	}
	if err != nil {
		msg := strings.TrimSpace(errb.String())
		if i := strings.LastIndexByte(msg, '\n'); i >= 0 {
			msg = msg[i+1:]
		}
		return out.Bytes(), fmt.Errorf("%s : %w (%s)", filepath.Base(c.Args[0]), err, clip(msg, 200))
	}
	return out.Bytes(), nil
}

// maxOutput borne la sortie d'une commande : les règles d'un Perimeter et leurs compteurs.
const maxOutput = 2 << 20

// limited garde au plus maxOutput octets et un de plus, puis jette la suite.
type limited struct{ bytes.Buffer }

func (l *limited) Write(p []byte) (int, error) {
	if room := maxOutput + 1 - l.Len(); room > 0 {
		l.Buffer.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// clip coupe un texte à n octets, sur une frontière de caractère, et sur une ligne.
func clip(s string, n int) string {
	s = strings.ToValidUTF8(strings.Join(strings.Fields(s), " "), "?")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func (t *Tool) run(ctx context.Context, args ...string) error {
	_, err := t.Exec(ctx, Command{Args: args})
	return err
}

func (t *Tool) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

func (t *Tool) root(name string) string { return filepath.Join(t.Run, "jails", name) }

// Lock prend le verrou de l'outil : une opération à la fois. wait faux : rend faux si
// une autre est en cours.
func (t *Tool) Lock(wait bool) (unlock func(), ok bool, err error) {
	if err := os.MkdirAll(t.Run, 0o755); err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(filepath.Join(t.Run, "enclave.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, false, err
	}
	how := syscall.LOCK_EX
	if !wait {
		how |= syscall.LOCK_NB
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return func() { f.Close() }, true, nil
}

// failure est l'échec d'une Enclave ; Enclave vide : refus d'ensemble.
type failure struct {
	Enclave string
	Err     error
}

func (f *failure) Error() string { return f.Err.Error() }
func (f *failure) Unwrap() error { return f.Err }

// Up crée les Enclaves. Déjà en place, il ne fait que relever leur état.
func (t *Tool) Up(ctx context.Context) error {
	if t.inPlace() {
		t.Audit.Event("enclaves.unchanged")
		return t.Refresh(ctx)
	}
	undo, serr := t.settle()
	if serr != nil {
		audit.Alert(t.Audit, "enclave.addressing.failed", "reason", clip(serr.Error(), 200))
	}
	err := t.create(ctx)
	if err != nil && undo != nil && ctx.Err() == nil {
		// Un adressage jamais éprouvé ne doit pas empêcher de démarrer : il est rejeté.
		if uerr := undo("échec au démarrage : " + clip(err.Error(), 200)); uerr == nil {
			err = t.create(ctx)
		}
	}
	if err == nil {
		t.changed(notedDirty, "")
		err = t.observe(ctx, nil)
		t.adminChanged() // référence de Refresh : les services démarrent avec cet état
		return err
	}
	// Tout ou rien : ce qui a été créé est défait avant d'écrire l'état, même si
	// l'outil est interrompu.
	if derr := t.teardown(context.WithoutCancel(ctx)); derr != nil {
		audit.Alert(t.Audit, "enclaves.cleanup.failed", "reason", derr.Error())
	}
	var f *failure
	where := ""
	if errors.As(err, &f) {
		where = f.Enclave
	}
	audit.Alert(t.Audit, "enclaves.failed", "enclave", where, "reason", clip(err.Error(), 200))
	causes := map[string]string{}
	for _, n := range []string{enclavestate.Mgmt, enclavestate.Edge} {
		if where == "" || where == n {
			causes[n] = err.Error()
		} else {
			causes[n] = "non créée : échec de l'Enclave " + where
		}
	}
	if werr := t.writeFailed(causes); werr != nil {
		return fmt.Errorf("%w ; %v ; état non écrit : %v", ErrFailed, err, werr)
	}
	return fmt.Errorf("%w ; %v", ErrFailed, err)
}

// inPlace dit si les deux jails existent et si le dernier état les donne en place.
func (t *Tool) inPlace() bool {
	st, err := enclavestate.Load(t.StateFile)
	if err != nil {
		return false
	}
	for _, n := range []string{enclavestate.Mgmt, enclavestate.Edge} {
		e, ok := st.Find(n)
		if _, jerr := t.JailID(n); !ok || e.Status != enclavestate.Up || jerr != nil {
			return false
		}
	}
	return true
}

// load lit l'attribution et calcule le plan.
func (t *Tool) load() (*plan, error) {
	af, err := t.assignments()
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNoAssignment
	}
	if err != nil {
		return nil, err
	}
	present, err := t.Interfaces()
	if err != nil {
		return nil, err
	}
	return newPlan(af, present)
}

// planned rend le plan des Enclaves en place.
func (t *Tool) planned() (*plan, error) {
	af, err := t.assignments()
	if err != nil {
		return nil, err
	}
	return planOf(af)
}

func (t *Tool) create(ctx context.Context) error {
	// Restes d'un essai interrompu : les interfaces reviennent d'abord à l'hôte.
	if err := t.teardown(ctx); err != nil {
		return fmt.Errorf("nettoyage : %w", err)
	}
	p, err := t.load()
	if err != nil {
		return err
	}
	for _, n := range p.Notes {
		audit.Alert(t.Audit, n[0], n[1:]...)
	}
	// Présents dans le noyau ou déjà chargés, ils ne sont pas rechargés : securelevel 1
	// l'interdit, même sans effet. mac_cloisonpf réserve à l'hôte le réseau des jails : sans
	// lui, aucune Enclave.
	for _, m := range []string{"mac_cloisonpf", "pf", "if_epair", "nullfs", "tmpfs"} {
		if t.run(ctx, "/sbin/kldstat", "-q", "-m", m) == nil {
			continue
		}
		if err := t.run(ctx, "/sbin/kldload", "-n", m); err != nil {
			return fmt.Errorf("module %s non chargé : %w", m, err)
		}
	}
	if err := t.devfsRules(ctx); err != nil {
		return err
	}
	// Une interface garde sa table en changeant de pile réseau : l'hôte en a autant que edge.
	if err := t.run(ctx, "/sbin/sysctl", "net.fibs="+strconv.Itoa(fibs)); err != nil {
		return err
	}
	for _, e := range p.enclaves() {
		if err := t.createJail(ctx, e); err != nil {
			return &failure{e.Name, err}
		}
	}
	if err := t.run(ctx, "/sbin/ifconfig", linkPair, "create"); err != nil {
		return err
	}
	// pf est actif dans les deux jails, classes d'adresses comprises, avant qu'une seule
	// interface y soit montée.
	pol := t.policy()
	for _, e := range p.enclaves() {
		if err := t.moveInterfaces(ctx, e); err != nil {
			return &failure{e.Name, err}
		}
		if err := t.loadPF(ctx, p.ruleset(e, pol, tunnelrules.DefaultAnchorLimit)); err != nil {
			return &failure{e.Name, err}
		}
		for _, pt := range e.Ports {
			t.Audit.Event("enclave.classes", "enclave", e.Name, "interface", pt.Name, "refused", pol.Blocks(pt.Name, pt.Declared).Refused())
		}
	}
	for _, e := range p.enclaves() {
		if err := t.linkUp(ctx, e); err != nil {
			return &failure{e.Name, err}
		}
	}
	// edge d'abord ; l'interface de mgmt n'est montée que si tout le reste a réussi.
	for _, e := range p.enclaves() {
		if err := t.address(ctx, p, e); err != nil {
			return &failure{e.Name, err}
		}
	}
	t.startDHCP(ctx, p)
	t.restore(ctx, p)
	return nil
}

// restore repose les adresses statiques d'une interface en DHCP, à leur rang.
func (t *Tool) restore(ctx context.Context, p *plan) {
	for _, e := range p.enclaves() {
		if err := t.restoreAddrs(ctx, p, e); err != nil {
			audit.Alert(t.Audit, "enclave.addresses.failed", "enclave", e.Name, "reason", clip(err.Error(), 200))
		}
	}
}

// devfsRules écrit le jeu de règles devfs, sans dépendre de /etc/devfs.rules.
func (t *Tool) devfsRules(ctx context.Context) error {
	rules := [][]string{{"delset"}, {"add", "hide"}}
	for _, d := range devices {
		rules = append(rules, []string{"add", "path", d, "unhide"})
	}
	for _, r := range rules {
		if err := t.run(ctx, append([]string{"/sbin/devfs", "rule", "-s", ruleset}, r...)...); err != nil {
			return err
		}
	}
	return nil
}

// bpf ouvre (unhide) ou masque (hide) bpf dans la jail, depuis l'hôte. Un descripteur
// déjà ouvert le reste.
func (t *Tool) bpf(ctx context.Context, name, action string) error {
	return t.run(ctx, "/sbin/devfs", "-m", filepath.Join(t.root(name), "dev"), "rule", "apply", "path", "bpf*", action)
}

func (t *Tool) mkdir(path string, mode os.FileMode, uid int) error {
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	if t.NoChown {
		return nil
	}
	return os.Lchown(path, uid, uid)
}

func (t *Tool) mount(ctx context.Context, fs, opts, from, to string) error {
	return t.run(ctx, "/sbin/mount", "-t", fs, "-o", opts, from, to)
}

// ntpDir : répertoire du socket d'observation du démon de temps, écrit par mgmt et
// parcouru par l'API.
func (t *Tool) ntpDir() string { return filepath.Join(t.Run, "ntp") }

// anchorsData est le répertoire monté dans mgmt, sous celui de root.
func (t *Tool) anchorsData() string { return filepath.Join(t.Anchors, "data") }

// shareNTP monte ce répertoire sur un tmpfs à lui. L'hôte n'y suit aucun lien
// symbolique (nosymfollow, contrôlé par le noyau à chaque résolution, donc sans
// course), et mgmt ne peut ni l'enlever, ni viser un fichier d'un autre système de
// fichiers par un lien dur. Le répertoire caché dessous reste à root.
func (t *Tool) shareNTP(ctx context.Context) error {
	if err := t.mkdir(t.ntpDir(), 0o755, 0); err != nil {
		return err
	}
	return t.mount(ctx, "tmpfs", fmt.Sprintf("size=1m,inodes=64,mode=755,uid=%d,gid=%d,nosuid,noexec,nosymfollow", uidNTP, uidNTP),
		"tmpfs", t.ntpDir())
}

// createJail monte la racine d'une Enclave et crée sa jail, sans interface.
//
// Tous les points de montage sont dans la racine de l'image (lecture seule) ou dans un
// tmpfs que l'outil remplit puis passe en lecture seule, avant que quoi que ce soit
// tourne dans la jail : l'hôte n'y suit jamais un chemin que la jail contrôle.
func (t *Tool) createJail(ctx context.Context, e *enclave) error {
	src, root := filepath.Join(t.Roots, e.Name), t.root(e.Name)
	need := []string{"dev", "var/run", "var/empty", "sbin/pfctl", "sbin/dhclient", "sbin/dhclient-script", "bin/sh"}
	if e.Name == enclavestate.Mgmt {
		need = append(need, "var/db/unbound")
	}
	for _, n := range need {
		if _, err := os.Lstat(filepath.Join(src, n)); err != nil {
			return fmt.Errorf("racine incomplète : %w", err)
		}
	}
	if err := t.mkdir(filepath.Dir(root), 0o700, 0); err != nil {
		return err
	}
	if err := t.mkdir(root, 0o755, 0); err != nil {
		return err
	}
	run := filepath.Join(root, "var/run")
	if err := t.mount(ctx, "nullfs", "ro,nosuid", src, root); err != nil {
		return err
	}
	if err := t.mount(ctx, "devfs", "ruleset="+ruleset, "devfs", filepath.Join(root, "dev")); err != nil {
		return err
	}
	if err := t.mount(ctx, "tmpfs", "size=1m,mode=755,nosuid", "tmpfs", run); err != nil {
		return err
	}
	type sub struct{ fs, opts, from, to string }
	// Une interface peut passer en DHCP à chaud : ce qu'il faut à dhclient est toujours là.
	// Ses fichiers restent dans un répertoire de l'hôte, où l'outil les récrit.
	subs := []sub{
		{"nullfs", "ro,nosuid", t.dhcpDir(e.Name), "cloison/dhcp"},
		{"tmpfs", "size=1m,mode=755,nosuid,noexec", "tmpfs", "dhclient"},
	}
	if err := t.writeDHCP(e); err != nil {
		return err
	}
	if e.Name == enclavestate.Mgmt {
		subs = append(subs,
			sub{"nullfs", "ro,nosuid", filepath.Join(t.Run, "api"), "cloison/api"},
			sub{"nullfs", "rw,nosuid,noexec", filepath.Join(t.Run, "ntp"), "ntpd-rs"},
			sub{"tmpfs", fmt.Sprintf("size=1m,mode=755,uid=%d,gid=%d,nosuid,noexec", uidUnbound, uidUnbound), "tmpfs", "unbound"})
		// Le répertoire du socket de l'API reste à son service, qui en fixe les droits.
		if err := os.MkdirAll(filepath.Join(t.Run, "api"), 0o755); err != nil {
			return err
		}
		if err := t.shareNTP(ctx); err != nil {
			return err
		}
		// Aucun processus de l'hôte ne lit ce qu'unbound y écrit : seul root traverse le
		// répertoire parent.
		if err := t.mkdir(t.Anchors, 0o700, 0); err != nil {
			return err
		}
		if err := t.mkdir(t.anchorsData(), 0o755, uidUnbound); err != nil {
			return err
		}
	}
	for _, s := range subs {
		if err := os.MkdirAll(filepath.Join(run, s.to), 0o755); err != nil {
			return err
		}
	}
	if e.Name == enclavestate.Mgmt {
		// Point de montage du socket de devd (MountDevd) : lui-même un socket.
		if err := placeholder(filepath.Join(run, devdPipe)); err != nil {
			return err
		}
	}
	if err := t.run(ctx, "/sbin/mount", "-u", "-o", "ro", run); err != nil {
		return err
	}
	for _, s := range subs {
		if err := t.mount(ctx, s.fs, s.opts, s.from, filepath.Join(run, s.to)); err != nil {
			return err
		}
	}
	if e.Name == enclavestate.Mgmt {
		if err := t.mount(ctx, "nullfs", "rw,nosuid,noexec", t.anchorsData(), filepath.Join(root, "var/db/unbound")); err != nil {
			return err
		}
	}

	level, err := t.secureLevel(ctx)
	if err != nil {
		return err
	}
	args := []string{"/usr/sbin/jail", "-c", "name=" + e.Name, "path=" + root, "host.hostname=" + e.Name,
		"vnet", "persist", "children.max=0", "securelevel=" + strconv.Itoa(level), "enforce_statfs=2", "devfs_ruleset=" + ruleset,
		"allow.noset_hostname", "allow.nosysvipc", "allow.noraw_sockets", "allow.nochflags", "allow.nomount",
		"allow.noread_msgbuf", "allow.nosocket_af", "allow.nosetaudit"}
	if e.Name == enclavestate.Mgmt {
		// Privilèges horaires : à mgmt seule (ADR-0030).
		args = append(args, "allow.adjtime", "allow.settime")
	}
	if err := t.run(ctx, args...); err != nil {
		return err
	}
	if err := t.limit(ctx, e.Name); err != nil {
		return fmt.Errorf("limites de ressources : %w", err)
	}
	if err := t.run(ctx, append(asHost("/sbin/sysctl", "-j", e.Name), e.sysctls()...)...); err != nil {
		return err
	}
	// Sommes de contrôle calculées, jamais différées : un paquet de lo0 peut être relayé.
	if err := t.run(ctx, ifconfigIn(e.Name, "lo0", "-txcsum", "-txcsum6")...); err != nil {
		return err
	}
	if err := t.checkJail(ctx, e.Name); err != nil {
		return err
	}
	return t.run(ctx, ifconfigIn(e.Name, "lo0", "inet", "127.0.0.1/8", "up")...)
}

// limit pose les limites d'une jail neuve, encore sans processus, puis les relit. Une règle
// appartient au nom de la jail et lui survit : celles d'une Enclave précédente sont retirées
// d'abord. Sans comptage dans le noyau (kern.racct.enable), rctl échoue dès la lecture.
func (t *Tool) limit(ctx context.Context, name string) error {
	old, err := t.rules(ctx, name)
	if err != nil {
		return err
	}
	if len(old) > 0 {
		if err := t.run(ctx, "/usr/bin/rctl", "-r", "jail:"+name); err != nil {
			return err
		}
	}
	var want []string
	for _, l := range limits[name] {
		want = append(want, "jail:"+name+":"+l)
	}
	if err := t.run(ctx, append([]string{"/usr/bin/rctl", "-a"}, want...)...); err != nil {
		return err
	}
	got, err := t.rules(ctx, name)
	if err != nil {
		return err
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		return fmt.Errorf("relues %q, attendues %q", got, want)
	}
	return nil
}

// rules rend les règles rctl d'une jail, triées.
func (t *Tool) rules(ctx context.Context, name string) ([]string, error) {
	out, err := t.Exec(ctx, Command{Args: []string{"/usr/bin/rctl", "jail:" + name}})
	return slices.Sorted(slices.Values(strings.Fields(string(out)))), err
}

// checkJail contrôle ce que le noyau doit garantir dans une jail neuve : pf voit ce qu'IPsec
// a déchiffré (mac_cloisonpf), et lo0 ne diffère aucune somme de contrôle.
func (t *Tool) checkJail(ctx context.Context, name string) error {
	out, err := t.Exec(ctx, Command{Args: []string{"/sbin/sysctl", "-j", name, "-n",
		"net.inet.ipsec.filtertunnel", "net.inet6.ipsec6.filtertunnel"}})
	if err != nil {
		return err
	}
	if strings.Join(strings.Fields(string(out)), " ") != "1 1" {
		return errors.New("filtertunnel n'est pas à 1")
	}
	out, err = t.Exec(ctx, Command{Args: []string{"/sbin/ifconfig", "-j", name, "lo0"}})
	if err != nil {
		return err
	}
	if !bytes.Contains(out, []byte("LOOPBACK")) || bytes.Contains(out, []byte("TXCSUM")) {
		return errors.New("lo0 diffère encore les sommes de contrôle")
	}
	return nil
}

// secureLevel rend le securelevel des jails : celui de l'hôte, au moins 1. Le noyau
// refuse une jail moins stricte que l'hôte : à 2, une valeur fixe de 1 empêcherait de
// refaire les Enclaves. Au démarrage, l'hôte est encore à -1 ; quand rc l'élève ensuite,
// le noyau élève aussi les jails.
func (t *Tool) secureLevel(ctx context.Context) (int, error) {
	out, err := t.Exec(ctx, Command{Args: []string{"/sbin/sysctl", "-n", "kern.securelevel"}})
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		return 0, fmt.Errorf("kern.securelevel illisible : %w", err)
	}
	return max(n, 1), nil
}

// placeholder crée un socket que personne n'écoute.
func placeholder(path string) error {
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		return err
	}
	l.SetUnlinkOnClose(false)
	return l.Close()
}

// moveInterfaces donne à la jail son bout du lien et ses interfaces, non montées, dans la
// première table de routage, la seule que toute Enclave possède.
func (t *Tool) moveInterfaces(ctx context.Context, e *enclave) error {
	for _, n := range e.names() {
		for _, set := range [][]string{{"down"}, {"fib", "0"}} {
			if err := t.run(ctx, append([]string{"/sbin/ifconfig", n}, set...)...); err != nil {
				return err
			}
		}
		if err := t.run(ctx, "/sbin/ifconfig", n, "vnet", e.Name); err != nil {
			return err
		}
	}
	return nil
}

func (t *Tool) linkUp(ctx context.Context, e *enclave) error {
	a4, a6 := linkEdge4, linkEdge6
	if e.Name == enclavestate.Mgmt {
		a4, a6 = linkMgmt4, linkMgmt6
	}
	ifc := ifconfigIn(e.Name, e.link())
	if err := t.run(ctx, append(ifc, "inet", a4.String())...); err != nil {
		return err
	}
	// Deux voisins, aux adresses connues : la recherche de doublons n'a pas d'objet.
	// no_dad d'abord : l'adresse de lien local naît dès que -ifdisabled est posé.
	if err := t.run(ctx, append(ifc, "inet6", "no_dad", "-ifdisabled")...); err != nil {
		return err
	}
	return t.run(ctx, append(ifc, "inet6", a6.String(), "up")...)
}

// address pose les adresses statiques, monte les interfaces et pose les routes.
func (t *Tool) address(ctx context.Context, p *plan, e *enclave) error {
	for _, pt := range e.Ports {
		ifc := ifconfigIn(e.Name, pt.Name)
		if pt.FIB != 0 {
			if err := t.run(ctx, append(ifc, "fib", strconv.Itoa(pt.FIB))...); err != nil {
				return err
			}
		}
		if pt.MTU != 0 {
			if err := t.run(ctx, append(ifc, "mtu", strconv.Itoa(pt.MTU))...); err != nil {
				return err
			}
		}
		if pt.v6() {
			if err := t.run(ctx, append(ifc, "inet6", "-ifdisabled", "auto_linklocal")...); err != nil {
				return err
			}
		}
		n4 := 0
		for _, a := range pt.Addrs {
			args := append(ifc, "inet", a.String())
			if a.Addr().Is6() {
				args = append(ifc, "inet6", a.String(), "alias")
			} else if n4++; n4 > 1 {
				args = append(args, "alias")
			}
			if err := t.run(ctx, args...); err != nil {
				return err
			}
		}
		if pt.DHCP4 || len(pt.Addrs) > 0 {
			if err := t.run(ctx, append(ifc, "up")...); err != nil {
				return err
			}
		}
	}
	for _, r := range p.routes(e) {
		if err := t.addRoute(ctx, e.Name, r); err != nil {
			return err
		}
	}
	return nil
}

func family(v6 bool) string {
	if v6 {
		return "-inet6"
	}
	return "-inet"
}

func (t *Tool) addRoute(ctx context.Context, encl string, r route) error {
	if err := t.run(ctx, routeIn(encl, r.args("add")...)...); err != nil {
		return fmt.Errorf("route %s par %s : %w", r.to, r.via, err)
	}
	return nil
}

// startDHCP lance dhclient sur chaque interface en DHCP, et attend les baux. Sans
// serveur DHCP, l'Enclave reste en place, sans adresse : dhclient continue seul, ou
// Refresh le relance.
func (t *Tool) startDHCP(ctx context.Context, p *plan) {
	var wg sync.WaitGroup
	for _, e := range p.enclaves() {
		var names []string
		for _, pt := range e.Ports {
			if pt.DHCP4 {
				names = append(names, pt.Name)
			}
		}
		wg.Go(func() { t.dhclients(ctx, e.Name, names) })
	}
	wg.Wait()
}

// dhclients lance dhclient sur des interfaces d'une même jail. bpf n'y est ouvert que
// jusqu'à ce que chacun l'ait ouvert : ils gardent leur descripteur, que dhclient
// verrouille et limite à DHCP, et le renouvellement n'en ouvre pas d'autre. Un masquage
// manqué est repris, et sanctionné, par observe.
func (t *Tool) dhclients(ctx context.Context, encl string, names []string) {
	// Sans lien, dhclient attendrait avant d'ouvrir bpf : ne pas le lancer.
	names = slices.DeleteFunc(slices.Clone(names), func(n string) bool {
		if t.carrier(ctx, encl, n) {
			return false
		}
		audit.Alert(t.Audit, "enclave.dhcp.failed", "enclave", encl, "interface", n, "reason", "pas de lien")
		return true
	})
	if len(names) == 0 {
		return
	}
	var opened, done sync.WaitGroup
	if err := t.bpf(ctx, encl, "unhide"); err != nil {
		audit.Alert(t.Audit, "enclave.dhcp.failed", "enclave", encl, "reason", clip(err.Error(), 200))
	} else {
		for _, n := range names {
			ended := make(chan struct{})
			done.Go(func() { defer close(ended); t.dhclient(ctx, encl, n) })
			opened.Go(func() { t.waitOpened(ctx, encl, n, ended) })
		}
	}
	opened.Wait()
	// Même interrompu, l'outil masque bpf.
	if err := t.bpf(context.WithoutCancel(ctx), encl, "hide"); err != nil {
		audit.Alert(t.Audit, "enclave.bpf.failed", "enclave", encl, "reason", clip(err.Error(), 200))
	}
	done.Wait()
}

// carrier attend le lien d'une interface, dix secondes au plus. Une interface qui ne
// donne pas son état est réputée en avoir un, comme pour dhclient.
func (t *Tool) carrier(ctx context.Context, encl, name string) bool {
	for end := time.Now().Add(carrierTimeout); ; {
		out, err := t.Exec(ctx, Command{Args: []string{"/sbin/ifconfig", "-j", encl, name}})
		if err != nil || !bytes.Contains(out, []byte("status: no carrier")) {
			return true
		}
		if ctx.Err() != nil || time.Now().After(end) {
			return false
		}
		time.Sleep(pollDelay)
	}
}

// waitOpened rend la main quand le dhclient de l'interface a ouvert bpf (son processus
// privilégié ne naît qu'après), quand il s'est arrêté, ou après openTimeout.
func (t *Tool) waitOpened(ctx context.Context, encl, name string, ended <-chan struct{}) {
	for end := time.Now().Add(openTimeout); ctx.Err() == nil && time.Now().Before(end); {
		if t.run(ctx, "/bin/pgrep", "-q", "-j", encl, "-f", "dhclient: "+name+" .priv") == nil {
			return
		}
		select {
		case <-ended:
			return
		case <-time.After(pollDelay):
		}
	}
}

// dhclient pose l'adresse du bail : il porte l'identité de l'hôte. Il ne relit donc aucun bail
// d'un fichier que la jail peut écrire.
func (t *Tool) dhclient(ctx context.Context, encl, name string) {
	_, err := t.Exec(ctx, Command{Timeout: dhcpTimeout, Args: asHost("/usr/sbin/jexec", encl, "/sbin/dhclient",
		"-c", dhcpInJail+"/dhclient.conf."+name, "-l", "/dev/null",
		"-p", "/var/run/dhclient/pid."+name, name)})
	if err != nil {
		audit.Alert(t.Audit, "enclave.dhcp.failed", "enclave", encl, "interface", name, "reason", clip(err.Error(), 200))
	}
}

// probe relève les interfaces d'une jail par un processus à part, sans privilège.
func (t *Tool) probe(ctx context.Context, name string, want []string, link string) ([]enclavestate.Interface, error) {
	jid, err := t.JailID(name)
	if err != nil {
		return nil, errors.New("jail absente")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	out, err := t.Exec(ctx, Command{Timeout: 10 * time.Second, Args: []string{exe, ProbeArg, strconv.Itoa(jid)}})
	if err != nil {
		return nil, err
	}
	ifs, refused, err := parseProbe(out, want, link)
	if err == nil {
		t.noteRefused(name, refused)
	}
	return ifs, err
}

// observe relève l'état des Enclaves et l'écrit. old : état précédent, dont la cause
// d'échec est gardée tant que la jail manque.
func (t *Tool) observe(ctx context.Context, old *enclavestate.File) error {
	af, err := t.assignments()
	if err != nil {
		af = &cinit.AssignmentFile{}
	}
	p, perr := planOf(af)
	if err != nil || perr != nil {
		p = nil
	}
	st := t.state()
	var bad error
	for _, e := range []*enclave{{ID: 1, Name: enclavestate.Mgmt}, {ID: 2, Name: enclavestate.Edge}} {
		if p != nil {
			e = p.enclave(e.Name)
		} else {
			for _, a := range af.Interfaces {
				if a.Enclave == e.Name {
					e.Ports = append(e.Ports, port{Name: a.Name})
				}
			}
		}
		s := enclavestate.Enclave{ID: e.ID, Name: e.Name, Status: enclavestate.Up, Interfaces: []enclavestate.Interface{}}
		ifs, err := t.probe(ctx, e.Name, e.names(), e.link())
		if err == nil {
			s.Interfaces = ifs
			err = t.guardPF(ctx, p, e)
		}
		if err == nil {
			// Repris à chaque relevé : l'outil a pu être tué pendant un lancement de dhclient.
			if herr := t.bpf(ctx, e.Name, "hide"); herr != nil {
				err = fmt.Errorf("%w : %v", errExposed, herr)
			}
		}
		if errors.Is(err, errUnfiltered) || errors.Is(err, errExposed) {
			// Sans filtre sûr, l'Enclave est fermée : ses interfaces sont coupées. Up la recrée.
			for _, n := range e.names() {
				if derr := t.run(ctx, ifconfigIn(e.Name, n, "down")...); derr != nil {
					audit.Alert(t.Audit, "enclave.close.failed", "enclave", e.Name, "interface", n)
				}
			}
			for i := range s.Interfaces {
				s.Interfaces[i].Up = false
			}
		}
		if err != nil {
			s.Status, s.Error = enclavestate.Failed, clip(err.Error(), 500)
			if _, jerr := t.JailID(e.Name); jerr != nil && old != nil {
				if o, ok := old.Find(e.Name); ok && o.Status == enclavestate.Failed {
					s.Error = o.Error
				}
			}
			bad = fmt.Errorf("%w ; %s : %s", ErrFailed, e.Name, s.Error)
			if o, ok := prior(old, e.Name); !ok || o.Status != enclavestate.Failed {
				audit.Alert(t.Audit, "enclave.failed", "enclave", e.Name, "reason", clip(s.Error, 200))
			}
		} else if o, ok := prior(old, e.Name); !ok || o.Status != enclavestate.Up {
			t.Audit.Event("enclave.up", "enclave", e.Name, "interfaces", strconv.Itoa(len(ifs)))
		}
		st.Enclaves = append(st.Enclaves, s)
	}
	if err := t.write(st); err != nil {
		return err
	}
	if p != nil {
		if err := t.publish(ctx, p, st); err != nil {
			return err
		}
	}
	return bad
}

// networkFile : filtrage publié, à côté de l'état.
func (t *Tool) networkFile() string {
	return filepath.Join(filepath.Dir(t.StateFile), filepath.Base(enclavestate.NetworkPath))
}

// publish écrit pour l'API la configuration en vigueur, les cases déclarées, l'adressage et
// les règles des Enclaves en place, dans l'ordre d'évaluation. Il met d'abord les Perimeters en
// place d'après ce même contenu : l'API et pf partent des mêmes adresses.
func (t *Tool) publish(ctx context.Context, p *plan, st *enclavestate.File) error {
	af, err := cinit.LoadAssignments(t.StateDir)
	if err != nil {
		return err
	}
	pol, l := t.policy(), t.loadLedger(af)
	n := &enclavestate.Network{Version: enclavestate.Version, UpdatedAt: st.UpdatedAt, BootID: st.BootID, Applied: pol.Config(),
		Interfaces: []enclavestate.NetworkInterface{}, Rules: []enclavestate.Rule{}}
	for _, e := range []*enclave{&p.Mgmt, &p.Edge} {
		for _, pt := range e.Ports {
			i := enclavestate.NetworkInterface{Name: pt.Name, Enclave: e.ID, Declared: pt.Declared, FIB: pt.FIB, Addressing: addressing(af, l, pt.Name, e.Name)}
			if o := observed(st, e.Name, pt.Name); o != nil {
				i.UUID, i.Addresses = o.UUID, o.Addresses
			}
			n.Interfaces = append(n.Interfaces, i)
		}
		if s, ok := st.Find(e.Name); !ok || s.Status != enclavestate.Up {
			continue
		}
		rules := p.ruleset(e, pol, tunnelrules.DefaultAnchorLimit).Rules
		for _, sec := range sectionOrder {
			for _, r := range rules {
				if r.Section == sec {
					n.Rules = append(n.Rules, enclavestate.Rule{Enclave: e.ID, Section: string(sec), Origin: string(r.Origin),
						Reason: r.Reason, Interface: r.Interface, Text: r.Text})
				}
			}
		}
	}
	t.perimeters(ctx, p, st, n)
	return enclavestate.WriteNetwork(t.networkFile(), n)
}

func prior(old *enclavestate.File, name string) (enclavestate.Enclave, bool) {
	if old == nil {
		return enclavestate.Enclave{}, false
	}
	return old.Find(name)
}

// Refresh applique les changements d'adressage, relève l'état, remet en place un jeu pf
// altéré (guardPF), relance un dhclient arrêté et, si les adresses d'administration ont
// changé, les services qui en dépendent.
// Rien d'autre n'est réparé : une Enclave perdue reste en échec, et une Enclave sans
// filtre est coupée.
func (t *Tool) Refresh(ctx context.Context) error {
	old, _ := enclavestate.Load(t.StateFile)
	if t.inPlace() {
		reason := ""
		if err := t.readdress(ctx, old); err != nil {
			reason = clip(err.Error(), 200)
		}
		if t.changed("addressing-failed", reason) && reason != "" {
			audit.Alert(t.Audit, "enclave.addressing.failed", "reason", reason)
		}
		if p, err := t.planned(); err == nil {
			t.restore(ctx, p)
		}
	}
	err := t.observe(ctx, old)
	if err == nil {
		if af, aerr := t.assignments(); aerr == nil && t.reviveDHCP(ctx, af) {
			if p, perr := planOf(af); perr == nil {
				t.restore(ctx, p)
			}
			err = t.observe(ctx, old)
		}
	}
	// Un échec d'edge ne cache pas un changement sur mgmt.
	if err != nil && !errors.Is(err, ErrFailed) {
		return err
	}
	addrs, changed := t.adminChanged()
	if !changed {
		return err
	}
	t.Audit.Event("enclave.admin.changed", "enclave", enclavestate.Mgmt, "addresses", strconv.Itoa(len(addrs)))
	for _, s := range t.Restart {
		if err := t.run(ctx, "/usr/sbin/service", s, "restart"); err != nil {
			audit.Alert(t.Audit, "enclave.restart.failed", "service", s, "reason", clip(err.Error(), 200))
		}
	}
	return err
}

// notedAdmin : adresses d'administration du dernier relevé réussi de mgmt, lues aussi par
// cloison-secretd (enclavestate.AdminNote).
const notedAdmin = "admin-addrs"

// adminChanged compare les adresses d'administration à celles du dernier relevé réussi, et
// les garde. mgmt en échec : adresses inconnues, donc ni changement, ni nouvelle référence.
func (t *Tool) adminChanged() ([]netip.Addr, bool) {
	st, err := enclavestate.Load(t.StateFile)
	if err != nil {
		return nil, false
	}
	if e, ok := st.Find(enclavestate.Mgmt); !ok || e.Status != enclavestate.Up {
		return nil, false
	}
	addrs := st.AdminAddrs()
	var s []string
	for _, a := range addrs {
		s = append(s, a.String())
	}
	return addrs, t.changed(notedAdmin, strings.Join(s, " "))
}

// reviveDHCP relance dhclient là où il ne tourne plus (lien coupé au démarrage, par
// exemple) ; vrai si au moins un a été relancé.
func (t *Tool) reviveDHCP(ctx context.Context, af *cinit.AssignmentFile) bool {
	down := map[string][]string{}
	for _, a := range af.Interfaces {
		if a.Enclave != enclavestate.Mgmt && a.Enclave != enclavestate.Edge {
			continue
		}
		pt, err := newPort(af, a.Name, a.Enclave)
		if err != nil || !pt.DHCP4 {
			continue
		}
		if t.run(ctx, "/bin/pgrep", "-q", "-j", a.Enclave, "-f", "dhclient: "+a.Name+"( |$)") != nil {
			down[a.Enclave] = append(down[a.Enclave], a.Name)
		}
	}
	for encl, names := range down {
		t.Audit.Event("enclave.dhcp.restarted", "enclave", encl, "interfaces", strings.Join(names, " "))
		t.dhclients(ctx, encl, names)
	}
	return len(down) > 0
}

// Down défait les Enclaves et le dit dans l'état.
func (t *Tool) Down(ctx context.Context) error {
	err := t.teardown(ctx)
	cause := "Enclave arrêtée"
	if err != nil {
		audit.Alert(t.Audit, "enclaves.cleanup.failed", "reason", clip(err.Error(), 200))
		cause = "arrêt incomplet : " + err.Error()
	} else {
		t.Audit.Event("enclaves.stopped")
	}
	return errors.Join(err, t.writeFailed(map[string]string{enclavestate.Mgmt: cause, enclavestate.Edge: cause}))
}

// teardown rend les interfaces à l'hôte, arrête les jails, détruit le lien et démonte
// tout. Sans effet s'il n'y a rien. mgmt d'abord : l'administration ferme la première.
func (t *Tool) teardown(ctx context.Context) error {
	// Rien à garder d'une Enclave défaite.
	t.changed(notedAdmin, "")
	t.forgetPerimeters()
	var errs []error
	for _, name := range []string{enclavestate.Mgmt, enclavestate.Edge} {
		if _, err := t.JailID(name); err != nil {
			continue
		}
		// Reprise explicite : l'arrêt d'une jail ne rend ses interfaces qu'à la fin de sa
		// pile réseau, que des connexions en cours peuvent retarder.
		out, err := t.Exec(ctx, Command{Args: []string{"/sbin/ifconfig", "-j", name, "-l"}})
		if err != nil {
			errs = append(errs, err)
		}
		for _, i := range strings.Fields(string(out)) {
			if !ifsel.ValidName(i) && i != linkMgmt && i != linkEdge {
				continue
			}
			if strings.HasPrefix(i, "lo") {
				continue
			}
			// Une interface créée par la jail n'est pas à l'hôte : échec sans suite.
			_ = t.run(ctx, "/sbin/ifconfig", i, "-vnet", name)
			if t.HasIface(i) {
				_ = t.run(ctx, "/sbin/ifconfig", i, "down")
			}
		}
		if err := t.run(ctx, "/usr/sbin/jail", "-r", name); err != nil {
			errs = append(errs, err)
		}
	}
	if t.HasIface(linkMgmt) {
		if err := t.run(ctx, "/sbin/ifconfig", linkMgmt, "destroy"); err != nil {
			errs = append(errs, err)
		}
	}
	errs = append(errs, t.unmount(ctx))
	return errors.Join(errs...)
}

// unmount démonte tout ce qui est sous les racines des jails, du plus profond au moins
// profond, et le répertoire partagé avec le démon de temps.
func (t *Tool) unmount(ctx context.Context) error {
	base := filepath.Join(t.Run, "jails") + "/"
	out, err := t.Exec(ctx, Command{Args: []string{"/sbin/mount", "-p"}})
	if err != nil {
		return err
	}
	var points []string
	for l := range strings.Lines(string(out)) {
		if f := strings.Fields(l); len(f) >= 2 && (strings.HasPrefix(f[1], base) || f[1] == t.ntpDir()) {
			points = append(points, f[1])
		}
	}
	slices.Reverse(points) // ordre de montage inversé
	var errs []error
	for _, m := range points {
		if t.run(ctx, "/sbin/umount", m) != nil {
			if err := t.run(ctx, "/sbin/umount", "-f", m); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// MountDevd expose à mgmt le socket de devd, sans lequel ntpd-rs s'arrête (ADR-0030).
// devd démarre après le réseau : à lancer avant chaque démarrage du démon de temps,
// l'ancien montage visant un socket disparu si devd a été relancé.
func (t *Tool) MountDevd(ctx context.Context) error {
	if _, err := t.JailID(enclavestate.Mgmt); err != nil {
		return errors.New("jail mgmt absente")
	}
	src, dst := filepath.Join(filepath.Dir(t.Run), devdPipe), filepath.Join(t.root(enclavestate.Mgmt), "var/run", devdPipe)
	if fi, err := os.Lstat(src); err != nil || fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("socket de devd absent (%s)", src)
	}
	out, err := t.Exec(ctx, Command{Args: []string{"/sbin/mount", "-p"}})
	if err != nil {
		return err
	}
	for l := range strings.Lines(string(out)) {
		if f := strings.Fields(l); len(f) >= 2 && f[1] == dst {
			if err := t.run(ctx, "/sbin/umount", dst); err != nil {
				return err
			}
		}
	}
	return t.mount(ctx, "nullfs", "ro,nosuid", src, dst)
}

// state rend un état daté, avec system seule. lo0 n'y figure nulle part.
func (t *Tool) state() *enclavestate.File {
	return &enclavestate.File{Version: enclavestate.Version, UpdatedAt: t.now().UTC().Truncate(time.Second),
		Enclaves: []enclavestate.Enclave{{ID: 0, Name: enclavestate.System, Status: enclavestate.Up, Interfaces: []enclavestate.Interface{}}}}
}

func (t *Tool) writeFailed(causes map[string]string) error {
	// Aucune Enclave en place, donc aucune règle.
	if err := os.Remove(t.networkFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	st := t.state()
	for i, n := range []string{enclavestate.Mgmt, enclavestate.Edge} {
		st.Enclaves = append(st.Enclaves, enclavestate.Enclave{ID: uint32(i + 1), Name: n, Status: enclavestate.Failed,
			Error: clip(causes[n], 500), Interfaces: []enclavestate.Interface{}})
	}
	return t.write(st)
}

// write écrit l'état dans son répertoire, root:cloisonapi 0750.
func (t *Tool) write(st *enclavestate.File) error {
	t.complete(st)
	dir := filepath.Dir(t.StateFile)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		return err
	}
	if !t.NoChown {
		gid := 0
		if g, err := user.LookupGroup(t.Group); err == nil {
			gid, _ = strconv.Atoi(g.Gid)
		} else {
			fmt.Fprintf(os.Stderr, "cloison-enclave: groupe %s absent : état lisible par root seul\n", t.Group)
		}
		if err := os.Lchown(dir, 0, gid); err != nil {
			return err
		}
	}
	return enclavestate.Write(t.StateFile, st)
}

// Rulesets rend les jeux pf que donnent l'attribution et la configuration enregistrée, sans
// rien toucher. Configuration refusée : jeux de la dernière valide, avec l'erreur.
func (t *Tool) Rulesets() ([]*Ruleset, error) {
	af, err := t.assignments()
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNoAssignment
	}
	if err != nil {
		return nil, err
	}
	p, err := planOf(af)
	if err != nil {
		return nil, err
	}
	pol, from, err := netclass.Recall(t.Config, filepath.Join(t.StateDir, LastConfig))
	if err != nil {
		err = fmt.Errorf("configuration enregistrée refusée, règles tirées de « %s » : %w", from, err)
	}
	var out []*Ruleset
	for _, e := range p.enclaves() {
		out = append(out, p.ruleset(e, pol, tunnelrules.DefaultAnchorLimit))
	}
	return out, err
}

// Rules écrit les règles pf que Up poserait, sans rien toucher (diagnostic).
func (t *Tool) Rules(w io.Writer) error {
	sets, err := t.Rulesets()
	for _, r := range sets {
		if _, werr := io.WriteString(w, r.Text()); werr != nil {
			return werr
		}
	}
	return err
}
