// SPDX-License-Identifier: BSD-2-Clause

// Package cinit est le cœur de cloison-init, l'agent d'initialisation compatible
// cloud-init de CloisonOS (ADR-0014). Il n'intervient qu'au démarrage initial de
// l'appliance : une fois l'initialisation faite, il ne rejoue plus rien, même si
// le datasource change. Le seul rejeu est une réinitialisation demandée depuis la
// console, qui efface les disques (voir Initialized). Deux étapes :
//
//   - l'étape locale, avant le réseau : lecture du datasource (NoCloud ou
//     ConfigDrive, sans réseau), analyse dans un processus sans privilège,
//     rattachement des interfaces aux Enclaves, configuration réseau et nom de
//     l'hôte, write_files et bootcmd (Flex seulement) ;
//   - l'étape finale, une fois le réseau et le journal système démarrés : rejeu
//     du journal d'audit vers syslog, runcmd (Flex seulement), présentation à
//     l'API de la déclaration cloison: en attente.
//
// cloud-init porte le socle, jamais de secret : mots de passe, clés SSH, comptes
// et graines sont refusés et journalisés. Le compte initial se crée sur la
// console (ADR-0018).
package cinit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
	"github.com/Cloison-OS/cloisonos/internal/cinit/plan"
	"github.com/Cloison-OS/cloisonos/internal/cinit/source"
	"github.com/Cloison-OS/cloisonos/internal/mgmtnet"
	"github.com/Cloison-OS/cloisonos/internal/sandbox"
)

// Emplacements par défaut.
const (
	DefaultStateDir  = "/var/db/cloison-init"
	DefaultRcConfDir = "/etc/rc.conf.d"
	DefaultOutputLog = "/var/log/cloison-init-output.log"
	DefaultAPISocket = "/var/run/cloison/api/api.sock"
)

// DefaultHostname est le nom d'hôte écrit quand le datasource n'en donne aucun
// (pas de datasource, ou ni hostname, ni fqdn, ni local-hostname) : l'appliance
// ne garde pas celui de l'image FreeBSD dont elle est issue. Un nom fourni par
// le datasource est toujours prioritaire.
const DefaultHostname = "cloisonos"

// Runner exécute les étapes de cloison-init. Les champs fonctionnels se
// remplacent dans les essais.
type Runner struct {
	Version    string
	StateDir   string
	RcConfDir  string
	FlavorFile string
	// OutputLog : sortie des commandes bootcmd et runcmd (0600).
	OutputLog string
	// Enclaves : le réseau est porté par les jails que crée cloison-enclave. L'hôte
	// ne reçoit alors ni adresse ni route ; interfaces.json dit le reste. Faux :
	// chemin de compatibilité, réseau configuré sur l'hôte.
	Enclaves bool

	Source     source.Source
	Parse      func(ctx context.Context, in plan.Input) (*plan.Plan, error)
	Interfaces func() ([]ifsel.Interface, error)
	Applier    Applier
	// Syslog : journal système, nil s'il n'est pas disponible (étape locale).
	Syslog  audit.Logger
	Console io.Writer
	Now     func() time.Time
	// LookupOwner résout le propriétaire d'un fichier de write_files.
	LookupOwner func(owner, group string) (uid, gid int, err error)
	// BootCmdTimeout, RunCmdTimeout : durée maximale d'une commande.
	BootCmdTimeout time.Duration
	RunCmdTimeout  time.Duration
}

// Niveau de journalisation des commandes bootcmd et runcmd.
//
// Par défaut, le texte des commandes n'est jamais journalisé : il peut porter un
// secret. Seuls le rang, le code de sortie et la durée le sont. À terme, ce
// niveau sera un réglage de l'utilisateur final (suivi des actions pour un RSSI
// ou un SIEM, jusqu'à un enregistrement de session) ; ce défaut restera celui
// recommandé. Il n'y a aujourd'hui qu'un niveau, fixé ici.
type commandAudit int

const (
	// commandAuditStatus : rang, code de sortie et durée, jamais le texte.
	commandAuditStatus commandAudit = iota
)

// defaultCommandAudit est le niveau appliqué, non réglable pour l'instant.
const defaultCommandAudit = commandAuditStatus

// ErrRefused : l'initialisation a été refusée ou a échoué en partie ; le détail
// est au journal et sur la console.
var ErrRefused = errors.New("initialisation refusée ou incomplète (voir le journal)")

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) journal() *Journal {
	return &Journal{Pending: filepath.Join(r.StateDir, journalFile), Sys: r.Syslog, Console: r.Console, Now: r.Now}
}

func (r *Runner) path(name string) string { return filepath.Join(r.StateDir, name) }

// Local exécute l'étape locale. cloison-init n'intervient qu'au démarrage
// initial : dès qu'un plan a été appliqué (state.json), plus rien n'est rejoué.
// Un datasource dont l'identifiant d'instance a changé depuis (VM clonée, seed
// modifié) donne une alerte, et rien n'est appliqué. Tout ce qui est appliqué
// est persistant (fichiers rc.conf.d, fichiers d'état) : rien n'est à
// réappliquer à chaque démarrage.
func (r *Runner) Local(ctx context.Context) error {
	if err := ensureStateDir(r.StateDir); err != nil {
		return err
	}
	j := r.journal()
	flavor, why := readFlavor(r.FlavorFile)
	started := []string{"stage", "local", "version", r.Version, "flavor", flavor, "sandbox", sandbox.Kind}
	if why != "" {
		started = append(started, "flavor_reason", why)
	}
	j.Event("init.started", started...)
	st := loadState(r.StateDir)
	if r.Enclaves {
		// À chaque démarrage, et avant tout : une appliance initialisée sans les
		// Enclaves garderait sinon un réseau sur l'hôte.
		for name, content := range map[string]string{"network": hostOnlyNetwork, "routing": hostOnlyRouting} {
			if err := r.writeRc(name, content); err != nil {
				j.Alert("network.failed", "file", name, "reason", "write_failed")
				return err
			}
		}
	}

	var p *plan.Plan
	datasource := plan.KindNone
	found, err := r.Source.Read(ctx)
	switch {
	case errors.Is(err, source.ErrNotFound):
		if st.initialized() {
			j.Event("instance.unchanged", "instance", st.InstanceID, "datasource", "none")
			return nil
		}
		// Démarrage initial sans datasource : attribution et réseau par défaut.
		j.Event("datasource.none")
		p = &plan.Plan{InstanceID: plan.NoneInstanceID}
	case err != nil:
		// Le message peut nommer un fichier du volume, jamais son contenu.
		j.Alert("datasource.failed", "reason", "unreadable")
		fmt.Fprintf(r.consoleWriter(), "cloison-init: datasource illisible : %v\n", err)
		return r.refuseDatasource(j, st)
	default:
		datasource = found.Input.Kind
		j.Event("datasource.found", "kind", datasource, "device", found.Device, "fstype", found.FSType)
		p, err = r.Parse(ctx, found.Input)
		if err != nil {
			j.Alert("datasource.failed", "reason", "parse_failed")
			fmt.Fprintf(r.consoleWriter(), "cloison-init: analyse du datasource : %v\n", err)
			return r.refuseDatasource(j, st)
		}
		if p.InstanceID == "" {
			if !st.initialized() {
				replay(j, p.Events)
			}
			return r.refuseDatasource(j, st)
		}
	}
	if st.initialized() {
		if p.InstanceID == st.InstanceID {
			j.Event("instance.unchanged", "instance", st.InstanceID, "datasource", datasource)
			return nil
		}
		// Déjà initialisée : un autre identifiant d'instance n'est pas rejoué. Le
		// seul rejeu est la réinitialisation demandée depuis la console.
		j.Alert("instance.ignored", "instance", p.InstanceID, "initialized", st.InstanceID,
			"datasource", datasource, "reason", "already_initialized")
		return nil
	}
	j.Event("instance.new", "instance", p.InstanceID, "datasource", datasource)
	replay(j, p.Events)

	ok := r.applyLocal(ctx, j, p, flavor)

	st = State{InstanceID: p.InstanceID, Datasource: datasource, Flavor: flavor, Result: "ok",
		LocalDone: r.now().UTC().Format(time.RFC3339)}
	if !ok {
		st.Result = "partial"
	}
	if err := saveState(r.StateDir, st); err != nil {
		j.Alert("state.failed", "reason", "write_failed")
		return err
	}
	if !ok {
		j.Alert("init.completed", "stage", "local", "instance", p.InstanceID, "result", "partial")
		return ErrRefused
	}
	j.Event("init.completed", "stage", "local", "instance", p.InstanceID, "result", "ok")
	return nil
}

func (r *Runner) consoleWriter() io.Writer {
	if r.Console != nil {
		return r.Console
	}
	return io.Discard
}

// refuseDatasource traite un datasource présent mais inutilisable. Une instance
// déjà initialisée garde sa configuration. Sinon rien n'est configuré, pas même
// le réseau par défaut : un datasource fourni mais refusé ne donne jamais un
// repli silencieux. L'instance n'est pas enregistrée, l'essai reprend au
// démarrage suivant.
func (r *Runner) refuseDatasource(j *Journal, st State) error {
	if st.initialized() {
		j.Event("instance.unchanged", "instance", st.InstanceID, "datasource", "refused")
		return ErrRefused
	}
	if !r.Enclaves {
		files := renderNetwork("aucune", &plan.Network{}, nil, nil, j)
		if err := r.writeRc("network", files.network); err != nil {
			j.Alert("network.failed", "reason", "write_failed")
		}
		if err := r.writeRc("routing", files.routing); err != nil {
			j.Alert("network.failed", "reason", "write_failed")
		}
	}
	j.Alert("init.completed", "stage", "local", "result", "refused")
	return ErrRefused
}

func replay(j *Journal, events []plan.Event) {
	for _, e := range events {
		if e.Alert {
			j.Alert(e.Name, e.KV...)
		} else {
			j.Event(e.Name, e.KV...)
		}
	}
}

func (r *Runner) writeRc(name, content string) error {
	if err := os.MkdirAll(r.RcConfDir, 0o755); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(r.RcConfDir, name), []byte(content), 0o644)
}

// applyLocal applique le plan d'une nouvelle instance. Il rend false si une partie
// a été refusée ou a échoué.
func (r *Runner) applyLocal(ctx context.Context, j *Journal, p *plan.Plan, flavor string) bool {
	ok := true

	// 1. Rattachement des interfaces aux Enclaves (ADR-0025 § 3).
	all, err := r.Interfaces()
	if err != nil {
		j.Alert("interfaces.failed", "reason", "enumeration_failed")
		all, ok = nil, false
	}
	af := AssignmentFile{Version: 1, InstanceID: p.InstanceID, Interfaces: []ifsel.Assignment{}, Unassigned: []ifsel.Interface{}}
	var reqs []ifsel.Request
	if p.Cloison != nil {
		reqs = p.Cloison.Requests()
	}
	switch {
	case p.CloisonRefused != "":
		// Déclaration refusée : aucune interface n'est rattachée, aucun repli.
		af.Mode, af.Refused = ModeRefused, p.CloisonRefused
		j.Alert("interfaces.refused", "reason", p.CloisonRefused)
		ok = false
	case len(reqs) > 0:
		af.Mode = ifsel.ModeDeclared
		a, err := ifsel.Resolve(all, reqs)
		if err != nil {
			af.Mode, af.Refused = ModeRefused, ifselCode(err)
			j.Alert("interfaces.refused", "reason", af.Refused)
			fmt.Fprintf(r.consoleWriter(), "cloison-init: rattachement des interfaces refusé : %v\n", err)
			ok = false
		} else {
			af.Interfaces = a
		}
	default:
		a, mode, err := ifsel.Default(all)
		af.Mode = mode
		if err != nil {
			af.Mode, af.Refused = ModeRefused, ifselCode(err)
			j.Alert("interfaces.refused", "reason", af.Refused)
			fmt.Fprintf(r.consoleWriter(), "cloison-init: rattachement des interfaces refusé : %v\n", err)
			ok = false
		} else {
			af.Interfaces = a
		}
		if mode == ifsel.ModeNone {
			j.Alert("interfaces.none")
		}
	}
	taken := make(map[string]bool)
	hasMgmt := false
	for _, a := range af.Interfaces {
		taken[a.Name] = true
		hasMgmt = hasMgmt || a.Enclave == ifsel.Mgmt
		j.Event("interface.assigned", "interface", a.Name, "mac", a.MAC, "enclave", a.Enclave,
			"selector", a.Selector.String(), "source", a.Source, "refused", a.Blocks.Refused())
	}
	for _, i := range all {
		if !taken[i.Name] {
			af.Unassigned = append(af.Unassigned, i)
			j.Event("interface.unassigned", "interface", i.Name, "mac", i.MAC)
		}
	}
	if af.Mode != ModeRefused && af.Mode != ifsel.ModeNone && !hasMgmt {
		j.Alert("interfaces.no_mgmt", "mode", af.Mode)
	}

	// 2. Adressage et route par défaut de chaque Enclave ; réseau de l'hôte si les
	// Enclaves ne le portent pas.
	var hosts []*hostInterface
	af.Network = []InterfaceNetwork{}
	switch {
	case p.Network != nil && p.Network.Disabled:
		j.Event("network.unmanaged")
	default:
		nw := p.Network
		if p.NetworkRefused != "" {
			// Configuration fournie mais refusée : aucune interface configurée.
			nw, ok = &plan.Network{}, false
		}
		var global []plan.Route
		hosts, global = resolveHosts(nw, af.Interfaces, all, j)
		af.Network = interfaceNetworks(hosts, global, j)
		if r.Enclaves {
			break
		}
		files := renderHost(p.InstanceID, hosts, global, j)
		for name, content := range map[string]string{"network": files.network, "routing": files.routing} {
			if err := r.writeRc(name, content); err != nil {
				j.Alert("network.failed", "file", name, "reason", "write_failed")
				ok = false
			}
		}
	}
	var names []string
	if p.Cloison != nil {
		for _, e := range p.Cloison.Enclaves {
			names = append(names, e.Name)
		}
	}
	for _, a := range af.Interfaces {
		names = append(names, a.Enclave)
	}
	af.Enclaves = enclaveRoutes(hosts, names)
	for _, e := range af.Enclaves {
		kv := []string{"enclave", e.Name, "default_route", e.DefaultRoute}
		if e.DefaultRoute == RouteGateway {
			kv = append(kv, "interface", e.Interface, "gateway4", e.Gateway4, "gateway6", e.Gateway6, "dhcp4", strconv.FormatBool(e.DHCP4))
		}
		j.Event("enclave.route", kv...)
	}
	if err := writeJSON(r.path(interfacesFile), af, 0o600); err != nil {
		j.Alert("interfaces.failed", "reason", "write_failed")
		ok = false
	}

	// 3. Nom d'hôte : celui du datasource, sinon DefaultHostname. Un nom refusé
	// (alerte hostname.refused à l'analyse) donne aussi le nom par défaut.
	hostname, from := p.Hostname, "datasource"
	if hostname == "" {
		hostname, from = DefaultHostname, "default"
	}
	if err := r.writeRc("hostname", renderHostname(p.InstanceID, hostname)); err != nil {
		j.Alert("hostname.failed", "reason", "write_failed")
		ok = false
	} else {
		j.Event("hostname.applied", "hostname", hostname, "source", from)
	}

	// 4. Déclaration cloison: gardée en attente de l'API.
	_ = os.Remove(r.path(pendingFile))
	_ = os.Remove(r.path(appliedFile))
	if p.Cloison != nil && (len(p.Cloison.Enclaves) > 0) {
		pd := PendingDeclaration{Version: 1, InstanceID: p.InstanceID, Received: r.now().UTC().Format(time.RFC3339), Declaration: p.Cloison}
		if err := writeJSON(r.path(pendingFile), pd, 0o600); err != nil {
			j.Alert("cloison.failed", "reason", "write_failed")
			ok = false
		} else {
			j.Event("cloison.stored", "enclaves", strconv.Itoa(len(p.Cloison.Enclaves)), "tunnels", strconv.Itoa(p.Cloison.TunnelCount()))
		}
	}

	// 5. write_files, bootcmd et runcmd : Flex seulement (ADR-0010, ADR-0014).
	_ = os.Remove(r.path(finalFile))
	if flavor != Flex {
		if n := len(p.WriteFiles); n > 0 {
			j.Alert("write_files.refused", "count", strconv.Itoa(n), "reason", "locked")
			ok = false
		}
		for kind, n := range map[string]int{"bootcmd": len(p.BootCmd), "runcmd": len(p.RunCmd)} {
			if n > 0 {
				j.Alert("commands.refused", "kind", kind, "count", strconv.Itoa(n), "reason", "locked")
				ok = false
			}
		}
		return ok
	}
	lookup := r.LookupOwner
	if lookup == nil {
		lookup = lookupOwner
	}
	for _, f := range p.WriteFiles {
		kv := []string{"path", f.Path, "mode", fmt.Sprintf("%04o", f.Mode), "owner", f.Owner + ":" + f.Group, "size", strconv.Itoa(len(f.Content))}
		if err := writeFile(f, lookup); err != nil {
			j.Alert("write_file.failed", append(kv, "reason", "write_failed")...)
			fmt.Fprintf(r.consoleWriter(), "cloison-init: write_files %s : %v\n", f.Path, err)
			ok = false
			continue
		}
		j.Event("write_file.applied", kv...)
	}
	if !r.runCommands(ctx, j, "bootcmd", p.BootCmd, p.InstanceID, r.BootCmdTimeout) {
		ok = false
	}
	if len(p.RunCmd) > 0 {
		if err := writeJSON(r.path(finalFile), finalPlan{InstanceID: p.InstanceID, RunCmd: p.RunCmd}, 0o600); err != nil {
			j.Alert("commands.failed", "kind", "runcmd", "reason", "write_failed")
			ok = false
		} else {
			j.Event("commands.deferred", "kind", "runcmd", "count", strconv.Itoa(len(p.RunCmd)))
		}
	}
	return ok
}

func ifselCode(err error) string {
	var e *ifsel.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return "invalid"
}

// runCommands exécute une liste de commandes et les journalise au niveau
// defaultCommandAudit : rang, code de sortie et durée, jamais le texte. Une
// commande en échec n'arrête pas les suivantes.
func (r *Runner) runCommands(ctx context.Context, j *Journal, kind string, cmds []plan.Command, instance string, timeout time.Duration) bool {
	if len(cmds) == 0 {
		return true
	}
	if !commandsCompiled {
		j.Alert("commands.refused", "kind", kind, "count", strconv.Itoa(len(cmds)), "reason", "locked")
		return false
	}
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	var out io.Writer = io.Discard
	if r.OutputLog != "" {
		f, err := os.OpenFile(r.OutputLog, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err == nil {
			defer f.Close()
			out = f
		}
	}
	ok := true
	for i, c := range cmds {
		fmt.Fprintf(out, "--- %s %d (instance %s)\n", kind, i, instance)
		start := time.Now()
		status, err := runCommand(ctx, c, instance, timeout, out)
		kv := commandFields(defaultCommandAudit, kind, i, status, time.Since(start))
		switch {
		case err != nil:
			j.Alert("command.failed", append(kv, "reason", "not_run_or_timeout")...)
			ok = false
		case status != 0:
			j.Alert("command.failed", append(kv, "reason", "exit_status")...)
			ok = false
		default:
			j.Event("command.executed", kv...)
		}
	}
	return ok
}

// commandFields rend les champs d'audit d'une commande exécutée, selon le niveau.
// Au seul niveau actuel (commandAuditStatus), aucun champ ne porte le texte de la
// commande ; un niveau plus bavard ajoutera ses champs ici.
func commandFields(level commandAudit, kind string, index, status int, d time.Duration) []string {
	kv := []string{"kind", kind, "index", strconv.Itoa(index), "status", strconv.Itoa(status),
		"duration_ms", strconv.FormatInt(d.Milliseconds(), 10)}
	switch level {
	case commandAuditStatus:
	}
	return kv
}

// Final exécute l'étape finale : rejeu du journal, runcmd de l'instance (une
// fois), puis présentation à l'API de la déclaration en attente. Cette
// présentation est refaite à chaque démarrage tant que l'API ne l'a pas
// appliquée : elle seule peut la valider comme en exploitation.
func (r *Runner) Final(ctx context.Context) error {
	if err := ensureStateDir(r.StateDir); err != nil {
		return err
	}
	j := r.journal()
	if n, err := j.Replay(); err != nil {
		j.Alert("audit.replay_failed")
	} else if n > 0 {
		j.Event("audit.replayed", "count", strconv.Itoa(n))
	}
	st := loadState(r.StateDir)
	if !st.initialized() {
		j.Alert("init.completed", "stage", "final", "result", "no_instance")
		return ErrRefused
	}
	ok := true
	if st.FinalDone == "" {
		flavor, _ := readFlavor(r.FlavorFile)
		var fp finalPlan
		err := readJSON(r.path(finalFile), &fp)
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil || fp.InstanceID != st.InstanceID:
			j.Alert("commands.failed", "kind", "runcmd", "reason", "plan_invalid")
			ok = false
		case flavor != Flex:
			j.Alert("commands.refused", "kind", "runcmd", "count", strconv.Itoa(len(fp.RunCmd)), "reason", "locked")
			ok = false
		default:
			valid := true
			for _, c := range fp.RunCmd {
				valid = valid && (&plan.Plan{RunCmd: []plan.Command{c}}).Validate() == nil
			}
			if !valid || len(fp.RunCmd) > plan.MaxCommands {
				j.Alert("commands.failed", "kind", "runcmd", "reason", "plan_invalid")
				ok = false
			} else if !r.runCommands(ctx, j, "runcmd", fp.RunCmd, st.InstanceID, r.RunCmdTimeout) {
				ok = false
			}
		}
		// Le texte des commandes ne reste pas sur le disque après l'exécution.
		_ = os.Remove(r.path(finalFile))
		st.FinalDone = r.now().UTC().Format(time.RFC3339)
		if err := saveState(r.StateDir, st); err != nil {
			j.Alert("state.failed", "reason", "write_failed")
			return err
		}
	}

	var pd PendingDeclaration
	err := readJSON(r.path(pendingFile), &pd)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil || pd.Version != 1 || pd.Declaration == nil || pd.InstanceID != st.InstanceID || pd.Declaration.Validate() != nil:
		j.Alert("cloison.failed", "reason", "pending_invalid")
		ok = false
	default:
		kv := []string{"enclaves", strconv.Itoa(len(pd.Declaration.Enclaves)), "tunnels", strconv.Itoa(pd.Declaration.TunnelCount())}
		err := ErrNoRoute
		if r.Applier != nil {
			err = r.Applier.Apply(ctx, st.InstanceID, pd.Declaration)
		}
		switch {
		case err == nil:
			if rerr := os.Rename(r.path(pendingFile), r.path(appliedFile)); rerr != nil {
				j.Alert("cloison.failed", "reason", "write_failed")
				ok = false
			} else {
				j.Event("cloison.applied", kv...)
			}
		case errors.Is(err, ErrNoRoute):
			j.Event("cloison.pending", append(kv, "reason", "api_route_missing")...)
		default:
			j.Alert("cloison.pending", append(kv, "reason", "api_refused_or_unreachable")...)
			ok = false
		}
	}
	if !ok {
		j.Alert("init.completed", "stage", "final", "instance", st.InstanceID, "result", "partial")
		return ErrRefused
	}
	j.Event("init.completed", "stage", "final", "instance", st.InstanceID, "result", "ok")
	return nil
}

// LeaseCheck contrôle une adresse reçue en DHCP, à la demande du crochet de
// dhclient (dhclient-enter-hooks). Sur l'interface d'administration (mgmt), un
// bail hors des plages privées compilées est refusé : l'adresse n'est pas
// configurée (ADR-0025 § 2, B13). Si l'attribution des interfaces est inconnue,
// toute adresse hors de ces plages est refusée.
func (r *Runner) LeaseCheck(ifname, address string) error {
	j := r.journal()
	if !ifsel.ValidName(ifname) {
		j.Alert("network.lease.refused", "reason", "interface_invalid")
		return ErrRefused
	}
	p, ok := plan.ParseAddress(address + "/32")
	if !ok || !p.Addr().Is4() {
		j.Alert("network.lease.refused", "interface", ifname, "reason", "address_invalid")
		return ErrRefused
	}
	addr := p.Addr()
	if mgmtnet.Allowed(addr) {
		return nil
	}
	// Relu à chaque bail : l'attribution peut avoir été réécrite depuis l'initialisation.
	af, err := LoadAssignments(r.StateDir)
	if err != nil {
		j.Alert("network.lease.refused", "interface", ifname, "address", addr.String(), "reason", "assignment_unknown")
		return ErrRefused
	}
	for _, a := range af.Interfaces {
		if a.Name == ifname && a.Enclave == ifsel.Mgmt {
			j.Alert("network.lease.refused", "interface", ifname, "enclave", ifsel.Mgmt, "address", addr.String(), "reason", "not_private_range")
			return ErrRefused
		}
	}
	return nil
}
