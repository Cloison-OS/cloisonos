// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/cinit"
	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
	"github.com/Cloison-OS/cloisonos/internal/tunnelrules"
)

// Changement d'adressage (J4). L'API, sans privilège, enregistre un souhait ; l'outil le
// contrôle de nouveau, l'applique et tient ici ce qui est en vigueur. L'adressage de
// l'initialisation (interfaces.json) n'est jamais réécrit : celui d'ici s'y superpose.
//
// Une interface d'administration change à l'essai. Sans confirmation avant l'échéance, ou
// après un redémarrage, le dernier adressage confirmé revient.

// AddressingFile : adressages en vigueur, dans le répertoire d'état de cloison-init (root,
// 0700), hors de portée de l'API.
const AddressingFile = "addressing.json"

// trialDelay : délai de confirmation, depuis la fin de l'application.
const trialDelay = 5 * time.Minute

// enclaveIDs : Enclaves dont les interfaces s'adressent, et leur identifiant. Une Enclave de
// plus s'ajoute ici, sans quoi ses interfaces ne sont pas adressables.
var enclaveIDs = map[string]uint32{enclavestate.Mgmt: 1, enclavestate.Edge: 2}

// needsTrial dit si un changement d'adresse doit être confirmé : là où passe
// l'administration.
func needsTrial(enclave string) bool { return enclave == enclavestate.Mgmt }

// Causes d'un retour, rendues par l'API.
const (
	revertTimeout     = "aucune confirmation dans le délai"
	revertReboot      = "redémarrage avant la confirmation"
	revertInterrupted = "application interrompue"
	revertUnproven    = "confirmé avant d'avoir été appliqué"
)

// notedDirty : une application a commencé et n'a pas fini.
const notedDirty = "addressing-dirty"

// ledger est le contenu d'AddressingFile.
type ledger struct {
	Version    int               `json:"version"` // 1
	InstanceID string            `json:"instance_id"`
	Interfaces map[string]*entry `json:"interfaces"`
}

// entry est l'adressage d'une interface, dans l'Enclave où il a été décidé.
type entry struct {
	Enclave string `json:"enclave"`
	// Confirmed : adressage confirmé ; nil : celui de l'initialisation.
	Confirmed *netclass.Addressing `json:"confirmed,omitempty"`
	Trial     *trial               `json:"trial,omitempty"`
	// Change : dernier changement traité ; Reverted : cause de son retour, vide sinon.
	Change   string `json:"change,omitempty"`
	Reverted string `json:"reverted,omitempty"`
}

// trial est un essai. AppliedAt est nul tant que l'application n'a pas abouti.
type trial struct {
	Addressing netclass.Addressing `json:"addressing"`
	AppliedAt  time.Time           `json:"applied_at,omitzero"`
	Deadline   time.Time           `json:"deadline,omitzero"`
}

// inForce rend l'adressage décidé ; nil : celui de l'initialisation.
func (e *entry) inForce() *netclass.Addressing {
	if e.Trial != nil {
		return &e.Trial.Addressing
	}
	return e.Confirmed
}

func (e *entry) revert(cause string) { e.Trial, e.Reverted = nil, cause }

func (l *ledger) clone() *ledger {
	out := *l
	out.Interfaces = map[string]*entry{}
	for n, e := range l.Interfaces {
		c := *e
		out.Interfaces[n] = &c
	}
	return &out
}

// loadLedger lit le registre. Absent, ou d'une autre instance : vide.
func (t *Tool) loadLedger(af *cinit.AssignmentFile) *ledger {
	empty := &ledger{Version: 1, InstanceID: af.InstanceID, Interfaces: map[string]*entry{}}
	f, err := os.Open(filepath.Join(t.StateDir, AddressingFile))
	if errors.Is(err, os.ErrNotExist) {
		return empty
	}
	reason := ""
	l := &ledger{}
	if err == nil {
		defer f.Close()
		var b []byte
		if b, err = io.ReadAll(io.LimitReader(f, netclass.MaxConfig)); err == nil {
			err = json.Unmarshal(b, l)
		}
	}
	if err == nil && l.Version != 1 {
		err = errors.New("version inconnue")
	}
	for n, e := range l.Interfaces {
		if err == nil && e == nil {
			err = errors.New("entrée vide : " + n)
		}
	}
	if err != nil {
		reason, l = clip(err.Error(), 200), empty
	}
	if t.changed("addressing-file", reason) && reason != "" {
		audit.Alert(t.Audit, "enclave.addressing.unreadable", "reason", reason, "applied", "adressage de l'initialisation")
	}
	if l.InstanceID != af.InstanceID || l.Interfaces == nil {
		return empty
	}
	return l
}

func (t *Tool) saveLedger(l *ledger) error {
	b, err := json.MarshalIndent(l, "", " ")
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(t.StateDir, AddressingFile), append(b, '\n'), 0o600)
}

// assignments lit l'attribution et y superpose l'adressage en vigueur.
func (t *Tool) assignments() (*cinit.AssignmentFile, error) {
	af, err := cinit.LoadAssignments(t.StateDir)
	if err != nil {
		return nil, err
	}
	return overlay(af, t.loadLedger(af)), nil
}

// supported dit si l'adressage d'une attribution peut changer : pas avec celle d'une version
// antérieure, qui ne le porte pas.
func supported(af *cinit.AssignmentFile) bool {
	return af.Network != nil && af.Mode != cinit.ModeRefused
}

// addressable rend les interfaces dont l'adressage peut changer, avec leur Enclave.
func addressable(af *cinit.AssignmentFile) []ifsel.Assignment {
	if !supported(af) {
		return nil
	}
	var out []ifsel.Assignment
	for _, a := range af.Interfaces {
		if enclaveIDs[a.Enclave] != 0 {
			out = append(out, a)
		}
	}
	return out
}

func routeOf(af *cinit.AssignmentFile, enclave string) *cinit.EnclaveRoute {
	for i := range af.Enclaves {
		if af.Enclaves[i].Name == enclave {
			return &af.Enclaves[i]
		}
	}
	return nil
}

func networkOf(af *cinit.AssignmentFile, name string) cinit.InterfaceNetwork {
	if i := slices.IndexFunc(af.Network, func(n cinit.InterfaceNetwork) bool { return n.Name == name }); i >= 0 {
		return af.Network[i]
	}
	return cinit.InterfaceNetwork{Name: name}
}

// initial rend l'adressage de l'initialisation, ou celui d'une attribution superposée.
func initial(af *cinit.AssignmentFile, name, enclave string) netclass.Addressing {
	n := networkOf(af, name)
	a := netclass.Addressing{IPv4: netclass.IPv4{DHCP: n.DHCP4, Addresses: []string{}}, IPv6: netclass.IPv6{Addresses: []string{}}}
	for _, p := range n.Addresses {
		if p.Addr().Is4() {
			a.IPv4.Addresses = append(a.IPv4.Addresses, p.String())
		} else {
			a.IPv6.Addresses = append(a.IPv6.Addresses, p.String())
		}
	}
	r := routeOf(af, enclave)
	if r == nil || r.DefaultRoute != cinit.RouteGateway {
		return a
	}
	if r.Interface == name {
		a.IPv4.Gateway = r.Gateway4
	}
	// La passerelle IPv6 peut être celle d'une autre interface que la passerelle IPv4.
	if g, err := netip.ParseAddr(r.Gateway6); err == nil {
		on := r.Interface
		if g.Zone() != "" {
			on = g.Zone()
		} else {
			for _, o := range af.Interfaces {
				if o.Enclave == enclave && slices.ContainsFunc(networkOf(af, o.Name).Addresses, func(p netip.Prefix) bool { return p.Contains(g) }) {
					on = o.Name
					break
				}
			}
		}
		if on == name {
			a.IPv6.Gateway = g.WithZone("").String()
		}
	}
	return a
}

// overlay superpose les adressages du registre à l'attribution : adresses de chaque
// interface, puis passerelles de son Enclave. Une Enclave sans adressage au registre garde
// exactement ceux de l'initialisation.
func overlay(af *cinit.AssignmentFile, l *ledger) *cinit.AssignmentFile {
	out := *af
	out.Network, out.Enclaves = slices.Clone(af.Network), slices.Clone(af.Enclaves)
	want, touched := map[string]netclass.Addressing{}, map[string]bool{}
	list := addressable(af)
	for _, a := range list {
		want[a.Name] = initial(af, a.Name, a.Enclave)
		if e := l.Interfaces[a.Name]; e != nil && e.Enclave == a.Enclave && e.inForce() != nil {
			want[a.Name], touched[a.Enclave] = *e.inForce(), true
			n := networkOf(af, a.Name)
			n.DHCP4, n.Addresses = want[a.Name].IPv4.DHCP, want[a.Name].Prefixes()
			n.Routes = slices.DeleteFunc(slices.Clone(n.Routes), func(r cinit.Route) bool { return !reachable(n, r.Via) })
			if i := slices.IndexFunc(out.Network, func(o cinit.InterfaceNetwork) bool { return o.Name == a.Name }); i >= 0 {
				out.Network[i] = n
			} else {
				out.Network = append(out.Network, n)
			}
		}
	}
	for encl := range touched {
		r := cinit.EnclaveRoute{Name: encl, DefaultRoute: cinit.RouteNone}
		first := ""
		if old := routeOf(af, encl); old != nil {
			first = old.Interface // l'interface qui donnait la route garde la priorité
		}
		in := slices.DeleteFunc(slices.Clone(list), func(a ifsel.Assignment) bool { return a.Enclave != encl })
		slices.SortStableFunc(in, func(a, b ifsel.Assignment) int {
			switch {
			case a.Name == first && b.Name != first:
				return -1
			case b.Name == first && a.Name != first:
				return 1
			}
			return 0
		})
		for _, a := range in {
			w := want[a.Name]
			if r.Gateway4 == "" && w.IPv4.Gateway != "" {
				r.Gateway4, r.Interface, r.DHCP4 = w.IPv4.Gateway, a.Name, w.IPv4.DHCP
			}
			if r.Gateway6 == "" && w.IPv6.Gateway != "" {
				r.Gateway6 = w.IPv6.Gateway
				if g, err := netip.ParseAddr(r.Gateway6); err == nil && g.IsLinkLocalUnicast() {
					r.Gateway6 = g.WithZone(a.Name).String()
				}
			}
		}
		for _, a := range in {
			if r.Gateway4 == "" && !r.DHCP4 && want[a.Name].IPv4.DHCP {
				r.DHCP4, r.Interface = true, a.Name
			}
		}
		if r.Interface == "" && len(in) > 0 && r.Gateway6 != "" {
			r.Interface = in[0].Name
		}
		if r.Gateway4 != "" || r.Gateway6 != "" || r.DHCP4 {
			r.DefaultRoute = cinit.RouteGateway
		}
		if i := slices.IndexFunc(out.Enclaves, func(o cinit.EnclaveRoute) bool { return o.Name == encl }); i >= 0 {
			out.Enclaves[i] = r
		} else {
			out.Enclaves = append(out.Enclaves, r)
		}
	}
	return &out
}

// reachable dit si une route statique de l'initialisation garde sa passerelle. Avec un bail,
// son réseau n'est pas connu : la route est gardée.
func reachable(n cinit.InterfaceNetwork, via netip.Addr) bool {
	if via.Is6() && via.IsLinkLocalUnicast() {
		return slices.ContainsFunc(n.Addresses, func(p netip.Prefix) bool { return p.Addr().Is6() })
	}
	return (via.Is4() && n.DHCP4) || slices.ContainsFunc(n.Addresses, func(p netip.Prefix) bool { return p.Contains(via) })
}

// neighbors rend les autres interfaces, telles que les contrôles les voient. st : dernier
// état relevé, pour les baux ; nil au démarrage.
func neighbors(af *cinit.AssignmentFile, st *enclavestate.File, name string) []netclass.Neighbor {
	var out []netclass.Neighbor
	for _, a := range addressable(af) {
		if a.Name == name {
			continue
		}
		w := initial(af, a.Name, a.Enclave)
		n := netclass.Neighbor{Name: a.Name, Scope: w.Scope(enclaveIDs[a.Enclave], a.Name), Addresses: w.Prefixes(),
			Gateway4: w.IPv4.Gateway != "", Gateway6: w.IPv6.Gateway != ""}
		if o := observed(st, a.Enclave, a.Name); o != nil {
			n.Addresses = append(n.Addresses, o.Addresses...)
		}
		out = append(out, n)
	}
	return out
}

func observed(st *enclavestate.File, enclave, name string) *enclavestate.Interface {
	if st == nil {
		return nil
	}
	e, _ := st.Find(enclave)
	for i := range e.Interfaces {
		if e.Interfaces[i].Name == name {
			return &e.Interfaces[i]
		}
	}
	return nil
}

// decide met le registre en accord avec la configuration enregistrée : essais confirmés ou
// échus, changements nouveaux. boot : les Enclaves sont à créer. Il rend le nouveau registre
// et les interfaces dont le changement vient d'être admis, sans rien appliquer.
func (t *Tool) decide(af *cinit.AssignmentFile, old *ledger, st *enclavestate.File, boot bool) (*ledger, []string) {
	l, pol, now := old.clone(), t.policy(), t.now()
	var fresh []string
	for _, a := range addressable(af) {
		want, ok := pol.Addressing(a.Name)
		e := l.Interfaces[a.Name]
		if e == nil || e.Enclave != a.Enclave {
			if !ok {
				continue
			}
			e = &entry{Enclave: a.Enclave}
			l.Interfaces[a.Name] = e
		}
		if tr := e.Trial; tr != nil && (!ok || want.Change == e.Change) {
			switch {
			case ok && want.Confirmed && !tr.AppliedAt.IsZero():
				c := tr.Addressing
				c.Confirmed = true
				e.Confirmed, e.Trial = &c, nil
				t.Audit.Event("enclave.addressing.confirmed", "enclave", a.Enclave, "interface", a.Name, "change", e.Change)
			case boot:
				t.reverted(a, e, revertReboot)
			case tr.AppliedAt.IsZero():
				t.reverted(a, e, revertInterrupted)
			case now.Before(tr.AppliedAt) || !now.Before(tr.Deadline):
				t.reverted(a, e, revertTimeout)
			}
		}
		if !ok || want.Change == e.Change {
			continue
		}
		// Changement nouveau : il remplace un essai en cours. L'adressage de départ est celui
		// qui est confirmé.
		e.Change, e.Trial, e.Reverted = want.Change, nil, ""
		base := overlay(af, l)
		if err := want.Check(enclaveIDs[a.Enclave], a.Name, neighbors(base, st, a.Name)); err != nil {
			t.reverted(a, e, "refusé : "+clip(err.Error(), 200))
			continue
		}
		if by, err := t.breaks(pol, a, want, boot); err != nil {
			t.reverted(a, e, "refusé : Perimeter "+by+" : "+clip(err.Error(), 200))
			continue
		}
		same := want.Equal(initial(base, a.Name, a.Enclave))
		switch {
		case !needsTrial(a.Enclave) || same:
			want.Confirmed = true
			e.Confirmed = &want
		case want.Confirmed:
			t.reverted(a, e, revertUnproven)
			continue
		case boot:
			t.reverted(a, e, revertReboot)
			continue
		default:
			e.Trial = &trial{Addressing: want}
		}
		fresh = append(fresh, a.Name)
	}
	return l, fresh
}

// breaks refuse un adressage qui ferait tomber un Perimeter en place. Au démarrage, rien n'est
// encore publié : le Perimeter sera refusé à son tour.
func (t *Tool) breaks(pol *netclass.Policy, a ifsel.Assignment, want netclass.Addressing, boot bool) (string, error) {
	n, err := enclavestate.LoadNetwork(t.networkFile())
	if err != nil || boot {
		return "", nil
	}
	i, _ := n.Find(a.Name)
	c := pol.Config()
	return n.Site(enclaveIDs[a.Enclave]).Readdress(i.UUID, want, c.EnclavePerimeters(enclaveIDs[a.Enclave]))
}

func (t *Tool) reverted(a ifsel.Assignment, e *entry, cause string) {
	e.revert(cause)
	audit.Alert(t.Audit, "enclave.addressing.reverted", "enclave", a.Enclave, "interface", a.Name, "change", e.Change, "reason", cause)
}

// rollback reprend, pour les interfaces données, l'adressage qu'avait old.
func (t *Tool) rollback(af *cinit.AssignmentFile, l, old *ledger, names []string, cause string) {
	for _, a := range addressable(af) {
		if !slices.Contains(names, a.Name) {
			continue
		}
		e := l.Interfaces[a.Name]
		e.Confirmed = nil
		if o := old.Interfaces[a.Name]; o != nil && o.Enclave == a.Enclave {
			e.Confirmed = o.Confirmed
		}
		t.reverted(a, e, cause)
	}
}

// settle prépare l'adressage avant la création des Enclaves : aucun essai n'y survit. Il rend
// de quoi reprendre l'adressage précédent si la création échoue ; nil : rien de nouveau.
func (t *Tool) settle() (undo func(cause string) error, err error) {
	af, err := cinit.LoadAssignments(t.StateDir)
	if err != nil {
		return nil, nil // create dira pourquoi
	}
	old := t.loadLedger(af)
	l, fresh := t.decide(af, old, nil, true)
	if !reflect.DeepEqual(l, old) {
		if err := t.saveLedger(l); err != nil {
			return nil, err
		}
	}
	if len(fresh) == 0 {
		return nil, nil
	}
	return func(cause string) error {
		t.rollback(af, l, old, fresh, cause)
		return t.saveLedger(l)
	}, nil
}

// readdress applique à chaud ce que decide a changé. Un changement qui échoue est annulé
// aussitôt ; si le retour échoue aussi, le relevé suivant reprend.
func (t *Tool) readdress(ctx context.Context, st *enclavestate.File) error {
	af, err := cinit.LoadAssignments(t.StateDir)
	if err != nil || !supported(af) {
		return err
	}
	old := t.loadLedger(af)
	l, fresh := t.decide(af, old, st, false)
	dirty := t.note(notedDirty) != ""
	if reflect.DeepEqual(l, old) && !dirty {
		return nil
	}
	before, err := planOf(overlay(af, old))
	if err != nil {
		return err
	}
	// Noté avant tout : tué entre les deux, l'outil recommence.
	t.changed(notedDirty, "1")
	if err := t.saveLedger(l); err != nil {
		return err
	}
	after, err := planOf(overlay(af, l))
	if err == nil {
		err = t.apply(ctx, before, after, st, dirty)
	}
	if err != nil && len(fresh) > 0 {
		t.rollback(af, l, old, fresh, "échec : "+clip(err.Error(), 200))
		if err := t.saveLedger(l); err != nil {
			return err
		}
		failed := after
		if after, err = planOf(overlay(af, l)); err == nil {
			if failed == nil {
				failed = before
			}
			err = t.apply(ctx, failed, after, st, true)
		}
		fresh = nil
	}
	if err != nil {
		return err
	}
	t.reportRoutes(af, l)
	now := t.now().UTC().Truncate(time.Second)
	started := false
	for _, n := range fresh {
		e := l.Interfaces[n]
		if e.Trial != nil {
			e.Trial.AppliedAt, e.Trial.Deadline, started = now, now.Add(trialDelay), true
		}
		t.Audit.Event("enclave.addressing.applied", "enclave", e.Enclave, "interface", n, "change", e.Change,
			"trial", map[bool]string{true: "true", false: "false"}[e.Trial != nil])
	}
	if started {
		if err := t.saveLedger(l); err != nil {
			return err // essai sans échéance : annulé au prochain relevé
		}
	}
	t.changed(notedDirty, "")
	return nil
}

// reportRoutes signale les routes de l'initialisation que l'adressage en vigueur écarte.
func (t *Tool) reportRoutes(af *cinit.AssignmentFile, l *ledger) {
	now := overlay(af, l)
	for _, n := range af.Network {
		kept := networkOf(now, n.Name).Routes
		var lost []string
		for _, r := range n.Routes {
			if !slices.Contains(kept, r) {
				lost = append(lost, r.To.String()+" par "+r.Via.String())
			}
		}
		if s := strings.Join(lost, ", "); t.changed("routes-dropped."+n.Name, s) && s != "" {
			audit.Alert(t.Audit, "enclave.routes.dropped", "interface", n.Name, "routes", s)
		}
	}
}

// apply passe les Enclaves en place d'un adressage à un autre. force : l'état de départ est
// incertain, tout est reposé.
func (t *Tool) apply(ctx context.Context, before, after *plan, st *enclavestate.File, force bool) error {
	dhcp := map[string][]string{}
	for _, e := range after.enclaves() {
		b := before.enclave(e.Name)
		if pol := t.policy(); !force && reflect.DeepEqual(b, e) && reflect.DeepEqual(before.routes(b), after.routes(e)) &&
			before.ruleset(b, pol, tunnelrules.DefaultAnchorLimit).Text() == after.ruleset(e, pol, tunnelrules.DefaultAnchorLimit).Text() {
			continue
		}
		names, err := t.applyEnclave(ctx, before, after, e, st, force)
		if err != nil {
			return &failure{e.Name, err}
		}
		dhcp[e.Name] = names
	}
	for _, encl := range slices.Sorted(maps.Keys(dhcp)) {
		t.dhclients(ctx, encl, dhcp[encl])
	}
	// dhclient-script remplace la première adresse de l'interface, et pose le bail en dernier.
	for _, e := range after.enclaves() {
		if err := t.restoreAddrs(ctx, after, e); err != nil {
			return &failure{e.Name, err}
		}
	}
	return nil
}

// applyEnclave rend les interfaces où lancer dhclient.
func (t *Tool) applyEnclave(ctx context.Context, before, after *plan, e *enclave, st *enclavestate.File, force bool) ([]string, error) {
	b := before.enclave(e.Name)
	// Les Perimeters tiennent aux adresses et aux tables : fermés, puis remis par publish.
	if e.Name == enclavestate.Edge {
		if err := t.closePerimeters(ctx, e, nil); err != nil {
			return nil, err
		}
	}
	// pf d'abord : ses règles ne dépendent que des familles et du DHCP de chaque interface.
	anchors, err := t.anchorLimit(ctx, e.Name)
	if err != nil {
		return nil, err
	}
	pol := t.policy()
	if set := after.ruleset(e, pol, anchors); force || set.Text() != before.ruleset(b, pol, anchors).Text() {
		if err := t.pushPF(ctx, set); err != nil {
			return nil, err
		}
	}
	if err := t.writeDHCP(e); err != nil {
		return nil, err
	}
	// Trois temps, à ne pas mêler : retrait sur toutes les interfaces, réglages d'une
	// interface sans adresse, puis pose. Changer la FIB d'une interface qui a encore une
	// adresse laisserait une route orpheline.
	var dhcp []string
	var changed []port
	kept := map[string][]netip.Prefix{} // déjà en place, à leur rang
	cut := force
	for _, pt := range e.Ports {
		was := b.port(pt.Name)
		relaunch := pt.DHCP4 && (force || !was.DHCP4 || dhclientScript(b, pt.Name) != dhclientScript(e, pt.Name))
		if relaunch || (!pt.DHCP4 && (force || was.DHCP4)) {
			if err := t.stopDHCP(ctx, e.Name, pt.Name); err != nil {
				return nil, err
			}
		}
		if relaunch {
			dhcp = append(dhcp, pt.Name)
		}
		if !force && reflect.DeepEqual(was, pt) {
			continue
		}
		changed = append(changed, pt)
		drop := slices.Clone(was.Addrs)
		o := observed(st, e.Name, pt.Name)
		if o != nil && !force && was.FIB == pt.FIB {
			kept[pt.Name] = inOrder(o.Addresses, pt.Addrs)
		}
		if o != nil && (force || relaunch || !pt.DHCP4) {
			drop = append(drop, o.Addresses...) // bail compris
		}
		cut = t.dropAddrs(ctx, e.Name, pt.Name, drop, kept[pt.Name]) || cut
	}
	for _, pt := range changed {
		if err := t.settleTable(ctx, e, pt, b.port(pt.Name), force); err != nil {
			return nil, err
		}
	}
	for _, pt := range changed {
		if err := t.setAddrs(ctx, e.Name, pt, kept[pt.Name]); err != nil {
			return nil, err
		}
	}
	// Une route de l'interface a pu tomber avec son adresse : toutes sont reposées.
	now := after.routes(e)
	for _, r := range slices.Concat(before.routes(b), now, []route{{to: "default"}, {v6: true, to: "default"}}) {
		if r.to == "default" && !r.v6 && e.GatewayPort != "" && e.Gateway4 == "" && len(dhcp) == 0 {
			continue // posée par le bail, qui reste
		}
		_ = t.run(ctx, routeIn(e.Name, r.args("delete")...)...)
	}
	for _, r := range now {
		if err := t.addRoute(ctx, e.Name, r); err != nil {
			return nil, err
		}
	}
	if cut {
		// Un état garde l'adresse de sa traduction : un flux continu ne s'en remettrait pas.
		if _, err := t.pfctl(ctx, e.Name, "-F", "states"); err != nil {
			return nil, err
		}
	}
	return dhcp, nil
}

// stopDHCP arrête le dhclient d'une interface, et attend sa fin : le suivant refuserait de
// démarrer.
func (t *Tool) stopDHCP(ctx context.Context, encl, name string) error {
	of := []string{"-j", encl, "-f", "dhclient: " + name + "( |$)"}
	for end := time.Now().Add(openTimeout); ; time.Sleep(pollDelay) {
		if t.run(ctx, append([]string{"/bin/pkill"}, of...)...) != nil {
			return nil // plus aucun
		}
		if ctx.Err() != nil || time.Now().After(end) {
			return errors.New("dhclient de " + name + " toujours en cours")
		}
	}
}

// port rend une interface de l'Enclave ; sans adressage si elle n'y est pas.
func (e *enclave) port(name string) port {
	if i := slices.IndexFunc(e.Ports, func(p port) bool { return p.Name == name }); i >= 0 {
		return e.Ports[i]
	}
	return port{Name: name}
}

// dropAddrs retire d'une interface les adresses de drop, sauf celles de keep et le lien
// local ; vrai si une adresse est partie.
func (t *Tool) dropAddrs(ctx context.Context, encl, name string, drop, keep []netip.Prefix) bool {
	done := map[netip.Addr]bool{}
	for _, a := range drop {
		if done[a.Addr()] || slices.Contains(keep, a) || a.Addr().IsLinkLocalUnicast() {
			continue
		}
		done[a.Addr()] = true
		af := "inet"
		if a.Addr().Is6() {
			af = "inet6"
		}
		// Déjà partie : sans suite.
		_ = t.run(ctx, ifconfigIn(encl, name, af, a.Addr().WithZone("").String(), "-alias")...)
	}
	return len(done) > 0
}

// settleTable donne à une interface sans adresse sa table de routage, puis y ouvre ou y ferme
// IPv6. force : sa table actuelle est incertaine, sauf dans mgmt, qui n'en a qu'une.
func (t *Tool) settleTable(ctx context.Context, e *enclave, pt, was port, force bool) error {
	move := pt.FIB != was.FIB || (force && e.Name == enclavestate.Edge)
	if move || (was.v6() && !pt.v6()) {
		if err := t.closeIPv6(ctx, e, pt.Name, move); err != nil {
			return err
		}
	}
	if move {
		if err := t.run(ctx, ifconfigIn(e.Name, pt.Name, "fib", strconv.Itoa(pt.FIB))...); err != nil {
			return err
		}
	}
	if !pt.v6() {
		return nil
	}
	return t.run(ctx, ifconfigIn(e.Name, pt.Name, "inet6", "-ifdisabled", "auto_linklocal")...)
}

// closeIPv6 ferme IPv6 sur une interface. ifdisabled laisse l'adresse de lien local en place,
// inutilisable : un service qui voudrait y écouter échouerait, le relais le premier. Elle est
// donc retirée ; auto_linklocal la recrée au besoin. bare : refuse s'il reste une adresse.
func (t *Tool) closeIPv6(ctx context.Context, e *enclave, name string, bare bool) error {
	ifc := ifconfigIn(e.Name, name, "inet6")
	if err := t.run(ctx, append(ifc, "ifdisabled")...); err != nil {
		return err
	}
	ifs, err := t.probe(ctx, e.Name, e.names(), e.link())
	if err != nil {
		return err
	}
	for _, i := range ifs {
		for _, a := range i.Addresses {
			if i.Name != name {
				continue
			}
			if !a.Addr().Is6() || !a.Addr().IsLinkLocalUnicast() {
				if bare {
					return errors.New(name + " garde l'adresse " + a.String())
				}
				continue
			}
			if err := t.run(ctx, append(ifc, a.Addr().WithZone(name).String(), "-alias")...); err != nil {
				return err
			}
		}
	}
	return nil
}

// setAddrs pose les adresses statiques d'une interface, sauf celles de kept, et l'active. Le
// noyau retire puis recrée une adresse IPv4 reposée : elle passerait en dernier.
func (t *Tool) setAddrs(ctx context.Context, encl string, pt port, kept []netip.Prefix) error {
	for _, a := range pt.Addrs {
		if slices.Contains(kept, a) {
			continue
		}
		if err := t.alias(ctx, encl, pt.Name, a); err != nil {
			return err
		}
	}
	if !pt.DHCP4 && len(pt.Addrs) == 0 {
		return nil
	}
	return t.run(ctx, ifconfigIn(encl, pt.Name, "up")...)
}

func (t *Tool) alias(ctx context.Context, encl, name string, a netip.Prefix) error {
	af := "inet"
	if a.Addr().Is6() {
		af = "inet6"
	}
	return t.run(ctx, ifconfigIn(encl, name, af, a.String(), "alias")...)
}

// restoreAddrs repose les adresses statiques qu'un bail a retirées ou devancées, d'après un
// relevé : le bail d'abord, puis elles, dans l'ordre déclaré. Le noyau retire avec une adresse
// les routes qui en dépendent : elles sont reposées aussi.
func (t *Tool) restoreAddrs(ctx context.Context, p *plan, e *enclave) error {
	if !slices.ContainsFunc(e.Ports, func(p port) bool { return p.DHCP4 && len(p.Addrs) > 0 }) {
		return nil
	}
	ifs, err := t.probe(ctx, e.Name, e.names(), e.link())
	if err != nil {
		return err
	}
	routes, changed, cut := p.routes(e), false, false
	for _, pt := range e.Ports {
		i := slices.IndexFunc(ifs, func(i enclavestate.Interface) bool { return i.Name == pt.Name })
		if i < 0 || !pt.DHCP4 {
			continue
		}
		var want, ours []netip.Prefix // ours : statiques en place
		for _, a := range ifs[i].Addresses {
			if slices.Contains(pt.Addrs, a) {
				ours = append(ours, a)
			} else if a.Addr().Is4() {
				want = append(want, a) // bail
			}
		}
		want = append(want, pt.Addrs...)
		keep := inOrder(ifs[i].Addresses, want)
		if len(keep) == len(want) {
			continue
		}
		if !changed && e.GatewayPort != "" && e.Gateway4 == "" {
			if gw := t.defaultGateway(ctx, e.Name); gw != "" { // celle du bail
				routes = append(routes, route{to: "default", via: gw})
			}
		}
		changed = true
		cut = t.dropAddrs(ctx, e.Name, pt.Name, ours, keep) || cut
		for _, a := range pt.Addrs {
			if !slices.Contains(keep, a) {
				if err := t.alias(ctx, e.Name, pt.Name, a); err != nil {
					return err
				}
			}
		}
	}
	if !changed {
		return nil
	}
	for _, r := range routes {
		_ = t.run(ctx, routeIn(e.Name, r.args("delete")...)...)
		if err := t.addRoute(ctx, e.Name, r); err != nil {
			return err
		}
	}
	if cut {
		_, err = t.pfctl(ctx, e.Name, "-F", "states")
	}
	return err
}

// inOrder rend les adresses de want à laisser en place : les premières de chaque famille,
// tant que cur les porte dans cet ordre. Le noyau ajoute une adresse à la suite des autres :
// les suivantes sont à retirer, puis à reposer.
func inOrder(cur, want []netip.Prefix) []netip.Prefix {
	var keep []netip.Prefix
	for _, v6 := range []bool{false, true} {
		last := -1
		for _, a := range want {
			if a.Addr().Is6() != v6 {
				continue
			}
			at := slices.Index(cur, a)
			if at <= last {
				break
			}
			keep, last = append(keep, a), at
		}
	}
	return keep
}

var gatewayLine = regexp.MustCompile(`(?m)^ *gateway: ([0-9.]{7,15})$`)

// defaultGateway rend la passerelle IPv4 en place dans une Enclave ; vide sans elle.
func (t *Tool) defaultGateway(ctx context.Context, encl string) string {
	out, err := t.Exec(ctx, Command{Args: []string{"/sbin/route", "-j", encl, "-n", "get", "-inet", "default"}})
	if err != nil {
		return ""
	}
	if m := gatewayLine.FindSubmatch(out); m != nil {
		return string(m[1])
	}
	return ""
}

// addressing rend pour l'API l'adressage d'une interface et l'issue du dernier changement ;
// nil s'il ne peut pas changer.
func addressing(af *cinit.AssignmentFile, l *ledger, name, enclave string) *enclavestate.Addressing {
	if !supported(af) {
		return nil
	}
	out := &enclavestate.Addressing{InForce: initial(overlay(af, l), name, enclave), State: enclavestate.AddressingApplied}
	e := l.Interfaces[name]
	if e == nil || e.Enclave != enclave {
		return out
	}
	out.Change = e.Change
	switch {
	case e.Trial != nil:
		out.State, out.AppliedAt, out.Deadline = enclavestate.AddressingUnconfirmed, e.Trial.AppliedAt, e.Trial.Deadline
	case e.Reverted != "":
		out.State, out.Detail = enclavestate.AddressingReverted, e.Reverted
	}
	return out
}
