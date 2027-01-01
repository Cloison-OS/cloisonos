// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
)

// Perimeters (ADR-0005). L'API, sans privilège, enregistre ; à chaque relevé, l'outil refait
// tous les contrôles avec l'adressage et les tunnels en vigueur, et met pf et les routes en
// accord. Un Perimeter refusé, ou qui ne s'applique pas, est fermé ; les autres restent.
//
// Ordre d'un changement : règles retirées, connexions coupées, routes, règles nouvelles. À
// aucun moment un paquet ne trouve les règles de l'un et les routes de l'autre.

// notedPerimeter + identifiant : empreinte des règles posées ; notedRefusal : cause d'échec.
const (
	notedPerimeter = "perimeter."
	notedRefusal   = "perimeter-failed."
)

// perimeters met en place les Perimeters de edge et complète n.
func (t *Tool) perimeters(ctx context.Context, p *plan, st *enclavestate.File, n *enclavestate.Network) {
	ids, err := loadIdentities(filepath.Join(t.StateDir, IDsFile))
	if err != nil {
		ids = &identities{} // UUID de default inconnu
	}
	for _, e := range st.Enclaves {
		n.Perimeters = append(n.Perimeters, enclavestate.Perimeter{Enclave: e.ID, UUID: ids.Perimeters[e.Name], State: enclavestate.PerimeterApplied})
	}
	s, ok := st.Find(enclavestate.Edge)
	if !ok || s.Status != enclavestate.Up {
		return // coupée ou absente : rien n'y passe
	}
	if t.Tunnels != nil {
		tunnels, err := t.Tunnels()
		reason := ""
		if err != nil {
			reason, tunnels = clip(err.Error(), 200), nil // sans tunnels, tous les Perimeters se ferment
		}
		if t.changed("tunnels-unreadable", reason) && reason != "" {
			audit.Alert(t.Audit, "perimeters.tunnels.unreadable", "reason", reason)
		}
		n.Tunnels = tunnels
	}
	e, site := &p.Edge, n.Site(p.Edge.ID)
	type item struct {
		p    *netclass.Perimeter
		text string
		err  error
	}
	var items []*item
	var admitted []netclass.Perimeter
	keep, routes := map[string]string{}, []netclass.PerimeterRoute{}
	all := n.Applied.EnclavePerimeters(e.ID)
	for i := range all {
		q := &item{p: &all[i]}
		if q.err = site.Check(q.p, admitted); q.err == nil && slices.ContainsFunc(q.p.Bindings, func(b netclass.Binding) bool { return site.Tunnel(b.Tunnel).Interface == "" }) {
			q.err = errors.New("tunnel nomade : pas encore pris en charge")
		}
		if q.err == nil {
			admitted = append(admitted, *q.p)
			var text strings.Builder
			for _, r := range site.Rules(q.p) {
				text.WriteString(r.Text + "\n")
			}
			q.text = text.String()
			keep[strconv.Itoa(int(q.p.ID))] = digest(q.p.UUID, q.text)
			routes = append(routes, site.Routes(q.p)...)
		}
		items = append(items, q)
	}
	// Ce qui n'est plus voulu part d'abord : un Perimeter peut reprendre le réseau d'un autre.
	err = t.closePerimeters(ctx, e, func(id string) bool {
		return keep[id] != "" && keep[id] == t.note(notedPerimeter+id)
	})
	var have map[netclass.PerimeterRoute]bool
	if err == nil {
		have, err = t.trimRoutes(ctx, e, routes)
	}
	for _, q := range items {
		out := enclavestate.Perimeter{Enclave: e.ID, ID: q.p.ID, UUID: q.p.UUID, Version: q.p.Version, State: enclavestate.PerimeterApplied}
		switch {
		case q.err != nil: // refusé, donc déjà fermé
		case err != nil:
			q.err = errors.Join(err, t.closePerimeter(ctx, e, strconv.Itoa(int(q.p.ID))))
		default:
			out.Refused, out.Connections, q.err = t.applyPerimeter(ctx, e, site, q.p, q.text, keep[strconv.Itoa(int(q.p.ID))], have)
		}
		reason := ""
		if q.err != nil {
			reason = clip(q.err.Error(), 300)
			out.State, out.Detail, out.Refused, out.Connections = enclavestate.PerimeterFailed, reason, 0, 0
		}
		if t.changed(notedRefusal+strconv.Itoa(int(q.p.ID)), reason) && reason != "" {
			audit.Alert(t.Audit, "perimeter.failed", "enclave", e.Name, "perimeter", q.p.Name, "reason", reason)
		}
		n.Perimeters = append(n.Perimeters, out)
	}
	if err != nil && len(items) == 0 {
		audit.Alert(t.Audit, "perimeters.close.failed", "enclave", e.Name, "reason", clip(err.Error(), 200))
	}
	if out, err := t.pfctl(ctx, e.Name, "-v", "-s", "rules"); err == nil {
		_, refused, _ := counters(out)
		i := slices.IndexFunc(n.Perimeters, func(o enclavestate.Perimeter) bool { return o.Enclave == e.ID && o.ID == 0 })
		n.Perimeters[i].Refused = refused
	}
}

func digest(parts ...string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(parts, "\n"))))
}

// applyPerimeter pose les routes et les règles d'un Perimeter admis si elles diffèrent de ce
// qui est en place, et relève ses compteurs. En échec, il est fermé.
func (t *Tool) applyPerimeter(ctx context.Context, e *enclave, site *netclass.Site, p *netclass.Perimeter, text, sum string, have map[netclass.PerimeterRoute]bool) (refused, conns uint64, err error) {
	id := strconv.Itoa(int(p.ID))
	anchor := netclass.PerimetersAnchor(e.ID) + "/" + id
	defer func() {
		if err != nil {
			err = errors.Join(err, t.closePerimeter(ctx, e, id))
		}
	}()
	for _, r := range site.Routes(p) {
		if have[r] {
			continue
		}
		if err := t.run(ctx, routeIn(e.Name, "add", "-fib", strconv.Itoa(r.FIB), family(r.To.Addr().Is6()), r.To.String(), "-iface", r.Interface)...); err != nil {
			return 0, 0, fmt.Errorf("route %s par %s : %w", r.To, r.Interface, err)
		}
	}
	// pfctl normalise : l'attendu passe par lui, sans charger.
	out, err := t.Exec(ctx, Command{Input: []byte(text), Stderr: pfDevice,
		Args: pfctlIn(e.Name, "-p", "/dev/stderr", "-o", "none", "-a", anchor, "-nvf", "-")})
	if err != nil {
		return 0, 0, err
	}
	want := strings.FieldsFunc(string(out), func(c rune) bool { return c == '\n' })
	for loaded := false; ; loaded = true {
		if out, err = t.pfctl(ctx, e.Name, "-a", anchor, "-v", "-s", "rules"); err != nil {
			return 0, 0, err
		}
		got, refused, conns := counters(out)
		drift := diffLines(want, got)
		if drift == "" && len(want) > 0 {
			t.changed(notedPerimeter+id, sum)
			if loaded {
				t.Audit.Event("perimeter.applied", "enclave", e.Name, "perimeter", p.Name, "version", strconv.Itoa(p.Version), "rules", strconv.Itoa(len(got)))
			}
			return refused, conns, nil
		}
		if loaded || len(want) == 0 {
			return 0, 0, errors.New("règles relues différentes : " + drift)
		}
		if t.note(notedPerimeter+id) == sum {
			audit.Alert(t.Audit, "perimeter.drift", "enclave", e.Name, "perimeter", p.Name, "drift", drift)
		}
		if err := t.closePerimeter(ctx, e, id); err != nil {
			return 0, 0, err
		}
		if _, err := t.Exec(ctx, Command{Input: []byte(text), Stdout: pfDevice,
			Args: pfctlIn(e.Name, "-q", "-p", "/dev/stdout", "-o", "none", "-a", anchor, "-f", "-")}); err != nil {
			return 0, 0, err
		}
	}
}

var ruleCounters = regexp.MustCompile(`^\s+\[ Evaluations: [0-9]+ +Packets: ([0-9]+) +Bytes: [0-9]+ +States: ([0-9]+) +\]$`)

// counters lit « pfctl -v -s rules » : les règles, les paquets refusés au titre des Perimeters
// et les connexions en cours, comptées à leur entrée.
func counters(out []byte) (rules []string, refused, conns uint64) {
	for l := range strings.Lines(string(out)) {
		l = strings.TrimRight(l, "\n")
		if l != "" && l[0] != ' ' {
			rules = append(rules, l)
			continue
		}
		m := ruleCounters.FindStringSubmatch(l)
		if m == nil || len(rules) == 0 {
			continue
		}
		last := rules[len(rules)-1]
		packets, _ := strconv.ParseUint(m[1], 10, 64)
		states, _ := strconv.ParseUint(m[2], 10, 64)
		switch {
		case strings.HasPrefix(last, "block ") && strings.Contains(last, `label "perimeter:`):
			refused += packets
		case strings.HasPrefix(last, "pass in "):
			conns += states
		}
	}
	return rules, refused, conns
}

// closePerimeters ferme les Perimeters en place, sauf ceux que keep garde (nil : aucun).
func (t *Tool) closePerimeters(ctx context.Context, e *enclave, keep func(id string) bool) error {
	parent := netclass.PerimetersAnchor(e.ID)
	out, err := t.pfctl(ctx, e.Name, "-a", parent, "-s", "Anchors")
	if err != nil {
		return err
	}
	var errs []error
	for _, a := range strings.Fields(string(out)) {
		id, ok := strings.CutPrefix(a, parent+"/")
		if n, err := strconv.ParseUint(id, 10, 16); !ok || err != nil || strconv.FormatUint(n, 10) != id {
			errs = append(errs, fmt.Errorf("ancre inattendue : %s", clip(a, 80)))
			continue
		}
		if keep == nil || !keep(id) {
			errs = append(errs, t.closePerimeter(ctx, e, id))
		}
	}
	return errors.Join(errs...)
}

// closePerimeter retire les règles d'un Perimeter, puis coupe ses connexions.
func (t *Tool) closePerimeter(ctx context.Context, e *enclave, id string) error {
	if _, err := t.pfctl(ctx, e.Name, "-a", netclass.PerimetersAnchor(e.ID)+"/"+id, "-F", "rules"); err != nil {
		return err
	}
	if _, err := t.pfctl(ctx, e.Name, "-k", "label", "-k", "perimeter:"+id); err != nil {
		return err
	}
	if t.note(notedPerimeter+id) != "" {
		t.changed(notedPerimeter+id, "")
		t.Audit.Event("perimeter.closed", "enclave", e.Name, "id", id)
	}
	return nil
}

func (t *Tool) forgetPerimeters() {
	for _, k := range []string{notedPerimeter, notedRefusal} {
		old, _ := filepath.Glob(t.notePath(k + "*"))
		for _, f := range old {
			_ = os.Remove(f)
		}
	}
}

// trimRoutes retire des tables des interfaces toute route vers une interface qui n'est pas
// voulue, et rend celles qui sont déjà en place. Les autres routes de ces tables sont
// connectées, ou ont une passerelle : elles ne sont pas aux Perimeters.
func (t *Tool) trimRoutes(ctx context.Context, e *enclave, want []netclass.PerimeterRoute) (map[netclass.PerimeterRoute]bool, error) {
	have := map[netclass.PerimeterRoute]bool{}
	for fib := 1; fib <= len(e.Ports); fib++ {
		out, err := t.Exec(ctx, Command{Args: []string{"/usr/bin/netstat", "-j", e.Name, "-rnW", "-F", strconv.Itoa(fib), "--libxo", "json"}})
		if err != nil {
			return nil, err
		}
		list, err := interfaceRoutes(out, fib)
		if err != nil {
			return nil, err
		}
		for _, r := range list {
			if slices.Contains(want, r) {
				have[r] = true
			} else if err := t.run(ctx, routeIn(e.Name, "delete", "-fib", strconv.Itoa(fib), family(r.To.Addr().Is6()), r.To.String())...); err != nil {
				return nil, err
			}
		}
	}
	return have, nil
}

// interfaceRoutes lit dans la sortie de netstat les routes statiques sans passerelle.
func interfaceRoutes(out []byte, fib int) ([]netclass.PerimeterRoute, error) {
	var doc struct {
		Statistics struct {
			Info struct {
				Table struct {
					Family []struct {
						Entry []struct {
							Destination string `json:"destination"`
							Flags       string `json:"flags"`
							Interface   string `json:"interface-name"`
						} `json:"rt-entry"`
					} `json:"rt-family"`
				} `json:"route-table"`
			} `json:"route-information"`
		} `json:"statistics"`
	}
	if len(out) > maxOutput || json.Unmarshal(out, &doc) != nil {
		return nil, errors.New("netstat : table de routage illisible")
	}
	var list []netclass.PerimeterRoute
	for _, f := range doc.Statistics.Info.Table.Family {
		for _, r := range f.Entry {
			if !strings.Contains(r.Flags, "S") || strings.Contains(r.Flags, "G") || strings.HasPrefix(r.Interface, "lo") {
				continue
			}
			to, err := netip.ParsePrefix(r.Destination)
			if err != nil {
				a, aerr := netip.ParseAddr(r.Destination)
				if aerr != nil {
					return nil, errors.New("netstat : destination illisible : " + clip(r.Destination, 60))
				}
				to = netip.PrefixFrom(a, a.BitLen())
			}
			list = append(list, netclass.PerimeterRoute{FIB: fib, To: to, Interface: r.Interface})
		}
	}
	return list, nil
}
