// SPDX-License-Identifier: BSD-2-Clause

package netclass

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Règles et routes d'un Perimeter (ADR-0044).
//
//   - Une connexion entre par un tunnel et sort par une interface locale, ou l'inverse : une
//     règle la prend à l'entrée, une autre à la sortie, liée à l'interface d'entrée
//     (received-on). Les états sont liés à leur interface : un tunnel n'injecte rien dans la
//     connexion d'un autre.
//   - La traduction se fait sur l'interface locale. Le tunnel ne porte que des identités.
//   - Le routage suit la table de l'interface locale, dans les deux sens.

// perimeterState : écrit sur chaque règle, pfctl n'appliquant pas au jeu d'une ancre les
// options du jeu principal.
const perimeterState = "keep state (if-bound)"

// PerimeterRule est une règle pf d'un Perimeter.
type PerimeterRule struct {
	Interface, Text, Reason string
}

// PerimeterRoute est une route posée dans la table d'une interface locale.
type PerimeterRoute struct {
	FIB       int
	To        netip.Prefix
	Interface string
}

// PerimetersAnchor rend l'ancre parente des Perimeters d'une Enclave.
func PerimetersAnchor(enclave uint32) string {
	return fmt.Sprintf("cloison/enclaves/%d/perimeters", enclave)
}

// Label rend l'étiquette de toutes les règles qui créent un état pour ce Perimeter.
func (p *Perimeter) Label() string { return fmt.Sprintf("perimeter:%d", p.ID) }

// image rend l'adresse de a, membre de from, dans to, de même taille.
func image(a netip.Addr, from, to netip.Prefix) netip.Addr {
	x, y := a.As16(), to.Addr().As16()
	host := from.Bits()
	if a.Is4() {
		host += 96
	}
	for i := host; i < 128; i++ {
		bit := byte(1) << (7 - i%8)
		y[i/8] = y[i/8]&^bit | x[i/8]&bit
	}
	out := netip.AddrFrom16(y)
	if a.Is4() {
		out = out.Unmap()
	}
	return out
}

func family(p netip.Prefix) string {
	if p.Addr().Is4() {
		return "inet"
	}
	return "inet6"
}

// text rend une adresse seule sans sa longueur, comme pfctl.
func text(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// match rend le protocole, avant les adresses, et les ports ou le type, après elles : une
// règle chacun.
func (s Service) match(af string) (proto string, tails []string) {
	switch s.Protocol {
	case ProtoAny:
		return "", []string{""}
	case ProtoICMP:
		if af == "inet" {
			return " proto icmp", []string{" icmp-type echoreq"}
		}
		return " proto ipv6-icmp", []string{" icmp6-type echoreq"}
	}
	for _, p := range s.Ports {
		tails = append(tails, " port "+strings.ReplaceAll(p, "-", ":"))
	}
	if tails == nil {
		tails = []string{""}
	}
	return " proto " + s.Protocol, tails
}

// Rules rend les règles d'un Perimeter dont les références sont connues, dans l'ordre
// d'évaluation. Un tunnel nomade n'en donne pas : il n'a pas d'interface.
func (s *Site) Rules(p *Perimeter) []PerimeterRule {
	var out []PerimeterRule
	add := func(ifname, reason, format string, a ...any) {
		r := PerimeterRule{ifname, fmt.Sprintf(format, a...), reason}
		if !slices.ContainsFunc(out, func(o PerimeterRule) bool { return o.Text == r.Text }) {
			out = append(out, r)
		}
	}
	// L'adresse d'une exposure peut être une adresse de l'appliance, sur n'importe laquelle de
	// ses interfaces : traduite, elle y serait remise. Le jeu principal garde les autres.
	for _, e := range p.Exposures {
		for _, a := range s.Addresses {
			if local := netip.MustParsePrefix(e.Local); e.Binat != "" && local.Contains(a) {
				add("ipsec", "Identité d'une adresse de l'appliance.", `block in log quick on ipsec %s from any to %s label "%s:appliance"`,
					family(local), image(a, local, e.identity()), p.Label())
			}
		}
	}
	opens := func(from string) bool {
		return slices.ContainsFunc(p.Policies, func(a Allow) bool { return a.From == from })
	}
	type path struct {
		tun    *Tunnel
		lan    *LAN
		e      Exposure
		remote netip.Prefix
	}
	var paths []path
	for _, b := range p.Bindings {
		for _, e := range p.Exposures {
			for _, r := range b.remotes(s) {
				if t, l := s.Tunnel(b.Tunnel), s.LAN(e.Interface); t != nil && l != nil && t.Interface != "" && family(r) == family(netip.MustParsePrefix(e.Local)) {
					paths = append(paths, path{t, l, e, r})
				}
			}
		}
	}
	for _, w := range paths {
		local, id := netip.MustParsePrefix(w.e.Local), w.e.identity()
		af, mask := family(local), ""
		if !local.IsSingleIP() {
			mask = " bitmask"
		}
		nat, rdr := "", ""
		if w.e.Binat != "" {
			nat, rdr = " nat-to "+text(id)+mask+" static-port", " rdr-to "+text(local)+mask
		}
		end := fmt.Sprintf(` rtable %d label "%s" label "%s:tunnel:%d" tag ENCLAVE`, w.lan.FIB, p.Label(), p.Label(), w.tun.ID)
		// pfctl range les options dans son ordre : la traduction après la table.
		for _, a := range p.Policies {
			for _, sv := range a.Services {
				proto, tails := sv.match(af)
				for _, tail := range tails {
					if a.From == EndRemote {
						add(w.tun.Interface, "Service ouvert à la population, à l'entrée du tunnel.",
							"pass in quick on %s %s%s from %s to %s%s %s%s", w.tun.Interface, af, proto, text(w.remote), text(id), tail, perimeterState, end)
					} else {
						add(w.lan.Name, "Service ouvert vers la population, à l'entrée de l'interface locale.",
							"pass in quick on %s %s%s from %s to %s%s %s%s%s", w.lan.Name, af, proto, text(local), text(w.remote), tail, perimeterState, end, nat)
					}
				}
			}
		}
		if opens(EndRemote) {
			add(w.lan.Name, "Sortie vers l'interface locale de ce que le tunnel a admis.",
				"pass out quick on %s %s from %s to %s received-on %s %s%s%s", w.lan.Name, af, text(w.remote), text(id), w.tun.Interface, perimeterState, end, rdr)
		}
		if opens(EndExposures) {
			add(w.tun.Interface, "Sortie dans le tunnel de ce que l'interface locale a admis.",
				"pass out quick on %s %s from %s to %s received-on %s %s%s", w.tun.Interface, af, text(id), text(w.remote), w.lan.Name, perimeterState, end)
		}
	}
	for _, w := range paths {
		const why = "Tout le reste de la population est refusé, et compté."
		add(w.tun.Interface, why, `block in log quick on %s %s from %s to any label "%s:refused"`, w.tun.Interface, family(w.remote), text(w.remote), p.Label())
		add(w.lan.Name, why, `block in log quick on %s %s from any to %s label "%s:refused"`, w.lan.Name, family(w.remote), text(w.remote), p.Label())
	}
	return out
}

// Routes rend les routes d'un Perimeter : le retour vers chaque réseau distant, et les
// identités, dans la table de chaque interface citée.
func (s *Site) Routes(p *Perimeter) []PerimeterRoute {
	var out []PerimeterRoute
	add := func(r PerimeterRoute) {
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	for _, e := range p.Exposures {
		l, local := s.LAN(e.Interface), netip.MustParsePrefix(e.Local)
		if l == nil || l.FIB == 0 {
			continue
		}
		if e.Binat != "" {
			add(PerimeterRoute{l.FIB, e.identity(), l.Name})
		}
		for _, b := range p.Bindings {
			for _, r := range b.remotes(s) {
				if t := s.Tunnel(b.Tunnel); t != nil && t.Interface != "" && family(r) == family(local) {
					add(PerimeterRoute{l.FIB, r, t.Interface})
				}
			}
		}
	}
	return out
}
