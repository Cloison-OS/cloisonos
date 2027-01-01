// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/mgmtnet"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
	"github.com/Cloison-OS/cloisonos/internal/tunnelrules"
)

// adminPort : port de l'administration (relais L4 de l'API).
const adminPort = 443

// pfTag marque ce que le filtrage IP laisse passer : seul ce qui porte la marque sort
// au niveau Ethernet.
const pfTag = "ENCLAVE"

// adminTable : sources d'administration compilées. Une table et non une liste, qui
// donnerait une règle par plage, donc autant de compteurs de débit.
const adminTable = "SYS_ADMIN"

// loopback n'est pas exemptée du filtrage : ce qui y passe a sa règle.
const loopback = "lo0"

// echoRate limite l'écho vers mgmt : demandes par seconde, par famille d'adresses et
// toutes sources confondues (ADR-0032).
const echoRate = "20/1"

// Section place une règle dans le jeu ; pfctl impose cet ordre.
type Section string

const (
	SectionEther  Section = "ether"  // filtrage Ethernet
	SectionNAT    Section = "nat"    // traduction
	SectionFilter Section = "filter" // filtrage IP
)

// sectionOrder : ordre d'écriture, et d'évaluation.
var sectionOrder = []Section{SectionEther, SectionNAT, SectionFilter}

// Origin dit quel parent a produit une règle.
type Origin string

const (
	OriginBase     Origin = "base"     // refus par défaut et second rideau Ethernet
	OriginLink     Origin = "link"     // lien entre mgmt et edge
	OriginDHCP     Origin = "dhcp"     // client DHCP de l'Enclave
	OriginNeighbor Origin = "neighbor" // découverte des voisins IPv6
	OriginAdmin    Origin = "admin"    // accès d'administration (ADR-0032)
	OriginDNS      Origin = "dns"      // DNS over TLS (ADR-0031)
	OriginTime     Origin = "time"     // NTS et NTP (ADR-0030)
	OriginClass    Origin = "class"    // classes d'adresses de l'interface (ADR-0037)
	OriginTunnels  Origin = "tunnels"  // point d'appel des tunnels (ADR-0034)
	// OriginPerimeters : point d'appel des Perimeters, et ce qu'aucun n'ouvre (ADR-0005).
	OriginPerimeters Origin = "perimeters"
)

// Rule est une règle du jeu principal : son texte, d'où elle vient et pourquoi elle est là.
type Rule struct {
	Section Section
	Text    string
	Origin  Origin
	Reason  string
	// Interface : celle que la règle concerne ; vide si elle les vaut toutes.
	Interface string
}

// Table est une table du jeu principal.
type Table struct {
	Name    string
	Const   bool
	Content netclass.Table
}

// Ruleset est le jeu pf principal d'une Enclave, règles dans l'ordre d'évaluation. Tout
// est visible : ce qui n'y est pas n'est pas dans pf.
type Ruleset struct {
	Enclave string
	Options []string
	Tables  []Table
	Rules   []Rule
}

// ClassTable rend le nom de la table d'une classe sur une interface : 30 caractères au
// plus, pf en admet 31.
func ClassTable(c netclass.Class, ifname string) string { return "IF_" + string(c) + "_" + ifname }

// Text rend le jeu tel que pfctl le lit.
func (r *Ruleset) Text() string { return r.text(true) }

func (r *Ruleset) text(contents bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Écrit par cloison-enclave pour l'Enclave %s : ne pas modifier.\n", r.Enclave)
	for _, o := range r.Options {
		b.WriteString(o + "\n")
	}
	for _, t := range r.Tables {
		kind := "persist"
		if t.Const {
			kind = "const"
		}
		fmt.Fprintf(&b, "table <%s> %s {", t.Name, kind)
		if contents {
			for _, e := range t.Content {
				b.WriteString(" " + e.String())
			}
		}
		b.WriteString(" }\n")
	}
	for _, s := range sectionOrder {
		for _, l := range r.Rules {
			if l.Section == s {
				b.WriteString(l.Text + "\n")
			}
		}
	}
	return b.String()
}

func (r *Ruleset) add(s Section, o Origin, ifname, reason, format string, a ...any) {
	r.Rules = append(r.Rules, Rule{Section: s, Origin: o, Interface: ifname, Reason: reason, Text: fmt.Sprintf(format, a...)})
}

// pass ajoute une règle indispensable : évaluée avant les classes, elle décide seule
// (quick) et marque ce qu'elle laisse passer.
func (r *Ruleset) pass(o Origin, ifname, reason, format string, a ...any) {
	r.add(SectionFilter, o, ifname, reason, "pass "+format+" tag "+pfTag, a...)
}

// ruleset rend le jeu pf d'une Enclave (ADR-0037, révision du 2026-12-29, § 2) : tout est
// refusé par défaut, puis viennent les règles indispensables, les classes d'adresses des
// interfaces et, dans edge, les tunnels. anchors : limite du nombre d'ancres.
//
// Le filtrage Ethernet vient en second rideau, juste avant la carte : ne sortent que les
// paquets marqués, l'ARP et, là où l'Enclave est en DHCP, la diffusion de dhclient, qui
// ne passe pas par la pile IP.
//
// L'optimiseur de pfctl nommerait des tables au hasard : sans lui, deux chargements du
// même texte rendent les mêmes règles. Les limites sont toutes écrites : un rechargement
// remettrait à zéro celle des ancres, c'est-à-dire sans limite.
func (p *plan) ruleset(e *enclave, pol *netclass.Policy, anchors int) *Ruleset {
	r := &Ruleset{Enclave: e.Name, Options: []string{
		"set block-policy drop",
		"set state-policy if-bound",
		"set ruleset-optimization none",
		fmt.Sprintf("set limit { states 100000, src-nodes 10000, frags 5000, table-entries 200000, anchors %d, eth-anchors 16 }", anchors),
	}}

	if e.Name == enclavestate.Edge {
		// Sans réassemblage, un fragment échapperait aux ports et à la traduction.
		r.Options = append(r.Options, "set reassemble yes")
	}

	r.add(SectionFilter, OriginBase, "", "Refus par défaut, dans les deux sens.", "block drop all")
	// 1. Règles indispensables.
	for _, pt := range e.Ports {
		if pt.DHCP4 {
			r.pass(OriginDHCP, pt.Name, "Demande et renouvellement du bail DHCP.", "out quick on %s inet proto udp from any port 68 to any port 67", pt.Name)
			r.pass(OriginDHCP, pt.Name, "Réponses du serveur DHCP.", "in quick on %s inet proto udp from any port 67 to any port 68", pt.Name)
		}
		if pt.v6() {
			r.neighbor(pt.Name)
		}
	}
	if e.Name == enclavestate.Mgmt {
		p.pfMgmt(r, e)
	} else {
		p.pfEdge(r, e)
	}
	opens := slices.ContainsFunc(r.Rules, func(l Rule) bool { return l.Interface != "" && l.Interface != loopback })
	// 2. Classes d'adresses, par source, en entrée. Une table vide ne refuse rien : la case
	// n'est pas cochée.
	for _, pt := range e.Ports {
		blocks := pol.Blocks(pt.Name, pt.Declared)
		for _, c := range netclass.Classes() {
			t := Table{Name: ClassTable(c, pt.Name)}
			if blocks.Refuses(c) {
				t.Content = pol.Aliases.Table(c)
			}
			r.Tables = append(r.Tables, t)
			r.add(SectionFilter, OriginClass, pt.Name, "Sources de "+c.Deny()+", refusées si la case de l'interface est cochée.",
				`block in log quick on %s from <%s> to any label "class:%s:%s"`, pt.Name, t.Name, pt.Name, c)
		}
	}
	// Perimeters : rien de ce qu'ils ouvrent n'atteint l'appliance elle-même.
	if e.Name == enclavestate.Edge {
		guarded := []string{"ipsec"} // groupe de toutes les interfaces de tunnel
		for _, pt := range e.Ports {
			if pt.FIB != 0 {
				guarded = append(guarded, pt.Name)
			}
		}
		for _, n := range guarded {
			r.add(SectionFilter, OriginPerimeters, n, "Adresses de l'appliance : aucun Perimeter n'y mène.",
				`block in log quick on %s from any to (self) label "perimeter:0:appliance"`, n)
		}
		r.add(SectionFilter, OriginPerimeters, "", "Règles des Perimeters, chacune dans l'ancre du sien.", "anchor %q", netclass.PerimetersAnchor(e.ID)+"/*")
	}
	// Une interface qui a sa table de routage ne porte rien d'autre : ni flux de la plateforme,
	// ni paquet d'un tunnel hors Perimeter.
	for _, pt := range e.Ports {
		if pt.FIB != 0 {
			r.add(SectionFilter, OriginBase, pt.Name, "Réseau local : rien n'y passe sans une règle qui le nomme.", "block drop quick on %s all", pt.Name)
		}
	}
	// 3. Tunnels.
	if e.Name == enclavestate.Edge {
		calls := tunnelrules.Enclave{ID: e.ID}.TunnelsAnchor() + "/*"
		const why = "Règles des tunnels, chacune dans l'ancre du sien."
		r.add(SectionFilter, OriginTunnels, "", why, "anchor %q", calls)
		// Traduction : les adresses du lien ne sortent jamais. « :0 » : la première adresse de
		// l'interface, hors lien local ; sans lui, pf alterne entre toutes. Leur ordre est tenu
		// par applyEnclave et restoreAddrs.
		const nat = "Les adresses du lien entre Enclaves ne sortent jamais : la première de l'interface les remplace."
		for _, pt := range e.shared() {
			if pt.v4() {
				r.add(SectionNAT, OriginLink, pt.Name, nat, "nat on %s inet from %s to any -> (%s:0)", pt.Name, linkMgmt4.Addr(), pt.Name)
			}
			if pt.v6() {
				r.add(SectionNAT, OriginLink, pt.Name, nat, "nat on %s inet6 from %s to any -> (%s:0)", pt.Name, linkMgmt6.Addr(), pt.Name)
			}
		}
		r.add(SectionNAT, OriginTunnels, "", why, "rdr-anchor %q", calls)
	}

	if opens {
		r.add(SectionEther, OriginBase, "", "ARP, sans lequel IPv4 ne joint personne.", "ether pass out quick proto 0x0806")
		for _, pt := range e.Ports {
			if pt.DHCP4 {
				r.add(SectionEther, OriginDHCP, pt.Name, "Diffusion de dhclient, émise hors de la pile IP.",
					"ether pass out quick on %s proto 0x0800 to ff:ff:ff:ff:ff:ff l3 from any to 255.255.255.255", pt.Name)
			}
		}
		r.add(SectionEther, OriginBase, "", "Paquets qu'une règle IP a laissés passer.", "ether pass out quick tagged %s", pfTag)
	}
	r.add(SectionEther, OriginBase, "", "Rien d'autre ne sort de la carte.", "ether block out")
	return r
}

// neighbor : découverte des voisins, sans laquelle IPv6 ne joint personne.
func (r *Ruleset) neighbor(name string) {
	r.pass(OriginNeighbor, name, "Découverte des voisins, sans laquelle IPv6 ne joint personne.",
		"quick on %s inet6 proto ipv6-icmp icmp6-type { neighbrsol, neighbradv } no state", name)
}

func (p *plan) pfMgmt(r *Ruleset, e *enclave) {
	// Seul échange par lo0, filtrée comme les autres interfaces. Un paquet y passe pf deux
	// fois, en sortie puis en entrée : une règle par sens, sans état.
	for _, l := range []string{"to 127.0.0.1 port 53", "port 53 to 127.0.0.1"} {
		r.pass(OriginDNS, loopback, "Résolveur local de la plateforme.",
			"quick on %s inet proto { tcp, udp } from 127.0.0.1 %s no state", loopback, l)
	}
	if len(e.Ports) > 0 {
		t := Table{Name: adminTable, Const: true}
		for _, m := range mgmtnet.Prefixes() {
			t.Content = append(t.Content, netclass.Entry{Prefix: m})
		}
		r.Tables = append(r.Tables, t)
	}
	for _, pt := range e.Ports {
		for _, f := range []struct {
			on               bool
			af, proto, field string
		}{{pt.v4(), "inet", "icmp", "icmp-type"}, {pt.v6(), "inet6", "ipv6-icmp", "icmp6-type"}} {
			if !f.on {
				continue
			}
			r.pass(OriginAdmin, pt.Name, "API et interface web, depuis les plages d'administration compilées.",
				"in quick on %s %s proto tcp from <%s> to (%s) port %d flags S/SA", pt.Name, f.af, adminTable, pt.Name, adminPort)
			r.pass(OriginAdmin, pt.Name, "Écho vers l'administration, limité en débit et aux mêmes plages.",
				"in quick on %s %s proto %s from <%s> to (%s) %s echoreq keep state max-pkt-rate %s",
				pt.Name, f.af, f.proto, adminTable, pt.Name, f.field, echoRate)
			// Au-delà du débit, la règle précédente cesse de correspondre.
			r.add(SectionFilter, OriginAdmin, pt.Name, "Tout autre écho est refusé, quelles que soient les règles qui suivent.",
				"block in quick on %s %s proto %s from any to any %s echoreq", pt.Name, f.af, f.proto, f.field)
		}
	}
	// Flux de la plateforme : par le lien, ou, si edge n'a aucune interface, par
	// celles de mgmt ; mêmes destinations, mêmes ports, même utilisateur.
	out := func(name, from string, v6 bool) {
		for _, s := range services {
			for _, l := range s.lines(v6) {
				r.pass(s.origin, name, s.name+" de la plateforme, vers ses seuls serveurs.", "out quick on %s %s user %d", name, fmt.Sprintf(l, from), s.uid)
			}
		}
	}
	if !p.single() {
		if p.viaLink(true) {
			r.neighbor(linkMgmt)
		}
		for _, v6 := range []bool{false, true} {
			if p.viaLink(v6) {
				out(linkMgmt, linkSource(v6), v6)
			}
		}
		return
	}
	for _, pt := range e.Ports {
		if pt.v4() {
			out(pt.Name, "("+pt.Name+")", false)
		}
		if pt.v6() {
			out(pt.Name, "("+pt.Name+")", true)
		}
	}
}

// linkSource : adresse de mgmt sur le lien.
func linkSource(v6 bool) string {
	if v6 {
		return linkMgmt6.Addr().String()
	}
	return linkMgmt4.Addr().String()
}

// pfEdge : du lien vers l'extérieur, pour les seuls flux de la plateforme. Rien
// n'ouvre un flux de edge vers mgmt : les réponses passent par l'état des connexions.
func (p *plan) pfEdge(r *Ruleset, e *enclave) {
	if p.single() {
		return
	}
	if p.viaLink(true) {
		r.neighbor(linkEdge)
	}
	for _, v6 := range []bool{false, true} {
		if !p.viaLink(v6) {
			continue
		}
		for _, s := range services {
			for _, l := range s.lines(v6) {
				r.pass(s.origin, linkEdge, s.name+" de la plateforme, reçu de mgmt.", "in quick on %s %s", linkEdge, fmt.Sprintf(l, linkSource(v6)))
				for _, pt := range e.shared() {
					if (v6 && pt.v6()) || (!v6 && pt.v4()) {
						r.pass(s.origin, pt.Name, s.name+" de la plateforme, vers ses seuls serveurs.", "out quick on %s %s", pt.Name, fmt.Sprintf(l, "("+pt.Name+")"))
					}
				}
			}
		}
	}
}

// lines rend les critères d'un service, l'adresse source restant à donner (%s).
func (s service) lines(v6 bool) []string {
	af := "inet"
	if v6 {
		af = "inet6"
	}
	var out []string
	if s.tcp != 0 {
		out = append(out, fmt.Sprintf("%s proto tcp from %%s to %s port %d", af, set(s.family(v6)), s.tcp))
	}
	if s.udp != 0 {
		out = append(out, fmt.Sprintf("%s proto udp from %%s to %s port %d", af, set(s.family(v6)), s.udp))
	}
	return out
}

func set(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return "{ " + strings.Join(s, ", ") + " }"
}
