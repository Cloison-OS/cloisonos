// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/mgmtnet"
)

// adminPort : port de l'administration (relais L4 de l'API).
const adminPort = 443

// pfRules rend le jeu pf minimal d'une Enclave : tout refusé par défaut, puis les
// seuls flux nécessaires. La politique complète vient avec J3.
func (p *plan) pfRules(e *enclave) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("# Écrit par cloison-enclave pour l'Enclave %s : ne pas modifier.", e.Name)
	w("set block-policy drop")
	w("set state-policy if-bound")
	w("set skip on lo0")
	if e.Name == enclavestate.Edge {
		// Traduction : les adresses du lien ne sortent jamais.
		for _, pt := range e.Ports {
			if pt.v4() {
				w("nat on %s inet from %s to any -> (%s)", pt.Name, linkMgmt4.Addr(), pt.Name)
			}
			if pt.v6() {
				w("nat on %s inet6 from %s to any -> (%s)", pt.Name, linkMgmt6.Addr(), pt.Name)
			}
		}
	}
	w("block drop all")
	for _, pt := range e.Ports {
		if pt.DHCP4 {
			w("pass out quick on %s inet proto udp from any port 68 to any port 67", pt.Name)
			w("pass in quick on %s inet proto udp from any port 67 to any port 68", pt.Name)
		}
		if pt.v6() {
			neighbor(w, pt.Name)
		}
	}
	if e.Name == enclavestate.Mgmt {
		p.pfMgmt(w, e)
	} else {
		p.pfEdge(w, e)
	}
	return b.String()
}

// neighbor : découverte des voisins, sans laquelle IPv6 ne joint personne.
func neighbor(w func(string, ...any), name string) {
	w("pass quick on %s inet6 proto ipv6-icmp icmp6-type { neighbrsol, neighbradv } no state", name)
}

func (p *plan) pfMgmt(w func(string, ...any), e *enclave) {
	var src4, src6 []netip.Prefix
	for _, m := range mgmtnet.Prefixes() {
		if m.Addr().Is4() {
			src4 = append(src4, m)
		} else {
			src6 = append(src6, m)
		}
	}
	for _, pt := range e.Ports {
		if pt.v4() {
			w("pass in on %s inet proto tcp from %s to (%s) port %d flags S/SA", pt.Name, set(src4), pt.Name, adminPort)
		}
		if pt.v6() {
			w("pass in on %s inet6 proto tcp from %s to (%s) port %d flags S/SA", pt.Name, set(src6), pt.Name, adminPort)
		}
	}
	// Flux de la plateforme : par le lien, ou, si edge n'a aucune interface, par
	// celles de mgmt ; mêmes destinations, mêmes ports, même utilisateur.
	out := func(name, from string, v6 bool) {
		for _, s := range services {
			for _, l := range s.lines(v6) {
				w("pass out on %s %s user %d", name, fmt.Sprintf(l, from), s.uid)
			}
		}
	}
	if !p.single() {
		if p.viaLink(true) {
			neighbor(w, linkMgmt)
		}
		for _, v6 := range []bool{false, true} {
			if p.viaLink(v6) {
				from := linkMgmt4.Addr()
				if v6 {
					from = linkMgmt6.Addr()
				}
				out(linkMgmt, from.String(), v6)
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

// pfEdge : du lien vers l'extérieur, pour les seuls flux de la plateforme. Rien
// n'ouvre un flux de edge vers mgmt : les réponses passent par l'état des connexions.
func (p *plan) pfEdge(w func(string, ...any), e *enclave) {
	if p.single() {
		return
	}
	if p.viaLink(true) {
		neighbor(w, linkEdge)
	}
	for _, v6 := range []bool{false, true} {
		if !p.viaLink(v6) {
			continue
		}
		from := linkMgmt4.Addr()
		if v6 {
			from = linkMgmt6.Addr()
		}
		for _, s := range services {
			for _, l := range s.lines(v6) {
				w("pass in on %s %s", linkEdge, fmt.Sprintf(l, from))
				for _, pt := range e.Ports {
					if (v6 && pt.v6()) || (!v6 && pt.v4()) {
						w("pass out on %s %s", pt.Name, fmt.Sprintf(l, "("+pt.Name+")"))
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
