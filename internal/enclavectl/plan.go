// SPDX-License-Identifier: BSD-2-Clause

// Package enclavectl crée les Enclaves par défaut (ADR-0025, révision du
// 2026-12-28) : les jails VNET mgmt et edge, leurs interfaces, le lien qui les
// relie, leurs routes, leurs réglages noyau et leur jeu pf minimal.
//
// Règle d'ensemble : tout ou rien. Au premier échec, ce qui a été créé est défait,
// les interfaces reviennent à l'hôte, désactivées et sans adresse, et l'état dit la
// cause : l'administration reste fermée. L'interface de mgmt est montée en dernier,
// une fois tous les contrôles passés.
package enclavectl

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/Cloison-OS/cloisonos/internal/cinit"
	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/mgmtnet"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
)

// Lien mgmt → edge : epair numéroté dans 192.0.0.0/29 (RFC 7335), et dans un réseau
// ULA propre au projet (identifiant global tiré au hasard, RFC 4193). Aucune des
// deux adresses n'en sort : edge les traduit.
const (
	linkPair = "epair0"
	linkMgmt = linkPair + "a"
	linkEdge = linkPair + "b"
)

var (
	linkEdge4 = netip.MustParsePrefix("192.0.0.1/29")
	linkMgmt4 = netip.MustParsePrefix("192.0.0.2/29")
	linkEdge6 = netip.MustParsePrefix("fd6b:3e91:c4d7::1/126")
	linkMgmt6 = netip.MustParsePrefix("fd6b:3e91:c4d7::2/126")
)

// Service est un flux de la plateforme autorisé en sortie de mgmt.
type service struct {
	name   string
	origin Origin
	dst    []netip.Prefix
	tcp    int
	udp    int
	uid    int // seul utilisateur admis dans mgmt
}

// Destinations par défaut : résolveurs DoT (ADR-0031, décision 3) et serveurs NTS
// (ADR-0030, décision 5). Rien d'autre ne sort de mgmt.
var services = []service{
	{name: "DNS over TLS", origin: OriginDNS, tcp: 853, uid: 59, dst: []netip.Prefix{ // unbound
		netip.MustParsePrefix("80.67.169.12/32"),
		netip.MustParsePrefix("80.67.169.40/32"),
		netip.MustParsePrefix("2001:910:800::12/128"),
		netip.MustParsePrefix("2001:910:800::40/128"),
	}},
	{name: "NTS et NTP", origin: OriginTime, tcp: 4460, udp: 123, uid: 123, dst: []netip.Prefix{ // ntpd
		netip.MustParsePrefix("45.13.156.0/29"),
		netip.MustParsePrefix("2a00:6420:ffff:ffff::/125"),
	}},
}

func (s service) family(v6 bool) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range s.dst {
		if p.Addr().Is6() == v6 {
			out = append(out, p)
		}
	}
	return out
}

// port est une interface physique d'une Enclave.
type port struct {
	Name   string
	DHCP4  bool
	Addrs  []netip.Prefix
	MTU    int
	Routes []cinit.Route
	// FIB : sa table de routage ; 0 : celle de l'Enclave. Le rang de l'interface dans son
	// Enclave, à partir de 1 : l'attribution ne change qu'à l'initialisation, donc lui non plus.
	FIB int
	// Declared : cases de l'attribution ; la configuration enregistrée l'emporte.
	Declared netclass.Blocks
}

// v4 et v6 disent si l'interface peut porter cette famille.
func (p port) v4() bool {
	return p.DHCP4 || slices.ContainsFunc(p.Addrs, func(a netip.Prefix) bool { return a.Addr().Is4() })
}

func (p port) v6() bool {
	return slices.ContainsFunc(p.Addrs, func(a netip.Prefix) bool { return a.Addr().Is6() })
}

// enclave est une Enclave à créer.
type enclave struct {
	ID    uint32
	Name  string
	Ports []port
	// Passerelles statiques ; Gateway6 porte sa zone si elle est de lien local.
	Gateway4, Gateway6 string
	// GatewayPort : interface dont le bail DHCP donne la passerelle IPv4.
	GatewayPort string
}

func (e *enclave) link() string {
	if e.Name == enclavestate.Mgmt {
		return linkMgmt
	}
	return linkEdge
}

// shared rend les interfaces qui emploient la table de routage de l'Enclave, seules à porter
// les flux de la plateforme.
func (e *enclave) shared() []port {
	return slices.DeleteFunc(slices.Clone(e.Ports), func(p port) bool { return p.FIB != 0 })
}

// names rend les interfaces attendues dans l'Enclave, lien compris.
func (e *enclave) names() []string {
	out := []string{e.link()}
	for _, p := range e.Ports {
		out = append(out, p.Name)
	}
	return out
}

// plan est ce qu'il faut créer.
type plan struct {
	Mgmt, Edge enclave
	// Notes : constats sans refus (interface d'une Enclave non prise en charge,
	// adresse MAC changée), à journaliser.
	Notes [][]string
}

// single : edge n'a pas d'interface ; DNS et NTP sortent par la passerelle de mgmt.
func (p *plan) single() bool { return len(p.Edge.Ports) == 0 }

// viaLink dit si les flux de la plateforme passent par le lien pour cette famille.
func (p *plan) viaLink(v6 bool) bool {
	if v6 {
		return slices.ContainsFunc(p.Edge.shared(), port.v6)
	}
	return slices.ContainsFunc(p.Edge.shared(), port.v4)
}

func (p *plan) enclaves() []*enclave { return []*enclave{&p.Edge, &p.Mgmt} }

func (p *plan) enclave(name string) *enclave {
	if name == enclavestate.Mgmt {
		return &p.Mgmt
	}
	return &p.Edge
}

// errNoAssignment : cloison-init n'a pas encore écrit d'attribution.
var errNoAssignment = errors.New("aucune attribution d'interfaces (cloison-init n'a pas initialisé l'appliance)")

// newPlan calcule ce qu'il faut créer, ou le refuse. present : interfaces physiques
// que l'hôte voit.
func newPlan(af *cinit.AssignmentFile, present []ifsel.Interface) (*plan, error) {
	p, err := planOf(af)
	if err != nil {
		return nil, err
	}
	for _, a := range af.Interfaces {
		if a.Enclave != enclavestate.Mgmt && a.Enclave != enclavestate.Edge {
			// Les autres Enclaves n'existent pas encore : l'interface reste à l'hôte, inactive.
			p.Notes = append(p.Notes, []string{"enclave.interface.unused", "interface", a.Name, "enclave", a.Enclave, "reason", "enclave_not_supported"})
			continue
		}
		at := slices.IndexFunc(present, func(i ifsel.Interface) bool { return i.Name == a.Name })
		if at < 0 {
			return nil, fmt.Errorf("interface %s de l'Enclave %s introuvable", a.Name, a.Enclave)
		}
		if a.MAC != "" && !strings.EqualFold(present[at].MAC, a.MAC) {
			// Désignée par son adresse MAC : une autre carte n'est pas celle qui a été choisie.
			if a.Selector.Kind == ifsel.ByMAC {
				return nil, fmt.Errorf("interface %s de l'Enclave %s : adresse MAC différente de celle déclarée", a.Name, a.Enclave)
			}
			p.Notes = append(p.Notes, []string{"enclave.interface.changed", "interface", a.Name, "enclave", a.Enclave, "mac", present[at].MAC, "assigned", a.MAC})
		}
	}
	return p, nil
}

// planOf calcule le plan d'après la seule attribution : une fois les Enclaves en place,
// l'hôte ne voit plus leurs interfaces.
func planOf(af *cinit.AssignmentFile) (*plan, error) {
	if af.Mode == cinit.ModeRefused {
		return nil, fmt.Errorf("sélection des interfaces refusée (%s)", af.Refused)
	}
	p := &plan{Mgmt: enclave{ID: 1, Name: enclavestate.Mgmt}, Edge: enclave{ID: 2, Name: enclavestate.Edge}}
	for _, a := range af.Interfaces {
		if a.Enclave != enclavestate.Mgmt && a.Enclave != enclavestate.Edge {
			continue
		}
		pt, err := newPort(af, a.Name, a.Enclave)
		if err != nil {
			return nil, err
		}
		pt.Declared = a.Blocks
		e := p.enclave(a.Enclave)
		if supported(af) && initial(af, a.Name, a.Enclave).OwnFIB(e.ID) {
			if pt.FIB = len(e.Ports) + 1; pt.FIB >= fibs {
				return nil, fmt.Errorf("Enclave %s : trop d'interfaces", e.Name)
			}
		}
		e.Ports = append(e.Ports, pt)
	}
	for _, r := range af.Enclaves {
		for _, e := range p.enclaves() {
			if r.Name != e.Name || r.DefaultRoute != cinit.RouteGateway {
				continue
			}
			if r.Gateway4 != "" {
				g, err := netip.ParseAddr(r.Gateway4)
				if err != nil || !g.Is4() {
					return nil, fmt.Errorf("Enclave %s : passerelle IPv4 invalide", e.Name)
				}
				e.Gateway4 = g.String()
			}
			if r.Gateway6 != "" {
				g, err := netip.ParseAddr(r.Gateway6)
				if err != nil || !g.Is6() || (g.Zone() != "" && !slices.Contains(e.names(), g.Zone())) {
					return nil, fmt.Errorf("Enclave %s : passerelle IPv6 invalide", e.Name)
				}
				e.Gateway6 = g.String()
			}
			if r.DHCP4 {
				e.GatewayPort = r.Interface
			}
		}
	}
	return p, nil
}

// newPort rend l'adressage d'une interface. Les adresses de mgmt sont contrôlées de
// nouveau : un autre outil a pu réécrire l'attribution.
func newPort(af *cinit.AssignmentFile, name, encl string) (port, error) {
	pt := port{Name: name}
	at := slices.IndexFunc(af.Network, func(n cinit.InterfaceNetwork) bool { return n.Name == name })
	if at < 0 {
		if af.Network != nil {
			return pt, nil // interface sans configuration réseau : en place, sans adresse
		}
		// Attribution d'une version antérieure : seul le DHCP y est inscrit.
		for _, r := range af.Enclaves {
			if r.Name == encl && r.Interface == name && r.DHCP4 {
				pt.DHCP4 = true
				return pt, nil
			}
		}
		return pt, fmt.Errorf("adressage de l'interface %s absent (attribution d'une version antérieure) : réinitialiser l'appliance", name)
	}
	n := af.Network[at]
	for _, a := range n.Addresses {
		if encl == enclavestate.Mgmt && !mgmtnet.Allowed(a.Addr()) {
			return pt, fmt.Errorf("interface %s de mgmt : adresse %s hors des plages d'administration", name, a)
		}
		if a.Overlaps(linkMgmt4.Masked()) || a.Overlaps(linkMgmt6.Masked()) {
			return pt, fmt.Errorf("interface %s : adresse %s en conflit avec le lien entre mgmt et edge", name, a)
		}
	}
	pt.DHCP4, pt.Addrs, pt.MTU, pt.Routes = n.DHCP4, n.Addresses, n.MTU, n.Routes
	return pt, nil
}

// harden : réglages réseau du noyau, propres à chaque pile VNET et jamais hérités de
// l'hôte (R12, R13 ; mêmes valeurs que le rôle hardening de l'image).
var harden = []string{
	"net.inet.ip.redirect=0",
	"net.inet.icmp.drop_redirect=1",
	"net.inet.ip.sourceroute=0",
	"net.inet.ip.accept_sourceroute=0",
	"net.inet.ip.random_id=1",
	"net.inet.icmp.bmcastecho=0",
	"net.inet.icmp.maskrepl=0",
	"net.inet.tcp.drop_synfin=1",
	"net.inet.tcp.blackhole=2",
	"net.inet.udp.blackhole=1",
	"net.inet6.ip6.redirect=0",
	"net.inet6.icmp6.rediraccept=0",
	"net.inet6.ip6.accept_rtadv=0",
}

// fibs : tables de routage d'une Enclave qui relaie, et de l'hôte. Le nombre se relève à
// chaud et ne redescend pas.
const fibs = 128

// sysctls rend les réglages d'une Enclave : seule edge relaie, et a plusieurs tables de
// routage. Une adresse n'entre que dans celle de son interface.
func (e *enclave) sysctls() []string {
	if e.Name != enclavestate.Edge {
		return append(slices.Clone(harden), "net.inet.ip.forwarding=0", "net.inet6.ip6.forwarding=0")
	}
	return append(slices.Clone(harden), "net.inet.ip.forwarding=1", "net.inet6.ip6.forwarding=1",
		"net.add_addr_allfibs=0", "net.fibs="+strconv.Itoa(fibs))
}

// route est une route à poser dans une table : destination (« default » ou préfixe) et
// passerelle.
type route struct {
	fib     int
	v6      bool
	to, via string
}

// args rend les arguments de route(8), sa table comprise.
func (r route) args(action string) []string {
	out := []string{action}
	if r.fib != 0 {
		out = append(out, "-fib", strconv.Itoa(r.fib))
	}
	out = append(out, family(r.v6), r.to)
	if action == "add" {
		out = append(out, r.via)
	}
	return out
}

// routes rend les routes d'une Enclave : sa passerelle, ses routes statiques et,
// dans mgmt, les seules destinations autorisées par le lien.
func (p *plan) routes(e *enclave) []route {
	var out []route
	if e.Name == enclavestate.Mgmt {
		for _, v6 := range []bool{false, true} {
			if !p.viaLink(v6) {
				continue
			}
			via := linkEdge4.Addr()
			if v6 {
				via = linkEdge6.Addr()
			}
			for _, s := range services {
				for _, d := range s.family(v6) {
					out = append(out, route{v6: v6, to: d.String(), via: via.String()})
				}
			}
		}
	}
	for _, pt := range e.Ports {
		for _, r := range pt.Routes {
			via := r.Via
			if via.Is6() && via.IsLinkLocalUnicast() {
				via = via.WithZone(pt.Name)
			}
			out = append(out, route{fib: pt.FIB, v6: via.Is6(), to: r.To.Masked().String(), via: via.String()})
		}
	}
	if e.Gateway4 != "" {
		out = append(out, route{to: "default", via: e.Gateway4})
	}
	if e.Gateway6 != "" {
		out = append(out, route{v6: true, to: "default", via: e.Gateway6})
	}
	return out
}
