// SPDX-License-Identifier: BSD-2-Clause

package cinit

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
	"github.com/Cloison-OS/cloisonos/internal/cinit/plan"
	"github.com/Cloison-OS/cloisonos/internal/mgmtnet"
)

// En-tête des fichiers rc.conf.d écrits par cloison-init.
const rcHeader = "# Écrit par cloison-init pour l'instance %s : ne pas modifier.\n"

// rcFiles porte le contenu des fichiers rc.conf.d du réseau de l'hôte.
type rcFiles struct {
	network string // /etc/rc.conf.d/network, lu par netif et dhclient
	routing string // /etc/rc.conf.d/routing, lu par routing
}

// hostInterface est la configuration d'une interface de l'hôte.
type hostInterface struct {
	name    string
	enclave string
	dhcp4   bool
	v4, v6  []netip.Prefix
	gw4     netip.Addr
	gw6     netip.Addr
	routes  []plan.Route
	mtu     int
}

// renderNetwork calcule la configuration réseau de l'hôte : seules les interfaces
// rattachées à une Enclave sont configurées. Sans configuration réseau (nw nil),
// chaque interface rattachée demande une adresse en DHCP IPv4. Sur l'interface
// d'administration (mgmt), une adresse hors des plages privées compilées est
// refusée (ADR-0025 § 2, B13).
//
// Chemin de compatibilité, sans Enclaves (Runner.Enclaves faux) : toutes les
// interfaces sont configurées sur l'hôte, qui n'a qu'une route par défaut par
// famille (celle de edge d'abord). Avec les Enclaves, l'hôte reste sans réseau
// (hostWithoutNetwork) et cloison-enclave applique interfaces.json.
func renderNetwork(instance string, nw *plan.Network, assigned []ifsel.Assignment, all []ifsel.Interface, j audit.Logger) rcFiles {
	hosts, global := resolveHosts(nw, assigned, all, j)
	return renderHost(instance, hosts, global, j)
}

// resolveHosts rend l'adressage de chaque interface rattachée à une Enclave, et les
// routes déclarées hors de toute interface.
func resolveHosts(nw *plan.Network, assigned []ifsel.Assignment, all []ifsel.Interface, j audit.Logger) ([]*hostInterface, []plan.Route) {
	enclaveOf := make(map[string]string)
	for _, a := range assigned {
		enclaveOf[a.Name] = a.Enclave
	}
	var hosts []*hostInterface
	var global []plan.Route
	if nw == nil {
		for _, a := range assigned {
			hosts = append(hosts, &hostInterface{name: a.Name, enclave: a.Enclave, dhcp4: true})
			j.Event("network.default", "interface", a.Name, "enclave", a.Enclave, "dhcp4", "true")
		}
	} else {
		global = nw.Routes
		seen := make(map[string]bool)
		for _, ni := range nw.Interfaces {
			name := resolveName(ni, all)
			id := auditID(ni)
			if name == "" {
				audit.Alert(j, "network.interface.refused", "id", id, "reason", "not_found")
				continue
			}
			enclave, ok := enclaveOf[name]
			if !ok {
				audit.Alert(j, "network.interface.refused", "id", id, "interface", name, "reason", "no_enclave")
				continue
			}
			if seen[name] {
				audit.Alert(j, "network.interface.refused", "id", id, "interface", name, "reason", "configured_twice")
				continue
			}
			seen[name] = true
			h := &hostInterface{name: name, enclave: enclave, dhcp4: ni.DHCP4, routes: ni.Routes, mtu: ni.MTU}
			for _, s := range ni.Addresses {
				p, ok := plan.ParseAddress(s)
				if !ok {
					continue
				}
				if enclave == ifsel.Mgmt && !mgmtnet.Allowed(p.Addr()) {
					audit.Alert(j, "network.address.refused", "interface", name, "enclave", enclave,
						"address", p.String(), "reason", "not_private_range")
					continue
				}
				if p.Addr().Is4() {
					h.v4 = append(h.v4, p)
				} else {
					h.v6 = append(h.v6, p)
				}
			}
			if ni.Gateway4 != "" {
				h.gw4, _ = netip.ParseAddr(ni.Gateway4)
			}
			if ni.Gateway6 != "" {
				h.gw6, _ = netip.ParseAddr(ni.Gateway6)
			}
			hosts = append(hosts, h)
		}
	}
	return hosts, global
}

// Contenu des fichiers rc.conf.d de l'hôte quand les Enclaves portent le réseau :
// lo0 seule, aucune configuration par défaut, ni route ni relais. Une interface
// rendue à l'hôte par une jail arrêtée n'est donc ni montée ni adressée, même quand
// devd lance netif pour elle.
const (
	hostOnlyHeader  = "# Écrit par cloison-init : le réseau est dans les Enclaves, pas sur l'hôte. Ne pas modifier.\n"
	hostOnlyNetwork = hostOnlyHeader + "network_interfaces=\"lo0\"\nifconfig_DEFAULT=\"\"\n"
	hostOnlyRouting = hostOnlyHeader + "defaultrouter=\"NO\"\nipv6_defaultrouter=\"NO\"\nstatic_routes=\"\"\nipv6_static_routes=\"\"\ngateway_enable=\"NO\"\nipv6_gateway_enable=\"NO\"\n"
)

// interfaceNetworks rend l'adressage à inscrire dans interfaces.json. Une route
// déclarée hors de toute interface va à celle dont le réseau porte sa passerelle ;
// sans cette interface, elle est ignorée, avec une alerte.
func interfaceNetworks(hosts []*hostInterface, global []plan.Route, j audit.Logger) []InterfaceNetwork {
	out := []InterfaceNetwork{}
	conv := func(r plan.Route) (Route, bool) {
		to, err := netip.ParsePrefix(r.To)
		via, verr := netip.ParseAddr(r.Via)
		return Route{To: to, Via: via}, err == nil && verr == nil
	}
	for _, h := range hosts {
		n := InterfaceNetwork{Name: h.name, DHCP4: h.dhcp4, MTU: h.mtu, Addresses: []netip.Prefix{}}
		n.Addresses = append(append(n.Addresses, h.v4...), h.v6...)
		for _, r := range h.routes {
			if c, ok := conv(r); ok {
				n.Routes = append(n.Routes, c)
			}
		}
		out = append(out, n)
	}
	for _, r := range global {
		c, ok := conv(r)
		placed := false
		for i := range out {
			for _, a := range out[i].Addresses {
				if ok && !placed && a.Masked().Contains(c.Via) {
					out[i].Routes, placed = append(out[i].Routes, c), true
				}
			}
		}
		if !placed {
			audit.Alert(j, "network.route.ignored", "to", r.To, "via", r.Via, "reason", "no_interface")
		}
	}
	return out
}

// renderHost écrit la configuration réseau de l'hôte (chemin de compatibilité).
func renderHost(instance string, hosts []*hostInterface, global []plan.Route, j audit.Logger) rcFiles {
	var net, rt strings.Builder
	fmt.Fprintf(&net, rcHeader, instance)
	fmt.Fprintf(&rt, rcHeader, instance)
	// Aucune interface n'est configurée par défaut : ce qui n'est pas rattaché à
	// une Enclave reste inactif, quel que soit rc.conf.
	net.WriteString("ifconfig_DEFAULT=\"\"\n")
	for _, h := range hosts {
		writeInterface(&net, h)
		j.Event("network.applied", "interface", h.name, "enclave", h.enclave, "dhcp4", strconv.FormatBool(h.dhcp4),
			"ipv4", strconv.Itoa(len(h.v4)), "ipv6", strconv.Itoa(len(h.v6)))
	}

	// Route par défaut de l'hôte : edge d'abord, puis mgmt, puis les autres Enclaves.
	order := append([]*hostInterface(nil), hosts...)
	rank := func(h *hostInterface) int {
		switch h.enclave {
		case ifsel.Edge:
			return 0
		case ifsel.Mgmt:
			return 1
		}
		return 2
	}
	sort.SliceStable(order, func(a, b int) bool { return rank(order[a]) < rank(order[b]) })
	var def4, def6 string
	// lease4 : une interface mieux placée est en DHCP, sa passerelle viendra du bail.
	// Une passerelle statique moins bien placée ne lui dispute pas la route de l'hôte.
	lease4 := false
	for _, h := range order {
		switch {
		case h.gw4.IsValid() && def4 == "" && !lease4:
			def4 = h.gw4.String()
			j.Event("network.gateway.applied", "interface", h.name, "family", "ipv4", "gateway", def4)
		case h.gw4.IsValid():
			audit.Alert(j, "network.gateway.ignored", "interface", h.name, "family", "ipv4", "reason", "single_default_route")
		case h.dhcp4 && def4 == "":
			lease4 = true
		}
		if h.gw6.IsValid() {
			if def6 == "" {
				def6 = scoped(h.gw6, h.name)
				j.Event("network.gateway.applied", "interface", h.name, "family", "ipv6", "gateway", def6)
			} else {
				audit.Alert(j, "network.gateway.ignored", "interface", h.name, "family", "ipv6", "reason", "single_default_route")
			}
		}
	}
	if def4 != "" {
		fmt.Fprintf(&rt, "defaultrouter=%s\n", rcQuote(def4))
	}
	if def6 != "" {
		fmt.Fprintf(&rt, "ipv6_defaultrouter=%s\n", rcQuote(def6))
	}
	var names4, names6 []string
	var lines []string
	add := func(r plan.Route, ifname string) {
		to, err := netip.ParsePrefix(r.To)
		via, verr := netip.ParseAddr(r.Via)
		if err != nil || verr != nil {
			return
		}
		if to.Addr().Is4() {
			n := "cinit" + strconv.Itoa(len(names4))
			names4 = append(names4, n)
			lines = append(lines, fmt.Sprintf("route_%s=%s\n", n, rcQuote("-net "+to.String()+" "+via.String())))
		} else {
			n := "cinit" + strconv.Itoa(len(names6))
			names6 = append(names6, n)
			lines = append(lines, fmt.Sprintf("ipv6_route_%s=%s\n", n, rcQuote(to.String()+" "+scoped(via, ifname))))
		}
	}
	for _, h := range hosts {
		for _, r := range h.routes {
			add(r, h.name)
		}
	}
	for _, r := range global {
		add(r, "")
	}
	if len(names4) > 0 {
		fmt.Fprintf(&rt, "static_routes=%s\n", rcQuote(strings.Join(names4, " ")))
	}
	if len(names6) > 0 {
		fmt.Fprintf(&rt, "ipv6_static_routes=%s\n", rcQuote(strings.Join(names6, " ")))
	}
	for _, l := range lines {
		rt.WriteString(l)
	}
	if n := len(names4) + len(names6); n > 0 {
		j.Event("network.routes.applied", "count", strconv.Itoa(n))
	}
	return rcFiles{network: net.String(), routing: rt.String()}
}

// enclaveRoutes rend la route par défaut de chaque Enclave, pour interfaces.json :
// system n'en a pas, mgmt et edge sortent par la passerelle de leur interface,
// toute autre Enclave sort par edge. names liste les Enclaves déclarées ou
// rattachées, en plus des trois Enclaves créées d'office.
func enclaveRoutes(hosts []*hostInterface, names []string) []EnclaveRoute {
	out := []EnclaveRoute{{Name: ifsel.System, DefaultRoute: RouteNone}}
	for _, name := range []string{ifsel.Mgmt, ifsel.Edge} {
		r := EnclaveRoute{Name: name, DefaultRoute: RouteNone}
		for _, h := range hosts {
			if h.enclave != name {
				continue
			}
			// La première interface qui porte une passerelle ou un bail DHCP fixe la route.
			if r.Gateway4 == "" && !r.DHCP4 && (h.gw4.IsValid() || h.dhcp4) {
				r.Interface, r.DHCP4 = h.name, h.dhcp4
				if h.gw4.IsValid() {
					r.Gateway4 = h.gw4.String()
				}
			}
			if r.Gateway6 == "" && h.gw6.IsValid() {
				r.Gateway6 = scoped(h.gw6, h.name)
				if r.Interface == "" {
					r.Interface = h.name
				}
			}
		}
		if r.Gateway4 != "" || r.Gateway6 != "" || r.DHCP4 {
			r.DefaultRoute = RouteGateway
		}
		out = append(out, r)
	}
	seen := map[string]bool{ifsel.System: true, ifsel.Mgmt: true, ifsel.Edge: true}
	for _, n := range names {
		if !seen[n] {
			seen[n] = true
			out = append(out, EnclaveRoute{Name: n, DefaultRoute: RouteEdge})
		}
	}
	return out
}

// writeInterface écrit les variables rc d'une interface. Les alias sont numérotés
// sans trou à partir de 0, comme l'exige rc.
func writeInterface(b *strings.Builder, h *hostInterface) {
	mtu := ""
	if h.mtu != 0 {
		mtu = " mtu " + strconv.Itoa(h.mtu)
	}
	v4 := h.v4
	switch {
	case h.dhcp4:
		// SYNCDHCP : le démarrage attend le bail, les services trouvent leur adresse.
		fmt.Fprintf(b, "ifconfig_%s=%s\n", h.name, rcQuote("SYNCDHCP"+mtu))
	case len(v4) > 0:
		fmt.Fprintf(b, "ifconfig_%s=%s\n", h.name, rcQuote("inet "+v4[0].String()+mtu))
		v4 = v4[1:]
	case len(h.v6) > 0 || h.mtu != 0:
		fmt.Fprintf(b, "ifconfig_%s=%s\n", h.name, rcQuote("up"+mtu))
	default:
		// Rien d'applicable (adresses toutes refusées) : l'interface reste inactive.
		return
	}
	alias := 0
	for _, p := range v4 {
		fmt.Fprintf(b, "ifconfig_%s_alias%d=%s\n", h.name, alias, rcQuote("inet "+p.String()))
		alias++
	}
	for i, p := range h.v6 {
		if i == 0 {
			fmt.Fprintf(b, "ifconfig_%s_ipv6=%s\n", h.name, rcQuote("inet6 "+p.String()))
			continue
		}
		fmt.Fprintf(b, "ifconfig_%s_alias%d=%s\n", h.name, alias, rcQuote("inet6 "+p.String()))
		alias++
	}
}

// resolveName rend le nom de l'interface réelle que désigne une entrée de la
// configuration réseau, ou "" si elle n'existe pas.
func resolveName(ni plan.NetInterface, all []ifsel.Interface) string {
	for _, i := range all {
		if (ni.MAC != "" && strings.EqualFold(i.MAC, ni.MAC)) || (ni.MAC == "" && i.Name == ni.Name) {
			return i.Name
		}
	}
	return ""
}

// auditID désigne une entrée de configuration réseau par une valeur validée.
func auditID(ni plan.NetInterface) string {
	if ni.MAC != "" {
		return ni.MAC
	}
	return ni.Name
}

// scoped ajoute la zone à une passerelle IPv6 de lien local.
func scoped(a netip.Addr, ifname string) string {
	if a.Is6() && a.IsLinkLocalUnicast() && ifname != "" {
		return a.String() + "%" + ifname
	}
	return a.String()
}

// rcQuote cite une valeur pour rc.conf. Les valeurs écrites sont toutes
// construites à partir de noms d'interface, d'adresses et de nombres validés ;
// tout autre caractère est une erreur de programmation.
func rcQuote(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == ' ', c == '.', c == ':', c == '/', c == '-', c == '_', c == '%':
		default:
			panic("cloison-init : caractère inattendu dans une valeur rc.conf")
		}
	}
	return `"` + s + `"`
}

// renderHostname rend le contenu de /etc/rc.conf.d/hostname.
func renderHostname(instance, hostname string) string {
	return fmt.Sprintf(rcHeader, instance) + "hostname=" + rcQuote(hostname) + "\n"
}
