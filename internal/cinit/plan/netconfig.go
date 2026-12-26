// SPDX-License-Identifier: BSD-2-Clause

package plan

import (
	"net/netip"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
)

// parseNetworkConfig lit network-config (NoCloud), versions 1 et 2. Une
// configuration fournie mais invalide est refusée en entier : aucune interface
// n'est alors configurée, plutôt qu'une configuration partielle ou un repli sur DHCP.
// Les serveurs DNS sont ignorés et journalisés : la plateforme ne résout qu'en
// DNS over TLS vers ses propres résolveurs (ADR-0031).
func parseNetworkConfig(data []byte, p *Plan, ev *events) {
	nw, err := readNetworkConfig(data, ev)
	if err != nil {
		p.Network = nil
		p.NetworkRefused = err.Code
		ev.alert("network.refused", "reason", err.Code, "line", strconv.Itoa(err.Line))
		return
	}
	p.Network = nw
}

func readNetworkConfig(data []byte, ev *events) (*Network, *Error) {
	if len(data) > MaxNetworkConfig {
		return nil, &Error{Code: "too_large"}
	}
	root, perr := parseYAML(data)
	if perr != nil {
		return nil, asError(perr)
	}
	kv, err := pairs(root)
	if err != nil {
		return nil, err
	}
	// La configuration peut être placée sous une clé « network ».
	if len(kv) == 1 && kv[0].key == "network" {
		if kv, err = pairs(kv[0].val); err != nil {
			return nil, err
		}
	}
	var version int64 = -1
	var config, ethernets *yaml.Node
	var others []pair
	for _, e := range kv {
		switch e.key {
		case "version":
			v, ok := integer(e.val)
			if !ok {
				return nil, fail("version_invalid", e.val)
			}
			version = v
		case "config":
			config = e.val
		case "ethernets":
			ethernets = e.val
		default:
			others = append(others, e)
		}
	}
	if s, ok := str(config); ok && s == "disabled" {
		ev.info("network.disabled")
		return &Network{Disabled: true}, nil
	}
	nw := &Network{}
	switch version {
	case 1:
		for _, e := range others {
			ev.info("network.key.ignored", "key", safeKey(e.key), "reason", "unknown")
		}
		if ethernets != nil {
			return nil, fail("v1_with_ethernets", ethernets)
		}
		if err := readV1(config, nw, ev); err != nil {
			return nil, err
		}
	case 2:
		for _, e := range others {
			switch e.key {
			case "renderer":
				ev.info("network.key.ignored", "key", e.key, "reason", "unsupported")
			case "bonds", "bridges", "vlans", "wifis", "tunnels", "vrfs", "modems", "dummy-devices", "virtual-ethernets":
				// Refus : ignorer un agrégat ou un VLAN laisserait un réseau partiel.
				return nil, fail("device_type_unsupported", e.knode)
			default:
				ev.info("network.key.ignored", "key", safeKey(e.key), "reason", "unknown")
			}
		}
		if config != nil {
			return nil, fail("v2_with_config", config)
		}
		if err := readV2(ethernets, nw, ev); err != nil {
			return nil, err
		}
	default:
		return nil, &Error{Code: "version_unsupported"}
	}
	if len(nw.Interfaces) > MaxInterfaces {
		return nil, &Error{Code: "too_many_interfaces"}
	}
	if verr := nw.validate(); verr != nil {
		return nil, &Error{Code: "invalid"}
	}
	return nw, nil
}

// readV2 lit la section ethernets d'une configuration de version 2 (netplan).
func readV2(n *yaml.Node, nw *Network, ev *events) *Error {
	if isNull(n) {
		return nil
	}
	kv, err := pairs(n)
	if err != nil {
		return err
	}
	for _, e := range kv {
		ni := NetInterface{ID: e.key}
		body, err := pairs(e.val)
		if err != nil {
			return err
		}
		matched := false
		for _, f := range body {
			switch f.key {
			case "match":
				m, err := pairs(f.val)
				if err != nil {
					return err
				}
				for _, g := range m {
					s, ok := str(g.val)
					switch g.key {
					case "name":
						if !ok || !ifsel.ValidName(s) {
							// Dont les motifs (« en* ») : une interface exacte est exigée.
							return fail("match_name_invalid", g.val)
						}
						ni.Name = s
					case "macaddress":
						mac, mok := ifsel.NormalizeMAC(s)
						if !ok || !mok {
							return fail("match_mac_invalid", g.val)
						}
						ni.MAC = mac
					default: // dont driver
						return fail("match_key_unsupported", g.knode)
					}
				}
				matched = true
			case "dhcp4":
				b, ok := boolean(f.val)
				if !ok {
					return fail("dhcp4_invalid", f.val)
				}
				ni.DHCP4 = b
			case "dhcp6", "accept-ra":
				b, ok := boolean(f.val)
				if !ok {
					return fail("boolean_invalid", f.val)
				}
				if b {
					ev.info("network.key.ignored", "interface", safeKey(ni.ID), "key", f.key, "reason", "unsupported")
				}
			case "addresses":
				list, err := items(f.val)
				if err != nil {
					return err
				}
				for _, a := range list {
					s, ok := str(a)
					if !ok {
						return fail("address_invalid", a)
					}
					addr, aerr := normalizeAddress(s, "")
					if aerr != "" {
						return fail(aerr, a)
					}
					ni.Addresses = append(ni.Addresses, addr)
				}
			case "gateway4", "gateway6":
				s, _ := str(f.val)
				g, ok := normalizeGateway(s, f.key == "gateway6")
				if !ok {
					return fail("gateway_invalid", f.val)
				}
				if f.key == "gateway4" {
					ni.Gateway4 = g
				} else {
					ni.Gateway6 = g
				}
			case "routes":
				list, err := items(f.val)
				if err != nil {
					return err
				}
				for _, r := range list {
					if err := readV2Route(r, &ni, ev); err != nil {
						return err
					}
				}
			case "nameservers":
				ev.info("network.dns.ignored", "interface", safeKey(ni.ID), "reason", "dns_over_tls_only")
			case "mtu":
				v, ok := integer(f.val)
				if !ok || v < 576 || v > 9216 {
					return fail("mtu_invalid", f.val)
				}
				ni.MTU = int(v)
			case "set-name", "wakeonlan", "optional", "critical", "dhcp-identifier", "dhcp4-overrides",
				"dhcp6-overrides", "link-local", "ipv6-privacy", "macaddress", "renderer":
				ev.info("network.key.ignored", "interface", safeKey(ni.ID), "key", f.key, "reason", "unsupported")
			default:
				ev.info("network.key.ignored", "interface", safeKey(ni.ID), "key", safeKey(f.key), "reason", "unknown")
			}
		}
		if !matched || (ni.Name == "" && ni.MAC == "") {
			// Sans match, l'identifiant est le nom de l'interface.
			if !ifsel.ValidName(e.key) {
				return fail("interface_name_invalid", e.knode)
			}
			ni.Name = e.key
		}
		if ni.MAC != "" {
			// L'adresse MAC désigne l'interface plus sûrement que son nom.
			ni.Name = ""
		}
		nw.Interfaces = append(nw.Interfaces, ni)
	}
	return nil
}

func readV2Route(n *yaml.Node, ni *NetInterface, ev *events) *Error {
	kv, err := pairs(n)
	if err != nil || n == nil {
		return fail("route_invalid", n)
	}
	var to, via string
	for _, e := range kv {
		s, _ := str(e.val)
		switch e.key {
		case "to":
			to = s
		case "via":
			via = s
		case "metric", "on-link", "table", "scope", "type", "from", "mtu":
			ev.info("network.key.ignored", "interface", safeKey(ni.ID), "key", "routes."+e.key, "reason", "unsupported")
		default:
			return fail("route_key_unknown", e.knode)
		}
	}
	return addRoute(to, via, "", &ni.Routes, ni, n)
}

// addRoute range une route : la route par défaut devient la passerelle de
// l'interface, les autres vont dans routes.
func addRoute(to, via, mask string, routes *[]Route, ni *NetInterface, n *yaml.Node) *Error {
	gw, err := netip.ParseAddr(via)
	if err != nil {
		return fail("route_via_invalid", n)
	}
	g, ok := normalizeGateway(via, gw.Is6())
	if !ok {
		return fail("route_via_invalid", n)
	}
	if to == "default" {
		if gw.Is4() {
			to = "0.0.0.0/0"
		} else {
			to = "::/0"
		}
	}
	dst, code := normalizePrefix(to, mask)
	if code != "" {
		return fail(code, n)
	}
	if dst.Addr().Is4() != gw.Is4() {
		return fail("route_family_mismatch", n)
	}
	if dst.Bits() == 0 {
		if ni == nil {
			return fail("default_route_without_interface", n)
		}
		if gw.Is4() {
			if ni.Gateway4 != "" && ni.Gateway4 != g {
				return fail("gateway_conflict", n)
			}
			ni.Gateway4 = g
		} else {
			if ni.Gateway6 != "" && ni.Gateway6 != g {
				return fail("gateway_conflict", n)
			}
			ni.Gateway6 = g
		}
		return nil
	}
	if len(*routes) >= MaxRoutes {
		return fail("too_many_routes", n)
	}
	*routes = append(*routes, Route{To: dst.String(), Via: g})
	return nil
}

// readV1 lit la liste config d'une configuration de version 1.
func readV1(n *yaml.Node, nw *Network, ev *events) *Error {
	if isNull(n) {
		return nil
	}
	list, err := items(n)
	if err != nil {
		return err
	}
	for _, it := range list {
		kv, err := pairs(it)
		if err != nil || it == nil {
			return fail("entry_invalid", it)
		}
		var typ string
		for _, e := range kv {
			if e.key == "type" {
				typ, _ = str(e.val)
			}
		}
		switch typ {
		case "physical":
			ni, err := readV1Physical(kv, it, ev)
			if err != nil {
				return err
			}
			nw.Interfaces = append(nw.Interfaces, *ni)
		case "nameserver":
			ev.info("network.dns.ignored", "reason", "dns_over_tls_only")
		case "route":
			var dst, gw, mask string
			for _, e := range kv {
				s, _ := str(e.val)
				switch e.key {
				case "type":
				case "destination", "network":
					dst = s
				case "netmask":
					mask = s
				case "gateway":
					gw = s
				case "metric":
					ev.info("network.key.ignored", "key", "route.metric", "reason", "unsupported")
				default:
					return fail("route_key_unknown", e.knode)
				}
			}
			if err := addRoute(dst, gw, mask, &nw.Routes, nil, it); err != nil {
				return err
			}
		case "loopback":
			ev.info("network.key.ignored", "key", "loopback", "reason", "unsupported")
		default: // bond, bridge, vlan, infiniband… ou type absent
			return fail("device_type_unsupported", it)
		}
	}
	return nil
}

func readV1Physical(kv []pair, n *yaml.Node, ev *events) (*NetInterface, *Error) {
	ni := &NetInterface{}
	var subnets *yaml.Node
	for _, e := range kv {
		switch e.key {
		case "type":
		case "name":
			ni.ID, _ = str(e.val)
		case "mac_address":
			s, _ := str(e.val)
			mac, ok := ifsel.NormalizeMAC(s)
			if !ok {
				return nil, fail("match_mac_invalid", e.val)
			}
			ni.MAC = mac
		case "mtu":
			if isNull(e.val) {
				continue
			}
			v, ok := integer(e.val)
			if !ok || v < 576 || v > 9216 {
				return nil, fail("mtu_invalid", e.val)
			}
			ni.MTU = int(v)
		case "subnets":
			subnets = e.val
		case "accept-ra", "wakeonlan", "params", "keep_configuration":
			ev.info("network.key.ignored", "interface", safeKey(ni.ID), "key", e.key, "reason", "unsupported")
		default:
			ev.info("network.key.ignored", "interface", safeKey(ni.ID), "key", safeKey(e.key), "reason", "unknown")
		}
	}
	if ni.MAC == "" {
		if !ifsel.ValidName(ni.ID) {
			return nil, fail("interface_name_invalid", n)
		}
		ni.Name = ni.ID
	}
	if isNull(subnets) {
		return ni, nil
	}
	list, err := items(subnets)
	if err != nil {
		return nil, err
	}
	for _, sn := range list {
		skv, err := pairs(sn)
		if err != nil || sn == nil {
			return nil, fail("subnet_invalid", sn)
		}
		var typ, address, netmask, gateway string
		var routes *yaml.Node
		for _, e := range skv {
			s, _ := str(e.val)
			switch e.key {
			case "type":
				typ = s
			case "address":
				address = s
			case "netmask":
				netmask = s
			case "gateway":
				gateway = s
			case "routes":
				routes = e.val
			case "dns_nameservers", "dns_search":
				ev.info("network.dns.ignored", "interface", safeKey(ni.ID), "reason", "dns_over_tls_only")
			case "control", "metric", "broadcast":
				ev.info("network.key.ignored", "interface", safeKey(ni.ID), "key", "subnets."+e.key, "reason", "unsupported")
			default:
				ev.info("network.key.ignored", "interface", safeKey(ni.ID), "key", safeKey(e.key), "reason", "unknown")
			}
		}
		switch typ {
		case "dhcp", "dhcp4":
			ni.DHCP4 = true
		case "static", "static6":
			addr, code := normalizeAddress(address, netmask)
			if code != "" {
				return nil, fail(code, sn)
			}
			ni.Addresses = append(ni.Addresses, addr)
			if gateway != "" {
				gw, perr := netip.ParseAddr(gateway)
				if perr != nil {
					return nil, fail("gateway_invalid", sn)
				}
				g, ok := normalizeGateway(gateway, gw.Is6())
				if !ok {
					return nil, fail("gateway_invalid", sn)
				}
				if gw.Is4() {
					if ni.Gateway4 != "" && ni.Gateway4 != g {
						return nil, fail("gateway_conflict", sn)
					}
					ni.Gateway4 = g
				} else {
					if ni.Gateway6 != "" && ni.Gateway6 != g {
						return nil, fail("gateway_conflict", sn)
					}
					ni.Gateway6 = g
				}
			}
		case "dhcp6", "ipv6_dhcpv6-stateful", "ipv6_dhcpv6-stateless", "ipv6_slaac":
			ev.info("network.key.ignored", "interface", safeKey(ni.ID), "key", "subnets.type", "reason", "unsupported")
		case "manual":
		default:
			return nil, fail("subnet_type_unsupported", sn)
		}
		if !isNull(routes) {
			rl, err := items(routes)
			if err != nil {
				return nil, err
			}
			for _, r := range rl {
				rkv, err := pairs(r)
				if err != nil || r == nil {
					return nil, fail("route_invalid", r)
				}
				var dst, gw, mask string
				for _, e := range rkv {
					s, _ := str(e.val)
					switch e.key {
					case "destination", "network":
						dst = s
					case "netmask":
						mask = s
					case "gateway":
						gw = s
					case "metric":
						ev.info("network.key.ignored", "interface", safeKey(ni.ID), "key", "routes.metric", "reason", "unsupported")
					default:
						return nil, fail("route_key_unknown", e.knode)
					}
				}
				if err := addRoute(dst, gw, mask, &ni.Routes, ni, r); err != nil {
					return nil, err
				}
			}
		}
	}
	return ni, nil
}

// normalizeAddress rend « adresse/longueur » sous forme canonique. mask, s'il est
// donné, est un masque en notation pointée ou une longueur de préfixe.
func normalizeAddress(address, mask string) (string, string) {
	var p netip.Prefix
	if strings.Contains(address, "/") {
		if mask != "" {
			return "", "address_with_two_masks"
		}
		var err error
		if p, err = netip.ParsePrefix(address); err != nil {
			return "", "address_invalid"
		}
	} else {
		a, err := netip.ParseAddr(address)
		if err != nil || a.Zone() != "" {
			return "", "address_invalid"
		}
		bits, ok := maskBits(mask, a.Is4())
		if !ok {
			return "", "netmask_invalid"
		}
		p = netip.PrefixFrom(a, bits)
	}
	if _, ok := ParseAddress(p.String()); !ok {
		return "", "address_invalid"
	}
	return p.String(), ""
}

// normalizePrefix rend un préfixe de destination sous forme canonique.
func normalizePrefix(dst, mask string) (netip.Prefix, string) {
	var p netip.Prefix
	if strings.Contains(dst, "/") {
		if mask != "" {
			return p, "route_with_two_masks"
		}
		var err error
		if p, err = netip.ParsePrefix(dst); err != nil {
			return p, "route_to_invalid"
		}
	} else {
		a, err := netip.ParseAddr(dst)
		if err != nil || a.Zone() != "" {
			return p, "route_to_invalid"
		}
		bits, ok := maskBits(mask, a.Is4())
		if !ok {
			return p, "netmask_invalid"
		}
		p = netip.PrefixFrom(a, bits)
	}
	if p.Addr().Is4In6() || p.Masked() != p {
		return p, "route_to_invalid"
	}
	return p, ""
}

// maskBits convertit un masque (« 255.255.255.0 », « ffff:ffff:: ») ou une longueur
// de préfixe (« 24 ») en nombre de bits.
func maskBits(mask string, v4 bool) (int, bool) {
	max := 128
	if v4 {
		max = 32
	}
	if mask == "" {
		return 0, false
	}
	if n, err := strconv.Atoi(mask); err == nil && !strings.ContainsAny(mask, "+- ") {
		return n, n >= 0 && n <= max
	}
	a, err := netip.ParseAddr(mask)
	if err != nil || a.Is4() != v4 || a.Zone() != "" {
		return 0, false
	}
	bits, seenZero := 0, false
	for _, b := range a.AsSlice() {
		for i := 7; i >= 0; i-- {
			if b&(1<<uint(i)) != 0 {
				if seenZero {
					return 0, false
				}
				bits++
			} else {
				seenZero = true
			}
		}
	}
	return bits, true
}

// normalizeGateway rend une passerelle sous forme canonique, dans la famille attendue.
func normalizeGateway(s string, v6 bool) (string, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Is6() != v6 {
		return "", false
	}
	g, ok := parseGateway(a.String())
	if !ok {
		return "", false
	}
	return g.String(), true
}
