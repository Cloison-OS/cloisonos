// SPDX-License-Identifier: BSD-2-Clause

package plan

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strconv"

	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
)

// Format network_data.json d'OpenStack (ConfigDrive), réduit à ce qui est lu.
type osNetworkData struct {
	Links []struct {
		ID   string `json:"id"`
		Type string `json:"type"`
		MAC  string `json:"ethernet_mac_address"`
		MTU  *int   `json:"mtu"`
	} `json:"links"`
	Networks []struct {
		ID      string `json:"id"`
		Type    string `json:"type"`
		Link    string `json:"link"`
		Address string `json:"ip_address"`
		Netmask string `json:"netmask"`
		Gateway string `json:"gateway"`
		Routes  []struct {
			Network string `json:"network"`
			Netmask string `json:"netmask"`
			Gateway string `json:"gateway"`
		} `json:"routes"`
		DNS []json.RawMessage `json:"dns_nameservers"`
	} `json:"networks"`
	Services []json.RawMessage `json:"services"`
}

// parseNetworkData lit network_data.json. Comme pour network-config, une
// configuration invalide est refusée en entier.
func parseNetworkData(data []byte, p *Plan, ev *events) {
	nw, err := readNetworkData(data, ev)
	if err != nil {
		p.Network = nil
		p.NetworkRefused = err.Code
		ev.alert("network.refused", "reason", err.Code, "file", "network_data.json")
		return
	}
	p.Network = nw
}

func readNetworkData(data []byte, ev *events) (*Network, *Error) {
	if len(data) > MaxNetworkConfig {
		return nil, &Error{Code: "too_large"}
	}
	var nd osNetworkData
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&nd); err != nil {
		return nil, &Error{Code: "json_syntax"}
	}
	if len(nd.Links) > MaxInterfaces || len(nd.Networks) > MaxInterfaces*MaxAddresses {
		return nil, &Error{Code: "too_many_interfaces"}
	}
	nw := &Network{}
	index := make(map[string]int)
	for _, l := range nd.Links {
		switch l.Type {
		case "bond", "vlan":
			return nil, &Error{Code: "device_type_unsupported"}
		}
		mac, ok := ifsel.NormalizeMAC(l.MAC)
		if !ok {
			return nil, &Error{Code: "match_mac_invalid"}
		}
		if _, dup := index[l.ID]; dup || l.ID == "" {
			return nil, &Error{Code: "link_duplicate"}
		}
		ni := NetInterface{ID: l.ID, MAC: mac}
		if l.MTU != nil && *l.MTU != 0 {
			if *l.MTU < 576 || *l.MTU > 9216 {
				return nil, &Error{Code: "mtu_invalid"}
			}
			ni.MTU = *l.MTU
		}
		index[l.ID] = len(nw.Interfaces)
		nw.Interfaces = append(nw.Interfaces, ni)
	}
	for _, n := range nd.Networks {
		i, ok := index[n.Link]
		if !ok {
			return nil, &Error{Code: "network_without_link"}
		}
		ni := &nw.Interfaces[i]
		if len(n.DNS) > 0 {
			ev.info("network.dns.ignored", "interface", safeKey(ni.ID), "reason", "dns_over_tls_only")
		}
		switch n.Type {
		case "ipv4_dhcp":
			ni.DHCP4 = true
		case "ipv4", "ipv6":
			addr, code := normalizeAddress(n.Address, n.Netmask)
			if code != "" {
				return nil, &Error{Code: code}
			}
			if p, _ := ParseAddress(addr); p.Addr().Is4() != (n.Type == "ipv4") {
				return nil, &Error{Code: "address_family_mismatch"}
			}
			if len(ni.Addresses) >= MaxAddresses {
				return nil, &Error{Code: "too_many_addresses"}
			}
			ni.Addresses = append(ni.Addresses, addr)
			if n.Gateway != "" {
				if err := addRoute("default", n.Gateway, "", &ni.Routes, ni, nil); err != nil {
					return nil, err
				}
			}
		case "ipv6_dhcp", "ipv6_slaac", "ipv6_dhcpv6-stateful", "ipv6_dhcpv6-stateless":
			ev.info("network.key.ignored", "interface", safeKey(ni.ID), "key", "type", "reason", "unsupported")
		default:
			return nil, &Error{Code: "subnet_type_unsupported"}
		}
		for _, r := range n.Routes {
			dst := r.Network
			if a, err := netip.ParseAddr(r.Network); err == nil && a.IsUnspecified() {
				if bits, ok := maskBits(r.Netmask, a.Is4()); ok && bits == 0 {
					dst, r.Netmask = "default", ""
				}
			}
			if err := addRoute(dst, r.Gateway, r.Netmask, &ni.Routes, ni, nil); err != nil {
				return nil, err
			}
		}
	}
	if len(nd.Services) > 0 {
		ev.info("network.dns.ignored", "reason", "dns_over_tls_only", "count", strconv.Itoa(len(nd.Services)))
	}
	if verr := nw.validate(); verr != nil {
		return nil, &Error{Code: "invalid"}
	}
	return nw, nil
}
