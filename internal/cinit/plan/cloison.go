// SPDX-License-Identifier: BSD-2-Clause

package plan

import (
	"strconv"

	"go.yaml.in/yaml/v3"

	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
)

// Clés dont le nom annonce un secret : jamais dans cloud-init (ADR-0014).
var secretKeys = map[string]bool{
	"psk": true, "secret": true, "secrets": true, "password": true, "passphrase": true,
	"key": true, "private_key": true, "privateKey": true, "token": true,
}

// parseCloison lit le namespace cloison: (schéma v0). La validation est stricte :
// une clé inconnue, un nom mal formé ou un sélecteur invalide refusent toute la
// déclaration (« refuser à la déclaration », ADR-0025 § 3).
//
//	cloison:
//	  enclaves:
//	    edge:
//	      interfaces:
//	        - byOrder: 0
//	      tunnels:
//	        - name: ipsec-lyon
//	          profile: fortinet-fortigate-route@7.4
//
// enclaves s'écrit aussi comme une liste d'entrées portant « name » (ADR-0014).
func parseCloison(n *yaml.Node, p *Plan, ev *events) {
	d, err := readCloison(n)
	if err == nil {
		if verr := d.Validate(); verr != nil {
			err = asError(verr)
		}
	}
	if err != nil {
		p.Cloison = nil
		p.CloisonRefused = err.Code
		ev.alert("cloison.refused", "reason", err.Code, "line", strconv.Itoa(err.Line))
		return
	}
	p.Cloison = d
	ev.info("cloison.validated", "enclaves", strconv.Itoa(len(d.Enclaves)),
		"interfaces", strconv.Itoa(len(d.Requests())), "tunnels", strconv.Itoa(d.TunnelCount()))
}

func readCloison(n *yaml.Node) (*Declaration, *Error) {
	d := &Declaration{Enclaves: []Enclave{}}
	if isNull(n) {
		return d, nil
	}
	kv, err := pairs(n)
	if err != nil {
		return nil, err
	}
	for _, e := range kv {
		switch e.key {
		case "enclaves":
			if isNull(e.val) {
				continue
			}
			switch e.val.Kind {
			case yaml.MappingNode:
				encl, _ := pairs(e.val)
				for _, en := range encl {
					enclave, err := readEnclave(en.key, en.val, false)
					if err != nil {
						return nil, err
					}
					d.Enclaves = append(d.Enclaves, *enclave)
				}
			case yaml.SequenceNode:
				for _, it := range e.val.Content {
					enclave, err := readEnclave("", it, true)
					if err != nil {
						return nil, err
					}
					d.Enclaves = append(d.Enclaves, *enclave)
				}
			default:
				return nil, fail("enclaves_invalid", e.val)
			}
			if len(d.Enclaves) > MaxEnclaves {
				return nil, fail("too_many_enclaves", e.val)
			}
		default:
			return nil, unknownKey(e)
		}
	}
	return d, nil
}

func unknownKey(e pair) *Error {
	if secretKeys[e.key] {
		return fail("secret_refused", e.knode)
	}
	return fail("unknown_key", e.knode)
}

func readEnclave(name string, n *yaml.Node, named bool) (*Enclave, *Error) {
	enc := &Enclave{Name: name}
	if isNull(n) {
		if named {
			return nil, fail("enclave_invalid", n)
		}
		return enc, nil
	}
	kv, err := pairs(n)
	if err != nil {
		return nil, err
	}
	for _, e := range kv {
		switch {
		case e.key == "name" && named:
			s, ok := str(e.val)
			if !ok {
				return nil, fail("enclave_name_invalid", e.val)
			}
			enc.Name = s
		case e.key == "interfaces":
			list, err := items(e.val)
			if err != nil {
				return nil, fail("interfaces_invalid", e.val)
			}
			if len(list) > MaxInterfaces {
				return nil, fail("enclave_too_large", e.val)
			}
			for _, it := range list {
				sel, err := readSelector(it)
				if err != nil {
					return nil, err
				}
				enc.Interfaces = append(enc.Interfaces, sel)
			}
		case e.key == "tunnels":
			list, err := items(e.val)
			if err != nil {
				return nil, fail("tunnels_invalid", e.val)
			}
			if len(list) > MaxTunnels {
				return nil, fail("enclave_too_large", e.val)
			}
			for _, it := range list {
				t, err := readTunnel(it)
				if err != nil {
					return nil, err
				}
				enc.Tunnels = append(enc.Tunnels, t)
			}
		default:
			return nil, unknownKey(e)
		}
	}
	if enc.Name == "" {
		return nil, fail("enclave_name_invalid", n)
	}
	return enc, nil
}

func readSelector(n *yaml.Node) (ifsel.Selector, *Error) {
	var s ifsel.Selector
	kv, err := pairs(n)
	if err != nil || len(kv) != 1 {
		return s, fail("selector_invalid", n)
	}
	e := kv[0]
	switch e.key {
	case ifsel.ByOrder:
		v, ok := integer(e.val)
		if !ok || v > ifsel.MaxOrder {
			return s, fail("selector_order_invalid", e.val)
		}
		s = ifsel.Selector{Kind: ifsel.ByOrder, Order: int(v)}
	case ifsel.ByName:
		v, _ := str(e.val)
		s = ifsel.Selector{Kind: ifsel.ByName, Name: v}
	case ifsel.ByMAC:
		v, _ := str(e.val)
		m, ok := ifsel.NormalizeMAC(v)
		if !ok {
			return s, fail("selector_mac_invalid", e.val)
		}
		s = ifsel.Selector{Kind: ifsel.ByMAC, MAC: m}
	case ifsel.ByAddress:
		v, _ := str(e.val)
		s = ifsel.Selector{Kind: ifsel.ByAddress, Address: v}
	default:
		return s, fail("selector_kind_invalid", e.knode)
	}
	if verr := s.Validate(); verr != nil {
		return s, fail(verr.Error(), e.val)
	}
	return s, nil
}

func readTunnel(n *yaml.Node) (Tunnel, *Error) {
	var t Tunnel
	kv, err := pairs(n)
	if err != nil || n == nil {
		return t, fail("tunnel_invalid", n)
	}
	for _, e := range kv {
		switch e.key {
		case "name":
			t.Name, _ = str(e.val)
		case "profile":
			t.Profile, _ = str(e.val)
		default:
			return t, unknownKey(e)
		}
	}
	if !tunnelRe.MatchString(t.Name) {
		return t, fail("tunnel_name_invalid", n)
	}
	if !profileRe.MatchString(t.Profile) {
		return t, fail("tunnel_profile_invalid", n)
	}
	return t, nil
}
