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
//	    - name: edge
//	      interfaces:
//	        - byOrder: 0
//	          block_private_networks: true
//	      tunnels:
//	        - name: ipsec-lyon
//	          profile: fortinet-fortigate-route@7.4
//
// enclaves est une liste d'objets désignés par « name », seule forme admise
// (référentiel unique des objets, ADR-0038) : la forme indexée par le nom est
// refusée.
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
			if e.val.Kind != yaml.SequenceNode {
				return nil, fail("enclaves_not_a_list", e.val)
			}
			if len(e.val.Content) > MaxEnclaves {
				return nil, fail("too_many_enclaves", e.val)
			}
			for _, it := range e.val.Content {
				enclave, err := readEnclave(it)
				if err != nil {
					return nil, err
				}
				d.Enclaves = append(d.Enclaves, *enclave)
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

func readEnclave(n *yaml.Node) (*Enclave, *Error) {
	enc := &Enclave{}
	if isNull(n) {
		return nil, fail("enclave_invalid", n)
	}
	kv, err := pairs(n)
	if err != nil {
		return nil, fail("enclave_invalid", n)
	}
	for _, e := range kv {
		switch e.key {
		case "name":
			s, ok := str(e.val)
			if !ok {
				return nil, fail("enclave_name_invalid", e.val)
			}
			enc.Name = s
		case "interfaces":
			list, err := items(e.val)
			if err != nil {
				return nil, fail("interfaces_invalid", e.val)
			}
			if len(list) > MaxInterfaces {
				return nil, fail("enclave_too_large", e.val)
			}
			for _, it := range list {
				i, err := readInterface(it)
				if err != nil {
					return nil, err
				}
				enc.Interfaces = append(enc.Interfaces, i)
			}
		case "tunnels":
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

// readInterface lit un sélecteur, un seul, et les cases block_… de l'interface
// (ADR-0037), facultatives.
func readInterface(n *yaml.Node) (Interface, *Error) {
	var i Interface
	kv, err := pairs(n)
	if err != nil {
		return i, fail("selector_invalid", n)
	}
	var sel []pair
	for _, e := range kv {
		f := i.Blocks.Field(e.key)
		if f == nil {
			sel = append(sel, e)
			continue
		}
		v, ok := boolean(e.val)
		if !ok {
			return i, fail("block_invalid", e.val)
		}
		*f = &v
	}
	if len(sel) != 1 {
		return i, fail("selector_invalid", n)
	}
	i.Selector, err = readSelector(sel[0])
	return i, err
}

func readSelector(e pair) (ifsel.Selector, *Error) {
	var s ifsel.Selector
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
	if !validName(t.Name) {
		return t, fail("tunnel_name_invalid", n)
	}
	if !profileRe.MatchString(t.Profile) {
		return t, fail("tunnel_profile_invalid", n)
	}
	return t, nil
}
