// SPDX-License-Identifier: BSD-2-Clause

package pki

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// canonicalNames valide et normalise les noms de l'appliance : noms DNS en
// minuscules, adresses IP, plages CIDR. Triés, sans doublon.
func canonicalNames(names []string) ([]string, error) {
	var out []string
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if p, err := netip.ParsePrefix(n); err == nil {
			out = append(out, p.Masked().String())
			continue
		}
		if ip, err := netip.ParseAddr(n); err == nil {
			if ip.Zone() != "" {
				return nil, fmt.Errorf("pki : adresse à zone refusée : %q", n)
			}
			out = append(out, ip.Unmap().String())
			continue
		}
		d, err := dnsName(n)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// dnsName valide un nom DNS (sans joker ni point final), en minuscules.
func dnsName(n string) (string, error) {
	n = strings.ToLower(strings.TrimSuffix(n, "."))
	if len(n) == 0 || len(n) > 253 {
		return "", fmt.Errorf("pki : nom DNS invalide : %q", n)
	}
	for _, l := range strings.Split(n, ".") {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", fmt.Errorf("pki : nom DNS invalide : %q", n)
		}
		for _, r := range l {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return "", fmt.Errorf("pki : nom DNS invalide : %q", n)
			}
		}
	}
	return n, nil
}

// constraintsOf sépare des noms canoniques en domaines DNS et plages d'adresses.
func constraintsOf(names []string) (dns []string, nets []*net.IPNet) {
	for _, n := range names {
		if p, err := netip.ParsePrefix(n); err == nil {
			nets = append(nets, prefixNet(p))
			continue
		}
		if ip, err := netip.ParseAddr(n); err == nil {
			nets = append(nets, prefixNet(netip.PrefixFrom(ip, ip.BitLen())))
			continue
		}
		dns = append(dns, n)
	}
	return dns, nets
}

func prefixNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: net.IP(p.Addr().AsSlice()), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// leafNames sépare les noms d'un certificat serveur en noms DNS et adresses ;
// une plage n'est pas un nom de certificat.
func leafNames(names []string) (dns []string, ips []net.IP, err error) {
	canon, err := canonicalNames(names)
	if err != nil {
		return nil, nil, err
	}
	if len(canon) == 0 {
		return nil, nil, fmt.Errorf("pki : certificat serveur sans nom")
	}
	for _, n := range canon {
		if strings.Contains(n, "/") {
			return nil, nil, fmt.Errorf("pki : plage %q refusée dans un certificat", n)
		}
		if ip, err := netip.ParseAddr(n); err == nil {
			ips = append(ips, net.IP(ip.AsSlice()))
			continue
		}
		dns = append(dns, n)
	}
	return dns, ips, nil
}
