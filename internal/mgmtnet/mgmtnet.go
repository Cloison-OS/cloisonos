// SPDX-License-Identifier: BSD-2-Clause

// Package mgmtnet fixe, à la compilation, les plages d'adresses sources admises
// sur l'interface d'administration (ADR-0025 § 2, B13 ; ADR-0032) : RFC 1918,
// espace partagé RFC 6598, ULA et lien local IPv6. Aucune option, aucun fichier
// ne les modifie : ce qui n'est pas compilé ne peut pas être autorisé.
package mgmtnet

import "net/netip"

var allowed = [...]netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// Allowed indique si a appartient à une plage d'administration. Une adresse IPv4
// transportée en IPv6 (::ffff:a.b.c.d) est jugée comme l'adresse IPv4.
func Allowed(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	for _, p := range allowed {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Prefixes renvoie une copie des plages (affichage, génération de règles pf).
func Prefixes() []netip.Prefix { return append([]netip.Prefix(nil), allowed[:]...) }
