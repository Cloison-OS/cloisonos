// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"fmt"
	"strings"

	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
)

// dhclientConf rend la configuration de dhclient pour une interface : adresse et
// routes seulement, jamais de résolveur ni de nom (ADR-0031 : résolveur local seul).
func dhclientConf(name string) string {
	return fmt.Sprintf("# Écrit par cloison-enclave : ne pas modifier.\n"+
		"timeout 20;\nretry 20;\n"+
		"interface %q {\n"+
		"\trequest subnet-mask, broadcast-address, classless-routes, routers;\n"+
		"\trequire subnet-mask;\n"+
		"\tscript %q;\n}\n", name, inJail+"/dhclient-script."+name)
}

// dhclientScript rend le script qu'appelle dhclient dans la jail. Il contrôle le bail,
// écarte ce que la plateforme n'accepte pas d'un serveur DHCP, puis laisse la main au
// script de la base. Un bail refusé rend 1 : dhclient n'en garde rien.
//
//   - mgmt : une adresse hors des plages d'administration est refusée (ADR-0025, B13) ;
//   - partout : une adresse du lien entre mgmt et edge est refusée ;
//   - passerelle : celle du bail ne sert que si l'interface donne la route de
//     l'Enclave, et si aucune passerelle statique n'est déclarée.
func dhclientScript(e *enclave, name string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n# Écrit par cloison-enclave : ne pas modifier.\n")
	b.WriteString("unset new_domain_name new_domain_name_servers new_domain_search new_host_name old_host_name new_static_routes old_static_routes\n")
	b.WriteString("resolvconf_enable=NO\n")
	if e.Gateway4 != "" || (e.GatewayPort != "" && e.GatewayPort != name) {
		b.WriteString("unset new_routers old_routers new_classless_routes old_classless_routes\n")
	}
	b.WriteString("case \"$reason\" in\nBOUND|RENEW|REBIND|REBOOT|TIMEOUT)\n\tcase \"$new_ip_address\" in\n")
	b.WriteString("\t192.0.0.[0-7]) echo \"bail refusé : adresse du lien entre Enclaves\"; exit 1 ;;\n")
	if e.Name == enclavestate.Mgmt {
		b.WriteString("\t" + strings.Join(mgmtPatterns(), "|") + ") ;;\n")
		b.WriteString("\t*) echo \"bail refusé : $new_ip_address hors des plages d'administration\"; exit 1 ;;\n")
	}
	b.WriteString("\tesac\n\t;;\nesac\n. /sbin/dhclient-script\n")
	return b.String()
}

// mgmtPatterns rend les motifs sh des plages IPv4 d'administration (mgmtnet) ; un
// essai vérifie leur équivalence.
func mgmtPatterns() []string {
	out := []string{"10.*", "192.168.*"}
	for i := 16; i <= 31; i++ {
		out = append(out, fmt.Sprintf("172.%d.*", i))
	}
	for i := 64; i <= 127; i++ {
		out = append(out, fmt.Sprintf("100.%d.*", i))
	}
	return out
}
