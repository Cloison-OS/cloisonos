// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
)

// dhclientConf rend la configuration de dhclient pour une interface : adresse et
// routes seulement, jamais de résolveur ni de nom (ADR-0031 : résolveur local seul).
//
// dhclient applique la MTU du serveur même sans l'avoir demandée : elle est ignorée. À
// défaut de nom, il envoie celui de la jail ; un nom vide n'est pas émis.
func dhclientConf(name string) string {
	return fmt.Sprintf("# Écrit par cloison-enclave : ne pas modifier.\n"+
		"timeout 20;\nretry 20;\n"+
		"interface %q {\n"+
		"\trequest subnet-mask, broadcast-address, classless-routes, routers;\n"+
		"\trequire subnet-mask;\n"+
		"\tignore interface-mtu;\n"+
		"\tsend host-name \"\";\n"+
		"\tscript %q;\n}\n", name, inJail+"/dhclient-script."+name)
}

// dhclientScript rend le script qu'appelle dhclient dans la jail. Il contrôle le bail,
// écarte ce que la plateforme n'accepte pas d'un serveur DHCP, puis laisse la main au
// script de la base. Un bail refusé rend 1 : aucune adresse n'est posée.
//
//   - mgmt : une adresse hors des plages d'administration est refusée (ADR-0025, B13) ;
//   - partout : une adresse du lien entre mgmt et edge est refusée ;
//   - routes (option 121) : seule la route par défaut est gardée, et celle qui mène à sa
//     passerelle ; les autres sont refusées et affichées (refusedRoutes) ;
//   - passerelle : celle du bail ne sert que si l'interface donne la route de
//     l'Enclave, et si aucune passerelle statique n'est déclarée.
func dhclientScript(e *enclave, name string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n# Écrit par cloison-enclave : ne pas modifier.\n")
	b.WriteString("unset new_domain_name new_domain_name_servers new_domain_search new_host_name old_host_name new_static_routes old_static_routes old_classless_routes\n")
	b.WriteString("resolvconf_enable=NO\n")
	b.WriteString(routesFilter)
	if e.Gateway4 != "" || (e.GatewayPort != "" && e.GatewayPort != name) {
		b.WriteString("unset new_routers old_routers new_classless_routes\n")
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

// routesFilter réduit l'option 121 (RFC 3442) à la route par défaut. new_classless_routes
// est une suite d'octets : longueur du préfixe, octets utiles du préfixe, passerelle. Si
// l'option est là, new_routers est ignoré, comme le veut la RFC.
const routesFilter = `routes() {
	defaut= refus=
	while [ $# -ge 5 ]; do
		n=$1 d= i=0; shift
		[ "$n" -le 32 ] || break
		while [ $i -lt 4 ]; do
			o=0
			if [ $((i * 8)) -lt "$n" ]; then
				[ $# -gt 0 ] || break 2
				o=$1; shift
			fi
			d="$d${d:+.}$o" i=$((i + 1))
		done
		[ $# -ge 4 ] || break
		if [ "$n" -eq 0 ] && [ -z "$defaut" ] && [ "$1.$2.$3.$4" != 0.0.0.0 ]; then
			defaut="$1 $2 $3 $4" new_routers="$1.$2.$3.$4"
		else
			refus="$refus $d/$n,$1.$2.$3.$4"
		fi
		shift 4
	done
	for r in $refus; do
		if [ -n "$defaut" ] && [ "$r" = "$new_routers/32,0.0.0.0" ]; then
			new_classless_routes="32 $defaut 0 0 0 0 0 $defaut"
		else
			echo "route refusée : ${r%,*} par ${r#*,}"
		fi
	done
}
if [ -n "$new_classless_routes" ]; then
	set -- $new_classless_routes
	new_classless_routes= new_routers=
	routes "$@"
fi
`

// refusedRoute : ligne affichée par routesFilter.
var refusedRoute = regexp.MustCompile(`(?m)^route refusée : ([0-9./]{9,18}) par ([0-9.]{7,15})$`)

// refusedRoutes relève, dans la sortie de dhclient, les routes écartées du bail.
func refusedRoutes(out []byte) string {
	var l []string
	for _, m := range refusedRoute.FindAllSubmatch(out, 8) {
		l = append(l, string(m[1])+" par "+string(m[2]))
	}
	return strings.Join(l, ", ")
}
