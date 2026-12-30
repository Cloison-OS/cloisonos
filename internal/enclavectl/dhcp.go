// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
)

// dhcpInJail : fichiers de dhclient dans la jail, en lecture seule.
const dhcpInJail = inJail + "/dhcp"

// dhcpDir est leur répertoire sur l'hôte, un par Enclave, monté dans la jail.
func (t *Tool) dhcpDir(encl string) string { return filepath.Join(t.Run, "dhcp", encl) }

// writeDHCP écrit les fichiers de dhclient des interfaces en DHCP.
func (t *Tool) writeDHCP(e *enclave) error {
	dir := t.dhcpDir(e.Name)
	for _, d := range []string{filepath.Dir(dir), dir} {
		if err := t.mkdir(d, 0o755, 0); err != nil {
			return err
		}
	}
	for _, pt := range e.Ports {
		if !pt.DHCP4 {
			continue
		}
		if err := atomicfile.Write(filepath.Join(dir, "dhclient.conf."+pt.Name), []byte(dhclientConf(pt.Name)), 0o444); err != nil {
			return err
		}
		if err := atomicfile.Write(filepath.Join(dir, "dhclient-script."+pt.Name), []byte(dhclientScript(e, pt.Name)), 0o555); err != nil {
			return err
		}
	}
	return nil
}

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
		"\tscript %q;\n}\n", name, dhcpInJail+"/dhclient-script."+name)
}

// dhclientScript rend le script qu'appelle dhclient dans la jail. Il contrôle le bail,
// écarte ce que la plateforme n'accepte pas d'un serveur DHCP, puis laisse la main au
// script de la base. Un bail refusé rend 1 : aucune adresse n'est posée. Les refus sont
// notés dans refusedDir, que lit le relevé.
//
//   - mgmt : une adresse hors des plages d'administration est refusée (ADR-0025, B13) ;
//   - partout : une adresse du lien entre mgmt et edge est refusée ;
//   - routes (option 121) : seule la route par défaut est gardée, et celle qui mène à sa
//     passerelle ; les autres sont refusées ;
//   - passerelle : celle du bail ne sert que si l'interface donne la route de
//     l'Enclave, et si aucune passerelle statique n'est déclarée.
func dhclientScript(e *enclave, name string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n# Écrit par cloison-enclave : ne pas modifier.\n")
	b.WriteString("unset new_domain_name new_domain_name_servers new_domain_search new_host_name old_host_name new_static_routes old_static_routes old_classless_routes\n")
	b.WriteString("resolvconf_enable=NO\n")
	fmt.Fprintf(&b, "umask 022\nnotes=%s/refused.%s\nrefus() { echo \"$*\" >> \"$notes\"; }\n", refusedDir, name)
	b.WriteString("case \"$reason\" in BOUND|RENEW|REBIND|REBOOT|TIMEOUT) true > \"$notes\" ;; esac\n")
	b.WriteString(routesFilter)
	if e.Gateway4 != "" || (e.GatewayPort != "" && e.GatewayPort != name) {
		b.WriteString("unset new_routers old_routers new_classless_routes\n")
	}
	b.WriteString("case \"$reason\" in\nBOUND|RENEW|REBIND|REBOOT|TIMEOUT)\n\tcase \"$new_ip_address\" in\n")
	b.WriteString("\t192.0.0.[0-7]) refus \"bail $new_ip_address\"; exit 1 ;;\n")
	if e.Name == enclavestate.Mgmt {
		b.WriteString("\t" + strings.Join(mgmtPatterns(), "|") + ") ;;\n")
		b.WriteString("\t*) refus \"bail $new_ip_address\"; exit 1 ;;\n")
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
	defaut= autres=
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
			autres="$autres $d/$n,$1.$2.$3.$4"
		fi
		shift 4
	done
	for r in $autres; do
		if [ -n "$defaut" ] && [ "$r" = "$new_routers/32,0.0.0.0" ]; then
			new_classless_routes="32 $defaut 0 0 0 0 0 $defaut"
		else
			refus "route ${r%,*} par ${r#*,}"
		fi
	done
}
if [ -n "$new_classless_routes" ]; then
	set -- $new_classless_routes
	new_classless_routes= new_routers=
	routes "$@"
fi
`

// refusedDir : tmpfs de dhclient dans la jail. Le script y note ce qu'il refuse, un
// fichier par interface : dhclient jette ses sorties.
const refusedDir = "/var/run/dhclient"

// refusedLine : ligne notée par le script. Elle vient d'une jail : rien d'autre n'est gardé.
var refusedLine = regexp.MustCompile(`(?m)^(bail [0-9.]{7,15}|route [0-9.]{7,15}/[0-9]{1,2} par [0-9.]{7,15})$`)

// Bornes d'une note.
const (
	maxRefused      = 4 << 10
	maxRefusedLines = 8
)

func refusedList(note string) string {
	return strings.Join(refusedLine.FindAllString(note, maxRefusedLines), ", ")
}

// noteRefused journalise ce qu'une interface a refusé de son serveur DHCP, une fois par
// changement : le relevé revient chaque minute.
func (t *Tool) noteRefused(encl string, refused map[string]string) {
	for _, name := range slices.Sorted(maps.Keys(refused)) {
		seen := filepath.Join(filepath.Dir(t.StateFile), "dhcp-refused."+name)
		if old, err := os.ReadFile(seen); err == nil && string(old) == refused[name] {
			continue
		}
		audit.Alert(t.Audit, "enclave.dhcp.refused", "enclave", encl, "interface", name, "refused", refused[name])
		if err := atomicfile.Write(seen, []byte(refused[name]), 0o600); err != nil {
			audit.Alert(t.Audit, "enclave.dhcp.failed", "enclave", encl, "interface", name, "reason", clip(err.Error(), 200))
		}
	}
}
