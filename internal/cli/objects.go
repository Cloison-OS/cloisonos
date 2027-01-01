// SPDX-License-Identifier: BSD-2-Clause

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/apiclient"
	"github.com/Cloison-OS/cloisonos/internal/naming"
)

var objectUsage = map[string]string{
	"enclave": `Usage : cloison [options] enclave list
        cloison [options] enclave show <Enclave>
        cloison [options] enclave rules <Enclave>

Enclaves de l'appliance, et règles pf que la plateforme y pose, dans l'ordre
d'évaluation. Lecture seule. Une Enclave se désigne par son nom, son UUID ou son
identifiant. -json pour la réponse de l'API.
`,
	"interface": `Usage : cloison [options] interface list
        cloison [options] interface show <interface>
        cloison [options] interface set [-dry-run] <interface> <champ>=<valeur>…
        cloison [options] interface confirm <interface>

Interfaces réseau de l'appliance : adresses, et classes de sources refusées en entrée.
Une interface se désigne par son nom ou son UUID. -json pour la réponse de l'API.
Un champ non donné garde sa valeur.

Cases (true ou false) :
        block_public_networks, block_public_networks_extended,
        block_private_networks, block_private_networks_extended,
        block_bogon_networks
Adresses :
        dhcp4=true|false
        ipv4=<adresse/longueur>[,…]   remplace toutes les adresses statiques
        ipv6=<adresse/longueur>[,…]   de la famille ; vide : aucune
        gateway4=<adresse>, gateway6=<adresse>   vide : aucune

Interface d'administration : la nouvelle adresse est à l'essai cinq minutes. Se
reconnecter par elle, puis « interface confirm » ; sinon l'ancienne revient seule.
`,
	"alias": `Usage : cloison [options] alias list [-enclave <Enclave>]
        cloison [options] alias show [-enclave <Enclave>] <alias>
        cloison [options] alias set [-dry-run] <alias> <membre>…
        cloison [options] alias reset [-dry-run] <alias>

Groupes de réseaux de la plateforme. « set » remplace tous les membres : noms
d'alias ou préfixes ; « reset » revient aux valeurs d'origine. Seuls les groupes
NET_… et SYS_…, hors NET_PUBLIC, se modifient. -json pour la réponse de l'API.
`,
}

var aliasName = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,30}$`)

// parseObject lit les arguments de « enclave », « interface » et « alias » : la commande et
// la désignation, contrôlées ici avant toute connexion. Les options sont admises partout.
func (a *app) parseObject(cmd string, args []string) error {
	fs := flag.NewFlagSet("cloison "+cmd, flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	fs.Usage = func() { fmt.Fprint(a.Stderr, objectUsage[cmd]) }
	fs.BoolVar(&a.json, "json", a.json, "sortie JSON")
	if cmd != "enclave" {
		fs.BoolVar(&a.dry, "dry-run", false, "essai : rien n'est écrit")
	}
	if cmd == "alias" {
		fs.StringVar(&a.enc, "enclave", "", "Enclave d'où l'alias est vu (system par défaut)")
	}
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 1 && pos[0] == "help" {
		fs.Usage()
		return flag.ErrHelp
	}
	bad := errors.New("arguments de « " + cmd + " » : voir « cloison " + cmd + " -h »")
	if len(pos) == 0 {
		return bad
	}
	a.action, pos = pos[0], pos[1:]
	write := a.action == "set" || a.action == "reset"
	if (a.dry && !write) || (a.enc != "" && write) {
		return bad
	}
	if a.enc == "" {
		a.enc = "system"
	}
	enc, err := naming.ParseRef(a.enc, naming.MaxAnchorID)
	if err != nil {
		return err
	}
	a.enc = enc.String()
	if a.action == "list" {
		if len(pos) != 0 {
			return bad
		}
		return nil
	}
	if len(pos) == 0 || (a.action != "set" && len(pos) != 1) {
		return bad
	}
	switch cmd + " " + a.action {
	case "enclave show", "enclave rules":
		ref, err := naming.ParseRef(pos[0], naming.MaxAnchorID)
		a.object = ref.String()
		return err
	case "interface show", "interface set", "interface confirm":
		ref, err := naming.ParseRef(pos[0], naming.MaxID)
		if err != nil {
			return err
		}
		a.object = ref.String()
		if a.action == "set" {
			a.spec, err = parseSpec(pos[1:])
		}
		return err
	case "alias show", "alias set", "alias reset":
		if !aliasName.MatchString(pos[0]) {
			return errors.New("nom d'alias invalide : majuscules, chiffres et « _ » attendus")
		}
		if a.object, a.members = pos[0], pos[1:]; a.action == "set" && len(a.members) == 0 {
			return errors.New("aucun membre : « alias reset » revient aux valeurs d'origine ; pour ne plus rien refuser, décocher la case de l'interface")
		}
		return nil
	}
	return bad
}

// parseSpec lit les champs de « interface set » et rend le corps de la modification. Les
// adresses sont contrôlées par l'API.
func parseSpec(args []string) (map[string]any, error) {
	out, seen := map[string]any{}, map[string]bool{}
	in := func(family, field string, v any) {
		m, _ := out[family].(map[string]any)
		if m == nil {
			m = map[string]any{}
			out[family] = m
		}
		m[field] = v
	}
	for _, s := range args {
		name, v, ok := strings.Cut(s, "=")
		if seen[name] {
			return nil, errors.New("champ donné deux fois : " + name)
		}
		seen[name] = true
		boolean := v == "true" || v == "false"
		switch {
		case !ok:
			return nil, errors.New("champs attendus sous la forme <champ>=<valeur>")
		case slices.Contains(blockNames, name) && boolean:
			out[name] = v == "true"
		case name == "dhcp4" && boolean:
			in("ipv4", "dhcp", v == "true")
		case name == "ipv4" || name == "ipv6":
			list := []string{}
			if v != "" {
				list = strings.Split(v, ",")
			}
			in(name, "addresses", list)
		case name == "gateway4" || name == "gateway6":
			in("ipv"+name[len(name)-1:], "gateway", v)
		case name == "dhcp4" || slices.Contains(blockNames, name):
			return nil, errors.New("true ou false attendu : " + name)
		default:
			return nil, errors.New("champ inconnu : voir « cloison interface -h »")
		}
	}
	if len(out) == 0 {
		return nil, errors.New("aucun champ donné")
	}
	return out, nil
}

// errNotApplied : modification enregistrée, mais pas en vigueur ; code de sortie 1.
var errNotApplied = errors.New("configuration enregistrée, mais pas encore appliquée")

// changed rend compte d'une modification.
func (a *app) changed(app *apiclient.Application) error {
	switch {
	case a.dry:
		fmt.Fprintln(a.Stderr, "Essai : admis, rien n'est écrit.")
	case app == nil:
		fmt.Fprintln(a.Stderr, "Enregistré ; application inconnue de l'API.")
	case app.State == "applied":
		fmt.Fprintln(a.Stderr, "Enregistré et appliqué.")
	case app.State == "periodic":
		fmt.Fprintln(a.Stderr, "Enregistré ; appliqué en quelques secondes, sans couper les connexions ouvertes.")
	default:
		detail := ""
		if app.Detail != "" {
			detail = " : " + app.Detail
		}
		return fmt.Errorf("%w%s ; l'appliance réessaie d'elle-même", errNotApplied, detail)
	}
	return nil
}

var applicationState = map[string]string{"applied": "en vigueur", "pending": "en cours", "failed": "en échec, réessayée",
	"periodic": "posé par cloison-enclave, sans couper les connexions ouvertes"}

func application(app *apiclient.Application) string {
	if app == nil {
		return "-"
	}
	if app.Detail != "" {
		return label(applicationState, app.State) + " (" + clean(app.Detail) + ")"
	}
	return label(applicationState, app.State)
}

func (a *app) alias(ctx context.Context, token string) error {
	var (
		al  apiclient.Alias
		raw []byte
		err error
	)
	switch a.action {
	case "list":
		all, raw, err := a.client.Aliases(ctx, token, a.enc)
		if err != nil {
			return err
		}
		if a.json {
			return a.raw(raw)
		}
		tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "NOM\tACCÈS\tMEMBRES\tDESCRIPTION")
		for _, al := range all {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\n", clean(al.Name), access(al), len(al.Spec.Members), clean(al.Description))
		}
		return tw.Flush()
	case "show":
		al, raw, err = a.client.Alias(ctx, token, a.enc, a.object)
	case "set":
		al, raw, err = a.client.SetAlias(ctx, token, a.object, a.members, a.dry)
	case "reset":
		al, raw, err = a.client.SetAlias(ctx, token, a.object, nil, a.dry)
	}
	if err != nil {
		return err
	}
	if a.json {
		err = a.raw(raw)
	} else {
		_, err = fmt.Fprintf(a.Stdout, "Alias       : %s\nDescription : %s\nAccès       : %s\nMembres     : %s\nApplication : %s\n",
			clean(al.Name), clean(al.Description), access(al), names(al.Spec.Members), application(al.Status.Application))
	}
	if err != nil || a.action == "show" {
		return err
	}
	return a.changed(al.Status.Application)
}

func access(al apiclient.Alias) string {
	switch {
	case al.Status.Computed:
		return "calculé"
	case al.ReadOnly && !al.Status.Modified:
		return "lecture seule"
	case al.ReadOnly:
		return "lecture seule, modifié"
	case al.Status.Modified:
		return "modifié"
	}
	return "d'origine"
}

func (a *app) rules(ctx context.Context, token string) error {
	all, raw, err := a.client.Rules(ctx, token, a.object)
	if err != nil {
		return err
	}
	if a.json {
		return a.raw(raw)
	}
	if all == nil {
		return errors.New("règles inconnues de l'API : rien de publié depuis le démarrage")
	}
	return a.printRules(all)
}

func (a *app) printRules(all []apiclient.Rule) error {
	for _, r := range all {
		on := ""
		if r.Interface != "" {
			on = ", " + clean(r.Interface)
		}
		if _, err := fmt.Fprintf(a.Stdout, "%3d  [%s, %s%s] %s\n     %s\n", r.Order, clean(r.Section), clean(r.Origin), on, clean(r.Reason), clean(r.Text)); err != nil {
			return err
		}
	}
	return nil
}

// blockNames : cases, dans l'ordre d'affichage. netclass n'est pas importé : il ne compile
// pas pour Windows.
var blockNames = []string{"block_public_networks", "block_public_networks_extended", "block_private_networks",
	"block_private_networks_extended", "block_bogon_networks"}

func refused(i apiclient.Interface) string {
	if i.Spec == nil {
		return "-"
	}
	var on []string
	for _, n := range blockNames {
		if i.Spec.Blocks()[n] {
			on = append(on, n)
		}
	}
	if on == nil {
		return "aucune"
	}
	return strings.Join(on, ", ")
}

var enclaveState = map[string]string{"up": "en place", "failed": "en échec", "unknown": "inconnu"}

func (a *app) enclave(ctx context.Context, token string) error {
	if a.object == "" {
		all, raw, err := a.client.Enclaves(ctx, token)
		if err != nil {
			return err
		}
		if a.json {
			return a.raw(raw)
		}
		tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNOM\tÉTAT\tINTERFACES")
		for _, e := range all {
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", e.ID, clean(e.Name), label(enclaveState, e.Status.State), names(e.Status.Interfaces))
		}
		return tw.Flush()
	}
	if a.action == "rules" {
		return a.rules(ctx, token)
	}
	e, raw, err := a.client.Enclave(ctx, token, a.object)
	if err != nil {
		return err
	}
	if a.json {
		return a.raw(raw)
	}
	fmt.Fprintf(a.Stdout, "Enclave     : %s\nIdentifiant : %d\nUUID        : %s\nÉtat        : %s\n", clean(e.Name), e.ID, orDash(e.UUID), label(enclaveState, e.Status.State))
	if e.Status.Error != "" {
		fmt.Fprintf(a.Stdout, "Cause       : %s\n", clean(e.Status.Error))
	}
	_, err = fmt.Fprintf(a.Stdout, "Interfaces  : %s\nConstat     : %s\n", names(e.Status.Interfaces), date(e.Status.ObservedAt))
	return err
}

func (a *app) iface(ctx context.Context, token string) error {
	if a.object == "" {
		all, raw, err := a.client.Interfaces(ctx, token)
		if err != nil {
			return err
		}
		if a.json {
			return a.raw(raw)
		}
		tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "NOM\tENCLAVE\tÉTAT\tTYPE\tADRESSES")
		for _, i := range all {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", clean(i.Name), clean(i.Enclave.Name), ifState(i.Status.Up),
				ifType(i.Status.EnclaveLink), names(i.Status.Addresses))
		}
		return tw.Flush()
	}
	var (
		i   apiclient.Interface
		raw []byte
		err error
	)
	switch a.action {
	case "set":
		i, raw, err = a.client.SetInterface(ctx, token, a.object, a.spec, a.dry)
	case "confirm":
		i, raw, err = a.client.ConfirmInterface(ctx, token, a.object)
	default:
		i, raw, err = a.client.Interface(ctx, token, a.object)
	}
	if err != nil {
		return err
	}
	for _, w := range i.Status.Warnings {
		fmt.Fprintln(a.Stderr, "Avertissement :", clean(w.Detail))
	}
	if a.json {
		err = a.raw(raw)
	} else {
		err = a.printInterface(i)
	}
	switch {
	case err != nil || a.action == "show":
		return err
	case a.action == "confirm":
		fmt.Fprintln(a.Stderr, "Adressage confirmé.")
		return nil
	}
	if ad := i.Status.Addressing; ad != nil && ad.State == "pending" && !a.dry {
		fmt.Fprintln(a.Stderr, "Adressage enregistré ; appliqué en quelques secondes.")
		if i.Enclave.Name == "mgmt" {
			fmt.Fprintf(a.Stderr, "Se reconnecter ensuite à la nouvelle adresse, puis « cloison interface confirm %s » dans les cinq minutes ; "+
				"sinon l'ancienne revient seule.\n", clean(i.Name))
		}
		if app := i.Status.Application; app != nil && app.State != "pending" && app.State != "failed" {
			return nil
		}
	}
	return a.changed(i.Status.Application)
}

func (a *app) printInterface(i apiclient.Interface) error {
	_, err := fmt.Fprintf(a.Stdout, "Interface : %s\nUUID      : %s\nEnclave   : %s (%d)\nÉtat      : %s\nType      : %s\n"+
		"Sélecteur : %s\nOrigine   : %s\nMAC       : %s\nAdresses  : %s\nConstat   : %s\n",
		clean(i.Name), orDash(i.UUID), clean(i.Enclave.Name), i.Enclave.ID, ifState(i.Status.Up),
		ifType(i.Status.EnclaveLink), selector(i), origin(i.Status.Source), orDash(i.Status.MAC), names(i.Status.Addresses), date(i.Status.ObservedAt))
	if err == nil && i.Spec != nil {
		_, err = fmt.Fprintf(a.Stdout, "Refuse    : %s\nAppliqué  : %s\n", refused(i), application(i.Status.Application))
	}
	if err == nil && i.Spec != nil && i.Spec.IPv4 != nil && i.Spec.IPv6 != nil {
		_, err = fmt.Fprintf(a.Stdout, "IPv4      : %s\nIPv6      : %s\nAdressage : %s\n", family(i.Spec.IPv4), family(i.Spec.IPv6), addressing(i))
	}
	if err == nil && i.Status.FIB != nil {
		table := "celle de l'Enclave"
		if *i.Status.FIB != 0 {
			table = strconv.Itoa(*i.Status.FIB) + ", propre à l'interface"
		}
		_, err = fmt.Fprintf(a.Stdout, "Table     : %s\n", table)
		if err == nil && len(i.Status.Perimeters) > 0 {
			_, err = fmt.Fprintf(a.Stdout, "Perimeters: %s\n", names(i.Status.Perimeters))
		}
	}
	return err
}

// family rend un adressage : DHCP, adresses statiques, passerelle.
func family(f *apiclient.Addressing) string {
	list := slices.Clone(f.Addresses)
	if f.DHCP {
		list = append([]string{"DHCP"}, list...)
	}
	if len(list) == 0 {
		return "aucune"
	}
	out := clean(strings.Join(list, ", "))
	if f.Gateway != "" {
		out += ", passerelle " + clean(f.Gateway)
	}
	return out
}

func addressing(i apiclient.Interface) string {
	ad := i.Status.Addressing
	switch {
	case ad == nil:
		return "-"
	case ad.State == "pending":
		return "enregistré, appliqué en quelques secondes"
	case ad.State == "applied":
		return "en vigueur"
	case ad.State == "unconfirmed":
		return "à l'essai jusqu'à " + date(ad.Deadline) + " ; à confirmer par la nouvelle adresse"
	case ad.State == "reverted":
		return "dernier changement annulé (" + clean(ad.Detail) + ")"
	}
	return clean(ad.State)
}

// selector rend le sélecteur appliqué comme il s'écrit dans le namespace cloison:.
func selector(i apiclient.Interface) string {
	s := i.Status.Selector
	switch {
	case s == nil:
		return "-"
	case s.ByOrder != nil:
		return fmt.Sprintf("byOrder: %d", *s.ByOrder)
	case s.ByName != "":
		return "byName: " + clean(s.ByName)
	case s.ByMAC != "":
		return "byMAC: " + clean(s.ByMAC)
	case s.ByAddress != "":
		return "byAddress: " + clean(s.ByAddress)
	}
	return "-"
}

func origin(s string) string {
	switch s {
	case "default":
		return "attribution par défaut"
	case "declared":
		return "déclarée"
	}
	return orDash(s)
}

func ifState(up bool) string {
	if up {
		return "active"
	}
	return "inactive"
}

func ifType(link bool) string {
	if link {
		return "lien entre Enclaves"
	}
	return "rattachée"
}

func names(v []string) string { return orDash(strings.Join(v, ", ")) }

func date(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}
