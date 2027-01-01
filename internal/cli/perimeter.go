// SPDX-License-Identifier: BSD-2-Clause

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/Cloison-OS/cloisonos/internal/apiclient"
	"github.com/Cloison-OS/cloisonos/internal/naming"
)

const perimeterUsage = `Usage : cloison [options] perimeter list
        cloison [options] perimeter show <Perimeter>
        cloison [options] perimeter rules <Perimeter>
        cloison [options] perimeter create [-dry-run] <nom> <champ>=<valeur>…
        cloison [options] perimeter set [-dry-run] <Perimeter> <champ>=<valeur>…
        cloison [options] perimeter delete [-dry-run] <Perimeter>

Un Perimeter dit qui peut joindre quoi, par quel tunnel et par quels services ; tout
le reste est refusé. Il se désigne par son nom, son UUID ou son identifiant.
-enclave <Enclave> : la sienne (edge par défaut). -json pour la réponse de l'API.

Champs ; « set » laisse les autres inchangés et remplace tous ceux du même nom :
        tunnel=<tunnel>:<réseau distant>[,…]        répétable ; un tunnel nomade
                                                   s'écrit sans réseau
        expose=<interface>:<réseau>[=<identité>]   répétable
        allow=remote:<service>[,…]                 répétable ; services ouverts aux
        allow=exposures:<service>[,…]              réseaux distants, ou vers eux ;
                                                   vide : rien ne passe
        description=<texte>, name=<nom> (set)
Services : tcp, udp (suivis ou non de /<port> ou /<premier>-<dernier>), icmp, any.

  cloison perimeter create agences tunnel=lyon:10.1.0.0/16 \
          expose=vtnet2:172.16.50.0/24=10.184.201.0/24 allow=remote:tcp/443,icmp

Une modification qui touche le trafic coupe les connexions du Perimeter.
« delete -dry-run » dit ce que la suppression couperait.
`

// parsePerimeter lit les arguments de « perimeter », avant toute connexion.
func (a *app) parsePerimeter(cmd string, args []string) error {
	fs := flag.NewFlagSet("cloison "+cmd, flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	fs.Usage = func() { fmt.Fprint(a.Stderr, perimeterUsage) }
	fs.BoolVar(&a.json, "json", a.json, "sortie JSON")
	fs.BoolVar(&a.dry, "dry-run", false, "essai : rien n'est écrit")
	fs.StringVar(&a.enc, "enclave", "edge", "Enclave du Perimeter")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 1 && pos[0] == "help" {
		fs.Usage()
		return flag.ErrHelp
	}
	bad := errors.New("arguments de « perimeter » : voir « cloison perimeter -h »")
	if len(pos) == 0 {
		return bad
	}
	enc, err := naming.ParseRef(a.enc, naming.MaxAnchorID)
	if err != nil {
		return err
	}
	a.enc, a.action, pos = enc.String(), pos[0], pos[1:]
	write := a.action == "create" || a.action == "set"
	switch {
	case a.dry && !write && a.action != "delete":
		return bad
	case a.action == "list":
		if len(pos) != 0 {
			return bad
		}
		return nil
	case len(pos) == 0 || (!write && len(pos) != 1):
		return bad
	case a.action == "create":
		if err := naming.CheckName(pos[0]); err != nil {
			return err
		}
		a.object = pos[0]
	case write || a.action == "show" || a.action == "rules" || a.action == "delete":
		ref, err := naming.ParseRef(pos[0], naming.MaxAnchorID)
		if err != nil {
			return err
		}
		a.object = ref.String()
	default:
		return bad
	}
	if write {
		a.spec, err = parsePerimeterFields(pos[1:], a.action == "create")
	}
	if err == nil && a.action == "create" {
		a.spec["name"] = a.object
	}
	return err
}

// parsePerimeterFields rend le corps de la requête. Réseaux et ports sont contrôlés par l'API.
func parsePerimeterFields(args []string, create bool) (map[string]any, error) {
	body, spec := map[string]any{}, map[string]any{}
	lists, blank := map[string][]any{}, false
	list := func(s string) []string {
		if s == "" {
			return nil
		}
		return strings.Split(s, ",")
	}
	for _, s := range args {
		field, v, ok := strings.Cut(s, "=")
		if !ok {
			return nil, errors.New("champs attendus sous la forme <champ>=<valeur>")
		}
		head, tail, _ := strings.Cut(v, ":")
		switch field {
		case "tunnel":
			b := map[string]any{"tunnel": head}
			if l := list(tail); l != nil {
				b["remote_prefixes"] = l
			}
			lists["bindings"] = append(lists["bindings"], b)
		case "expose":
			local, binat, translated := strings.Cut(tail, "=")
			e := map[string]any{"interface": head, "local": local}
			if translated {
				e["binat"] = binat
			}
			lists["exposures"] = append(lists["exposures"], e)
		case "allow":
			if v == "" {
				blank = true
				continue
			}
			to := map[string]string{"remote": "exposures", "exposures": "remote"}[head]
			if to == "" || tail == "" {
				return nil, errors.New("allow=remote:<service>[,…] ou allow=exposures:<service>[,…] attendu")
			}
			services, by := []any{}, map[string]map[string]any{}
			for _, sv := range list(tail) {
				proto, port, ported := strings.Cut(sv, "/")
				m := by[proto]
				if m == nil {
					m = map[string]any{"protocol": proto}
					by[proto] = m
					services = append(services, m)
				} else if ports, _ := m["ports"].([]string); !ported || ports == nil {
					return nil, errors.New("service donné deux fois : " + proto)
				}
				if ported {
					ports, _ := m["ports"].([]string)
					m["ports"] = append(ports, port)
				}
			}
			lists["policies"] = append(lists["policies"], map[string]any{"from": head, "to": to, "services": services})
		case "description", "name":
			to := spec
			if field == "name" {
				if create {
					return nil, errors.New("le nom se donne avant les champs")
				}
				to = body
			}
			if _, twice := to[field]; twice {
				return nil, errors.New("champ donné deux fois : " + field)
			}
			to[field] = v
		default:
			return nil, errors.New("champ inconnu : voir « cloison perimeter -h »")
		}
	}
	if blank && lists["policies"] != nil {
		return nil, errors.New("allow= : vide, ou des services")
	}
	for k, l := range lists {
		spec[k] = l
	}
	if create && (lists["bindings"] == nil || lists["exposures"] == nil) {
		return nil, errors.New("tunnel= et expose= obligatoires")
	}
	if blank || (create && lists["policies"] == nil) {
		spec["policies"] = []any{}
	}
	if len(spec) > 0 {
		body["spec"] = spec
	}
	if len(body) == 0 {
		return nil, errors.New("aucun champ donné")
	}
	return body, nil
}

func (a *app) perimeter(ctx context.Context, token string) error {
	var (
		p   apiclient.Perimeter
		raw []byte
		err error
	)
	switch a.action {
	case "list":
		all, raw, err := a.client.Perimeters(ctx, token, a.enc)
		if err != nil {
			return err
		}
		if a.json {
			return a.raw(raw)
		}
		tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNOM\tTUNNELS\tINTERFACES\tAPPLICATION\tREFUSÉS")
		for _, p := range all {
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%d\n", p.ID, clean(p.Name), names(tunnels(p)), names(exposed(p)), perimeterState(p.Status.Application), p.Status.Refused)
		}
		return tw.Flush()
	case "rules":
		rules, routes, raw, err := a.client.PerimeterAutomatic(ctx, token, a.enc, a.object)
		if err != nil {
			return err
		}
		if a.json {
			return a.raw(raw)
		}
		if err := a.printRules(rules); err != nil {
			return err
		}
		for _, r := range routes {
			if _, err := fmt.Fprintf(a.Stdout, "Route : table %d, %s par %s\n", r.FIB, clean(r.To), clean(r.Interface)); err != nil {
				return err
			}
		}
		return nil
	case "delete":
		d, raw, err := a.client.DeletePerimeter(ctx, token, a.enc, a.object, a.dry)
		if err != nil {
			return err
		}
		if !a.dry {
			fmt.Fprintln(a.Stderr, "Supprimé ; ses connexions sont coupées dans la minute.")
			return nil
		}
		if a.json {
			return a.raw(raw)
		}
		_, err = fmt.Fprintf(a.Stdout, "Tunnels     : %s (restent montés)\nInterfaces  : %s\nConnexions  : %d\n", names(d.Bindings), names(d.Interfaces), d.Connections)
		fmt.Fprintln(a.Stderr, "Essai : rien n'est supprimé.")
		return err
	case "create":
		p, raw, err = a.client.CreatePerimeter(ctx, token, a.enc, a.spec, a.dry)
	case "set":
		p, raw, err = a.client.SetPerimeter(ctx, token, a.enc, a.object, a.spec, a.dry)
	default:
		p, raw, err = a.client.Perimeter(ctx, token, a.enc, a.object)
	}
	if err != nil {
		return err
	}
	if a.json {
		err = a.raw(raw)
	} else {
		err = a.printPerimeter(p)
	}
	switch {
	case err != nil || a.action == "show":
	case a.dry:
		fmt.Fprintln(a.Stderr, "Essai : admis, rien n'est écrit.")
	default:
		fmt.Fprintln(a.Stderr, "Enregistré ; appliqué dans la minute.")
	}
	return err
}

func (a *app) printPerimeter(p apiclient.Perimeter) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Perimeter   : %s\nIdentifiant : %d\nUUID        : %s\nDescription : %s\n", clean(p.Name), p.ID, orDash(p.UUID), orDash(p.Spec.Description))
	for _, t := range p.Spec.Bindings {
		fmt.Fprintf(&b, "Tunnel      : %s, %s\n", clean(t.Tunnel), names(t.RemotePrefixes))
	}
	for _, e := range p.Spec.Exposures {
		seen := ""
		if e.Binat != "" {
			seen = ", vu " + clean(e.Binat)
		}
		fmt.Fprintf(&b, "Expose      : %s, %s%s\n", clean(e.Interface), clean(e.Local), seen)
	}
	for _, l := range p.Spec.Policies {
		var s []string
		for _, sv := range l.Services {
			if len(sv.Ports) == 0 {
				s = append(s, sv.Protocol)
			}
			for _, n := range sv.Ports {
				s = append(s, sv.Protocol+"/"+n)
			}
		}
		fmt.Fprintf(&b, "Autorise    : %s vers %s, %s\n", label(perimeterEnd, l.From), label(perimeterEnd, l.To), names(s))
	}
	if len(p.Spec.Policies) == 0 {
		b.WriteString("Autorise    : rien\n")
	}
	fmt.Fprintf(&b, "Application : %s\nRefusés     : %d paquets\n", perimeterState(p.Status.Application), p.Status.Refused)
	_, err := fmt.Fprint(a.Stdout, b.String())
	return err
}

var perimeterEnd = map[string]string{"remote": "réseaux distants", "exposures": "réseaux exposés"}

func perimeterState(app *apiclient.Application) string {
	if app != nil && app.State == "pending" {
		return "dans la minute"
	}
	return application(app)
}

func tunnels(p apiclient.Perimeter) (out []string) {
	for _, b := range p.Spec.Bindings {
		out = append(out, b.Tunnel)
	}
	return out
}

func exposed(p apiclient.Perimeter) (out []string) {
	seen := map[string]bool{}
	for _, e := range p.Spec.Exposures {
		if !seen[e.Interface] {
			out, seen[e.Interface] = append(out, e.Interface), true
		}
	}
	return out
}
