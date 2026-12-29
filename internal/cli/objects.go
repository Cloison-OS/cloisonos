// SPDX-License-Identifier: BSD-2-Clause

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/apiclient"
	"github.com/Cloison-OS/cloisonos/internal/naming"
)

const objectUsage = `Usage : cloison [options] %[1]s list
        cloison [options] %[1]s show <%[1]s>

%[2]s. Lecture seule ; -json pour la réponse de l'API.
`

// parseObject lit les arguments de « enclave » et « interface » : list, ou show et la
// désignation, contrôlée ici avant toute connexion. -json est admis après la commande.
func (a *app) parseObject(cmd string, args []string) error {
	what, maxID := "Enclaves de l'appliance ; une Enclave se désigne par son nom, son UUID ou son identifiant", naming.MaxAnchorID
	if cmd == "interface" {
		what, maxID = "Interfaces réseau de l'appliance ; une interface se désigne par son nom ou son UUID", naming.MaxID
	}
	fs := flag.NewFlagSet("cloison "+cmd, flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	fs.Usage = func() { fmt.Fprintf(a.Stderr, objectUsage, cmd, what) }
	fs.BoolVar(&a.json, "json", a.json, "sortie JSON")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	switch {
	case len(pos) == 1 && pos[0] == "list":
		return nil
	case len(pos) == 1 && pos[0] == "help":
		fs.Usage()
		return flag.ErrHelp
	case len(pos) == 2 && pos[0] == "show":
		ref, err := naming.ParseRef(pos[1], maxID)
		if err != nil {
			return err
		}
		a.object = ref.String()
		return nil
	}
	return errors.New("« " + cmd + " list » ou « " + cmd + " show <" + cmd + "> » attendu")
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
	i, raw, err := a.client.Interface(ctx, token, a.object)
	if err != nil {
		return err
	}
	if a.json {
		return a.raw(raw)
	}
	_, err = fmt.Fprintf(a.Stdout, "Interface : %s\nUUID      : %s\nEnclave   : %s (%d)\nÉtat      : %s\nType      : %s\n"+
		"Sélecteur : %s\nOrigine   : %s\nMAC       : %s\nAdresses  : %s\nConstat   : %s\n",
		clean(i.Name), orDash(i.UUID), clean(i.Enclave.Name), i.Enclave.ID, ifState(i.Status.Up),
		ifType(i.Status.EnclaveLink), selector(i), origin(i.Status.Source), orDash(i.Status.MAC), names(i.Status.Addresses), date(i.Status.ObservedAt))
	return err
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
