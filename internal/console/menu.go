// SPDX-License-Identifier: BSD-2-Clause

package console

import (
	"context"
	"fmt"
	"strings"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/initstate"
)

// Item est une entrée du menu de la console.
type Item struct {
	Key   string
	ID    string // identifiant ASCII de l'entrée, pour l'audit
	Label string
	// Run exécute l'entrée ; quit vrai ferme la session.
	Run func(ctx context.Context) (quit bool)
}

// Menu est le premier menu, minimal, du compte initial : la session ouverte à la
// console (mot de passe puis TOTP ou code de secours) y arrive à la place d'un
// shell. La création d'un compte d'administration (cloisonos#23) y est une
// entrée (Items) ; la console fermée complète (#12) y ajoutera les siennes (état
// par le socket de l'API…).
type Menu struct {
	Term    Terminal
	Audit   audit.Logger
	User    string
	TTY     string
	Product string
	Status  StatusInfo
	// Items s'ajoutent avant « Quitter ».
	Items []Item
}

// StatusInfo : ce que l'entrée « État » affiche, sans privilège ni réseau.
type StatusInfo struct {
	Version  string
	Flavor   string
	Hostname func() string
	Clock    Clock
	Marker   string
	// APISocket : présent si l'API écoute (chemin du socket).
	APISocket func() bool
}

// Run affiche le menu jusqu'à « Quitter » ou la fin de la saisie. Chaque session
// du compte initial est une alerte (ADR-0018 : alerte à chaque usage).
func (m *Menu) Run(ctx context.Context) {
	audit.Alert(m.Audit, "console.session.opened", "user", m.User, "tty", m.TTY)
	defer m.Audit.Event("console.session.closed", "user", m.User, "tty", m.TTY)
	items := append([]Item{{Key: "1", ID: "status", Label: "État", Run: m.status}}, m.Items...)
	items = append(items, Item{Key: "q", ID: "quit", Label: "Quitter", Run: func(context.Context) bool { return true }})
	for {
		fmt.Fprintf(m.Term, "\n%s : console (compte %s, usage journalisé et alerté)\n\n", m.Product, m.User)
		for _, it := range items {
			fmt.Fprintf(m.Term, "  %s. %s\n", it.Key, it.Label)
		}
		fmt.Fprintf(m.Term, "\nChoix : ")
		line, err := m.Term.ReadLine(ctx)
		if err != nil {
			fmt.Fprintln(m.Term)
			return
		}
		choice := strings.ToLower(strings.TrimSpace(line))
		found := false
		for _, it := range items {
			if it.Key == choice {
				found = true
				m.Audit.Event("console.menu", "user", m.User, "entry", it.ID)
				if it.Run(ctx) {
					return
				}
			}
		}
		if !found && choice != "" {
			fmt.Fprintf(m.Term, "Choix inconnu.\n")
		}
	}
}

func (m *Menu) status(context.Context) bool {
	s := m.Status
	host := ""
	if s.Hostname != nil {
		host = s.Hostname()
	}
	fmt.Fprintf(m.Term, "\n  Appliance : %s (%s), nom d'hôte %s\n", m.Product, s.Flavor, host)
	fmt.Fprintf(m.Term, "  Console   : cloison-console %s\n", s.Version)
	fmt.Fprintf(m.Term, "  %s\n", s.Clock.line())
	marker := s.Marker
	if marker == "" {
		marker = initstate.DefaultMarker
	}
	if mk, reason := initstate.Read(marker); reason == "" {
		fmt.Fprintf(m.Term, "  Initialisation : %s, compte initial %s\n", mk.InitializedAt.UTC().Format("2006-01-02 15:04:05 UTC"), mk.Account)
	} else {
		fmt.Fprintf(m.Term, "  Initialisation : marqueur %s (API fermée)\n", reason)
	}
	api := "socket absent (API arrêtée)"
	if s.APISocket != nil && s.APISocket() {
		api = "socket présent"
	}
	fmt.Fprintf(m.Term, "  API       : %s\n", api)
	return false
}
