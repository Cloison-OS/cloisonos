// SPDX-License-Identifier: BSD-2-Clause

package cinit

import (
	"context"
	"errors"

	"github.com/Cloison-OS/cloisonos/internal/cinit/plan"
)

// Applier applique une déclaration cloison: (Enclaves, tunnels) par l'API, avec
// les mêmes validations qu'en exploitation (ADR-0014). cloison-init n'applique
// jamais ces objets lui-même : il valide la forme, garde la déclaration en
// attente et la présente à l'API à chaque démarrage, jusqu'à ce qu'elle l'accepte.
type Applier interface {
	Apply(ctx context.Context, instance string, d *plan.Declaration) error
}

// ErrNoRoute : l'API n'a pas encore de route pour recevoir la déclaration ; elle
// reste en attente.
var ErrNoRoute = errors.New("l'API ne sait pas encore recevoir une déclaration cloison:")

// APISocket est le point d'application par le socket Unix de l'API. Tant que
// l'API n'expose pas de route de déclaration (Enclaves et tunnels), Apply rend
// ErrNoRoute sans rien envoyer : aucune route n'est supposée ici.
type APISocket struct {
	// Socket : socket de cloison-apid (/var/run/cloison/api/api.sock).
	Socket string
}

func (a *APISocket) Apply(context.Context, string, *plan.Declaration) error {
	return ErrNoRoute
}
