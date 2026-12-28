// SPDX-License-Identifier: BSD-2-Clause

package server

import (
	"slices"

	"github.com/Cloison-OS/cloisonos/internal/secretd"
)

// EnclaveSystem est l'Enclave de l'hôte, seule servie aujourd'hui.
const EnclaveSystem = "system"

// Subject est l'appelant, tel que le noyau l'établit : jamais ce qu'il dit de lui.
type Subject struct {
	// Enclave vient du socket par lequel l'appelant est entré. LOCAL_PEERCRED ne rend
	// pas la jail : chaque Enclave aura son propre socket, seul monté chez elle, donc
	// son propre Server (jalon J2). Aujourd'hui, un seul socket : EnclaveSystem.
	Enclave string
	UID     uint32
}

// Policy dit qui peut demander quoi. Tout ce qui n'y est pas est refusé, root
// compris.
type Policy map[Subject][]secretd.Op

// APIPolicy : l'API, et elle seule, peut faire émettre son certificat et relire la
// chaîne publique.
func APIPolicy(uid uint32) Policy {
	return Policy{{Enclave: EnclaveSystem, UID: uid}: {secretd.OpAPIChain, secretd.OpAPICert}}
}

// Knows indique si l'appelant a droit à au moins une opération : les autres sont
// écartés avant la lecture de leur requête.
func (p Policy) Knows(s Subject) bool { return len(p[s]) > 0 }

// Allows indique si l'appelant a droit à op.
func (p Policy) Allows(s Subject, op secretd.Op) bool { return slices.Contains(p[s], op) }
