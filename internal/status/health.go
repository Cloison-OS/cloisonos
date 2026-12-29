// SPDX-License-Identifier: BSD-2-Clause

package status

import (
	"time"

	"github.com/Cloison-OS/cloisonos/internal/enclaves"
)

// État d'un composant, et état global de l'appliance (A38.2). Liste fermée.
const (
	Healthy   = "healthy"
	Degraded  = "degraded"
	Unhealthy = "unhealthy"
)

// FaultDelay : durée d'un défaut local, sans interruption, avant qu'un composant passe
// de degraded à unhealthy. Elle couvre le redémarrage d'un service et le démarrage du
// système, où les démons locaux arrivent l'un après l'autre.
const FaultDelay = 2 * time.Minute

// verdict : ce qu'un relevé dit d'un composant, à l'instant même.
//
// Critères des composants (DÉCIDÉ, référentiel des routes, « Route d'état revue ») :
// seul un défaut du nœud lui-même rend unhealthy, donc 503. Une panne extérieure
// (résolveurs DoT, serveurs NTS, réseau amont) donne au pire degraded, quelle que soit
// sa durée : elle ne doit pas sortir tous les nœuds d'un pool en même temps.
type verdict int

const (
	good  verdict = iota // sain
	weak                 // mal, sans que le nœud soit en cause : degraded, jamais unhealthy
	fault                // démon local arrêté, résolveur local muet, Enclave en échec : degraded, puis unhealthy (FaultDelay)
)

func dnsHealth(state string) verdict {
	switch state {
	case "validated":
		return good
	case "unreachable": // le résolveur local ne répond pas, même sur un nom local
		return fault
	}
	return weak // unvalidated, failing
}

func ntpHealth(sync string, stopped bool) verdict {
	switch {
	case stopped: // même si le noyau se dit encore synchronisé
		return fault
	case sync == "synchronized":
		return good
	}
	return weak // unsynchronized, unknown
}

// enclavesHealth : une Enclave en échec est un défaut du nœud. Un fichier d'état
// illisible, d'un autre démarrage, ou disparu après avoir été lu (seen), ne prouve rien de tel : degraded au
// pire. measured est faux sans fichier : image sans Enclaves, composant non déclaré.
func enclavesHealth(c enclaves.Condition, seen bool) (v verdict, measured bool) {
	switch c {
	case enclaves.Unmeasured:
		return weak, seen
	case enclaves.Healthy:
		return good, true
	case enclaves.Broken:
		return fault, true
	}
	return weak, true
}

// tracker suit un composant d'un relevé à l'autre.
type tracker struct {
	since time.Time // début du défaut en cours ; zéro : aucun
}

// next rend l'état du composant après un relevé fait à now.
func (t *tracker) next(v verdict, now time.Time) string {
	if v != fault {
		t.since = time.Time{}
		if v == good {
			return Healthy
		}
		return Degraded
	}
	if t.since.IsZero() {
		t.since = now
	}
	if now.Sub(t.since) >= FaultDelay {
		return Unhealthy
	}
	return Degraded
}

// overall : état global. Tous les composants mesurés sont clés : unhealthy si l'un
// l'est, healthy s'ils le sont tous, degraded sinon. Un état vide n'est pas mesuré.
func overall(states ...string) string {
	out := Healthy
	for _, s := range states {
		switch s {
		case Unhealthy:
			return Unhealthy
		case Degraded:
			out = Degraded
		}
	}
	return out
}
