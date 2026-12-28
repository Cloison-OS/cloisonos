// SPDX-License-Identifier: BSD-2-Clause

package status

import "time"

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
	fault                // démon local arrêté, ou résolveur local muet : degraded, puis unhealthy (FaultDelay)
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

// overall : état global. Les deux composants sont clés : unhealthy si l'un l'est,
// healthy s'ils le sont tous, degraded sinon.
func overall(c Components) string {
	switch {
	case c.DNS == Unhealthy || c.NTP == Unhealthy:
		return Unhealthy
	case c.DNS == Healthy && c.NTP == Healthy:
		return Healthy
	}
	return Degraded
}
