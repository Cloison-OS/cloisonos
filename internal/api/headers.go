// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"net/http"
	"slices"
	"strings"

	"github.com/Cloison-OS/cloisonos/internal/apiv0"
)

// Norme des en-têtes (A43, référentiel des routes § 2 ter) : un en-tête standard
// quand une norme existe ; sinon CloisonOS-<DOMAINE>-<Nom>, jamais X- (RFC 6648).
// CloisonOS-API-* relève de l'API ; CloisonOS-HTTP-* et CloisonOS-ALLOY-* sont
// réservés à nos propres services et ne viennent jamais d'un client. Les noms
// d'en-têtes sont insensibles à la casse (RFC 9110 § 5.1) : la forme donnée ici
// est la forme canonique de la documentation.
const (
	// HeaderNamespace : préfixe des en-têtes propres à CloisonOS.
	HeaderNamespace = "CloisonOS-"
	// ForceCreateHeader et ForceDeleteHeader : opérations groupées (A32.13),
	// seuls à ouvrir la limite des corps au-delà de MaxObjectBody, jusqu'à
	// MaxRequestBody.
	ForceCreateHeader = "CloisonOS-API-Force-Create"
	ForceDeleteHeader = "CloisonOS-API-Force-Delete"
	// CSRFHeader porte le jeton anti-CSRF des requêtes authentifiées par cookie.
	CSRFHeader = "CloisonOS-API-CSRF-Token"
	// VersionHeader : révision demandée (A42, cloisonos#72). Réservé : refusé
	// (400 invalid_header) tant que cloisonos#72 ne l'a pas mis en œuvre, pour
	// qu'aucun client ne croie servie une révision qu'il a demandée.
	VersionHeader = "CloisonOS-API-Version"
)

// clientHeaders : seuls en-têtes CloisonOS-* qu'un client peut envoyer. Tout
// autre, CloisonOS-HTTP-* et CloisonOS-ALLOY-* compris, reçoit 400 invalid_header
// (A43, point 4). VersionHeader y entrera avec cloisonos#72.
var clientHeaders = []string{ForceCreateHeader, ForceDeleteHeader, CSRFHeader}

// maxHeaderReport : nombre d'en-têtes fautifs rendus dans errors[] (borne du
// schéma Problem) ; maxHeaderName : longueur rendue de chaque nom.
const (
	maxHeaderReport = 64
	maxHeaderName   = 128
)

// ownHeader dit si un nom d'en-tête relève de l'espace de noms CloisonOS, casse
// indifférente. « CloisonOS_… » en relève aussi : certains intermédiaires
// confondent « _ » et « - » dans les noms d'en-têtes, ce qui ouvrirait un
// contournement de la liste blanche.
func ownHeader(name string) bool {
	const ns = len(HeaderNamespace) - 1 // « CloisonOS »
	if len(name) <= ns || !strings.EqualFold(name[:ns], HeaderNamespace[:ns]) {
		return false
	}
	return name[ns] == '-' || name[ns] == '_'
}

// clientHeader dit si un en-tête CloisonOS-* est admis d'un client.
func clientHeader(name string) bool {
	return slices.ContainsFunc(clientHeaders, func(h string) bool { return strings.EqualFold(h, name) })
}

// checkHeaders refuse, avant le routage et l'authentification, toute requête qui
// porte un en-tête CloisonOS-* qu'un client n'a pas à envoyer, ou un en-tête
// admis répété (deux valeurs : laquelle ferait foi ?) : 400 invalid_header, le
// nom de chaque en-tête fautif dans errors[].parameter, jamais sa valeur. Sur
// tout chemin, API et interface web, comme la limite des corps.
func checkHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var bad []apiv0.FieldError
		for name, values := range r.Header {
			if !ownHeader(name) {
				continue
			}
			detail := ""
			switch {
			case !clientHeader(name):
				detail = "en-tête non admis d'un client"
			case len(values) > 1:
				detail = "en-tête répété"
			default:
				continue
			}
			if len(name) > maxHeaderName {
				name = name[:maxHeaderName]
			}
			bad = append(bad, apiv0.FieldError{Parameter: name, Detail: detail})
		}
		if len(bad) == 0 {
			h.ServeHTTP(w, r)
			return
		}
		slices.SortFunc(bad, func(a, b apiv0.FieldError) int { return strings.Compare(a.Parameter, b.Parameter) })
		writeProblem(w, apiv0.CodeInvalidHeader,
			"En-tête CloisonOS-* non admis : seuls "+strings.Join(clientHeaders, ", ")+" viennent d'un client.",
			bad[:min(len(bad), maxHeaderReport)]...)
	})
}
