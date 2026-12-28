// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"fmt"
	"net/http"
)

// statusSettings : réglages de la route d'état (A38.2). En attendant un magasin de
// configuration, ils viennent des options du démon, posées par rc.conf.
type statusSettings struct {
	unhealthyCode int  // status.unhealthy_code
	public        bool // status.public
}

// parseStatusSettings valide les réglages : valeurs fermées, écrites exactement
// ainsi. Toute autre valeur empêche le démarrage : un réglage mal écrit ne doit ni
// publier l'état, ni changer un code de réponse, sans que l'exploitant le sache.
func parseStatusSettings(unhealthyCode, public string) (statusSettings, error) {
	var s statusSettings
	switch unhealthyCode {
	case "503":
		s.unhealthyCode = http.StatusServiceUnavailable
	case "200":
		s.unhealthyCode = http.StatusOK
	default:
		return s, fmt.Errorf("-status-unhealthy-code : 503 ou 200 attendu, %q reçu", unhealthyCode)
	}
	switch public {
	case "true":
		s.public = true
	case "false":
	default:
		return s, fmt.Errorf("-status-public : true ou false attendu, %q reçu", public)
	}
	return s, nil
}
