// SPDX-License-Identifier: BSD-2-Clause

package seal

// Factor protège la KEK (facteur de scellement, ADR-0015 A3.6). Seal renvoie une
// forme scellée opaque, rangée dans le trousseau ; Unseal la rend en clair. Une
// forme scellée doit être authentifiée : une altération fait échouer Unseal.
//
// Facteurs prévus, par ordre de préférence (A3.6) :
//   - KindTPM : TPM physique ou vTPM, KEK liée à des mesures du démarrage (à
//     choisir après les essais du banc, A4.5) ;
//   - KindPeer : pair du cluster, part de KEK rendue par mTLS après vérification du
//     certificat du nœud (intermédiaire « services ») ;
//   - KindTransit : OpenBao ou Vault Transit ;
//   - KindOperator : phrase de passe de l'opérateur (OperatorFactor) ;
//   - KindLocal : KEK locale, Flex seulement (LocalFactor).
//
// Seuls KindLocal et KindOperator sont mis en œuvre dans ce lot.
type Factor interface {
	Kind() string
	Seal(kek []byte) ([]byte, error)
	Unseal(sealed []byte) ([]byte, error)
}

// Types de facteurs, tels qu'inscrits dans le trousseau.
const (
	KindLocal    = "local"
	KindOperator = "operator"
	KindTPM      = "tpm"
	KindPeer     = "peer"
	KindTransit  = "transit"
)
