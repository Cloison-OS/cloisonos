// SPDX-License-Identifier: BSD-2-Clause

package seal

// Factor protège la KEK (facteur de scellement, ADR-0015 A3.6). C'est l'interface
// stable du socle : un facteur ou un connecteur externe (OpenBao Transit, plus tard)
// s'ajoute en la mettant en œuvre, sans toucher au cache, à la PKI ni au protocole.
//
// Contrat :
//   - Seal renvoie une forme scellée opaque et authentifiée, rangée dans le
//     trousseau. kek est en mémoire verrouillée : ne la copier ni la garder.
//   - Unseal écrit la KEK dans kek (KeySize octets, mémoire verrouillée). Une forme
//     altérée, ou scellée pour un autre facteur, est une erreur.
//   - cloison-secretd tourne en mode capacité, sans réseau ni fichier hors de ses
//     répertoires : un facteur ouvre ce qu'il lui faut avant, et un connecteur qui
//     parle à l'extérieur est un autre processus, joint par un descripteur ouvert
//     d'avance.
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
	Unseal(sealed, kek []byte) error
}

// Types de facteurs, tels qu'inscrits dans le trousseau.
const (
	KindLocal    = "local"
	KindOperator = "operator"
	KindTPM      = "tpm"
	KindPeer     = "peer"
	KindTransit  = "transit"
)
