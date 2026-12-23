# cloisonos

Monorepo Go du plan de contrôle : API, CLI `cloison`, agents `cloison-init` et `cloison-secretd`, console, schéma déclaratif partagé. Go seul, **sans dépendance externe** (bibliothèque standard), binaires statiques.

- **Phase** : squelette v0 (#18), une version minimale de bout en bout pour valider le concept.
- **Décisions** : API en Go dans `system`, sur socket Unix ; relais L4 dans `mgmt` ; TLS terminé dans l'API ; jetons de 15 min ([ADR-0013](https://github.com/Cloison-OS/docs/blob/main/docs/decisions/ADR-0013-api-language.md), [ADR-0025 § 5](https://github.com/Cloison-OS/docs/blob/main/docs/decisions/ADR-0025-bootstrap-default-enclaves.md), [ADR-0018](https://github.com/Cloison-OS/docs/blob/main/docs/decisions/ADR-0018-authentication.md)).

## cloison-apid : API v0 minimale (#19)

Le démon tourne sans privilège et refuse de démarrer en root. Il n'écoute que sur un socket Unix (`/var/run/cloison/api/api.sock`, dans un répertoire à lui, seul monté dans `mgmt`).

- **En-tête PROXY v2** : chaque connexion doit commencer par l'en-tête que place le relais. L'adresse du client qu'il porte sert à la limitation des essais et à l'audit, jamais d'identité.
- **Sources admises** : seulement les plages d'administration **compilées** (`internal/mgmtnet` : `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`, `fe80::/10` ; ADR-0032). Une autre origine est refusée avant le TLS. Aucune option ne change cette liste.
- **TLS** : profil de l'ADR-0009.
  - TLS 1.3 seulement ;
  - suites AES-256-GCM et AES-128-GCM ;
  - échange de clés X25519MLKEM768, P-384, P-256.

  Les suites sont imposées par le module **FIPS 140-3** de Go, inscrit dans le binaire (`godebug fips140=on` dans `go.mod`). Le démon refuse de démarrer si on le désactive au lancement. Le certificat ECDSA P-384 est généré au premier démarrage, en attendant la mini-PKI. Son empreinte SHA-256 est journalisée, pour la console et l'épinglage par la CLI.
- **Identifiants** : vérifiés par `cloison-authd` (dépôt helpers), seul composant privilégié. Seuls les membres de `cloison-admin` sont admis ; le compte initial est refusé (console seulement).

| Route | Rôle |
|---|---|
| `POST /v0/session` | `{user, password, code}` (TOTP ou code de secours) → jeton de 15 min (60 au plus), non renouvelable |
| `DELETE /v0/session` | déconnexion |
| `GET /v0/whoami` | compte, second facteur utilisé, expiration |
| `GET /v0/status` | version, flavor, heure (synchronisation du noyau, ADR-0030), résolveur DNS (validation DNSSEC, ADR-0031) |

**Règles de connexion** :
- Les échecs reçoivent tous la même réponse (401), avec un délai plancher de 1,5 s : on ne peut savoir ni le motif ni si le compte existe. Le motif réel va à l'audit.
- La limitation compte 10 échecs par 5 min, par origine et par compte saisi. Au-delà, l'API répond 429, sans interroger `cloison-authd`.

**Audit** : journal `LOG_AUTH`, au format `event=… clé=valeur`. Il ne contient jamais de phrase de passe, de code ni de jeton. Côté serveur, seule l'empreinte SHA-256 des jetons est gardée.

**En-têtes** : HSTS, CSP fermée (`default-src 'none'`), `no-store`, `nosniff`, `no-referrer`.

## cloison-relayd : relais L4 de mgmt (#20)

Seule voie réseau vers l'API (ADR-0025 § 5). Il ne déchiffre rien, ne garde aucun état ni secret, et n'authentifie personne.

- **Écoute** : TCP 443 de l'interface d'administration (`-interface`), seulement sur ses adresses des plages compilées (`mgmtnet`, ADR-0032). Jamais sur une adresse publique ni sur l'adresse non spécifiée ; le relais refuse de démarrer s'il ne trouve aucune adresse admise.
- **Privilèges** : il démarre en root pour ouvrir le port, puis passe définitivement sous l'utilisateur `-user`, avec son seul groupe principal, avant toute connexion. Il refuse de servir en root.
- **Sources** : une origine hors des plages est coupée immédiatement (RST), avant tout contact avec l'API. Les refus sont comptés par motif et journalisés une fois par minute, pour ne pas inonder le journal.
- **Limites** : 256 connexions simultanées (4096 au plus), 32 par origine, 2 min d'inactivité mesurée sur les deux sens (10 min au plus), 15 min de durée de vie (1 h au plus).
- **Transmission** : en-tête PROXY v2 (adresse du client), puis copie des octets dans les deux sens, avec demi-fermeture.

## tunnelrules : règles de pare-feu automatiques par tunnel (ADR-0034)

Paquet `internal/tunnelrules`. Il dérive, de l'intention d'un tunnel, ses règles pf automatiques. Il ne fait que calculer : texte de chaque ancre, arguments de `pfctl`, objets de la section « Automatiques ». L'application revient à un helper privilégié, à écrire.

- **Côté Enclave, sur le chiffré** : une ancre par tunnel, `cloison/<enclave>/tunnel/<uuid>`, appelée par `rdr-anchor` et `anchor "cloison/<enclave>/tunnel/*"` avant les règles saisies. Chargement atomique : `pfctl -a <ancre> -f -`.
- **Alias des sources** : table `tun_<nom>`, nom réduit à `[a-z0-9_]`, 31 caractères au plus. Trop long, ou en collision dans l'Enclave, le nom reçoit 6 chiffres hexadécimaux du SHA-256 de l'UUID. Mise à jour sans rechargement : `pfctl -a <ancre> -t <alias> -T replace …`.
- **Ouvertures** :
  - UDP : ESP, UDP 500 et 4500 ;
  - TCP : 4500, et en option un Port Forward (`rdr` du port choisi vers 4500, filtré par la même règle 4500) ;
  - sortant vers le pair pour un tunnel de site à site seulement.
- **Mode ANY** (`remote: ["*"]`), nomade seulement : `max-src-states`, `max-pkt-rate` et, en TCP, `max-src-conn`, `max-src-conn-rate` avec une table `overload` (`ovl_<nom>`) rejetée et journalisée, purgée par `pfctl -T expire`. Valeurs par défaut **proposées**, dans `DefaultLimits`.
- **Sonde** : echo-request vers `203.0.113.254` (surchargeable par Enclave), débit limité, dans l'ancre `cloison/<enclave>/perimeter/default/sonde/<uuid>` du Perimeter `default`.
- **Refus à la déclaration** : ANY de site à site, `*` mêlé à d'autres sources, route par défaut, famille d'adresses différente de la terminaison, nom DNS non résolu, Port Forward en UDP, vers 4500 ou sur un port déjà pris, UUID ou nom d'Enclave invalides.
- **Injection** : le nom affiché du tunnel n'entre jamais dans le texte pf. Seuls l'UUID validé, des adresses analysées et des noms de table réduits y figurent.

Les fichiers de référence de `internal/tunnelrules/testdata/` couvrent quatre cas : UDP de site à site, UDP nomade ANY, TCP nomade ANY avec Port Forward 443, TCP de site à site en IPv6. On les régénère avec `go test ./internal/tunnelrules -run TestGolden -update`. Il faut ensuite les relire, puis vérifier leur syntaxe sur un FreeBSD de test, module pf chargé, filtrage désactivé :

```
pfctl -n -a cloison/edge/tunnel/test -f internal/tunnelrules/testdata/<fichier>.pf
```

## Contrôles

- CI (Linux) :
  - `gofmt` ;
  - absence de dépendance externe ;
  - `go vet` pour Linux et FreeBSD ;
  - `go test -race` ;
  - compilation statique pour FreeBSD.
- Bout en bout ([test/e2e](test/e2e/e2e_test.go)) : en root sur un FreeBSD de test (builder du banc), jamais sur l'appliance. Le test utilise le vrai `cloison-authd`, PAM, `pam_cloison_totp` et de vrais comptes, puis supprime tout :

  ```
  E2E_HELPERS=/chemin/helpers E2E_APID=/chemin/cloison-apid go test -tags e2e -count=1 ./test/e2e
  ```

## Reste à faire pour #19

- **Capsicum** une fois les sockets ouverts (`cloison-apid` et `cloison-relayd`). Il faut ouvrir à l'avance la liaison vers `cloison-authd` (`connectat`) et la sonde DNS, et servir les fichiers statiques depuis un descripteur (`os.Root`).
- **Installation dans l'image** (dépôt build) : utilisateurs, répertoires, scripts rc, pile PAM `cloison-api`.

## Licence

[BSD-2-Clause](LICENSE).
