# cloisonos

Monorepo Go du plan de contrôle : API, CLI `cloison`, agents `cloison-init` et `cloison-secretd`, console, schéma déclaratif partagé. Go seul, binaires statiques. Bibliothèque standard, plus `golang.org/x` seulement, vendorisé (`vendor/`, ADR-0013) : aujourd'hui `golang.org/x/crypto/argon2`, pour le facteur « opérateur » du cache scellé.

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

  Les suites sont imposées par le module **FIPS 140-3** de Go, inscrit dans le binaire (`godebug fips140=on` dans `go.mod`). Le démon refuse de démarrer si on le désactive au lancement.
- **Certificat** : émis par la mini-PKI de l'appliance (intermédiaire « services », 90 jours, renouvelé à chaud au dernier tiers de sa vie, voir plus bas). L'API sert la chaîne complète : feuille, intermédiaire et racine, dont la CLI tire la racine par son empreinte (voir la CLI plus bas). Elle journalise à la console l'**empreinte SHA-256 de la racine**, que la CLI épinglera, et écrit la racine publique dans `<data>/root.crt`.
  - `-data` (défaut `/var/db/cloison/api`, 0700) : cache scellé (`seal/`), clé du facteur KEK locale (`seal-local/kek`, ou `-local-kek`) et racine publique (ou `-root-cert`). Les anciennes options `-cert` et `-key` sont obsolètes : le répertoire de `-cert` sert de `-data` si `-data` est absent, et la clé provisoire en clair désignée par `-key` est supprimée.
  - `-hosts` : noms, adresses et plages de l'appliance. Ils forment les contraintes de noms de l'intermédiaire « services » (avec `cloison.internal`) et les noms du certificat de l'API (`api.cloison.internal` si vide). S'ils changent, l'intermédiaire est recertifié et le certificat réémis.
  - **Flavor** : la KEK locale n'est admise qu'en Flex. Un binaire compilé avec l'étiquette `locked`, ou un `os-release` en `VARIANT=Locked`, refuse de démarrer tant que les autres facteurs ne sont pas câblés.
- **Identifiants** : vérifiés par `cloison-authd` (dépôt helpers), seul composant privilégié. Seuls les membres de `cloison-admin` sont admis ; le compte initial est refusé (console seulement).

| Route | Rôle |
|---|---|
| `POST /v0/session` | `{user, password, code}` (TOTP ou code de secours) → jeton de 15 min (60 au plus), non renouvelable |
| `DELETE /v0/session` | déconnexion |
| `GET /v0/whoami` | compte, second facteur utilisé, expiration |
| `GET /v0/status` | version, flavor, heure (synchronisation du noyau, ADR-0030), résolveur DNS (validation DNSSEC, ADR-0031) |
| `GET /v0/automatic` | objets automatiques (alias et règles en lecture seule), regroupés par parent (ADR-0034) |
| `GET /v0/enclaves/{enclave}/automatic` | ceux d'une Enclave |
| `GET /v0/enclaves/{enclave}/tunnels/{tunnel}/automatic` | ceux d'un tunnel |

**Double notation** (ADR-0034, révision du 2026-12-24, § 1) : un objet se désigne par son identifiant numérique ou par son UUID, au choix. `/v0/enclaves/2/tunnels/42` et `/v0/enclaves/<uuid>/tunnels/<uuid>` sont la même ressource ; les réponses et l'audit portent les deux.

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

## cloison : CLI minimale (#21)

La CLI tourne sur le poste de l'administrateur (Linux, FreeBSD, macOS, Windows) et joint l'API par le relais de `mgmt`. Lecture seule : aucune commande de configuration. Décisions : [ADR-0018](https://github.com/Cloison-OS/docs/blob/main/docs/decisions/ADR-0018-authentication.md), révisions du 2026-12-24 et du 2026-12-26 ; [ADR-0026](https://github.com/Cloison-OS/docs/blob/main/docs/decisions/ADR-0026-secret-generation-mini-pki.md), révision du 2026-12-25, point 7.

```
export CLOISON_API=10.0.3.15
cloison -fingerprint AA:BB:… login   # premier contact : la racine est enregistrée
cloison whoami                       # ensuite, la racine enregistrée suffit
cloison status
cloison logout                       # révoque le jeton côté API, puis supprime son fichier
cloison forget-root                  # oublie la racine enregistrée (et la session locale)
```

- **Racine épinglée** : le TLS se termine dans l'API. L'administrateur donne l'empreinte SHA-256 de la **racine** de l'appliance, affichée à la console par `cloison-apid` (`-fingerprint` ou `CLOISON_FINGERPRINT`), ou la racine elle-même (`-ca` ou `CLOISON_CA` : le fichier `<data>/root.crt` de l'appliance, ou celui d'un profil). Le certificat de l'API est ensuite vérifié par la vérification standard de TLS de Go : chaîne jusqu'à cette racine seule (pas les racines du système) et **nom d'hôte**. Sans ancre, la CLI ne tente aucune connexion. Il n'y a pas de confiance au premier usage : la première ancre vient toujours de l'administrateur.
  - **Racine enregistrée** : après la première connexion vérifiée, la CLI enregistre la racine dans le répertoire des sessions (`root-<clé>.pem`, mêmes droits et mêmes refus que les sessions). La clé est un SHA-256 de l'adresse et du nom vérifié. Les commandes suivantes s'en servent seule (`RootCAs`), en une poignée de main, sans `-fingerprint`. Si `-fingerprint` ou `-ca` est donné et diffère de la racine enregistrée, la CLI refuse et ne remplace rien. `cloison forget-root` oublie la racine, et la session locale qui lui est liée ; on reprend ensuite avec `-fingerprint` ou `-ca`. `logout` garde la racine.
  - **Obtention de la racine avec l'empreinte seule** : `cloison-apid` sert sa chaîne complète, racine comprise (feuille, intermédiaire « services », racine ; la RFC 8446 § 4.4.2 l'admet). Au premier contact, la CLI ouvre d'abord une poignée de main vérifiée contre un ensemble de racines vide : elle échoue toujours, avant toute donnée applicative, et `crypto/tls` rend la chaîne présentée. La CLI n'en retient qu'une autorité auto-signée dont l'empreinte est celle saisie, puis rouvre une connexion vérifiée normalement. Aucun contournement de la vérification (`InsecureSkipVerify`) n'existe dans le code.
  - **Nom vérifié** : l'hôte de `-api` par défaut. Si l'API est jointe par une adresse que son certificat ne porte pas (par défaut il ne porte que `api.cloison.internal`, ou les noms de `-hosts`), `-server-name` (ou `CLOISON_SERVER_NAME`) indique le nom à vérifier.
  - Si les empreintes diffèrent, ou si le certificat n'est pas émis par la racine, ou ne porte pas le nom, rien n'est envoyé.
- **TLS** : profil de l'ADR-0009, comme l'API (TLS 1.3 seul, module FIPS 140-3 de Go). Aucun mandataire, aucune redirection suivie.
- **Saisie** : compte (`-user`, `CLOISON_USER`, ou demandé), phrase de passe, puis code TOTP ou code de secours, sans écho, **sur un terminal seulement**. La lecture hors terminal (`-stdin`) n'est compilée que dans les binaires de test (étiquette `e2e`) ; `cloison version` la signale alors.
- **Session dans un fichier** : `cloison login` range le jeton (15 min par défaut) dans un fichier propre à l'utilisateur. `whoami` et `status` le réutilisent ; ils ne redemandent les identifiants que si le jeton manque, a expiré ou est refusé par l'API. Chaque commande rend la main : pas d'invite gardée, comme les outils équivalents.
  - **Contenu** : le jeton et son expiration, rien d'autre. Jamais de phrase de passe ni de code.
  - **Emplacement** : un fichier par API, `session-<clé>.json`. La clé est un SHA-256 de l'empreinte de la racine, de l'adresse et du nom vérifié : les nœuds d'un cluster partagent la racine mais pas leurs sessions, et un jeton n'est rendu qu'à l'API qui l'a émis.

    | Système | Répertoire |
    |---|---|
    | Linux, FreeBSD | `$XDG_CONFIG_HOME/cloison/`, à défaut `~/.config/cloison/` |
    | macOS | `~/Library/Application Support/cloison/` |
    | Windows | `%LocalAppData%\cloison\` (profil local, pas le profil itinérant) |
  - **Droits** : fichier en 0600, répertoire en 0700, écriture atomique. La CLI refuse de lire comme d'écrire si le fichier ou son répertoire est accessible à d'autres, n'appartient pas à l'utilisateur ou est un lien symbolique ; elle ne corrige rien d'elle-même. Sous Windows, la protection est celle des ACL du profil ; elle n'est pas contrôlée.
  - **`logout`** : révoque le jeton côté API, puis supprime le fichier. Si l'API est injoignable, le fichier est supprimé quand même et la CLI le dit : le jeton expire alors de lui-même.
- **Sorties** : invites et messages sur la sortie d'erreur ; `-json` rend la réponse brute de l'API sur la sortie standard. Le jeton n'est jamais affiché.

## tunnelrules : règles de pare-feu automatiques par tunnel (ADR-0034)

Paquet `internal/tunnelrules`. Il dérive, de l'intention d'un tunnel, ses règles pf automatiques. Il ne fait que calculer : texte de chaque ancre, arguments de `pfctl`, objets de la section « Automatiques ». L'application revient à `internal/tunnelapply` et au helper privilégié `cloison-pfd` (voir plus bas).

- **Côté Enclave, sur le chiffré** : une ancre par tunnel, `cloison/enclaves/<id>/tunnels/<id>`, appelée par `rdr-anchor` et `anchor "cloison/enclaves/<id>/tunnels/*"` avant les règles saisies. Chargement atomique : `pfctl -a <ancre> -f -`.
- **Identifiants** : l'Enclave et le tunnel portent chacun un identifiant numérique incrémental (`system` 0, `mgmt` 1, `edge` 2, ADR-0025) et un UUID. Seuls les identifiants numériques entrent dans les chemins d'ancre ; l'UUID sert au nom haché des alias, aux objets et à l'audit. Un tunnel sans identifiant, ou deux tunnels de même identifiant, sont refusés.
- **Alias des sources** : table `tun_<nom>`, nom réduit à `[a-z0-9_]`, 31 caractères au plus. Trop long, ou en collision dans l'Enclave, le nom reçoit 6 chiffres hexadécimaux du SHA-256 de l'UUID. Mise à jour sans rechargement : `pfctl -a <ancre> -t <alias> -T replace -f -`, un préfixe par ligne.
- **Ouvertures** :
  - UDP : ESP, UDP 500 et 4500 ;
  - TCP : 4500, et en option un Port Forward (`rdr` du port choisi vers 4500, filtré par la même règle 4500) ;
  - sortant vers le pair pour un tunnel de site à site seulement.
- **Mode ANY** (`remote: ["*"]`), nomade seulement : `max-src-states`, `max-pkt-rate` et, en TCP, `max-src-conn`, `max-src-conn-rate` avec une table `overload` (`ovl_<nom>`) rejetée et journalisée, purgée par `pfctl -T expire`. Valeurs par défaut **proposées**, dans `DefaultLimits`.
- **Sonde** : echo-request vers `203.0.113.254` (surchargeable par Enclave), débit limité, dans l'ancre `cloison/enclaves/<id>/perimeters/<id>/probes/<id du tunnel>`, sous le Perimeter `default`. Le segment `probes` est **proposé**.
- **Refus à la déclaration** : ANY de site à site, `*` mêlé à d'autres sources, route par défaut, famille d'adresses différente de la terminaison, nom DNS non résolu, Port Forward en UDP, vers 4500 ou sur un port déjà pris, UUID ou nom d'Enclave invalides.
- **Injection** : le nom affiché du tunnel n'entre jamais dans le texte pf. Seuls l'UUID validé, des adresses analysées et des noms de table réduits y figurent.
- **Longueur des ancres** : `pfctl -a` n'admet que 63 caractères pour le chemin entier (relevé sur FreeBSD 15.2), et un UUID en prend 36. Les chemins en identifiants numériques tiennent en 52 caractères avec des identifiants de cinq chiffres ; au-delà de 63, la déclaration est refusée. Le nom de l'Enclave n'entre plus dans le chemin.
- **Nombre d'ancres** : pf en admet 512 par défaut, et chaque tunnel en prend deux. `AnchorLimit` calcule la limite à demander (`set limit anchors`) : 512 jusqu'à 240 tunnels, puis le multiple de 512 supérieur, jusqu'à 16 384 (8 176 tunnels). Au-delà, la déclaration est refusée (ADR-0034, révision du 2026-12-24, § 3).

Les fichiers de référence de `internal/tunnelrules/testdata/` couvrent quatre cas : UDP de site à site, UDP nomade ANY, TCP nomade ANY avec Port Forward 443, TCP de site à site en IPv6. On les régénère avec `go test ./internal/tunnelrules -run TestGolden -update`. Il faut ensuite les relire, puis vérifier leur syntaxe sur un FreeBSD de test, module pf chargé, filtrage désactivé :

```
pfctl -n -a cloison/edge/tunnel/test -f internal/tunnelrules/testdata/<fichier>.pf
```

## Application des règles automatiques (ADR-0034)

Trois paquets, sans privilège. Seul `cloison-pfd` (dépôt helpers) touche à pf, et il refuse tout ce que le générateur n'écrit pas.

- **`internal/pfd`** : client de `cloison-pfd` sur son socket Unix. Une requête par connexion : `CHECK` (analyse par `pfctl -n`), `LOAD` (chargement atomique d'une ancre), `FLUSH`, `REPLACE` (contenu d'un alias), `EXPIRE` (purge d'une table overload), `LIMIT anchors`.
- **`internal/peerdns`** : résolution des pairs désignés par un nom DNS. La bibliothèque standard ne rend pas la durée de vie d'une réponse : le paquet porte un client réduit aux requêtes A et AAAA, en UDP puis en TCP si la réponse est tronquée. Il interroge le résolveur de la plateforme (ADR-0031), qui valide DNSSEC ; il ne valide rien lui-même.
- **`internal/tunnelapply`** : le `Manager` d'une Enclave.
  - `Apply` reçoit les tunnels déclarés. Il résout les noms, fait générer les règles, les fait toutes analyser par `pfctl -n`, puis charge les ancres nouvelles ou modifiées et vide celles des tunnels disparus. Une déclaration incohérente est refusée et rien n'est appliqué : nom qui ne se résout pas, adresse résolue que le générateur refuse, règles que `pfctl` n'accepte pas, trop de tunnels.
  - `Run` tient les alias à jour : chaque nom est résolu de nouveau à l'expiration de sa durée de vie, dans la famille de la terminaison (IPv4 ou IPv6), et l'alias est remplacé sans recharger les règles. Il purge aussi les tables overload, chaque minute.
  - **Durée de vie** : bornée entre 30 s et 1 h. **Échec de résolution** : les adresses connues restent dans l'alias, sans durée maximale ; un nouvel essai suit après 30 s, délai doublé à chaque échec jusqu'à 10 min ; un `NXDOMAIN` est traité comme une panne (ADR-0034, révision du 2026-12-24, § 4 et § 5).
  - **Alerte** : au troisième échec consécutif d'un nom (valeur **proposée**, `AlertAfter`), une alerte `tunnel.alias.stale` est émise, une seule par panne : niveau `LOG_ALERT`, champ `level=alert`, distincte des lignes d'information `tunnel.alias.resolve_failed` de chaque essai. La fin de la panne donne `tunnel.alias.recovered`.
  - **Limite des ancres** : relevée par `LIMIT anchors` avant le premier chargement qui la dépasse, jamais abaissée, redemandée à chaque `Apply`.
  - **Audit** : `tunnel.rules.loaded`, `.flushed`, `.refused`, `.failed` ; `tunnel.alias.resolved`, `.updated`, `.address` (une ligne par adresse ajoutée ou retirée), `.resolve_failed`, `.stale`, `.recovered` ; `pf.limit.anchors`. Chaque ligne désigne l'Enclave et le tunnel sous leurs deux notations : `enclave_id`, `enclave_uuid`, `parent_id`, `parent_uuid`.
  - `Automatic` rend les objets automatiques par parent, pour les routes `…/automatic` ; l'Enclave et le tunnel s'y désignent par identifiant numérique ou par UUID.

`cloison-apid` n'instancie pas encore le `Manager` : il n'y a pas encore de déclaration de tunnels dans l'API. `GET /v0/automatic` rend donc une liste vide, et les routes par Enclave répondent 404.

## Cache scellé : `internal/seal` (ADR-0015, A3)

Hiérarchie DEK → KEK → facteur de scellement. Destiné à passer dans `cloison-secretd` (#9).

- **Clés** : la DEK (32 octets) chiffre les objets ; la KEK (32 octets, tirée au hasard, propre à l'appliance) chiffre la DEK ; chaque facteur scelle la KEK, un seul suffit à ouvrir.
- **Algorithmes** : AES-256-GCM à nonce aléatoire, clés dérivées par HKDF-SHA-384 avec un pepper compilé fixe (séparation des usages, jamais une clé à lui seul) et un libellé par usage. Chaque objet est lié à son nom.
- **Rotation de la KEK** : deux emplacements numérotés (courant, précédent). Une rotation rechiffre la seule DEK ; si le cache s'ouvre par la KEK précédente, la courante est remplacée.
- **Facteurs** : KEK locale (fichier 0600, Flex seulement, refusée en Locked) ; opérateur (phrase de passe étirée par Argon2id, RFC 9106, puis HKDF ; Argon2id n'est pas approuvé FIPS 140-3 et ne sert qu'à dériver la clé de déverrouillage). TPM, pair du cluster et Transit : interface seulement.
- **Sur disque** : `keystore.json` (format versionné : DEK chiffrée, KEK scellées) et `objects/`, en 0600 dans des répertoires 0700, par écriture atomique. Rien en clair. Les clés en mémoire sont effacées au mieux.

## Mini-PKI : `internal/pki` (ADR-0026, A23)

ECDSA P-384 et SHA-384 seulement. Clés et état dans le cache scellé (`pki.state`). Destinée à passer dans `cloison-secretd` (#9).

| Autorité | Durée | Rôle et contraintes |
|---|---|---|
| Racine | 10 ans | longueur de chemin 1 ; ne signe que les intermédiaires et les CRL |
| « services » | 2 ans | serveurs de l'appliance (serverAuth, clientAuth pour les nœuds) ; contraintes de noms critiques : noms et plages de `-hosts`, `cloison.internal` ; aucune adresse si aucune n'est déclarée |
| « identités » | 2 ans | clients (clientAuth seulement) ; contraintes excluant tout nom DNS et toute adresse |
| « déverrouillage » | 2 ans | point de déverrouillage en mode dégradé (A4.4), mêmes contraintes que « services » |

- **Émission** : serveurs 90 jours (paire générée sur l'appliance, ou demande PKCS #10) ; automatisation mTLS 24 h au plus ; nomades 1 an ; déverrouillage 30 jours (proposé). Une demande doit porter une clé P-384 signée en ECDSA-SHA384, signature vérifiée ; ses noms sont ignorés. Numéros de série de 128 bits aléatoires, SKID en SHA-256 (RFC 7093). Chaque certificat est vérifié depuis la racine seule avant d'être rendu ; une feuille ne dépasse pas son intermédiaire.
- **Révocation** : registre des certificats « identités », révocation par numéro de série, CRL signée par « identités », numéro croissant, 7 jours de validité ; les certificats expirés en sortent.
- **Renouvellement** : `NeedsRenewal` (dernier tiers de la vie) ; les intermédiaires sont recertifiés avec la même clé, les certificats émis restent valables.
- **Audit** : initialisation (empreinte de la racine), chaque émission, renouvellement, révocation et CRL.

## Contrôles

- CI (Linux) :
  - `gofmt` ;
  - dépendances limitées à `golang.org/x`, vérifiées et vendorisées (`go mod vendor` sans écart) ;
  - `go vet` pour Linux et FreeBSD, flavor Locked comprise ;
  - `go test -race`, puis les tests avec l'étiquette `locked` ;
  - compilation statique pour FreeBSD ;
  - compilation de la CLI pour Linux, FreeBSD, macOS et Windows.
- Bout en bout ([test/e2e](test/e2e/e2e_test.go)) : en root sur un FreeBSD de test (builder du banc), jamais sur l'appliance. Le test utilise le vrai `cloison-authd`, PAM, `pam_cloison_totp` et de vrais comptes, puis supprime tout :

  ```
  go build -tags e2e -o cloison-e2e ./cmd/cloison   # binaire de test : -stdin compilé
  E2E_HELPERS=/chemin/helpers E2E_APID=/chemin/cloison-apid \
    E2E_RELAYD=/chemin/cloison-relayd E2E_CLI=/chemin/cloison-e2e E2E_CLI_SHIPPED=/chemin/cloison \
    go test -tags e2e -count=1 ./test/e2e
  ```

  Deux parcours :
  - `TestEndToEnd` : l'API par son socket, comme le ferait le relais (#19) ;
  - `TestCLIThroughRelay` : le binaire `cloison`, sans privilège, à travers `cloison-relayd` (#24). Il est sauté sans `E2E_RELAYD` et `E2E_CLI`. `E2E_CLI` est un binaire de test, seul à lire les identifiants hors terminal ; avec `E2E_CLI_SHIPPED`, le test vérifie que le binaire livré s'y refuse.

  Les règles automatiques ont leur propre test, avec le vrai `cloison-pfd` et le vrai pf (module chargé, filtrage non activé, ancres sous `cloison/enclaves/64999` seulement) :

  ```
  E2E_HELPERS=/chemin/helpers go test -tags e2e -count=1 -run TestPfd ./test/e2e
  ```

## Reste à faire pour les règles automatiques

- **Déclaration des tunnels dans l'API**, puis câblage du `Manager` dans `cloison-apid` (socket de `cloison-pfd`, résolveur).
- **Une instance de pf par Enclave** (jail VNET) : un `cloison-pfd` par Enclave, ou un rattachement à la jail. La sonde vit dans le Perimeter `default`.
- **Points d'appel** (`anchor`, `rdr-anchor`) dans le jeu de règles principal de l'image (dépôt build), et `set limit anchors` repris dans `pf.conf` si la limite a été relevée.
- **Reprise après redémarrage** : l'état du `Manager` est en mémoire. Au démarrage, tout est rechargé, mais l'ancre d'un tunnel supprimé pendant l'arrêt n'est pas vidée (il faudra lister les ancres), et les dernières adresses connues d'un nom ne sont pas gardées (à conserver, ADR-0034, révision du 2026-12-24, § 6, pour ne pas bloquer un tunnel pendant une panne DNS).
- **Attribution des identifiants numériques** (incrémentaux, jamais réutilisés) : elle revient au magasin d'objets de l'API, à écrire ; le générateur et le `Manager` les reçoivent.
- **Résolveur** : `peerdns.Stub` interroge `127.0.0.1:53` par défaut ; l'accès de l'API, dans `system`, au résolveur de `mgmt` reste à définir.
- **Mesure des limites du mode ANY** sur le banc, et plafond de débit nomade (tâche future de l'ADR).

## Reste à faire pour la mini-PKI (#37)

- **Image** (dépôt build) : passer `-data` au lieu de `-cert` et `-key` dans le script rc, et dédier un dataset à la clé locale.
- **Déverrouillage** : facteur opérateur au démarrage (API, console), mode dégradé servi par l'intermédiaire « déverrouillage », TPM, pair, Transit ; rotation de la KEK à chaque version de l'OS et après restauration.
- **Émissions par l'API** (Certificates Administrators), publication de la CRL pour charon, rotation de clé des intermédiaires, racine signée par une PKI d'entreprise (A23 § 8).
- **Déplacement dans `cloison-secretd`** (#9).

## Reste à faire pour #19

- **Capsicum** une fois les sockets ouverts (`cloison-apid` et `cloison-relayd`). Il faut ouvrir à l'avance la liaison vers `cloison-authd` (`connectat`) et la sonde DNS, et servir les fichiers statiques depuis un descripteur (`os.Root`).
- **Installation dans l'image** (dépôt build) : utilisateurs, répertoires, scripts rc, pile PAM `cloison-api`.

## Licence

[BSD-2-Clause](LICENSE).
