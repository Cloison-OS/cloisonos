# cloisonos

Monorepo Go du plan de contrôle : API, CLI `cloison`, agents `cloison-init` et `cloison-secretd`, console, schéma déclaratif partagé. Go seul, binaires statiques. Bibliothèque standard, plus quelques dépendances, vendorisées (`vendor/`, ADR-0013).

**Dépendances** : il n'y a pas de politique générale. Chaque module est validé au cas par cas par le porteur, puis inscrit par son nom dans la liste que contrôle la CI ; aucun préfixe n'est admis en bloc, pas même `golang.org/x/`. Un module absent de la liste, dépendance transitive comprise, fait échouer la CI.

| Module admis | Usage |
|---|---|
| `golang.org/x/crypto` | `argon2`, pour le facteur « opérateur » du cache scellé |
| `golang.org/x/sys` | dépendance de `golang.org/x/crypto` (détection du processeur) |
| `go.yaml.in/yaml/v3` | analyse YAML de `cloison-init`, exécutée dans un processus sans privilège (validée le 2026-12-26) |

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
- **Certificat** : émis par `cloison-secretd` (voir plus bas), seul détenteur de la mini-PKI. L'API tire sa clé P-384 **en mémoire**, à chaque démarrage et à chaque renouvellement, et n'envoie qu'une demande PKCS #10 ; cette clé n'est jamais écrite, ni connue de `cloison-secretd`. L'API contrôle la chaîne reçue (sa clé, chaque signature, jusqu'à la racine) et la sert entière : feuille, intermédiaire et racine, dont la CLI tire la racine par son empreinte (voir la CLI plus bas).
  - **Aucun secret durable** dans ce processus : ni cache scellé, ni KEK, ni clé d'autorité. Un essai vérifie que le binaire n'embarque même pas leur code. `-data` (défaut `/var/db/cloison/api`, 0700) ne porte que la racine publique (`root.crt`, ou `-root-cert`), pour la CLI et les profils ; si elle change, alerte `tls.root.changed`.
  - **Écriture interrompue** par une coupure de courant : au démarrage, avant toute écriture, l'API efface de `-data` les fichiers temporaires (`.tmp-` suivi d'un nombre) restés d'un arrêt brutal. Fichiers ordinaires seulement ; un échec est journalisé et n'empêche pas le démarrage.
  - **Renouvellement à chaud**, sans coupure : au dernier tiers de la vie du certificat (contrôle chaque minute), ou si la chaîne a changé (relue chaque heure). `cloison-secretd` absent ou en panne : l'API sert son certificat courant et réessaie avec recul (0,5 s à 30 s) ; alerte `tls.certificate.unavailable` dès le premier échec, puis chaque heure et à l'échéance du certificat (`serving` : `valid`, `invalid` ou `none` ; `not_after`), et `tls.certificate.recovered` à la reprise. Le certificat vaut 7 jours : une panne qui dure plus de 2,3 à 7 jours, selon son âge, le laisse expirer ; les clients refusent alors l'API, qui se rétablit seule dans les 30 s environ qui suivent le retour de `cloison-secretd`. Au démarrage, elle attend son premier certificat avant d'ouvrir son socket.
  - **Flavor** : elle a une seule source, le fichier `/etc/cloison/flavor` (`-flavor`, paquet `internal/flavor`) : absent, illisible ou douteux, elle est Locked. Un binaire compilé avec l'étiquette `locked` est Locked quel que soit le fichier. `GET /api/v0/status` rend cette flavor, et non plus la variante d'`os-release`, qui n'est qu'un affichage.
- **Identifiants** : vérifiés par `cloison-authd` (dépôt helpers), seul composant privilégié. Seuls les membres de `cloison-admin` sont admis ; le compte initial est refusé (console seulement).
- **Appliance non initialisée** (B29, #17) : tant que le compte initial n'est pas créé sur la console (marqueur `/var/db/cloison-console/initialized` absent ou douteux, `-initialized`, paquet `internal/initstate`), l'API répond **503 `not_initialized`** (erreur RFC 9457, `Retry-After: 30`) à toute requête sur ses routes, route inconnue comprise, avant tout traitement : `cloison-authd` n'est jamais interrogé. Seuls les fichiers statiques de l'interface web restent servis, pour qu'elle affiche cet état (A37, proposé). Elle s'ouvre seule dès que la console pose le marqueur (relu à chaque requête et toutes les 5 s, `api.opened` à l'audit), et le reste jusqu'au redémarrage.

Toutes les routes sont sous **`/api/v0/`** (révision A32 de l'API, #46 ; [référentiel des routes](https://github.com/Cloison-OS/docs/blob/main/docs/architecture/api-routes.md)) ; tout chemin sous `/api/` relève de l'API, le reste de l'interface web, servie à la racine. Les anciennes routes `/v0/…` sont retirées sans alias (`v0` reste instable jusqu'au MVP, ADR-0038). Chemins, codes d'erreur et forme des erreurs : paquet `internal/apiv0`, commun au serveur, à la CLI et aux tests de bout en bout.

| Route | Rôle |
|---|---|
| `POST /api/v0/session` | `{user, password, code}` (TOTP ou code de secours) → jeton de 15 min (60 au plus), non renouvelable ; `transport: "cookie"` pour l'interface web (voir plus bas) |
| `DELETE /api/v0/session` | déconnexion |
| `GET /api/v0/whoami` | compte, second facteur utilisé, expiration |
| `GET /api/v0/status` | **publique** : état de santé minimal sans session ; avec une session, version, flavor, heure (synchronisation du noyau, ADR-0030), résolveur DNS (validation DNSSEC, ADR-0031), identifiant de machine et UUID de la machine virtuelle (voir « Route d'état ») |
| `GET /api/v0/enclaves`, `GET /api/v0/enclaves/{enclave}` | Enclaves, en lecture seule (A46, voir « Enclaves et interfaces ») |
| `GET /api/v0/interfaces`, `GET /api/v0/interfaces/{interface}` | interfaces : Enclave d'attribution, état, adresses, cases (`spec`) |
| `PATCH /api/v0/interfaces/{interface}` | cases de l'interface (ADR-0037, voir « Classes d'adresses ») |
| `GET /api/v0/enclaves/{enclave}/aliases`, `GET /api/v0/enclaves/{enclave}/aliases/{alias}` | alias de la plateforme ; en lecture seule hors de `system` |
| `PATCH /api/v0/enclaves/system/aliases/{alias}` | membres d'un alias modifiable, ou retour aux valeurs d'origine |
| `GET /api/v0/enclaves/automatic` | objets automatiques (alias et règles en lecture seule), regroupés par parent (ADR-0034), et règles de chaque Enclave (`rules`) |
| `GET /api/v0/enclaves/{enclave}/automatic` | ceux d'une Enclave |
| `GET /api/v0/enclaves/{enclave}/tunnels/{tunnel}/automatic` | ceux d'un tunnel |
| `GET /api/v0/openapi.json` | spécification OpenAPI 3.1 de l'API (ci-dessous), après authentification, Flex comme Locked |

**Spécification OpenAPI 3.1** (#45, ADR-0038) : [`apispec/openapi.json`](apispec/openapi.json), versionnée, embarquée dans `cloison-apid` et servie telle quelle à `GET /api/v0/openapi.json`. Elle n'est jamais écrite à la main : `go generate ./apispec` la produit depuis le code Go, à partir de la table des routes (`internal/api/routes.go`, la même que celle qu'enregistre le routeur) et des schémas déclarés à côté des types (méthode `Schema`, paquet `internal/schema` : contraintes par champ, objets fermés, ADR-0041), ceux-là mêmes qu'applique le validateur strict des corps (#66, plus bas). Elle fait foi pour les schémas ; le référentiel des routes, pour les statuts. Test de conformité (`internal/api`, en CI) : fichier identique à celui que produit le générateur, document OpenAPI 3.1 valide (contrôle structurel du paquet `internal/openapi`, sans dépendance), routes enregistrées et routes de la spécification identiques, codes d'erreur, statuts et `type` identiques à ceux d'`internal/apiv0`, et toute réponse rendue pendant les tests déclarée pour sa route. L'interface web (`GET /` et ses fichiers) reste hors de la spécification. Après toute modification d'une route ou d'un type de corps :

```sh
go generate ./apispec
```

**Route d'état** (A38.2, #57, paquet `internal/status`) : sonde des passerelles et des répartiteurs de charge.

- **Sans session** : `{"status":"healthy","name":"gw1","components":{"dns":"healthy","ntp":"healthy"}}` et rien d'autre ; `name` est le nom court, jamais le nom complet. **Avec une session** : le détail en plus. Une session présentée mais inconnue, expirée ou mal formée reçoit `401`, jamais l'état minimal.
- **Codes** : `200` si `healthy` ou `degraded` ; `503` si `unhealthy`, avec le corps JSON de l'état (`application/json`) et `Retry-After: 30`. Le `503 not_initialized` s'en distingue par son type (`application/problem+json`) et son `code`.
- **Composants**, tous clés ; `enclaves` ne figure que dans le détail, et seulement si l'appliance a un état des Enclaves, mais compte dans l'état global. `unhealthy` désigne un défaut **du nœud lui-même** ; une panne extérieure (résolveurs DoT, serveurs NTS, réseau amont) donne au pire `degraded`, donc `200`, quelle que soit sa durée : elle ne sort pas tous les nœuds d'un pool en même temps.

  | Composant | `healthy` | `degraded` | `unhealthy` |
  |---|---|---|---|
  | `dns` | réponse validée par DNSSEC | réponse non validée, `SERVFAIL`, résolution sans réponse ; résolveur local muet depuis moins de 2 min | résolveur local muet depuis 2 min |
  | `ntp` | horloge synchronisée (noyau) | non synchronisée ou état inconnu ; démon de temps arrêté depuis moins de 2 min | démon de temps arrêté depuis 2 min |
  | `enclaves` | toutes en place | Enclave en échec depuis moins de 2 min ; fichier d'état périmé, invalide, incomplet ou disparu | au moins une Enclave en échec depuis 2 min |

  État global : `unhealthy` si l'un l'est, `healthy` si tous le sont, `degraded` sinon. Chaque changement est journalisé (`status.changed`).
- **Mesures** : le nom sondé (`-dns-probe`), puis, s'il reste sans réponse, `localhost` sans récursion, qu'unbound sert lui-même : seul ce second silence met le résolveur local en cause. Démon de temps : connexion au socket d'observation de ntpd-rs (`-ntp-socket`, défaut `/var/run/ntpd-rs/observe`, ouvert à tous en lecture) ; socket absent ou connexion refusée, il est arrêté ; tout autre échec ne prouve rien et ne compte pas.
- **Coût borné** : les relevés se font en arrière-plan, toutes les 10 s ; une requête lit le dernier, sans sonde, sans `cloison-authd`, sans toucher à la limite des connexions.
- **Réglages** (options du démon, posées par `rc.conf` ; toute autre valeur empêche le démarrage) :

  | Réglage | Option | Valeurs |
  |---|---|---|
  | `status.unhealthy_code` | `-status-unhealthy-code` | `503` (défaut), `200` |
  | `status.public` | `-status-public` | `true` (défaut) ; `false` : `204` sans corps à toute requête sans session |

- `-machine-id` (défaut `/etc/machine-id`) et `-vm-uuid` (UUID SMBIOS, lu par le script rc : l'utilisateur de l'API n'a pas accès à `kenv`) donnent les identifiants du détail.

**Enclaves et interfaces** (ADR-0025, A46, #38, paquet `internal/enclaves`) : lecture seule, cases des interfaces exceptées, avec une session ; toute autre méthode reçoit `405`. Source : le fichier d'état qu'écrit l'outil de création (`-enclaves`, défaut `/var/run/cloison/enclaves/state.json`, paquet `internal/enclavestate`), relu à chaque requête et contrôlé en entier, une partie de son contenu venant des jails.

- **Aucun constat pour ce démarrage** (image sans Enclaves, création pas encore passée, ou fichier relevé pendant un autre démarrage) : `system`, `mgmt` et `edge` sont rendues à l'état `unknown` ; les interfaces ne sont pas connues, `503 enclaves_unavailable` plutôt qu'une liste vide. **Fichier illisible ou invalide** : `503 enclaves_unavailable` sur les quatre routes, cause au journal (`status.changed`, `enclaves_cause`).
- **Fichier périmé** : son `boot_id` diffère du `kern.boot_id` du noyau, lu au lancement de l'API. Rien n'en est rendu, pas même un échec. Un `boot_id` absent, d'un côté ou de l'autre, ne permet pas de comparer : le fichier est lu. L'outil relève l'état chaque minute ; `observed_at` donne la date du dernier relevé.
- **UUID, sélecteur (`selector`, un seul champ : `by_order`, `by_name`, `by_mac` ou `by_address`) et origine (`source`)** : rendus si le fichier les donne, absents sinon ; ni sélecteur ni origine pour le lien entre Enclaves. Une Enclave se désigne par nom, UUID ou identifiant ; une interface, par nom ou UUID. UUID sans correspondance : `404` si l'API connaît ceux de tous les objets, `503 enclaves_unavailable` sinon (UUID manquant, Enclave sans constat, ou, pour une interface, Enclave en échec) : un client qui a l'UUID pour clé ne croit pas à une suppression.
- **Pagination** (A32.19) : `?limit=` (100 par défaut, 1 000 au plus), `?cursor=` (`next_cursor` de la page précédente). Ni filtre ni tri pour l'instant ; tout autre paramètre : `400 invalid_parameter`.
- **Cases** (`spec`) : celles en vigueur, seul champ modifiable ; absentes pour un lien, et si rien n'est publié depuis le démarrage. Voir « Classes d'adresses ».

**Désignation** (A32.1 à A32.4, paquet `internal/naming`) : un objet se désigne dans son parent par son **nom**, son **UUID** (forme longue de 36 caractères ou courte de 32, majuscules admises en entrée) ou son **identifiant numérique** (décimal sans zéro de tête, 0 à 65 535 pour les Enclaves et les tunnels, qui portent une ancre pf). `/api/v0/enclaves/edge/tunnels/paris/automatic`, `/api/v0/enclaves/2/tunnels/117/automatic` et `/api/v0/enclaves/<uuid court>/tunnels/<uuid>/automatic` peuvent désigner la même ressource ; les réponses rendent toujours l'UUID en forme longue, en minuscules, et l'audit porte identifiant et UUID. Un nom compte 1 à 31 caractères (minuscules, chiffres, `-`, `_`), commence par une lettre et n'est jamais un mot réservé (`automatic`, `status`, et les noms des collections : `enclaves`, `interfaces`, `aliases`, `tunnels`, `clients`, `perimeters`, `bindings`, `service-accounts`, `certificates`) : les trois formes ne se recouvrent jamais. Désignation illisible : `400 invalid_reference` ; mot réservé : `400 reserved_name` ; objet inconnu : `404`.

**Erreurs** (RFC 9457) : `application/problem+json`, `{type, title, status, detail, code, errors?, max_bytes?}`. `type` est l'URI propre au code (`https://cloison-os.fr/api/problemes/<code>`, base proposée), ou `about:blank` pour les erreurs génériques sans information complémentaire (`not_found`, `method_not_allowed`). Le membre `code` est stable et fait foi pour les clients, qui ne lisent jamais `type` ; `errors` désigne les champs fautifs du corps (`pointer`, `#/transport`) ou les paramètres (`parameter`, `enclave`). En-têtes conservés : `WWW-Authenticate` (401), `Allow` (405), `Retry-After` (429, 503 `not_initialized`).

| Statut | `code` |
|---|---|
| 400 | `invalid_body` (corps refusé par l'analyse stricte, champ inconnu), `invalid_field` (valeur refusée par le schéma), `invalid_parameter`, `invalid_header` (en-tête `CloisonOS-*` non admis), `invalid_reference`, `reserved_name` |
| 401 | `unauthenticated`, `invalid_token`, `authentication_failed` |
| 403 | `csrf_failed` |
| 404, 405 | `not_found`, `method_not_allowed` |
| 413, 415 | `payload_too_large` (avec `max_bytes`, la limite dépassée), `unsupported_media_type` (`application/json` exigé) |
| 429 | `too_many_attempts` |
| 503 | `not_initialized` (appliance non initialisée), `auth_unavailable` (`cloison-authd` indisponible), `enclaves_unavailable` (état des Enclaves absent, périmé, invalide, ou sans l'UUID demandé) |

**Tailles des corps** (A32.20) : 4 Kio pour la session, 64 Kio pour un objet, 2 Mio pour une opération groupée ; au-delà, `413 payload_too_large`. Avant le routage et l'authentification, sur tout chemin (API et interface web) : **64 Kio au plus sans en-tête de groupe** ; seuls `CloisonOS-API-Force-Create: true` ou `CloisonOS-API-Force-Delete: true` (A32.13) ouvrent la limite, jusqu'au **plafond absolu compilé de 2 Mio**. Refus sur la seule longueur annoncée, sinon lecture coupée à la limite (`Content-Length` absent ou faux compris) ; ce contrôle passe avant le `503 not_initialized`. Un en-tête de groupe sur une route qui n'en admet pas n'ouvre rien : la limite de la route s'applique.

**Corps JSON stricts** (ADR-0041, #66). Un seul point d'entrée, appelé par la table des routes avant tout gestionnaire (`internal/api/body.go`) ; le gestionnaire ne reçoit que la valeur validée et ne lit jamais le corps :

1. **lecture** bornée par la taille de la route (`413`) ; `Content-Type: application/json`, seul `charset=utf-8` toléré (`415`) ;
2. **analyse I-JSON** (RFC 7493, paquet `internal/ijson`, bibliothèque standard seulement) et **forme canonique** (RFC 8785), en une passe : UTF-8 valide sans BOM, substitut isolé ni non-caractère ; octet nul, clé en double (même échappée), `__proto__`, `constructor`, `prototype` et clé hors de `^[a-z][a-z0-9_]{0,62}$` refusés ; entiers décimaux de ±(2^53-1), sans exposant ni `-0` ; 16 niveaux, 64 clés par objet, 1 000 éléments par tableau (opération groupée : le tableau de premier niveau n'est borné que par la taille du corps) ;
3. **schéma de la route** (`schema.Validator`, les déclarations d'où vient la spécification) sur la forme canonique : champ inconnu, type, `null`, champ obligatoire, énumération sensible à la casse, motif, bornes. La longueur d'une chaîne se compte en **octets UTF-8**, comme dans `cloison-authd` (`x-cloison-max-bytes` dans la spécification) : une valeur admise n'est jamais tronquée ensuite ;
4. **décodage** de la forme canonique seule, puis effacement des deux zones (elles peuvent porter une phrase de passe).

Refus : `400 invalid_body` (points 2 et champ inconnu) ou `400 invalid_field` (valeur), champ fautif dans `errors[].pointer`, **jamais la valeur** ; le nom d'une clé refusée est échappé, et omis au-delà de 63 octets. Les refus de structure vont à l'audit, sans nom de champ ni valeur : `event=request.refused cause=… route=… origin=… [user=…]`, `cause` parmi `duplicate_key`, `nul_byte`, `too_deep`, `too_many_keys`, `too_many_items`, `invalid_key`, `prototype_key`, `unknown_field`. `POST /session` : un corps mal formé est refusé avant le compteur d'échecs et `cloison-authd`, sur sa seule forme, la même réponse que le compte existe ou non ; un corps bien formé garde le `401` indistinct et le délai plancher.

Pour une nouvelle route à corps : déclarer `request` et `maxBody` dans la table, le schéma à côté du type, et lire la valeur par `received[T](r)`.

**Règles de connexion** :
- Les échecs reçoivent tous la même réponse (401), avec un délai plancher de 1,5 s : on ne peut savoir ni le motif ni si le compte existe. Le motif réel va à l'audit.
- La limitation compte 10 échecs par 5 min, par origine et par compte saisi. Au-delà, l'API répond 429, sans interroger `cloison-authd`.

**Audit** : journal `LOG_AUTH`, au format `event=… clé=valeur`. Il ne contient jamais de phrase de passe, de code ni de jeton. Côté serveur, seule l'empreinte SHA-256 des jetons est gardée.

**En-têtes** : HSTS, CSP fermée (`default-src 'none'`), `no-store`, `nosniff`, `no-referrer`, sur tout chemin sous `/api/`.

**En-têtes propres à CloisonOS** (A43) : standard quand une norme existe, sinon `CloisonOS-<DOMAINE>-<Nom>`, jamais `X-` (RFC 6648) ; noms insensibles à la casse. Un client n'envoie que `CloisonOS-API-Force-Create`, `CloisonOS-API-Force-Delete` (opérations groupées) et `CloisonOS-API-CSRF-Token` (session par cookie). Tout autre en-tête `CloisonOS-*` (ou `CloisonOS_*`), `CloisonOS-HTTP-*` et `CloisonOS-ALLOY-*` réservés à nos services compris, ou l'un des trois répété, reçoit `400 invalid_header` (son nom dans `errors[].parameter`, jamais sa valeur), sur tout chemin, après le contrôle des tailles et avant le `503 not_initialized`, le routage et l'authentification. `CloisonOS-API-Version` reste refusé tant que les révisions ne sont pas servies (#72). Les anciens noms `X-Force-Create`, `X-Force-Delete` et `X-CSRF-Token` n'ont plus aucun effet (sans alias). CORS jamais ouvert (aucun `Access-Control-*`, jamais `Vary: Origin`) et aucune réponse compressée : vérifiés par les tests.

### Interface web (#22)

Squelette v0, hors MVP Flex : connexion, écran « appliance non initialisée » et page d'état en lecture seule, selon la mise en page de l'[ADR-0039](https://github.com/Cloison-OS/docs/blob/main/docs/decisions/ADR-0039-web-interface.md). L'interface est un client de l'API comme la CLI ([ADR-0038](https://github.com/Cloison-OS/docs/blob/main/docs/decisions/ADR-0038-api-reference-contract-first.md)) : elle n'a ni route ni format à elle.

- **Fichiers** : `internal/webui/static/`, embarqués dans `cloison-apid` (`go:embed`) et servis à la racine, derrière le même TLS (ADR-0025 § 5). HTML, CSS et modules ES natifs : pas de framework, pas de Node ni d'étape de construction, aucune ressource externe. Rien n'est lu sur le disque de l'appliance ; l'option `-web` disparaît.

  | Fichier | Rôle |
  |---|---|
  | `index.html` | tout le balisage : navigation latérale, barre d'état, vues de connexion, « non initialisée » et d'état |
  | `css/cloison.css` | styles, couleurs du kit de marque, thème clair ou sombre selon le système, densité, tiroir sur petite largeur |
  | `js/api.js` | client de l'API, **seul module qui connaît ses chemins** (constante `BASE`, `/api/v0`) ; erreurs lues au format RFC 9457 (`code`, `detail`) |
  | `js/app.js` | point d'entrée : choisit la vue selon l'état de l'appliance et la session |
  | `js/layout.js` | densité réglable, tiroir de navigation, barre d'état |
  | `js/login.js` | connexion en deux étapes (compte et phrase de passe, puis TOTP ou code de secours), une seule requête |
  | `js/status.js` | état de l'appliance (`status`) et session (`whoami`) |
  | `img/` | icônes du kit de marque (dépôt docs, `docs/brand`) |

- **Mise en page** (ADR-0039) : navigation latérale groupée (Supervision, Réseau, Système ; les sections dont les routes n'existent pas encore sont annoncées « à venir », sans lien), barre d'état permanente (nom court de l'appliance, flavor et version, heure, DNS, fin de session), contenu en cartes. Densité au choix, 16 px ou 14 px, gardée par le navigateur (`localStorage`, clé `cloison.densite`). Le mobile est une cible : sous 48 rem, la navigation devient un tiroir (bouton Menu, fermeture par Fermer, Échap ou le voile) et l'état tient sur une ligne à faire défiler ; aucune prise de focus ne fait défiler la page.
- **Appliance non initialisée** : tant que le compte initial n'est pas créé sur la console, les routes de l'API répondent `503 not_initialized`, mais les fichiers statiques de l'interface restent servis ; elle affiche alors « Appliance non initialisée », distinct de l'API indisponible, et revérifie toutes les 30 s.
- **Session** : `POST /api/v0/session` avec `transport: "cookie"` pose le cookie `__Host-cloison-session` (`Secure`, `HttpOnly`, `SameSite=Strict`, durée de la session, non renouvelable) et rend un jeton anti-CSRF (`csrf_token`) à la place du jeton de session, qu'aucun script ne peut lire. `GET /api/v0/whoami` rend ce jeton anti-CSRF à une page rechargée. Avec le cookie, toute méthode autre que `GET` et `HEAD` exige l'en-tête `CloisonOS-API-CSRF-Token`, sinon `403`. Le jeton Bearer reste le transport par défaut : rien ne change pour la CLI, et l'en-tête `Authorization` l'emporte sur le cookie.
- **Compte initial** : refusé comme par la CLI (console seulement), puisque `cloison-authd` écarte tout compte hors de `cloison-admin`.
- **En-têtes** : CSP sans `unsafe-inline` ni `unsafe-eval` (`default-src 'none'`, scripts, styles et images de l'origine seulement, `form-action 'none'`, `frame-ancestors 'none'`, `require-trusted-types-for 'script'`), `X-Frame-Options: DENY`, `Permissions-Policy`, en plus des en-têtes communs. Fichiers en `no-cache` avec `ETag`.
- **Tests** : `internal/webui` (service des fichiers, sources conformes à la CSP, accessibilité de base, chemins de l'API dans un seul module, garde-fous du mobile) et `internal/api` (cookie, anti-CSRF, compte refusé, en-têtes, fichiers servis avant l'initialisation).

## cloison-secretd : secrets de l'appliance (#9)

Seul détenteur du cache scellé, de la clé locale, de la KEK et des clés de la mini-PKI (ADR-0015, ADR-0026 A23 § 10). `cloison-apid`, exposée au réseau, ne peut que lui demander son propre certificat, par un socket Unix. Une API compromise n'obtient plus que des certificats au nom de l'appliance, tant qu'elle est compromise ; ni la racine, ni un intermédiaire, ni de quoi ouvrir le cache.

- **Privilèges** : démarre en root pour verrouiller la mémoire des clés (`security.bsd.unprivileged_mlock=0` sur l'appliance) et poser le socket ; passe ensuite sans retour sous son utilisateur (`-user`), puis en **mode capacité** (Capsicum) **avant de lire le premier secret** : plus de réseau, plus aucun fichier hors de ses deux répertoires, ouverts d'avance. Ni traçage ni vidage mémoire (`PROC_TRACE_CTL`, `RLIMIT_CORE`). Le journal est joint par `connectat(2)`, y compris après un redémarrage de syslogd (`internal/audit`).
- **Socket** (`-socket`, défaut `/var/run/cloison/secretd.sock`) : `0660`, à root et au groupe de l'API. L'identité de l'appelant vient du noyau (`LOCAL_PEERCRED`), jamais de lui.
- **Politique** : tout est refusé par défaut, à root comme aux autres ; seul l'uid de l'API (`-api-user`) a droit aux deux opérations ci-dessous. L'identité comprend l'Enclave, déduite du socket d'entrée (`LOCAL_PEERCRED` ne dit pas la jail) : un socket par Enclave plus tard (J2) ; aujourd'hui, `system` seule.
- **Protocole** (`internal/secretd`) : une requête par connexion, `CLOISON-SECRETD/1 <OPÉRATION> <longueur>\n<corps>`, puis fin d'écriture. Réponse `OK <longueur>\n<corps>`, `REFUSED <motif>` (rien n'a été exécuté) ou `ERROR <motif>`. Une seule écriture admise ; motifs en liste fermée, le détail d'un échec ne va qu'au journal.

  | Opération | Corps | Réponse |
  |---|---|---|
  | `API-CHAIN` | vide | intermédiaire « services » courant et racine (publics) |
  | `API-CERT` | demande PKCS #10 (clé P-384) | feuille, intermédiaire, racine ; noms, usages et durée fixés par `cloison-secretd`, ceux de la demande sont ignorés |

  Aucune opération ne rend une KEK, une DEK ni une clé privée. Bornes : en-tête 64 octets, corps 2 Kio, 5 s par connexion, 8 connexions à la fois, 120 requêtes et 20 émissions par 10 min et par appelant.
- **Répertoires**, 0700, à son seul utilisateur : `-data` (défaut `/var/db/cloison-secretd`) pour le cache scellé (`seal/`) et la racine publique que lit la console (`root.crt`) ; `-local-key-dir` (défaut `/var/db/cloison-secretd-key`) pour la clé locale, sur un dataset à elle seule.
- **Noms** (`-hosts`) : noms, adresses et plages de l'appliance. Ils forment les contraintes de noms de l'intermédiaire « services » (avec `cloison.internal`) et, hors plages, les noms du certificat de l'API (`api.cloison.internal` si vide). Donnés à `cloison-secretd` et non à l'API : celle-ci ne peut pas se faire certifier sous un autre nom. S'ils changent, l'intermédiaire est recertifié au redémarrage du démon, et l'API l'apprend dans l'heure, ou à son propre redémarrage.
  Avec les Enclaves, les adresses d'administration de `mgmt` s'y ajoutent, lues dans l'état des Enclaves (`-enclaves`) au démarrage ; si le relevé de `mgmt` est en échec, celles du dernier relevé réussi.
- **Rotation de la KEK** : au premier démarrage sous une autre version de l'OS (`VERSION_ID` de `-os-release`) ; la racine ne change pas. Un échec n'arrête pas le service : alerte, puis reprise chaque heure.
- **Locked** : la KEK locale seule est refusée ; aucun autre facteur n'étant encore disponible, le démon refuse de démarrer, en le disant. Un facteur ou un connecteur externe s'ajoute par l'interface `seal.Factor`.
- **Jamais recréé** : si aucun facteur n'ouvre un cache existant, le démon s'arrête sans y toucher ; l'autorité, que les clients épinglent, n'est jamais remplacée en silence.
- **Audit** (`LOG_AUTH`, `cloison-secretd`) : `secretd.started`, `secretd.operation` (chaque opération), `secretd.refused` (alerte ; connexions et débit : une ligne par 10 min), `secretd.refused_to_start` (alerte), `seal.*`, `pki.*`. Ni corps, ni clé, ni texte choisi par l'appelant.

## cloison-enclave : Enclaves par défaut (#38)

Outil lancé en root par rc, une fois, après `cloison-init` et avant tout réseau (ADR-0025, révision du 2026-12-28). Seul `watch` reste, sous `daemon(8)`. Il lit l'attribution de `cloison-init` (`interfaces.json`) et crée les jails VNET `mgmt` et `edge`. L'hôte (`system`) ne garde que `lo0`, sans adresse ni route.

| Commande | Rôle |
|---|---|
| `up` | crée les Enclaves ; déjà en place, relève seulement leur état |
| `down` | les défait : interfaces rendues à l'hôte, désactivées et sans adresse |
| `refresh` | relève l'état, contrôle pf en entier et remet en place un jeu altéré, relance un `dhclient` arrêté (cron, chaque minute) ; `-restart` : services rc relancés si les adresses d'administration changent d'un relevé réussi de `mgmt` à l'autre ; `-wait` : attend la fin d'une opération en cours, au lieu de lui laisser la place |
| `watch` | lance `refresh` dès que l'API a remplacé sa configuration réseau (service `cloison_watch`) |
| `devd` | expose à `mgmt` le socket de devd, à chaque démarrage du démon de temps (ADR-0030) |
| `rules` | affiche les règles pf que donnent l'attribution et la configuration enregistrée, sans rien appliquer |

- **Tout ou rien** : au premier échec, tout est défait, l'administration reste fermée, l'état porte la cause et le code de sortie vaut 1. pf filtre dans chaque jail avant qu'une interface y soit montée ; l'interface de `mgmt` est montée la dernière.
- **Racines** : une par Enclave (`-roots`), construite avec l'image et montée en lecture seule ; ni shell de service, ni écriture hors des répertoires d'état. `/dev/pf` n'y est jamais visible ; `/dev/bpf` ne l'est que le temps de lancer `dhclient`.
- **pf** : tout est refusé dans les deux sens, sauf TCP 443 et l'écho ICMP et ICMPv6 vers `mgmt` depuis les plages d'administration compilées (`mgmtnet`, ADR-0032), DHCP, la découverte des voisins IPv6, et en sortie de `mgmt` les seuls DoT (unbound), NTS et NTP (ntpd) vers les serveurs des ADR-0030 et ADR-0031. `edge` traduit ces flux et n'ouvre rien vers `mgmt`. Au niveau Ethernet, ne sortent que les paquets autorisés par ces règles, l'ARP et, sur une interface en DHCP, la diffusion IPv4.
- **Ordre du jeu** (ADR-0037, révision du 2026-12-29) : règles indispensables, puis classes d'adresses de chaque interface, puis, dans `edge`, points d'appel des tunnels (`rdr-anchor` et `anchor` `cloison/enclaves/2/tunnels/*`). Une source refusée par une classe n'atteint donc aucune règle de filtrage d'un tunnel, et les cases ne coupent pas les règles indispensables. Chaque règle porte son origine et sa raison d'être (`Tool.Rulesets`), pour être montrée telle quelle.
- **Classes** : cinq règles fixes et cinq tables par interface, `IF_<CLASSE>_<interface>`, vides quand la case est décochée ; étiquette `class:<interface>:<CLASSE>`. Voir « Classes d'adresses ».
- **Écho vers `mgmt`** : 20 demandes par seconde et par famille d'adresses, toutes sources confondues.
- **Limites de pf** : toutes écrites dans le jeu, celle des ancres comprise. Un rechargement garde la limite d'ancres si elle a été relevée.
- **Contrôle de chaque minute** : règles, traduction, filtrage Ethernet et contenu des tables sont comparés à ce que donne la configuration enregistrée, normalisé par le `pfctl` de la jail (`-nvf`).

  | Constat | Suite |
  |---|---|
  | écart, confirmé par une seconde lecture 2 s plus tard | alerte `enclave.pf.drift`, rechargement, `enclave.pf.restored` |
  | table seule en écart, et configuration changée depuis le dernier contrôle | rechargement, `enclave.pf.updated`, sans alerte |
  | lecture en échec | rien n'est coupé ; alerte `enclave.pf.unchecked`, une par cause ; repris au relevé suivant |
  | rechargement en échec | Enclave en échec, sans coupure ; repris au relevé suivant |
  | écart toujours là après trois rechargements réussis | interfaces de l'Enclave coupées |
  | pf inactif, refus par défaut ou filtrage Ethernet absent | interfaces de l'Enclave coupées, sans rechargement |

  Le contenu des ancres de tunnel, les limites et les options ne sont pas comparés.
- **Application immédiate** : toute la configuration réseau de l'API (adressage, alias, cases, Perimeters, suppressions comprises) tient dans un fichier, qu'elle remplace par renommage. `watch`, root dans l'hôte, surveille son répertoire (`kqueue`) et lance le même `refresh` que cron.
  - Le remplacement est le signal : il ne porte aucune donnée, et l'API n'a rien de plus à joindre. `watch` ne lit pas le fichier ; `refresh` refait tous les contrôles.
  - Une seconde d'attente d'abord : la réponse de l'API part avant que son adresse change, et les écritures voisines ne font qu'un relevé. Quatre secondes de repos ensuite : une rafale donne un relevé toutes les cinq secondes environ, pas plus.
  - Un seul relevé à la fois (verrou de l'outil). Un changement fait pendant un relevé en demande un autre. Un relevé commencé va à son terme, même si `watch` s'arrête.
  - `watch` arrêté : le relevé de chaque minute applique. À son départ, il en lance un.
- **Lien** : `epair0`, `192.0.0.0/29` et un réseau ULA. Sans interface dans `edge` (une seule carte), les mêmes flux sortent par la passerelle de `mgmt`.
- **Réseau piloté par l'hôte** : `pfctl`, `ifconfig`, `route`, `sysctl` et `dhclient` agissent dans une jail sous l'identité d'audit 64001, que seul l'hôte peut poser et que le module `mac_cloisonpf` exige (dépôt build). Une Enclave ne change donc ni ses règles, ni ses interfaces, adresses et routes, ni ses sysctl. Depuis l'hôte, en dépannage : `setaudit -U -a 64001 ifconfig -j edge …`.
- **Contrôle à la création** : `filtertunnel` vaut 1 en IPv4 et en IPv6 (pf voit ce qu'IPsec a déchiffré), et `lo0` calcule ses sommes de contrôle (`-txcsum -txcsum6`). Sinon, aucune Enclave n'est gardée.
- **Ressources bornées** : les ressources de chaque Enclave ont un plafond, posé par l'hôte avec `rctl(8)` dès la création de la jail, avant tout processus, puis relu. Une Enclave ne peut ni le lire, ni le changer. Limites impossibles à poser ou relues différentes : aucune Enclave. Le noyau doit démarrer avec `kern.racct.enable="1"` (`loader.conf`, dépôt build). Les limites portent sur le nom de la jail et lui survivent : une Enclave refaite retire d'abord celles de la précédente. Consommation, depuis l'hôte : `rctl -hu jail:edge`.

  | Plafond | `edge` | `mgmt` |
  |---|---|---|
  | mémoire résidente (`memoryuse:sigkill`) | 256 Mo | 1536 Mo |
  | mémoire anonyme et partagée réservée (`swapuse:deny`) | 256 Mo | 1536 Mo |
  | processus (`maxproc:deny`) | 128 | 256 |
  | descripteurs (`openfiles:deny`) | 2048 | 4096 |
- **`lo0` est filtrée** : dans `mgmt`, seul le résolveur local y passe (port 53 de `127.0.0.1`) ; dans `edge`, rien.
- **DHCP** : `dhclient` tourne dans la jail. Il n'enregistre pas ses baux : sans réponse du serveur, pas d'adresse. Un bail hors des plages d'administration est refusé sur `mgmt`. Du serveur DHCP, l'Enclave ne prend que l'adresse et la route par défaut, avec au besoin le chemin de sa passerelle ; la MTU est ignorée, et les autres routes sont refusées, puis journalisées au relevé suivant, comme les baux refusés (`enclave.dhcp.refused`). Aucun nom n'est envoyé. Une absence de bail n'est pas un échec.
- **État** (`internal/enclavestate`, `/var/run/cloison/enclaves/state.json`, `root:cloisonapi` 0640) : ce qui est constaté dans chaque jail, pour les services de `system`. Le relevé vient d'un processus de l'outil qui entre dans la jail et abandonne root ; aucun binaire de la jail n'est exécuté par l'hôte, et ce qu'elle rend est borné et contrôlé.
- **Filtrage publié** (`network.json`, à côté de l'état, mêmes droits) : configuration en vigueur, cases déclarées, et règles des Enclaves en place dans l'ordre d'évaluation, avec leur origine et leur raison. L'API ne peut lire ni l'attribution des interfaces, ni pf.
- **Répertoires écrits par `mgmt`** : l'hôte n'y suit jamais un lien (ADR-0030). `/var/run/cloison/ntp`, que l'API parcourt pour joindre le démon de temps, est un tmpfs à lui, monté `nosymfollow` ; les ancres DNSSEC (`/var/db/cloison-unbound/data`) sont sous un répertoire que seul root traverse, et aucun processus de l'hôte ne les lit.
- **UUID** (v7) des Enclaves et de leurs interfaces : tirés une fois, gardés dans `/var/db/cloison-init/enclave-ids.json` avec l'identifiant de l'instance ; une autre instance en tire de nouveaux. La généralisation de l'image doit effacer ce fichier (rôle `finalize` du dépôt build), comme le reste de l'état de `cloison-init`.

## Classes d'adresses (#39)

Paquet `internal/netclass` (ADR-0037, révision du 2026-12-29). Chaque interface refuse en entrée les classes de sources dont la case est cochée. Il ne fait que calculer.

| Champ | Défaut | Alias refusé | Classe pf |
|---|---|---|---|
| `block_public_networks` | `false` | `SYS_PUBLIC_DENY` | `PUBLIC` |
| `block_public_networks_extended` | `false` | `SYS_PUBLIC_DENY_EXT` | `PUBLIC_EXT` |
| `block_private_networks` | `false` | `SYS_PRIVATE_DENY` | `PRIVATE` |
| `block_private_networks_extended` | `false` | `SYS_PRIVATE_DENY_EXT` | `PRIVATE_EXT` |
| `block_bogon_networks` | `true` | `SYS_BOGON_DENY` | `BOGON` |

- **Alias** : `SYS_…_DENY` → `NET_…` → `RFC_…`, valeurs d'origine compilées. `RFC_…` et `NET_PUBLIC` (calculé) ne se modifient pas. Un alias n'emploie que son étage et ceux du dessous ; les alias modifiables `NET_…` et `SYS_…_DENY` reçoivent aussi des préfixes ; seul `SYS_PUBLIC_DENY` peut contenir `NET_PUBLIC`.
- **`RFC_4291_RESERVED`** : tout l'IPv6 hors de `2000::/3` qui n'est dans aucun autre alias `RFC_…`. Il est calculé à la compilation, et membre de `NET_BOGON`.
- **Refusés** : préfixe non canonique, `0.0.0.0/0`, `::/0` et tout groupe qui couvre une famille entière, boucle, nom réservé (préfixes `RFC_`, `NET_`, `SYS_`, noms sans minuscule), membre inconnu ou en double, plus de 1 000 membres, plus de 64 Kio de préfixes pour une classe. `0.0.0.0/32` et `::/128` seuls sont refusés aussi : pf ne les enregistre pas dans une table, sans le signaler ; saisir un préfixe plus large, comme `0.0.0.0/8` ou `::/127`.
- **Table de `PUBLIC`** : `0.0.0.0/0`, `::/0`, puis `!` devant ce qui n'est pas public ; pf retient le préfixe le plus précis. Les autres tables n'ont que des préfixes.

**Priorité d'une case** : configuration enregistrée, puis déclaration `cloison:` (`interfaces.json`), puis défaut. Une case absente laisse parler la suivante.

**Configuration enregistrée** : `/var/db/cloison-api/network.json` (option `-config` de `cloison-enclave`, `-network` de `cloison-apid`), écrite par l'API et elle seule.

```json
{
  "version": 1,
  "aliases": [
    {"name": "NET_BOGON", "members": ["RFC_1122", "RFC_5737", "198.18.7.0/24"]}
  ],
  "interfaces": [
    {"name": "vtnet0", "blocks": {"block_private_networks": true, "block_bogon_networks": false}}
  ]
}
```

- `aliases` : membres complets de chaque alias modifié ; un alias absent garde ses valeurs d'origine. `interfaces` : cases réglées, et adressage voulu (`addressing`, plus bas).
- **Lecture sans confiance** : l'auteur est un compte sans privilège. Fichier ordinaire, 256 Kio au plus, aucun lien suivi ; JSON strict (ADR-0041), aucun champ inconnu. Un seul écart refuse tout le fichier.
- **Refusé ou disparu** : `cloison-enclave` garde la dernière configuration valide (`/var/db/cloison-init/network-last.json`, hors de portée de l'API), avec l'alerte `network.config.refused`, une par cause ; `network.config.accepted` au retour. Valeurs d'origine seulement si aucune n'a jamais été valide. L'API repart alors de la configuration en vigueur que publie `cloison-enclave`, et l'écriture suivante répare le fichier.

**Modification** (paquets `internal/api` et `internal/netapply`) :

- `If-Match` obligatoire, avec l'`ETag` de la lecture : `428 precondition_required` sans lui, `412 precondition_failed` si l'objet a changé. Écritures sérialisées. `?dry_run=true` contrôle tout sans rien écrire.
- Alias : `{"spec": {"members": […]}}` remplace tous les membres, `{"reset": true}` revient aux valeurs d'origine. Interface : `{"spec": {"block_private_networks": true}}`, une case absente garde sa valeur. `403 read_only` pour `RFC_…`, `NET_PUBLIC`, un alias désigné par une autre Enclave que `system`, ou un lien entre Enclaves.
- **Application** : la configuration est écrite d'abord, puis chaque classe qui change part à `cloison-pfd`, contenu complet, vide si la case est décochée. Lui seul coupe les connexions refusées. La réponse attend l'application 8 s au plus et dit où elle en est (`status.application`) :

  | État | Sens |
  |---|---|
  | `applied` | en vigueur dans `edge`, connexions refusées coupées |
  | `pending` | en cours |
  | `failed` | enregistrée, mais `cloison-pfd` a échoué ou ne répond pas : rejouée (1 s, puis délai doublé jusqu'à 1 min) ; le contrôle de chaque minute pose le filtrage en attendant, sans couper |
  | `periodic` | interface de `mgmt`, que `cloison-pfd` ne sert pas : posé par `cloison-enclave` en quelques secondes, sans coupure |

  Au démarrage de l'API, toutes les classes sont renvoyées : un arrêt entre l'écriture et l'application se rattrape.
- **Avertissements** sans blocage (`status.warnings`) : `public_address_private_sources` et `public_and_private_refused`.
- **Audit** : `network.alias.changed`, `network.interface.changed`, `….refused`, `network.class.applied`, alerte `network.class.failed`.
- **CLI** : `cloison alias list|show|set|reset`, `cloison interface set wan0 block_private_networks=true`, `cloison enclave rules edge`. Code de sortie 1 si la modification est enregistrée mais pas appliquée.
- **Pairs de tunnel** : `Policy.PeerRefused` dit quelle classe refusée atteint un pair. Elle servira au refus d'une déclaration de tunnel, qui n'a pas encore de route.

### Adressage des interfaces (J4)

Les adresses, la passerelle et le DHCP d'une interface de `mgmt` ou d'`edge` se changent par l'API et la CLI. L'API enregistre un souhait dans `network.json` (`addressing`, désigné par un identifiant tiré au hasard) ; `cloison-enclave` le contrôle de nouveau et l'applique dans la jail, en quelques secondes (« Application immédiate », plus haut).

- **Champs** : `spec.ipv4` (`dhcp`, `addresses`, `gateway`) et `spec.ipv6` (`addresses`, `gateway`), 16 adresses par famille au plus. `PATCH` garde les champs absents, `PUT` exige tout `spec`. MTU et routes statiques restent celles de l'initialisation ; une route dont la passerelle n'est plus joignable est écartée (`enclave.routes.dropped`).
- **Refusés** par l'API, puis par root (`netclass.Addressing.Check`) : plages réservées, réseau de la sonde ou du lien entre Enclaves, adresse déjà portée par une autre interface, réseau en double dans une Enclave, passerelle hors réseau, seconde passerelle d'une famille ; sur `mgmt`, adresse hors des plages d'administration ou plus aucune adresse. Même réseau sur deux Enclaves : avertissement `networks_overlap`.
- **`status.addressing`** : `pending`, `applied`, `unconfirmed` (avec `deadline`), `reverted` (avec la cause).
- **Interface de `mgmt`** : le changement est à l'essai cinq minutes. Secrets, API et relais redémarrent avec les nouvelles adresses, au certificat aussi ; il faut se reconnecter par l'une d'elles, puis `PATCH {"confirm": true}`. L'API n'accepte qu'une connexion ouverte après le changement, vers une adresse de l'interface (destination de l'en-tête PROXY v2) ; `409 confirmation_refused` sinon. Sans confirmation, ou après un redémarrage, l'adressage confirmé revient. Revenir soi-même à l'adressage confirmé s'applique sans essai.
- **Registre** : `/var/db/cloison-init/addressing.json` (root) garde l'adressage confirmé et l'essai en cours ; `interfaces.json` n'est jamais réécrit. Un changement est noté avant d'être appliqué : outil tué, le contrôle suivant reprend ou annule. Un échec rend aussitôt l'adressage précédent. Au démarrage, un changement d'`edge` qui empêche de créer les Enclaves est rejeté, et elles sont refaites sans lui.
- **pf** : rechargé seulement si une famille ou le DHCP d'une interface apparaît ou disparaît. Retirer une adresse, ou changer leur ordre, vide les états de l'Enclave : ses connexions sont coupées.
- **Plusieurs adresses sur `edge`** : le trafic de la plateforme (DNS, NTP) sort toujours par la première, `(vtnet0:0)` dans la règle de traduction, dans l'ordre de `addresses`. Avec un bail, c'est la sienne. En IPv6, jamais l'adresse de lien local. La passerelle doit donc accepter cette adresse. Un bail qui change est remis en tête dans la minute.
- **CLI** : `cloison interface set vtnet1 dhcp4=false ipv4=10.0.3.77/24 gateway4=10.0.3.2`, puis `cloison interface confirm vtnet1`.
- **Audit** : `enclave.addressing.applied`, `….confirmed`, alertes `….reverted` (cause), `….failed`, `….unreadable`.

### Tables de routage des réseaux locaux (J4)

Chaque interface d'`edge` qui a une adresse statique et pas de passerelle a sa propre table de routage (`status.fib`), rang de l'interface dans l'Enclave. Deux réseaux locaux peuvent donc porter la même plage, et la même adresse, sans se voir.

- **Table de l'Enclave** (0) : interfaces avec une passerelle, en DHCP ou sans adresse. L'interface y revient dès qu'elle reçoit une passerelle. Un recouvrement y reste refusé, et aussi entre elle et une table propre.
- **Application** : `cloison-enclave` seul, à la création et à chaque changement, puis contrôle de chaque minute. L'hôte et `edge` ont 128 tables (`net.fibs`) ; `net.add_addr_allfibs` vaut 0.
- **Plateforme** : DNS et temps ne sortent jamais par un réseau local.
- **Routes de l'initialisation** : une route statique d'un réseau local va dans sa table.

### Perimeters (J4, ADR-0005)

Un Perimeter est une population : d'où elle vient (tunnels et réseaux distants), ce qu'elle peut joindre (réseaux locaux, traduits un pour un si besoin) et par quels services. Tout le reste est refusé, et compté. Paquets `internal/netclass` (modèle, refus, règles, routes), `internal/api`, `internal/enclavectl`.

**Aucun tunnel n'existe encore dans le produit** : `Tool.Tunnels` est vide, et toute création est refusée (`400 invalid_field`, tunnel inconnu). Le lot des tunnels n'a qu'à fournir cette fonction.

- **Routes** : `GET` et `POST /api/v1/enclaves/{enclave}/perimeters`, `GET`, `PUT`, `PATCH`, `DELETE` sur `…/{perimeter}`, `GET …/{perimeter}/automatic` (règles et routes que le Perimeter donne). `If-Match` et `dry_run` comme pour les autres objets. `default` (0) existe dans chaque Enclave, vide et en lecture seule.
- **Refusés** par l'API, puis par root à chaque relevé (`Site.Check`) : tunnel ou interface inconnus, interface dans la table de l'Enclave, réseau non connecté, réseau distant qui recouvre une plage réservée, un réseau de la même interface ou un autre Perimeter, toutes les adresses, identités qui se recouvrent, ICMP avec des ports, plus de 2 000 règles. Un adressage qui casserait un Perimeter est refusé (`409 conflict`).
- **Règles** : ancre `cloison/enclaves/2/perimeters/<id>`. Le service se contrôle à l'entrée ; la sortie n'admet que ce qui est entré par l'autre côté du même Perimeter (`received-on`). États liés à leur interface. La traduction se fait sur l'interface locale.
- **Adresses de l'appliance** : refusées avant tout Perimeter, depuis un réseau local comme depuis un tunnel, et sous l'identité traduite aussi.
- **Changement** : règles retirées, connexions de ce Perimeter coupées, routes, règles nouvelles. Nom et description ne coupent rien. Application en quelques secondes, `status.application` : `pending`, `applied`, `failed` (cause dans `detail`, réessayée).
- **Échec** : un Perimeter refusé, ou qui ne s'applique pas, est fermé ; les autres restent. Liste des tunnels illisible : tous sont fermés. Une règle ou une route en trop ou en moins est réparée dans la minute, avec l'alerte `perimeter.drift` pour les règles.
- **CLI** : `cloison perimeter list|show|rules|create|set|delete` ; `cloison perimeter -h`.
- **Audit** : `network.perimeter.changed`, `….refused`, `perimeter.applied`, `perimeter.closed`, alertes `perimeter.failed`, `perimeter.drift`, `perimeters.tunnels.unreadable`.

## cloison-relayd : relais L4 de mgmt (#20)

Seule voie réseau vers l'API (ADR-0025 § 5). Il ne déchiffre rien, ne garde aucun état ni secret, et n'authentifie personne.

- **Écoute** : TCP 443 de l'interface d'administration (`-interface`), seulement sur ses adresses des plages compilées (`mgmtnet`, ADR-0032). Jamais sur une adresse publique ni sur l'adresse non spécifiée ; le relais refuse de démarrer s'il ne trouve aucune adresse admise.
- **Privilèges** : il démarre en root pour ouvrir le port, puis passe définitivement sous l'utilisateur `-user`, avec son seul groupe principal, avant toute connexion. Il refuse de servir en root.
- **Sources** : une origine hors des plages est coupée immédiatement (RST), avant tout contact avec l'API. Les refus sont comptés par motif et journalisés une fois par minute, pour ne pas inonder le journal.
- **Limites** : 256 connexions simultanées (4096 au plus), 32 par origine, 2 min d'inactivité mesurée sur les deux sens (10 min au plus), 15 min de durée de vie (1 h au plus).
- **Transmission** : en-tête PROXY v2 (adresse du client et adresse jointe), puis copie des octets dans les deux sens, avec demi-fermeture.
- **Dans `mgmt`** (`-jail mgmt`) : le processus de l'hôte entre lui-même dans la jail (`jail_attach(2)`), sans que son binaire y figure ; il écoute sur les adresses que donne l'état des Enclaves, attend celle du DHCP, et joint l'API par le répertoire de son socket, monté dans la jail. Dans tous les cas, il finit en **mode capacité** (Capsicum).
- **Relais DNS** (`-dns-listen`, second processus) : `system` n'a pas de réseau. Il lui rend, par un socket Unix, le résolveur validant de `mgmt` : une question par connexion, 512 octets au plus, vers `127.0.0.1:53` seul. Emploi : `cloison-apid -dns-server unix:/var/run/cloison/dns.sock`.

## cloison-console : premier démarrage, compte initial et comptes d'administration (#17, #23, B29)

Console de l'appliance, sur le port série (`ttyu0`) et la console vidéo (`ttyv0`) : init(8) la lance **à la place de getty** sur chaque console (`/etc/ttys` : `"/usr/local/libexec/cloison-console getty 3wire"`, init ajoute le nom de la console). Le marqueur `/var/db/cloison-console/initialized` décide :

- **présent** (même douteux) : `exec` immédiat de `/usr/libexec/getty` avec les mêmes arguments, la connexion est la connexion normale (phrase de passe puis TOTP ou code de secours, rôle `totp` du dépôt build) ;
- **absent** : appliance **non initialisée**. La console devient terminal de contrôle (comme `login_tty(3)`, `CLOCAL` pour une ligne série sans porteuse) et déroule le parcours. Plusieurs consoles : la première où l'on appuie sur Entrée prend le verrou (`flock`), les autres attendent la fin, puis passent à l'invite de connexion.

Le parcours, sur 80 × 24 :

1. **Phrase de passe** générée par `crypto/rand`, sans biais (paquet `internal/passphrase`) : 6 groupes de 5 lettres de `bcdefghjknprstuvx` (≈ 122 bits), affichée une seule fois, groupée pour la lecture. **Saisie acceptée avec ou sans les espaces** d'origine (exactement la forme affichée : un espace simple entre les groupes de 5 lettres), à la confirmation (sans écho) comme à la connexion (module PAM `pam_cloison_passphrase`, helpers#16) ; toute autre forme est refusée, en le disant si seuls les espaces diffèrent. Trois essais, sinon abandon, rien n'est créé.
2. **Compte** créé **verrouillé** par `pw useradd -h 0` : la phrase passe par un tube et pw la hache selon `passwd_format` de login.conf ; elle est effacée de la mémoire aussitôt. Shell : ce binaire (menu, voir plus bas), répertoire `/var/empty`, groupe à lui seul ; jamais `wheel`, `operator` ni `cloison-admin` (contrôlé, sinon abandon).
3. **TOTP** par `cloison-totp enroll -q` (dépôt helpers), sur la console : QR code texte seul à l'écran, en rendu `ansiutf8` (demi-blocs Unicode, **blanc sur noir imposé** par SGR de base : lisible quel que soit le thème du terminal ; 45 × 23 sur 80 × 24, marge de 4 modules) ; `r` puis Entrée passe à un autre rendu (`utf8`, et `ansi`, sans aucun caractère Unicode, si la console est assez grande : 90 × 46 au moins, taille lue par `TIOCGWINSZ`, 80 × 24 si inconnue comme sur le port série) ; Graine HMAC-SHA-256 seule : l'écran le rappelle avant le QR code, avec les applications compatibles (liste non exhaustive, état 01/2027 : Aegis, Stratum, Bitwarden, Proton, Yubico Authenticator, FreeOTP ; **pas Microsoft ni Google Authenticator**, qui ignorent `algorithm=SHA256` et calculent en SHA-1), et l'écran d'échec après trois codes refusés renvoie à ce point ; libellé `CloisonOS:<compte>@<nom d'hôte court>` (31 caractères au plus, jamais le FQDN : pire cas en 45 × 23, marge 2). Entrée efface l'écran et affiche la graine base32, puis vérification d'un premier code (trois essais), puis **codes de secours**. La graine et les codes ne passent jamais par ce binaire.
4. **Ouverture** : compte déverrouillé, puis marqueur posé d'un seul coup (`atomicfile`), en dernier : l'API s'ouvre. L'écran final donne l'empreinte SHA-256 de la racine de l'appliance (pour `cloison -fingerprint`), lue dans le répertoire de `cloison-secretd` (`-api-root`) : l'API ne peut pas la changer.

Garanties :
- **Rien d'à moitié créé** : confirmation manquée, code refusé trois fois, Ctrl-C, coupure de la ligne ou arrêt : graine et compte sont retirés. Un compte resté d'un parcours interrompu (coupure de courant) est retiré au parcours suivant, avant toute chose, s'il porte le commentaire du parcours ; un compte du même nom qui ne le porte pas fait échouer le parcours sans être touché.
- **Aucun secret** sur disque, en argument ni au journal. L'écran est effacé après la phrase de passe et après les codes de secours ; le journal de la console série de l'hyperviseur, lui, garde ce qui s'affiche (signalé à l'accueil).
- **Clavier** : la phrase et les codes de secours n'utilisent que des lettres placées au même endroit en AZERTY, QWERTY et QWERTZ ; pour les chiffres du TOTP, l'écran rappelle le pavé numérique et la saisie est visible (ADR-0029 § 3). L'heure UTC et l'état de synchronisation du noyau sont affichés.
- **Audit** (`LOG_AUTH`, `cloison-console`) : `console.firstboot.started`, `console.firstboot.cleanup` (alerte), `console.account.created`, `console.totp.enrolled` ou `console.totp.failed`, `console.firstboot.aborted` (étape, motif), `console.firstboot.completed`, `console.api.opened` ; `cloison-totp` journalise chaque code refusé, `cloison-apid` son ouverture (`api.opened`).

**Menu du compte initial** : shell du compte (login(1) le lance en `-cloison-console`), premier menu minimal, sans shell : **État** (flavor, nom d'hôte, heure et synchronisation, initialisation, présence du socket de l'API), **Créer un compte d'administration** et **Quitter**. Chaque session est une alerte (`console.session.opened`, `LOG_ALERT`, ADR-0018). La console fermée complète (#12) y ajoutera ses entrées (`console.Menu.Items`).

**Créer un compte d'administration** (#23) : le compte initial est refusé à l'API (ADR-0018, A13) ; le compte d'administration, membre de `cloison-admin`, est le seul accès à l'API, à l'interface web et à la CLI. Plusieurs comptes possibles (relancer l'entrée).
- **Élévation** : le menu tourne sous le compte initial, sans privilège. L'entrée relance ce binaire en root par `doas -n /usr/local/libexec/cloison-console admin`, seule commande permise par la règle du rôle `console` (dépôt build : `permit nopass cloisonos as root cmd /usr/local/libexec/cloison-console args admin`) ; le menu étant le shell du compte, aucune autre commande n'atteint doas, qui journalise chaque usage. La session root refuse (alerte `console.admin.refused`) hors d'une console (`no_tty`), sur une appliance non initialisée, ou si le nom de connexion de la session (`getlogin(2)`, posé par login(1), inchangé par doas) n'est pas le compte initial du marqueur, signé de son commentaire. Une création à la fois, toutes consoles confondues (verrou de la console).
- **Nom** : 31 caractères au plus, minuscules, chiffres, `-` et `_`, commence par une lettre ; refusés : `root`, `toor`, `admin`, `administrator`, le compte initial, tout nom commençant par `cloison`, et tout compte ou groupe existant (comptes système compris). Trois essais ; Entrée seule annule.
- **Parcours** : celui du compte initial (phrase de passe B29 affichée une fois et confirmée, TOTP par `cloison-totp enroll -q` vérifié par un premier code, codes de secours affichés une fois). Compte créé par `pw useradd -G cloison-admin -s /usr/sbin/nologin -d /var/empty`, commentaire `CloisonOS compte d'administration (console)`, **verrouillé** jusqu'à la fin ; groupes contrôlés : `cloison-admin` et son groupe à lui, rien d'autre (ni `wheel` ni `operator`). Pas de shell : l'accès passe par l'API, la CLI et le web ; la console reste au compte initial (brise-glace, ADR-0029).
- **Rien d'à moitié créé** : abandon (Entrée seule au nom, confirmation manquée, codes refusés, Ctrl-C, coupure de la ligne) : graine et compte retirés, retour au menu. Le parcours en cours est noté (`/var/db/cloison-console/admin-pending`, nom du compte seulement) avant la création et retiré après le déverrouillage : après une coupure de courant, le compte noté, s'il porte la signature, est retiré au parcours suivant.
- **Écran final** : adresses d'administration (interface `-mgmt-interface`, `vtnet1` par défaut, adresses des plages compilées), empreinte de la racine de l'appliance, rappel « Connectez-vous à l'interface web ou à la CLI avec ce compte ».
- **Audit** (`LOG_AUTH`) : `console.admin.started`, `console.admin.name_refused` (motif : `format`, `reserved`, `account_exists`, `group_exists`), `console.admin.account.created`, `console.totp.enrolled` ou `console.totp.failed`, `console.admin.completed`, `console.admin.aborted` (étape, motif), `console.admin.cleanup` et `console.admin.refused` (alertes), `console.admin.rollback_failed` ; doas journalise l'élévation. Jamais de secret.
- **Hors périmètre de ce lot** : suppression, verrouillage et rotation d'un compte d'administration, renouvellement de ses codes de secours (console fermée, #12).

**Remise usine** : effacer le marqueur suffit (puis redémarrer). Au démarrage suivant, le parcours retire d'abord le compte initial resté (graine, codes de secours, compte), puis recommence. L'image exportée part sans marqueur (rôle `finalize` du dépôt build).

**Pilotage par un automate** (essai d'un qcow2 neuf, lab#10) : invites à attendre, dans l'ordre, sur la console série :

| Invite | Réponse |
|---|---|
| `Entrée pour commencer.` | Entrée |
| `  Phrase de passe : xxxxx xxxxx xxxxx xxxxx xxxxx xxxxx` | (à relever, espaces retirés) |
| `Saisissez-la pour confirmer` | la phrase, avec ou sans les espaces d'origine |
| `Entrée pour afficher le QR code.` | Entrée |
| `scanner, puis Entrée (base32 ensuite)` | Entrée (`r` puis Entrée : autre rendu, même invite) |
| `  Secret      : <base32>` | (à relever : HMAC-SHA-256, 6 chiffres, 30 s) |
| `Premier code pour activer : ` | code TOTP |
| `   1.  xxxx xxxx xxxx xxxx` … `  10.` | (codes de secours, à relever) |
| `Entrée une fois les codes conservés hors ligne.` | Entrée |
| `Étape 4/4 : appliance initialisée, API ouverte.` | — |
| `Entrée pour revenir à l'invite de connexion.` | Entrée, puis `login:` |
| `login: ` | `cloisonos` |
| `Password:` | la phrase, avec ou sans les espaces d'origine (sans : avant `pam_cloison_passphrase`, helpers#16) |
| `TOTP code (numeric keypad) or recovery code: ` | code TOTP d'une période suivante (anti-rejeu), ou code de secours |
| `Choix : ` | `1` (État), `2` (compte d'administration), `q` (Quitter) |
| `Nom du compte (minuscules, chiffres, - et _ ; Entrée seule : annuler) : ` | nom du compte d'administration (refus : l'invite revient, trois essais) |
| `  Phrase de passe : …` puis `Saisissez-la pour confirmer` … `Entrée une fois les codes conservés hors ligne.` | comme pour le compte initial |
| `Étape 4/4 : compte d'administration « <nom> » ouvert.` | — (`Adresse d'administration : https://…/`, empreinte de la racine) |
| `Entrée pour revenir au menu. ` | Entrée, puis `Choix : ` |

## cloison-init : initialisation compatible cloud-init (#8, #27)

Agent lancé par rc à chaque démarrage, qui **n'intervient qu'au démarrage initial** de l'appliance ([ADR-0014](https://github.com/Cloison-OS/docs/blob/main/docs/decisions/ADR-0014-cloison-init.md)). Il remplace nuageinit et son interpréteur Lua, retirés de l'image (B7). Version minimale : datasources sans réseau, sous-ensemble de `#cloud-config`, rattachement des interfaces aux Enclaves, premier schéma du namespace `cloison:`.

**cloud-init porte le socle, jamais de secret.** Mots de passe, clés SSH, comptes et graines sont refusés et journalisés : le compte initial se crée sur la console (ADR-0018, B29), et l'image n'a aucun SSH (ADR-0029).

### Deux étapes

| Étape | Script rc | Quand | Rôle |
|---|---|---|---|
| `cloison-init local` | `cloison_init` | avant `hostname` et `netif` | lecture du datasource, analyse, rattachement des interfaces, réseau et nom de l'hôte, `write_files`, `bootcmd` |
| `cloison-init final` | `cloison_init_final` | après `LOGIN` et `syslogd` | rejeu du journal d'audit vers syslog, `runcmd`, présentation à l'API de la déclaration `cloison:` |

Avec `-enclaves` (`cloison-init -enclaves local`), il ne donne plus de réseau à l'hôte : l'adressage va dans `interfaces.json` (`network`), que `cloison-enclave` applique dans les jails, et les fichiers `rc.conf.d` de l'hôte sont récrits sans interface à chaque démarrage. Sans l'option, rien ne change.

- **Démarrage initial seulement** : dès qu'un plan a été appliqué, en entier ou en partie, l'appliance est initialisée (`/var/db/cloison-init/state.json`) et cloison-init ne rejoue plus rien. Tout ce qu'il applique est persistant (fichiers `rc.conf.d`, fichiers d'état) : rien n'est à réappliquer à chaque démarrage. `bootcmd` ne s'exécute donc qu'une fois (cloud-init le rejoue à chaque démarrage).
- **Identifiant d'instance différent** (VM clonée, seed modifié) sur une appliance initialisée : le datasource est relu à chaque démarrage pour le détecter, une alerte `instance.ignored` est journalisée, et **rien n'est appliqué**.
- **Seul rejeu : la réinitialisation**, demandée depuis la console. C'est un retour aux paramètres d'usine, avec effacement des disques : le répertoire d'état disparaît, et le démarrage suivant redevient un démarrage initial. Elle n'est pas dans cloison-init. Son point d'entrée est le marqueur d'état `state.json` (`cinit.Initialized`) : tant qu'il existe, rien n'est rejoué ; effacé, le datasource est rejoué. À ne pas confondre avec le redémarrage sur une configuration antérieure, qui ne concerne pas cloison-init.
- **Seule action répétée** : la déclaration `cloison:` en attente est présentée à l'API à chaque démarrage, jusqu'à ce qu'elle l'applique. Ce n'est pas un rejeu du datasource : c'est la suite de l'initialisation, que l'API seule peut conclure.
- **Sans datasource** au démarrage initial : attribution par défaut des interfaces, DHCP IPv4 et nom d'hôte `cloisonos` (instance `iid-datasource-none`).
- **Datasource présent mais refusé** (illisible, sans identifiant d'instance valide) : rien n'est configuré, pas même le réseau par défaut. L'appliance n'est pas initialisée, et l'essai reprend au démarrage suivant.
- **Plan appliqué en partie** (une déclaration ou un réseau refusé, par exemple) : l'appliance est initialisée quand même (`result: partial`). Corriger le seed ne suffit pas : il faut la console, puis la réinitialisation.

### Datasources

Sans réseau seulement (ADR-0025, B16) : `system` n'a jamais de réseau.

- **NoCloud** : volume étiqueté `cidata` (casse indifférente), en `cd9660` ou `msdosfs` ; fichiers `meta-data`, `user-data`, `network-config`.
- **ConfigDrive** : volume étiqueté `config-2` ; `openstack/latest/meta_data.json`, `user_data`, `network_data.json`.
- NoCloud passe avant ConfigDrive. Le volume est monté en lecture seule (`ro,noexec,nosuid`) dans `/var/db/cloison-init/mnt`, lu, puis démonté, y compris en cas d'erreur ; un montage resté d'une exécution interrompue est défait d'abord.
- Les fichiers sont lus sans suivre aucun lien symbolique, ni sur le fichier ni sur les répertoires du chemin. Tailles maximales : 64 Kio (`meta-data`), 1 Mio (`user-data`), 256 Kio (réseau).
- Les datasources HTTP des fournisseurs (Scaleway, OpenStack, AWS) seront lus depuis la jail qui porte l'interface : seule l'interface `source.Source` existe.

### Analyse hors de root

L'analyse des données venues de l'extérieur (YAML, JSON) est le code le plus exposé. Elle tourne dans un processus à part (`cloison-init parse`) :

- sous l'utilisateur `nobody` ;
- en **mode capacité de Capsicum** (`cap_enter`) : ni fichier, ni réseau, seulement son entrée et sa sortie ;
- avec une durée et des tailles bornées.

Le processus root lit les fichiers, puis **contrôle de nouveau** le plan reçu (`plan.Validate`) avant de l'appliquer : nom d'hôte, noms d'interface, adresses, chemins, modes. Les valeurs écrites dans `rc.conf.d` sont reconstruites à partir d'adresses analysées et de noms validés, jamais copiées.

YAML strict : un seul document ; ancres, alias, fusions (`<<`) et étiquettes hors du schéma de base refusés ; clés en double refusées ; profondeur limitée à 24. La bibliothèque `go.yaml.in/yaml/v3` (maintenue par le projet YAML, sans dépendance) ne s'exécute que dans ce processus enfermé.

### Sous-ensemble de `#cloud-config`

Seul le format `#cloud-config` est accepté. Un script (`#!`), une archive MIME, un `#include` ou des données compressées sont refusés.

| Clé | Traitement |
|---|---|
| `hostname`, `fqdn` | appliqués (`/etc/rc.conf.d/hostname`) ; `fqdn` l'emporte ; à défaut, `local-hostname` de `meta-data`. **Nom court** : un seul label RFC 1123, 31 caractères au plus, sans domaine (le domaine est géré à part). Un nom avec domaine est **refusé** (motif `fqdn`), jamais tronqué au premier label : le nom retenu ne serait pas celui donné, sans que l'exploitant le sache ; un nom trop long est refusé (`too_long`). Sans aucun nom valide, `cloisonos` (`DefaultHostname`), jamais celui de l'image FreeBSD |
| `write_files` | **Flex seulement**. `path`, `content`, `encoding` (`b64`), `permissions` (0777 au plus), `owner`, `append`. Écriture atomique ; un lien symbolique à la destination est remplacé, jamais suivi |
| `bootcmd`, `runcmd` | **Flex seulement**, refusés en Locked (ADR-0010). Exécutés une fois, par `/bin/sh`, sous root. Une liste d'arguments est exécutée telle quelle. Sortie dans `/var/log/cloison-init-output.log` (0600) |
| `cloison` | namespace d'extension, voir plus bas |
| `password`, `chpasswd`, `ssh_authorized_keys`, `ssh_keys`, `ssh_import_id`, `random_seed` | **refusées**, motif `credential` |
| `ssh_pwauth`, `ssh_genkeytypes`, `disable_root`… | **refusées**, motif `no_ssh` |
| `users`, `groups`, `user` | **refusées**, motif `account` |
| `packages`, `ntp`, `timezone`, `mounts`… | ignorées, motif `unsupported` |
| toute autre clé | ignorée, motif `unknown` |

Rien n'est ignoré en silence : chaque clé refusée ou ignorée laisse un événement d'audit.

**Flavor** : une seule source pour tous les binaires, le fichier `/etc/cloison/flavor` posé par l'image (une ligne, `Flex` ou `Locked`), lu par le paquet `internal/flavor`. Absent, illisible, mal formé, modifiable par un autre que root ou lien symbolique : **Locked**, la plus restrictive. L'étiquette de compilation `locked` reste prioritaire : un binaire Locked est Locked quel que soit le fichier, et ne contient pas le code qui exécute les commandes.

### Réseau

`network-config` en versions 1 et 2, et `network_data.json` d'OpenStack :

- DHCP IPv4, adresses statiques IPv4 et IPv6, passerelles, routes statiques, MTU ;
- interface désignée par son nom FreeBSD (`vtnet0`) ou par son adresse MAC ; un nom Linux (`eth0`) ne correspond à rien, il faut alors l'adresse MAC ;
- **les serveurs DNS fournis sont ignorés et journalisés** : la plateforme ne résout qu'en DNS over TLS vers ses résolveurs (ADR-0031) ;
- DHCPv6, SLAAC, agrégats, ponts et VLAN : hors de ce lot (ignorés ou refusés, toujours journalisés) ;
- une configuration fournie mais invalide est **refusée en entier** : aucune interface n'est configurée, plutôt qu'un réseau partiel ou un repli sur DHCP ;
- sans configuration réseau : DHCP IPv4 sur chaque interface rattachée à une Enclave.

Les Enclaves (jails VNET) n'existent pas encore dans l'image : la configuration est écrite pour l'hôte, dans `/etc/rc.conf.d/network` et `/etc/rc.conf.d/routing`, que `netif`, `dhclient` et `routing` lisent. `ifconfig_DEFAULT` y est vidé : une interface sans Enclave reste inactive.

**Route par défaut : par Enclave.** C'est la cible, écrite dans `interfaces.json` (`enclaves`) pour le jalon Enclaves :

| Enclave | Route par défaut |
|---|---|
| `system` | aucune : il n'émet ni ne reçoit aucun trafic |
| `mgmt` | la passerelle du réseau d'administration, celle de son interface |
| `edge` | la passerelle de son interface (WAN) |
| toute autre Enclave | par `edge` |

Étape intermédiaire : tant que l'hôte porte tout le réseau, il n'a qu'une route par défaut par famille, celle de `edge` d'abord, puis celle de `mgmt`. Si `edge` est en DHCP, sa route vient du bail, et la passerelle statique de `mgmt` n'est pas écrite pour l'hôte (`network.gateway.ignored`) ; elle reste dans `interfaces.json`, pour l'Enclave. Une passerelle déclarée sur l'interface d'une autre Enclave ne sert pas de route par défaut à cette Enclave.

### Rattachement des interfaces aux Enclaves (ADR-0025 § 3)

- **Sans déclaration** : `byOrder`. Rang 0 → `edge` (WAN), rang 1 → `mgmt` (administration) ; une seule interface → `mgmt`.
- **Sélecteurs** : `byOrder` (ordre du numéro d'unité), `byName`, `byMAC`. `byOrder` est refusé si les interfaces ont des pilotes différents (B15). `byAddress` est analysé mais refusé : il exige les Enclaves (B14).
- Chaque sélecteur doit désigner exactement une interface, et une interface ne va qu'à une Enclave. Sinon, **tout le rattachement est refusé** et aucune interface n'est configurée : l'appliance reste sur la console, avec le diagnostic.
- **Plages privées de l'administration** (B13) : sur une interface rattachée à `mgmt`, une adresse hors des plages compilées (`internal/mgmtnet` : RFC 1918, `100.64.0.0/10`, ULA, lien local) est refusée et journalisée, dans tous les modes, en mono-interface comme avec plusieurs interfaces. Pour un bail DHCP, le crochet `dhclient-enter-hooks` (dépôt build) appelle `cloison-init lease-check` : un bail refusé n'est pas configuré.
- **Déclaration explicite** : elle est respectée même si elle ne donne aucune interface à `mgmt` (démarrage par le WAN, puis attribution des LAN depuis la console) ; une alerte `interfaces.no_mgmt` le signale.

**Fichier d'attribution**, pour le jalon Enclaves : `/var/db/cloison-init/interfaces.json` (0600). Format préliminaire, à réviser avec les Enclaves.

```json
{
  "version": 1,
  "instance_id": "iid-exemple",
  "mode": "dual",
  "interfaces": [
    {"name": "vtnet0", "driver": "vtnet", "unit": 0, "mac": "52:54:00:12:34:56",
     "enclave": "edge", "selector": {"byOrder": 0}, "source": "default"},
    {"name": "vtnet1", "driver": "vtnet", "unit": 1, "mac": "52:54:00:12:34:57",
     "enclave": "mgmt", "selector": {"byOrder": 1}, "source": "default"}
  ],
  "unassigned": [],
  "enclaves": [
    {"name": "system", "default_route": "none"},
    {"name": "mgmt", "default_route": "gateway", "interface": "vtnet1", "gateway4": "10.0.3.2"},
    {"name": "edge", "default_route": "gateway", "interface": "vtnet0", "dhcp4": true},
    {"name": "agences", "default_route": "edge"}
  ]
}
```

- `mode` : `none` (aucune interface), `single`, `dual`, `declared` (namespace `cloison:`) ou `refused` (avec `refused`, le code du refus ; `interfaces` est alors vide).
- `block_…` : cases déclarées pour l'interface (« Classes d'adresses »). Absentes, comme dans un fichier d'une version antérieure : défauts.
- `source` : `default` ou `declared` quand cloison-init écrit l'attribution. `unassigned` liste les interfaces physiques sans Enclave.
- `enclaves` : route par défaut de chaque Enclave. `default_route` vaut `none`, `gateway` (passerelle de sa propre interface : `gateway4` et `gateway6` déclarées, ou `dhcp4` si elle vient du bail DHCP de `interface`) ou `edge` (par l'Enclave `edge`).
- Le format ne change qu'avec `version`.
- **Le fichier peut être réécrit par un autre outil**, par exemple la console pour réattribuer les interfaces. cloison-init l'écrit une fois, à l'initialisation, puis le relit à chaque usage (`cinit.LoadAssignments`, à chaque bail DHCP) sans supposer qu'il est resté tel quel. L'outil remplace le fichier d'un seul coup (fichier temporaire puis renommage), garde `version` et le format, met son nom dans `source` (`console`), peut omettre `selector` et ajouter des champs, qui sont ignorés. Un fichier illisible ou incohérent n'est pas cru : seuls les baux des plages privées sont alors admis. La réattribution elle-même, et la réécriture de `rc.conf.d` qui va avec, restent à faire dans la console.

### Namespace `cloison:` (schéma v0)

```yaml
#cloud-config
cloison:
  enclaves:
    - name: edge
      interfaces:
        - byOrder: 0
          block_private_networks: true
      tunnels:
        - name: ipsec-lyon
          profile: fortinet-fortigate-route@7.4
    - name: mgmt
      interfaces:
        - byMAC: "52:54:00:12:34:57"
```

- `enclaves` : **liste d'objets désignés par `name`**, seule forme admise (référentiel unique des objets, ADR-0038). La forme indexée par le nom est refusée (`enclaves_not_a_list`). Noms en `[a-z][a-z0-9-]`, 31 caractères au plus ; `root`, `console` et `default` sont réservés ; `system` ne porte ni interface ni tunnel.
- `interfaces` : liste d'interfaces, un seul sélecteur chacune, et les cases `block_…` facultatives (booléens, « Classes d'adresses ») ; une valeur d'un autre type est refusée (`block_invalid`).
- `tunnels` : `name` et `profile` (`nom@version`), rien d'autre.
- **Validation stricte** : une clé inconnue, un nom mal formé ou un sélecteur invalide refusent toute la déclaration. Une clé qui annonce un secret (`psk`, `secret`, `password`, `key`…) est refusée avec le motif `secret_refused`.
- **Application par l'API** (ADR-0014) : cloison-init ne crée ni Enclave ni tunnel. Il garde la déclaration validée dans `/var/db/cloison-init/cloison-pending.json` (0600) et la présente à l'API par l'interface `cinit.Applier`. L'API n'a pas encore de route pour la recevoir : `APISocket.Apply` rend `ErrNoRoute` sans rien envoyer, et la déclaration reste en attente (`cloison.pending`). Aucune route d'API n'est supposée.

### Audit

Format du paquet `audit` : `event=… clé=valeur`, en `LOG_AUTH`, étiquette `cloison-init` ; les alertes sont en `LOG_ALERT` avec `level=alert`. L'étape locale tourne avant syslogd : ses événements attendent dans `/var/db/cloison-init/audit.pending` (0600), puis l'étape finale les rejoue vers syslog avec leur heure d'origine (`at=`). Chaque événement est aussi écrit sur la console.

Le journal ne reprend jamais le contenu de `user-data` : seulement des noms de clés connues, des codes de refus et des valeurs validées (nom d'hôte, interfaces, adresses). Une clé de forme libre est remplacée par `(invalide)`.

**Commandes** : par défaut, le texte de `bootcmd` et `runcmd` n'est pas journalisé, car il peut porter un secret : rang, code de sortie et durée seulement. Ce niveau est aujourd'hui fixe (`defaultCommandAudit`). À terme, ce sera un réglage de l'utilisateur final, pour le suivi des actions par un RSSI ou un SIEM, jusqu'à un enregistrement de session ; ce défaut restera celui recommandé.

| Événements | Sens |
|---|---|
| `init.started`, `init.completed` | début et fin d'une étape (`result` : `ok`, `partial`, `refused`) |
| `datasource.found`, `.none`, `.failed`, `.refused` | datasource |
| `instance.new`, `instance.unchanged`, `instance.ignored` | instance ; `instance.ignored` (alerte) : identifiant différent sur une appliance initialisée, rien n'est appliqué |
| `key.refused`, `key.ignored`, `metadata.key.*`, `userdata.refused` | clés de `#cloud-config` et de `meta-data` |
| `hostname.accepted`, `.applied`, `.refused` | nom d'hôte (`.applied` : `source=datasource` ou `default`) |
| `interface.assigned`, `.unassigned`, `interfaces.refused`, `.none`, `.no_mgmt`, `enclave.route` | rattachement aux Enclaves, route par défaut de chaque Enclave |
| `network.applied`, `.default`, `.refused`, `.address.refused`, `.lease.refused`, `.interface.refused`, `.dns.ignored`, `.key.ignored`, `.gateway.*`, `.routes.applied` | réseau |
| `write_file.applied`, `.refused`, `.failed`, `write_files.refused` | fichiers |
| `command.executed`, `.failed`, `commands.deferred`, `.refused` | `bootcmd` et `runcmd` |
| `cloison.validated`, `.refused`, `.stored`, `.pending`, `.applied` | namespace `cloison:` |

### Essais

- Unitaires : analyse (`internal/cinit/plan`), sélecteurs (`ifsel`), datasources (`source`), étapes complètes dans un répertoire temporaire (`internal/cinit`), flavor Locked avec l'étiquette `locked`.
- Fuzz de l'analyseur : `FuzzCloudConfig`, `FuzzNetworkConfig`, `FuzzConfigDrive`, `FuzzMetaData`. Invariants : l'analyse ne tombe jamais, le plan passe le contrôle d'avant application et survit à l'aller-retour JSON.

  ```
  go test ./internal/cinit/plan -run '^$' -fuzz '^FuzzCloudConfig$' -fuzztime 60s
  ```

- Sur FreeBSD, les essais exercent le mode capacité : un processus enfermé ne peut ouvrir ni fichier ni connexion.

### Reste à faire pour cloison-init (#27)

- **Application de `cloison:` par l'API** : route de déclaration, puis appel depuis `APISocket` ; authentification de cloison-init auprès de l'API à définir.
- **Enclaves** : déplacer chaque interface dans sa jail VNET et poser la route par défaut de chaque Enclave d'après `interfaces.json` ; `byAddress` (découverte DHCP dans une jail transitoire, B14) ; révision du format de `interfaces.json`.
- **Console** : réattribution des interfaces (réécriture de `interfaces.json` et de `rc.conf.d`), réinitialisation (retour usine, effacement des disques).
- **Journalisation des commandes** réglable par l'utilisateur final.
- **Datasources HTTP** (Scaleway, OpenStack, AWS), lus depuis la jail qui porte l'interface (B16).
- **Sous-ensemble** : `users` sans secret (ADR-0014), DHCPv6 et SLAAC, VLAN et agrégats, passerelle hors du lien (adresses en /32 de certains fournisseurs), `write_files` différés et compressés, scripts `user-data`.
- **Signature** de la configuration déclarative et secrets par OpenBAO (PROPOSÉ, ADR-0014).
- **Console fermée** : y afficher les refus, aujourd'hui écrits sur la console du démarrage et au journal.
## cloison : CLI minimale (#21)

La CLI tourne sur le poste de l'administrateur (Linux, FreeBSD, macOS, Windows) et joint l'API par le relais de `mgmt`. Lecture seule : aucune commande de configuration. Décisions : [ADR-0018](https://github.com/Cloison-OS/docs/blob/main/docs/decisions/ADR-0018-authentication.md), révisions du 2026-12-24, du 2026-12-26 et du 2026-12-27 (profils) ; [ADR-0026](https://github.com/Cloison-OS/docs/blob/main/docs/decisions/ADR-0026-secret-generation-mini-pki.md), révision du 2026-12-25, point 7.

De bout en bout, premier contact puis commandes sans option :

```
$ cloison -api 10.0.3.15 -fingerprint AA:BB:… -user alice login
Phrase de passe :
Code TOTP ou code de secours :
Session ouverte pour alice jusqu'à 10:15:00 (15 min). Second facteur : TOTP.
Racine de l'appliance enregistrée pour 10.0.3.15 (empreinte AA:BB:…) : -fingerprint n'est plus nécessaire.
Profil demo0 créé et devenu le profil courant (API 10.0.3.15:443, nom vérifié 10.0.3.15, compte alice) : les commandes suivantes n'ont plus besoin d'options.
$ cloison status                     # profil courant : ni -api, ni -fingerprint, ni -user
$ cloison -public status             # état de santé seul, sans session ni identifiants
$ cloison enclave list               # puis : enclave show mgmt, interface list, interface show vtnet1 ; -json admis
$ cloison whoami
$ cloison login                      # compte du profil, seules phrase et code sont demandés
$ cloison logout                     # révoque le jeton côté API, puis supprime son fichier ; le profil reste
$ cloison forget-root                # oublie la racine enregistrée (et la session locale) ; le profil reste, sans empreinte
```

### Profils d'appliance (#64)

Un profil désigne une appliance : adresse de l'API, nom vérifié, empreinte de la racine, compte par défaut. **Aucun secret** n'y est écrit.

```
cloison profile list                 # * : profil courant ; session ouverte ou non
cloison profile show [demo0]         # détail (-json : sortie JSON, jamais de jeton)
cloison profile use demo1            # change de profil courant
cloison profile add demo1 -api 10.0.3.16 -fingerprint CC:DD:… [-server-name …] [-user bob]   # sans connexion
cloison profile set demo1 -user carol         # compte par défaut ; -api, -server-name aussi
cloison profile rm demo1             # révoque la session si l'appliance répond, puis efface jeton, racine et profil
cloison -profile demo1 status        # ou CLOISON_PROFILE=demo1
```

- **Création automatique** : le premier login réussi (ou la première commande qui ouvre une session) avec `-api` et `-fingerprint` (ou `-ca`) crée le profil et en fait le profil courant, et la CLI le dit. Son nom vient du nom vérifié s'il n'est pas une adresse, sinon des noms du certificat de l'API, où l'image inscrit le nom d'hôte de l'appliance (premier label, hors `cloison.internal`) ; `appliance` à défaut, suffixé `-2`, `-3`… s'il est pris. Un contact refusé ne crée rien.
- **Compte par défaut** : celui du premier login réussi, gardé dans le profil ; `login` ne le redemande plus et l'annonce (« Compte du profil demo0 : alice »). `-user` en prend un autre pour une commande, sans changer le profil ; `profile set -user` le change.
- **Priorité**, réglage par réglage : options, puis variables d'environnement (`CLOISON_API`, `CLOISON_SERVER_NAME`, `CLOISON_FINGERPRINT`, `CLOISON_CA`, `CLOISON_USER`), puis le profil choisi (`-profile`, puis `CLOISON_PROFILE`), puis le profil courant. Une adresse donnée (`-api` ou `CLOISON_API`) désigne le profil qui la porte (plusieurs : le profil courant s'il en est, sinon `-profile` est exigé) ; aucun : premier contact. Un profil choisi avec l'adresse ou le nom vérifié d'une autre API est refusé.
- **Empreinte** : celle du profil vaut comme une racine enregistrée. Une autre ancre donnée est refusée, comme avant ; `profile set -fingerprint` refuse de la changer : `cloison -profile <nom> forget-root` d'abord.
- **`profile rm`** : révoque la session si l'appliance est joignable, puis efface le jeton dans tous les cas, la racine et le profil ; une révocation impossible est signalée (code 1), comme pour `logout`. Le profil courant supprimé, il n'y en a plus.
- **Reprise de l'existant** : la racine et la session rangées par adresse avant les profils (`root-<clé>.pem`, `session-<clé>.json` à la racine du répertoire) sont reprises dans le profil au premier usage : la commande suivante avec `-api` crée le profil sans redemander l'empreinte ni rouvrir de session ; `profile add` les reprend aussi. Une racine qui diffère de l'empreinte donnée n'est jamais reprise.
- **Fichier** : `profiles.json` dans le répertoire des sessions (emplacements ci-dessous), en 0600, écrit de façon atomique (`internal/atomicfile`), mêmes refus de droits que les sessions. Un fichier illisible ou invalide (JSON, champ inconnu, version, nom) est refusé et jamais remplacé d'office : rien n'est tenté. Exemple :

  ```json
  {
    "version": 1,
    "current": "demo0",
    "profiles": {
      "demo0": {
        "api": "10.0.3.15:443",
        "server_name": "10.0.3.15",
        "fingerprint": "AA:BB:…",
        "user": "alice"
      }
    }
  }
  ```
- **Noms** : règle des noms d'objets (31 caractères au plus, minuscules, chiffres, `-`, `_`, commence par une lettre) ; les noms de périphériques de Windows (`con`, `nul`, `com1`…) sont refusés partout, pour qu'un profil se range de même sur tous les systèmes.

- **Racine épinglée** : le TLS se termine dans l'API. L'administrateur donne l'empreinte SHA-256 de la **racine** de l'appliance, affichée sur la console de l'appliance (`-fingerprint` ou `CLOISON_FINGERPRINT`), ou la racine elle-même (`-ca` ou `CLOISON_CA` : le fichier `<data>/root.crt` de l'appliance, ou celui d'un profil). Le certificat de l'API est ensuite vérifié par la vérification standard de TLS de Go : chaîne jusqu'à cette racine seule (pas les racines du système) et **nom d'hôte**. Sans ancre, la CLI ne tente aucune connexion. Il n'y a pas de confiance au premier usage : la première ancre vient toujours de l'administrateur.
  - **Racine enregistrée** : après la première connexion vérifiée, la CLI enregistre la racine dans le répertoire du profil (`profiles/<nom>/root-<clé>.pem`, mêmes droits et mêmes refus que les sessions), et son empreinte dans le profil. La clé est un SHA-256 de l'adresse et du nom vérifié. Les commandes suivantes s'en servent seule (`RootCAs`), en une poignée de main, sans `-fingerprint`. Si `-fingerprint` ou `-ca` est donné et diffère de la racine enregistrée, la CLI refuse et ne remplace rien. `cloison forget-root` oublie la racine, et la session locale qui lui est liée ; on reprend ensuite avec `-fingerprint` ou `-ca`. `logout` garde la racine.
  - **Obtention de la racine avec l'empreinte seule** : `cloison-apid` sert sa chaîne complète, racine comprise (feuille, intermédiaire « services », racine ; la RFC 8446 § 4.4.2 l'admet). Au premier contact, la CLI ouvre d'abord une poignée de main vérifiée contre un ensemble de racines vide : elle échoue toujours, avant toute donnée applicative, et `crypto/tls` rend la chaîne présentée. La CLI n'en retient qu'une autorité auto-signée dont l'empreinte est celle saisie, puis rouvre une connexion vérifiée normalement. Aucun contournement de la vérification (`InsecureSkipVerify`) n'existe dans le code.
  - **Nom vérifié** : l'hôte de `-api` par défaut. Si l'API est jointe par une adresse que son certificat ne porte pas (par défaut il ne porte que `api.cloison.internal`, ou les noms de `cloison-secretd -hosts`), `-server-name` (ou `CLOISON_SERVER_NAME`) indique le nom à vérifier.
  - Si les empreintes diffèrent, ou si le certificat n'est pas émis par la racine, ou ne porte pas le nom, rien n'est envoyé.
- **TLS** : profil de l'ADR-0009, comme l'API (TLS 1.3 seul, module FIPS 140-3 de Go). Aucun mandataire, aucune redirection suivie.
- **Saisie** : compte (`-user`, `CLOISON_USER`, ou demandé), phrase de passe, puis code TOTP ou code de secours, sans écho, **sur un terminal seulement**. La lecture hors terminal (`-stdin`) n'est compilée que dans les binaires de test (étiquette `e2e`) ; `cloison version` la signale alors.
- **Session dans un fichier** : `cloison login` range le jeton (15 min par défaut) dans un fichier propre à l'utilisateur. `whoami` et `status` le réutilisent ; ils ne redemandent les identifiants que si le jeton manque, a expiré ou est refusé par l'API. Chaque commande rend la main : pas d'invite gardée, comme les outils équivalents.
  - **Contenu** : le jeton et son expiration, rien d'autre. Jamais de phrase de passe ni de code.
  - **Emplacement** : un fichier par API dans le répertoire de son profil, `profiles/<nom>/session-<clé>.json`, à côté de `profiles.json`. La clé est un SHA-256 de l'empreinte de la racine, de l'adresse et du nom vérifié : les nœuds d'un cluster partagent la racine mais pas leurs sessions, et un jeton n'est rendu qu'à l'API qui l'a émis.

    | Système | Répertoire |
    |---|---|
    | Linux, FreeBSD | `$XDG_CONFIG_HOME/cloison/`, à défaut `~/.config/cloison/` |
    | macOS | `~/Library/Application Support/cloison/` |
    | Windows | `%LocalAppData%\cloison\` (profil local, pas le profil itinérant) |
  - **Droits** : fichiers en 0600, répertoires en 0700 (celui des sessions, `profiles/` et chaque profil), écriture atomique. La CLI refuse de lire comme d'écrire si le fichier ou son répertoire est accessible à d'autres, n'appartient pas à l'utilisateur ou est un lien symbolique ; elle ne corrige rien d'elle-même. Sous Windows, la protection est celle des ACL du profil ; elle n'est pas contrôlée.
  - **`logout`** : révoque le jeton côté API, puis supprime le fichier. Si l'API est injoignable, le fichier est supprimé quand même et la CLI le dit : le jeton expire alors de lui-même.
- **Sorties** : invites et messages sur la sortie d'erreur ; `-json` rend la réponse brute de l'API sur la sortie standard. Le jeton n'est jamais affiché.

## tunnelrules : règles de pare-feu automatiques par tunnel (ADR-0034)

Paquet `internal/tunnelrules`. Il dérive, de l'intention d'un tunnel, ses règles pf automatiques. Il ne fait que calculer : texte de chaque ancre, arguments de `pfctl`, objets de la section « Automatiques ». L'application revient à `internal/tunnelapply` et au helper privilégié `cloison-pfd` (voir plus bas).

- **Côté Enclave, sur le chiffré** : une ancre par tunnel, `cloison/enclaves/<id>/tunnels/<id>`, appelée par `rdr-anchor` et `anchor "cloison/enclaves/<id>/tunnels/*"`, après les classes d'adresses de l'interface (ADR-0037) et avant les règles saisies. Chargement atomique : `pfctl -a <ancre> -f -`.
- **Identifiants** : l'Enclave et le tunnel portent chacun un identifiant numérique incrémental (`system` 0, `mgmt` 1, `edge` 2, ADR-0025) et un UUID. Seuls les identifiants numériques entrent dans les chemins d'ancre ; l'UUID sert au nom haché des alias, aux objets et à l'audit. Un tunnel sans identifiant, ou deux tunnels de même identifiant, sont refusés.
- **Alias des sources** : table `tun_<nom>`, nom réduit à `[a-z0-9_]`, 31 caractères au plus. Trop long, ou en collision dans l'Enclave, le nom reçoit 6 chiffres hexadécimaux du SHA-256 de l'UUID. Mise à jour sans rechargement : `pfctl -a <ancre> -t <alias> -T replace -f -`, un préfixe par ligne.
- **Ouvertures** :
  - UDP : ESP, UDP 500 et 4500 ;
  - TCP : 4500, et en option un Port Forward (`rdr` du port choisi vers 4500, filtré par la même règle 4500) ;
  - sortant vers le pair pour un tunnel de site à site seulement.
- **Marque** : chaque règle `pass` finit par `tag ENCLAVE` (`PassTag`). Le filtrage Ethernet de l'Enclave ne laisse sortir que les paquets marqués ; `cloison-pfd` refuse une règle `pass` sans marque. Le Port Forward n'est jamais un `rdr pass`, qui dispenserait du filtrage.
- **Mode ANY** (`remote: ["*"]`), nomade seulement : `max-src-states`, `max-pkt-rate` et, en TCP, `max-src-conn`, `max-src-conn-rate` avec une table `overload` (`ovl_<nom>`) rejetée et journalisée, purgée par `pfctl -T expire`. Valeurs par défaut **proposées**, dans `DefaultLimits`.
- **Sonde** : echo-request vers `203.0.113.254` (surchargeable par Enclave), débit limité, dans l'ancre `cloison/enclaves/<id>/perimeters/<id>/probes/<id du tunnel>`, sous le Perimeter `default`. Le segment `probes` est **proposé**.
- **Refus à la déclaration** : ANY de site à site, `*` mêlé à d'autres sources, route par défaut, famille d'adresses différente de la terminaison, nom DNS non résolu, Port Forward en UDP, vers 4500 ou sur un port déjà pris, UUID ou nom d'Enclave invalides.
- **Injection** : le nom affiché du tunnel n'entre jamais dans le texte pf. Seuls l'UUID validé, des adresses analysées et des noms de table réduits y figurent.
- **Longueur des ancres** : `pfctl -a` n'admet que 63 caractères pour le chemin entier (relevé sur FreeBSD 15.2), et un UUID en prend 36. Les chemins en identifiants numériques tiennent en 52 caractères avec des identifiants de cinq chiffres ; au-delà de 63, la déclaration est refusée. Le nom de l'Enclave n'entre plus dans le chemin.
- **Nombre d'ancres** : pf en admet 512 par défaut, et chaque tunnel en prend deux. `AnchorLimit` calcule la limite à demander (`set limit anchors`) : 512 jusqu'à 240 tunnels, puis le multiple de 512 supérieur, jusqu'à 16 384 (8 176 tunnels). Au-delà, la déclaration est refusée (ADR-0034, révision du 2026-12-24, § 3).

Les fichiers de référence de `internal/tunnelrules/testdata/` couvrent quatre cas : UDP de site à site, UDP nomade ANY, TCP nomade ANY avec Port Forward 443, TCP de site à site en IPv6. On les régénère avec `go test ./internal/tunnelrules -run TestGolden -update`. Il faut ensuite les relire, puis vérifier leur syntaxe sur un FreeBSD de test, module pf chargé, filtrage désactivé :

```
pfctl -n -a cloison/enclaves/2/tunnels/1 -f internal/tunnelrules/testdata/<fichier>.pf
```

## Application des règles automatiques (ADR-0034)

Trois paquets, sans privilège. Seul `cloison-pfd` (dépôt helpers) touche à pf, et il refuse tout ce que le générateur n'écrit pas.

- **`internal/pfd`** : client de `cloison-pfd` sur son socket Unix. Une requête par connexion : `CHECK` (analyse par `pfctl -n`), `LOAD` (chargement atomique d'une ancre), `FLUSH`, `REPLACE` (contenu d'un alias), `EXPIRE` (purge d'une table overload), `LIMIT anchors`, `CLASS`. Le helper agit dans le pf de l'Enclave `edge` (jail VNET), seule servie ; il répond au plus tard après 15 s.
  - `SetClass` donne le contenu complet d'une classe d'adresses sur une interface (table `IF_<CLASSE>_<interface>`, vide si la case est décochée) ; le helper coupe alors les états entrants que la case refuse. L'appelant enregistre d'abord la configuration, puis appelle `SetClass`, et le rejoue en cas d'erreur.
- **`internal/peerdns`** : résolution des pairs désignés par un nom DNS. La bibliothèque standard ne rend pas la durée de vie d'une réponse : le paquet porte un client réduit aux requêtes A et AAAA, en UDP puis en TCP si la réponse est tronquée. Il interroge le résolveur de la plateforme (ADR-0031), qui valide DNSSEC ; il ne valide rien lui-même.
- **`internal/tunnelapply`** : le `Manager` d'une Enclave.
  - `Apply` reçoit les tunnels déclarés. Il résout les noms, fait générer les règles, les fait toutes analyser par `pfctl -n`, puis charge les ancres nouvelles ou modifiées et vide celles des tunnels disparus. Une déclaration incohérente est refusée et rien n'est appliqué : nom qui ne se résout pas, adresse résolue que le générateur refuse, règles que `pfctl` n'accepte pas, trop de tunnels.
  - `Run` tient les alias à jour : chaque nom est résolu de nouveau à l'expiration de sa durée de vie, dans la famille de la terminaison (IPv4 ou IPv6), et l'alias est remplacé sans recharger les règles. Il purge aussi les tables overload, chaque minute.
  - **Durée de vie** : bornée entre 30 s et 1 h. **Échec de résolution** : les adresses connues restent dans l'alias, sans durée maximale ; un nouvel essai suit après 30 s, délai doublé à chaque échec jusqu'à 10 min ; un `NXDOMAIN` est traité comme une panne (ADR-0034, révision du 2026-12-24, § 4 et § 5).
  - **Alerte** : au troisième échec consécutif d'un nom (valeur **proposée**, `AlertAfter`), une alerte `tunnel.alias.stale` est émise, une seule par panne : niveau `LOG_ALERT`, champ `level=alert`, distincte des lignes d'information `tunnel.alias.resolve_failed` de chaque essai. La fin de la panne donne `tunnel.alias.recovered`.
  - **Limite des ancres** : relevée par `LIMIT anchors` avant le premier chargement qui la dépasse, jamais abaissée, redemandée à chaque `Apply`, au cas où un rechargement du jeu principal l'aurait abaissée.
  - **Audit** : `tunnel.rules.loaded`, `.flushed`, `.refused`, `.failed` ; `tunnel.alias.resolved`, `.updated`, `.address` (une ligne par adresse ajoutée ou retirée), `.resolve_failed`, `.stale`, `.recovered` ; `pf.limit.anchors`. Chaque ligne désigne l'Enclave et le tunnel sous leurs deux notations : `enclave_id`, `enclave_uuid`, `parent_id`, `parent_uuid`.
  - `Automatic` rend les objets automatiques par parent, pour les routes `…/automatic` ; l'Enclave et le tunnel s'y désignent par nom, UUID ou identifiant numérique (`naming.Ref`, déjà validée par l'API). Le nom affiché d'un tunnel qui ne suit pas les règles de nom ne le désigne pas ; la validation des noms à la déclaration viendra avec les routes de déclaration.

`cloison-apid` n'instancie pas encore le `Manager` : il n'y a pas encore de déclaration de tunnels dans l'API. `GET /api/v0/enclaves/automatic` rend donc une liste vide, et les routes par Enclave répondent 404.

## Cache scellé : `internal/seal` (ADR-0015, A3)

Hiérarchie DEK → KEK → facteur de scellement. Embarqué par `cloison-secretd` seul (#9).

- **Clés** : la DEK (32 octets) chiffre les objets ; la KEK (32 octets, tirée au hasard, propre à l'appliance) chiffre la DEK ; chaque facteur scelle la KEK, un seul suffit à ouvrir.
- **Algorithmes** : AES-256-GCM à nonce aléatoire, clés dérivées par HKDF-SHA-384 avec un pepper compilé fixe (séparation des usages, jamais une clé à lui seul) et un libellé par usage. Chaque objet est lié à son nom.
- **Rotation de la KEK** : deux emplacements numérotés (courant, précédent). Une rotation rechiffre la seule DEK ; si le cache s'ouvre par la KEK précédente, la courante est remplacée. Chaque emplacement note la version de l'OS qui l'a tiré ; une autre version déclenche la rotation (`cloison-secretd`).
- **Facteurs** : KEK locale (fichier 0600, Flex seulement, refusée en Locked) ; opérateur (phrase de passe étirée par Argon2id, RFC 9106, puis HKDF ; Argon2id n'est pas approuvé FIPS 140-3 et ne sert qu'à dériver la clé de déverrouillage). TPM, pair du cluster et Transit : interface seulement.
- **Sur disque** : `keystore.json` (format versionné : DEK chiffrée, KEK scellées) et `objects/`, en 0600 dans des répertoires 0700, par écriture atomique. Rien en clair. Accès relatifs à un répertoire ouvert d'avance (`os.Root`), utilisables en mode capacité.
- **En mémoire** (`internal/lockmem`) : KEK, DEK et clé locale hors du tas de Go, dans des pages verrouillées (`mlock`), exclues des vidages et non héritées, effacées dès qu'elles ne servent plus. Limite : les clés dérivées, l'état d'AES et les clés privées de la PKI passent par le tas, que la bibliothèque standard impose.

## Mini-PKI : `internal/pki` (ADR-0026, A23)

ECDSA P-384 et SHA-384 seulement. Clés et état dans le cache scellé (`pki.state`). Embarquée par `cloison-secretd` seul (#9).

| Autorité | Durée | Rôle et contraintes |
|---|---|---|
| Racine | 10 ans | longueur de chemin 1 ; ne signe que les intermédiaires et les CRL |
| « services » | 2 ans | serveurs de l'appliance (serverAuth, clientAuth pour les nœuds) ; contraintes de noms critiques : noms et plages de `-hosts`, `cloison.internal` ; aucune adresse si aucune n'est déclarée |
| « identités » | 2 ans | clients (clientAuth seulement) ; contraintes excluant tout nom DNS et toute adresse |
| « déverrouillage » | 2 ans | point de déverrouillage en mode dégradé (A4.4), mêmes contraintes que « services » |

- **Émission** : certificat de l'API 7 jours (sur demande PKCS #10) ; autres serveurs (IKEv2, portail) 90 jours (paire générée sur l'appliance, ou demande PKCS #10) ; automatisation mTLS 24 h au plus ; nomades 1 an ; déverrouillage 30 jours (proposé). Une demande doit porter une clé P-384 signée en ECDSA-SHA384, signature vérifiée ; ses noms sont ignorés. Numéros de série de 128 bits aléatoires, SKID en SHA-256 (RFC 7093). Chaque certificat est vérifié depuis la racine seule avant d'être rendu ; une feuille ne dépasse pas son intermédiaire.
- **Révocation** : registre des certificats « identités », révocation par numéro de série, CRL signée par « identités », numéro croissant, 7 jours de validité ; les certificats expirés en sortent.
- **Renouvellement** : `certinfo.NeedsRenewal` (dernier tiers de la vie) ; les intermédiaires sont recertifiés avec la même clé, les certificats émis restent valables.
- **Audit** : initialisation (empreinte de la racine), chaque émission, renouvellement, révocation et CRL.

## Contrôles

- CI (Linux) :
  - `gofmt` ;
  - dépendances limitées à la liste explicite des modules admis, vérifiées et vendorisées (`go mod vendor` sans écart) ;
  - `go vet` pour Linux et FreeBSD, flavor Locked comprise ;
  - `go test -race`, puis les tests avec l'étiquette `locked` ;
  - fuzz court de l'analyseur de cloison-init et de l'analyse stricte des corps JSON (`FuzzCanonical`, `FuzzValidate`), et du protocole de `cloison-secretd` (`FuzzDecodeRequest`, `FuzzDecodeResponse`) ;
  - compilation statique pour FreeBSD (`cloison-console` et `cloison-secretd` compris) ;
  - compilation de la CLI pour Linux, FreeBSD, macOS et Windows.
- Bout en bout ([test/e2e](test/e2e/e2e_test.go)) : en root sur un FreeBSD de test (builder du banc), jamais sur l'appliance. Le test utilise le vrai `cloison-authd`, PAM, `pam_cloison_totp` et de vrais comptes, puis supprime tout :

  ```
  go build -tags e2e -o cloison-e2e ./cmd/cloison   # binaire de test : -stdin compilé
  E2E_HELPERS=/chemin/helpers E2E_APID=/chemin/cloison-apid E2E_SECRETD=/chemin/cloison-secretd \
    E2E_RELAYD=/chemin/cloison-relayd E2E_CLI=/chemin/cloison-e2e E2E_CLI_SHIPPED=/chemin/cloison \
    go test -tags e2e -count=1 ./test/e2e
  ```

  Trois parcours :
  - `TestSecretd` : `cloison-secretd` et `cloison-apid` séparés (#9) : droits du socket, appelants refusés, mode capacité, fichiers, pannes et relances dans tous les ordres, rotation, Locked. Il ne demande pas `E2E_HELPERS` ;
  - `TestEndToEnd` : l'API par son socket, comme le ferait le relais (#19) ;
  - `TestCLIThroughRelay` : le binaire `cloison`, sans privilège, à travers `cloison-relayd` (#24). Il est sauté sans `E2E_RELAYD` et `E2E_CLI`. `E2E_CLI` est un binaire de test, seul à lire les identifiants hors terminal ; avec `E2E_CLI_SHIPPED`, le test vérifie que le binaire livré s'y refuse.

  Les règles automatiques ont leur propre test, avec le vrai `cloison-pfd` et le vrai pf (jail VNET `edge` créée pour le test, puis supprimée ; le pf de l'hôte n'est pas modifié) :

  ```
  E2E_HELPERS=/chemin/helpers go test -tags e2e -count=1 -run TestPfd ./test/e2e
  ```

## Reste à faire pour les règles automatiques

- **Déclaration des tunnels dans l'API**, puis câblage du `Manager` dans `cloison-apid` (socket de `cloison-pfd`, résolveur).
- **Point d'appel des sondes** : `cloison/enclaves/<id>/perimeters/<id>/probes/*`, dans le Perimeter `default`, encore à créer.
- **Reprise après redémarrage** : l'état du `Manager` est en mémoire. Au démarrage, tout est rechargé, mais l'ancre d'un tunnel supprimé pendant l'arrêt n'est pas vidée (il faudra lister les ancres), et les dernières adresses connues d'un nom ne sont pas gardées (à conserver, ADR-0034, révision du 2026-12-24, § 6, pour ne pas bloquer un tunnel pendant une panne DNS).
- **Attribution des identifiants numériques** (incrémentaux, jamais réutilisés) : elle revient au magasin d'objets de l'API, à écrire ; le générateur et le `Manager` les reçoivent.
- **Résolveur** : `peerdns.Stub` interroge `127.0.0.1:53` par défaut ; l'accès de l'API, dans `system`, au résolveur de `mgmt` reste à définir.
- **Mesure des limites du mode ANY** sur le banc, et plafond de débit nomade (tâche future de l'ADR).

## Reste à faire pour la mini-PKI (#37)

- **Déverrouillage** : facteur opérateur au démarrage (API, console), mode dégradé servi par l'intermédiaire « déverrouillage », TPM, pair, Transit ; rotation de la KEK après une restauration.
- **Émissions par l'API** (Certificates Administrators), publication de la CRL pour charon, rotation de clé des intermédiaires, racine signée par une PKI d'entreprise (A23 § 8).
- **`cloison-secretd`** : politique par Enclave (J2), graines TOTP, clé des données chiffrées par ZFS.

## Reste à faire pour #19

- **Capsicum** une fois les sockets ouverts (`cloison-apid` et `cloison-relayd`). Il faut ouvrir à l'avance la liaison vers `cloison-authd` (`connectat`) et la sonde DNS, et servir les fichiers statiques depuis un descripteur (`os.Root`).
- **Installation dans l'image** (dépôt build) : utilisateurs, répertoires, scripts rc, pile PAM `cloison-api`.

## Licence

[BSD-2-Clause](LICENSE). Le nom CloisonOS et ses logos en sont exclus : voir [MARQUES.md](MARQUES.md).
