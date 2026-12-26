# cloisonos

Monorepo Go du plan de contrôle : API, CLI `cloison`, agents `cloison-init` et `cloison-secretd`, console, schéma déclaratif partagé. Go seul, binaires statiques. Bibliothèque standard, plus des dépendances vendorisées (`vendor/`, ADR-0013) et contrôlées par la CI : `golang.org/x` (aujourd'hui `golang.org/x/crypto/argon2`, pour le facteur « opérateur » du cache scellé) et `go.yaml.in/yaml/v3`, pour l'analyse YAML de `cloison-init`. Cette dernière est hors de `golang.org/x` : son admission est **à arbitrer** (voir « cloison-init »).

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
- **Certificat** : émis par la mini-PKI de l'appliance (intermédiaire « services », 90 jours, renouvelé à chaud au dernier tiers de sa vie, voir plus bas). L'API sert la chaîne complète (feuille et intermédiaire). Elle journalise à la console l'**empreinte SHA-256 de la racine**, que la CLI épinglera, et écrit la racine publique dans `<data>/root.crt`.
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

## cloison-init : initialisation compatible cloud-init (#8, #27)

Agent lancé par rc à chaque démarrage, qui n'agit qu'une fois par instance ([ADR-0014](https://github.com/Cloison-OS/docs/blob/main/docs/decisions/ADR-0014-cloison-init.md)). Il remplace nuageinit et son interpréteur Lua, retirés de l'image (B7). Version minimale : datasources sans réseau, sous-ensemble de `#cloud-config`, rattachement des interfaces aux Enclaves, premier schéma du namespace `cloison:`.

**cloud-init porte le socle, jamais de secret.** Mots de passe, clés SSH, comptes et graines sont refusés et journalisés : le compte initial se crée sur la console (ADR-0018, B29), et l'image n'a aucun SSH (ADR-0029).

### Deux étapes

| Étape | Script rc | Quand | Rôle |
|---|---|---|---|
| `cloison-init local` | `cloison_init` | avant `hostname` et `netif` | lecture du datasource, analyse, rattachement des interfaces, réseau et nom de l'hôte, `write_files`, `bootcmd` |
| `cloison-init final` | `cloison_init_final` | après `LOGIN` et `syslogd` | rejeu du journal d'audit vers syslog, `runcmd`, présentation à l'API de la déclaration `cloison:` |

- **Une fois par instance** : l'identifiant d'instance traité est gardé dans `/var/db/cloison-init/state.json`. Au démarrage suivant, le datasource est relu pour comparer l'identifiant, et rien n'est refait s'il n'a pas changé. Tout ce qui est appliqué est persistant (fichiers `rc.conf.d`, fichiers d'état) : rien n'est à réappliquer à chaque démarrage. `bootcmd` suit la même règle (cloud-init le rejoue à chaque démarrage ; nuageinit, non).
- **Seule exception** : la déclaration `cloison:` en attente est présentée à l'API à chaque démarrage, jusqu'à ce qu'elle l'applique.
- **Sans datasource** au premier démarrage : attribution par défaut des interfaces et DHCP IPv4 (instance `iid-datasource-none`).
- **Datasource présent mais refusé** (illisible, sans identifiant d'instance valide) : rien n'est configuré, pas même le réseau par défaut, et l'essai reprend au démarrage suivant. Une instance déjà initialisée garde sa configuration.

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

YAML strict : un seul document ; ancres, alias, fusions (`<<`) et étiquettes hors du schéma de base refusés ; clés en double refusées ; profondeur limitée à 24. La bibliothèque `go.yaml.in/yaml/v3` (maintenue par le projet YAML, sans dépendance) ne s'exécute que dans ce processus enfermé. Elle est hors de `golang.org/x` : **à arbitrer**, l'alternative étant un analyseur YAML réduit écrit pour le projet.

### Sous-ensemble de `#cloud-config`

Seul le format `#cloud-config` est accepté. Un script (`#!`), une archive MIME, un `#include` ou des données compressées sont refusés.

| Clé | Traitement |
|---|---|
| `hostname`, `fqdn` | appliqués (`/etc/rc.conf.d/hostname`) ; `fqdn` l'emporte ; à défaut, `local-hostname` de `meta-data` |
| `write_files` | **Flex seulement**. `path`, `content`, `encoding` (`b64`), `permissions` (0777 au plus), `owner`, `append`. Écriture atomique ; un lien symbolique à la destination est remplacé, jamais suivi |
| `bootcmd`, `runcmd` | **Flex seulement**, refusés en Locked (ADR-0010). Exécutés par `/bin/sh`, sous root. Une liste d'arguments est exécutée telle quelle. Sortie dans `/var/log/cloison-init-output.log` (0600) |
| `cloison` | namespace d'extension, voir plus bas |
| `password`, `chpasswd`, `ssh_authorized_keys`, `ssh_keys`, `ssh_import_id`, `random_seed` | **refusées**, motif `credential` |
| `ssh_pwauth`, `ssh_genkeytypes`, `disable_root`… | **refusées**, motif `no_ssh` |
| `users`, `groups`, `user` | **refusées**, motif `account` |
| `packages`, `ntp`, `timezone`, `mounts`… | ignorées, motif `unsupported` |
| toute autre clé | ignorée, motif `unknown` |

Rien n'est ignoré en silence : chaque clé refusée ou ignorée laisse un événement d'audit.

**Flavor** : lue dans `/etc/cloison/flavor`, posé par l'image (une ligne, `Flex` ou `Locked`). Absent, mal formé, modifiable par un autre que root ou lien symbolique : **Locked**, la plus restrictive. Un binaire compilé avec l'étiquette `locked` est Locked quel que soit le fichier, et ne contient pas le code qui exécute les commandes.

### Réseau

`network-config` en versions 1 et 2, et `network_data.json` d'OpenStack :

- DHCP IPv4, adresses statiques IPv4 et IPv6, passerelles, routes statiques, MTU ;
- interface désignée par son nom FreeBSD (`vtnet0`) ou par son adresse MAC ; un nom Linux (`eth0`) ne correspond à rien, il faut alors l'adresse MAC ;
- **les serveurs DNS fournis sont ignorés et journalisés** : la plateforme ne résout qu'en DNS over TLS vers ses résolveurs (ADR-0031) ;
- DHCPv6, SLAAC, agrégats, ponts et VLAN : hors de ce lot (ignorés ou refusés, toujours journalisés) ;
- une configuration fournie mais invalide est **refusée en entier** : aucune interface n'est configurée, plutôt qu'un réseau partiel ou un repli sur DHCP ;
- sans configuration réseau : DHCP IPv4 sur chaque interface rattachée à une Enclave.

Les Enclaves (jails VNET) n'existent pas encore dans l'image : la configuration est écrite pour l'hôte, dans `/etc/rc.conf.d/network` et `/etc/rc.conf.d/routing`, que `netif`, `dhclient` et `routing` lisent. `ifconfig_DEFAULT` y est vidé : une interface sans Enclave reste inactive. L'hôte n'a qu'une route par défaut par famille : celle de `edge` d'abord, puis celle de `mgmt`.

### Rattachement des interfaces aux Enclaves (ADR-0025 § 3)

- **Sans déclaration** : `byOrder`. Rang 0 → `edge` (WAN), rang 1 → `mgmt` (administration) ; une seule interface → `mgmt`.
- **Sélecteurs** : `byOrder` (ordre du numéro d'unité), `byName`, `byMAC`. `byOrder` est refusé si les interfaces ont des pilotes différents (B15). `byAddress` est analysé mais refusé : il exige les Enclaves (B14).
- Chaque sélecteur doit désigner exactement une interface, et une interface ne va qu'à une Enclave. Sinon, **tout le rattachement est refusé** et aucune interface n'est configurée : l'appliance reste sur la console, avec le diagnostic.
- **Plages privées de l'administration** (B13) : sur une interface rattachée à `mgmt`, une adresse hors des plages compilées (`internal/mgmtnet` : RFC 1918, `100.64.0.0/10`, ULA, lien local) est refusée et journalisée, en mono-interface comme avec deux interfaces. Pour un bail DHCP, le crochet `dhclient-enter-hooks` (dépôt build) appelle `cloison-init lease-check` : un bail refusé n'est pas configuré.

**Fichier d'attribution**, pour le jalon Enclaves : `/var/db/cloison-init/interfaces.json` (0600).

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
  "unassigned": []
}
```

- `mode` : `none` (aucune interface), `single`, `dual`, `declared` (namespace `cloison:`) ou `refused` (avec `refused`, le code du refus ; `interfaces` est alors vide).
- `source` : `default` ou `declared`. `unassigned` liste les interfaces physiques sans Enclave.
- Le format ne change qu'avec `version`.

### Namespace `cloison:` (schéma v0)

```yaml
#cloud-config
cloison:
  enclaves:
    edge:
      interfaces:
        - byOrder: 0
      tunnels:
        - name: ipsec-lyon
          profile: fortinet-fortigate-route@7.4
    mgmt:
      interfaces:
        - byMAC: "52:54:00:12:34:57"
```

- `enclaves` : par nom (ADR-0025), ou liste d'entrées portant `name` (ADR-0014). Noms en `[a-z][a-z0-9-]`, 31 caractères au plus ; `root`, `console` et `default` sont réservés ; `system` ne porte ni interface ni tunnel.
- `interfaces` : liste de sélecteurs, une seule clé chacun.
- `tunnels` : `name` et `profile` (`nom@version`), rien d'autre.
- **Validation stricte** : une clé inconnue, un nom mal formé ou un sélecteur invalide refusent toute la déclaration. Une clé qui annonce un secret (`psk`, `secret`, `password`, `key`…) est refusée avec le motif `secret_refused`.
- **Application par l'API** (ADR-0014) : cloison-init ne crée ni Enclave ni tunnel. Il garde la déclaration validée dans `/var/db/cloison-init/cloison-pending.json` (0600) et la présente à l'API par l'interface `cinit.Applier`. L'API n'a pas encore de route pour la recevoir : `APISocket.Apply` rend `ErrNoRoute` sans rien envoyer, et la déclaration reste en attente (`cloison.pending`). Aucune route d'API n'est supposée.

### Audit

Format du paquet `audit` : `event=… clé=valeur`, en `LOG_AUTH`, étiquette `cloison-init` ; les alertes sont en `LOG_ALERT` avec `level=alert`. L'étape locale tourne avant syslogd : ses événements attendent dans `/var/db/cloison-init/audit.pending` (0600), puis l'étape finale les rejoue vers syslog avec leur heure d'origine (`at=`). Chaque événement est aussi écrit sur la console.

Le journal ne reprend jamais le contenu de `user-data` : seulement des noms de clés connues, des codes de refus et des valeurs validées (nom d'hôte, interfaces, adresses). Le texte des commandes n'est pas journalisé : rang, code de sortie et durée seulement. Une clé de forme libre est remplacée par `(invalide)`.

| Événements | Sens |
|---|---|
| `init.started`, `init.completed` | début et fin d'une étape (`result` : `ok`, `partial`, `refused`) |
| `datasource.found`, `.none`, `.failed`, `.refused` | datasource |
| `instance.new`, `instance.unchanged` | instance |
| `key.refused`, `key.ignored`, `metadata.key.*`, `userdata.refused` | clés de `#cloud-config` et de `meta-data` |
| `hostname.accepted`, `.applied`, `.refused` | nom d'hôte |
| `interface.assigned`, `.unassigned`, `interfaces.refused`, `.none`, `.no_mgmt` | rattachement aux Enclaves |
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
- **Enclaves** : déplacer chaque interface dans sa jail VNET d'après `interfaces.json` ; `byAddress` (découverte DHCP dans une jail transitoire, B14) ; route par défaut par Enclave.
- **Datasources HTTP** (Scaleway, OpenStack, AWS), lus depuis la jail qui porte l'interface (B16).
- **Sous-ensemble** : `users` sans secret (ADR-0014), DHCPv6 et SLAAC, VLAN et agrégats, passerelle hors du lien (adresses en /32 de certains fournisseurs), `write_files` différés et compressés, scripts `user-data`.
- **Signature** de la configuration déclarative et secrets par OpenBAO (PROPOSÉ, ADR-0014).
- **Console fermée** : y afficher les refus, aujourd'hui écrits sur la console du démarrage et au journal.
- **Flavor** : l'étiquette `locked` est déjà commune (paquet `internal/flavor`). Reste à réunir les deux lectures à l'exécution : `/etc/cloison/flavor` ici (Locked par défaut), `VARIANT` d'`os-release` pour les autres binaires (Flex par défaut), `os-release` étant généré trop tard pour l'étape locale.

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
  - dépendances limitées à `golang.org/x` et à `go.yaml.in/yaml/v3`, vérifiées et vendorisées (`go mod vendor` sans écart) ;
  - `go vet` pour Linux et FreeBSD, flavor Locked comprise ;
  - `go test -race`, puis les tests avec l'étiquette `locked` ;
  - fuzz court de l'analyseur de cloison-init ;
  - compilation statique pour FreeBSD.
- Bout en bout ([test/e2e](test/e2e/e2e_test.go)) : en root sur un FreeBSD de test (builder du banc), jamais sur l'appliance. Le test utilise le vrai `cloison-authd`, PAM, `pam_cloison_totp` et de vrais comptes, puis supprime tout :

  ```
  E2E_HELPERS=/chemin/helpers E2E_APID=/chemin/cloison-apid go test -tags e2e -count=1 ./test/e2e
  ```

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

- **CLI** (#34) : épingler l'empreinte de la racine et vérifier chaîne et nom d'hôte (ADR-0018, révision du 2026-12-24).
- **Image** (dépôt build) : passer `-data` au lieu de `-cert` et `-key` dans le script rc, et dédier un dataset à la clé locale.
- **Déverrouillage** : facteur opérateur au démarrage (API, console), mode dégradé servi par l'intermédiaire « déverrouillage », TPM, pair, Transit ; rotation de la KEK à chaque version de l'OS et après restauration.
- **Émissions par l'API** (Certificates Administrators), publication de la CRL pour charon, rotation de clé des intermédiaires, racine signée par une PKI d'entreprise (A23 § 8).
- **Déplacement dans `cloison-secretd`** (#9).

## Reste à faire pour #19

- **Capsicum** une fois les sockets ouverts (`cloison-apid` et `cloison-relayd`). Il faut ouvrir à l'avance la liaison vers `cloison-authd` (`connectat`) et la sonde DNS, et servir les fichiers statiques depuis un descripteur (`os.Root`).
- **Installation dans l'image** (dépôt build) : utilisateurs, répertoires, scripts rc, pile PAM `cloison-api`.

## Licence

[BSD-2-Clause](LICENSE).
