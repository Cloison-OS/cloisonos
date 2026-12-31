// SPDX-License-Identifier: BSD-2-Clause

// cloison-apid : API v0 minimale de CloisonOS (squelette v0, cloisonos#19).
//
// Tourne dans system, sans privilège, et n'écoute que sur un socket Unix
// (ADR-0025 § 5). Le relais L4 de mgmt y transmet les connexions précédées d'un
// en-tête PROXY v2 ; le TLS se termine ici. Les identifiants sont vérifiés par
// cloison-authd (dépôt helpers), seul composant privilégié. Aucun secret durable ici :
// le cache scellé, la KEK et les clés de la mini-PKI sont à cloison-secretd
// (cloisonos#9), qui n'émet à l'API que son certificat.
package main

import (
	"context"
	"crypto/fips140"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/api"
	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/authd"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/flavor"
	"github.com/Cloison-OS/cloisonos/internal/initstate"
	"github.com/Cloison-OS/cloisonos/internal/listener"
	"github.com/Cloison-OS/cloisonos/internal/netapply"
	"github.com/Cloison-OS/cloisonos/internal/pfd"
	"github.com/Cloison-OS/cloisonos/internal/ratelimit"
	"github.com/Cloison-OS/cloisonos/internal/secretd"
	"github.com/Cloison-OS/cloisonos/internal/session"
	"github.com/Cloison-OS/cloisonos/internal/status"
	"github.com/Cloison-OS/cloisonos/internal/webui"
)

// version est fixée à la compilation (-ldflags "-X main.version=…").
var version = "dev"

// defaultDataDir est le répertoire d'état de l'API par défaut.
const defaultDataDir = "/var/db/cloison/api"

func main() {
	var (
		sock       = flag.String("socket", "/var/run/cloison/api/api.sock", "socket Unix d'écoute (répertoire propre, monté seul dans mgmt)")
		sockGroup  = flag.String("socket-group", "", "groupe du socket (celui du relais)")
		authdSock  = flag.String("authd", "/var/run/cloison/authd.sock", "socket de cloison-authd")
		secretSock = flag.String("secretd", "/var/run/cloison/secretd.sock", "socket de cloison-secretd, qui émet le certificat de l'API")
		dataDir    = flag.String("data", "", "répertoire d'état de l'API, 0700 (défaut : "+defaultDataDir+")")
		rootOut    = flag.String("root-cert", "", "racine publique de l'appliance, PEM (défaut : <data>/root.crt)")
		ttl        = flag.Duration("session-ttl", session.DefaultTTL, "durée d'une session (60 min au plus)")
		floor      = flag.Duration("login-floor", 1500*time.Millisecond, "durée minimale d'une réponse de connexion")
		osRelease  = flag.String("os-release", "/var/run/os-release", "fichier os-release")
		flavorFile = flag.String("flavor", flavor.DefaultFile, "fichier de flavor (Flex ou Locked ; Locked s'il est absent ou douteux)")
		dnsServer  = flag.String("dns-server", "127.0.0.1:53", "résolveur local sondé par status : hôte:port, ou unix:chemin du relais DNS de mgmt")
		dnsProbe   = flag.String("dns-probe", "fdn.fr", "nom résolu par la sonde DNS")
		ntpSocket  = flag.String("ntp-socket", status.NTPSocket, "socket d'observation du démon de temps, sondé par status ; vide : démon non sondé")
		machineID  = flag.String("machine-id", "/etc/machine-id", "fichier de l'identifiant de machine, rendu par status avec une session")
		vmUUID     = flag.String("vm-uuid", "", "UUID SMBIOS du système (machine virtuelle), rendu par status avec une session ; lu par le script rc, l'utilisateur de l'API ne pouvant pas lire kenv")
		stCode     = flag.String("status-unhealthy-code", "503", "status.unhealthy_code : statut HTTP de status quand l'état est unhealthy, 503 ou 200")
		stPublic   = flag.String("status-public", "true", "status.public : état minimal rendu sans session, true ou false (204 sans corps)")
		enclFile   = flag.String("enclaves", enclavestate.Path, "fichier d'état des Enclaves, écrit par l'outil qui les crée ; absent : image sans Enclaves")
		netFile    = flag.String("network", "", "configuration réseau enregistrée, relue par cloison-enclave (défaut : <data>/network.json)")
		netState   = flag.String("network-state", enclavestate.NetworkPath, "règles et cases que publie cloison-enclave")
		pfdSock    = flag.String("pfd", "/var/run/cloison/pfd.sock", "socket de cloison-pfd, qui applique la configuration réseau à chaud")
		initMarker = flag.String("initialized", initstate.DefaultMarker, "marqueur de l'appliance initialisée (compte initial créé sur la console) ; API fermée sans lui")
		showVer    = flag.Bool("version", false, "affiche la version")
	)
	flag.Parse()
	if *showVer {
		fmt.Println("cloison-apid", version)
		return
	}
	log.SetFlags(0)
	log.SetPrefix("cloison-apid: ")

	// Profil TLS (ADR-0009) : module FIPS 140-3 actif, inscrit dans go.mod. Refus de
	// démarrer s'il a été désactivé au lancement (GODEBUG).
	if !fips140.Enabled() {
		log.Fatal("module FIPS 140-3 inactif (GODEBUG fips140) : refus de démarrer")
	}

	// Le code exposé au réseau ne tourne jamais en root (ADR-0016).
	if os.Geteuid() == 0 {
		log.Fatal("refus de tourner en root : lancer sous l'utilisateur de l'API (daemon -u)")
	}

	settings, err := parseStatusSettings(*stCode, *stPublic)
	if err != nil {
		log.Fatal(err)
	}
	// Donnée de l'hyperviseur, pas un réglage : mal formée, elle est signalée et tue.
	uuid, err := status.ParseVMUUID(*vmUUID)
	if err != nil {
		log.Printf("-vm-uuid ignoré : %v", err)
	}

	store, err := session.New(*ttl)
	if err != nil {
		log.Fatal(err)
	}
	aud, err := audit.NewSyslog("cloison-apid")
	if err != nil {
		log.Fatalf("journal : %v", err)
	}

	dir := *dataDir
	if dir == "" {
		dir = defaultDataDir
	}
	if *rootOut == "" {
		*rootOut = filepath.Join(dir, "root.crt")
	}
	if *netFile == "" {
		*netFile = filepath.Join(dir, "network.json")
	}
	// Écritures interrompues par une coupure de courant. Rien n'écrit encore dans ce
	// répertoire, que l'API est seule à modifier ; un échec n'empêche pas de servir.
	n, err := atomicfile.Clean(dir)
	if n > 0 {
		log.Printf("%s : fichiers temporaires orphelins effacés : %d", dir, n)
	}
	if err != nil {
		log.Printf("%s : fichiers temporaires orphelins non effacés : %v", dir, err)
	}
	// Une seule source de flavor, le fichier posé par l'image ; Locked au moindre doute.
	fl, flReason := flavor.Read(*flavorFile)
	if flReason != "" {
		log.Printf("flavor %s (%s : %s)", fl, *flavorFile, flReason)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	// Certificat de l'API : cloison-secretd, seul détenteur de la mini-PKI, l'émet pour
	// une clé tirée ici (ADR-0026, A23 § 10). Sans certificat, rien à servir : le socket
	// n'est ouvert qu'ensuite.
	certs := newCertSource(&secretd.Client{Socket: *secretSock}, *rootOut, aud)
	if err := certs.wait(ctx); err != nil {
		log.Print("arrêt demandé avant l'obtention du certificat")
		return
	}
	log.Printf("racine publique : %s", *rootOut)

	gid := -1
	if *sockGroup != "" {
		g, err := user.LookupGroup(*sockGroup)
		if err != nil {
			log.Fatalf("groupe %s : %v", *sockGroup, err)
		}
		gid, _ = strconv.Atoi(g.Gid)
	}
	// Profil TLS (ADR-0009). La poignée de main se fait dans le listener, dans le
	// même délai que l'en-tête PROXY : 5 s depuis l'acceptation, de bout en bout
	// (listener.HandshakeTimeout, décision du 2026-12-27).
	tlsConf := &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Chaîne complète (feuille, intermédiaire « services »), renouvelée à chaud.
		GetCertificate: certs.getCertificate,
		// Hybride post-quantique d'abord, puis P-384 et P-256. Suites : AES-256-GCM
		// et AES-128-GCM (fips140=on, non réglable en TLS 1.3 dans crypto/tls).
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384, tls.CurveP256},
		// ALPN : ceux que ServeTLS annonçait (HTTP/2, puis HTTP/1.1).
		NextProtos: []string{"h2", "http/1.1"},
	}
	ln, err := listener.Listen(*sock, 0o660, gid, tlsConf)
	if err != nil {
		log.Fatalf("socket : %v", err)
	}
	ln.Rejected = func(err error) { aud.Event("connection.rejected", "reason", err.Error()) }
	ln.HandshakeFailed = func(remote net.Addr, err error) {
		log.Printf("http: TLS handshake error from %s: %v", remote, err)
	}

	// Appliance non initialisée (B29) : l'API répond 503 not_initialized à toute
	// requête jusqu'à ce que le compte initial soit créé sur la console.
	gate := &initstate.Gate{Path: *initMarker, Opened: func(m initstate.Marker) {
		aud.Event("api.opened", "reason", "initialized", "account", m.Account)
		log.Printf("appliance initialisée (compte initial %s) : API ouverte", m.Account)
	}}
	if !gate.Open() {
		_, reason := initstate.Read(*initMarker)
		aud.Event("api.closed", "reason", "not_initialized", "marker", reason)
		log.Printf("appliance non initialisée (marqueur %s : %s) : API fermée jusqu'à la création du compte initial sur la console", *initMarker, reason)
	}

	boot := enclavestate.KernelBootID() // un état des Enclaves relevé avant ce démarrage est périmé
	state := &status.Source{OSRelease: *osRelease, Flavor: string(fl), DNSServer: *dnsServer, DNSProbe: *dnsProbe, NTPSocket: *ntpSocket,
		MachineIDFile: *machineID, VMUUID: uuid, EnclavesFile: *enclFile, BootID: boot,
		Changed: func(from string, now status.Status) {
			kv := []string{"from", from, "to", now.Status, "dns", now.Components.DNS, "ntp", now.Components.NTP}
			if now.Components.Enclaves != "" {
				kv = append(kv, "enclaves", now.Components.Enclaves)
			}
			if now.EnclavesCause != "" {
				kv = append(kv, "enclaves_cause", now.EnclavesCause)
				log.Printf("Enclaves : %s", now.EnclavesCause) // l'audit tronque ses valeurs
			}
			aud.Event("status.changed", kv...)
		}}

	network := &netapply.Manager{Path: *netFile, Published: *netState, BootID: boot, PF: &pfd.Client{Socket: *pfdSock}, Audit: aud}

	srv := &api.Server{
		Auth:         &authd.Client{Socket: *authdSock, Timeout: 10 * time.Second},
		Sessions:     store,
		PerOrigin:    ratelimit.New(10, 5*time.Minute),
		PerUser:      ratelimit.New(10, 5*time.Minute),
		Status:       state,
		EnclavesFile: *enclFile,
		Network:      network,
		BootID:       boot,
		Audit:        aud,
		Floor:        *floor,
		Ready:        gate.Open,
		// Interface web embarquée dans le binaire (cloisonos#22) : aucun répertoire
		// à servir, rien à activer ni à remplacer sur l'appliance.
		Web:                 webui.Handler(),
		StatusUnhealthyCode: settings.unhealthyCode,
		StatusPrivate:       !settings.public,
	}

	// Le listener livre des connexions TLS établies (*tls.Conn) : Serve, sans
	// TLSConfig, les sert en HTTP/2 ou HTTP/1.1 selon l'ALPN négocié.
	hs := &http.Server{
		Handler:           srv.Handler(),
		ConnContext:       api.ConnContext,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          log.New(os.Stderr, "cloison-apid: http: ", 0),
	}

	// Premier relevé de l'état avant de servir (3 s au plus : délai de la sonde DNS),
	// puis en arrière-plan : aucune requête n'en déclenche.
	state.Refresh(ctx)
	go state.Run(ctx)
	go network.Run(ctx)
	// Ouverture journalisée dès la pose du marqueur, sans attendre une requête.
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for !gate.Open() {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				store.Purge()
				srv.PerOrigin.Purge()
				srv.PerUser.Purge()
			}
		}
	}()
	go certs.run(ctx)
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()

	aud.Event("api.started", "version", version, "socket", *sock, "session_ttl", ttl.String(),
		"status_unhealthy_code", *stCode, "status_public", *stPublic)
	log.Printf("à l'écoute sur %s (version %s)", *sock, version)
	if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	_ = os.Remove(*sock)
	aud.Event("api.stopped")
}
