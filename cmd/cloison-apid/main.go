// SPDX-License-Identifier: BSD-2-Clause

// cloison-apid : API v0 minimale de CloisonOS (squelette v0, cloisonos#19).
//
// Tourne dans system, sans privilège, et n'écoute que sur un socket Unix
// (ADR-0025 § 5). Le relais L4 de mgmt y transmet les connexions précédées d'un
// en-tête PROXY v2 ; le TLS se termine ici. Les identifiants sont vérifiés par
// cloison-authd (dépôt helpers), seul composant privilégié.
package main

import (
	"context"
	"crypto/fips140"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/api"
	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/authd"
	"github.com/Cloison-OS/cloisonos/internal/listener"
	"github.com/Cloison-OS/cloisonos/internal/ratelimit"
	"github.com/Cloison-OS/cloisonos/internal/session"
	"github.com/Cloison-OS/cloisonos/internal/status"
	"github.com/Cloison-OS/cloisonos/internal/tlscert"
)

// version est fixée à la compilation (-ldflags "-X main.version=…").
var version = "dev"

func main() {
	var (
		sock      = flag.String("socket", "/var/run/cloison/api/api.sock", "socket Unix d'écoute (répertoire propre, monté seul dans mgmt)")
		sockGroup = flag.String("socket-group", "", "groupe du socket (celui du relais)")
		authdSock = flag.String("authd", "/var/run/cloison/authd.sock", "socket de cloison-authd")
		certPath  = flag.String("cert", "/var/db/cloison/api/api.crt", "certificat TLS")
		keyPath   = flag.String("key", "/var/db/cloison/api/api.key", "clé TLS (0600)")
		hosts     = flag.String("hosts", "", "noms et adresses du certificat généré, séparés par des virgules")
		ttl       = flag.Duration("session-ttl", session.DefaultTTL, "durée d'une session (60 min au plus)")
		floor     = flag.Duration("login-floor", 1500*time.Millisecond, "durée minimale d'une réponse de connexion")
		osRelease = flag.String("os-release", "/var/run/os-release", "fichier os-release")
		dnsServer = flag.String("dns-server", "127.0.0.1:53", "résolveur local sondé par status")
		dnsProbe  = flag.String("dns-probe", "fdn.fr", "nom résolu par la sonde DNS")
		webDir    = flag.String("web", "", "répertoire de l'interface web (vide : aucune)")
		showVer   = flag.Bool("version", false, "affiche la version")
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

	store, err := session.New(*ttl)
	if err != nil {
		log.Fatal(err)
	}
	cert, fp, created, err := tlscert.LoadOrCreate(*certPath, *keyPath, splitList(*hosts))
	if err != nil {
		log.Fatalf("certificat : %v", err)
	}
	if created {
		log.Printf("certificat provisoire créé : %s", *certPath)
	}
	log.Printf("empreinte SHA-256 du certificat : %s", fp)

	aud, err := audit.NewSyslog("cloison-apid")
	if err != nil {
		log.Fatalf("journal : %v", err)
	}

	gid := -1
	if *sockGroup != "" {
		g, err := user.LookupGroup(*sockGroup)
		if err != nil {
			log.Fatalf("groupe %s : %v", *sockGroup, err)
		}
		gid, _ = strconv.Atoi(g.Gid)
	}
	ln, err := listener.Listen(*sock, 0o660, gid)
	if err != nil {
		log.Fatalf("socket : %v", err)
	}
	ln.Rejected = func(err error) { aud.Event("connection.rejected", "reason", err.Error()) }

	srv := &api.Server{
		Auth:      &authd.Client{Socket: *authdSock, Timeout: 10 * time.Second},
		Sessions:  store,
		PerOrigin: ratelimit.New(10, 5*time.Minute),
		PerUser:   ratelimit.New(10, 5*time.Minute),
		Status:    &status.Source{OSRelease: *osRelease, DNSServer: *dnsServer, DNSProbe: *dnsProbe},
		Audit:     aud,
		Floor:     *floor,
	}
	if *webDir != "" {
		root, err := os.OpenRoot(*webDir)
		if err != nil {
			log.Fatalf("interface web : %v", err)
		}
		srv.Web = http.FileServerFS(root.FS())
	}

	hs := &http.Server{
		Handler: srv.Handler(),
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
			// Profil TLS (ADR-0009) : hybride post-quantique d'abord, puis P-384 et
			// P-256. Suites : AES-256-GCM et AES-128-GCM (fips140=on, non réglable
			// en TLS 1.3 dans crypto/tls).
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384, tls.CurveP256},
		},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          log.New(os.Stderr, "cloison-apid: http: ", 0),
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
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
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()

	aud.Event("api.started", "version", version, "socket", *sock, "session_ttl", ttl.String())
	log.Printf("à l'écoute sur %s (version %s)", *sock, version)
	if err := hs.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	_ = os.Remove(*sock)
	aud.Event("api.stopped")
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
