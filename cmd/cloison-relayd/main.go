// SPDX-License-Identifier: BSD-2-Clause

// cloison-relayd : relais L4 de l'API dans mgmt (ADR-0025 § 5, cloisonos#20).
//
// Écoute sur TCP 443 de l'interface d'administration, seulement sur ses adresses
// des plages compilées (ADR-0032). Démarre en root pour ouvrir le port, puis
// abandonne définitivement ses privilèges pour l'utilisateur -user, avant toute
// connexion. Transmet les octets vers le socket de l'API, précédés d'un en-tête
// PROXY v2 ; le TLS se termine dans l'API.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"os/user"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/relay"
)

var version = "dev"

func main() {
	var (
		iface     = flag.String("interface", "", "interface d'administration (obligatoire)")
		port      = flag.Int("port", 443, "port TCP d'écoute")
		upstream  = flag.String("upstream", "/var/run/cloison/api/api.sock", "socket Unix de l'API")
		runAs     = flag.String("user", "", "utilisateur après ouverture des ports (obligatoire en root)")
		maxConns  = flag.Int("max-conns", 256, "connexions simultanées, toutes origines (4096 au plus)")
		perOrigin = flag.Int("max-per-origin", 32, "connexions simultanées par adresse source")
		idle      = flag.Duration("idle", 2*time.Minute, "inactivité maximale (10 min au plus)")
		startTO   = flag.Duration("start", relay.StartTimeout, "délai du premier octet du client (poignée de main TLS entamée), inactivité au plus")
		lifetime  = flag.Duration("lifetime", 15*time.Minute, "durée maximale d'une connexion (1 h au plus)")
		showVer   = flag.Bool("version", false, "affiche la version")
	)
	flag.Parse()
	if *showVer {
		fmt.Println("cloison-relayd", version)
		return
	}
	log.SetFlags(0)
	log.SetPrefix("cloison-relayd: ")

	srv := &relay.Server{Upstream: *upstream, MaxConns: *maxConns, MaxPerOrigin: *perOrigin,
		Idle: *idle, Start: *startTO, Lifetime: *lifetime, DialTimeout: 5 * time.Second}
	if err := srv.Validate(); err != nil {
		log.Fatal(err)
	}
	if *iface == "" || *port < 1 || *port > 65535 {
		log.Fatal("-interface et -port (1 à 65535) obligatoires")
	}
	if os.Geteuid() == 0 && *runAs == "" {
		log.Fatal("en root, -user est obligatoire : le relais ne sert jamais en root")
	}

	ifi, err := net.InterfaceByName(*iface)
	if err != nil {
		log.Fatalf("interface %s : %v", *iface, err)
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		log.Fatalf("adresses de %s : %v", *iface, err)
	}
	ips := relay.ListenAddrs(addrs, *iface)
	if len(ips) == 0 {
		log.Fatalf("aucune adresse de %s dans les plages d'administration : refus de démarrer", *iface)
	}

	var listeners []net.Listener
	for _, ip := range ips {
		ap := netip.AddrPortFrom(ip, uint16(*port))
		l, err := net.Listen("tcp", ap.String())
		if err != nil {
			log.Fatalf("écoute %s : %v", ap, err)
		}
		listeners = append(listeners, l)
		log.Printf("à l'écoute sur %s", ap)
	}

	aud, err := audit.NewSyslog("cloison-relayd")
	if err != nil {
		log.Fatalf("journal : %v", err)
	}
	if os.Geteuid() == 0 {
		if err := dropPrivileges(*runAs); err != nil {
			log.Fatalf("abandon des privilèges : %v", err)
		}
	}
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		log.Fatal("toujours root après abandon des privilèges : arrêt")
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
				flush(aud, srv)
			}
		}
	}()
	go func() {
		<-ctx.Done()
		for _, l := range listeners {
			l.Close()
		}
	}()

	names := make([]string, len(ips))
	for i, ip := range ips {
		names[i] = netip.AddrPortFrom(ip, uint16(*port)).String()
	}
	aud.Event("relay.started", "version", version, "listen", strings.Join(names, ","),
		"upstream", *upstream, "uid", strconv.Itoa(os.Geteuid()))
	errc := make(chan error, len(listeners))
	for _, l := range listeners {
		go func(l net.Listener) { errc <- srv.Serve(l) }(l)
	}
	for range listeners {
		if err := <-errc; err != nil {
			log.Print(err)
		}
	}
	flush(aud, srv)
	aud.Event("relay.stopped", "served", strconv.FormatInt(srv.Served(), 10))
}

// flush journalise les refus de la dernière minute, par motif.
func flush(aud audit.Logger, srv *relay.Server) {
	r := srv.Rejections()
	if len(r) == 0 {
		return
	}
	keys := make([]string, 0, len(r))
	for k := range r {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	kv := []string{}
	for _, k := range keys {
		kv = append(kv, k, strconv.FormatInt(r[k], 10))
	}
	aud.Event("relay.rejected", kv...)
}

// dropPrivileges passe définitivement sous l'utilisateur name, avec son seul groupe
// principal. Sous FreeBSD, les identités sont celles du processus entier.
func dropPrivileges(name string) error {
	u, err := user.Lookup(name)
	if err != nil {
		return err
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil || uid == 0 {
		return errors.New("utilisateur invalide ou root : " + name)
	}
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return err
	}
	if err := syscall.Setgid(gid); err != nil {
		return err
	}
	if err := syscall.Setuid(uid); err != nil {
		return err
	}
	if syscall.Setuid(0) == nil {
		return errors.New("retour à root possible après abandon")
	}
	return os.Chdir("/")
}
