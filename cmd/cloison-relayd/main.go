// SPDX-License-Identifier: BSD-2-Clause

// cloison-relayd : relais L4 de l'API dans mgmt (ADR-0025 § 5, cloisonos#20).
//
// Écoute sur TCP 443 de l'interface d'administration, seulement sur ses adresses
// des plages compilées (ADR-0032). Démarre en root pour ouvrir le port, puis
// abandonne définitivement ses privilèges pour l'utilisateur -user et passe en mode
// capacité (Capsicum), avant toute connexion. Transmet les octets vers le socket de
// l'API, précédés d'un en-tête PROXY v2 ; le TLS se termine dans l'API.
//
// Avec -jail mgmt, lancé dans system, il entre dans l'Enclave avant d'ouvrir ses ports
// et n'en sort plus : aucun binaire de la jail n'est exécuté. Le socket de l'API est
// alors celui que cloison-enclave y a monté.
//
// Avec -dns-listen en plus, il est le relais inverse (ADR-0031) : un socket Unix de
// system vers le résolveur 127.0.0.1:53 de l'Enclave, et rien d'autre. Ce socket est
// créé avant d'entrer dans la jail, dans un répertoire qu'elle ne voit pas.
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
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/jail"
	"github.com/Cloison-OS/cloisonos/internal/relay"
	"github.com/Cloison-OS/cloisonos/internal/sandbox"
)

var version = "dev"

func main() {
	var (
		iface     = flag.String("interface", "", "interface d'administration (obligatoire sans -jail ; avec -jail, par défaut celles de l'état des Enclaves)")
		port      = flag.Int("port", 443, "port TCP d'écoute")
		upstream  = flag.String("upstream", "/var/run/cloison/api/api.sock", "socket Unix de l'API")
		runAs     = flag.String("user", "", "utilisateur après ouverture des ports (obligatoire en root)")
		maxConns  = flag.Int("max-conns", 256, "connexions simultanées, toutes origines (4096 au plus)")
		perOrigin = flag.Int("max-per-origin", 32, "connexions simultanées par adresse source")
		idle      = flag.Duration("idle", 2*time.Minute, "inactivité maximale (10 min au plus)")
		startTO   = flag.Duration("start", relay.StartTimeout, "délai du premier octet du client (poignée de main TLS entamée), inactivité au plus")
		lifetime  = flag.Duration("lifetime", 15*time.Minute, "durée maximale d'une connexion (1 h au plus)")
		jailName  = flag.String("jail", "", "Enclave où servir (mgmt) ; vide : la pile réseau courante")
		enclaves  = flag.String("enclaves", enclavestate.Path, "état des Enclaves, lu avec -jail")
		dnsListen = flag.String("dns-listen", "", "relais DNS, à la place de celui de l'API : socket Unix de system, vers -dns-upstream")
		dnsUp     = flag.String("dns-upstream", "127.0.0.1:53", "résolveur du relais DNS (UDP)")
		dnsGroup  = flag.String("dns-group", "", "groupe admis sur -dns-listen (obligatoire en root)")
		showVer   = flag.Bool("version", false, "affiche la version")
	)
	flag.Parse()
	if *showVer {
		fmt.Println("cloison-relayd", version)
		return
	}
	log.SetFlags(0)
	log.SetPrefix("cloison-relayd: ")
	if flag.NArg() != 0 {
		log.Fatalf("argument inattendu : %q", flag.Arg(0))
	}
	p := &process{jail: *jailName}
	if os.Geteuid() == 0 {
		if *runAs == "" {
			log.Fatal("en root, -user est obligatoire : le relais ne sert jamais en root")
		}
		var err error
		if p.uid, p.gid, err = lookup(*runAs); err != nil {
			log.Fatalf("-user : %v", err)
		}
	}
	// Le journal est joint depuis system : son socket n'existe pas dans une Enclave.
	open := audit.NewSandboxed
	if p.jail != "" {
		open = audit.NewJailed
	}
	aud, err := open("cloison-relayd")
	if err != nil {
		log.Fatalf("journal : %v", err)
	}
	p.aud = aud
	if *dnsListen != "" {
		p.serveDNS(*dnsListen, *dnsUp, *dnsGroup)
		return
	}

	srv := &relay.Server{Upstream: *upstream, MaxConns: *maxConns, MaxPerOrigin: *perOrigin,
		Idle: *idle, Start: *startTO, Lifetime: *lifetime, DialTimeout: 5 * time.Second}
	if err := srv.Validate(); err != nil {
		log.Fatal(err)
	}
	if (*iface == "" && *jailName == "") || *port < 1 || *port > 65535 {
		log.Fatal("-interface (ou -jail) et -port (1 à 65535) obligatoires")
	}
	names := []string{*iface}
	if *iface == "" {
		if names, err = adminInterfaces(*enclaves); err != nil {
			log.Fatal(err)
		}
	}
	p.enter()
	var listeners []net.Listener
	var listen []string
	for _, ip := range p.addresses(names) {
		ap := netip.AddrPortFrom(ip, uint16(*port))
		l, err := net.Listen("tcp", ap.String())
		// Adresse IPv6 posée à l'instant : inutilisable tant que son unicité n'est pas vérifiée.
		for try := 0; try < 10 && errors.Is(err, syscall.EADDRNOTAVAIL); try++ {
			time.Sleep(500 * time.Millisecond)
			l, err = net.Listen("tcp", ap.String())
		}
		if err != nil {
			log.Fatalf("écoute %s : %v", ap, err)
		}
		listeners = append(listeners, l)
		listen = append(listen, ap.String())
		log.Printf("à l'écoute sur %s", ap)
	}
	p.confine(func() error {
		srv.Dial, err = relay.UnixDialer(*upstream)
		return err
	})
	p.run("relay", srv.Serve, srv.Rejections, listeners, "listen", strings.Join(listen, ","), "upstream", *upstream)
	aud.Event("relay.stopped", "served", strconv.FormatInt(srv.Served(), 10))
}

// process porte ce que les deux relais ont en commun.
type process struct {
	jail     string
	uid, gid int // zéro : déjà sans privilège
	aud      audit.Logger
}

// enter fait entrer le processus dans l'Enclave demandée, sans retour.
func (p *process) enter() {
	if p.jail == "" {
		return
	}
	jid, err := jail.ID(p.jail)
	if err == nil {
		err = jail.Attach(jid)
	}
	if err != nil {
		log.Fatalf("Enclave %s : %v", p.jail, err)
	}
}

// addresses rend les adresses d'écoute. Dans une Enclave, l'interface peut encore
// attendre son bail DHCP : le relais attend alors, avant tout abandon de privilèges.
func (p *process) addresses(names []string) []netip.Addr {
	for waiting := false; ; time.Sleep(3 * time.Second) {
		var ips []netip.Addr
		for _, n := range names {
			ifi, err := net.InterfaceByName(n)
			if err != nil {
				log.Fatalf("interface %s : %v", n, err)
			}
			addrs, err := ifi.Addrs()
			if err != nil {
				log.Fatalf("adresses de %s : %v", n, err)
			}
			ips = append(ips, relay.ListenAddrs(addrs, n)...)
		}
		if len(ips) > 0 {
			return ips
		}
		if p.jail == "" {
			log.Fatalf("aucune adresse de %s dans les plages d'administration : refus de démarrer", strings.Join(names, ","))
		}
		if !waiting {
			waiting = true
			log.Printf("aucune adresse de %s dans les plages d'administration : en attente", strings.Join(names, ","))
		}
	}
}

// confine abandonne root, ouvre ce qui doit encore l'être (last), puis passe en mode
// capacité : ensuite, plus aucun fichier ni aucune nouvelle destination.
func (p *process) confine(last func() error) {
	if err := sandbox.NoTrace(); err != nil {
		log.Fatal(err)
	}
	if p.uid != 0 {
		if err := jail.Become(p.uid, p.gid); err != nil {
			log.Fatalf("abandon des privilèges : %v", err)
		}
	}
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		log.Fatal("toujours root après abandon des privilèges : arrêt")
	}
	if last != nil {
		if err := last(); err != nil {
			log.Fatal(err)
		}
	}
	if err := sandbox.Enter(); err != nil {
		log.Fatalf("mode capacité : %v", err)
	}
}

// run sert sur les écouteurs jusqu'au signal d'arrêt, et journalise les refus chaque
// minute.
func (p *process) run(event string, serve func(net.Listener) error, rejections func() map[string]int64, ls []net.Listener, kv ...string) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				for _, l := range ls {
					l.Close()
				}
				return
			case <-t.C:
				flush(p.aud, event, rejections())
			}
		}
	}()
	p.aud.Event(event+".started", append([]string{"version", version, "uid", strconv.Itoa(os.Geteuid()),
		"jail", p.jail, "sandbox", sandbox.Kind}, kv...)...)
	errc := make(chan error, len(ls))
	for _, l := range ls {
		go func() { errc <- serve(l) }()
	}
	for range ls {
		if err := <-errc; err != nil {
			log.Print(err)
		}
	}
	flush(p.aud, event, rejections())
}

// flush journalise les refus de la dernière minute, par motif.
func flush(aud audit.Logger, event string, r map[string]int64) {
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
	aud.Event(event+".rejected", kv...)
}

// serveDNS est le relais inverse : un socket Unix de system vers le résolveur de
// l'Enclave.
func (p *process) serveDNS(path, upstream, group string) {
	gid := -1
	if p.uid != 0 {
		g, err := user.LookupGroup(group)
		if err != nil {
			log.Fatalf("-dns-group : %v", err)
		}
		if gid, err = strconv.Atoi(g.Gid); err != nil || gid == 0 {
			log.Fatal("-dns-group : groupe invalide, ou celui de root")
		}
	}
	if ap, err := netip.ParseAddrPort(upstream); err != nil || !ap.Addr().IsLoopback() {
		log.Fatal("-dns-upstream : adresse de bouclage et port attendus")
	}
	l, err := listenUnix(path, gid)
	if err != nil {
		log.Fatalf("socket : %v", err)
	}
	p.enter()
	srv := &relay.DNS{}
	for range relay.DNSUpstreams {
		c, err := net.Dial("udp", upstream)
		if err != nil {
			log.Fatalf("résolveur %s : %v", upstream, err)
		}
		srv.Upstreams = append(srv.Upstreams, c)
	}
	p.confine(nil)
	p.run("relay.dns", srv.Serve, srv.Rejections, []net.Listener{l}, "listen", path, "upstream", upstream)
	p.aud.Event("relay.dns.stopped")
}

// listenUnix pose le socket, à la place d'un reste du processus précédent : à root et
// au groupe gid, 0660. Son répertoire doit appartenir à root, hors de toute jail.
func listenUnix(path string, gid int) (*net.UnixListener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s existe et n'est pas un socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	old := syscall.Umask(0o177) // fermé à tous jusqu'aux droits définitifs
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(false)
	if gid > 0 {
		err = os.Chown(path, 0, gid)
	}
	if err == nil {
		err = os.Chmod(path, 0o660)
	}
	if err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// adminInterfaces rend les interfaces d'administration de l'état des Enclaves.
func adminInterfaces(path string) ([]string, error) {
	st, err := enclavestate.Load(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, i := range st.AdminInterfaces() {
		out = append(out, i.Name)
	}
	if len(out) == 0 {
		return nil, errors.New("aucune interface d'administration : Enclave mgmt absente, en échec ou sans interface")
	}
	return out, nil
}

// lookup rend l'identité d'un compte sans privilège.
func lookup(name string) (uid, gid int, err error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, err
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil || uid <= 0 || gid <= 0 {
		return 0, 0, errors.New("utilisateur invalide ou root : " + name)
	}
	return uid, gid, nil
}
