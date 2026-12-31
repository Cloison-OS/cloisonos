// SPDX-License-Identifier: BSD-2-Clause

// cloison-secretd : seul détenteur des secrets de l'appliance (ADR-0015, ADR-0026,
// cloisonos#9). Il garde le cache scellé, la KEK, la clé locale et les clés de la
// mini-PKI, et n'en rend aucune : l'API, sans privilège et exposée au réseau, ne peut
// que lui demander son propre certificat, par un socket Unix.
//
// Démarre en root pour trois choses, réservées à root sur l'appliance : verrouiller la
// mémoire des clés, poser le socket dans un répertoire de root, le donner au groupe de
// l'API. Il passe ensuite définitivement sous son utilisateur, puis en mode capacité
// (Capsicum) avant de lire le premier secret : plus aucun réseau, aucun fichier hors
// de ses deux répertoires.
package main

import (
	"context"
	"crypto/fips140"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/flavor"
	"github.com/Cloison-OS/cloisonos/internal/lockmem"
	"github.com/Cloison-OS/cloisonos/internal/sandbox"
	"github.com/Cloison-OS/cloisonos/internal/seal"
	"github.com/Cloison-OS/cloisonos/internal/secretd/server"
	"github.com/Cloison-OS/cloisonos/internal/status"
)

// version est fixée à la compilation (-ldflags "-X main.version=…").
var version = "dev"

func main() {
	var (
		sock       = flag.String("socket", "/var/run/cloison/secretd.sock", "socket Unix d'écoute, 0660 au groupe de l'API")
		apiUser    = flag.String("api-user", "", "utilisateur de l'API, seul servi (obligatoire)")
		runAs      = flag.String("user", "", "utilisateur du démon (obligatoire en root)")
		dataDir    = flag.String("data", "/var/db/cloison-secretd", "répertoire de données, 0700 : cache scellé (seal/), racine publique (root.crt)")
		keyDir     = flag.String("local-key-dir", "/var/db/cloison-secretd-key", "répertoire de la clé locale, 0700, sur son propre dataset ; Flex seulement")
		hosts      = flag.String("hosts", "", "noms, adresses et plages de l'appliance, séparés par des virgules (certificat de l'API, contraintes de noms)")
		enclaves   = flag.String("enclaves", enclavestate.Path, "état des Enclaves : les adresses d'administration de mgmt s'ajoutent à -hosts ; sans effet s'il est absent")
		osRelease  = flag.String("os-release", "/var/run/os-release", "fichier os-release (rotation de la KEK à chaque version)")
		flavorFile = flag.String("flavor", flavor.DefaultFile, "fichier de flavor (Flex ou Locked ; Locked s'il est absent ou douteux)")
		showVer    = flag.Bool("version", false, "affiche la version")
	)
	flag.Parse()
	if *showVer {
		fmt.Println("cloison-secretd", version)
		return
	}
	log.SetFlags(0)
	log.SetPrefix("cloison-secretd: ")
	if flag.NArg() != 0 {
		log.Fatalf("argument inattendu : %q", flag.Arg(0))
	}
	if !fips140.Enabled() {
		log.Fatal("module FIPS 140-3 inactif (GODEBUG fips140) : refus de démarrer")
	}

	api, err := lookup(*apiUser)
	if err != nil {
		log.Fatalf("-api-user : %v", err)
	}
	root := os.Geteuid() == 0
	// Lu en root : l'état n'est ouvert qu'au groupe de l'API.
	names := certNames(*hosts, *enclaves)
	var self account
	if root {
		if self, err = lookup(*runAs); err != nil {
			log.Fatalf("-user : %v", err)
		}
		if self.uid == api.uid {
			log.Fatal("-user et -api-user doivent différer : l'API ne partage rien avec les secrets")
		}
	}

	// Avant tout secret : ni vidage, ni traçage, et la mémoire des clés verrouillée.
	if err := sandbox.NoTrace(); err != nil {
		log.Fatal(err)
	}
	if err := lockmem.Reserve(); err != nil {
		log.Fatalf("mémoire des clés : %v", err)
	}
	ln, err := listen(*sock, api.gid, root)
	if err != nil {
		log.Fatalf("socket : %v", err)
	}
	if root {
		if err := self.become(); err != nil {
			log.Fatalf("abandon des privilèges : %v", err)
		}
	}
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		log.Fatal("toujours root après abandon des privilèges : arrêt")
	}

	aud, err := audit.NewSandboxed("cloison-secretd")
	if err != nil {
		log.Fatalf("journal : %v", err)
	}
	// Une seule source de flavor, le fichier posé par l'image ; Locked au moindre doute.
	fl, flReason := flavor.Read(*flavorFile)
	if flReason != "" {
		log.Printf("flavor %s (%s : %s)", fl, *flavorFile, flReason)
	}
	osVersion := status.OSVersion(*osRelease)
	data, err := seal.OpenDir(*dataDir)
	if err != nil {
		log.Fatalf("données : %v", err)
	}
	sealDir, err := seal.OpenDir(*dataDir + "/seal")
	if err != nil {
		log.Fatalf("données : %v", err)
	}
	factors, err := factorsOf(fl, *keyDir)
	if err != nil {
		audit.Alert(aud, "secretd.refused_to_start", "reason", "no-factor", "flavor", string(fl))
		log.Fatal(err)
	}

	// Plus rien à ouvrir : tout ce qui suit, lecture des secrets comprise, se fait en
	// mode capacité.
	if err := sandbox.Enter(); err != nil {
		log.Fatalf("mode capacité : %v", err)
	}
	vault, err := server.Open(server.Config{Data: data, Seal: sealDir, Factors: factors,
		OSVersion: osVersion, Hosts: names, Audit: aud})
	if err != nil {
		audit.Alert(aud, "secretd.refused_to_start", "reason", err.Error(), "flavor", string(fl))
		log.Fatal(err)
	}
	if vault.Created {
		log.Printf("autorité de l'appliance créée (%s, KEK locale : ne résiste pas à une copie du disque)", fl)
	}
	log.Printf("empreinte SHA-256 de la racine de l'appliance : %s", vault.RootFingerprint())

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	srv := server.New(server.EnclaveSystem, server.APIPolicy(api.uid), vault, aud)
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				// Le fichier du socket reste : le retirer demanderait les droits de root. Le
				// démarrage suivant le remplace.
				ln.Close()
				return
			case <-t.C:
				srv.Purge()
				if err := vault.Maintain(); err != nil {
					audit.Alert(aud, "pki.renewal.failed", "reason", err.Error())
				}
			}
		}
	}()
	aud.Event("secretd.started", "version", version, "flavor", string(fl), "os_version", osVersion,
		"sandbox", sandbox.Kind, "uid", strconv.Itoa(os.Geteuid()), "api_uid", strconv.FormatUint(uint64(api.uid), 10))
	log.Printf("prêt sur %s pour %s ; certificat de l'API pour %s (version %s)", *sock, *apiUser,
		strings.Join(vault.Names(), ","), version)
	err = srv.Serve(ln)
	vault.Close()
	if err != nil {
		log.Fatal(err)
	}
	aud.Event("secretd.stopped")
}

// certNames rend les noms de l'appliance : ceux de -hosts, puis les adresses
// d'administration de mgmt. Elles viennent d'une jail : seules celles des plages
// compilées sont gardées (AdminAddrs), un nom n'en vient jamais. Aucune dans l'état, relevé en
// échec par exemple : celles du dernier relevé réussi, car leur retour ne relance pas ce démon.
func certNames(hosts, statePath string) []string {
	out := splitList(hosts)
	st, err := enclavestate.Load(statePath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("adresses de mgmt ignorées : %v", err)
		}
		return out
	}
	addrs := st.AdminAddrs()
	if len(addrs) == 0 {
		addrs = enclavestate.LastAdminAddrs(statePath)
	}
	for _, a := range addrs {
		if s := a.String(); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// factorsOf rend les facteurs de scellement disponibles. Un nouveau facteur, ou un
// connecteur externe, s'ajoute ici (contrat : seal.Factor).
func factorsOf(fl flavor.Flavor, keyDir string) ([]seal.Factor, error) {
	if fl == flavor.Locked || flavor.Compiled == flavor.Locked {
		return nil, fmt.Errorf("%w : aucun de ces facteurs n'est encore disponible, cloison-secretd ne démarre pas (ADR-0015, A4.6)", seal.ErrLocalRefused)
	}
	dir, err := seal.OpenDir(keyDir)
	if err != nil {
		return nil, fmt.Errorf("clé locale : %w", err)
	}
	lf, err := seal.NewLocalFactor(dir, fl)
	if err != nil {
		return nil, err
	}
	return []seal.Factor{lf}, nil
}

// listen pose le socket, à la place d'un reste du démon précédent. En root : à root,
// groupe de l'API, 0660 ; son répertoire appartient à root.
func listen(path string, gid int, root bool) (*net.UnixListener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s existe et n'est pas un socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	// Fermé à tous jusqu'aux droits définitifs.
	old := syscall.Umask(0o177)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(false)
	if root {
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

type account struct {
	uid uint32
	gid int
}

// lookup rend un compte sans privilège.
func lookup(name string) (account, error) {
	if name == "" {
		return account{}, errors.New("utilisateur obligatoire")
	}
	u, err := user.Lookup(name)
	if err != nil {
		return account{}, err
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 31)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 31)
	if err1 != nil || err2 != nil || uid == 0 || gid == 0 {
		return account{}, errors.New("utilisateur ou groupe invalide, ou root : " + name)
	}
	return account{uid: uint32(uid), gid: int(int32(gid))}, nil
}

// become passe définitivement sous le compte, avec son seul groupe principal. Sous
// FreeBSD, les identités sont celles du processus entier.
func (a account) become() error {
	if err := syscall.Setgroups([]int{a.gid}); err != nil {
		return err
	}
	if err := syscall.Setgid(a.gid); err != nil {
		return err
	}
	if err := syscall.Setuid(int(a.uid)); err != nil {
		return err
	}
	if syscall.Setuid(0) == nil {
		return errors.New("retour à root possible après abandon")
	}
	return os.Chdir("/")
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
