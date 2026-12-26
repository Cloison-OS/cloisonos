// SPDX-License-Identifier: BSD-2-Clause

// Package source lit les datasources cloud-init de cloison-init. Ce lot couvre
// les datasources sans réseau (ADR-0025, B16) : NoCloud et ConfigDrive, sur un
// volume étiqueté monté en lecture seule le temps de la lecture.
//
// Les datasources HTTP des fournisseurs (169.254.42.42 chez Scaleway,
// 169.254.169.254 pour OpenStack et AWS) ne sont pas lus ici : system n'a jamais
// de réseau. Ils seront lus depuis la jail qui porte l'interface, puis transmis
// par socket ; ils implémenteront la même interface Source.
package source

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/Cloison-OS/cloisonos/internal/cinit/plan"
)

// ErrNotFound : aucun datasource présent.
var ErrNotFound = errors.New("aucun datasource")

// Found est un datasource lu : données brutes et provenance.
type Found struct {
	Input  plan.Input
	Device string // périphérique ou origine, pour l'audit
	FSType string
}

// Source est un datasource. Read rend ErrNotFound s'il est absent ; toute autre
// erreur signale un datasource présent mais illisible.
type Source interface {
	Name() string
	Read(ctx context.Context) (*Found, error)
}

// Volumes lit NoCloud et ConfigDrive sur un volume étiqueté.
type Volumes struct {
	// DevDir : répertoire des périphériques (/dev) ; les étiquettes sont sous
	// iso9660/ et msdosfs/ (classe GEOM label).
	DevDir string
	// MountPoint : répertoire de montage, privé à cloison-init.
	MountPoint string
	// Mount et Unmount : montage en lecture seule et démontage.
	Mount   func(ctx context.Context, fstype, device, dir string) error
	Unmount func(ctx context.Context, dir string) error
}

func (v *Volumes) Name() string { return "volumes" }

// Candidate est un volume étiqueté reconnu.
type Candidate struct {
	Kind   string // plan.KindNoCloud ou plan.KindConfigDrive
	Device string
	FSType string // cd9660 ou msdosfs
}

// labelDirs associe le répertoire d'étiquettes au type de système de fichiers.
var labelDirs = []struct{ dir, fstype string }{{"iso9660", "cd9660"}, {"msdosfs", "msdosfs"}}

// Candidates rend les volumes reconnus, NoCloud (étiquette cidata) avant
// ConfigDrive (étiquette config-2), sans tenir compte de la casse.
func (v *Volumes) Candidates() []Candidate {
	var out []Candidate
	for _, want := range []struct{ label, kind string }{{"cidata", plan.KindNoCloud}, {"config-2", plan.KindConfigDrive}} {
		for _, ld := range labelDirs {
			entries, err := os.ReadDir(filepath.Join(v.DevDir, ld.dir))
			if err != nil {
				continue
			}
			var names []string
			for _, e := range entries {
				if strings.EqualFold(e.Name(), want.label) {
					names = append(names, e.Name())
				}
			}
			sort.Strings(names)
			for _, n := range names {
				out = append(out, Candidate{Kind: want.kind, Device: filepath.Join(v.DevDir, ld.dir, n), FSType: ld.fstype})
			}
		}
	}
	return out
}

// Read monte le premier volume reconnu, lit ses fichiers et le démonte. Le
// démontage est garanti, y compris si la lecture échoue.
func (v *Volumes) Read(ctx context.Context) (found *Found, err error) {
	cands := v.Candidates()
	if len(cands) == 0 {
		return nil, ErrNotFound
	}
	c := cands[0]
	if err := os.MkdirAll(v.MountPoint, 0o700); err != nil {
		return nil, fmt.Errorf("point de montage : %w", err)
	}
	// Un montage resté d'une exécution interrompue est défait d'abord.
	_ = v.Unmount(ctx, v.MountPoint)
	if err := v.Mount(ctx, c.FSType, c.Device, v.MountPoint); err != nil {
		return nil, fmt.Errorf("montage de %s : %w", c.Device, err)
	}
	defer func() {
		// Le démontage ne dépend pas du contexte, qui peut être annulé.
		if uerr := v.Unmount(context.WithoutCancel(ctx), v.MountPoint); uerr != nil && err == nil {
			found, err = nil, fmt.Errorf("démontage de %s : %w", c.Device, uerr)
		}
	}()
	in, err := ReadDir(v.MountPoint, c.Kind)
	if err != nil {
		return nil, err
	}
	return &Found{Input: *in, Device: c.Device, FSType: c.FSType}, nil
}

// ReadDir lit les fichiers d'un datasource dans dir. Un fichier absent donne un
// contenu vide ; un lien symbolique, un fichier spécial ou trop grand est une erreur.
func ReadDir(dir, kind string) (*plan.Input, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	in := &plan.Input{Kind: kind}
	type file struct {
		name string
		max  int64
		dst  *[]byte
	}
	var files []file
	switch kind {
	case plan.KindNoCloud:
		files = []file{
			{"meta-data", plan.MaxMetaData, &in.MetaData},
			{"user-data", plan.MaxUserData, &in.UserData},
			{"network-config", plan.MaxNetworkConfig, &in.NetworkConfig},
		}
	case plan.KindConfigDrive:
		files = []file{
			{"openstack/latest/meta_data.json", plan.MaxMetaData, &in.MetaData},
			{"openstack/latest/user_data", plan.MaxUserData, &in.UserData},
			{"openstack/latest/network_data.json", plan.MaxNetworkConfig, &in.NetworkData},
		}
	default:
		return nil, errors.New("sorte de datasource inconnue")
	}
	for _, f := range files {
		b, err := readRegular(root, f.name, f.max)
		if err != nil {
			return nil, fmt.Errorf("%s : %w", f.name, err)
		}
		*f.dst = b
	}
	return in, nil
}

// readRegular lit un fichier ordinaire sous root, sans suivre aucun lien
// symbolique (ni sur le fichier, ni sur les répertoires du chemin) et sans
// dépasser max octets. Un fichier absent rend nil.
func readRegular(root *os.Root, name string, max int64) ([]byte, error) {
	parts := strings.Split(name, "/")
	for i := range parts {
		fi, err := root.Lstat(strings.Join(parts[:i+1], "/"))
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		last := i == len(parts)-1
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			return nil, errors.New("lien symbolique refusé")
		case !last && !fi.IsDir():
			return nil, errors.New("répertoire attendu")
		case last && !fi.Mode().IsRegular():
			return nil, errors.New("fichier ordinaire attendu")
		case last && fi.Size() > max:
			return nil, errors.New("fichier trop grand")
		}
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("fichier ordinaire attendu")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("fichier trop grand")
	}
	if b == nil {
		b = []byte{}
	}
	return b, nil
}
