// SPDX-License-Identifier: BSD-2-Clause

package source

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cloison-OS/cloisonos/internal/cinit/plan"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakeVolumes simule /dev et les volumes : « monter » revient à lier le
// répertoire du volume au point de montage.
type fakeVolumes struct {
	t        *testing.T
	contents map[string]string // périphérique → répertoire du contenu
	mounted  string
	mounts   int
	unmounts int
	failRead bool
}

func (f *fakeVolumes) volumes(dev string) *Volumes {
	mnt := filepath.Join(f.t.TempDir(), "mnt")
	return &Volumes{
		DevDir:     dev,
		MountPoint: mnt,
		Mount: func(_ context.Context, fstype, device, dir string) error {
			src, ok := f.contents[device]
			if !ok {
				return errors.New("périphérique inconnu")
			}
			if err := os.Remove(dir); err != nil {
				return err
			}
			f.mounted = dir
			f.mounts++
			return os.Symlink(src, dir)
		},
		Unmount: func(_ context.Context, dir string) error {
			if f.mounted != dir {
				return errors.New("non monté")
			}
			f.mounted = ""
			f.unmounts++
			if err := os.Remove(dir); err != nil {
				return err
			}
			return os.Mkdir(dir, 0o700)
		},
	}
}

func TestVolumesNoCloud(t *testing.T) {
	dev, vol := t.TempDir(), t.TempDir()
	write(t, filepath.Join(dev, "iso9660", "CIDATA"), "")
	write(t, filepath.Join(dev, "msdosfs", "config-2"), "")
	write(t, filepath.Join(dev, "iso9660", "autre"), "")
	write(t, filepath.Join(vol, "meta-data"), "instance-id: i-1\n")
	write(t, filepath.Join(vol, "user-data"), "#cloud-config\n")
	f := &fakeVolumes{t: t, contents: map[string]string{filepath.Join(dev, "iso9660", "CIDATA"): vol}}
	v := f.volumes(dev)

	c := v.Candidates()
	if len(c) != 2 || c[0].Kind != plan.KindNoCloud || c[0].FSType != "cd9660" || c[1].Kind != plan.KindConfigDrive || c[1].FSType != "msdosfs" {
		t.Fatalf("candidats = %+v", c)
	}
	found, err := v.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if found.Input.Kind != plan.KindNoCloud || string(found.Input.MetaData) != "instance-id: i-1\n" ||
		string(found.Input.UserData) != "#cloud-config\n" || found.Input.NetworkConfig != nil {
		t.Fatalf("données = %+v", found.Input)
	}
	if f.mounts != 1 || f.unmounts != 1 || f.mounted != "" {
		t.Fatalf("montages %d, démontages %d, monté %q", f.mounts, f.unmounts, f.mounted)
	}
}

func TestVolumesConfigDrive(t *testing.T) {
	dev, vol := t.TempDir(), t.TempDir()
	write(t, filepath.Join(dev, "msdosfs", "CONFIG-2"), "")
	write(t, filepath.Join(vol, "openstack", "latest", "meta_data.json"), `{"uuid":"i-2"}`)
	write(t, filepath.Join(vol, "openstack", "latest", "network_data.json"), `{}`)
	f := &fakeVolumes{t: t, contents: map[string]string{filepath.Join(dev, "msdosfs", "CONFIG-2"): vol}}
	found, err := f.volumes(dev).Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if found.Input.Kind != plan.KindConfigDrive || string(found.Input.MetaData) != `{"uuid":"i-2"}` ||
		string(found.Input.NetworkData) != `{}` || found.Input.UserData != nil || found.FSType != "msdosfs" {
		t.Fatalf("données = %+v", found)
	}
}

func TestVolumesAbsentAndUnmountOnError(t *testing.T) {
	dev := t.TempDir()
	f := &fakeVolumes{t: t}
	if _, err := f.volumes(dev).Read(context.Background()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("sans volume : %v", err)
	}
	// Volume présent mais illisible : erreur, et démontage quand même.
	vol := t.TempDir()
	write(t, filepath.Join(dev, "iso9660", "cidata"), "")
	if err := os.Symlink("/etc/passwd", filepath.Join(vol, "user-data")); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(vol, "meta-data"), "instance-id: i-1\n")
	f = &fakeVolumes{t: t, contents: map[string]string{filepath.Join(dev, "iso9660", "cidata"): vol}}
	_, err := f.volumes(dev).Read(context.Background())
	if err == nil || errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "lien symbolique") {
		t.Fatalf("lien symbolique : %v", err)
	}
	if f.mounts != 1 || f.unmounts != 1 {
		t.Fatalf("montages %d, démontages %d", f.mounts, f.unmounts)
	}
	// Montage impossible.
	f = &fakeVolumes{t: t, contents: map[string]string{}}
	if _, err := f.volumes(dev).Read(context.Background()); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("montage impossible : %v", err)
	}
}

func TestReadDirRefusals(t *testing.T) {
	// Lien symbolique sur un répertoire du chemin.
	vol, elsewhere := t.TempDir(), t.TempDir()
	write(t, filepath.Join(elsewhere, "latest", "meta_data.json"), `{"uuid":"x"}`)
	if err := os.Symlink(elsewhere, filepath.Join(vol, "openstack")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDir(vol, plan.KindConfigDrive); err == nil {
		t.Fatal("lien symbolique sur un répertoire accepté")
	}
	// Lien symbolique interne au volume : refusé aussi.
	vol = t.TempDir()
	write(t, filepath.Join(vol, "autre"), "instance-id: i-1\n")
	if err := os.Symlink("autre", filepath.Join(vol, "meta-data")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDir(vol, plan.KindNoCloud); err == nil {
		t.Fatal("lien symbolique interne accepté")
	}
	// Fichier trop grand.
	vol = t.TempDir()
	write(t, filepath.Join(vol, "meta-data"), strings.Repeat("x", plan.MaxMetaData+1))
	if _, err := ReadDir(vol, plan.KindNoCloud); err == nil || !strings.Contains(err.Error(), "trop grand") {
		t.Fatalf("fichier trop grand : %v", err)
	}
	// Répertoire à la place d'un fichier.
	vol = t.TempDir()
	if err := os.Mkdir(filepath.Join(vol, "user-data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDir(vol, plan.KindNoCloud); err == nil {
		t.Fatal("répertoire accepté comme fichier")
	}
	// Volume vide : aucun fichier, aucune erreur.
	in, err := ReadDir(t.TempDir(), plan.KindNoCloud)
	if err != nil || in.MetaData != nil || in.UserData != nil {
		t.Fatalf("volume vide : %+v %v", in, err)
	}
	if _, err := ReadDir(t.TempDir(), "autre"); err == nil {
		t.Fatal("sorte inconnue acceptée")
	}
}
