// SPDX-License-Identifier: BSD-2-Clause

package tokenstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// Profils d'appliance de la CLI (ADR-0018, révision du 2026-12-27) : un fichier
// profiles.json dans le répertoire des sessions, en 0600, et un répertoire par
// profil (profiles/<nom>/, en 0700) pour sa session et sa racine.

const (
	profilesFile = "profiles.json"
	profilesDir  = "profiles"
	// ProfilesVersion est la version du format du fichier de profils.
	ProfilesVersion = 1
	// maxProfiles borne le fichier de profils lu.
	maxProfiles = 64 << 10
	// maxField borne chaque champ d'un profil.
	maxField = 255
)

// ErrProfiles : fichier de profils illisible ou invalide. Il n'est jamais
// remplacé d'office : il porte la configuration de l'utilisateur.
var ErrProfiles = errors.New("fichier de profils invalide")

// Profile est une appliance : rien de secret n'y figure. L'empreinte est celle
// de la racine (forme de la console), vide tant qu'aucune n'est connue ; User est
// le compte par défaut.
type Profile struct {
	API         string `json:"api"`
	ServerName  string `json:"server_name"`
	Fingerprint string `json:"fingerprint,omitempty"`
	User        string `json:"user,omitempty"`
}

// Profiles est le contenu du fichier de profils.
type Profiles struct {
	Version  int                `json:"version"`
	Current  string             `json:"current,omitempty"`
	Profiles map[string]Profile `json:"profiles"`
}

// Names renvoie les noms des profils, triés.
func (p Profiles) Names() []string {
	names := make([]string, 0, len(p.Profiles))
	for n := range p.Profiles {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// windowsReserved : noms de périphériques de Windows, refusés partout pour qu'un
// profil se range sous le même nom sur tous les systèmes.
var windowsReserved = []string{"con", "prn", "aux", "nul",
	"com0", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
	"lpt0", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9"}

// ValidProfileName applique la règle de nom des objets : 31 caractères au plus,
// minuscules, chiffres, « - » et « _ », commence par une lettre.
func ValidProfileName(name string) error {
	if name == "" || len(name) > 31 || name[0] < 'a' || name[0] > 'z' {
		return errors.New("nom de profil invalide : 1 à 31 caractères, minuscules, chiffres, « - » ou « _ », commençant par une lettre")
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return errors.New("nom de profil invalide : 1 à 31 caractères, minuscules, chiffres, « - » ou « _ », commençant par une lettre")
		}
	}
	if slices.Contains(windowsReserved, name) {
		return fmt.Errorf("nom de profil réservé : %s", name)
	}
	return nil
}

func validField(s string) bool {
	if len(s) > maxField {
		return false
	}
	for _, r := range s {
		if r < ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return false
		}
	}
	return true
}

// ProfilesPath renvoie le chemin du fichier de profils.
func (s Store) ProfilesPath() string { return filepath.Join(s.Dir, profilesFile) }

func (s Store) badProfiles(why string) error {
	return fmt.Errorf("%w (%s) : %s", ErrProfiles, s.ProfilesPath(), why)
}

// LoadProfiles lit le fichier de profils ; absent, il est vide. Les contrôles
// de droits sont ceux des sessions ; un contenu invalide est refusé
// (ErrProfiles), sans être supprimé.
func (s Store) LoadProfiles() (Profiles, error) {
	empty := Profiles{Version: ProfilesVersion, Profiles: map[string]Profile{}}
	raw, ok, err := s.readMax(s.ProfilesPath(), maxProfiles)
	if err != nil || !ok {
		return empty, err
	}
	if len(raw) > maxProfiles {
		return empty, s.badProfiles("trop long")
	}
	var p Profiles
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return empty, s.badProfiles("JSON illisible")
	}
	if dec.More() {
		return empty, s.badProfiles("contenu après l'objet JSON")
	}
	if p.Version != ProfilesVersion {
		return empty, s.badProfiles(fmt.Sprintf("version %d inconnue (attendue : %d)", p.Version, ProfilesVersion))
	}
	if p.Profiles == nil {
		p.Profiles = map[string]Profile{}
	}
	for name, pr := range p.Profiles {
		if err := ValidProfileName(name); err != nil {
			return empty, s.badProfiles(err.Error())
		}
		if pr.API == "" || !validField(pr.API) || !validField(pr.ServerName) || !validField(pr.Fingerprint) || !validField(pr.User) {
			return empty, s.badProfiles("profil " + name + " incomplet ou invalide")
		}
	}
	if _, ok := p.Profiles[p.Current]; p.Current != "" && !ok {
		return empty, s.badProfiles("profil courant inconnu")
	}
	return p, nil
}

// SaveProfiles écrit le fichier de profils, de façon atomique, en 0600.
func (s Store) SaveProfiles(p Profiles) error {
	p.Version = ProfilesVersion
	if p.Profiles == nil {
		p.Profiles = map[string]Profile{}
	}
	for name, pr := range p.Profiles {
		if err := ValidProfileName(name); err != nil {
			return err
		}
		if !validField(pr.API) || !validField(pr.ServerName) || !validField(pr.Fingerprint) || !validField(pr.User) ||
			strings.TrimSpace(pr.API) == "" {
			return fmt.Errorf("profil %s invalide", name)
		}
	}
	if _, ok := p.Profiles[p.Current]; p.Current != "" && !ok {
		return fmt.Errorf("profil courant inconnu : %s", p.Current)
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return s.write(s.ProfilesPath(), append(data, '\n'))
}
