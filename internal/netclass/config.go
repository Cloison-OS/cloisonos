// SPDX-License-Identifier: BSD-2-Clause

package netclass

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/Cloison-OS/cloisonos/internal/ijson"
	"github.com/Cloison-OS/cloisonos/internal/schema"
)

// DefaultConfig : configuration enregistrée par l'API, dans son répertoire d'état.
const DefaultConfig = "/var/db/cloison-api/network.json"

// ConfigVersion est la seule version admise.
const ConfigVersion = 1

// MaxConfig borne le fichier.
const MaxConfig = 256 << 10

// Config est la configuration enregistrée : ce qui diffère des valeurs d'origine. L'API,
// sans privilège, l'écrit ; cloison-enclave, root, la lit sans lui faire confiance.
type Config struct {
	Version int `json:"version"`
	// Aliases : membres des alias modifiés. Un alias absent garde ses valeurs d'origine.
	Aliases []Change `json:"aliases,omitempty"`
	// Interfaces : cases réglées. Elles l'emportent sur la déclaration cloison:.
	Interfaces []InterfaceConfig `json:"interfaces,omitempty"`
}

// InterfaceConfig porte les cases enregistrées d'une interface. Une interface qui n'est
// plus attribuée reste admise : la carte peut revenir.
type InterfaceConfig struct {
	Name   string `json:"name"`
	Blocks Blocks `json:"blocks"`
}

func (Config) Schema() schema.Object {
	return schema.Object{Name: "NetworkConfig", Description: "Alias et cases des interfaces.", Fields: map[string]schema.Field{
		"version":    {Description: "Version du format.", Min: schema.Int(ConfigVersion), Max: schema.Int(ConfigVersion)},
		"aliases":    {Description: "Alias modifiés.", MaxItems: 64},
		"interfaces": {Description: "Cases réglées, par interface.", MaxItems: 64},
	}}
}

func (Change) Schema() schema.Object {
	return schema.Object{Name: "AliasChange", Description: "Membres d'un alias modifiable.", Fields: map[string]schema.Field{
		"name": {Description: "Nom de l'alias.", MinLength: 1, MaxLength: 31},
		"members": {Description: "Noms d'alias, ou préfixes canoniques pour NET_BOGON.", MaxItems: MaxMembers,
			Items: &schema.Field{MinLength: 1, MaxLength: 50}},
	}}
}

func (InterfaceConfig) Schema() schema.Object {
	return schema.Object{Name: "InterfaceBlocks", Description: "Cases d'une interface.", Fields: map[string]schema.Field{
		"name":   {Description: "Nom de l'interface.", Pattern: `^[a-z][a-z0-9_]*[0-9]$`, MaxLength: 15},
		"blocks": {Description: "Cases réglées ; une case absente garde sa valeur."},
	}}
}

func (Blocks) Schema() schema.Object {
	return schema.Object{Name: "Blocks", Description: "Classes de sources refusées en entrée.", Fields: map[string]schema.Field{
		"block_public_networks":           {Description: "Refuse SYS_PUBLIC_DENY."},
		"block_public_networks_extended":  {Description: "Refuse SYS_PUBLIC_DENY_EXT."},
		"block_private_networks":          {Description: "Refuse SYS_PRIVATE_DENY."},
		"block_private_networks_extended": {Description: "Refuse SYS_PRIVATE_DENY_EXT."},
		"block_bogon_networks":            {Description: "Refuse SYS_BOGON_DENY (défaut)."},
	}}
}

// Policy est une configuration contrôlée : les alias qui en résultent et les cases.
type Policy struct {
	Aliases *Set
	blocks  map[string]Blocks
}

// OriginPolicy : valeurs d'origine, aucune case enregistrée.
func OriginPolicy() *Policy { return &Policy{Aliases: Origin()} }

// Blocks rend les cases d'une interface : enregistrées, sinon celles de sa déclaration.
func (p *Policy) Blocks(name string, declared Blocks) Blocks { return p.blocks[name].Over(declared) }

// Policy contrôle la configuration en entier : un seul écart la refuse toute.
func (c *Config) Policy() (*Policy, error) {
	if c.Version != ConfigVersion {
		return nil, errors.New("version inconnue")
	}
	s, err := New(c.Aliases)
	if err != nil {
		return nil, err
	}
	p := &Policy{Aliases: s, blocks: map[string]Blocks{}}
	for _, i := range c.Interfaces {
		if _, dup := p.blocks[i.Name]; dup {
			return nil, fmt.Errorf("interface %.15q : %w", i.Name, ErrDuplicate)
		}
		p.blocks[i.Name] = i.Blocks
	}
	return p, nil
}

// Parse lit une configuration : JSON strict (ADR-0041), aucun champ inconnu, puis contrôle
// complet.
func Parse(b []byte) (*Policy, error) {
	if len(b) > MaxConfig {
		return nil, errors.New("fichier trop gros")
	}
	canon, jerr := ijson.Canonical(b, ijson.Options{})
	if jerr != nil {
		return nil, fmt.Errorf("JSON refusé : %w", jerr)
	}
	v, err := schema.NewValidator(Config{})
	if err != nil {
		return nil, err
	}
	if bad := v.Validate(canon); len(bad) > 0 {
		return nil, fmt.Errorf("%s : %s", bad[0].Pointer, bad[0].Detail)
	}
	var c Config
	if err := json.Unmarshal(canon, &c); err != nil {
		return nil, errors.New("contenu refusé")
	}
	return c.Policy()
}

// Load lit la configuration enregistrée. Absente : valeurs d'origine, sans erreur.
// Illisible ou refusée : valeurs d'origine et l'erreur, à signaler. Le résultat n'est
// jamais nil.
//
// Le répertoire appartient à un compte sans privilège : aucun lien suivi, aucune attente
// sur un tube, lecture bornée.
func Load(path string) (*Policy, error) {
	b, err := read(path)
	if errors.Is(err, os.ErrNotExist) {
		return OriginPolicy(), nil
	}
	if err == nil {
		var p *Policy
		if p, err = Parse(b); err == nil {
			return p, nil
		}
	}
	return OriginPolicy(), err
}

func read(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("pas un fichier ordinaire")
	}
	return io.ReadAll(io.LimitReader(f, MaxConfig+1))
}
