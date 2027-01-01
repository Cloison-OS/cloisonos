// SPDX-License-Identifier: BSD-2-Clause

package netclass

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"syscall"

	"github.com/Cloison-OS/cloisonos/internal/ijson"
	"github.com/Cloison-OS/cloisonos/internal/schema"
)

// DefaultConfig : configuration enregistrée par l'API, dans son répertoire d'état.
const DefaultConfig = "/var/db/cloison-api/network.json"

// ConfigVersion est la seule version admise.
const ConfigVersion = 1

// MaxConfig borne le fichier.
const MaxConfig = 1 << 20

// Config est la configuration enregistrée : ce qui diffère des valeurs d'origine. L'API,
// sans privilège, l'écrit ; cloison-enclave, root, la lit sans lui faire confiance.
type Config struct {
	Version int `json:"version"`
	// Aliases : membres des alias modifiés. Un alias absent garde ses valeurs d'origine.
	Aliases []Change `json:"aliases,omitempty"`
	// Interfaces : cases réglées. Elles l'emportent sur la déclaration cloison:.
	Interfaces []InterfaceConfig `json:"interfaces,omitempty"`
	// Perimeters : ceux de toutes les Enclaves, sans default.
	Perimeters []Perimeter `json:"perimeters,omitempty"`
}

// InterfaceConfig porte les cases et l'adressage enregistrés d'une interface. Une interface qui n'est
// plus attribuée reste admise : la carte peut revenir.
type InterfaceConfig struct {
	Name   string `json:"name"`
	Blocks Blocks `json:"blocks"`
	// Addressing : adressage voulu ; nil : celui de l'initialisation.
	Addressing *Addressing `json:"addressing,omitempty"`
}

func (Config) Schema() schema.Object {
	return schema.Object{Name: "NetworkConfig", Description: "Alias, cases et adressage des interfaces, Perimeters.", Fields: map[string]schema.Field{
		"version":    {Description: "Version du format.", Min: schema.Int(ConfigVersion), Max: schema.Int(ConfigVersion)},
		"aliases":    {Description: "Alias modifiés.", MaxItems: 64},
		"interfaces": {Description: "Cases réglées, par interface.", MaxItems: 64},
		"perimeters": {Description: "Perimeters.", MaxItems: 64 * MaxPerimeters},
	}}
}

func (Change) Schema() schema.Object {
	return schema.Object{Name: "AliasChange", Description: "Membres d'un alias modifiable.", Fields: map[string]schema.Field{
		"name": {Description: "Nom de l'alias.", MinLength: 1, MaxLength: 31},
		"members": {Description: "Noms d'alias ou préfixes canoniques.", MaxItems: MaxMembers,
			Items: &schema.Field{MinLength: 1, MaxLength: 50}},
	}}
}

func (InterfaceConfig) Schema() schema.Object {
	return schema.Object{Name: "InterfaceBlocks", Description: "Cases et adressage d'une interface.", Fields: map[string]schema.Field{
		"name":       {Description: "Nom de l'interface.", Pattern: `^[a-z][a-z0-9_]*[0-9]$`, MaxLength: 15},
		"blocks":     {Description: "Cases réglées ; une case absente garde sa valeur."},
		"addressing": {Description: "Adressage voulu ; absent, celui de l'initialisation."},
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
	config  Config
}

// OriginPolicy : valeurs d'origine, aucune case enregistrée.
func OriginPolicy() *Policy {
	return &Policy{Aliases: Origin(), config: Config{Version: ConfigVersion}}
}

// Config rend une copie de la configuration dont la politique est tirée.
func (p *Policy) Config() Config {
	c := p.config
	c.Aliases = slices.Clone(c.Aliases)
	c.Interfaces = slices.Clone(c.Interfaces)
	c.Perimeters = slices.Clone(c.Perimeters)
	return c
}

// Blocks rend les cases d'une interface : enregistrées, sinon celles de sa déclaration.
func (p *Policy) Blocks(name string, declared Blocks) Blocks { return p.blocks[name].Over(declared) }

// SetAlias remplace les membres d'un alias ; nil : retour aux valeurs d'origine.
func (c *Config) SetAlias(name string, members []string) {
	c.Aliases = slices.DeleteFunc(c.Aliases, func(a Change) bool { return a.Name == name })
	if members != nil {
		c.Aliases = append(c.Aliases, Change{Name: name, Members: members})
	}
}

// SetBlocks règle les cases données d'une interface ; les autres restent inchangées.
func (c *Config) SetBlocks(name string, b Blocks) {
	i := slices.IndexFunc(c.Interfaces, func(i InterfaceConfig) bool { return i.Name == name })
	if i < 0 {
		c.Interfaces = append(c.Interfaces, InterfaceConfig{Name: name, Blocks: b})
		return
	}
	c.Interfaces[i].Blocks = b.Over(c.Interfaces[i].Blocks)
}

// PeerRefused dit quelle classe refusée par l'interface atteint un pair de tunnel, même
// en partie (ADR-0037, § 2) ; vide si aucune. blocks : cases de l'interface. Un tunnel
// ouvert à toute source (mode ANY) n'a pas de pair à contrôler.
func (p *Policy) PeerRefused(blocks Blocks, peer netip.Prefix) Class {
	for _, c := range Classes() {
		if !blocks.Refuses(c) {
			continue
		}
		ps, _ := p.Aliases.Resolve(c.Deny()) // alias de la plateforme : toujours connu
		if slices.ContainsFunc(ps, peer.Overlaps) {
			return c
		}
	}
	return ""
}

// Policy contrôle la configuration en entier : un seul écart la refuse toute.
func (c *Config) Policy() (*Policy, error) {
	if c.Version != ConfigVersion {
		return nil, errors.New("version inconnue")
	}
	s, err := New(c.Aliases)
	if err != nil {
		return nil, err
	}
	p := &Policy{Aliases: s, blocks: map[string]Blocks{}, config: *c}
	for _, i := range c.Interfaces {
		if _, dup := p.blocks[i.Name]; dup {
			return nil, fmt.Errorf("interface %.15q : %w", i.Name, ErrDuplicate)
		}
		if err := i.checkAddressing(); err != nil {
			return nil, err
		}
		p.blocks[i.Name] = i.Blocks
	}
	if err := c.checkPerimeters(); err != nil {
		return nil, err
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

// Load lit la configuration enregistrée. L'erreur satisfait os.ErrNotExist si elle est
// absente ; toute autre : illisible ou refusée.
//
// Le répertoire appartient à un compte sans privilège : aucun lien suivi, aucune attente
// sur un tube, lecture bornée.
func Load(path string) (*Policy, error) {
	b, err := read(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Source dit d'où vient une politique rendue par Recall.
type Source string

const (
	FromFile   Source = "file"       // configuration enregistrée
	FromLast   Source = "last_valid" // dernière configuration valide
	FromOrigin Source = "origin"     // valeurs d'origine
)

// Recall lit la configuration enregistrée. Absente, illisible ou refusée, elle laisse
// place à la dernière valide (last, tenue par cloison-enclave), avec l'erreur à signaler ;
// aux valeurs d'origine s'il n'y en a pas. Aucune configuration, ni maintenant ni avant :
// valeurs d'origine, sans erreur. La politique n'est jamais nil.
func Recall(path, last string) (*Policy, Source, error) {
	p, err := Load(path)
	if err == nil {
		return p, FromFile, nil
	}
	p, lerr := Load(last)
	if lerr == nil {
		return p, FromLast, err
	}
	if errors.Is(err, os.ErrNotExist) && errors.Is(lerr, os.ErrNotExist) {
		err = nil
	}
	return OriginPolicy(), FromOrigin, err
}

// Encode écrit la configuration, après le contrôle complet que refera son lecteur.
func (c Config) Encode() ([]byte, *Policy, error) {
	b, err := json.MarshalIndent(c, "", " ")
	if err != nil {
		return nil, nil, err
	}
	b = append(b, '\n')
	p, err := Parse(b)
	return b, p, err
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
