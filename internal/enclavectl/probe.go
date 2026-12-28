// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"

	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
)

// ProbeArg : premier argument du processus de relevé, lancé par l'outil lui-même.
const ProbeArg = "probe"

// Bornes d'un relevé.
const (
	maxProbe          = 256 << 10
	maxProbeAddresses = 64
)

// probed est une interface vue depuis une jail.
type probed struct {
	Name  string   `json:"name"`
	MAC   string   `json:"mac,omitempty"`
	Up    bool     `json:"up"`
	Addrs []string `json:"addrs"`
	// Refused : ce que le script de dhclient a refusé du serveur (refusedDir).
	Refused string `json:"refused,omitempty"`
}

// ProbeChild est le processus de relevé : il entre dans la jail (jid), abandonne
// root, puis écrit les interfaces qu'il y voit. Rien de ce que contient la jail n'est
// exécuté : le code est celui de l'hôte, déjà chargé, et ne peut pas être tracé.
func ProbeChild(jid string, out io.Writer) error {
	if err := enterJail(jid); err != nil {
		return err
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return err
	}
	list := []probed{}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		p := probed{Name: i.Name, MAC: i.HardwareAddr.String(), Up: i.Flags&net.FlagUp != 0, Addrs: []string{}}
		addrs, err := i.Addrs()
		if err != nil {
			return err
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				p.Addrs = append(p.Addrs, n.String())
			}
		}
		p.Refused = readRefused(i.Name)
		list = append(list, p)
	}
	return json.NewEncoder(out).Encode(list)
}

// readRefused lit la note d'une interface, depuis la jail et sans privilège : ni lien
// suivi, ni attente sur un tube, ni lecture sans borne.
func readRefused(name string) string {
	if strings.ContainsRune(name, '/') {
		return ""
	}
	f, err := os.OpenFile(refusedDir+"/refused."+name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(f, maxRefused))
	return string(b)
}

// parseProbe contrôle un relevé. Il vient d'une jail, donc d'une source non fiable :
// seules les interfaces que l'hôte y a mises (want) sont gardées, et leurs adresses
// bornées et validées. Une interface attendue mais absente est une erreur. Les refus DHCP
// sont rendus par interface.
func parseProbe(b []byte, want []string, link string) ([]enclavestate.Interface, map[string]string, error) {
	if len(b) > maxProbe {
		return nil, nil, errors.New("relevé trop gros")
	}
	var list []probed
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, nil, errors.New("relevé illisible")
	}
	out, refused := []enclavestate.Interface{}, map[string]string{}
	for _, name := range want {
		at := slices.IndexFunc(list, func(p probed) bool { return p.Name == name })
		if at < 0 {
			return nil, nil, errors.New("interface " + name + " absente de la jail")
		}
		p := list[at]
		i := enclavestate.Interface{Name: name, Up: p.Up, EnclaveLink: name == link, Addresses: []netip.Prefix{}}
		if hw, err := net.ParseMAC(p.MAC); err == nil && len(hw) == 6 {
			i.MAC = hw.String()
		}
		for _, s := range p.Addrs {
			a, err := netip.ParsePrefix(s)
			if err != nil || len(i.Addresses) == maxProbeAddresses || slices.Contains(i.Addresses, a) {
				continue
			}
			i.Addresses = append(i.Addresses, a)
		}
		if l := refusedList(p.Refused); l != "" {
			refused[name] = l
		}
		out = append(out, i)
	}
	return out, refused, nil
}
