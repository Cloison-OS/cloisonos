// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
	"github.com/Cloison-OS/cloisonos/internal/tunnelrules"
)

const (
	pfDevice = "/dev/pf"
	// driftDelay sépare deux lectures : une case peut être en cours d'application.
	driftDelay = 2 * time.Second
	// maxReloads : rechargements réussis mais sans effet, avant de couper l'Enclave.
	maxReloads = 3
)

// hostAudit : identité d'audit de ce qui pilote le réseau d'une jail (mac_cloisonpf).
const hostAudit = "64001"

// asHost fait lancer une commande sous l'identité de l'hôte. Une jail ne peut changer ni son
// pf, ni ses interfaces, adresses, routes ou sysctl : l'hôte seul peut poser cette identité.
// Ne la reçoivent que pfctl, ifconfig, route, sysctl et dhclient. Comme tout ce que lance
// l'outil (sandbox.NoTraceAll), ces processus ne peuvent pas être tracés depuis la jail.
func asHost(args ...string) []string {
	return append([]string{"/usr/sbin/setaudit", "-U", "-a", hostAudit}, args...)
}

// pfctlIn rend la commande du pfctl d'une jail.
func pfctlIn(name string, args ...string) []string {
	return append(asHost("/usr/sbin/jexec", name, "/sbin/pfctl"), args...)
}

// ifconfigIn rend la commande qui règle une interface d'une jail.
func ifconfigIn(name, ifname string, args ...string) []string {
	return slices.Clip(append(asHost("/sbin/ifconfig", "-j", name, ifname), args...))
}

// routeIn rend la commande qui change une route d'une jail.
func routeIn(name string, args ...string) []string {
	return append(asHost("/sbin/route", "-j", name, "-n"), args...)
}

// pfctl lance le pfctl de la racine de la jail. /dev/pf n'est pas visible dans la
// jail : l'hôte l'ouvre et le passe sur l'entrée standard.
func (t *Tool) pfctl(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := t.Exec(ctx, Command{Stdin: pfDevice,
		Args: pfctlIn(name, append([]string{"-q", "-p", "/dev/stdin"}, args...)...)})
	if err == nil && len(out) > maxOutput {
		err = errors.New("pfctl : sortie trop longue")
	}
	return out, err
}

// pushPF charge un jeu. Les règles arrivent par l'entrée standard et /dev/pf par la
// sortie : rien n'est écrit dans la jail.
func (t *Tool) pushPF(ctx context.Context, r *Ruleset) error {
	_, err := t.Exec(ctx, Command{Input: []byte(r.Text()), Stdout: pfDevice,
		Args: pfctlIn(r.Enclave, "-q", "-p", "/dev/stdout", "-f", "-")})
	return err
}

// loadPF charge et active pf dans une jail neuve, puis contrôle ce qui est en place.
func (t *Tool) loadPF(ctx context.Context, r *Ruleset) error {
	if err := t.pushPF(ctx, r); err != nil {
		return err
	}
	if _, err := t.pfctl(ctx, r.Enclave, "-e"); err != nil {
		return err
	}
	if err := t.checkPF(ctx, r.Enclave); err != nil {
		return err
	}
	drift, err := t.diffPF(ctx, r)
	if err == nil && drift != "" {
		err = fmt.Errorf("%w : %s", errUnfiltered, drift)
	}
	return err
}

// errUnfiltered : pf ne filtre plus dans la jail, sans doute possible.
var errUnfiltered = errors.New("pf ne filtre pas la jail")

// errExposed : bpf n'a pas pu être masqué dans la jail.
var errExposed = errors.New("bpf non masqué dans la jail")

// checkPF vérifie que pf filtre bien : actif, refus par défaut en tête du filtrage IP et
// en fin de filtrage Ethernet.
func (t *Tool) checkPF(ctx context.Context, name string) error {
	info, err := t.pfctl(ctx, name, "-s", "info")
	if err != nil {
		return err
	}
	if !bytes.Contains(info, []byte("Status: Enabled")) {
		return fmt.Errorf("%w : inactif", errUnfiltered)
	}
	rules, err := t.pfctl(ctx, name, "-s", "rules")
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(rules, []byte("block drop all\n")) {
		return fmt.Errorf("%w : règles inattendues", errUnfiltered)
	}
	ether, err := t.pfctl(ctx, name, "-s", "ether")
	if err != nil {
		return err
	}
	if !bytes.HasSuffix(bytes.TrimSpace(ether), []byte("ether block out l3 all")) {
		return fmt.Errorf("%w : règles Ethernet inattendues", errUnfiltered)
	}
	return nil
}

// guardPF compare pf à ce que donne la configuration enregistrée, relue à chaque essai, et
// recharge le jeu s'il en diffère.
//
//   - pf inactif, ou sans refus par défaut (checkPF) : l'Enclave est coupée ;
//   - écart confirmé par une seconde lecture : alerte et rechargement ; sans alerte si
//     seule une table diffère et que la configuration vient de changer ;
//   - écart toujours là après maxReloads rechargements réussis : l'Enclave est coupée ;
//   - lecture ou rechargement en échec : rien n'est coupé, le relevé suivant reprend.
func (t *Tool) guardPF(ctx context.Context, p *plan, e *enclave) error {
	if err := t.checkPF(ctx, e.Name); err != nil {
		return err
	}
	unchecked := func(reason string) {
		if t.changed("pf-unchecked."+e.Name, reason) && reason != "" {
			audit.Alert(t.Audit, "enclave.pf.unchecked", "enclave", e.Name, "reason", reason)
		}
	}
	if p == nil {
		unchecked("attribution des interfaces illisible")
		return nil
	}
	alerted := false
	for loads, confirmed := 0, false; ; {
		// La limite des ancres suit le nombre de tunnels, que seul l'API connaît : jamais
		// abaissée.
		anchors, err := t.anchorLimit(ctx, e.Name)
		var want *Ruleset
		drift, digest := "", ""
		if err == nil {
			pol := t.policy()
			digest = configDigest(pol)
			want = p.ruleset(e, pol, anchors)
			drift, err = t.diffPF(ctx, want)
		}
		if err != nil {
			unchecked(clip(err.Error(), 200))
			return nil
		}
		if drift == "" {
			unchecked("")
			t.changed("pf-config."+e.Name, digest)
			if alerted {
				t.Audit.Event("enclave.pf.restored", "enclave", e.Name)
			}
			return nil
		}
		if !confirmed {
			confirmed = true
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(driftDelay):
			}
			continue
		}
		if loads == maxReloads {
			return fmt.Errorf("%w : %s, malgré %d rechargements", errUnfiltered, drift, loads)
		}
		switch known := t.note("pf-config." + e.Name); {
		case loads > 0:
		case known != "" && known != digest && strings.HasPrefix(drift, "table "):
			// Configuration changée depuis le dernier contrôle : mise à jour, pas altération.
			t.Audit.Event("enclave.pf.updated", "enclave", e.Name, "table", strings.TrimPrefix(drift, "table "))
		default:
			alerted = true
			audit.Alert(t.Audit, "enclave.pf.drift", "enclave", e.Name, "drift", drift)
		}
		if err := t.pushPF(ctx, want); err != nil {
			return fmt.Errorf("jeu pf altéré (%s), rechargement en échec : %w", drift, err)
		}
		if err := t.checkPF(ctx, e.Name); err != nil {
			return err
		}
		loads, confirmed = loads+1, false
	}
}

// sections rend les règles d'un texte de pfctl, par section.
func sections(out []byte) map[Section][]string {
	m := map[Section][]string{}
	for l := range strings.Lines(string(out)) {
		l = strings.TrimRight(l, "\n")
		word, _, _ := strings.Cut(l, " ")
		switch word {
		case "", "set", "table":
		case "ether":
			m[SectionEther] = append(m[SectionEther], l)
		case "nat", "rdr", "binat", "nat-anchor", "rdr-anchor", "binat-anchor":
			m[SectionNAT] = append(m[SectionNAT], l)
		default:
			m[SectionFilter] = append(m[SectionFilter], l)
		}
	}
	return m
}

// diffPF compare pf à un jeu : règles des trois sections, puis contenu des tables. Il rend
// le premier écart, vide si tout est conforme.
//
// pfctl développe et normalise les règles : l'attendu passe par lui aussi, sans charger
// (-n), depuis la même jail, donc avec les mêmes noms de services et d'utilisateurs.
func (t *Tool) diffPF(ctx context.Context, r *Ruleset) (string, error) {
	out, err := t.Exec(ctx, Command{Input: []byte(r.text(false)), Stderr: pfDevice,
		Args: pfctlIn(r.Enclave, "-p", "/dev/stderr", "-nvf", "-")})
	if err != nil {
		return "", err
	}
	if len(out) > maxOutput {
		return "", errors.New("pfctl : sortie trop longue")
	}
	want := sections(out)
	if len(want[SectionFilter]) == 0 || len(want[SectionEther]) == 0 {
		return "", errors.New("pfctl : jeu attendu illisible")
	}
	for _, s := range []struct {
		section Section
		show    string
	}{{SectionFilter, "rules"}, {SectionNAT, "nat"}, {SectionEther, "ether"}} {
		out, err := t.pfctl(ctx, r.Enclave, "-s", s.show)
		if err != nil {
			return "", err
		}
		got := strings.FieldsFunc(string(out), func(c rune) bool { return c == '\n' })
		if d := diffLines(want[s.section], got); d != "" {
			return s.show + " " + d, nil
		}
	}
	out, err = t.pfctl(ctx, r.Enclave, "-s", "Tables")
	if err != nil {
		return "", err
	}
	names := strings.Fields(string(out))
	for _, tb := range r.Tables {
		if !slices.Contains(names, tb.Name) {
			return "table " + tb.Name + " absente", nil
		}
		out, err := t.pfctl(ctx, r.Enclave, "-t", tb.Name, "-T", "show")
		if err != nil {
			return "", err
		}
		if !sameTable(tb.Content, string(out)) {
			return "table " + tb.Name, nil
		}
	}
	return "", nil
}

// diffLines rend la première règle qui diffère.
func diffLines(want, got []string) string {
	for i := range max(len(want), len(got)) {
		switch {
		case i >= len(want):
			return "en trop : " + clip(got[i], 120)
		case i >= len(got):
			return "manque : " + clip(want[i], 120)
		case want[i] != got[i]:
			return "ligne " + strconv.Itoa(i+1) + " : " + clip(got[i], 120)
		}
	}
	return ""
}

// sameTable compare une table à ce qu'en montre pfctl, sans égard à l'ordre.
func sameTable(want netclass.Table, shown string) bool {
	in := map[netclass.Entry]bool{}
	for _, e := range want {
		in[e] = true
	}
	n := 0
	for _, f := range strings.Fields(shown) {
		s, not := strings.CutPrefix(f, "!")
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s) // adresse seule : pfctl omet sa longueur
			if aerr != nil {
				return false
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if !in[netclass.Entry{Prefix: p, Not: not}] {
			return false
		}
		n++
	}
	return n == len(in)
}

var anchorsLine = regexp.MustCompile(`(?m)^anchors +hard limit +([0-9]{1,9})$`)

// anchorLimit rend la limite d'ancres à écrire dans le jeu : celle de pf, si elle a été
// relevée. pf affiche 0 pour « sans limite ».
func (t *Tool) anchorLimit(ctx context.Context, name string) (int, error) {
	out, err := t.pfctl(ctx, name, "-s", "memory")
	if err != nil {
		return 0, err
	}
	m := anchorsLine.FindSubmatch(out)
	if m == nil {
		return 0, errors.New("pfctl : limite d'ancres illisible")
	}
	n, _ := strconv.Atoi(string(m[1]))
	if n == 0 {
		n = tunnelrules.MaxAnchorLimit
	}
	return min(max(n, tunnelrules.DefaultAnchorLimit), tunnelrules.MaxAnchorLimit), nil
}

// LastConfig garde la dernière configuration valide, dans le répertoire d'état de
// cloison-init (root, 0700), hors de portée de l'API.
const LastConfig = "network-last.json"

// policy lit la configuration enregistrée et en garde copie. Refusée, elle laisse place à
// la dernière valide, avec une alerte à chaque changement de cause.
func (t *Tool) policy() *netclass.Policy {
	last := filepath.Join(t.StateDir, LastConfig)
	p, from, err := netclass.Recall(t.Config, last)
	reason := ""
	if err != nil {
		reason = clip(err.Error(), 200)
	}
	if t.changed("network-config", reason) {
		if reason != "" {
			audit.Alert(t.Audit, "network.config.refused", "reason", reason, "applied", string(from))
		} else {
			t.Audit.Event("network.config.accepted")
		}
	}
	if from == netclass.FromFile {
		if werr := keep(last, p); werr != nil {
			audit.Alert(t.Audit, "network.config.not_kept", "reason", clip(werr.Error(), 200))
		}
	}
	return p
}

// keep garde une configuration valide, si elle diffère de celle déjà gardée.
func keep(last string, p *netclass.Policy) error {
	b, _, err := p.Config().Encode()
	if err != nil {
		return err
	}
	if old, err := os.ReadFile(last); err == nil && bytes.Equal(old, b) {
		return nil
	}
	return atomicfile.Write(last, b, 0o600)
}

func configDigest(p *netclass.Policy) string {
	b, _ := json.Marshal(p.Config())
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

// note rend un constat gardé par changed.
func (t *Tool) note(key string) string {
	b, _ := os.ReadFile(t.notePath(key))
	return string(b)
}

func (t *Tool) notePath(key string) string {
	return filepath.Join(filepath.Dir(t.StateFile), "note."+key)
}

// changed dit si un constat diffère du précédent, et le garde : le relevé revient chaque
// minute. Vide, un constat est l'absence de défaut.
func (t *Tool) changed(key, value string) bool {
	path := t.notePath(key)
	if old, err := os.ReadFile(path); (err != nil && value == "") || (err == nil && string(old) == value) {
		return false
	}
	if value == "" {
		_ = os.Remove(path)
		return true
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err == nil {
		_ = atomicfile.Write(path, []byte(value), 0o600) // au pire, répété
	}
	return true
}
