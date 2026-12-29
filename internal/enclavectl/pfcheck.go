// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"bytes"
	"context"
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

// pfctl lance le pfctl de la racine de la jail. /dev/pf n'est pas visible dans la
// jail : l'hôte l'ouvre et le passe sur l'entrée standard.
func (t *Tool) pfctl(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := t.Exec(ctx, Command{Stdin: pfDevice,
		Args: append([]string{"/usr/sbin/jexec", name, "/sbin/pfctl", "-q", "-p", "/dev/stdin"}, args...)})
	if err == nil && len(out) > maxProbe {
		err = errors.New("pfctl : sortie trop longue")
	}
	return out, err
}

// pushPF charge un jeu. Les règles arrivent par l'entrée standard et /dev/pf par la
// sortie : rien n'est écrit dans la jail.
func (t *Tool) pushPF(ctx context.Context, r *Ruleset) error {
	_, err := t.Exec(ctx, Command{Input: []byte(r.Text()), Stdout: pfDevice,
		Args: []string{"/usr/sbin/jexec", r.Enclave, "/sbin/pfctl", "-q", "-p", "/dev/stdout", "-f", "-"}})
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
//   - écart confirmé par une seconde lecture : alerte et rechargement ;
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
	for loads, confirmed := 0, false; ; {
		// La limite des ancres suit le nombre de tunnels, que seul l'API connaît : jamais
		// abaissée.
		anchors, err := t.anchorLimit(ctx, e.Name)
		var want *Ruleset
		drift := ""
		if err == nil {
			want = p.ruleset(e, t.policy(), anchors)
			drift, err = t.diffPF(ctx, want)
		}
		if err != nil {
			unchecked(clip(err.Error(), 200))
			return nil
		}
		if drift == "" {
			unchecked("")
			if loads > 0 {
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
		if loads == 0 {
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
		Args: []string{"/usr/sbin/jexec", r.Enclave, "/sbin/pfctl", "-p", "/dev/stderr", "-nvf", "-"}})
	if err != nil {
		return "", err
	}
	if len(out) > maxProbe {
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

// policy lit la configuration enregistrée. Refusée, elle laisse place aux valeurs
// d'origine, avec une alerte à chaque changement de cause.
func (t *Tool) policy() *netclass.Policy {
	p, err := netclass.Load(t.Config)
	reason := ""
	if err != nil {
		reason = clip(err.Error(), 200)
	}
	if t.changed("network-config", reason) {
		if reason != "" {
			audit.Alert(t.Audit, "network.config.refused", "reason", reason, "applied", "origin")
		} else {
			t.Audit.Event("network.config.accepted")
		}
	}
	return p
}

// changed dit si un constat diffère du précédent, et le garde : le relevé revient chaque
// minute. Vide, un constat est l'absence de défaut.
func (t *Tool) changed(key, value string) bool {
	path := filepath.Join(filepath.Dir(t.StateFile), "note."+key)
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
