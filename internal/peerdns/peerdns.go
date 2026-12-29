// SPDX-License-Identifier: BSD-2-Clause

// Package peerdns résout les pairs d'un tunnel désignés par un nom DNS (ADR-0034,
// § 4 de la mise en œuvre). Il interroge le résolveur de la plateforme (ADR-0031 :
// local-unbound, DoT strict vers l'amont, validation DNSSEC locale) et rend, avec
// les adresses, la durée de vie de la réponse : l'alias du tunnel est mis à jour à
// son expiration.
//
// La bibliothèque standard ne rend pas la durée de vie : le paquet porte donc son
// propre client, réduit aux requêtes A et AAAA. Il ne valide rien lui-même ; la
// validation DNSSEC est celle du résolveur local, qui répond SERVFAIL à une
// réponse falsifiée.
package peerdns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Answer : adresses d'un nom dans une famille, et durée de vie de la réponse (la
// plus courte des enregistrements, alias CNAME compris).
type Answer struct {
	Addrs []netip.Addr
	TTL   time.Duration
}

// Resolver résout un nom dans une famille (IPv6 si v6, sinon IPv4). L'application
// des règles en dépend sous cette forme, pour les tests.
type Resolver interface {
	Lookup(ctx context.Context, name string, v6 bool) (Answer, error)
}

// ErrNotFound : le nom n'existe pas, ou n'a pas d'adresse dans cette famille.
var ErrNotFound = errors.New("dns : aucune adresse pour ce nom")

// MaxAddrs borne le nombre d'adresses retenues pour un nom.
const MaxAddrs = 64

const (
	typeA     = 1
	typeCNAME = 5
	typeAAAA  = 28
	classIN   = 1
)

// ValidName dit si s est un nom d'hôte pleinement qualifié : étiquettes de lettres,
// chiffres et tirets, deux au moins, 253 octets au plus, la dernière non numérique
// (ce n'est donc jamais une adresse). Le point final est admis.
func ValidName(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	return strings.ContainsFunc(last, func(r rune) bool { return r < '0' || r > '9' })
}

// query construit une requête pour name (type qtype), avec EDNS0 (1232 octets).
func query(id uint16, name string, qtype uint16) ([]byte, error) {
	if !ValidName(name) {
		return nil, errors.New("dns : nom invalide")
	}
	b := make([]byte, 12, 300)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(b[4:], 1)      // QDCOUNT
	binary.BigEndian.PutUint16(b[10:], 1)     // ARCOUNT (OPT)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0, byte(qtype>>8), byte(qtype), 0, classIN)
	// OPT : nom racine, type 41, taille 1232, TTL étendu nul, RDLEN 0.
	return append(b, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0), nil
}

var errMalformed = errors.New("dns : réponse mal formée")

// skipName saute un nom (étiquettes, ou renvoi de compression) et rend la
// position suivante.
func skipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errMalformed
		}
		n := int(msg[off])
		switch {
		case n == 0:
			return off + 1, nil
		case n&0xc0 == 0xc0:
			if off+2 > len(msg) {
				return 0, errMalformed
			}
			return off + 2, nil
		case n&0xc0 != 0:
			return 0, errMalformed
		}
		off += 1 + n
	}
}

// parse lit la réponse à la requête q (celle qu'a construite query). truncated :
// réponse tronquée, à redemander en TCP.
func parse(q, resp []byte, qtype uint16) (ans Answer, truncated bool, err error) {
	if len(resp) < len(q)-11 || len(resp) < 12 || resp[0] != q[0] || resp[1] != q[1] {
		return ans, false, errMalformed
	}
	flags := binary.BigEndian.Uint16(resp[2:])
	if flags&0x8000 == 0 || flags&0x7800 != 0 { // une réponse, à une requête standard
		return ans, false, errMalformed
	}
	if flags&0x0200 != 0 {
		return ans, true, nil
	}
	switch rcode := flags & 0x000f; rcode {
	case 0:
	case 3:
		return ans, false, ErrNotFound
	default:
		return ans, false, fmt.Errorf("dns : le résolveur répond par le code %d", rcode)
	}
	// La question doit être la nôtre : nom (casse indifférente), type et classe.
	question := q[12 : len(q)-11]
	if binary.BigEndian.Uint16(resp[4:]) != 1 || len(resp) < 12+len(question) ||
		!strings.EqualFold(string(resp[12:12+len(question)-4]), string(question[:len(question)-4])) ||
		string(resp[12+len(question)-4:12+len(question)]) != string(question[len(question)-4:]) {
		return ans, false, errMalformed
	}
	off := 12 + len(question)
	n := int(binary.BigEndian.Uint16(resp[6:]))
	ttl := uint32(1<<31 - 1)
	for i := 0; i < n; i++ {
		if off, err = skipName(resp, off); err != nil {
			return Answer{}, false, err
		}
		if off+10 > len(resp) {
			return Answer{}, false, errMalformed
		}
		rtype := binary.BigEndian.Uint16(resp[off:])
		class := binary.BigEndian.Uint16(resp[off+2:])
		rttl := binary.BigEndian.Uint32(resp[off+4:])
		rdlen := int(binary.BigEndian.Uint16(resp[off+8:]))
		off += 10
		if off+rdlen > len(resp) {
			return Answer{}, false, errMalformed
		}
		rdata := resp[off : off+rdlen]
		off += rdlen
		if class != classIN || (rtype != qtype && rtype != typeCNAME) {
			continue
		}
		if rttl&(1<<31) != 0 { // RFC 2181, § 8 : à traiter comme zéro
			rttl = 0
		}
		ttl = min(ttl, rttl)
		if rtype != qtype {
			continue
		}
		a, ok := netip.AddrFromSlice(rdata)
		if !ok || (qtype == typeA) != a.Is4() {
			return Answer{}, false, errMalformed
		}
		if len(ans.Addrs) < MaxAddrs {
			ans.Addrs = append(ans.Addrs, a)
		}
	}
	if len(ans.Addrs) == 0 {
		return Answer{}, false, ErrNotFound
	}
	slices.SortFunc(ans.Addrs, func(a, b netip.Addr) int { return a.Compare(b) })
	ans.Addrs = slices.Compact(ans.Addrs)
	ans.TTL = time.Duration(ttl) * time.Second
	return ans, false, nil
}

// UnixPrefix annonce, dans une adresse de résolveur, le relais DNS de l'Enclave mgmt
// (cloison-relayd -dns-listen) : « unix: » puis le chemin du socket.
const UnixPrefix = "unix:"

// Stub interroge un résolveur récursif, par défaut celui de la plateforme.
type Stub struct {
	Server  string        // hôte:port, ou unix:chemin ; vide : 127.0.0.1:53
	Timeout time.Duration // par échange ; zéro : 5 s
}

// Lookup résout name en UDP, puis en TCP si la réponse est tronquée. Le relais de mgmt
// n'a pas de TCP : une réponse tronquée (plus d'une quarantaine d'adresses IPv6) y est
// une erreur.
func (s *Stub) Lookup(ctx context.Context, name string, v6 bool) (Answer, error) {
	qtype := uint16(typeA)
	if v6 {
		qtype = typeAAAA
	}
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return Answer{}, err
	}
	q, err := query(binary.BigEndian.Uint16(idb[:]), name, qtype)
	if err != nil {
		return Answer{}, err
	}
	resp, err := s.exchange(ctx, "udp", q)
	if err != nil {
		return Answer{}, err
	}
	ans, truncated, err := parse(q, resp, qtype)
	if truncated {
		if resp, err = s.exchange(ctx, "tcp", q); err != nil {
			return Answer{}, err
		}
		if ans, truncated, err = parse(q, resp, qtype); truncated {
			return Answer{}, errMalformed
		}
	}
	return ans, err
}

func (s *Stub) exchange(ctx context.Context, network string, q []byte) ([]byte, error) {
	server, timeout := s.Server, s.Timeout
	if server == "" {
		server = "127.0.0.1:53"
	}
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return Exchange(ctx, network, server, q)
}

// Exchange pose une requête déjà construite à server (hôte:port, ou unix:chemin, qui
// l'emporte sur network) et rend la réponse brute, jusqu'à l'échéance de ctx.
func Exchange(ctx context.Context, network, server string, q []byte) ([]byte, error) {
	if path, ok := strings.CutPrefix(server, UnixPrefix); ok {
		network, server = "unix", path
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, network, server)
	if err != nil {
		return nil, fmt.Errorf("dns : résolveur injoignable : %w", err)
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if network == "udp" {
		if _, err := c.Write(q); err != nil {
			return nil, fmt.Errorf("dns : %w", err)
		}
		buf := make([]byte, 4096)
		n, err := c.Read(buf)
		if err != nil {
			return nil, fmt.Errorf("dns : pas de réponse du résolveur : %w", err)
		}
		return buf[:n], nil
	}
	msg := make([]byte, 2, 2+len(q))
	binary.BigEndian.PutUint16(msg, uint16(len(q)))
	if _, err := c.Write(append(msg, q...)); err != nil {
		return nil, fmt.Errorf("dns : %w", err)
	}
	var lb [2]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		return nil, fmt.Errorf("dns : pas de réponse du résolveur : %w", err)
	}
	buf := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(c, buf); err != nil {
		return nil, fmt.Errorf("dns : réponse interrompue : %w", err)
	}
	return buf, nil
}
