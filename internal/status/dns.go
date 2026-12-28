// SPDX-License-Identifier: BSD-2-Clause

package status

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"time"
)

// DNSResult est l'état du résolveur local (ADR-0031).
type DNSResult struct {
	// State : "validated" (réponse authentifiée DNSSEC), "unvalidated" (réponse sans
	// bit AD), "failing" (SERVFAIL, refus ou silence sur le nom sondé, alors que le
	// résolveur local répond) ou "unreachable" (le résolveur local ne répond pas).
	State string `json:"state"`
	Probe string `json:"probe"`
}

// Durées d'attente des deux requêtes de la sonde ; leur somme reste sous Period.
const (
	dnsTimeout   = 3 * time.Second // nom sondé : récursion comprise
	localTimeout = 2 * time.Second // nom local : ni récursion ni réseau
)

// localName est servi par unbound lui-même (zone locale par défaut), sans récursion ni
// amont : une réponse prouve que le résolveur local tourne, et rien de plus.
const localName = "localhost"

const flagRD = 0x0100 // récursion demandée

// dnsQuery construit une requête A pour name avec EDNS0 et le bit DO ; flags : flagRD,
// ou zéro pour une requête sans récursion.
func dnsQuery(id, flags uint16, name string) ([]byte, error) {
	b := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], flags)
	binary.BigEndian.PutUint16(b[4:], 1)  // QDCOUNT
	binary.BigEndian.PutUint16(b[10:], 1) // ARCOUNT (OPT)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" || len(label) > 63 {
			return nil, errors.New("dns : nom invalide")
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0, 0, 1, 0, 1) // fin du nom, type A, classe IN
	// OPT : nom racine, type 41, taille 1232, TTL étendu avec DO, RDLEN 0.
	b = append(b, 0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0)
	return b, nil
}

// dnsVerdict lit l'en-tête d'une réponse à la requête id ; vide si ce n'en est pas une.
func dnsVerdict(id uint16, resp []byte) string {
	if len(resp) < 12 || binary.BigEndian.Uint16(resp[0:]) != id {
		return ""
	}
	flags := binary.BigEndian.Uint16(resp[2:])
	if flags&0x8000 == 0 { // pas une réponse
		return ""
	}
	if rcode := flags & 0x000f; rcode != 0 && rcode != 3 { // NOERROR ou NXDOMAIN
		return "failing"
	}
	if flags&0x0020 != 0 { // AD
		return "validated"
	}
	return "unvalidated"
}

// ProbeDNS interroge le résolveur local server (hôte:port) sur name. Un silence ne dit
// pas d'où vient la panne : si l'amont est mort, la récursion reste elle aussi sans
// réponse. Une seconde requête, sur localName et sans récursion, tranche alors.
func ProbeDNS(ctx context.Context, server, name string) DNSResult {
	state := dnsAsk(ctx, server, name, flagRD, dnsTimeout)
	if state == "" {
		state = "unreachable"
		if dnsAsk(ctx, server, localName, 0, localTimeout) != "" {
			state = "failing"
		}
	}
	return DNSResult{State: state, Probe: name}
}

// dnsAsk pose une question et rend le verdict de la réponse ; vide sans réponse.
func dnsAsk(ctx context.Context, server, name string, flags uint16, timeout time.Duration) string {
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	q, err := dnsQuery(id, flags, name)
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return ""
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if _, err := c.Write(q); err != nil {
		return ""
	}
	buf := make([]byte, 1232)
	n, err := c.Read(buf)
	if err != nil {
		return ""
	}
	return dnsVerdict(id, buf[:n])
}
