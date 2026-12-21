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
	// State : "validated" (réponse authentifiée DNSSEC), "unvalidated" (réponse
	// sans bit AD), "failing" (SERVFAIL, refus) ou "unreachable".
	State string `json:"state"`
	Probe string `json:"probe"`
}

// dnsQuery construit une requête A pour name avec EDNS0 et le bit DO.
func dnsQuery(id uint16, name string) ([]byte, error) {
	b := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(b[4:], 1)      // QDCOUNT
	binary.BigEndian.PutUint16(b[10:], 1)     // ARCOUNT (OPT)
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

// dnsVerdict lit l'en-tête d'une réponse à la requête id.
func dnsVerdict(id uint16, resp []byte) string {
	if len(resp) < 12 || binary.BigEndian.Uint16(resp[0:]) != id {
		return "unreachable"
	}
	flags := binary.BigEndian.Uint16(resp[2:])
	if flags&0x8000 == 0 { // pas une réponse
		return "unreachable"
	}
	if rcode := flags & 0x000f; rcode != 0 && rcode != 3 { // NOERROR ou NXDOMAIN
		return "failing"
	}
	if flags&0x0020 != 0 { // AD
		return "validated"
	}
	return "unvalidated"
}

// ProbeDNS interroge le résolveur server (hôte:port) sur name.
func ProbeDNS(ctx context.Context, server, name string) DNSResult {
	res := DNSResult{State: "unreachable", Probe: name}
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	q, err := dnsQuery(id, name)
	if err != nil {
		return res
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return res
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if _, err := c.Write(q); err != nil {
		return res
	}
	buf := make([]byte, 1232)
	n, err := c.Read(buf)
	if err != nil {
		return res
	}
	res.State = dnsVerdict(id, buf[:n])
	return res
}
