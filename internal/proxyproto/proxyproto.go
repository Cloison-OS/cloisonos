// SPDX-License-Identifier: BSD-2-Clause

// Package proxyproto lit l'en-tête PROXY v2 que le relais L4 de mgmt place en
// tête de chaque connexion (ADR-0025 § 5). L'adresse du client qu'il porte sert
// à la limitation des essais et à l'audit, jamais d'identité.
package proxyproto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
)

// Signature de l'en-tête v2 (12 octets).
var signature = []byte{0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a}

// maxPayload borne la partie variable (adresses et TLV) que l'on accepte de lire.
const maxPayload = 512

var (
	ErrSignature = errors.New("proxyproto : signature v2 absente")
	ErrHeader    = errors.New("proxyproto : en-tête invalide")
)

// Header est le contenu utile d'un en-tête PROXY v2.
type Header struct {
	// Local est vrai pour la commande LOCAL (sonde du relais, sans client).
	Local bool
	// Source est l'adresse du client ; invalide si Local ou si la famille n'est
	// pas IPv4/IPv6 sur TCP.
	Source netip.AddrPort
	// Destination est l'adresse que le client a jointe : celle du relais.
	Destination netip.AddrPort
}

// Read lit exactement un en-tête PROXY v2 sur r, sans rien lire au-delà.
func Read(r io.Reader) (Header, error) {
	var h Header
	var fixed [16]byte
	if _, err := io.ReadFull(r, fixed[:]); err != nil {
		return h, err
	}
	if !bytes.Equal(fixed[:12], signature) {
		return h, ErrSignature
	}
	verCmd, famProto := fixed[12], fixed[13]
	n := int(binary.BigEndian.Uint16(fixed[14:16]))
	if verCmd>>4 != 2 || n > maxPayload {
		return h, ErrHeader
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return h, err
	}
	switch verCmd & 0x0f {
	case 0x0: // LOCAL
		h.Local = true
		return h, nil
	case 0x1: // PROXY
	default:
		return h, ErrHeader
	}
	switch famProto {
	case 0x11: // TCP sur IPv4 : src(4) dst(4) sport(2) dport(2)
		if n < 12 {
			return h, ErrHeader
		}
		a := netip.AddrFrom4([4]byte(payload[0:4]))
		h.Source = netip.AddrPortFrom(a, binary.BigEndian.Uint16(payload[8:10]))
		h.Destination = netip.AddrPortFrom(netip.AddrFrom4([4]byte(payload[4:8])), binary.BigEndian.Uint16(payload[10:12]))
	case 0x21: // TCP sur IPv6 : src(16) dst(16) sport(2) dport(2)
		if n < 36 {
			return h, ErrHeader
		}
		a := netip.AddrFrom16([16]byte(payload[0:16]))
		h.Source = netip.AddrPortFrom(a, binary.BigEndian.Uint16(payload[32:34]))
		h.Destination = netip.AddrPortFrom(netip.AddrFrom16([16]byte(payload[16:32])), binary.BigEndian.Uint16(payload[34:36]))
	default:
		return h, ErrHeader
	}
	return h, nil
}

// Encode produit un en-tête PROXY v2 (commande PROXY, TCP) pour src → dst.
// Utilisé par le relais et par les tests.
func Encode(src, dst netip.AddrPort) []byte {
	var b bytes.Buffer
	b.Write(signature)
	b.WriteByte(0x21)
	s, d := src.Addr().Unmap(), dst.Addr().Unmap()
	if s.Is4() && d.Is4() {
		b.WriteByte(0x11)
		_ = binary.Write(&b, binary.BigEndian, uint16(12))
		s4, d4 := s.As4(), d.As4()
		b.Write(s4[:])
		b.Write(d4[:])
	} else {
		b.WriteByte(0x21)
		_ = binary.Write(&b, binary.BigEndian, uint16(36))
		s16, d16 := s.As16(), d.As16()
		b.Write(s16[:])
		b.Write(d16[:])
	}
	_ = binary.Write(&b, binary.BigEndian, src.Port())
	_ = binary.Write(&b, binary.BigEndian, dst.Port())
	return b.Bytes()
}

// Addr adapte une adresse source en net.Addr pour http.Request.RemoteAddr.
func Addr(ap netip.AddrPort) net.Addr { return net.TCPAddrFromAddrPort(ap) }
