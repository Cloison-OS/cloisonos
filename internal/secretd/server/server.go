// SPDX-License-Identifier: BSD-2-Clause

// Package server est le service de cloison-secretd : le coffre (cache scellé et
// mini-PKI) derrière un socket Unix, sous une politique où tout est refusé par
// défaut.
package server

import (
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/pki"
	"github.com/Cloison-OS/cloisonos/internal/ratelimit"
	"github.com/Cloison-OS/cloisonos/internal/secretd"
)

// Bornes du service. L'API fait deux requêtes par heure en régime établi, et une
// émission à chaque démarrage.
const (
	// Timeout borne une connexion entière, de l'acceptation à la réponse.
	Timeout = 5 * time.Second
	// MaxConns : connexions traitées en même temps ; au-delà, ERROR busy.
	MaxConns = 8
	// MaxRequests et MaxCerts, par appelant et par fenêtre ; au-delà, REFUSED rate.
	MaxRequests = 120
	MaxCerts    = 20
	Window      = 10 * time.Minute
)

// peer est l'identité rendue par le noyau.
type peer struct {
	uid uint32
	pid int32
}

// Vault est ce que le service demande au coffre : certificats publics seulement.
type Vault interface {
	APIChain() [][]byte
	APICert(csr []byte) ([][]byte, error)
}

// Server sert une Enclave sur un socket.
type Server struct {
	enclave string
	policy  Policy
	vault   Vault
	aud     audit.Logger
	timeout time.Duration
	slots   chan struct{}
	peerOf  func(*net.UnixConn) (peer, error)

	requests, certs *ratelimit.Limiter

	mu     sync.Mutex
	logged map[string]time.Time // dernière ligne d'un refus répétable, par cause

	wg sync.WaitGroup
}

// New prépare le service de l'Enclave enclave.
func New(enclave string, p Policy, v Vault, aud audit.Logger) *Server {
	return &Server{enclave: enclave, policy: p, vault: v, aud: aud, timeout: Timeout,
		slots: make(chan struct{}, MaxConns), peerOf: peerOf,
		requests: ratelimit.New(MaxRequests, Window), certs: ratelimit.New(MaxCerts, Window),
		logged: map[string]time.Time{}}
}

// Serve traite les connexions de l jusqu'à sa fermeture, puis attend celles en cours.
func (s *Server) Serve(l *net.UnixListener) error {
	defer s.wg.Wait()
	for {
		c, err := l.AcceptUnix()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			// Passager (descripteurs épuisés, connexion abandonnée) : ne pas tourner à vide.
			time.Sleep(50 * time.Millisecond)
			continue
		}
		_ = c.SetDeadline(time.Now().Add(s.timeout))
		select {
		case s.slots <- struct{}{}:
		default:
			// Réponse courte dans un tampon vide : cette écriture n'attend pas l'appelant.
			_, _ = c.Write(secretd.EncodeError(&secretd.Error{Reason: secretd.ReasonBusy}))
			c.Close()
			if s.once("busy") {
				audit.Alert(s.aud, "secretd.refused", "reason", secretd.ReasonBusy, "enclave", s.enclave)
			}
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-s.slots }()
			defer c.Close()
			s.handle(c)
		}()
	}
}

// Purge oublie les fenêtres de limitation closes (appel périodique).
func (s *Server) Purge() {
	s.requests.Purge()
	s.certs.Purge()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, t := range s.logged {
		if time.Since(t) >= Window {
			delete(s.logged, k)
		}
	}
}

// once indique si la cause k est à journaliser : une fois par fenêtre. Un refus qui
// se provoque à volonté ne doit pas noyer le journal.
func (s *Server) once(k string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.logged[k]; ok && time.Since(t) < Window {
		return false
	}
	s.logged[k] = time.Now()
	return true
}

func (s *Server) handle(c *net.UnixConn) {
	p, err := s.peerOf(c)
	if err != nil {
		audit.Alert(s.aud, "secretd.refused", "reason", secretd.ReasonDenied, "enclave", s.enclave, "peer", "unknown")
		s.reply(c, nil, &secretd.Error{Refused: true, Reason: secretd.ReasonDenied})
		return
	}
	who := Subject{Enclave: s.enclave, UID: p.uid}
	id := []string{"enclave", s.enclave, "uid", strconv.FormatUint(uint64(p.uid), 10), "pid", strconv.Itoa(int(p.pid))}

	// L'appelant d'abord, sans lire un octet de lui, puis le débit, puis la requête.
	if !s.policy.Knows(who) {
		s.refuse(c, id, "", secretd.ReasonDenied)
		return
	}
	key := id[3]
	if _, ok, _ := s.requests.Reserve(key); !ok {
		s.refuseRate(c, id, "")
		return
	}
	b, err := io.ReadAll(io.LimitReader(c, secretd.HeaderMax+secretd.RequestMax+1))
	if err != nil {
		s.refuse(c, id, "", secretd.ReasonMalformed)
		return
	}
	req, err := secretd.DecodeRequest(b)
	if err != nil {
		s.refuse(c, id, "", secretd.ReasonOf(err))
		return
	}
	if !s.policy.Allows(who, req.Op) {
		s.refuse(c, id, req.Op, secretd.ReasonDenied)
		return
	}
	if req.Op == secretd.OpAPICert {
		if _, ok, _ := s.certs.Reserve(key); !ok {
			s.refuseRate(c, id, req.Op)
			return
		}
	}
	body, err := s.run(req)
	var e *secretd.Error
	switch {
	case err == nil:
		s.aud.Event("secretd.operation", append([]string{"op", string(req.Op), "result", "ok"}, id...)...)
		s.reply(c, body, nil)
	case errors.As(err, &e) && e.Refused:
		s.refuse(c, id, req.Op, e.Reason)
	default:
		audit.Alert(s.aud, "secretd.operation", append([]string{"op", string(req.Op), "result", "error", "reason", err.Error()}, id...)...)
		s.reply(c, nil, &secretd.Error{Reason: secretd.ReasonInternal})
	}
}

// run exécute une requête admise.
func (s *Server) run(req secretd.Request) ([]byte, error) {
	malformed := &secretd.Error{Refused: true, Reason: secretd.ReasonMalformed}
	switch req.Op {
	case secretd.OpAPIChain:
		if len(req.Body) != 0 {
			return nil, malformed
		}
		return slices.Concat(s.vault.APIChain()...), nil
	case secretd.OpAPICert:
		// Contrôlée ici d'abord : une demande fautive est un refus, tout autre échec est
		// celui du démon.
		if _, err := pki.ParseCSR(req.Body); err != nil {
			return nil, &secretd.Error{Refused: true, Reason: secretd.ReasonCSR}
		}
		chain, err := s.vault.APICert(req.Body)
		if err != nil {
			return nil, err
		}
		return slices.Concat(chain...), nil
	}
	return nil, &secretd.Error{Refused: true, Reason: secretd.ReasonOperation}
}

func (s *Server) refuse(c net.Conn, id []string, op secretd.Op, reason string) {
	kv := []string{"reason", reason}
	if op != "" {
		kv = append(kv, "op", string(op))
	}
	audit.Alert(s.aud, "secretd.refused", append(kv, id...)...)
	s.reply(c, nil, &secretd.Error{Refused: true, Reason: reason})
}

// refuseRate refuse un appelant trop pressé, journalisé une fois par fenêtre.
func (s *Server) refuseRate(c net.Conn, id []string, op secretd.Op) {
	if s.once("rate " + id[3]) {
		s.refuse(c, id, op, secretd.ReasonRate)
		return
	}
	s.reply(c, nil, &secretd.Error{Refused: true, Reason: secretd.ReasonRate})
}

func (s *Server) reply(c net.Conn, body []byte, e *secretd.Error) {
	if e != nil {
		_, _ = c.Write(secretd.EncodeError(e))
		return
	}
	_, _ = c.Write(secretd.EncodeOK(body))
}
