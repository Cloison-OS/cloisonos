// SPDX-License-Identifier: BSD-2-Clause

package apiclient

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/tlscert"
)

// serve lance un serveur TLS avec un certificat provisoire de l'API (ECDSA P-384)
// et renvoie son adresse et l'empreinte du certificat.
func serve(t *testing.T, h http.Handler, maxVersion uint16) (string, [sha256.Size]byte) {
	t.Helper()
	dir := t.TempDir()
	cert, _, _, err := tlscert.LoadOrCreate(filepath.Join(dir, "api.crt"), filepath.Join(dir, "api.key"), []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert},
		MinVersion: tls.VersionTLS12, MaxVersion: maxVersion})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String(), sha256.Sum256(cert.Certificate[0])
}

func TestParseFingerprint(t *testing.T) {
	want := sha256.Sum256([]byte("x"))
	text := FormatFingerprint(want)
	for _, s := range []string{text, strings.ToLower(text), strings.ReplaceAll(text, ":", ""), "  " + text + "\n"} {
		got, err := ParseFingerprint(s)
		if err != nil || got != want {
			t.Errorf("%q : %v", s, err)
		}
	}
	for _, s := range []string{"", "AA:BB", text + ":00", strings.Replace(text, text[:2], "ZZ", 1)} {
		if _, err := ParseFingerprint(s); err == nil {
			t.Errorf("%q acceptée", s)
		}
	}
}

func TestNewAddress(t *testing.T) {
	var pin [sha256.Size]byte
	for addr, base := range map[string]string{
		"10.0.3.15":      "https://10.0.3.15:443",
		"10.0.3.15:8443": "https://10.0.3.15:8443",
		"fd00::1":        "https://[fd00::1]:443",
		"[fd00::1]:8443": "https://[fd00::1]:8443",
		"routeur.lan":    "https://routeur.lan:443",
	} {
		c, err := New(addr, pin, time.Second)
		if err != nil || c.base != base {
			t.Errorf("%s : %v, %v", addr, c, err)
		}
	}
	for _, addr := range []string{"", "https://10.0.3.15", "admin@10.0.3.15", "10.0.3.15/v0"} {
		if _, err := New(addr, pin, time.Second); err == nil {
			t.Errorf("%q acceptée", addr)
		}
	}
}

func TestPinnedExchange(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v0/session", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("Content-Type %q", r.Header.Get("Content-Type"))
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"token":"jeton","expires_at":"2026-12-24T10:15:00Z","second_factor":"totp"}`))
	})
	mux.HandleFunc("GET /v0/whoami", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer jeton" {
			w.Header().Set("Retry-After", "42")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"too_many_attempts","message":"Trop d'essais."}`))
			return
		}
		_, _ = w.Write([]byte(`{"user":"alice","second_factor":"totp","expires_at":"2026-12-24T10:15:00Z"}`))
	})
	mux.HandleFunc("GET /v0/status", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://198.51.100.1/v0/status", http.StatusTemporaryRedirect)
	})
	addr, pin := serve(t, mux, 0)
	c, err := New(addr, pin, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s, err := c.Login(ctx, "alice", "bonne", "123456")
	if err != nil || s.Token != "jeton" || s.SecondFactor != "totp" || s.ExpiresAt.IsZero() {
		t.Fatalf("%+v %v", s, err)
	}
	w, raw, err := c.Whoami(ctx, s.Token)
	if err != nil || w.User != "alice" || len(raw) == 0 {
		t.Fatalf("%+v %v", w, err)
	}
	var ae *Error
	if _, _, err := c.Whoami(ctx, "autre"); !errors.As(err, &ae) || ae.Status != 429 ||
		ae.Kind != "too_many_attempts" || ae.RetryAfter != 42*time.Second {
		t.Fatalf("%v", err)
	}
	// Aucune redirection suivie : le jeton ne part que vers l'API épinglée.
	if _, _, err := c.Status(ctx, s.Token); !errors.As(err, &ae) || ae.Status != http.StatusTemporaryRedirect {
		t.Fatalf("%v", err)
	}
}

func TestPinMismatch(t *testing.T) {
	var hits atomic.Int32
	addr, pin := serve(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }), 0)
	other := pin
	other[0] ^= 1
	c, _ := New(addr, other, 5*time.Second)
	_, err := c.Login(context.Background(), "alice", "bonne", "123456")
	var pe *PinError
	if !errors.Is(err, ErrPin) || !errors.As(err, &pe) || pe.Got != pin {
		t.Fatalf("%v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("requête envoyée malgré l'empreinte inattendue")
	}
}

func TestTLS12Refused(t *testing.T) {
	var hits atomic.Int32
	addr, pin := serve(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }), tls.VersionTLS12)
	c, _ := New(addr, pin, 5*time.Second)
	if _, _, err := c.Status(context.Background(), "jeton"); err == nil {
		t.Fatal("serveur limité à TLS 1.2 accepté")
	}
	if hits.Load() != 0 {
		t.Fatal("requête envoyée en TLS 1.2")
	}
}

func TestPlainTextRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.NotFoundHandler(), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	c, _ := New(ln.Addr().String(), [sha256.Size]byte{}, 5*time.Second)
	if _, _, err := c.Status(context.Background(), "jeton"); err == nil {
		t.Fatal("serveur en clair accepté")
	}
}
