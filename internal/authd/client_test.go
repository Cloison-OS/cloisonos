// SPDX-License-Identifier: BSD-2-Clause

package authd

import (
	"bytes"
	"context"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEncode(t *testing.T) {
	b, err := Encode("alice", "phrase", "123456", "192.0.2.1")
	if err != nil || !bytes.Equal(b, []byte("alice\x00phrase\x00123456\x00192.0.2.1\x00")) {
		t.Fatalf("%q %v", b, err)
	}
	for name, f := range map[string][4]string{
		"compte vide":        {"", "p", "1", ""},
		"code vide":          {"a", "p", "", ""},
		"contrôle":           {"a\nb", "p", "1", ""},
		"NUL":                {"a", "p\x00", "1", ""},
		"compte trop long":   {strings.Repeat("a", 33), "p", "1", ""},
		"phrase trop longue": {"a", strings.Repeat("p", 257), "1", ""},
	} {
		if _, err := Encode(f[0], f[1], f[2], f[3]); err == nil {
			t.Errorf("%s : accepté", name)
		}
	}
}

func TestParse(t *testing.T) {
	for line, want := range map[string]Result{
		"ACCEPT totp\n":        {Outcome: Accepted},
		"ACCEPT recovery 7\n":  {Outcome: Accepted, Recovery: true, RecoveryLeft: 7},
		"REFUSE\n":             {Outcome: Refused},
		"LOCKED\n":             {Outcome: Locked},
		"ERROR\n":              {Outcome: Failed},
		"ACCEPT\n":             {Outcome: Failed},
		"ACCEPT recovery -1\n": {Outcome: Failed},
		"ACCEPT recovery x\n":  {Outcome: Failed},
		"":                     {Outcome: Failed},
	} {
		if got := Parse(line); got != want {
			t.Errorf("%q : %+v au lieu de %+v", line, got, want)
		}
	}
}

// Faux cloison-authd : vérifie la requête reçue et répond reply.
func fake(t *testing.T, reply string, wantReq string) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "authd.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 0, 512)
		tmp := make([]byte, 512)
		for bytes.Count(buf, []byte{0}) < 4 {
			n, err := c.Read(tmp)
			if err != nil {
				return
			}
			buf = append(buf, tmp[:n]...)
		}
		if string(buf) != wantReq {
			_, _ = io.WriteString(c, "ERROR\n")
			return
		}
		_, _ = io.WriteString(c, reply)
	}()
	return sock
}

func TestClient(t *testing.T) {
	sock := fake(t, "ACCEPT recovery 3\n", "bob\x00pw\x00abcd efgh ijkl mnop\x00198.51.100.4\x00")
	c := &Client{Socket: sock, Timeout: 2 * time.Second}
	got := c.Check(context.Background(), "bob", "pw", "abcd efgh ijkl mnop", "198.51.100.4")
	if got != (Result{Outcome: Accepted, Recovery: true, RecoveryLeft: 3}) {
		t.Fatalf("%+v", got)
	}
}

func TestClientUnavailable(t *testing.T) {
	c := &Client{Socket: filepath.Join(t.TempDir(), "absent.sock"), Timeout: time.Second}
	if got := c.Check(context.Background(), "a", "p", "1", ""); got.Outcome != Failed {
		t.Fatalf("%+v", got)
	}
}

func TestClientInvalidFieldNotSent(t *testing.T) {
	c := &Client{Socket: filepath.Join(t.TempDir(), "absent.sock"), Timeout: time.Second}
	if got := c.Check(context.Background(), "a\nb", "p", "1", ""); got.Outcome != Refused {
		t.Fatalf("%+v", got)
	}
}
