// SPDX-License-Identifier: BSD-2-Clause

package secretd

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"time"
)

// Client parle à cloison-secretd sur son socket Unix.
type Client struct {
	Socket  string
	Timeout time.Duration // 10 s par défaut, de bout en bout
}

// APIChain rend l'intermédiaire « services » courant et la racine.
func (c *Client) APIChain(ctx context.Context) ([]*x509.Certificate, error) {
	b, err := c.do(ctx, Request{Op: OpAPIChain})
	if err != nil {
		return nil, err
	}
	return parseChain(b, 2)
}

// APICert fait émettre le certificat TLS de l'API pour csr (PKCS #10, DER) : feuille,
// intermédiaire, racine.
func (c *Client) APICert(ctx context.Context, csr []byte) ([]*x509.Certificate, error) {
	b, err := c.do(ctx, Request{Op: OpAPICert, Body: csr})
	if err != nil {
		return nil, err
	}
	return parseChain(b, 3)
}

func (c *Client) do(ctx context.Context, r Request) ([]byte, error) {
	req, err := EncodeRequest(r)
	if err != nil {
		return nil, err
	}
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return nil, &Error{Reason: "démon injoignable"}
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	// Un refus peut fermer la connexion avant la fin de l'écriture : la réponse, si
	// elle existe, l'emporte sur l'échec de l'écriture.
	if _, err := conn.Write(req); err == nil {
		if uc, ok := conn.(*net.UnixConn); ok {
			_ = uc.CloseWrite()
		}
	}
	b, err := io.ReadAll(io.LimitReader(conn, HeaderMax+ResponseMax+1))
	if err != nil || len(b) == 0 {
		return nil, &Error{Reason: "pas de réponse"}
	}
	return DecodeResponse(b)
}
