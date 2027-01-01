// SPDX-License-Identifier: BSD-2-Clause

package naming

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

// NewUUID tire un UUID version 7 (RFC 9562, § 5.7) : 48 bits d'heure, 74 de hasard.
func NewUUID(now time.Time) string {
	var u [16]byte
	_, _ = rand.Read(u[:]) // n'échoue jamais (Go 1.24)
	ms := now.UnixMilli()
	for i := range 6 {
		u[i] = byte(ms >> (40 - 8*i))
	}
	u[6] = u[6]&0x0f | 0x70
	u[8] = u[8]&0x3f | 0x80
	h := hex.EncodeToString(u[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
