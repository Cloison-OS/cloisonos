// SPDX-License-Identifier: BSD-2-Clause

package enclavestate

import "encoding/hex"

// FormatBootID met en forme kern.boot_id. syscall.Sysctl retire un dernier octet nul.
func FormatBootID(raw string) string {
	b := []byte(raw)
	if len(b) == 15 {
		b = append(b, 0)
	}
	if len(b) != 16 {
		return ""
	}
	return hex.EncodeToString(b)
}
