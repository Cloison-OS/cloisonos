// SPDX-License-Identifier: BSD-2-Clause

package lockmem

// protect : Linux ne sert qu'aux essais et à la CI.
func protect([]byte) error { return nil }
