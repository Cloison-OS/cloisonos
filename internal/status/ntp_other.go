// SPDX-License-Identifier: BSD-2-Clause

//go:build !freebsd

package status

// kernelSync n'est implémenté que pour FreeBSD ; ailleurs (tests), état inconnu.
func kernelSync() (synced bool, known bool) { return false, false }
