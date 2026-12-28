// SPDX-License-Identifier: BSD-2-Clause

//go:build !freebsd

package enclavestate

// KernelBootID : FreeBSD seulement.
func KernelBootID() string { return "" }
