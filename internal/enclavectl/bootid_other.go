// SPDX-License-Identifier: BSD-2-Clause

//go:build !freebsd

package enclavectl

// KernelBootID : FreeBSD seulement.
func KernelBootID() string { return "" }
