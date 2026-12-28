// SPDX-License-Identifier: BSD-2-Clause

//go:build !freebsd

// Package sandbox enferme un processus qui n'a plus rien à ouvrir. Hors FreeBSD
// (développement, CI), il ne fait rien.
package sandbox

// Kind nomme le cloisonnement du système.
const Kind = "none"

// Enter : sans effet hors FreeBSD.
func Enter() error { return nil }

// NoTrace : sans effet hors FreeBSD.
func NoTrace() error { return nil }

// NoTraceAll : sans effet hors FreeBSD.
func NoTraceAll() error { return nil }
