// SPDX-License-Identifier: BSD-2-Clause

//go:build !freebsd && !windows

package audit

// NewSandboxed : hors FreeBSD (essais, CI), le journal ordinaire.
func NewSandboxed(tag string) (Logger, error) { return NewSyslog(tag) }

// NewJailed : hors FreeBSD (essais, CI), le journal ordinaire.
func NewJailed(tag string) (Logger, error) { return NewSyslog(tag) }
