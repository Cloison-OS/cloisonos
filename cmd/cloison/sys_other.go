// SPDX-License-Identifier: BSD-2-Clause

//go:build !unix

package main

import "os"

var stopSignals = []os.Signal{os.Interrupt}

func noCoreDump() {}
