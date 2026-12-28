// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) OpenSurge for Mac contributors; modified by FlowWatch contributors.

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"open-mihomo-gateway/internal/controlapi"
)

func main() {
	socket := flag.String("socket", "/var/run/opensurge/helper.sock", "Unix socket path")
	allowedRoot := flag.String("allowed-config-root", "/Library/Application Support/OpenSurge", "only configs below this directory are accepted")
	socketGroup := flag.String("socket-group", "admin", "local group allowed to connect to the fixed-function helper")
	v2Config := flag.String("v2-config", "", "enable FlowWatch V2 runtime in helper from trusted config path")
	ownerBoundary := flag.Bool("owner-boundary", false, "serve the narrow FlowWatch owner boundary")
	p2Config := flag.String("p2-config", "", "enable P2 Path B + live BPF L2 runtime wiring from config path")
	productionRoot := flag.String("production-root", "", "explicit production-root path check (must match <production-root>/runtime)")
	p2LeaseSeconds := flag.Int("p2-lease-seconds", 120, "bounded local L2 takeover lease watchdog timeout in seconds")
	recoverOnly := flag.Bool("recover-only", false, "execute deterministic startup/exit crash recovery for -p2-config and exit without binding socket")
	autoRecoverAfter := flag.Duration("auto-recover-after", 0, "optional bounded watchdog timeout; helper closes socket and executes full recovery on expiration")
	flag.Parse()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if *ownerBoundary {
		ownerSocket := *socket
		if ownerSocket == "/var/run/opensurge/helper.sock" {
			ownerSocket = controlapi.DefaultOwnerHelperSocket
		}
		if *p2Config != "" {
			if err := controlapi.StartP2OwnerHelper(ctx, controlapi.P2HelperLaunchOptions{
				SocketPath:       ownerSocket,
				SocketGroup:      *socketGroup,
				ConfigPath:       *p2Config,
				ProductionRoot:   *productionRoot,
				LeaseSeconds:     *p2LeaseSeconds,
				RequireRoot:      true,
				RecoverOnly:      *recoverOnly,
				AutoRecoverAfter: *autoRecoverAfter,
				RecoverOnExit:    *autoRecoverAfter > 0,
			}); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		}
		if *recoverOnly || *autoRecoverAfter > 0 {
			fmt.Fprintln(os.Stderr, "-recover-only and -auto-recover-after require -p2-config")
			os.Exit(2)
		}
		if err := controlapi.ServeOwnerHelper(ctx, ownerSocket, *socketGroup); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *v2Config != "" {
		if err := controlapi.ServeHelperWithV2(ctx, *socket, *allowedRoot, *socketGroup, *v2Config); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if err := controlapi.ServeHelper(ctx, *socket, *allowedRoot, *socketGroup); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
