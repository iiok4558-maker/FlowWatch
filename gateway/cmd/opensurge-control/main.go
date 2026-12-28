// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) OpenSurge for Mac contributors; modified by FlowWatch contributors.

package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"open-mihomo-gateway/internal/controlapi"
	"open-mihomo-gateway/internal/webui"
)

var (
	buildVersion = "1.0.0"
	buildCommit  = ""
)

func main() {
	configPath := flag.String("config", "examples/config.example.yaml", "path to gateway config")
	addr := flag.String("addr", "127.0.0.1:61767", "loopback listen address")
	extraAddrsFlag := flag.String("extra-addr", "", "optional comma-separated Tailscale/loopback listen addresses")
	tailscaleListen := flag.Bool("tailscale-listen", false, "also bind on discovered local Tailscale IPv4 using the same port")
	storeDir := flag.String("store", "", "application support directory")
	helperSocket := flag.String("helper-socket", "/var/run/opensurge/helper.sock", "privileged helper socket")
	ownerHelperSocket := flag.String("owner-helper-socket", controlapi.DefaultOwnerHelperSocket, "fixed-function owner helper socket")
	ownerBoundary := flag.Bool("owner-boundary", false, "serve the narrow FlowWatch owner boundary")
	v2Mode := flag.Bool("v2", false, "enable FlowWatch V2 web gateway control plane")
	controlLogPath := flag.String("control-log", "", "optional path to control service log for redacted V2 logs view")
	direct := flag.Bool("direct-root", false, "run actions directly; requires root and is intended for development")
	refreshSetupToken := flag.Bool("refresh-setup-token", false, "issue a fresh local setup token if admin password is not initialized")
	resetAdmin := flag.Bool("reset-admin", false, "clear local admin password and authorize first-time setup again")
	flag.Parse()

	if *refreshSetupToken || *resetAdmin {
		if *storeDir == "" {
			fmt.Fprintln(os.Stderr, "--store is required")
			os.Exit(64)
		}
		store := controlapi.NewStore(*storeDir)
		if *resetAdmin {
			if err := store.ResetAdminAuth(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			fmt.Println("admin_reset=ok")
			fmt.Println("Open /Applications/FlowWatch.app to set a new admin password.")
			return
		}
		if err := store.RefreshSetupToken(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("setup_token_refreshed=ok")
		return
	}

	if *ownerBoundary {
		server, err := controlapi.New(controlapi.Options{
			OwnerMode:     true,
			Addr:          *addr,
			StoreDir:      *storeDir,
			OwnerExecutor: controlapi.OwnerHelperClient{SocketPath: *ownerHelperSocket},
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		fmt.Printf("VeeeGateway owner control boundary: %s\n", *addr)
		if err := server.Serve(ctx); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	var extraAddrs []string
	for _, raw := range strings.Split(*extraAddrsFlag, ",") {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			extraAddrs = append(extraAddrs, trimmed)
		}
	}
	if *tailscaleListen {
		if _, port, err := net.SplitHostPort(*addr); err == nil && port != "" {
			for _, tsIP := range discoverLocalTailscaleIPv4s() {
				extraAddrs = append(extraAddrs, net.JoinHostPort(tsIP, port))
			}
		}
	}

	runner := controlapi.ActionRunner(controlapi.HelperClient{SocketPath: *helperSocket})
	if *direct {
		runner = controlapi.DirectRunner{}
	}
	var v2Helper controlapi.V2HelperRunner
	if hr, ok := runner.(controlapi.V2HelperRunner); ok {
		v2Helper = hr
	}
	server, err := controlapi.New(controlapi.Options{
		ConfigPath:     *configPath,
		Addr:           *addr,
		ExtraAddrs:     extraAddrs,
		StoreDir:       *storeDir,
		V2Mode:         *v2Mode,
		Version:        buildVersion,
		Commit:         buildCommit,
		ControlLogPath: *controlLogPath,
		Runner:         runner,
		V2Helper:       v2Helper,
		Static:         webui.Handler(),
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	defer server.StopBackgroundWorkers()
	if *v2Mode {
		server.StartReconcileOnStartup(ctx)
	}
	fmt.Printf("FlowWatch Web Control API: %s\n", *addr)
	if len(extraAddrs) > 0 {
		fmt.Printf("FlowWatch Tailscale Control API: %s\n", strings.Join(extraAddrs, ", "))
	}
	if !*v2Mode {
		fmt.Printf("Open Web GUI: %s\n", server.BootstrapURL())
	}
	if err := server.Serve(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
		server.StopBackgroundWorkers()
		os.Exit(1)
	}
}

func discoverLocalTailscaleIPv4s() []string {
	_, cgnat, _ := net.ParseCIDR("100.64.0.0/10")
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var ips []string
	for _, nic := range ifaces {
		if nic.Flags&net.FlagUp == 0 || !strings.HasPrefix(nic.Name, "utun") {
			continue
		}
		addrs, err := nic.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip4 := ip.To4(); ip4 != nil && cgnat.Contains(ip4) {
				ips = append(ips, ip4.String())
			}
		}
	}
	return ips
}
