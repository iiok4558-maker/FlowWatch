package controlapi

import (
	"strings"
	"testing"

	"open-mihomo-gateway/internal/macosnetwork"
)

func TestRTAdvDPreflightBlocksUnsafeTopologies(t *testing.T) {
	spec := RTAdvDSpec{
		Interface:          "lan0",
		Prefix:             "fd00:db8:1::/64",
		RouterLifetimeSec:  1800,
		Preference:         "high",
		RDNSSAddrs:         []string{"fd00:db8:1::1"},
		DNSSLDomains:       []string{"lan"},
		MTU:                1500,
		AcceptRTAdvCleared: true,
	}
	// External RA still active -> MUST block.
	capsExt := macosnetwork.IPv6HostCapabilities{
		IPv6ForwardingEnabled: true,
		RTAdvDAvailable:       true,
		PFCTLAvailable:        true,
		PhysicalLANs:          []macosnetwork.IPv6LANInterface{{Name: "lan0", Active: true, IPv6Prefixes: []string{"fd00:db8:1::/64"}}},
		ExternalRARouters:     []macosnetwork.IPv6RARouter{{Interface: "lan0", Gateway: "fe80::1%lan0", IsExternal: true}},
	}
	if err := CheckRAPreflight(spec, capsExt); err == nil || !strings.Contains(err.Error(), "external_lan_ra_active") {
		t.Fatalf("expected external RA block, got %v", err)
	}
	// Dual LAN prefix conflict -> MUST block.
	capsDual := macosnetwork.IPv6HostCapabilities{
		IPv6ForwardingEnabled: true,
		RTAdvDAvailable:       true,
		PFCTLAvailable:        true,
		PhysicalLANs: []macosnetwork.IPv6LANInterface{
			{Name: "lan0", Active: true, IPv6Prefixes: []string{"fd00:db8:1::/64"}},
			{Name: "lan1", Active: true, IPv6Prefixes: []string{"fd00:db8:1::/64"}},
		},
	}
	if err := CheckRAPreflight(spec, capsDual); err == nil || !strings.Contains(err.Error(), "dual_lan_ipv6_prefix_conflict") {
		t.Fatalf("expected dual-LAN block, got %v", err)
	}
	// accept_rtadv still enabled -> MUST block.
	capsClean := macosnetwork.IPv6HostCapabilities{
		IPv6ForwardingEnabled: true,
		RTAdvDAvailable:       true,
		PFCTLAvailable:        true,
		PhysicalLANs:          []macosnetwork.IPv6LANInterface{{Name: "lan0", Active: true, IPv6Prefixes: []string{"fd00:db8:1::/64"}}},
	}
	specNoClear := spec
	specNoClear.AcceptRTAdvCleared = false
	if err := CheckRAPreflight(specNoClear, capsClean); err == nil || !strings.Contains(err.Error(), "accept_rtadv") {
		t.Fatalf("expected accept_rtadv block, got %v", err)
	}
	// Safe single-LAN with cleared accept_rtadv -> PASS.
	if err := CheckRAPreflight(spec, capsClean); err != nil {
		t.Fatalf("expected clean preflight pass, got %v", err)
	}
}

func TestRTAdvDConfigAndWithdrawalRender(t *testing.T) {
	conf, err := RenderRTAdvDConfig(RTAdvDSpec{
		Interface:         "lan0",
		Prefix:            "fd00:db8:1::/64",
		RouterLifetimeSec: 1800,
		Preference:        "medium",
		RDNSSAddrs:        []string{"fd00:db8:1::1"},
		DNSSLDomains:      []string{"home.arpa"},
		MTU:               1500,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`addr="fd00:db8:1::"`, `prefixlen#64`, `rltime#1800`, `rdnssaddrs#1`, `rdnssaddr="fd00:db8:1::1"`, `dnssldomains#1`, `dnssldomain="home.arpa"`, `mtu#1500`} {
		if !strings.Contains(conf, want) {
			t.Fatalf("missing %q in rtadvd config:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "rtpref") {
		t.Fatalf("macOS 27.0 rtadvd.conf must not emit invalid rtpref capability:\n%s", conf)
	}
	// Multi-RDNSS / multi-DNSSL must emit indexed keys (rdnssaddr0, rdnssaddr1, ...).
	multi, err := RenderRTAdvDConfig(RTAdvDSpec{
		Interface:         "lan0",
		Prefix:            "fd00:db8:1::/64",
		RouterLifetimeSec: 1800,
		Preference:        "high",
		RDNSSAddrs:        []string{"fd00:db8:1::1", "fd00:db8:1::2"},
		DNSSLDomains:      []string{"home.arpa", "local"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`raflags="h"`, `rdnssaddrs#2`, `rdnssaddr0="fd00:db8:1::1"`, `rdnssaddr1="fd00:db8:1::2"`, `dnssldomains#2`, `dnssldomain0="home.arpa"`, `dnssldomain1="local"`} {
		if !strings.Contains(multi, want) {
			t.Fatalf("missing %q in multi-option rtadvd config:\n%s", want, multi)
		}
	}
	withdraw, err := RenderRTAdvDWithdrawal("lan0", "fd00:db8:1::/64")
	if err != nil || !strings.Contains(withdraw, "pltime#0:vltime#0:rltime#0") || !strings.Contains(withdraw, `raflags="l"`) {
		t.Fatalf("unexpected withdrawal config: %q err=%v", withdraw, err)
	}
	// Reject injection or bad prefix.
	if _, err := RenderRTAdvDConfig(RTAdvDSpec{Interface: "lan0;rm", Prefix: "fd00:db8:1::/64"}); err == nil {
		t.Fatal("must reject shell metacharacters in interface name")
	}
	if _, err := RenderRTAdvDConfig(RTAdvDSpec{Interface: "lan0", Prefix: "fd00:db8:1::/48"}); err == nil {
		t.Fatal("must reject non-/64 prefix for SLAAC")
	}
}
