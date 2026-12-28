package macosnetwork

import (
	"testing"
)

func TestSameSubnetIPv4Non24Masks(t *testing.T) {
	if !SameSubnetIPv4("10.20.0.10", "10.20.3.250", "255.255.252.0") {
		t.Fatal("expected /22 subnet match")
	}
	if SameSubnetIPv4("10.20.0.10", "10.20.4.1", "255.255.252.0") {
		t.Fatal("expected /22 subnet mismatch")
	}
	if !SameSubnetIPv4("172.16.10.12", "172.16.10.120", "255.255.255.128") {
		t.Fatal("expected /25 subnet match")
	}
	if SameSubnetIPv4("172.16.10.12", "172.16.10.200", "255.255.255.128") {
		t.Fatal("expected /25 subnet mismatch")
	}
}

func TestBuildNetworkEnvironmentSingleAndDualNICAndLoopDetection(t *testing.T) {
	// Single USB Ethernet on non-172.27.41.x /22 subnet.
	usbEnv := BuildNetworkEnvironment(
		GatewayIdentity{Hostname: "gw-mac"},
		[]NetworkInterface{
			{Name: "en7", HardwareType: "usb_ethernet", Up: true, Running: true, IPv4: "10.44.0.10", IPv4Mask: "255.255.252.0", IPv4Gateway: "10.44.0.1"},
			{Name: "utun4", HardwareType: "tunnel", Up: true, Running: true, IPv4: "100.64.10.2", IPv6Prefixes: []string{"fd7a:115c:a1e0::/48"}},
			{Name: "utun8", HardwareType: "tunnel", Up: true, Running: true, IPv4: "198.18.0.1"},
		},
		[]UpstreamRoute{{Family: 4, Gateway: "10.44.0.1", Interface: "en7"}},
		DNSConfiguration{Servers: []string{"1.1.1.1"}},
		IPv6HostCapabilities{RTAdvDAvailable: true, PFCTLAvailable: true, IPv6ForwardingEnabled: true},
		true,
		"utun8",
	)
	if usbEnv.Topology.PrimaryLANInterface != "en7" || !usbEnv.Topology.SingleLANMode || usbEnv.Topology.SameL2Conflict {
		t.Fatalf("unexpected USB Ethernet topology: %+v", usbEnv.Topology)
	}
	if usbEnv.Plan.LANPrefix != "10.44.0.0/22" || usbEnv.Topology.FlowWatchTUN != "utun8" {
		t.Fatalf("unexpected plan/TUN: %+v %+v", usbEnv.Plan, usbEnv.Topology)
	}
	if len(usbEnv.Topology.ManagementInterfaces) != 1 || usbEnv.Topology.ManagementInterfaces[0] != "utun4" {
		t.Fatalf("expected Tailscale management interface utun4, got %+v", usbEnv.Topology.ManagementInterfaces)
	}

	// Dual NIC same-L2 conflict with self-referential default route (like Wi-Fi pointing at Ethernet IP).
	dualEnv := BuildNetworkEnvironment(
		GatewayIdentity{Hostname: "gw-dual"},
		[]NetworkInterface{
			{Name: "en9", HardwareType: "ethernet", Up: true, Running: true, IPv4: "172.20.5.250", IPv4Mask: "255.255.255.0", IPv4Gateway: "172.20.5.1"},
			{Name: "en12", HardwareType: "wifi", Up: true, Running: true, IPv4: "172.20.5.42", IPv4Mask: "255.255.255.0", IPv4Gateway: "172.20.5.250", DHCPv4Active: true},
		},
		[]UpstreamRoute{
			{Family: 4, Gateway: "172.20.5.1", Interface: "en9"},
			{Family: 4, Gateway: "172.20.5.250", Interface: "en12"},
		},
		DNSConfiguration{Servers: []string{"172.20.5.1"}},
		IPv6HostCapabilities{RTAdvDAvailable: true, PFCTLAvailable: true, IPv6ForwardingEnabled: true, HasExternalRA: true},
		true,
		"",
	)
	if !dualEnv.Topology.SameL2Conflict || !dualEnv.Topology.LoopRiskDetected {
		t.Fatalf("expected conflict and loop risk, got %+v", dualEnv.Topology)
	}
	if dualEnv.Topology.RecommendedInterface != "en9" || dualEnv.Plan.AutoDisableWiFi {
		t.Fatalf("expected en9 recommended without auto-disabling Wi-Fi, got %+v", dualEnv.Plan)
	}
}
