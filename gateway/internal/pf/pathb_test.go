package pf

import (
	"strings"
	"testing"
)

func m6TestPathBSpec() PathBSpec {
	return PathBSpec{
		Interface:               "en0",
		TUNDevice:               "utun123",
		LanCIDR:                 "172.27.41.0/24",
		LanIPv6Prefix:           "fd00:1234:abcd:9876::/64",
		ClientIPv4:              "172.27.41.117",
		ClientIPv6:              "fd00:1234:abcd:9876::1008",
		TailscaleOuterEndpoints: []string{"172.27.41.117:41641", "172.27.41.108:41641", "203.0.113.42:33431"},
		M6ControlIPv4s:          []string{"172.27.41.108/32", "172.27.41.103/32"},
		DNSEnabled:              true,
	}
}

func assertNoGlobalPassOrWildcardTakeover(t *testing.T, rendered string) {
	t.Helper()
	for _, forbidden := range []string{
		"pass out all",
		"pass in all",
		"to ! <fw_bypass_v4> keep state",
		"to ! <fw_bypass_v6> keep state",
	} {
		if strings.Contains(rendered, forbidden) {
			t.Fatalf("rendered Path B anchor contains forbidden global/unbounded rule %q:\n%s", forbidden, rendered)
		}
	}
}

func TestPathBAnchorNameValidation(t *testing.T) {
	if err := ValidatePathBAnchorName("com.apple/open_mihomo_gateway"); err == nil {
		t.Fatalf("Apple namespace anchor MUST be rejected for Path B")
	}
	if err := ValidatePathBAnchorName(PathBAnchorName); err != nil {
		t.Fatalf("PathBAnchorName rejected: %v", err)
	}
}

// 1. IPv4 allowlist empty -> no IPv4 route-to generated (fail-closed).
func TestPathBEmptyIPv4AllowlistGeneratesNoIPv4RouteTo(t *testing.T) {
	spec := m6TestPathBSpec()
	spec.AllowedDestV4 = nil
	spec.AllowedDestV6 = nil

	rendered, err := RenderPathBAnchor(spec)
	if err != nil {
		t.Fatalf("RenderPathBAnchor() error = %v", err)
	}
	assertNoGlobalPassOrWildcardTakeover(t, rendered)
	if strings.Contains(rendered, "route-to") || strings.Contains(rendered, "fw_round1_dst_v4") {
		t.Fatalf("empty IPv4 allowlist must not emit any route-to rule:\n%s", rendered)
	}
}

// 2. IPv6 allowlist empty -> no IPv6 route-to generated even when ClientIPv6 is populated.
func TestPathBEmptyIPv6AllowlistGeneratesNoIPv6RouteTo(t *testing.T) {
	spec := m6TestPathBSpec()
	spec.AllowedDestV4 = []string{"1.1.1.1/32"}
	spec.AllowedDestV6 = nil

	rendered, err := RenderPathBAnchor(spec)
	if err != nil {
		t.Fatalf("RenderPathBAnchor() error = %v", err)
	}
	assertNoGlobalPassOrWildcardTakeover(t, rendered)
	if strings.Contains(rendered, "inet6") || strings.Contains(rendered, "fw_round1_dst_v6") || strings.Contains(rendered, "route-to utun123 inet6") {
		t.Fatalf("empty IPv6 allowlist must not emit any IPv6 route-to rules:\n%s", rendered)
	}
}

// 3. IPv4 explicit target -> emits ONLY IPv4 takeover rules.
func TestPathBIPv4OnlyTargetEmitsOnlyIPv4Rules(t *testing.T) {
	spec := m6TestPathBSpec()
	spec.ClientIPv6 = ""
	spec.AllowedDestV4 = []string{"1.1.1.1/32", "8.8.8.8/32"}
	spec.AllowedDestV6 = nil

	rendered, err := RenderPathBAnchor(spec)
	if err != nil {
		t.Fatalf("RenderPathBAnchor() error = %v", err)
	}
	assertNoGlobalPassOrWildcardTakeover(t, rendered)
	for _, want := range []string{
		"table <fw_selected_v4> persist { 172.27.41.117 }",
		"table <fw_round1_dst_v4> persist { 1.1.1.1/32, 8.8.8.8/32 }",
		"route-to utun123 inet proto { tcp, udp, icmp } from <fw_selected_v4> to <fw_round1_dst_v4> keep state",
		"nat on en0 inet from <fw_selected_v4> to ! <fw_bypass_v4> -> (en0)",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("IPv4-only anchor missing %q:\n%s", want, rendered)
		}
	}
	if strings.Contains(rendered, "inet6") || strings.Contains(rendered, "fw_selected_v6") {
		t.Fatalf("IPv4-only anchor must not contain IPv6 rules:\n%s", rendered)
	}
}

// 4. IPv6 explicit target -> emits ONLY IPv6 takeover rules.
func TestPathBIPv6OnlyTargetEmitsOnlyIPv6Rules(t *testing.T) {
	spec := m6TestPathBSpec()
	spec.AllowedDestV4 = nil
	spec.AllowedDestV6 = []string{"2606:4700:4700::1111/128"}

	rendered, err := RenderPathBAnchor(spec)
	if err != nil {
		t.Fatalf("RenderPathBAnchor() error = %v", err)
	}
	assertNoGlobalPassOrWildcardTakeover(t, rendered)
	for _, want := range []string{
		"table <fw_selected_v6> persist { fd00:1234:abcd:9876::1008 }",
		"table <fw_round1_dst_v6> persist { 2606:4700:4700::1111/128 }",
		"route-to utun123 inet6 proto { tcp, udp, icmp6 } from <fw_selected_v6> to <fw_round1_dst_v6> keep state",
		"pass in quick on en0 route-to utun123 inet6 proto { tcp, udp } from <fw_selected_v6> to ! <fw_bypass_v6> port 53 keep state",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("IPv6-only anchor missing %q:\n%s", want, rendered)
		}
	}
	if strings.Contains(rendered, "inet proto") || strings.Contains(rendered, "nat on en0") || strings.Contains(rendered, "fw_round1_dst_v4") {
		t.Fatalf("IPv6-only anchor must not emit IPv4 route-to/nat rules:\n%s", rendered)
	}
}

// 5 & 6 & 7 & 8. Strict validation rejections: family mismatch, LAN overlap,
// Tailscale outer endpoint overlap, special addresses, malformed endpoints.
func TestPathBValidationRejectsMismatchedFamilyOverlapsAndMalformedEndpoints(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*PathBSpec)
	}{
		{
			name: "ipv4_dest_receives_ipv6_address",
			mutate: func(s *PathBSpec) {
				s.AllowedDestV4 = []string{"2606:4700:4700::1111"}
			},
		},
		{
			name: "ipv4_dest_receives_ipv6_cidr",
			mutate: func(s *PathBSpec) {
				s.AllowedDestV4 = []string{"2606:4700:4700::/48"}
			},
		},
		{
			name: "ipv6_dest_receives_ipv4_address",
			mutate: func(s *PathBSpec) {
				s.AllowedDestV6 = []string{"1.1.1.1"}
			},
		},
		{
			name: "ipv6_dest_receives_ipv4_mapped_ipv6",
			mutate: func(s *PathBSpec) {
				s.AllowedDestV6 = []string{"::ffff:1.1.1.1"}
			},
		},
		{
			name: "ipv4_dest_overlaps_lan_host",
			mutate: func(s *PathBSpec) {
				s.AllowedDestV4 = []string{"172.27.41.55"}
			},
		},
		{
			name: "ipv4_dest_superset_overlaps_lan_cidr",
			mutate: func(s *PathBSpec) {
				s.AllowedDestV4 = []string{"172.27.0.0/16"}
			},
		},
		{
			name: "ipv6_dest_overlaps_lan_ula_prefix",
			mutate: func(s *PathBSpec) {
				s.AllowedDestV6 = []string{"fd00:1234:abcd:9876::1000/128"}
			},
		},
		{
			name: "ipv4_dest_overlaps_tailscale_outer_endpoint",
			mutate: func(s *PathBSpec) {
				s.AllowedDestV4 = []string{"203.0.113.42/32"}
			},
		},
		{
			name: "ipv4_dest_overlaps_tailscale_cgnat",
			mutate: func(s *PathBSpec) {
				s.AllowedDestV4 = []string{"100.100.100.100/32"}
			},
		},
		{
			name: "ipv4_dest_default_route_cidr_forbidden",
			mutate: func(s *PathBSpec) {
				s.AllowedDestV4 = []string{"0.0.0.0/0"}
			},
		},
		{
			name: "ipv6_dest_default_route_cidr_forbidden",
			mutate: func(s *PathBSpec) {
				s.AllowedDestV6 = []string{"::/0"}
			},
		},
		{
			name: "ipv4_dest_multicast_forbidden",
			mutate: func(s *PathBSpec) {
				s.AllowedDestV4 = []string{"224.0.0.251"}
			},
		},
		{
			name: "ipv6_dest_multicast_forbidden",
			mutate: func(s *PathBSpec) {
				s.AllowedDestV6 = []string{"ff02::fb"}
			},
		},
		{
			name: "malformed_tailscale_outer_endpoint_fails_closed",
			mutate: func(s *PathBSpec) {
				s.AllowedDestV4 = []string{"1.1.1.1/32"}
				s.TailscaleOuterEndpoints = []string{"not-an-ip:41641"}
			},
		},
		{
			name: "malformed_tailscale_outer_endpoint_bad_port",
			mutate: func(s *PathBSpec) {
				s.AllowedDestV4 = []string{"1.1.1.1/32"}
				s.TailscaleOuterEndpoints = []string{"203.0.113.42:99999"}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := m6TestPathBSpec()
			tc.mutate(&spec)
			if _, err := RenderPathBAnchor(spec); err == nil {
				t.Fatalf("expected RenderPathBAnchor(%s) to reject invalid input, but it succeeded", tc.name)
			}
		})
	}
}

// 9 & 10. DNS hijack strictly scoped to selected client table -> TUN dns-hijack, no global pass rules.
func TestPathBDNSRedirectScopedStrictlyToSelectedClient(t *testing.T) {
	spec := m6TestPathBSpec()
	spec.AllowedDestV4 = []string{"1.1.1.1/32"}

	rendered, err := RenderPathBAnchor(spec)
	if err != nil {
		t.Fatalf("RenderPathBAnchor() error = %v", err)
	}
	assertNoGlobalPassOrWildcardTakeover(t, rendered)

	wantDNS := "pass in quick on en0 route-to utun123 inet proto { tcp, udp } from <fw_selected_v4> to ! <fw_bypass_v4> port 53 keep state"
	if !strings.Contains(rendered, wantDNS) {
		t.Fatalf("missing scoped DNS route-to %q:\n%s", wantDNS, rendered)
	}
	if strings.Contains(rendered, "from any port 53") || strings.Contains(rendered, "from 172.27.41.0/24") {
		t.Fatalf("DNS hijack must NOT match whole LAN or any client:\n%s", rendered)
	}

	spec.DNSEnabled = false
	renderedDisabled, err := RenderPathBAnchor(spec)
	if err != nil {
		t.Fatalf("RenderPathBAnchor(DNSEnabled=false) error = %v", err)
	}
	if strings.Contains(renderedDisabled, "port 53") {
		t.Fatalf("DNSEnabled=false must not emit any port 53 hijack rule:\n%s", renderedDisabled)
	}
}

func TestPathBFullTrafficIPv4(t *testing.T) {
	spec := m6TestPathBSpec()
	spec.FullTraffic = true
	spec.SelectedIPv4s = []string{"172.27.41.117", "172.27.41.118", " 172.27.41.118 "}
	spec.DNSInterceptIPv4s = []string{"172.27.41.108", "172.27.41.1/32"}
	got, err := RenderPathBAnchor(spec)
	if err != nil {
		t.Fatal(err)
	}
	last := -1
	for _, want := range []string{
		"table <fw_selected_v4> persist { 172.27.41.117, 172.27.41.118 }",
		"table <fw_bypass_v4> persist",
		"203.0.113.42/32",
		"table <fw_dns_intercept_v4> persist { 172.27.41.108, 172.27.41.1/32 }",
		"nat on en0 inet from <fw_selected_v4> to ! <fw_bypass_v4> -> (en0)",
		"pass in quick on en0 route-to utun123 inet proto { tcp, udp } from <fw_selected_v4> to <fw_dns_intercept_v4> port 53 keep state",
		"pass in quick on en0 route-to utun123 inet proto { tcp, udp } from <fw_selected_v4> to ! <fw_bypass_v4> port 53 keep state",
		"pass in quick on en0 route-to utun123 inet proto { tcp, udp, icmp } from <fw_selected_v4> to ! <fw_bypass_v4> keep state",
	} {
		i := strings.Index(got, want)
		if i <= last {
			t.Fatalf("missing or out of order %q in %s", want, got)
		}
		last = i
	}
	if strings.Contains(got, "inet6") || strings.Contains(got, "fw_round1") {
		t.Fatal(got)
	}
	spec.ClientIPv4 = ""
	spec.SelectedIPv4s = nil
	spec.ClientIPv6 = ""
	spec.DNSEnabled = false
	got, err = RenderPathBAnchor(spec)
	if err != nil || !strings.HasPrefix(got, "table <fw_selected_v4> persist\n") || strings.Contains(got, "port 53") || strings.Contains(got, "fw_dns_intercept") || !strings.Contains(got, "from <fw_selected_v4> to ! <fw_bypass_v4> keep state") {
		t.Fatalf("empty startup: %v\n%s", err, got)
	}
}

func TestPathBSelectedAndInterceptValidation(t *testing.T) {
	spec := m6TestPathBSpec()
	spec.FullTraffic = true
	for _, raw := range []string{"", "::1", "0.0.0.0/0", "127.0.0.1", "10.0.0.1\npass in all", "::ffff:10.0.0.1/96"} {
		bad := spec
		bad.DNSInterceptIPv4s = []string{raw}
		if err := ValidatePathBSpec(bad); err == nil {
			t.Errorf("accepted DNS target %q", raw)
		}
		bad = spec
		bad.SelectedIPv4s = []string{raw}
		if err := ValidatePathBSpec(bad); err == nil {
			t.Errorf("accepted client %q", raw)
		}
	}
	spec.FullTraffic = false
	spec.ClientIPv4 = ""
	spec.SelectedIPv4s = []string{"172.27.41.118"}
	spec.DNSInterceptIPv4s = []string{"172.27.41.108"}
	spec.AllowedDestV4 = []string{"1.1.1.1"}
	got, err := RenderPathBAnchor(spec)
	if err != nil || strings.Contains(got, "fw_dns_intercept") || !strings.Contains(got, "to <fw_round1_dst_v4> keep state") {
		t.Fatalf("legacy scope: %v\n%s", err, got)
	}
	assertNoGlobalPassOrWildcardTakeover(t, got)
}

func TestPathBDualStackSelection(t *testing.T) {
	spec := PathBSpec{FullTraffic: true, BaseLAN: "172.27.41.0/24", LanCIDR: "172.27.41.0/24", Interface: "en0", TUNDevice: "utun9", DNSEnabled: true, LanIPv6Prefix: "fd00::/64", SelectedIPv4s: []string{"172.27.41.4"}, SelectedIPv6s: []string{"fd00::4", "fd00::5", "fd00::4"}}
	got, err := RenderPathBAnchor(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"table <fw_selected_v6> persist { fd00::4, fd00::5 }", "table <fw_bypass_v6> persist", "fd00::/64", "inet6 proto { tcp, udp } from <fw_selected_v6> to ! <fw_bypass_v6> port 53", "route-to utun9 inet6 proto { tcp, udp, icmp6 } from <fw_selected_v6> to ! <fw_bypass_v6> keep state"} {
		if !strings.Contains(got, want) {
			t.Fatal(want, got)
		}
	}
	spec.SelectedIPv6s = nil
	got, err = RenderPathBAnchor(spec)
	if err != nil || !strings.Contains(got, "table <fw_selected_v6> persist\n") || ValidatePathBTableName("fw_selected_v6") != nil {
		t.Fatal(err, got)
	}
	for _, bad := range []string{"fe80::2", "::1", "::ffff:172.27.41.4", "ff02::1", "fd00::2/64", "fd00::2%en0"} {
		spec.SelectedIPv6s = []string{bad}
		if ValidatePathBSpec(spec) == nil {
			t.Fatal(bad)
		}
	}
}
