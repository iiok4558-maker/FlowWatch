package controlapi

import (
	"open-mihomo-gateway/internal/pf"
	"open-mihomo-gateway/internal/vpnprovider"
	"strings"
	"testing"
)

func TestV2BaseSelectionReadback(t *testing.T) {
	ds := []V2EnrolledDevice{
		{MAC: "02:42:10:20:30:05", IP: "192.168.2.22", ProxyEnabled: true},
		{MAC: "02:42:10:20:30:06", IP: "192.168.2.23"},
		{MAC: "02:42:10:20:30:07", IP: "192.168.2.24", ProxyEnabled: true, Suspended: true},
		{IP: "192.168.2.25", ProxyEnabled: true},
	}
	ips := enrolledIPv4List(ds)
	if err := checkV2Selection(ips, "  192.168.2.22\n"); err != nil {
		t.Fatal(ips, err)
	}
	for _, bad := range []string{"", "192.168.2.23", "192.168.2.22 192.168.2.23"} {
		if checkV2Selection(ips, bad) == nil {
			t.Fatal(bad)
		}
	}
	ds[0].ProxyEnabled = false
	if err := checkV2Selection(enrolledIPv4List(ds), ""); err != nil {
		t.Fatal(err)
	}
}
func TestV2BaseProviderMissing(t *testing.T) {
	if _, err := selectReadyVPNProvider([]vpnprovider.Descriptor{{ID: "other", Available: true}}, "missing"); err == nil {
		t.Fatal("unexpected provider substitution")
	}
	if !(V2RuntimeState{Running: true}).baseOnly() || (V2RuntimeState{Running: true, MihomoPID: 2}).baseOnly() {
		t.Fatal("runtime mode mismatch")
	}
}
func TestV2BaseRootContract(t *testing.T) {
	for _, block := range []bool{true, false} {
		dns := !block
		req := HelperPrimitiveRequest{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveB2RootLoad, AnchorName: pf.PathBAnchorName, Interface: "en0", BaseLAN: "192.168.2.0/23", LanCIDR: "192.168.2.0/23", FullTraffic: true, SelectedIPv4: []string{"192.168.3.22"}, RequireVPNBlock: block, DNSEnabled: &dns}
		if !block {
			req.TUNDevice = "utun9"
		}
		if err := ValidateHelperPrimitiveRequest(req); err != nil {
			t.Fatal(err)
		}
		rules, err := pf.RenderPathBAnchor(pathBSpecFromRequest(req))
		if err != nil || !strings.Contains(rules, "from 192.168.2.0/23") || strings.Contains(rules, "route-to") == block || !strings.Contains(rules, "block drop in quick") || (!block && strings.Index(rules, "route-to") > strings.Index(rules, "block drop")) {
			t.Fatal(rules, err)
		}
		req.BaseLAN = "192.168.2.0/24"
		if ValidateHelperPrimitiveRequest(req) == nil {
			t.Fatal("accepted mismatched LAN")
		}
	}
}
