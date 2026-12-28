package macosnetwork

import (
	"testing"
)

func TestParseNDPRoutersAndDefaultRoutes(t *testing.T) {
	ndpSample := `fe80::42:10ff:fe20:3001%en0 if=en0, flags=MOT, pref=medium, expire=25m26s
fe80::42:10ff:fe20:3001%en1 if=en1, flags=IMOT, pref=medium, expire=25m21s
fe80::%utun0 if=utun0, flags=IST, pref=medium, expire=Never
fd7a:115c:a1e0:: if=utun4, flags=IST, pref=medium, expire=Never
`
	routers := ParseNDPRouters(ndpSample)
	if len(routers) != 4 {
		t.Fatalf("expected 4 routers, got %d", len(routers))
	}
	if !routers[0].IsExternal || routers[0].Interface != "en0" || routers[0].Flags != "MOT" {
		t.Fatalf("unexpected primary router entry: %+v", routers[0])
	}
	if !routers[1].IsExternal || routers[1].Interface != "en1" {
		t.Fatalf("unexpected secondary router entry: %+v", routers[1])
	}
	if routers[2].IsExternal || routers[3].IsExternal {
		t.Fatal("utun interfaces must not be classified as external LAN RA sources")
	}

	netstatSample := `Routing tables
Internet6:
Destination Gateway Flags Netif Expire
default fe80::42:10ff:fe20:3001%en0 UGcg en0
default fd7a:115c:a1e0:: UGcIg utun4
`
	routes := ParseDefaultIPv6Routes(netstatSample)
	if len(routes) != 2 {
		t.Fatalf("expected 2 default routes, got %v", routes)
	}
}

func TestEvaluateIPv6CapabilitiesBlocksDualLANAndExternalRA(t *testing.T) {
	blocked := EvaluateIPv6Capabilities(IPv6HostCapabilities{
		IPv6ForwardingEnabled: true,
		RTAdvDAvailable:       true,
		PFCTLAvailable:        true,
		PhysicalLANs: []IPv6LANInterface{
			{Name: "ifA", Active: true, IPv6Prefixes: []string{"fd00:db8:1::/64"}},
			{Name: "ifB", Active: true, IPv6Prefixes: []string{"fd00:db8:1::/64"}},
		},
		ExternalRARouters: []IPv6RARouter{
			{Interface: "ifA", Gateway: "fe80::1%ifA", IsExternal: true},
		},
	})
	if blocked.ReadyForRATakeover || !blocked.DualLANConflict || !blocked.HasExternalRA {
		t.Fatalf("expected blocked dual-LAN + external RA, got %+v", blocked)
	}

	ready := EvaluateIPv6Capabilities(IPv6HostCapabilities{
		IPv6ForwardingEnabled: true,
		RTAdvDAvailable:       true,
		PFCTLAvailable:        true,
		PhysicalLANs: []IPv6LANInterface{
			{Name: "ifA", Active: true, IPv6Prefixes: []string{"fd00:db8:1::/64"}},
		},
	})
	if !ready.ReadyForRATakeover || len(ready.Blockers) != 0 {
		t.Fatalf("expected ready single-LAN with no external RA, got %+v", ready)
	}
}
