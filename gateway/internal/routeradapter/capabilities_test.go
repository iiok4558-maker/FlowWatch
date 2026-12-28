package routeradapter

import (
	"context"
	"errors"
	"testing"
)

func TestRouterCapabilityDeclarationsAreHonest(t *testing.T) {
	tp := CapabilitiesForTPLinkXDR6010()
	if !tp.SupportsDHCPv4API || tp.SupportsIPv6RADisable || tp.SupportsIPv6CustomGW || !tp.ManualRAManagerRequired {
		t.Fatalf("unexpected TP-LINK 1.0.4 capability report: %+v", tp)
	}
	manual := ManualRouterAdapter{RouterIP: "192.0.2.1", Model: "Generic-Router"}
	mc := manual.Capabilities()
	if mc.SupportsDHCPv4API || mc.SupportsIPv6RADisable || !mc.ManualRAManagerRequired {
		t.Fatalf("unexpected manual capability report: %+v", mc)
	}
	if err := manual.ApplyGateway(context.Background(), ApplyPlan{}); !errors.Is(err, ErrUnsupportedCapability) {
		t.Fatalf("expected ErrUnsupportedCapability, got %v", err)
	}
}
