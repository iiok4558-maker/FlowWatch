package routeradapter

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type fakeProbeAdapter struct {
	err error
}

func (f fakeProbeAdapter) Probe(context.Context, string) error             { return f.err }
func (f fakeProbeAdapter) Login(context.Context, string) error             { return nil }
func (f fakeProbeAdapter) ReadSnapshot(context.Context) (Snapshot, error)  { return Snapshot{}, nil }
func (f fakeProbeAdapter) ApplyGateway(context.Context, ApplyPlan) error   { return nil }
func (f fakeProbeAdapter) RestoreSnapshot(context.Context, Snapshot) error { return nil }

func TestRegistryFallsBackToGenericRouterAdapter(t *testing.T) {
	reg := NewDefaultRegistry(func() Adapter {
		return fakeProbeAdapter{err: errors.New("not tplink")}
	})
	adapter, id := reg.Detect(context.Background(), "10.0.0.1")
	if id != "generic_manual" {
		t.Fatalf("expected generic_manual fallback, got %s", id)
	}
	if _, ok := adapter.(GenericRouterAdapter); !ok {
		t.Fatalf("expected GenericRouterAdapter, got %T", adapter)
	}
	if err := adapter.Login(context.Background(), "pw"); !errors.Is(err, ErrUnsupportedCapability) {
		t.Fatalf("expected ErrUnsupportedCapability, got %v", err)
	}
}

func TestEvaluateRouterCompatibilityFourModes(t *testing.T) {
	rwvr := CapabilityDetail{Status: CapSupported, Readable: true, Writable: true, Verifiable: true, Restorable: true}
	// Mode A: full_auto
	full := EvaluateRouterCompatibility(CompatibilityInput{
		AdapterID: "openwrt_uBus",
		RouterIP:  "10.10.0.1",
		LANIP:     "10.10.0.250",
		Capabilities: RouterCapabilities{
			Vendor: "Generic", Model: "FullAuto",
			DHCPOption3: rwvr, OriginalRestore: rwvr, ReadbackVerify: rwvr, LANIPv6Independent: rwvr,
		},
	})
	if full.DeploymentMode != ModeFullAuto || !full.SupportsAutoApply || !full.SupportsAutoRevert {
		t.Fatalf("expected full_auto, got %+v", full)
	}

	// Mode B: partial_auto (TP-LINK XDR6010 1.0.4)
	tp := (&TPLinkXDR6010Adapter{}).DetailedCapabilities()
	partial := EvaluateRouterCompatibility(CompatibilityInput{
		AdapterID: "tplink_xdr6010_1_0_4", RouterIP: "192.168.10.1", LANIP: "192.168.10.254", Capabilities: tp,
	})
	if partial.DeploymentMode != ModePartialAuto || partial.Guide == nil {
		t.Fatalf("expected partial_auto with guide, got %+v", partial)
	}

	// Mode C: guided_manual (no hardcoded 172.27.41.x!)
	gen := (GenericRouterAdapter{RouterIP: "172.16.1.1"}).DetailedCapabilities()
	guided := EvaluateRouterCompatibility(CompatibilityInput{
		AdapterID: "generic_manual", RouterIP: "172.16.1.1", LANIP: "172.16.1.50", DNSServer: "172.16.1.50", Capabilities: gen,
	})
	if guided.DeploymentMode != ModeGuidedManual || guided.SupportsAutoRevert || guided.Guide == nil {
		t.Fatalf("expected guided_manual without auto revert, got %+v", guided)
	}
	if !strings.Contains(strings.Join(guided.Guide.Steps, " "), "172.16.1.50") {
		t.Fatalf("guide missing dynamic gateway IP: %+v", guided.Guide)
	}

	// Mode D: already_configured
	already := EvaluateRouterCompatibility(CompatibilityInput{
		AdapterID: "generic_manual", RouterIP: "172.16.1.1", LANIP: "172.16.1.50", AlreadyConfigured: true, Capabilities: gen,
	})
	if already.DeploymentMode != ModeAlreadyConfigured || already.RequiresAuth {
		t.Fatalf("expected already_configured, got %+v", already)
	}
}
