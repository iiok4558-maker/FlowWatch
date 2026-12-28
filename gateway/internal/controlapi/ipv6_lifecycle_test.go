package controlapi

import (
	"testing"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/macosnetwork"
)

func TestIPv6LifecycleAllStatesAndUpstreamIndependence(t *testing.T) {
	lc := NewIPv6LifecycleController()
	if lc.Snapshot().State != IPv6StateDisabled {
		t.Fatalf("expected initial DISABLED")
	}

	cleanCaps := macosnetwork.IPv6HostCapabilities{
		RTAdvDAvailable:       true,
		PFCTLAvailable:        true,
		IPv6ForwardingEnabled: true,
		PhysicalLANs:          []macosnetwork.IPv6LANInterface{{Name: "en0", Active: true, IPv4: "10.0.0.2"}},
	}

	// Blocked when router IPv6 disabled AND no verified IPv4-tunneled IPv6 provider.
	snap := lc.EvaluatePreflight(config.IPv6Config{Enabled: true, Mode: config.IPv6ModeDualStack}, cleanCaps, UpstreamRouterIPv6Disabled, false)
	if snap.State != IPv6StateBlocked {
		t.Fatalf("expected BLOCKED without upstream IPv6 path, got %+v", snap)
	}

	// Ready when verified dual-stack provider supplies IPv6 over IPv4 tunnel.
	snap = lc.EvaluatePreflight(config.IPv6Config{Enabled: true, Mode: config.IPv6ModeDualStack}, cleanCaps, UpstreamRouterIPv6Disabled, true)
	if snap.State != IPv6StateReady {
		t.Fatalf("expected READY, got %+v", snap)
	}

	if err := lc.BeginApply("en0", "fd42::/64", "1"); err != nil {
		t.Fatal(err)
	}
	if lc.Snapshot().State != IPv6StateApplying {
		t.Fatalf("expected APPLYING")
	}
	if err := lc.CompleteApply(true, true); err != nil {
		t.Fatal(err)
	}
	if lc.Snapshot().State != IPv6StateActive {
		t.Fatalf("expected ACTIVE")
	}

	// Drift detected if router re-enables RA.
	if drift := lc.DetectDrift(true, true); drift.State != IPv6StateRecoveryRequired || !drift.DriftDetected {
		t.Fatalf("expected RECOVERY_REQUIRED on external RA drift, got %+v", drift)
	}

	// Failed restore keeps recovery evidence.
	if rest := lc.Restore(true, false); rest.State != IPv6StateRecoveryRequired {
		t.Fatalf("expected RECOVERY_REQUIRED on incomplete restore, got %+v", rest)
	}
	// Clean restore returns to DISABLED (idempotent).
	if rest := lc.Restore(true, true); rest.State != IPv6StateDisabled || rest.PFAnchorOwned || rest.RTAdvDRunning {
		t.Fatalf("expected clean DISABLED after restore, got %+v", rest)
	}
}
