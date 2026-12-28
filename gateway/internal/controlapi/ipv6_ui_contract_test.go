package controlapi

import "testing"

func TestAllTenIPv6UIStatesAreDistinctAndEvidenceBacked(t *testing.T) {
	seen := map[string]bool{}
	mark := func(c IPv6UIStateContract) {
		seen[c.PrimaryState] = true
		seen[c.AccountingState] = true
		for _, s := range c.States {
			seen[s] = true
		}
		if c.PrimaryLabel == "" || c.PrimaryLabel == "正常" || c.Reason == "" {
			t.Fatalf("UI state must have specific non-vague label and reason: %+v", c)
		}
	}

	mark(BuildIPv6UIStateContract(IPv6UIEvidence{Enabled: false, AccountingState: MeasurementStateUnavailable}))
	mark(BuildIPv6UIStateContract(IPv6UIEvidence{Enabled: true, Probing: true, AccountingState: MeasurementStateUnknown}))
	mark(BuildIPv6UIStateContract(IPv6UIEvidence{Enabled: true, RAManaged: false, ExternalRAActive: true, ProviderSupported: false, AccountingState: MeasurementStatePartial}))
	mark(BuildIPv6UIStateContract(IPv6UIEvidence{Enabled: true, RAManaged: true, ProviderSupported: true, ProviderConnected: false, KillSwitchEnforced: false, AccountingState: MeasurementStateActive}))
	mark(BuildIPv6UIStateContract(IPv6UIEvidence{Enabled: true, RAManaged: true, ProviderSupported: true, ProviderConnected: true, KillSwitchEnforced: true, AccountingState: MeasurementStateActive}))
	mark(BuildIPv6UIStateContract(IPv6UIEvidence{Enabled: true, RAManaged: true, ProviderSupported: false, KillSwitchEnforced: true, FailClosedTriggered: true, AccountingState: MeasurementStateActive}))

	allTen := []string{
		UIStateIPv6Disabled,
		UIStateIPv6Probing,
		UIStateIPv6RAUnmanaged,
		UIStateIPv6RAManaged,
		UIStateIPv6VPNConnected,
		UIStateIPv6VPNUnsupported,
		UIStateIPv6BypassRisk,
		UIStateIPv6FailClosedActive,
		UIStateIPv6AccountingActive,
		UIStateIPv6AccountingUnavailable,
	}
	for _, s := range allTen {
		if !seen[s] {
			t.Fatalf("UI state %q was not produced by contract matrix", s)
		}
	}
}
