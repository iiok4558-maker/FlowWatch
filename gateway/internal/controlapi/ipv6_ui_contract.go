package controlapi

// Ten explicit backend-evidence-backed IPv6 UI states (no vague "normal" labels).
const (
	UIStateIPv6Disabled              = "ipv6_disabled"
	UIStateIPv6Probing               = "ipv6_probing"
	UIStateIPv6RAUnmanaged           = "ipv6_ra_unmanaged"
	UIStateIPv6RAManaged             = "ipv6_ra_managed"
	UIStateIPv6VPNConnected          = "ipv6_vpn_connected"
	UIStateIPv6VPNUnsupported        = "ipv6_vpn_unsupported"
	UIStateIPv6BypassRisk            = "ipv6_bypass_risk"
	UIStateIPv6FailClosedActive      = "ipv6_fail_closed_active"
	UIStateIPv6AccountingActive      = "ipv6_accounting_active"
	UIStateIPv6AccountingUnavailable = "ipv6_accounting_unavailable"
)

// IPv6UIEvidence captures the concrete facts required to justify a UI state.
type IPv6UIEvidence struct {
	Enabled            bool
	Probing            bool
	RAManaged          bool
	ExternalRAActive   bool
	DualLANConflict    bool
	ProviderSupported  bool
	ProviderConnected  bool
	KillSwitchEnforced bool
	FailClosedTriggered bool
	AccountingState    string // ACTIVE, IDLE, PARTIAL, UNKNOWN, UNAVAILABLE
	RollbackAvailable  bool
}

// IPv6UIStateContract is the exact backend-to-UI status contract.
type IPv6UIStateContract struct {
	PrimaryState      string         `json:"primary_state"`
	PrimaryLabel      string         `json:"primary_label"`
	AccountingState   string         `json:"accounting_state"`
	States            []string       `json:"states"`
	Reason            string         `json:"reason"`
	RollbackAvailable bool           `json:"rollback_available"`
	Evidence          IPv6UIEvidence `json:"evidence"`
}

func uiStateLabel(code string) string {
	switch code {
	case UIStateIPv6Disabled:
		return "IPv6 未启用"
	case UIStateIPv6Probing:
		return "IPv6 能力检测中"
	case UIStateIPv6RAUnmanaged:
		return "IPv6 RA 未接管"
	case UIStateIPv6RAManaged:
		return "IPv6 已接管"
	case UIStateIPv6VPNConnected:
		return "IPv6 VPN 已连接"
	case UIStateIPv6VPNUnsupported:
		return "IPv6 VPN 不支持"
	case UIStateIPv6BypassRisk:
		return "IPv6 存在绕行风险"
	case UIStateIPv6FailClosedActive:
		return "IPv6 Fail-Closed 生效"
	case UIStateIPv6AccountingActive:
		return "IPv6 数据采集中"
	case UIStateIPv6AccountingUnavailable:
		return "IPv6 数据不可用"
	default:
		return "IPv6 未启用"
	}
}

// BuildIPv6UIStateContract computes explicit, evidence-backed IPv6 UI states.
func BuildIPv6UIStateContract(ev IPv6UIEvidence) IPv6UIStateContract {
	c := IPv6UIStateContract{
		RollbackAvailable: ev.RollbackAvailable,
		Evidence:          ev,
	}
	if ev.AccountingState == MeasurementStateActive || ev.AccountingState == MeasurementStateIdle {
		c.AccountingState = UIStateIPv6AccountingActive
	} else {
		c.AccountingState = UIStateIPv6AccountingUnavailable
	}

	if !ev.Enabled {
		c.PrimaryState = UIStateIPv6Disabled
		c.PrimaryLabel = uiStateLabel(c.PrimaryState)
		c.States = []string{UIStateIPv6Disabled, c.AccountingState}
		c.Reason = "ipv6.enabled is false"
		return c
	}
	if ev.Probing {
		c.PrimaryState = UIStateIPv6Probing
		c.PrimaryLabel = uiStateLabel(c.PrimaryState)
		c.States = []string{UIStateIPv6Probing, c.AccountingState}
		c.Reason = "capability probe in progress"
		return c
	}

	var states []string
	if ev.RAManaged && !ev.ExternalRAActive && !ev.DualLANConflict {
		states = append(states, UIStateIPv6RAManaged)
	} else {
		states = append(states, UIStateIPv6RAUnmanaged)
	}

	if ev.FailClosedTriggered || (ev.KillSwitchEnforced && !ev.ProviderConnected) {
		states = append(states, UIStateIPv6FailClosedActive)
	}
	if !ev.ProviderSupported {
		states = append(states, UIStateIPv6VPNUnsupported)
	} else if ev.ProviderConnected && ev.RAManaged && !ev.ExternalRAActive && !ev.DualLANConflict {
		states = append(states, UIStateIPv6VPNConnected)
	}
	if ev.ExternalRAActive || ev.DualLANConflict || !ev.RAManaged {
		states = append(states, UIStateIPv6BypassRisk)
	}
	states = append(states, c.AccountingState)
	c.States = states

	switch {
	case ev.FailClosedTriggered:
		c.PrimaryState = UIStateIPv6FailClosedActive
		c.Reason = "fail-closed policy blocking IPv6 leak"
	case ev.ExternalRAActive || ev.DualLANConflict || !ev.RAManaged:
		c.PrimaryState = UIStateIPv6BypassRisk
		c.Reason = "external RA active, dual-LAN conflict, or RA unmanaged"
	case !ev.ProviderSupported:
		c.PrimaryState = UIStateIPv6VPNUnsupported
		c.Reason = "active provider lacks verified native IPv6 egress"
	case ev.ProviderConnected:
		c.PrimaryState = UIStateIPv6VPNConnected
		c.Reason = "RA managed, kill-switch armed, and native IPv6 VPN egress verified"
	default:
		c.PrimaryState = UIStateIPv6RAManaged
		c.Reason = "RA managed; waiting for verified IPv6 VPN egress"
	}
	c.PrimaryLabel = uiStateLabel(c.PrimaryState)
	return c
}
