package controlapi

import (
	"strings"

	"open-mihomo-gateway/internal/mihomo"
)

// RouteType values for unified IPv4/IPv6 accounting.
// Unknown traffic MUST NEVER be coerced to DIRECT.
const (
	RouteTypeVPN     = "VPN"
	RouteTypeDIRECT  = "DIRECT"
	RouteTypeUNKNOWN = "UNKNOWN"
)

// MeasurementState distinguishes missing data from genuine zero traffic.
const (
	MeasurementStateActive      = "ACTIVE"
	MeasurementStateIdle        = "IDLE"
	MeasurementStateUnknown        = "UNKNOWN"
	MeasurementStatePartial        = "PARTIAL"
	MeasurementStateUnavailable    = "UNAVAILABLE"
	MeasurementStateSchemaNotReady = "SCHEMA_NOT_READY"
)

// RouteEvidence captures actual data-plane facts required to classify a flow.
// Configuration intent or device enrollment alone is never sufficient to claim VPN.
type RouteEvidence struct {
	IPVersion             int
	IdentityRecognized    bool
	ObservedByGateway     bool
	TerminalChain         string
	ProviderID            string
	ProviderReady         bool
	ProviderIPv6Verified  bool
	BypassDetected        bool
	DNSFailed             bool
	KillSwitchAbnormal    bool
	ProxyPolicyRequested  bool
	FailClosedPolicyArmed bool
}

// RouteClassification separates identity recognition, path observation, and
// proven VPN traversal.
type RouteClassification struct {
	RouteType            string `json:"route_type"`
	ProviderID           string `json:"provider_id,omitempty"`
	IdentityRecognized   bool   `json:"identity_recognized"`
	PathRecognized       bool   `json:"path_recognized"`
	ActuallyTraversedVPN bool   `json:"actually_traversed_vpn"`
	FailClosedAction     string `json:"fail_closed_action,omitempty"`
	Reason               string `json:"reason"`
}

// ClassifyUnifiedRoute classifies an IPv4 or IPv6 flow using actual data-plane
// evidence only. It never infers VPN traversal from device policy or IP assignment.
func ClassifyUnifiedRoute(ev RouteEvidence) RouteClassification {
	res := RouteClassification{
		RouteType:          RouteTypeUNKNOWN,
		IdentityRecognized: ev.IdentityRecognized,
		PathRecognized:     false,
	}

	if ev.BypassDetected {
		res.Reason = "traffic_bypassed_gateway"
		if ev.ProxyPolicyRequested {
			res.FailClosedAction = "block_bypass_leak"
		}
		return res
	}
	if !ev.ObservedByGateway {
		res.Reason = "not_observed_by_gateway"
		return res
	}
	if ev.DNSFailed {
		res.Reason = "dns_failure"
		if ev.ProxyPolicyRequested && ev.FailClosedPolicyArmed {
			res.FailClosedAction = "reject_no_direct_fallback"
		}
		return res
	}
	if ev.KillSwitchAbnormal {
		res.Reason = "kill_switch_abnormal"
		if ev.ProxyPolicyRequested {
			res.FailClosedAction = "reject_no_direct_fallback"
		}
		return res
	}

	terminal := strings.TrimSpace(ev.TerminalChain)
	if terminal == "" {
		res.Reason = "missing_terminal_chain"
		return res
	}
	res.PathRecognized = true

	if strings.EqualFold(terminal, "REJECT") || strings.EqualFold(terminal, "REJECT-DROP") {
		res.Reason = "explicitly_rejected"
		res.FailClosedAction = "rejected"
		return res
	}
	if strings.EqualFold(terminal, RouteTypeDIRECT) || strings.EqualFold(terminal, "PASS") {
		// Prevent silent downgrade: if proxy was requested for IPv6 while provider
		// lacks IPv6, surface a fail-closed violation rather than claiming normal DIRECT.
		if ev.IPVersion == 6 && ev.ProxyPolicyRequested && !ev.ProviderIPv6Verified {
			res.RouteType = RouteTypeUNKNOWN
			res.FailClosedAction = "reject_no_direct_fallback"
			res.Reason = "ipv6_proxy_unexpected_direct_downgrade"
			return res
		}
		res.RouteType = RouteTypeDIRECT
		res.Reason = "observed_direct_egress"
		return res
	}

	// Non-DIRECT proxy chain: require verified provider evidence.
	if ev.ProviderID == "" || strings.EqualFold(ev.ProviderID, "unknown") || !ev.ProviderReady {
		res.Reason = "provider_not_verified_or_unavailable"
		if ev.ProxyPolicyRequested && ev.FailClosedPolicyArmed {
			res.FailClosedAction = "reject_no_direct_fallback"
		}
		return res
	}
	if ev.IPVersion == 6 && !ev.ProviderIPv6Verified {
		res.Reason = "provider_ipv6_egress_unverified"
		if ev.FailClosedPolicyArmed {
			res.FailClosedAction = "reject_no_direct_fallback"
		}
		return res
	}
	res.RouteType = RouteTypeVPN
	res.ProviderID = strings.TrimSpace(ev.ProviderID)
	res.ActuallyTraversedVPN = true
	res.Reason = "observed_verified_vpn_egress"
	return res
}

// ClassifyConnectionRoute builds RouteEvidence directly from a Mihomo /connections record.
func ClassifyConnectionRoute(conn mihomo.Connection, identityRecognized bool, providerID string, providerReady, providerIPv6Verified, proxyRequested, failClosed bool) RouteClassification {
	info := mihomo.InspectConnectionEgress(conn)
	return ClassifyUnifiedRoute(RouteEvidence{
		IPVersion:             info.IPVersion,
		IdentityRecognized:    identityRecognized,
		ObservedByGateway:     true,
		TerminalChain:         info.TerminalChain,
		ProviderID:            providerID,
		ProviderReady:         providerReady,
		ProviderIPv6Verified:  providerIPv6Verified,
		ProxyPolicyRequested:  proxyRequested,
		FailClosedPolicyArmed: failClosed,
	})
}

// MeasurementInput summarizes collector health so missing data is never reported as zero bytes.
type MeasurementInput struct {
	CollectorRunning    bool
	SourceAvailable     bool
	PartialSourceFailed bool
	HasIPv6BypassGap    bool
	SampleObserved      bool
	TotalBytesInWindow  int64
}

// DetermineMeasurementState returns ACTIVE, IDLE, UNKNOWN, PARTIAL, or UNAVAILABLE.
func DetermineMeasurementState(in MeasurementInput) string {
	if !in.CollectorRunning {
		return MeasurementStateUnavailable
	}
	if !in.SourceAvailable {
		return MeasurementStateUnavailable
	}
	if !in.SampleObserved {
		return MeasurementStateUnknown
	}
	if in.PartialSourceFailed || in.HasIPv6BypassGap {
		return MeasurementStatePartial
	}
	if in.TotalBytesInWindow > 0 {
		return MeasurementStateActive
	}
	return MeasurementStateIdle
}
