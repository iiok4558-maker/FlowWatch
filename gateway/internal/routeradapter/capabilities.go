package routeradapter

import (
	"context"
	"errors"
)

// ErrUnsupportedCapability signals that a router firmware lacks automated API support.
var ErrUnsupportedCapability = errors.New("router does not support this capability via API")

// Capabilities declares honestly what a RouterAdapter can automate versus what
// requires manual user action. Routers must never pretend to support automated
// RA handover when the firmware lacks that option.
type Capabilities struct {
	Vendor                  string `json:"vendor"`
	Model                   string `json:"model"`
	SupportsDHCPv4API       bool   `json:"supports_dhcpv4_api"`
	SupportsIPv6RADisable   bool   `json:"supports_ipv6_ra_disable_api"`
	SupportsIPv6CustomGW    bool   `json:"supports_ipv6_custom_gw"`
	SupportsIPv6PD          bool   `json:"supports_ipv6_pd"`
	ManualRAManagerRequired bool   `json:"manual_ra_manager_required"`
	Notes                   string `json:"notes,omitempty"`
}

// CapabilityReporter is optionally implemented by adapters to advertise honest limits.
type CapabilityReporter interface {
	Capabilities() Capabilities
}

// CapabilitiesForTPLinkXDR6010 reports the live-verified capabilities of
// TL-XDR6010 易展版 firmware 1.0.4 (DHCPv4 supported; no automated RA disable or custom IPv6 GW).
func CapabilitiesForTPLinkXDR6010() Capabilities {
	return Capabilities{
		Vendor:                  "TP-LINK",
		Model:                   "TL-XDR6010 (1.0.4)",
		SupportsDHCPv4API:       true,
		SupportsIPv6RADisable:   false,
		SupportsIPv6CustomGW:    false,
		SupportsIPv6PD:          false,
		ManualRAManagerRequired: true,
		Notes:                   "Firmware 1.0.4 provides no custom IPv6 RA gateway field or API to disable LAN RA; manual router toggle is required before FlowWatch rtadvd takeover.",
	}
}

// ManualRouterAdapter is the generic fallback for GitHub users running any
// router brand without vendor-specific API integration.
type ManualRouterAdapter struct {
	RouterIP string
	Model    string
}

func (a ManualRouterAdapter) Capabilities() Capabilities {
	return Capabilities{
		Vendor:                  "generic",
		Model:                   a.Model,
		SupportsDHCPv4API:       false,
		SupportsIPv6RADisable:   false,
		SupportsIPv6CustomGW:    false,
		SupportsIPv6PD:          false,
		ManualRAManagerRequired: true,
		Notes:                   "Generic manual mode: configure DHCPv4 gateway and disable LAN IPv6 RA in your router admin UI.",
	}
}

func (a ManualRouterAdapter) Probe(context.Context, string) error {
	return nil
}

func (a ManualRouterAdapter) Login(context.Context, string) error {
	return ErrUnsupportedCapability
}

func (a ManualRouterAdapter) ReadSnapshot(context.Context) (Snapshot, error) {
	return Snapshot{Router: a.RouterIP, Model: a.Model}, ErrUnsupportedCapability
}

func (a ManualRouterAdapter) ApplyGateway(context.Context, ApplyPlan) error {
	return ErrUnsupportedCapability
}

func (a ManualRouterAdapter) RestoreSnapshot(context.Context, Snapshot) error {
	return ErrUnsupportedCapability
}
