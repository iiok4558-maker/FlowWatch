package controlapi

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/macosnetwork"
)

// Nine explicit helper-coordinated IPv6 lifecycle states (zero browser dependency).
type IPv6LifecycleState string

const (
	IPv6StateDisabled         IPv6LifecycleState = "DISABLED"
	IPv6StatePreflight        IPv6LifecycleState = "PREFLIGHT"
	IPv6StateReady            IPv6LifecycleState = "READY"
	IPv6StateApplying         IPv6LifecycleState = "APPLYING"
	IPv6StateActive           IPv6LifecycleState = "ACTIVE"
	IPv6StatePartial          IPv6LifecycleState = "PARTIAL"
	IPv6StateBlocked          IPv6LifecycleState = "BLOCKED"
	IPv6StateRestoring        IPv6LifecycleState = "RESTORING"
	IPv6StateRecoveryRequired IPv6LifecycleState = "RECOVERY_REQUIRED"
)

// IPv6UpstreamMode honestly models how M6 itself obtains upstream IPv6 connectivity
// once a main router stops LAN RA/DHCPv6.
type IPv6UpstreamMode string

const (
	UpstreamLANRADisabledOnly   IPv6UpstreamMode = "lan_ra_disabled_only"
	UpstreamDHCPv6Adjusted      IPv6UpstreamMode = "lan_dhcpv6_adjusted"
	UpstreamWANIPv6Preserved    IPv6UpstreamMode = "wan_ipv6_preserved"
	UpstreamRouterIPv6Disabled  IPv6UpstreamMode = "router_ipv6_disabled"
	UpstreamProviderV4TunnelV6  IPv6UpstreamMode = "provider_v4_tunnel_v6"
	UpstreamNone                IPv6UpstreamMode = "none"
)

// IPv6LifecycleSnapshot persists intent, ownership, drift, and recovery evidence.
type IPv6LifecycleSnapshot struct {
	State               IPv6LifecycleState `json:"state"`
	DesiredEnabled      bool               `json:"desired_enabled"`
	UpstreamMode        IPv6UpstreamMode   `json:"upstream_mode"`
	ManagedInterface    string             `json:"managed_interface,omitempty"`
	AdvertisedPrefix    string             `json:"advertised_prefix,omitempty"`
	PFAnchorOwned       bool               `json:"pf_anchor_owned"`
	RTAdvDRunning       bool               `json:"rtadvd_running"`
	AcceptRTAdvSnapshot string             `json:"accept_rtadv_snapshot,omitempty"`
	ProviderIPv6Ready   bool               `json:"provider_ipv6_ready"`
	ExternalRAActive    bool               `json:"external_ra_active"`
	DriftDetected       bool               `json:"drift_detected"`
	LastError           string             `json:"last_error,omitempty"`
	UpdatedAt           time.Time          `json:"updated_at,omitzero"`
}

// IPv6LifecycleController manages safe, idempotent, helper-owned IPv6 transitions
// without depending on open browser tabs or admin login sessions.
type IPv6LifecycleController struct {
	mu       sync.Mutex
	snapshot IPv6LifecycleSnapshot
}

func NewIPv6LifecycleController() *IPv6LifecycleController {
	return &IPv6LifecycleController{
		snapshot: IPv6LifecycleSnapshot{
			State:        IPv6StateDisabled,
			UpstreamMode: UpstreamNone,
		},
	}
}

func (c *IPv6LifecycleController) Snapshot() IPv6LifecycleSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snapshot
}

// EvaluatePreflight validates host capabilities, upstream independence, and
// router RA status before allowing transition to READY or ACTIVE.
func (c *IPv6LifecycleController) EvaluatePreflight(
	cfg config.IPv6Config,
	caps macosnetwork.IPv6HostCapabilities,
	upstream IPv6UpstreamMode,
	providerIPv6Verified bool,
) IPv6LifecycleSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now().UTC()
	c.snapshot.UpdatedAt = now
	c.snapshot.DesiredEnabled = cfg.Enabled
	c.snapshot.UpstreamMode = upstream
	c.snapshot.ProviderIPv6Ready = providerIPv6Verified
	c.snapshot.ExternalRAActive = caps.HasExternalRA

	if !cfg.Enabled || cfg.Mode == config.IPv6ModeDisabled {
		c.snapshot.State = IPv6StateDisabled
		c.snapshot.LastError = ""
		return c.snapshot
	}
	c.snapshot.State = IPv6StatePreflight
	evaluated := macosnetwork.EvaluateIPv6Capabilities(caps)
	if !evaluated.ReadyForRATakeover {
		c.snapshot.State = IPv6StateBlocked
		c.snapshot.LastError = fmt.Sprintf("preflight blocked: %v", evaluated.Blockers)
		return c.snapshot
	}
	// Upstream independence gate: disabling main router IPv6 without a verified
	// IPv4-tunneled IPv6 provider leaves no IPv6 upstream path.
	if upstream == UpstreamNone || (upstream == UpstreamRouterIPv6Disabled && !providerIPv6Verified) {
		c.snapshot.State = IPv6StateBlocked
		c.snapshot.LastError = "no verified upstream IPv6 path (enable WAN IPv6 preservation or verified dual-stack provider)"
		return c.snapshot
	}
	if !providerIPv6Verified {
		c.snapshot.State = IPv6StatePartial
		c.snapshot.LastError = "router ready, waiting for verified native IPv6 VPN provider (fail-closed armed)"
		return c.snapshot
	}
	c.snapshot.State = IPv6StateReady
	c.snapshot.LastError = ""
	return c.snapshot
}

// BeginApply persists apply intent before any privileged PF/sysctl/rtadvd mutation.
func (c *IPv6LifecycleController) BeginApply(iface, prefix, origAcceptRTAdv string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.snapshot.State != IPv6StateReady && c.snapshot.State != IPv6StatePartial {
		return fmt.Errorf("cannot apply IPv6 lifecycle from state %s", c.snapshot.State)
	}
	c.snapshot.State = IPv6StateApplying
	c.snapshot.ManagedInterface = iface
	c.snapshot.AdvertisedPrefix = prefix
	c.snapshot.AcceptRTAdvSnapshot = origAcceptRTAdv
	c.snapshot.UpdatedAt = time.Now().UTC()
	return nil
}

// CompleteApply records read-back verification after PF protection + TUN + rtadvd start.
func (c *IPv6LifecycleController) CompleteApply(pfOwned, rtadvdRunning bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !pfOwned {
		c.snapshot.State = IPv6StateRecoveryRequired
		c.snapshot.LastError = "PF fail-closed protection not confirmed"
		return errors.New(c.snapshot.LastError)
	}
	c.snapshot.PFAnchorOwned = pfOwned
	c.snapshot.RTAdvDRunning = rtadvdRunning
	if rtadvdRunning && c.snapshot.ProviderIPv6Ready {
		c.snapshot.State = IPv6StateActive
		c.snapshot.LastError = ""
	} else {
		c.snapshot.State = IPv6StatePartial
	}
	c.snapshot.UpdatedAt = time.Now().UTC()
	return nil
}

// DetectDrift flags external changes (e.g., router reboot re-enabling RA).
func (c *IPv6LifecycleController) DetectDrift(externalRAActive, pfStillOwned bool) IPv6LifecycleSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.snapshot.ExternalRAActive = externalRAActive
	if c.snapshot.State == IPv6StateActive || c.snapshot.State == IPv6StatePartial {
		if externalRAActive || !pfStillOwned {
			c.snapshot.DriftDetected = true
			c.snapshot.State = IPv6StateRecoveryRequired
			c.snapshot.LastError = "external configuration drift detected (external RA or missing PF anchor)"
			c.snapshot.UpdatedAt = time.Now().UTC()
		}
	}
	return c.snapshot
}

// Restore transitions safely (idempotent): withdraw RA first, then release PF.
func (c *IPv6LifecycleController) Restore(withdrawOK, pfReleaseOK bool) IPv6LifecycleSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.snapshot.State = IPv6StateRestoring
	c.snapshot.UpdatedAt = time.Now().UTC()
	if !withdrawOK || !pfReleaseOK {
		c.snapshot.State = IPv6StateRecoveryRequired
		c.snapshot.LastError = "restore incomplete; preserving recovery snapshot"
		return c.snapshot
	}
	c.snapshot.PFAnchorOwned = false
	c.snapshot.RTAdvDRunning = false
	c.snapshot.DriftDetected = false
	c.snapshot.State = IPv6StateDisabled
	c.snapshot.LastError = ""
	return c.snapshot
}
