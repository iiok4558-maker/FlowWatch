// Package vpnprovider discovers candidate VPN egress without changing system networking.
package vpnprovider

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"time"
)

type ProviderKind string

const (
	ProviderKindSOCKS5 ProviderKind = "socks5"
	ProviderKindHTTP   ProviderKind = "http"
	ProviderKindTUN    ProviderKind = "tun"
)

type ProviderState string

const (
	ProviderStateReady       ProviderState = "READY"
	ProviderStateDisabled    ProviderState = "DISABLED"
	ProviderStateDegraded    ProviderState = "DEGRADED"
	ProviderStateUnavailable ProviderState = "UNAVAILABLE"
	ProviderStateUnknown     ProviderState = "UNKNOWN"
)

const (
	VerificationStatusVerifiedEgress        = "VERIFIED_EGRESS"
	VerificationStatusUnverifiedExternalTUN = "UNVERIFIED_EXTERNAL_TUN"
	VerificationStatusNoExternalVPNTUN      = "NO_EXTERNAL_VPN_TUN"
)

const (
	CapabilityStateUnknown     = "unknown"
	CapabilityStateVerified    = "verified"
	CapabilityStateUnsupported = "unsupported"
	CapabilityStateProbeFailed = "probe_failed"
)

type ProtocolCapabilities struct {
	TCP              bool      `json:"tcp"`
	UDP              bool      `json:"udp"`
	UDPState         string    `json:"udp_state,omitempty"`
	UDPRelayAddr     string    `json:"udp_relay_addr,omitempty"`
	UDPMappedIP      string    `json:"udp_mapped_ip,omitempty"`
	UDPRTTMs         int64     `json:"udp_rtt_ms,omitempty"`
	UDPDetail        string    `json:"udp_detail,omitempty"`
	UDPCheckedAt     time.Time `json:"udp_checked_at,omitzero"`
	IPv4             bool      `json:"ipv4"`
	IPv6             bool      `json:"ipv6"`
	IPv6State        string    `json:"ipv6_state,omitempty"`
	IPv6EgressIP     string    `json:"ipv6_egress_ip,omitempty"`
	IPv6EgressASN    string    `json:"ipv6_egress_asn,omitempty"`
	IPv6EgressOrg    string    `json:"ipv6_egress_org,omitempty"`
	IPv6EgressLoc    string    `json:"ipv6_egress_loc,omitempty"`
	IPv6DirectIP     string    `json:"ipv6_direct_ip,omitempty"`
	IPv6LocalISPLeak bool      `json:"ipv6_local_isp_leak,omitempty"`
	IPv6Detail       string    `json:"ipv6_detail,omitempty"`
	IPv6CheckedAt    time.Time `json:"ipv6_checked_at,omitzero"`
	DNS              bool      `json:"dns"`
}

type Endpoint struct {
	Host      string `json:"host,omitempty"`
	Port      int    `json:"port,omitempty"`
	Interface string `json:"interface,omitempty"`
}

type TUNInfo struct {
	Interface          string   `json:"interface,omitempty"`
	Addresses          []string `json:"addresses,omitempty"`
	DefaultRoute       bool     `json:"default_route"`
	MatchedRoutes      []string `json:"matched_routes,omitempty"`
	IsLoopRisk         bool     `json:"is_loop_risk"`
	VerificationStatus string   `json:"verification_status"`
	ExcludedInterfaces []string `json:"excluded_interfaces,omitempty"`
	Reason             string   `json:"reason,omitempty"`
}

type Descriptor struct {
	ID               string               `json:"id"`
	Name             string               `json:"name"`
	ServiceKey       string               `json:"service_key,omitempty"`
	ProtocolLabel    string               `json:"protocol_label,omitempty"`
	Kind             ProviderKind         `json:"kind"`
	Source           string               `json:"source"`
	State            ProviderState        `json:"state"`
	Available        bool                 `json:"available"`
	EgressSummary    string               `json:"egress_summary,omitempty"`
	Endpoint         Endpoint             `json:"endpoint"`
	TUN              *TUNInfo             `json:"tun,omitempty"`
	Capabilities     ProtocolCapabilities `json:"capabilities"`
	Detail           string               `json:"detail,omitempty"`
	ActiveConnection bool                 `json:"active_connection"`
	VerifiedAt       time.Time            `json:"verified_at,omitzero"`
}

type Provider interface {
	Describe(ctx context.Context) (Descriptor, error)
	Resolve(ctx context.Context) (Descriptor, error)
}

type CommandRunner func(context.Context, string, ...string) ([]byte, error)
type DialContextFunc func(context.Context, string, string) (net.Conn, error)

func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).Output()
}

func resolve(d Descriptor, err error) (Descriptor, error) {
	if err == nil && !d.Available {
		err = fmt.Errorf("%s is %s: %s", d.Name, d.State, d.Detail)
	}
	return d, err
}

func (e Endpoint) validProxy() bool {
	return e.Host != "" && e.Port > 0 && e.Port <= 65535
}

func (e Endpoint) address() string {
	return net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
}

// DiscoveryOptions configures explicit proxies and the dependencies used for
// system discovery. Its zero value discovers macOS system providers.
type DiscoveryOptions struct {
	Veee   VeeeAdapter
	SOCKS5 []SOCKS5Provider
	HTTP   []HTTPProvider
	TUN    TUNProvider
	// RunCommand is the fallback for adapters without a provider-specific runner.
	RunCommand        CommandRunner
	DirectIPv6        string
	ExpectedIPv4      string
	ForceProbe        bool
	DisableProbeCache bool
	UDPProbeDNS       string
	UDPProbeSTUN      string
	LookupIPv6ASN     func(context.Context, string) (string, string, error)
}

// DiscoverAll returns available and diagnostic descriptors. The first available
// descriptor is marked ActiveConnection, which denotes the selected provider
// for this snapshot. Preference order is Veee SOCKS5, configured SOCKS5, Veee
// HTTP, configured HTTP, system HTTP, then verified external TUN.
// Inspection errors preserve partial results. Callers must handle the error.
func DiscoverAll(ctx context.Context, opts DiscoveryOptions) ([]Descriptor, error) {
	if opts.Veee.RunCommand == nil {
		opts.Veee.RunCommand = opts.RunCommand
	}
	if opts.Veee.DirectIPv6 == "" {
		opts.Veee.DirectIPv6 = opts.DirectIPv6
	}
	if opts.Veee.ExpectedIPv4 == "" {
		opts.Veee.ExpectedIPv4 = opts.ExpectedIPv4
	}
	if opts.ForceProbe {
		opts.Veee.ForceProbe = true
	}
	if opts.DisableProbeCache {
		opts.Veee.DisableProbeCache = true
	}
	if opts.Veee.UDPProbeDNS == "" {
		opts.Veee.UDPProbeDNS = opts.UDPProbeDNS
	}
	if opts.Veee.UDPProbeSTUN == "" {
		opts.Veee.UDPProbeSTUN = opts.UDPProbeSTUN
	}
	if opts.Veee.LookupIPv6ASN == nil {
		opts.Veee.LookupIPv6ASN = opts.LookupIPv6ASN
	}
	if opts.TUN.RunCommand == nil {
		opts.TUN.RunCommand = opts.RunCommand
	}

	var descriptors []Descriptor
	var errs []error
	add := func(ds []Descriptor, err error) {
		descriptors = append(descriptors, ds...)
		if err != nil {
			errs = append(errs, err)
		}
	}
	// Use one proxy settings snapshot for Veee and the default HTTP provider.
	system := HTTPProvider{RunCommand: opts.Veee.RunCommand, DialContext: opts.Veee.DialContext, Timeout: opts.Veee.Timeout}
	proxies, err := readSystemProxies(ctx, system.RunCommand)
	if err != nil {
		errs = append(errs, err)
	}
	veee, err := opts.Veee.describeAll(ctx, proxies)
	if err != nil {
		errs = append(errs, err)
	}
	for _, d := range veee {
		if d.Kind == ProviderKindSOCKS5 {
			descriptors = append(descriptors, d)
		}
	}
	for _, p := range opts.SOCKS5 {
		d, err := p.Describe(ctx)
		add([]Descriptor{d}, err)
	}
	for _, d := range veee {
		if d.Kind == ProviderKindHTTP {
			descriptors = append(descriptors, d)
		}
	}
	for _, p := range opts.HTTP {
		if p.RunCommand == nil {
			p.RunCommand = opts.RunCommand
		}
		add(p.DescribeAll(ctx))
	}
	for _, ep := range proxies.http {
		if !containsEndpoint(descriptors, ProviderKindHTTP, ep) {
			d, err := system.describeEndpoint(ctx, ep)
			add([]Descriptor{d}, err)
		}
	}
	add(opts.TUN.DescribeAll(ctx))

	for i := range descriptors {
		if descriptors[i].Available && ctx.Err() == nil {
			descriptors[i].ActiveConnection = true
			break
		}
	}
	return descriptors, errors.Join(append(errs, ctx.Err())...)
}

func containsEndpoint(ds []Descriptor, kind ProviderKind, ep Endpoint) bool {
	for _, d := range ds {
		if d.Kind == kind && d.Endpoint.address() == ep.address() {
			return true
		}
	}
	return false
}
