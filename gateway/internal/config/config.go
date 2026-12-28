package config

import "open-mihomo-gateway/internal/device"

import (
	"fmt"
	"net"
	"path/filepath"
)

type Config struct {
	Gateway          GatewayConfig
	DHCP             DHCPConfig
	DevicePolicy     DevicePolicyConfig
	DNS              DNSConfig
	Mihomo           MihomoConfig
	PF               PFConfig
	Transparent      TransparentConfig
	LocalSystemProxy LocalSystemProxyConfig
	UpstreamProxy    UpstreamProxyConfig
	L2Takeover        L2TakeoverConfig
	TrafficAccounting TrafficAccountingConfig
	IPv6              IPv6Config
	Runtime           RuntimeConfig
}

// TrafficAccountingConfig controls continuous device-level Ledger V3
// persistence independently of IPv6 lifecycle settings. Defaults to enabled.
type TrafficAccountingConfig struct {
	Enabled *bool
}

func (c TrafficAccountingConfig) IsEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

// IPv6Config defines the dual-stack IPv6 contract. Production IPv6 takeover is
// disabled by default so V3.0.0 IPv4 behavior remains completely unchanged.
type IPv6Config struct {
	Enabled            bool
	Mode               string
	RAManagement       string
	TUNAddress         string
	FakeIPRange        string
	KillSwitch         *bool
	AccountingEnabled  bool
	ProviderCapability string
	FailClosed         *bool
}

const (
	IPv6ModeDisabled   = "disabled"
	IPv6ModeObserve    = "observe"
	IPv6ModeAuto       = "auto"
	IPv6ModeIPv4Compat = "ipv4_compat"
	IPv6ModeDualStack  = "dual_stack"

	IPv6RAManagedByRouter    = "router_managed"
	IPv6RAManagedByFlowWatch = "flowwatch_rtadvd"
	IPv6RAManagedDisabled    = "disabled"

	IPv6ProviderUnknown     = "unknown"
	IPv6ProviderVerified    = "verified"
	IPv6ProviderUnsupported = "unsupported"

	DefaultIPv6TUNAddress  = "fdfe:dcba:9876::1/126"
	DefaultIPv6FakeIPRange = "2001:2::/48"
)

func (c IPv6Config) IsKillSwitchEnabled() bool {
	if c.KillSwitch == nil {
		return true
	}
	return *c.KillSwitch
}

func (c IPv6Config) IsFailClosed() bool {
	if c.FailClosed == nil {
		return true
	}
	return *c.FailClosed
}

// EffectiveMode resolves the active IPv6 handling mode honestly from desired
// mode and verified provider native IPv6 capability.
func (c IPv6Config) EffectiveMode(providerIPv6Verified bool) string {
	switch c.Mode {
	case IPv6ModeIPv4Compat:
		return IPv6ModeIPv4Compat
	case IPv6ModeDualStack:
		if providerIPv6Verified {
			return IPv6ModeDualStack
		}
		return IPv6ModeIPv4Compat
	case IPv6ModeAuto:
		if providerIPv6Verified {
			return IPv6ModeDualStack
		}
		return IPv6ModeIPv4Compat
	default:
		return c.Mode
	}
}

// EffectiveDNSIPv6 disables upstream IPv6 DNS resolution in IPv4 compatibility
// mode (and in auto mode when the active VPN lacks verified native IPv6) so
// dual-stack foreign sites connect promptly via IPv4 VPN without AAAA timeouts.
func (c IPv6Config) EffectiveDNSIPv6() bool {
	switch c.Mode {
	case IPv6ModeIPv4Compat:
		return false
	case IPv6ModeAuto, IPv6ModeDualStack:
		return c.ProviderCapability == IPv6ProviderVerified
	default:
		return true
	}
}

// ApplyDefaults fills missing IPv6 fields safely for older configs.
func (c *IPv6Config) ApplyDefaults() {
	if c.Mode == "" {
		c.Mode = IPv6ModeDisabled
	}
	if c.RAManagement == "" {
		c.RAManagement = IPv6RAManagedByRouter
	}
	if c.TUNAddress == "" {
		c.TUNAddress = DefaultIPv6TUNAddress
	}
	if c.FakeIPRange == "" {
		c.FakeIPRange = DefaultIPv6FakeIPRange
	}
	if c.KillSwitch == nil {
		v := true
		c.KillSwitch = &v
	}
	if c.ProviderCapability == "" {
		c.ProviderCapability = IPv6ProviderUnknown
	}
	if c.FailClosed == nil {
		v := true
		c.FailClosed = &v
	}
}

// SafeFallback returns a disabled IPv6 configuration that preserves existing
// IPv4 behavior and keeps fail-closed policy flags armed.
func (c IPv6Config) SafeFallback() IPv6Config {
	killSwitch := true
	failClosed := true
	return IPv6Config{
		Enabled:            false,
		Mode:               IPv6ModeDisabled,
		RAManagement:       IPv6RAManagedByRouter,
		TUNAddress:         DefaultIPv6TUNAddress,
		FakeIPRange:        DefaultIPv6FakeIPRange,
		KillSwitch:         &killSwitch,
		AccountingEnabled:  false,
		ProviderCapability: IPv6ProviderUnknown,
		FailClosed:         &failClosed,
	}
}

// DevicePolicyConfig points at the optional JSON control-plane file that
// defines DHCP reservations and per-device mihomo policy overlays.
type DevicePolicyConfig struct {
	File          string
	ProtectedIPv4 []string
	Bundle        *device.PolicyBundle
}

type GatewayConfig struct {
	Mode              string
	Interface         string
	LANIP             string
	LANSubnetMask     string
	UpstreamInterface string
}

type DHCPConfig struct {
	Binary     string
	Enabled    bool
	RangeStart string
	RangeEnd   string
	LeaseTime  string
	Domain     string
}

type DNSConfig struct {
	Enabled  *bool
	Listen   string
	Port     int
	Upstream string
}

func (c DNSConfig) IsEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

type L2TakeoverConfig struct {
	Enabled             bool
	ARPAnnounceInterval string
	IdleReclaimTimeout  string
	MaxSelectedHosts    int
}

type MihomoConfig struct {
	Binary      string
	Config      string
	ProfileMode string
	Profile     string
	MixedPort   int
	RedirPort   int
	APIAddr     string
	Secret      string
}

type PFConfig struct {
	AnchorName    string
	RedirectTCPTo int
}

const (
	GatewayModeIsolatedLAN        = "isolated_lan"
	GatewayModeSameLAN            = "same_lan"
	GatewayModeSameWiFiDHCP       = "same_wifi_dhcp"
	GatewayModeSameLANSelectiveL2 = "same_lan_selective_l2"
)

const (
	TransparentModeOff = "off"
	TransparentModeTUN = "tun"
)

// MihomoDNSUpstream is the dnsmasq upstream that preserves mihomo fake-IP and
// TUN DNS semantics. An explicit public resolver remains supported for
// diagnostics, but TUN dns-hijack means it is not a guaranteed bypass path.
const MihomoDNSUpstream = "127.0.0.1#1053"

const (
	MihomoProfileModeManaged  = "managed"
	MihomoProfileModeImported = "imported"
)

type TransparentConfig struct {
	Mode                   string
	TUNDevice              string
	TUNStack               string
	TUNAutoRoute           bool
	TUNAutoDetectInterface bool
	TUNStrictRoute         bool
}

// LocalSystemProxyConfig enables an opt-in compatibility layer for local Mac
// applications that honor the macOS HTTP/HTTPS proxy settings. The endpoint
// is derived from Mihomo.MixedPort and is not independently configurable.
type LocalSystemProxyConfig struct {
	Enabled bool
}

func (c TransparentConfig) TUNEnabled() bool {
	return c.Mode == TransparentModeTUN
}

func (c GatewayConfig) SameLAN() bool {
	return c.Mode == GatewayModeSameLAN || c.Mode == GatewayModeSameWiFiDHCP
}

// SelectiveL2 reports whether the gateway operates in router-DHCP-preserved,
// selected-host L2 takeover mode. It is intentionally distinct from SameLAN so
// DHCP, DNS, PF scoping, and L2 takeover lifecycles stay decoupled.
func (c GatewayConfig) SelectiveL2() bool {
	return c.Mode == GatewayModeSameLANSelectiveL2
}

// UsesSingleLANInterface reports modes where downstream LAN clients and
// upstream LAN traffic share a single physical interface.
func (c GatewayConfig) UsesSingleLANInterface() bool {
	return c.SameLAN() || c.SelectiveL2()
}

type UpstreamProxyConfig struct {
	Enabled                 bool
	Source                  string
	Mode                    string
	Name                    string
	Type                    string
	Server                  string
	Port                    int
	Username                string
	Password                string
	MatchDomain             string
	RuntimeEndpoint         *RuntimeProxyEndpoint
	TailscaleOuterEndpoints []string // Runtime IP literals or IP:port endpoints.
}

type RuntimeProxyEndpoint struct {
	Server       string
	Port         int
	UDP          bool
	OutboundYAML string // Runtime-only validated Mihomo outbound YAML for custom providers (never persisted in config.yaml).
	FailClosed   bool   // Forces open-surge-egress to REJECT while keeping TUN/DNS/LAN/DIRECT rules intact.
}

const (
	UpstreamProxySourceStatic   = "static"
	UpstreamProxySourceVeee     = "veee"
	UpstreamProxySourceProvider = "provider"
	UpstreamProxyModeDomain     = "domain"
	UpstreamProxyModeAll        = "all"
	UpstreamProxyModeCNSplit    = "cn_split"
)

func (c UpstreamProxyConfig) VeeeGlobal() bool {
	return c.Enabled && c.Source == UpstreamProxySourceVeee && (c.Mode == UpstreamProxyModeAll || c.Mode == UpstreamProxyModeCNSplit)
}

func (c UpstreamProxyConfig) ManagedGlobal() bool {
	return c.Enabled && (c.Source == UpstreamProxySourceVeee || c.Source == UpstreamProxySourceProvider) && (c.Mode == UpstreamProxyModeAll || c.Mode == UpstreamProxyModeCNSplit)
}

// VeeeCNSplit is also the existing manager's gate for staging local GEO
// assets. Both managed sources use those assets in cn_split mode.
func (c UpstreamProxyConfig) VeeeCNSplit() bool {
	return c.ManagedGlobal() && c.Mode == UpstreamProxyModeCNSplit
}

func (c UpstreamProxyConfig) EffectiveServer() string {
	if c.RuntimeEndpoint != nil && c.RuntimeEndpoint.Server != "" {
		return c.RuntimeEndpoint.Server
	}
	return c.Server
}

func (c UpstreamProxyConfig) EffectivePort() int {
	if c.RuntimeEndpoint != nil && c.RuntimeEndpoint.Port != 0 {
		return c.RuntimeEndpoint.Port
	}
	return c.Port
}

type RuntimeConfig struct {
	Dir string
}

func Default() Config {
	return Config{
		Gateway: GatewayConfig{
			Mode:              GatewayModeIsolatedLAN,
			Interface:         "en0",
			LANIP:             "192.168.50.1",
			UpstreamInterface: "en0",
		},
		DHCP: DHCPConfig{
			Binary:     "dnsmasq",
			Enabled:    true,
			RangeStart: "192.168.50.100",
			RangeEnd:   "192.168.50.200",
			LeaseTime:  "12h",
			Domain:     "lan",
		},
		DevicePolicy: DevicePolicyConfig{},
		DNS: DNSConfig{
			Listen:   "192.168.50.1",
			Port:     53,
			Upstream: MihomoDNSUpstream,
		},
		Mihomo: MihomoConfig{
			Binary:      "./bin/mihomo",
			Config:      "./runtime/mihomo.yaml",
			ProfileMode: MihomoProfileModeManaged,
			Profile:     "",
			MixedPort:   7890,
			RedirPort:   0,
			APIAddr:     "127.0.0.1:9090",
			Secret:      "",
		},
		PF: PFConfig{
			AnchorName:    "com.apple/open_mihomo_gateway",
			RedirectTCPTo: 0,
		},
		Transparent: TransparentConfig{
			Mode:                   TransparentModeOff,
			TUNDevice:              "utun123",
			TUNStack:               "mixed",
			TUNAutoRoute:           true,
			TUNAutoDetectInterface: false,
			TUNStrictRoute:         false,
		},
		LocalSystemProxy: LocalSystemProxyConfig{Enabled: false},
		UpstreamProxy: UpstreamProxyConfig{
			Enabled:     false,
			Source:      UpstreamProxySourceStatic,
			Mode:        UpstreamProxyModeDomain,
			Name:        "real-device-egress",
			Type:        "http",
			Server:      "127.0.0.1",
			Port:        0,
			MatchDomain: "example.com",
		},
		L2Takeover: L2TakeoverConfig{
			Enabled:             false,
			ARPAnnounceInterval: "2s",
			IdleReclaimTimeout:  "30s",
			MaxSelectedHosts:    64,
		},
		TrafficAccounting: func() TrafficAccountingConfig {
			v := true
			return TrafficAccountingConfig{Enabled: &v}
		}(),
		IPv6: func() IPv6Config {
			var c IPv6Config
			c.ApplyDefaults()
			return c
		}(),
		Runtime: RuntimeConfig{
			Dir: "./runtime",
		},
	}
}

func (c Config) LANIP() net.IP {
	return net.ParseIP(c.Gateway.LANIP)
}

func (c Config) RuntimePath(name string) string {
	return filepath.Join(c.Runtime.Dir, name)
}

func (c Config) LANPrefix24() (string, error) {
	ip := c.LANIP().To4()
	if ip == nil {
		return "", fmt.Errorf("gateway.lan_ip must be an IPv4 address")
	}
	return fmt.Sprintf("%d.%d.%d.0/24", ip[0], ip[1], ip[2]), nil
}

// LANPrefix returns the real IPv4 CIDR using Gateway.LANSubnetMask when set
// (supporting non-/24 home networks such as /16, /22, /23, /25), falling back
// to /24 for legacy configs without a subnet mask.
func (c Config) LANPrefix() (string, error) {
	ip := c.LANIP().To4()
	if ip == nil {
		return "", fmt.Errorf("gateway.lan_ip must be an IPv4 address")
	}
	if maskIP := net.ParseIP(c.Gateway.LANSubnetMask).To4(); maskIP != nil {
		mask := net.IPMask(maskIP)
		ones, bits := mask.Size()
		if bits == 32 && ones > 0 && ones < 32 {
			return (&net.IPNet{IP: ip.Mask(mask), Mask: mask}).String(), nil
		}
	}
	return c.LANPrefix24()
}
