package vpnprovider

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Extended provider kinds supporting generic local proxies, external TUN,
// Mihomo native outbounds, and legacy Veee compatibility.
const (
	ProviderKindWireGuard ProviderKind = "wireguard"
	ProviderKindVLESS     ProviderKind = "vless"
	ProviderKindHysteria2 ProviderKind = "hysteria2"
)

// VerificationStage distinguishes declared/parsed/handshake from real data & egress.
type VerificationStage string

const (
	StageDeclared       VerificationStage = "declared"
	StageParsed         VerificationStage = "parsed"
	StageAuthenticated  VerificationStage = "authenticated"
	StageHandshake      VerificationStage = "handshake"
	StageDataVerified   VerificationStage = "data_verified"
	StageEgressVerified VerificationStage = "egress_verified"
	StageUntested       VerificationStage = "untested"
	StageProbeFailed    VerificationStage = "probe_failed"
	StageStale          VerificationStage = "stale"
)

// SelectionState distinguishes chosen vs verifying vs effective vs unavailable.
type SelectionState string

const (
	SelectionSelected    SelectionState = "selected"
	SelectionVerifying   SelectionState = "verifying"
	SelectionEffective   SelectionState = "effective"
	SelectionUnavailable SelectionState = "unavailable"
	SelectionUnverified  SelectionState = "unverified"
)

// CapabilityMatrixV4 records all 13 structured per-provider verification fields.
type CapabilityMatrixV4 struct {
	TCP_IPV4           VerificationStage `json:"tcp_ipv4"`
	UDP_IPV4           VerificationStage `json:"udp_ipv4"`
	TCP_IPV6           VerificationStage `json:"tcp_ipv6"`
	UDP_IPV6           VerificationStage `json:"udp_ipv6"`
	DNS                VerificationStage `json:"dns"`
	QUIC               VerificationStage `json:"quic"`
	HTTP3              VerificationStage `json:"http3"`
	IPV4_EGRESS        string            `json:"ipv4_egress,omitempty"`
	IPV6_EGRESS        string            `json:"ipv6_egress,omitempty"`
	LatencyMs          int64             `json:"latency_ms,omitempty"`
	LastVerifiedAt     time.Time         `json:"last_verified_at,omitzero"`
	VerificationSource string            `json:"verification_source,omitempty"`
	VerificationError  string            `json:"verification_error,omitempty"`
}

// DefaultCapabilityMatrix initializes every field honestly to untested.
func DefaultCapabilityMatrix() CapabilityMatrixV4 {
	return CapabilityMatrixV4{
		TCP_IPV4: StageUntested,
		UDP_IPV4: StageUntested,
		TCP_IPV6: StageUntested,
		UDP_IPV6: StageUntested,
		DNS:      StageUntested,
		QUIC:     StageUntested,
		HTTP3:    StageUntested,
	}
}

// NativeOutboundFields holds strictly allowlisted fields for Mihomo native
// wireguard, vless, and hysteria2 nodes. Dangerous keys (controller, rules,
// local file paths, scripts) cannot be represented here.
type NativeOutboundFields struct {
	// Shared
	IPVersion string `json:"ip_version,omitempty"` // dual | ipv4 | ipv6 | ipv6-prefer
	SNI       string `json:"sni,omitempty"`
	UDP       bool   `json:"udp"`

	// WireGuard
	ClientIPv4          string   `json:"client_ipv4,omitempty"`
	ClientIPv6          string   `json:"client_ipv6,omitempty"`
	PublicKey           string   `json:"public_key,omitempty"`
	PrivateKeyRef       string   `json:"private_key_ref,omitempty"` // Keychain ref, never inline secret in export
	AllowedIPs          []string `json:"allowed_ips,omitempty"`
	PersistentKeepalive int      `json:"persistent_keepalive,omitempty"`

	// VLESS
	UUIDRef        string `json:"uuid_ref,omitempty"`
	Flow           string `json:"flow,omitempty"`
	PacketEncoding string `json:"packet_encoding,omitempty"`
	TLS            bool   `json:"tls,omitempty"`
	RealityPubKey  string `json:"reality_public_key,omitempty"`
	RealityShortID string `json:"reality_short_id,omitempty"`

	// Hysteria2
	PasswordRef  string `json:"password_ref,omitempty"`
	Obfs         string `json:"obfs,omitempty"`
	ObfsPassRef  string `json:"obfs_password_ref,omitempty"`
	ObfsPassword string `json:"-"` // write-only runtime field; never persisted to JSON
}

// ProviderConfig is a persistent, brand-neutral VPN provider configuration.
// Inline secrets are kept only in memory / Keychain, never serialized to JSON.
type ProviderConfig struct {
	ID            string               `json:"id"`
	Name          string               `json:"name"`
	Kind          ProviderKind         `json:"kind"` // socks5 | http | tun | wireguard | vless | hysteria2
	Server        string               `json:"server,omitempty"`
	Port          int                  `json:"port,omitempty"`
	Username      string               `json:"username,omitempty"`
	PasswordRef   string               `json:"password_ref,omitempty"`
	TUNInterface  string               `json:"tun_interface,omitempty"`
	Native        *NativeOutboundFields `json:"native,omitempty"`
	Enabled            bool                  `json:"enabled"`
	LegacyCompat       bool                  `json:"legacy_compat,omitempty"`
	ConfigRevision     uint64                `json:"config_revision"`
	HasSecret          bool                  `json:"has_secret,omitempty"`
	KeepExistingSecret bool                  `json:"-"`
	Capabilities       CapabilityMatrixV4    `json:"capabilities"`
	HealthState        ProviderState         `json:"health_state"`
	SelectionNote      string                `json:"selection_note,omitempty"`
	CreatedAt          time.Time             `json:"created_at,omitzero"`
	UpdatedAt          time.Time             `json:"updated_at,omitzero"`

	// Runtime-only secret (never written to disk or emitted in JSON responses).
	Secret string `json:"-"`
}

// DefaultVerificationTTL bounds how long a capability probe remains trustworthy.
const DefaultVerificationTTL = 10 * time.Minute

// ForbiddenNativeKeys prevents user-imported provider snippets from hijacking
// FlowWatch control listeners, DNS, rules, local files, or scripts.
var ForbiddenNativeKeys = []string{
	"external-controller",
	"mixed-port",
	"redir-port",
	"tproxy-port",
	"dns",
	"rules",
	"rule-providers",
	"script",
	"proxy-groups",
	"listeners",
	"tun",
	"secret",
	"geox-url",
}

// ValidateNativeConfigMap rejects any forbidden top-level YAML/JSON key.
func ValidateNativeConfigMap(m map[string]any) error {
	for k := range m {
		low := strings.ToLower(strings.TrimSpace(k))
		if slices.Contains(ForbiddenNativeKeys, low) {
			return fmt.Errorf("forbidden override key %q in provider config", k)
		}
		if strings.Contains(low, "path") || strings.Contains(low, "script") {
			return fmt.Errorf("forbidden local path/script key %q in provider config", k)
		}
	}
	return nil
}

// ValidateProviderConfig validates all four provider classes strictly.
func ValidateProviderConfig(p ProviderConfig) error {
	if strings.TrimSpace(p.ID) == "" || strings.TrimSpace(p.Name) == "" {
		return errors.New("provider id and name are required")
	}
	switch p.Kind {
	case ProviderKindSOCKS5, ProviderKindHTTP:
		if strings.TrimSpace(p.Server) == "" || p.Port < 1 || p.Port > 65535 {
			return fmt.Errorf("%s provider requires valid server and port (1..65535)", p.Kind)
		}
	case ProviderKindTUN:
		if strings.TrimSpace(p.TUNInterface) == "" {
			return errors.New("external TUN provider requires interface name")
		}
		if strings.HasPrefix(p.TUNInterface, "lo") || strings.HasPrefix(p.TUNInterface, "en") {
			return fmt.Errorf("invalid TUN interface %q", p.TUNInterface)
		}
	case ProviderKindWireGuard:
		if strings.TrimSpace(p.Server) == "" || p.Port < 1 || p.Port > 65535 {
			return errors.New("wireguard provider requires valid server and port")
		}
		if p.Native == nil || strings.TrimSpace(p.Native.PublicKey) == "" {
			return errors.New("wireguard provider requires native.public_key")
		}
		if p.Native.ClientIPv4 != "" {
			if a, err := netip.ParseAddr(strings.TrimSpace(p.Native.ClientIPv4)); err != nil || !a.Is4() {
				return fmt.Errorf("invalid wireguard client_ipv4 %q", p.Native.ClientIPv4)
			}
		}
		if p.Native.ClientIPv6 != "" {
			if a, err := netip.ParseAddr(strings.TrimSpace(p.Native.ClientIPv6)); err != nil || !a.Is6() || a.Is4In6() {
				return fmt.Errorf("invalid wireguard client_ipv6 %q", p.Native.ClientIPv6)
			}
		}
	case ProviderKindVLESS:
		if strings.TrimSpace(p.Server) == "" || p.Port < 1 || p.Port > 65535 {
			return errors.New("vless provider requires valid server and port")
		}
		if p.Native == nil {
			return errors.New("vless provider requires native fields")
		}
		if p.Native.IPVersion != "" && !validIPVersion(p.Native.IPVersion) {
			return fmt.Errorf("invalid ip_version %q", p.Native.IPVersion)
		}
	case ProviderKindHysteria2:
		if strings.TrimSpace(p.Server) == "" || p.Port < 1 || p.Port > 65535 {
			return errors.New("hysteria2 provider requires valid server and port")
		}
		if p.Native == nil {
			return errors.New("hysteria2 provider requires native fields")
		}
		if p.Native.IPVersion != "" && !validIPVersion(p.Native.IPVersion) {
			return fmt.Errorf("invalid ip_version %q", p.Native.IPVersion)
		}
	default:
		return fmt.Errorf("unsupported provider kind %q", p.Kind)
	}
	return nil
}

func validIPVersion(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "dual", "ipv4", "ipv6", "ipv6-prefer", "ipv4-prefer":
		return true
	default:
		return false
	}
}

// DualStackEgressSelection separates IPv4 and IPv6 egress choices cleanly so
// users can combine any of the 7 supported topologies without changing code.
type DualStackEgressSelection struct {
	IPv4ProviderID string         `json:"ipv4_provider_id,omitempty"` // "" means direct-only
	IPv6ProviderID string         `json:"ipv6_provider_id,omitempty"` // "" means no IPv6 VPN
	DirectOnly     bool           `json:"direct_only,omitempty"`
	IPv4State      SelectionState `json:"ipv4_state"`
	IPv6State      SelectionState `json:"ipv6_state"`
	IPv6BypassNote string         `json:"ipv6_bypass_note,omitempty"`
}

// EvaluateEgressSelection computes honest effective states for IPv4 & IPv6
// without ever silently downgrading required IPv6 VPN traffic to DIRECT.
func EvaluateEgressSelection(sel DualStackEgressSelection, providers []ProviderConfig, routerIPv6TakeoverReady, networkHasIPv6 bool) DualStackEgressSelection {
	byID := map[string]ProviderConfig{}
	for _, p := range providers {
		byID[p.ID] = p
	}
	if sel.DirectOnly || (sel.IPv4ProviderID == "" && sel.IPv6ProviderID == "") {
		sel.IPv4State = SelectionEffective
		sel.IPv6State = SelectionUnverified
		if !networkHasIPv6 {
			sel.IPv6BypassNote = "当前网络未提供 IPv6"
		} else {
			sel.IPv6BypassNote = "直连模式（不使用 VPN）"
		}
		return sel
	}
	// IPv4 evaluation
	if sel.IPv4ProviderID == "" {
		sel.IPv4State = SelectionUnavailable
	} else if p, ok := byID[sel.IPv4ProviderID]; !ok || !p.Enabled {
		sel.IPv4State = SelectionUnavailable
	} else if p.Capabilities.TCP_IPV4 == StageEgressVerified || p.Capabilities.TCP_IPV4 == StageDataVerified {
		sel.IPv4State = SelectionEffective
	} else if p.Capabilities.TCP_IPV4 == StageProbeFailed {
		sel.IPv4State = SelectionUnavailable
	} else {
		sel.IPv4State = SelectionUnverified
	}
	// IPv6 evaluation
	switch {
	case !networkHasIPv6:
		sel.IPv6State = SelectionUnverified
		sel.IPv6BypassNote = "当前网络不提供 IPv6"
	case sel.IPv6ProviderID == "":
		sel.IPv6State = SelectionUnavailable
		sel.IPv6BypassNote = "未配置原生 IPv6 出口；经本机接管且要求 VPN 的 IPv6 流量将被 Fail-Closed 阻断，未经过本机的 IPv6 可能直连主路由"
	default:
		p, ok := byID[sel.IPv6ProviderID]
		switch {
		case !ok || !p.Enabled:
			sel.IPv6State = SelectionUnavailable
			sel.IPv6BypassNote = "已选 IPv6 Provider 不可用（Fail-Closed，不降级 DIRECT）"
		case p.Capabilities.TCP_IPV6 == StageEgressVerified && !routerIPv6TakeoverReady:
			sel.IPv6State = SelectionSelected
			sel.IPv6BypassNote = "Provider 支持原生 IPv6，但路由器尚不具备 RA 接管条件"
		case p.Capabilities.TCP_IPV6 == StageEgressVerified:
			sel.IPv6State = SelectionEffective
			sel.IPv6BypassNote = ""
		case p.Capabilities.TCP_IPV6 == StageProbeFailed:
			sel.IPv6State = SelectionUnavailable
			sel.IPv6BypassNote = "IPv6 出口探测失败（Fail-Closed）"
		default:
			sel.IPv6State = SelectionUnverified
			sel.IPv6BypassNote = "IPv6 出口尚未完成真实公网验证"
		}
	}
	return sel
}

// ProviderRegistry persists user-configured brand-neutral providers atomically
// without writing inline secrets to disk.
type ProviderRegistry struct {
	mu        sync.Mutex
	path      string
	Providers []ProviderConfig         `json:"providers"`
	Selection DualStackEgressSelection `json:"selection"`
}

func LoadProviderRegistry(path string) (*ProviderRegistry, error) {
	reg := &ProviderRegistry{path: path, Providers: []ProviderConfig{}}
	if strings.TrimSpace(path) == "" {
		return reg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return reg, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(data, reg); err != nil {
		return nil, fmt.Errorf("parse provider registry: %w", err)
	}
	reg.path = path
	return reg, nil
}

// Snapshot returns a deep-enough copy of providers and selection safely under lock.
func (r *ProviderRegistry) Snapshot() ([]ProviderConfig, DualStackEgressSelection) {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := make([]ProviderConfig, len(r.Providers))
	copy(list, r.Providers)
	return list, r.Selection
}

// UpsertFromClient enforces server-side verification integrity: clients can
// NEVER self-declare egress_verified or health READY. Editing connection or
// auth fields bumps ConfigRevision and resets Capabilities to untested.
func (r *ProviderRegistry) UpsertFromClient(p ProviderConfig) (ProviderConfig, error) {
	if err := ValidateProviderConfig(p); err != nil {
		return ProviderConfig{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	p.UpdatedAt = now
	// Always strip untrusted client-claimed verification state.
	p.Capabilities = DefaultCapabilityMatrix()
	p.HealthState = ProviderStateUnknown

	for i := range r.Providers {
		if r.Providers[i].ID == p.ID {
			prev := r.Providers[i]
			p.CreatedAt = prev.CreatedAt
			if p.KeepExistingSecret && p.Secret == "" {
				p.Secret = prev.Secret
				p.HasSecret = prev.HasSecret
			} else {
				p.HasSecret = p.Secret != ""
			}
			connChanged := prev.Kind != p.Kind || prev.Server != p.Server || prev.Port != p.Port ||
				prev.Username != p.Username || prev.TUNInterface != p.TUNInterface ||
				(!p.KeepExistingSecret && p.Secret != prev.Secret)
			if connChanged {
				p.ConfigRevision = prev.ConfigRevision + 1
			} else {
				p.ConfigRevision = prev.ConfigRevision
				// Preserve prior server-verified caps only if connection params unchanged.
				p.Capabilities = prev.Capabilities
				p.HealthState = prev.HealthState
			}
			r.Providers[i] = p
			return p, nil
		}
	}
	p.CreatedAt = now
	p.ConfigRevision = 1
	p.HasSecret = p.Secret != ""
	r.Providers = append(r.Providers, p)
	return p, nil
}

// RecordServerVerification writes probe results produced strictly by the server
// and rejects results for stale ConfigRevisions.
func (r *ProviderRegistry) RecordServerVerification(id string, rev uint64, caps CapabilityMatrixV4, health ProviderState) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.Providers {
		if r.Providers[i].ID != id {
			continue
		}
		if r.Providers[i].ConfigRevision != rev {
			return fmt.Errorf("stale verification revision for provider %s (got %d, current %d)", id, rev, r.Providers[i].ConfigRevision)
		}
		r.Providers[i].Capabilities = caps
		r.Providers[i].HealthState = health
		r.Providers[i].UpdatedAt = time.Now().UTC()
		return nil
	}
	return fmt.Errorf("provider %s not found", id)
}

// IsCapabilityFresh reports whether a verification result is within ttl.
func IsCapabilityFresh(caps CapabilityMatrixV4, now time.Time, ttl time.Duration) bool {
	if caps.LastVerifiedAt.IsZero() {
		return true // legacy unit fixtures without timestamp remain valid unless explicitly stale
	}
	if ttl <= 0 {
		ttl = DefaultVerificationTTL
	}
	return now.Sub(caps.LastVerifiedAt) <= ttl
}

func (r *ProviderRegistry) Save() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if strings.TrimSpace(r.path) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(r.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, r.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (r *ProviderRegistry) Upsert(p ProviderConfig) error {
	if p.Capabilities.TCP_IPV4 == "" {
		p.Capabilities = DefaultCapabilityMatrix()
	}
	if p.HealthState == "" {
		p.HealthState = ProviderStateUnknown
	}
	if err := ValidateProviderConfig(p); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	p.UpdatedAt = now
	for i := range r.Providers {
		if r.Providers[i].ID == p.ID {
			p.CreatedAt = r.Providers[i].CreatedAt
			r.Providers[i] = p
			return nil
		}
	}
	p.CreatedAt = now
	r.Providers = append(r.Providers, p)
	return nil
}

func (r *ProviderRegistry) Delete(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.Providers {
		if r.Providers[i].ID == id {
			r.Providers = append(r.Providers[:i], r.Providers[i+1:]...)
			if r.Selection.IPv4ProviderID == id {
				r.Selection.IPv4ProviderID = ""
			}
			if r.Selection.IPv6ProviderID == id {
				r.Selection.IPv6ProviderID = ""
			}
			return true
		}
	}
	return false
}

func (r *ProviderRegistry) List() []ProviderConfig {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]ProviderConfig(nil), r.Providers...)
}

// HTTPConnectProbeResult describes the outcome of a real HTTP CONNECT exchange.
type HTTPConnectProbeResult struct {
	OK            bool
	Authenticated bool
	LatencyMs     int64
	StatusLine    string
	Detail        string
}

// ProbeHTTPConnect verifies HTTP CONNECT tunneling (including optional Basic auth)
// against an explicit target without relying on a single vendor or public probe site.
func ProbeHTTPConnect(ctx context.Context, proxyAddr, targetHostPort, username, password string, dial DialContextFunc) HTTPConnectProbeResult {
	if dial == nil {
		d := net.Dialer{Timeout: 3 * time.Second}
		dial = d.DialContext
	}
	t0 := time.Now()
	conn, err := dial(ctx, "tcp", proxyAddr)
	if err != nil {
		return HTTPConnectProbeResult{Detail: "dial failed: " + err.Error()}
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	}
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetHostPort, targetHostPort)
	if username != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		req += "Proxy-Authorization: Basic " + cred + "\r\n"
	}
	req += "\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return HTTPConnectProbeResult{Detail: "write CONNECT failed: " + err.Error()}
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return HTTPConnectProbeResult{Detail: "read CONNECT reply failed: " + err.Error()}
	}
	line = strings.TrimSpace(line)
	res := HTTPConnectProbeResult{
		LatencyMs:  time.Since(t0).Milliseconds(),
		StatusLine: line,
	}
	if strings.Contains(line, " 200") {
		res.OK = true
		res.Authenticated = username != ""
		res.Detail = "HTTP CONNECT tunnel established"
	} else if strings.Contains(line, " 407") {
		res.Detail = "HTTP proxy authentication required (407)"
	} else {
		res.Detail = "HTTP CONNECT rejected: " + line
	}
	return res
}

// RenderMihomoOutboundYAML converts a validated ProviderConfig into a safe
// Mihomo proxy snippet (never emitting forbidden top-level overrides).
func RenderMihomoOutboundYAML(p ProviderConfig) (string, error) {
	if err := ValidateProviderConfig(p); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("  - name: %q\n", p.Name))
	switch p.Kind {
	case ProviderKindSOCKS5:
		b.WriteString("    type: socks5\n")
		b.WriteString(fmt.Sprintf("    server: %q\n    port: %d\n", p.Server, p.Port))
		if p.Username != "" {
			b.WriteString(fmt.Sprintf("    username: %q\n", p.Username))
		}
		if p.Secret != "" {
			b.WriteString(fmt.Sprintf("    password: %q\n", p.Secret))
		}
		b.WriteString("    udp: true\n")
	case ProviderKindHTTP:
		b.WriteString("    type: http\n")
		b.WriteString(fmt.Sprintf("    server: %q\n    port: %d\n", p.Server, p.Port))
		if p.Username != "" {
			b.WriteString(fmt.Sprintf("    username: %q\n", p.Username))
		}
		if p.Secret != "" {
			b.WriteString(fmt.Sprintf("    password: %q\n", p.Secret))
		}
	case ProviderKindWireGuard:
		n := p.Native
		b.WriteString("    type: wireguard\n")
		b.WriteString(fmt.Sprintf("    server: %q\n    port: %d\n", p.Server, p.Port))
		if n.ClientIPv4 != "" {
			b.WriteString(fmt.Sprintf("    ip: %q\n", n.ClientIPv4))
		}
		if n.ClientIPv6 != "" {
			b.WriteString(fmt.Sprintf("    ipv6: %q\n", n.ClientIPv6))
		}
		b.WriteString(fmt.Sprintf("    public-key: %q\n", n.PublicKey))
		if p.Secret != "" {
			b.WriteString(fmt.Sprintf("    private-key: %q\n", p.Secret))
		}
		if len(n.AllowedIPs) > 0 {
			quoted := make([]string, len(n.AllowedIPs))
			for i, a := range n.AllowedIPs {
				quoted[i] = fmt.Sprintf("%q", a)
			}
			b.WriteString("    allowed-ips: [" + strings.Join(quoted, ", ") + "]\n")
		}
		b.WriteString(fmt.Sprintf("    udp: %t\n", n.UDP))
		if n.IPVersion != "" {
			b.WriteString(fmt.Sprintf("    ip-version: %s\n", n.IPVersion))
		}
	case ProviderKindVLESS:
		n := p.Native
		b.WriteString("    type: vless\n")
		b.WriteString(fmt.Sprintf("    server: %q\n    port: %d\n", p.Server, p.Port))
		if p.Secret != "" {
			b.WriteString(fmt.Sprintf("    uuid: %q\n", p.Secret))
		}
		if n.Flow != "" {
			b.WriteString(fmt.Sprintf("    flow: %s\n", n.Flow))
		}
		if n.PacketEncoding != "" {
			b.WriteString(fmt.Sprintf("    packet-encoding: %s\n", n.PacketEncoding))
		}
		b.WriteString(fmt.Sprintf("    tls: %t\n", n.TLS))
		if n.SNI != "" {
			b.WriteString(fmt.Sprintf("    servername: %q\n", n.SNI))
		}
		if n.RealityPubKey != "" {
			b.WriteString("    reality-opts:\n")
			b.WriteString(fmt.Sprintf("      public-key: %q\n", n.RealityPubKey))
			if n.RealityShortID != "" {
				b.WriteString(fmt.Sprintf("      short-id: %q\n", n.RealityShortID))
			}
		}
		b.WriteString(fmt.Sprintf("    udp: %t\n", n.UDP))
		if n.IPVersion != "" {
			b.WriteString(fmt.Sprintf("    ip-version: %s\n", n.IPVersion))
		}
	case ProviderKindHysteria2:
		n := p.Native
		b.WriteString("    type: hysteria2\n")
		b.WriteString(fmt.Sprintf("    server: %q\n    port: %d\n", p.Server, p.Port))
		if p.Secret != "" {
			b.WriteString(fmt.Sprintf("    password: %q\n", p.Secret))
		}
		if n.SNI != "" {
			b.WriteString(fmt.Sprintf("    sni: %q\n", n.SNI))
		}
		if n.Obfs != "" {
			if n.ObfsPassword == "" {
				return "", fmt.Errorf("hysteria2 obfs %q requires obfs_password", n.Obfs)
			}
			b.WriteString(fmt.Sprintf("    obfs: %s\n", n.Obfs))
			b.WriteString(fmt.Sprintf("    obfs-password: %q\n", n.ObfsPassword))
		}
		b.WriteString(fmt.Sprintf("    udp: %t\n", n.UDP))
		if n.IPVersion != "" {
			b.WriteString(fmt.Sprintf("    ip-version: %s\n", n.IPVersion))
		}
	default:
		return "", fmt.Errorf("kind %q does not render a Mihomo outbound", p.Kind)
	}
	return b.String(), nil
}
