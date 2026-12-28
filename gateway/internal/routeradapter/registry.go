package routeradapter

import (
	"context"
	"fmt"
	"strings"
)

// CapabilityStatus distinguishes supported, unsupported, and unknown explicitly.
type CapabilityStatus string

const (
	CapSupported   CapabilityStatus = "supported"
	CapUnsupported CapabilityStatus = "unsupported"
	CapUnknown     CapabilityStatus = "unknown"
)

// CapabilityDetail tracks read / write / verify / restore separately so read
// access is never misrepresented as full automated deployment capability.
type CapabilityDetail struct {
	Status     CapabilityStatus `json:"status"`
	Readable   bool             `json:"readable"`
	Writable   bool             `json:"writable"`
	Verifiable bool             `json:"verifiable"`
	Restorable bool             `json:"restorable"`
	Note       string           `json:"note,omitempty"`
}

// RouterCapabilities covers all 21 required capability items honestly.
type RouterCapabilities struct {
	Vendor             string           `json:"vendor"`
	Model              string           `json:"model"`
	Firmware           string           `json:"firmware,omitempty"`
	LANAddress         CapabilityDetail `json:"lan_address"`
	NetworkPrefix      CapabilityDetail `json:"network_prefix"`
	DHCPv4State        CapabilityDetail `json:"dhcpv4_state"`
	DHCPv4Pool         CapabilityDetail `json:"dhcpv4_pool"`
	DHCPOption3        CapabilityDetail `json:"dhcp_option_3"`
	DHCPOption6        CapabilityDetail `json:"dhcp_option_6"`
	AddressReservation CapabilityDetail `json:"address_reservation"`
	DHCPv6State        CapabilityDetail `json:"dhcpv6_state"`
	IPv6RAState        CapabilityDetail `json:"ipv6_ra_state"`
	RALifetime         CapabilityDetail `json:"ra_lifetime"`
	IPv6PrefixAdv      CapabilityDetail `json:"ipv6_prefix_adv"`
	RDNSS              CapabilityDetail `json:"rdnss"`
	DHCPv6DNS          CapabilityDetail `json:"dhcpv6_dns"`
	LANIPv6Independent CapabilityDetail `json:"lan_ipv6_independent"`
	WANIPv6Preserved   CapabilityDetail `json:"wan_ipv6_preserved"`
	StaticRoutes       CapabilityDetail `json:"static_routes"`
	ClientList         CapabilityDetail `json:"client_list"`
	MeshDetection      CapabilityDetail `json:"mesh_detection"`
	ConfigSnapshot     CapabilityDetail `json:"config_snapshot"`
	OriginalRestore    CapabilityDetail `json:"original_restore"`
	ReadbackVerify     CapabilityDetail `json:"readback_verify"`
}

// DeploymentMode represents the 4-tier router compatibility classification.
type DeploymentMode string

const (
	ModeFullAuto          DeploymentMode = "full_auto"          // Mode A
	ModePartialAuto       DeploymentMode = "partial_auto"       // Mode B
	ModeGuidedManual      DeploymentMode = "guided_manual"      // Mode C
	ModeAlreadyConfigured DeploymentMode = "already_configured" // Mode D
)

// GuidedConfiguration provides copyable, dynamically discovered values for
// routers without full automation APIs (zero hardcoded IPs).
type GuidedConfiguration struct {
	RouterURL       string `json:"router_url,omitempty"`
	GatewayIP       string `json:"gateway_ip,omitempty"`
	DNSServer       string `json:"dns_server,omitempty"`
	SuggestedPool   string `json:"suggested_pool,omitempty"`
	LANPrefix       string `json:"lan_prefix,omitempty"`
	IPv6Instruction string `json:"ipv6_instruction,omitempty"`
	Steps           []string `json:"steps,omitempty"`
}

// RouterCompatibilityReport summarizes the detected router, honest mode,
// restore guarantee, and guided steps.
type RouterCompatibilityReport struct {
	AdapterID          string              `json:"adapter_id"`
	DeploymentMode     DeploymentMode      `json:"deployment_mode"`
	ModeLabel          string              `json:"mode_label"`
	RouterIP           string              `json:"router_ip,omitempty"`
	Vendor             string              `json:"vendor"`
	Model              string              `json:"model"`
	Firmware           string              `json:"firmware,omitempty"`
	RequiresAuth       bool                `json:"requires_auth"`
	SupportsAutoApply  bool                `json:"supports_auto_apply"`
	SupportsAutoRevert bool                `json:"supports_auto_revert"`
	Capabilities       RouterCapabilities  `json:"capabilities"`
	Guide              *GuidedConfiguration `json:"guide,omitempty"`
	MissingItems       []string            `json:"missing_items,omitempty"`
	Note               string              `json:"note,omitempty"`
}

// RouterRestorePlan describes how to restore or warn when manual revert is required.
type RouterRestorePlan struct {
	Automated bool     `json:"automated"`
	Steps     []string `json:"steps"`
}

// DetailedCapabilityReporter is implemented by adapters reporting full 21-item capability matrices.
type DetailedCapabilityReporter interface {
	AdapterID() string
	DetailedCapabilities() RouterCapabilities
}

// GenericRouterAdapter serves any router brand/model without vendor-specific APIs.
type GenericRouterAdapter struct {
	RouterIP string
	Model    string
	Vendor   string
}

func (a GenericRouterAdapter) AdapterID() string { return "generic_manual" }

func (a GenericRouterAdapter) Capabilities() Capabilities {
	return Capabilities{
		Vendor:                  firstStr(a.Vendor, "generic"),
		Model:                   firstStr(a.Model, "Generic Router"),
		SupportsDHCPv4API:       false,
		SupportsIPv6RADisable:   false,
		SupportsIPv6CustomGW:    false,
		SupportsIPv6PD:          false,
		ManualRAManagerRequired: true,
		Notes:                   "No vendor-specific management API configured; use the one-time guided router setup.",
	}
}

func (a GenericRouterAdapter) DetailedCapabilities() RouterCapabilities {
	unk := CapabilityDetail{Status: CapUnknown}
	unsup := CapabilityDetail{Status: CapUnsupported}
	return RouterCapabilities{
		Vendor:             firstStr(a.Vendor, "generic"),
		Model:              firstStr(a.Model, "Generic Router"),
		LANAddress:         CapabilityDetail{Status: CapSupported, Readable: true, Note: "Observed via macOS default route"},
		NetworkPrefix:      CapabilityDetail{Status: CapSupported, Readable: true, Note: "Observed via macOS subnet mask"},
		DHCPv4State:        unk,
		DHCPv4Pool:         unsup,
		DHCPOption3:        unsup,
		DHCPOption6:        unsup,
		AddressReservation: unsup,
		DHCPv6State:        unk,
		IPv6RAState:        CapabilityDetail{Status: CapSupported, Readable: true, Note: "Observed via macOS ndp -r"},
		RALifetime:         unsup,
		IPv6PrefixAdv:      CapabilityDetail{Status: CapSupported, Readable: true, Note: "Observed via macOS ndp -p"},
		RDNSS:              unk,
		DHCPv6DNS:          unk,
		LANIPv6Independent: unsup,
		WANIPv6Preserved:   unk,
		StaticRoutes:       unsup,
		ClientList:         unsup,
		MeshDetection:      unsup,
		ConfigSnapshot:     unsup,
		OriginalRestore:    unsup,
		ReadbackVerify:     unsup,
	}
}

func (a GenericRouterAdapter) Probe(context.Context, string) error              { return nil }
func (a GenericRouterAdapter) Login(context.Context, string) error              { return ErrUnsupportedCapability }
func (a GenericRouterAdapter) ReadSnapshot(context.Context) (Snapshot, error)   { return Snapshot{Router: a.RouterIP, Model: a.Model}, ErrUnsupportedCapability }
func (a GenericRouterAdapter) ApplyGateway(context.Context, ApplyPlan) error    { return ErrUnsupportedCapability }
func (a GenericRouterAdapter) RestoreSnapshot(context.Context, Snapshot) error  { return ErrUnsupportedCapability }

// DetailedCapabilities on TPLinkXDR6010Adapter honestly scopes support to
// verified firmware 1.0.4 IPv4 DHCPv4 automation (no IPv6 RA disable API).
func (a *TPLinkXDR6010Adapter) AdapterID() string { return "tplink_xdr6010_1_0_4" }

func (a *TPLinkXDR6010Adapter) Capabilities() Capabilities {
	return CapabilitiesForTPLinkXDR6010()
}

func (a *TPLinkXDR6010Adapter) DetailedCapabilities() RouterCapabilities {
	rwvr := CapabilityDetail{Status: CapSupported, Readable: true, Writable: true, Verifiable: true, Restorable: true}
	ro := CapabilityDetail{Status: CapSupported, Readable: true}
	unsup := CapabilityDetail{Status: CapUnsupported}
	return RouterCapabilities{
		Vendor:             "TP-LINK",
		Model:              "TL-XDR6010 易展版",
		Firmware:           "1.0.4",
		LANAddress:         ro,
		NetworkPrefix:      ro,
		DHCPv4State:        ro,
		DHCPv4Pool:         rwvr,
		DHCPOption3:        rwvr,
		DHCPOption6:        rwvr,
		AddressReservation: CapabilityDetail{Status: CapUnsupported, Note: "Pool shrinking used instead"},
		DHCPv6State:        CapabilityDetail{Status: CapUnknown, Note: "No verified automated API"},
		IPv6RAState:        CapabilityDetail{Status: CapSupported, Readable: true, Note: "Observed via macOS ndp -r; not writable via API"},
		RALifetime:         unsup,
		IPv6PrefixAdv:      ro,
		RDNSS:              unsup,
		DHCPv6DNS:          unsup,
		LANIPv6Independent: unsup,
		WANIPv6Preserved:   CapabilityDetail{Status: CapUnknown, Note: "Verify manually in router UI"},
		StaticRoutes:       unsup,
		ClientList:         ro,
		MeshDetection:      ro,
		ConfigSnapshot:     CapabilityDetail{Status: CapSupported, Readable: true, Restorable: true},
		OriginalRestore:    rwvr,
		ReadbackVerify:     CapabilityDetail{Status: CapSupported, Readable: true, Verifiable: true},
	}
}

// AdapterRegistration associates an adapter ID with a factory.
type AdapterRegistration struct {
	ID      string
	Factory func() Adapter
}

// Registry manages vendor-specific compatible adapters plus the generic fallback.
type Registry struct {
	entries []AdapterRegistration
}

// NewDefaultRegistry returns the standard registry preserving TPLinkXDR6010
// compatibility while always providing GenericRouterAdapter fallback.
func NewDefaultRegistry(tpLinkFactory func() Adapter) *Registry {
	if tpLinkFactory == nil {
		tpLinkFactory = func() Adapter { return &TPLinkXDR6010Adapter{} }
	}
	return &Registry{
		entries: []AdapterRegistration{
			{ID: "tplink_xdr6010_1_0_4", Factory: tpLinkFactory},
			{ID: "generic_manual", Factory: func() Adapter { return GenericRouterAdapter{} }},
		},
	}
}

// Detect probes registered adapters in order and falls back cleanly to GenericRouterAdapter.
func (r *Registry) Detect(ctx context.Context, routerIP string) (Adapter, string) {
	for _, e := range r.entries {
		if e.ID == "generic_manual" {
			continue
		}
		a := e.Factory()
		if a.Probe(ctx, routerIP) == nil {
			return a, e.ID
		}
	}
	return GenericRouterAdapter{RouterIP: routerIP}, "generic_manual"
}

// DynamicAdapter defers vendor selection until Probe(ctx, ip) is called so
// deployment managers do not hardcode any router brand at construction time.
type DynamicAdapter struct {
	registry  *Registry
	active    Adapter
	activeID  string
}

func NewDynamicAdapter(reg *Registry) *DynamicAdapter {
	if reg == nil {
		reg = NewDefaultRegistry(nil)
	}
	return &DynamicAdapter{registry: reg}
}

func (d *DynamicAdapter) current() Adapter {
	if d.active != nil {
		return d.active
	}
	return GenericRouterAdapter{}
}

func (d *DynamicAdapter) AdapterID() string {
	if d.activeID != "" {
		return d.activeID
	}
	return "generic_manual"
}

func (d *DynamicAdapter) DetailedCapabilities() RouterCapabilities {
	if dr, ok := d.current().(DetailedCapabilityReporter); ok {
		return dr.DetailedCapabilities()
	}
	return GenericRouterAdapter{}.DetailedCapabilities()
}

func (d *DynamicAdapter) Probe(ctx context.Context, ip string) error {
	a, id := d.registry.Detect(ctx, ip)
	d.active, d.activeID = a, id
	if id == "generic_manual" {
		return nil
	}
	return nil
}

func (d *DynamicAdapter) Login(ctx context.Context, pw string) error {
	return d.current().Login(ctx, pw)
}

func (d *DynamicAdapter) ReadSnapshot(ctx context.Context) (Snapshot, error) {
	return d.current().ReadSnapshot(ctx)
}

func (d *DynamicAdapter) ApplyGateway(ctx context.Context, plan ApplyPlan) error {
	return d.current().ApplyGateway(ctx, plan)
}

func (d *DynamicAdapter) RestoreSnapshot(ctx context.Context, snap Snapshot) error {
	return d.current().RestoreSnapshot(ctx, snap)
}

func (d *DynamicAdapter) ClearSession() {
	if s, ok := d.active.(interface{ ClearSession() }); ok {
		s.ClearSession()
	}
	d.active, d.activeID = nil, ""
}

// CompatibilityInput provides live observations for Mode A/B/C/D evaluation.
type CompatibilityInput struct {
	AdapterID          string
	RouterIP           string
	LANIP              string
	LANPrefix          string
	DNSServer          string
	AlreadyConfigured  bool
	RequiresIPv6Manual bool
	Capabilities       RouterCapabilities
	SuggestedPool      string
}

// EvaluateRouterCompatibility classifies the router into one of the four modes.
func EvaluateRouterCompatibility(in CompatibilityInput) RouterCompatibilityReport {
	rep := RouterCompatibilityReport{
		AdapterID:    firstStr(in.AdapterID, "generic_manual"),
		RouterIP:     strings.TrimSpace(in.RouterIP),
		Vendor:       firstStr(in.Capabilities.Vendor, "generic"),
		Model:        firstStr(in.Capabilities.Model, "Generic Router"),
		Firmware:     in.Capabilities.Firmware,
		Capabilities: in.Capabilities,
	}

	autoDHCP := in.Capabilities.DHCPOption3.Writable && in.Capabilities.OriginalRestore.Restorable && in.Capabilities.ReadbackVerify.Verifiable
	autoIPv6 := in.Capabilities.LANIPv6Independent.Writable && in.Capabilities.LANIPv6Independent.Restorable

	switch {
	case in.AlreadyConfigured:
		rep.DeploymentMode = ModeAlreadyConfigured
		rep.ModeLabel = "已配置网络"
		rep.SupportsAutoApply = autoDHCP
		rep.SupportsAutoRevert = autoDHCP
		rep.Note = "当前网络已满足网关运行条件，无需重复修改路由器 DHCP。"
	case autoDHCP && autoIPv6:
		rep.DeploymentMode = ModeFullAuto
		rep.ModeLabel = "全自动部署"
		rep.RequiresAuth = true
		rep.SupportsAutoApply = true
		rep.SupportsAutoRevert = true
		rep.Note = "路由器支持 IPv4 DHCP 与 IPv6 独立控制、快照回读及自动恢复。"
	case autoDHCP:
		rep.DeploymentMode = ModePartialAuto
		rep.ModeLabel = "部分自动部署"
		rep.RequiresAuth = true
		rep.SupportsAutoApply = true
		rep.SupportsAutoRevert = true
		rep.MissingItems = append(rep.MissingItems, "LAN IPv6 RA / DHCPv6 独立控制不支持自动化")
		rep.Note = "支持 IPv4 DHCP 自动部署与恢复；如需启用 IPv6 接管，请按向导完成一次性路由器 IPv6 设置。"
		rep.Guide = buildGuidedConfig(in)
	default:
		rep.DeploymentMode = ModeGuidedManual
		rep.ModeLabel = "通用配置向导"
		rep.SupportsAutoApply = false
		rep.SupportsAutoRevert = false
		rep.MissingItems = append(rep.MissingItems, "路由器未提供已适配的自动化管理接口")
		rep.Note = "可使用一次性路由器配置向导完成部署（手动配置不支持全自动恢复）。"
		rep.Guide = buildGuidedConfig(in)
	}
	return rep
}

func buildGuidedConfig(in CompatibilityInput) *GuidedConfiguration {
	routerURL := ""
	if strings.TrimSpace(in.RouterIP) != "" {
		routerURL = "http://" + strings.TrimSpace(in.RouterIP)
	}
	steps := []string{
		fmt.Sprintf("打开路由器管理页面（%s）并进入 DHCP / 局域网设置。", firstStr(routerURL, "路由器管理地址")),
		fmt.Sprintf("将 DHCP 默认网关（Option 3）设为本机地址：%s。", firstStr(in.LANIP, "请先选择网卡")),
	}
	if strings.TrimSpace(in.DNSServer) != "" {
		steps = append(steps, fmt.Sprintf("将 DHCP DNS（Option 6）设为：%s（或保持自动并确保流量经本机转发）。", in.DNSServer))
	}
	if strings.TrimSpace(in.SuggestedPool) != "" {
		steps = append(steps, fmt.Sprintf("为避免地址冲突，建议将本机地址排除出 DHCP 地址池（例如 %s）。", in.SuggestedPool))
	}
	steps = append(steps, "保存设置后点击「重新检测」验证是否已生效，无需逐台配置客户端。")
	return &GuidedConfiguration{
		RouterURL:       routerURL,
		GatewayIP:       in.LANIP,
		DNSServer:       in.DNSServer,
		SuggestedPool:   in.SuggestedPool,
		LANPrefix:       in.LANPrefix,
		IPv6Instruction: "如需开启 IPv6 零绕行接管，请在路由器 IPv6 设置中关闭 LAN RA/DHCPv6（或关闭总 IPv6 开关）后重新检测。",
		Steps:           steps,
	}
}

func firstStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
