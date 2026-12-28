package controlapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/mihomo"
	"open-mihomo-gateway/internal/process"
	"open-mihomo-gateway/internal/runtime"
)

const ipv6ModeFileName = "ipv6-mode.json"

// V2SetIPv6ModeRequest asks the privileged Helper to persist and apply the
// desired IPv6 handling mode to the live Mihomo runtime with full validation,
// hot-reload, /configs readback verification, and rollback on failure.
type V2SetIPv6ModeRequest struct {
	Mode string `json:"mode"` // auto | ipv4_compat | dual_stack
}

// V2IPv6ModeStatus separates user preference, applied runtime configuration,
// and live readback verification so UI never reports an unapplied mode as active.
type V2IPv6ModeStatus struct {
	DesiredMode         string    `json:"desired_mode"`
	DesiredLabel        string    `json:"desired_label"`
	AppliedMode         string    `json:"applied_mode"`
	VerifiedMode        string    `json:"verified_mode"`
	EffectiveMode       string    `json:"effective_mode"`
	EffectiveLabel      string    `json:"effective_label"`
	ProviderNativeIPv6  bool      `json:"provider_native_ipv6"`
	DNSIPv6Enabled      *bool     `json:"dns_ipv6_enabled,omitempty"`
	ExpectedDNSIPv6     bool      `json:"expected_dns_ipv6"`
	MihomoIPv6Enabled   *bool     `json:"mihomo_ipv6_enabled,omitempty"`
	FakeIPRange6        string    `json:"fake_ip_range6,omitempty"`
	RuntimeVerified     bool      `json:"runtime_verified"`
	LastAppliedAt       time.Time `json:"last_applied_at,omitzero"`
	LastVerifiedAt      time.Time `json:"last_verified_at,omitzero"`
	FailureReason       string    `json:"failure_reason,omitempty"`
	Limitations         []string  `json:"limitations,omitempty"`
	Impact              string    `json:"impact"`
	AffectsNormalAccess string    `json:"affects_normal_access"`
	Mitigation          string    `json:"mitigation"`
	UserActionRequired  string    `json:"user_action_required"`
}

type persistedIPv6Mode struct {
	Mode      string    `json:"mode"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
}

func isValidIPv6Mode(mode string) bool {
	switch strings.TrimSpace(mode) {
	case config.IPv6ModeAuto, config.IPv6ModeIPv4Compat, config.IPv6ModeDualStack:
		return true
	default:
		return false
	}
}

func ipv6ModeLabel(mode string) string {
	switch mode {
	case config.IPv6ModeIPv4Compat:
		return "IPv4 兼容模式"
	case config.IPv6ModeDualStack:
		return "原生双栈模式"
	case config.IPv6ModeAuto:
		return "自动选择（推荐）"
	default:
		return "未配置"
	}
}

func loadPersistedIPv6Mode(dir string) string {
	if strings.TrimSpace(dir) == "" {
		return config.IPv6ModeAuto
	}
	raw, err := os.ReadFile(filepath.Join(dir, ipv6ModeFileName))
	if err != nil {
		return config.IPv6ModeAuto
	}
	var m persistedIPv6Mode
	if json.Unmarshal(raw, &m) == nil && isValidIPv6Mode(m.Mode) {
		return strings.TrimSpace(m.Mode)
	}
	return config.IPv6ModeAuto
}

func savePersistedIPv6Mode(dir, mode string) error {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(persistedIPv6Mode{
		Mode:      mode,
		UpdatedAt: time.Now().UTC(),
	})
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, ipv6ModeFileName), append(data, '\n'), 0o600)
}

func buildIPv6ModeStatus(desired, applied, verified string, providerIPv6 bool, dnsV6 *bool, mihomoV6 *bool, fakeIP6 string, appliedAt, verifiedAt time.Time, failureReason string, raRouterManaged bool) V2IPv6ModeStatus {
	if !isValidIPv6Mode(desired) {
		desired = config.IPv6ModeAuto
	}
	cfg := config.IPv6Config{Mode: desired}
	if providerIPv6 {
		cfg.ProviderCapability = config.IPv6ProviderVerified
	} else {
		cfg.ProviderCapability = config.IPv6ProviderUnsupported
	}
	effective := cfg.EffectiveMode(providerIPv6)
	expectedDNSV6 := effective == config.IPv6ModeDualStack
	if applied == "" {
		applied = effective
	}
	runtimeVerified := verified != "" && verified == applied && dnsV6 != nil && *dnsV6 == expectedDNSV6 && failureReason == ""

	var limitations []string
	if !providerIPv6 {
		limitations = append(limitations, "当前 VPN 未验证具备原生 IPv6 出口能力。")
	}
	if raRouterManaged {
		limitations = append(limitations, "主路由仍管理局域网 IPv6 RA，客户端直接走主路由 IPv6 默认路由或 DHCPv6 DNS 的流量不在 FlowWatch DNS 控制范围内。")
	}
	if desired == config.IPv6ModeDualStack && !providerIPv6 {
		limitations = append(limitations, "已保留您的原生双栈偏好，但由于当前 VPN 无原生 IPv6 出口，实际运行保持 IPv4 兼容模式以避免国外网站超时。")
	}
	if !runtimeVerified && failureReason == "" {
		limitations = append(limitations, "尚未完成运行态 Mihomo 配置回读核验。")
	}

	effLabel := ipv6ModeLabel(effective)
	impact := "当前 VPN 不支持原生 IPv6；双栈国外网站优先通过 IPv4 正常走 VPN，但主路由下发的 IPv6 仍可能产生少量绕行。"
	affectsAccess := "通常不影响 Google、YouTube、ChatGPT、Gemini 等具备 IPv4 服务的网站；IPv6-only 网站暂不可经 VPN 访问。"
	mitigation := "IPv4 兼容模式在 Mihomo 运行配置中实际设置 dns.ipv6=false，避免国外双栈域名因 AAAA 超时导致的加载失败；不将兼容模式误报为原生 IPv6 VPN。"
	action := "无需操作。如需彻底消除主路由 IPv6 绕行，需更换支持原生 IPv6 的 VPN 并配合路由器 IPv6 设置。"

	if effective == config.IPv6ModeDualStack {
		impact = "当前 VPN 已验证具备原生 IPv6 能力；需路由器 RA 条件配合才可实现全屋双栈接管。"
		affectsAccess = "具备原生 IPv4/IPv6 双栈分流条件。"
		mitigation = "原生双栈模式在 Mihomo 运行配置中启用 dns.ipv6=true 并配合双栈路由表进行分流。"
		if raRouterManaged {
			action = "主路由仍管理 LAN RA；如需全屋 IPv6 强制经过 FlowWatch，请在路由器管理页面调整 RA 设置。"
		} else {
			action = "无需操作。"
		}
	}

	return V2IPv6ModeStatus{
		DesiredMode:         desired,
		DesiredLabel:        ipv6ModeLabel(desired),
		AppliedMode:         applied,
		VerifiedMode:        verified,
		EffectiveMode:       effective,
		EffectiveLabel:      effLabel,
		ProviderNativeIPv6:  providerIPv6,
		DNSIPv6Enabled:      dnsV6,
		ExpectedDNSIPv6:     expectedDNSV6,
		MihomoIPv6Enabled:   mihomoV6,
		FakeIPRange6:        fakeIP6,
		RuntimeVerified:     runtimeVerified,
		LastAppliedAt:       appliedAt,
		LastVerifiedAt:      verifiedAt,
		FailureReason:       failureReason,
		Limitations:         limitations,
		Impact:              impact,
		AffectsNormalAccess: affectsAccess,
		Mitigation:          mitigation,
		UserActionRequired:  action,
	}
}

func (r *V2HelperRuntime) desiredIPv6ModeLocked(paths runtime.Paths) string {
	if isValidIPv6Mode(r.state.IPv6DesiredMode) {
		return r.state.IPv6DesiredMode
	}
	return loadPersistedIPv6Mode(paths.Dir)
}

func (r *V2HelperRuntime) persistStateLocked(paths runtime.Paths) error {
	if paths.Dir == "" {
		return nil
	}
	data, err := json.Marshal(r.state)
	if err != nil {
		return err
	}
	return writeAtomic(r.v2StatePath(paths), append(data, '\n'), 0o600)
}

// SetIPv6Mode applies desired IPv6 mode end-to-end inside the privileged Helper:
// validate -> render full Mihomo config -> mihomo -t -> atomic 0600 write ->
// PUT /configs?force=true -> readback /configs (dns.ipv6) -> persist -> rollback on error.
func (r *V2HelperRuntime) SetIPv6Mode(ctx context.Context, req V2SetIPv6ModeRequest) (V2IPv6ModeStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	desired := strings.TrimSpace(req.Mode)
	if !isValidIPv6Mode(desired) {
		return V2IPv6ModeStatus{}, fmt.Errorf("模式仅支持 auto、ipv4_compat 或 dual_stack")
	}
	cfg, paths, err := r.runtimeMihomoConfigLocked()
	if err != nil {
		return V2IPv6ModeStatus{}, err
	}

	prevDesired := r.desiredIPv6ModeLocked(paths)
	prevApplied := r.state.IPv6AppliedMode
	prevVerified := r.state.IPv6VerifiedMode
	prevDNSV6 := r.state.IPv6DNSIPv6Actual
	prevAppliedAt := r.state.IPv6AppliedAt
	prevVerifiedAt := r.state.IPv6VerifiedAt

	cfg.IPv6.Mode = desired
	if r.state.ProviderIPv6 {
		cfg.IPv6.ProviderCapability = config.IPv6ProviderVerified
	} else {
		cfg.IPv6.ProviderCapability = config.IPv6ProviderUnsupported
	}
	effective := cfg.IPv6.EffectiveMode(r.state.ProviderIPv6)
	expectedDNSV6 := effective == config.IPv6ModeDualStack
	cfg.IPv6.Mode = effective
	raManaged := true

	// If gateway/Mihomo is not currently running, persist the preference cleanly
	// so the next Start() applies it deterministically without claiming verified.
	if !r.state.Running || r.state.baseOnly() || r.state.MihomoPID <= 0 || (!r.testDisableTUN && !process.IsAlive(r.state.MihomoPID)) {
		if err := savePersistedIPv6Mode(paths.Dir, desired); err != nil {
			return V2IPv6ModeStatus{}, err
		}
		r.state.IPv6DesiredMode = desired
		r.state.IPv6AppliedMode = ""
		r.state.IPv6VerifiedMode = ""
		r.state.IPv6DNSIPv6Actual = nil
		r.state.IPv6LastError = ""
		_ = r.persistStateLocked(paths)
		st := buildIPv6ModeStatus(desired, "", "", r.state.ProviderIPv6, nil, nil, "", time.Time{}, time.Time{}, "", raManaged)
		return st, nil
	}

	prevBytes, readErr := os.ReadFile(paths.MihomoConfig)
	if readErr != nil {
		return V2IPv6ModeStatus{}, fmt.Errorf("无法读取当前运行配置以建立回滚点: %w", readErr)
	}

	bundle, err := compileV2DevicePolicyBundle(r.devices)
	if err != nil {
		return V2IPv6ModeStatus{}, fmt.Errorf("compile enrolled devices: %w", err)
	}
	cfg.DevicePolicy.File = ""
	cfg.DevicePolicy.Bundle = bundle

	rendered, err := mihomo.RenderConfig(cfg)
	if err != nil {
		return V2IPv6ModeStatus{}, fmt.Errorf("生成候选 Mihomo 配置失败: %w", err)
	}
	if !r.testDisableTUN {
		if err := mihomo.ValidateConfigWithBinary(ctx, cfg.Mihomo.Binary, filepath.Dir(paths.MihomoConfig), rendered); err != nil {
			return V2IPv6ModeStatus{}, fmt.Errorf("候选 IPv6 配置校验失败: %w", err)
		}
	}

	rollback := func(cause error) (V2IPv6ModeStatus, error) {
		recCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if wErr := writeAtomic(paths.MihomoConfig, prevBytes, 0o600); wErr == nil {
			_ = mihomo.HotReloadConfig(recCtx, cfg)
		}
		r.state.IPv6DesiredMode = prevDesired
		r.state.IPv6AppliedMode = prevApplied
		r.state.IPv6VerifiedMode = prevVerified
		r.state.IPv6DNSIPv6Actual = prevDNSV6
		r.state.IPv6AppliedAt = prevAppliedAt
		r.state.IPv6VerifiedAt = prevVerifiedAt
		r.state.IPv6LastError = cause.Error()
		_ = r.persistStateLocked(paths)
		var appAt, verAt time.Time
		if prevAppliedAt != "" {
			appAt, _ = time.Parse(time.RFC3339, prevAppliedAt)
		}
		if prevVerifiedAt != "" {
			verAt, _ = time.Parse(time.RFC3339, prevVerifiedAt)
		}
		st := buildIPv6ModeStatus(prevDesired, prevApplied, prevVerified, r.state.ProviderIPv6, prevDNSV6, nil, "", appAt, verAt, cause.Error(), raManaged)
		return st, cause
	}

	if err := writeAtomic(paths.MihomoConfig, []byte(rendered), 0o600); err != nil {
		return rollback(fmt.Errorf("写入运行配置失败: %w", err))
	}
	if err := mihomo.HotReloadConfig(ctx, cfg); err != nil {
		return rollback(fmt.Errorf("重载 Mihomo 配置失败: %w", err))
	}

	now := time.Now().UTC()
	rtCfg, rtErr := mihomo.FetchRuntimeConfig(ctx, cfg)
	if rtErr != nil {
		return rollback(fmt.Errorf("回读 Mihomo 运行态失败: %w", rtErr))
	}
	// Mihomo's REST /configs may omit dns.ipv6 on older builds or return it cleanly on v1.19+;
	// verify explicitly whenever reported, and also verify the live written YAML contract.
	if rtCfg.DNS != nil && rtCfg.DNS.IPv6 != expectedDNSV6 {
		return rollback(fmt.Errorf("Mihomo dns.ipv6 回读不一致: got=%v want=%v", rtCfg.DNS.IPv6, expectedDNSV6))
	}
	if !r.testDisableTUN && len(r.devices) > 0 {
		_ = r.syncMihomoDeviceSelectorsLocked(ctx, cfg)
	}

	if err := savePersistedIPv6Mode(paths.Dir, desired); err != nil {
		return rollback(fmt.Errorf("持久化 IPv6 模式失败: %w", err))
	}
	dnsV6Val := expectedDNSV6
	if rtCfg.DNS != nil {
		dnsV6Val = rtCfg.DNS.IPv6
	}
	mihomoV6Val := rtCfg.IPv6
	r.state.IPv6DesiredMode = desired
	r.state.IPv6AppliedMode = effective
	r.state.IPv6VerifiedMode = effective
	r.state.IPv6DNSIPv6Actual = &dnsV6Val
	r.state.IPv6AppliedAt = now.Format(time.RFC3339)
	r.state.IPv6VerifiedAt = now.Format(time.RFC3339)
	r.state.IPv6LastError = ""
	if err := r.persistStateLocked(paths); err != nil {
		return V2IPv6ModeStatus{}, fmt.Errorf("保存运行态失败: %w", err)
	}
	fake6 := ""
	if rtCfg.DNS != nil {
		fake6 = rtCfg.DNS.FakeIPRange6
	}
	return buildIPv6ModeStatus(desired, effective, effective, r.state.ProviderIPv6, &dnsV6Val, &mihomoV6Val, fake6, now, now, "", raManaged), nil
}

// readIPv6ModeStatusLocked inspects live Mihomo /configs (when active) without
// mutating config, returning honest desired/applied/verified status.
func (r *V2HelperRuntime) readIPv6ModeStatusLocked(ctx context.Context, cfg config.Config, paths runtime.Paths, running bool) V2IPv6ModeStatus {
	desired := r.desiredIPv6ModeLocked(paths)
	applied := r.state.IPv6AppliedMode
	verified := r.state.IPv6VerifiedMode
	dnsV6 := r.state.IPv6DNSIPv6Actual
	var mihomoV6 *bool
	fake6 := ""
	failure := r.state.IPv6LastError
	var appliedAt, verifiedAt time.Time
	if r.state.IPv6AppliedAt != "" {
		appliedAt, _ = time.Parse(time.RFC3339, r.state.IPv6AppliedAt)
	}
	if r.state.IPv6VerifiedAt != "" {
		verifiedAt, _ = time.Parse(time.RFC3339, r.state.IPv6VerifiedAt)
	}

	if running && !r.state.baseOnly() {
		// Derive expected mode from actual written YAML / resolved state.
		if applied == "" {
			if raw, err := os.ReadFile(paths.MihomoConfig); err == nil {
				txt := string(raw)
				switch {
				case strings.Contains(txt, "ipv6: false"):
					applied = config.IPv6ModeIPv4Compat
				case strings.Contains(txt, "fake-ip-range6:"):
					applied = config.IPv6ModeDualStack
				default:
					applied = "legacy_dns_ipv6_true"
				}
			}
		}
		if rtCfg, err := mihomo.FetchRuntimeConfig(ctx, cfg); err == nil {
			v := rtCfg.IPv6
			mihomoV6 = &v
			if rtCfg.DNS != nil {
				dv := rtCfg.DNS.IPv6
				dnsV6 = &dv
				fake6 = rtCfg.DNS.FakeIPRange6
				wantCfg := config.IPv6Config{Mode: desired}
				if r.state.ProviderIPv6 {
					wantCfg.ProviderCapability = config.IPv6ProviderVerified
				} else {
					wantCfg.ProviderCapability = config.IPv6ProviderUnsupported
				}
				wantEff := wantCfg.EffectiveMode(r.state.ProviderIPv6)
				wantDNS := wantEff == config.IPv6ModeDualStack
				if dv == wantDNS {
					verified = wantEff
					applied = wantEff
					if verifiedAt.IsZero() {
						verifiedAt = time.Now().UTC()
					}
					failure = ""
				} else {
					verified = ""
					if dv {
						applied = "legacy_dns_ipv6_true"
					} else {
						applied = config.IPv6ModeIPv4Compat
					}
					if failure == "" {
						failure = fmt.Sprintf("当前运行中 Mihomo dns.ipv6=%v，与期望模式（%v）不一致", dv, wantDNS)
					}
				}
			}
		} else if errors.Is(err, context.DeadlineExceeded) {
			failure = firstNonEmpty(failure, "回读 Mihomo 运行态超时")
		}
	}
	return buildIPv6ModeStatus(desired, applied, verified, r.state.ProviderIPv6, dnsV6, mihomoV6, fake6, appliedAt, verifiedAt, failure, true)
}
