package controlapi

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"open-mihomo-gateway/internal/vpnprovider"
)

// Unified IPv6 status machine shared by overview, providers, quality, deployment, and settings.
const (
	IPv6StatusUnmanaged      = "unmanaged"
	IPv6StatusDirect         = "direct"
	IPv6StatusVPNVerified    = "vpn_verified"
	IPv6StatusVPNUnsupported = "vpn_unsupported"
	IPv6StatusProbeFailed    = "probe_failed"
	IPv6StatusBypassRisk     = "bypass_risk"
)

type IPv6StatusReport struct {
	Code             string    `json:"code"`
	Label            string    `json:"label"`
	VPNCode          string    `json:"vpn_code"`
	VPNLabel         string    `json:"vpn_label"`
	LANRAStatus      string    `json:"lan_ra_status"`
	BypassRisk       bool      `json:"bypass_risk"`
	Summary          string    `json:"summary"`
	EgressIP         string    `json:"egress_ip,omitempty"`
	EgressASN        string    `json:"egress_asn,omitempty"`
	EgressOrg        string    `json:"egress_org,omitempty"`
	EgressLoc        string    `json:"egress_loc,omitempty"`
	DirectIP         string    `json:"direct_ip,omitempty"`
	MatchesLocalISP  bool      `json:"matches_local_isp,omitempty"`
	RouterIPv6Status string    `json:"router_ipv6_status,omitempty"`
	CheckedAt        time.Time `json:"checked_at,omitzero"`
}

func ipv6StatusLabel(code string) string {
	switch code {
	case IPv6StatusDirect:
		return "IPv6 DIRECT"
	case IPv6StatusVPNVerified:
		return "IPv6 VPN 已验证"
	case IPv6StatusVPNUnsupported:
		return "IPv6 VPN 不支持"
	case IPv6StatusProbeFailed:
		return "IPv6 出口检测失败"
	case IPv6StatusBypassRisk:
		return "IPv6 存在绕行风险"
	default:
		return "IPv6 未接管"
	}
}

func isValidASN(asn string) bool {
	s := strings.ToUpper(strings.TrimSpace(asn))
	if !strings.HasPrefix(s, "AS") || len(s) < 3 {
		return false
	}
	digits := s[2:]
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}
	v, err := strconv.ParseUint(digits, 10, 32)
	return err == nil && v >= 1
}

func ipv6ProviderVerified(p *vpnprovider.Descriptor) bool {
	if p == nil || !p.Available {
		return false
	}
	caps := p.Capabilities
	if !caps.IPv6 || caps.IPv6State != vpnprovider.CapabilityStateVerified || caps.IPv6LocalISPLeak {
		return false
	}
	parsed, err := netip.ParseAddr(strings.TrimSpace(caps.IPv6EgressIP))
	if err != nil || !parsed.Is6() || parsed.Is4In6() || parsed.Zone() != "" || !parsed.IsGlobalUnicast() || parsed.IsPrivate() {
		return false
	}
	return isValidASN(caps.IPv6EgressASN)
}

func buildIPv6StatusReport(status V2RuntimeStatus, routerIPv6Status, directIPv6 string) IPv6StatusReport {
	rep := IPv6StatusReport{
		Code:             IPv6StatusUnmanaged,
		Label:            ipv6StatusLabel(IPv6StatusUnmanaged),
		VPNCode:          IPv6StatusUnmanaged,
		VPNLabel:         ipv6StatusLabel(IPv6StatusUnmanaged),
		LANRAStatus:      "router_managed",
		RouterIPv6Status: routerIPv6Status,
		DirectIP:         strings.TrimSpace(directIPv6),
	}
	if status.GatewayState != "running" {
		rep.Summary = "网关未运行，IPv6 未接管。"
		return rep
	}
	if strings.EqualFold(status.PolicyMode, "direct_only") {
		rep.Code = IPv6StatusDirect
		rep.Label = ipv6StatusLabel(rep.Code)
		rep.Summary = "IPv6 DIRECT（当前策略为直连）。"
		return rep
	}

	p := status.ActiveProvider
	if p != nil && p.Available {
		caps := p.Capabilities
		rep.EgressIP = caps.IPv6EgressIP
		rep.EgressASN = caps.IPv6EgressASN
		rep.EgressOrg = caps.IPv6EgressOrg
		rep.EgressLoc = caps.IPv6EgressLoc
		if rep.DirectIP == "" {
			rep.DirectIP = caps.IPv6DirectIP
		}
		rep.MatchesLocalISP = caps.IPv6LocalISPLeak
		rep.CheckedAt = caps.IPv6CheckedAt

		switch caps.IPv6State {
		case vpnprovider.CapabilityStateVerified:
			// Require full gateway verification (full_proxy: forwarding + PF v6 table)
			// before claiming VPNLabel == IPv6 VPN 已验证.
			if ipv6ProviderVerified(p) && status.IPv6Mode == "full_proxy" {
				rep.VPNCode = IPv6StatusVPNVerified
			} else if ipv6ProviderVerified(p) {
				rep.VPNCode = IPv6StatusBypassRisk
			} else {
				rep.VPNCode = IPv6StatusProbeFailed
			}
		case vpnprovider.CapabilityStateUnsupported:
			rep.VPNCode = IPv6StatusVPNUnsupported
		case vpnprovider.CapabilityStateProbeFailed:
			rep.VPNCode = IPv6StatusProbeFailed
		default:
			rep.VPNCode = IPv6StatusProbeFailed
		}
		rep.VPNLabel = ipv6StatusLabel(rep.VPNCode)
	}

	// Same-LAN TP-LINK deployments leave IPv6 RA ownership on the main router.
	rep.BypassRisk = rep.VPNCode != IPv6StatusVPNVerified || status.IPv6Mode != "full_proxy" || rep.LANRAStatus == "router_managed"
	switch {
	case rep.VPNCode == IPv6StatusVPNVerified && status.IPv6Mode == "full_proxy":
		rep.Code = IPv6StatusVPNVerified
		rep.Summary = "IPv6 VPN 已验证（" + rep.EgressIP + "）；提示：主路由仍管理 LAN RA，部分终端可能存在直出旁路。"
	case rep.VPNCode == IPv6StatusVPNUnsupported && rep.BypassRisk:
		rep.Code = IPv6StatusBypassRisk
		detail := "当前 VPN 上游出口不支持 IPv6 代理"
		if rep.MatchesLocalISP {
			detail = "代理 IPv6 探测返回了本机运营商前缀"
		} else if rep.EgressIP != "" {
			if a, err := netip.ParseAddr(rep.EgressIP); err == nil && (a.Is4() || a.Is4In6()) {
				detail = "代理 IPv6 探测实际经 IPv4 " + rep.EgressIP + " 出口，不支持原生 IPv6"
			}
		}
		rep.Summary = "IPv6 存在绕行风险（主路由管理 LAN RA，" + detail + "，不宣称双栈 VPN 完成）。"
	case rep.VPNCode == IPv6StatusVPNUnsupported:
		rep.Code = IPv6StatusVPNUnsupported
		rep.Summary = "IPv6 VPN 不支持（当前 VPN 上游出口无法提供原生 IPv6 出口）。"
	case rep.VPNCode == IPv6StatusProbeFailed:
		rep.Code = IPv6StatusProbeFailed
		rep.Summary = "IPv6 出口检测失败（保留未知状态，不推断 IPv6 VPN 可用；主路由仍管理 LAN RA，存在绕行风险）。"
	case rep.BypassRisk:
		rep.Code = IPv6StatusBypassRisk
		rep.Summary = "IPv6 存在绕行风险（主路由管理 LAN RA，IPv6 尚未由网关接管验证）。"
	default:
		rep.Code = IPv6StatusUnmanaged
		rep.Summary = "IPv6 未接管。"
	}
	rep.Label = ipv6StatusLabel(rep.Code)
	return rep
}

type directIPv6CacheEntry struct {
	val    string
	nextAt time.Time
}

var (
	directIPv6CacheMu sync.Mutex
	directIPv6Cache   = map[string]directIPv6CacheEntry{}
	directIPv6Flight  = map[string]chan struct{}{}
)

func cachedDirectIPv6(ctx context.Context, netKey string) string {
	key := strings.TrimSpace(netKey)
	for {
		directIPv6CacheMu.Lock()
		if entry, ok := directIPv6Cache[key]; ok && time.Now().Before(entry.nextAt) {
			val := entry.val
			directIPv6CacheMu.Unlock()
			return val
		}
		if ch, inflight := directIPv6Flight[key]; inflight {
			directIPv6CacheMu.Unlock()
			select {
			case <-ctx.Done():
				return ""
			case <-ch:
				continue
			}
		}
		ch := make(chan struct{})
		directIPv6Flight[key] = ch
		directIPv6CacheMu.Unlock()
		break
	}

	pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	client := http.Client{
		Timeout:       2 * time.Second,
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, "https://api6.ipify.org", nil)
	val := ""
	if err == nil {
		if resp, err := client.Do(req); err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
				if ip := net.ParseIP(strings.TrimSpace(string(body))); ip != nil && ip.To4() == nil && ip.IsGlobalUnicast() {
					if ap, pErr := netip.ParseAddr(ip.String()); pErr == nil && ap.Is6() && !ap.Is4In6() && ap.Zone() == "" {
						val = ap.String()
					}
				}
			}
		}
	}
	directIPv6CacheMu.Lock()
	if ctx.Err() == nil {
		ttl := 5 * time.Minute
		if val == "" {
			ttl = 60 * time.Second
		}
		directIPv6Cache[key] = directIPv6CacheEntry{val: val, nextAt: time.Now().Add(ttl)}
	}
	ch := directIPv6Flight[key]
	delete(directIPv6Flight, key)
	close(ch)
	directIPv6CacheMu.Unlock()
	return val
}

func sameIPv6Prefix64Local(a, b string) bool {
	pa, ea := netip.ParseAddr(strings.TrimSpace(a))
	pb, eb := netip.ParseAddr(strings.TrimSpace(b))
	if ea != nil || eb != nil || !pa.Is6() || !pb.Is6() || pa.Is4In6() || pb.Is4In6() || pa.Zone() != "" || pb.Zone() != "" {
		return false
	}
	return netip.PrefixFrom(pa, 64).Masked() == netip.PrefixFrom(pb, 64).Masked()
}
