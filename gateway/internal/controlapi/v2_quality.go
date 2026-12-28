package controlapi

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"open-mihomo-gateway/internal/vpnprovider"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type probeDiagnostic struct {
	Stage string `json:"stage"`
	Error string `json:"error,omitempty"`
}

type qualitySample struct {
	State              string           `json:"state,omitempty"` // stopped, probing, ok, failed, stale
	LastSuccessAt      time.Time        `json:"last_success_at,omitzero"`
	LastError          string           `json:"last_error,omitempty"`
	SystemVPNDetected  bool             `json:"system_vpn_detected,omitempty"`
	DirectEvidenceNote string           `json:"direct_evidence_note,omitempty"`
	DirectProbe        *probeDiagnostic `json:"direct_ipv6_probe,omitempty"`
	VPNProbe           *probeDiagnostic `json:"vpn_ipv6_probe,omitempty"`
	RouterStatus       string           `json:"router_status,omitempty"`
	DomesticStatus     string           `json:"domestic_status,omitempty"`
	VPNStatus          string           `json:"vpn_status,omitempty"`
	DirectIPv4Status   string           `json:"direct_ipv4_status,omitempty"`
	Checked            time.Time        `json:"checked,omitzero"`
	Router             *float64         `json:"router_ms,omitempty"`
	Domestic           *int64           `json:"domestic_ms,omitempty"`
	VPN                *int64           `json:"vpn_ms,omitempty"`
	DirectIP           string           `json:"direct_ip,omitempty"`
	VPNIP              string           `json:"vpn_ip,omitempty"`
	DirectIPv6         string           `json:"direct_ipv6,omitempty"`
	VPNIPv6            string           `json:"vpn_ipv6,omitempty"`
	VPNIPv6Leak        bool             `json:"vpn_ipv6_leak,omitempty"`
	IPv6               []string          `json:"ipv6,omitempty"`
	IPv6Status         string            `json:"ipv6_status,omitempty"`
	IPv6Policy         string            `json:"ipv6_policy,omitempty"`
	IPv6StatusReport   *IPv6StatusReport `json:"ipv6_status_report,omitempty"`
}

type qualityCache struct {
	sync.Mutex
	key         string
	next        time.Time
	probing     bool
	sample      qualitySample
	lastSuccess qualitySample
}

const qualityStaleAfter = 4 * time.Minute

func hasExternalTUNProvider(st V2RuntimeStatus) bool {
	for _, p := range st.Providers {
		if p.Kind == vpnprovider.ProviderKindTUN && p.Available {
			return true
		}
	}
	return false
}

func (s *Server) triggerQualityRefresh(ctx context.Context, st V2RuntimeStatus) {
	if st.GatewayState != "running" {
		return
	}
	ipv6Rep := buildIPv6StatusReport(st, "", "")
	policy := ipv6Rep.Label
	sysVPN := hasExternalTUNProvider(st)
	key := st.LANIP + "/" + st.RouterIP + "/" + st.StartedAt + "/" + st.IPv6Mode
	var proxy *url.URL
	if p := st.ActiveProvider; p != nil && p.Available && p.Kind == vpnprovider.ProviderKindSOCKS5 && net.ParseIP(p.Endpoint.Host).IsLoopback() && p.Endpoint.Port > 0 {
		proxy = &url.URL{Scheme: "socks5h", Host: net.JoinHostPort(p.Endpoint.Host, strconv.Itoa(p.Endpoint.Port))}
		key += "/" + p.ID + "/" + proxy.Host
	}
	c := &s.quality
	c.Lock()
	if key != c.key {
		c.key = key
		c.sample = qualitySample{State: "probing", IPv6Policy: policy, SystemVPNDetected: sysVPN}
		c.next = time.Time{}
	}
	if !c.probing && time.Now().After(c.next) {
		c.probing = true
		c.next = time.Now().Add(3 * time.Minute)
		if c.sample.LastSuccessAt.IsZero() && c.sample.Checked.IsZero() {
			c.sample.State = "probing"
		}
		go func(probeKey string) {
			if ctx.Err() != nil {
				c.Lock()
				c.probing = false
				c.Unlock()
				return
			}
			fresh := probeQuality(st.RouterIP, st.LANInterface, policy, proxy)
			fresh.SystemVPNDetected = sysVPN
			if sysVPN {
				fresh.DirectEvidenceNote = "检测到系统存在外部 VPN/TUN，本机默认出口可能不是真实直连线路"
			} else {
				fresh.DirectEvidenceNote = "国内与直连探测来自本机默认路由；VPN 探测经当前代理端点"
			}
			c.Lock()
			defer c.Unlock()
			c.probing = false
			if c.key != probeKey {
				return
			}
			anyOK := fresh.Router != nil || fresh.Domestic != nil || fresh.VPN != nil || fresh.DirectIP != "" || fresh.VPNIP != ""
			if anyOK {
				fresh.LastSuccessAt = fresh.Checked
				fresh.State = "ok"
				c.lastSuccess = fresh
				c.sample = fresh
				return
			}
			prev := c.lastSuccess
			if !prev.LastSuccessAt.IsZero() {
				prev.State = "failed"
				prev.Checked = fresh.Checked
				prev.LastError = firstNonEmpty(fresh.LastError, "本次全部质量探测均未成功，已保留上次成功样本")
				prev.IPv6Policy = policy
				prev.SystemVPNDetected = sysVPN
				prev.DirectEvidenceNote = fresh.DirectEvidenceNote
				prev.RouterStatus = fresh.RouterStatus
				prev.DomesticStatus = fresh.DomesticStatus
				prev.VPNStatus = fresh.VPNStatus
				prev.DirectIPv4Status = fresh.DirectIPv4Status
				prev.DirectProbe = fresh.DirectProbe
				prev.VPNProbe = fresh.VPNProbe
				prev.VPNIPv6Leak = fresh.VPNIPv6Leak
				if fresh.VPNIPv6Leak {
					prev.VPNIPv6 = ""
					prev.LastError = firstNonEmpty(fresh.LastError, "检测到 VPN IPv6 返回本机运营商前缀")
				}
				c.sample = prev
			} else {
				fresh.State = "failed"
				fresh.LastError = firstNonEmpty(fresh.LastError, "全部探测未成功")
				c.sample = fresh
			}
		}(key)
	}
	c.Unlock()
}

func (s *Server) runQualityRefresher(ctx context.Context) {
	runner := s.v2Runner()
	if runner == nil {
		return
	}
	// Run an initial check on startup so /quality is fresh without opening a browser.
	if st, err := runner.V2Status(ctx, s.configPath); err == nil {
		s.triggerQualityRefresh(ctx, st)
	}
	ticker := time.NewTicker(3 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if st, err := runner.V2Status(ctx, s.configPath); err == nil {
				s.triggerQualityRefresh(ctx, st)
			}
		}
	}
}

func (s *Server) handleQuality(w http.ResponseWriter, r *http.Request) {
	runner := s.v2Runner()
	if runner == nil {
		writeError(w, 503, "unavailable", "服务不可用")
		return
	}
	st, e := runner.V2Status(r.Context(), s.configPath)
	if e != nil || st.GatewayState != "running" {
		s.quality.Lock()
		last := s.quality.lastSuccess
		s.quality.Unlock()
		resp := qualitySample{
			State:              "stopped",
			IPv6Policy:         ipv6StatusLabel(IPv6StatusUnmanaged),
			IPv6Status:         IPv6StatusUnmanaged,
			IPv6StatusReport:   func() *IPv6StatusReport { r := buildIPv6StatusReport(st, "", ""); return &r }(),
			LastSuccessAt:      last.LastSuccessAt,
			DirectEvidenceNote: "网关未运行，当前不执行主动质量探测",
		}
		if e != nil {
			resp.LastError = "无法读取网关状态"
		}
		writeJSON(w, 200, resp)
		return
	}
	sysVPN := hasExternalTUNProvider(st)
	s.triggerQualityRefresh(r.Context(), st)
	c := &s.quality
	c.Lock()
	sample := c.sample
	ipv6RepNow := buildIPv6StatusReport(st, "", sample.DirectIPv6)
	if sample.VPNIPv6Leak {
		ipv6RepNow.MatchesLocalISP = true
		ipv6RepNow.BypassRisk = true
		ipv6RepNow.VPNCode = IPv6StatusVPNUnsupported
		ipv6RepNow.VPNLabel = ipv6StatusLabel(IPv6StatusVPNUnsupported)
		ipv6RepNow.Code = IPv6StatusBypassRisk
		ipv6RepNow.Label = ipv6StatusLabel(IPv6StatusBypassRisk)
		ipv6RepNow.Summary = "IPv6 存在绕行风险（质量探测发现 VPN IPv6 与本机直连 IPv6 位于同一 /64 前缀，不宣称双栈 VPN 完成）。"
	}
	sample.IPv6Policy = ipv6RepNow.Label
	sample.IPv6Status = ipv6RepNow.Code
	sample.IPv6StatusReport = &ipv6RepNow
	sample.SystemVPNDetected = sysVPN
	if sample.DirectEvidenceNote == "" {
		if sysVPN {
			sample.DirectEvidenceNote = "检测到系统存在外部 VPN/TUN，本机默认出口可能不是真实直连线路"
		} else {
			sample.DirectEvidenceNote = "国内与直连探测来自本机默认路由；VPN 探测经当前代理端点"
		}
	}
	if sample.State == "ok" && !sample.Checked.IsZero() && time.Since(sample.Checked) > qualityStaleAfter {
		sample.State = "stale"
	}
	if sample.State == "" {
		if c.probing {
			sample.State = "probing"
		} else if !sample.Checked.IsZero() {
			sample.State = "ok"
		} else {
			sample.State = "probing"
		}
	}
	c.Unlock()
	writeJSON(w, 200, sample)
}

func probeQuality(router, iface, ipv6Policy string, proxy *url.URL) qualitySample {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	sample := qualitySample{IPv6Policy: ipv6Policy}
	if dev, err := net.InterfaceByName(iface); err == nil {
		addresses, _ := dev.Addrs()
		for _, addr := range addresses {
			if ip, _, e := net.ParseCIDR(addr.String()); e == nil && ip.To4() == nil && ip.IsGlobalUnicast() {
				sample.IPv6 = append(sample.IPv6, ip.String())
			}
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		ip := net.ParseIP(router).To4()
		if ip == nil || !ip.IsPrivate() {
			sample.RouterStatus = "invalid"
			return
		}
		out, err := exec.CommandContext(ctx, "/sbin/ping", "-n", "-c", "1", "-W", "1200", ip.String()).Output()
		match := regexp.MustCompile("time=([0-9.]+)").FindSubmatch(out)
		if len(match) > 1 {
			if v, e := strconv.ParseFloat(string(match[1]), 64); e == nil {
				sample.Router = &v
				sample.RouterStatus = "ok"
				return
			}
		}
		if err != nil {
			sample.RouterStatus = "failed"
		} else {
			sample.RouterStatus = "failed"
		}
	})
	wg.Go(func() {
		sample.Domestic, _ = qualityHTTP(ctx, "https://www.baidu.com/", nil, false, false)
		if sample.Domestic != nil {
			sample.DomesticStatus = "ok"
		} else {
			sample.DomesticStatus = "failed"
		}
	})
	wg.Go(func() {
		_, sample.DirectIP = qualityHTTP(ctx, "https://api.ipify.org", nil, true, false)
		if sample.DirectIP == "" {
			_, sample.DirectIP = qualityHTTP(ctx, "http://checkip.amazonaws.com", nil, true, false)
		}
		if sample.DirectIP != "" {
			sample.DirectIPv4Status = "ok"
		} else {
			sample.DirectIPv4Status = "unreachable_foreign"
		}
	})
	wg.Go(func() {
		sample.DirectProbe = &probeDiagnostic{}
		_, sample.DirectIPv6 = qualityRequest(ctx, "https://api6.ipify.org", nil, true, true, sample.DirectProbe)
	})
	if proxy != nil {
		wg.Go(func() {
			sample.VPN, sample.VPNIP = qualityHTTP(ctx, "https://api.ipify.org", proxy, true, false)
			if sample.VPN == nil && sample.VPNIP == "" {
				sample.VPN, sample.VPNIP = qualityHTTPTrace(ctx, "https://www.cloudflare.com/cdn-cgi/trace", proxy)
			}
			if sample.VPN != nil || sample.VPNIP != "" {
				sample.VPNStatus = "ok"
			} else {
				sample.VPNStatus = "failed"
			}
		})
		wg.Go(func() {
			sample.VPNProbe = &probeDiagnostic{}
			_, sample.VPNIPv6 = qualityRequest(ctx, "https://api6.ipify.org", proxy, true, true, sample.VPNProbe)
		})
	} else {
		sample.VPNStatus = "unavailable"
	}
	wg.Wait()
	if sample.DirectIPv4Status == "unreachable_foreign" && sample.DomesticStatus == "ok" {
		sample.DirectIPv4Status = "domestic_ok"
	}
	if sample.VPNIPv6 != "" && sample.DirectIPv6 != "" && sameIPv6Prefix64Local(sample.VPNIPv6, sample.DirectIPv6) {
		sample.VPNIPv6Leak = true
		sample.VPNProbe = &probeDiagnostic{Stage: "local_isp_leak", Error: "VPN IPv6 探测返回了本机运营商前缀"}
		sample.VPNIPv6 = ""
	}
	sample.Checked = time.Now().UTC()
	return sample
}

func qualityHTTP(ctx context.Context, target string, proxy *url.URL, ipOnly, wantV6 bool) (*int64, string) {
	return qualityRequest(ctx, target, proxy, ipOnly, wantV6, nil)
}

func qualityRequest(ctx context.Context, target string, proxy *url.URL, ipOnly, wantV6 bool, diag *probeDiagnostic) (latency *int64, address string) {
	var stage atomic.Value
	stage.Store("tcp_connect")
	if proxy != nil {
		stage.Store("socks_connect")
	}
	if diag != nil {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			TLSHandshakeStart: func() { stage.Store("tls_handshake") },
			TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
				if err == nil {
					stage.Store("http_egress")
				}
			},
		})
		defer func() {
			diag.Stage = stage.Load().(string)
			if latency == nil && diag.Error == "" {
				diag.Error = "出口地址无效或协议不匹配"
			}
		}()
	}
	tr := &http.Transport{DisableKeepAlives: true}
	if proxy != nil {
		tr.Proxy = http.ProxyURL(proxy)
	}
	client := http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	method := "HEAD"
	if ipOnly {
		method = "GET"
	}
	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return nil, ""
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		if diag != nil {
			diag.Error = err.Error()
		}
		return nil, ""
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		if diag != nil {
			diag.Error = resp.Status
		}
		return nil, ""
	}
	ms := time.Since(start).Milliseconds()
	if !ipOnly {
		return &ms, ""
	}
	body, e := io.ReadAll(io.LimitReader(resp.Body, 64))
	if e != nil {
		if diag != nil {
			diag.Error = e.Error()
		}
		return nil, ""
	}
	parsed := net.ParseIP(strings.TrimSpace(string(body)))
	if parsed == nil || !parsed.IsGlobalUnicast() || parsed.IsPrivate() {
		return nil, ""
	}
	if wantV6 {
		if parsed.To4() != nil {
			return nil, ""
		}
		return &ms, parsed.String()
	}
	ip4 := parsed.To4()
	if ip4 == nil {
		return nil, ""
	}
	return &ms, ip4.String()
}

// qualityHTTPTrace queries Cloudflare's trace endpoint as a fallback when
// api.ipify.org is unreachable or rate-limited, extracting the IPv4 egress.
func qualityHTTPTrace(ctx context.Context, target string, proxy *url.URL) (*int64, string) {
	tr := &http.Transport{DisableKeepAlives: true}
	if proxy != nil {
		tr.Proxy = http.ProxyURL(proxy)
	}
	client := http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, ""
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return nil, ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return nil, ""
	}
	ms := time.Since(start).Milliseconds()
	for _, line := range strings.Split(string(body), "\n") {
		if rawIP, ok := strings.CutPrefix(strings.TrimSpace(line), "ip="); ok {
			if parsed := net.ParseIP(rawIP); parsed != nil && parsed.IsGlobalUnicast() && !parsed.IsPrivate() {
				if ip4 := parsed.To4(); ip4 != nil {
					return &ms, ip4.String()
				}
			}
		}
	}
	return nil, ""
}
