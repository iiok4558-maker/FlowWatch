package controlapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/mihomo"
)

func TestR4_2_IPv6CompatModesAndMihomoDNS(t *testing.T) {
	// Auto without verified native IPv6 -> ipv4_compat & dns.ipv6=false.
	cfg := config.Default()
	cfg.IPv6.Mode = config.IPv6ModeAuto
	cfg.IPv6.ProviderCapability = config.IPv6ProviderUnsupported
	if got := cfg.IPv6.EffectiveMode(false); got != config.IPv6ModeIPv4Compat {
		t.Fatalf("auto without IPv6 want ipv4_compat, got %q", got)
	}
	if cfg.IPv6.EffectiveDNSIPv6() {
		t.Fatal("auto without verified IPv6 must set dns.ipv6=false")
	}
	rendered, err := mihomo.RenderConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rendered, "dns:\n  enable: true\n  listen: 0.0.0.0:1053\n  ipv6: false") {
		t.Fatalf("expected dns.ipv6: false in ipv4_compat auto mode:\n%s", rendered)
	}

	// Auto WITH verified native IPv6 -> dual_stack & dns.ipv6=true.
	cfg.IPv6.ProviderCapability = config.IPv6ProviderVerified
	if got := cfg.IPv6.EffectiveMode(true); got != config.IPv6ModeDualStack {
		t.Fatalf("auto with IPv6 want dual_stack, got %q", got)
	}
	if !cfg.IPv6.EffectiveDNSIPv6() {
		t.Fatal("auto with verified IPv6 must allow dns.ipv6=true")
	}
	renderedV6, err := mihomo.RenderConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(renderedV6, "ipv6: true") {
		t.Fatalf("expected dns.ipv6: true when provider IPv6 verified:\n%s", renderedV6)
	}

	// Explicit ipv4_compat stays dns.ipv6=false even if provider supports IPv6.
	cfg.IPv6.Mode = config.IPv6ModeIPv4Compat
	if cfg.IPv6.EffectiveDNSIPv6() {
		t.Fatal("explicit ipv4_compat must keep dns.ipv6=false")
	}
}

func TestR4_2_IPv6ModeAPIHonesty(t *testing.T) {
	s, _, _ := newTestV2Server(t)
	defer func() {
		s.deployMgr().stopBackgroundWorkers()
		deploymentManagers.Delete(s)
		r4States.Delete(s)
	}()

	// Reject invalid mode.
	w := httptest.NewRecorder()
	s.handleR4_2IPv6Mode(w, httptest.NewRequest(http.MethodPost, "/api/v1/v2/ipv6/mode", strings.NewReader(`{"mode":"bogus"}`)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bogus mode, got %d %s", w.Code, w.Body.String())
	}

	// Requesting dual_stack without verified native IPv6 VPN keeps effective_mode=ipv4_compat honestly.
	w = httptest.NewRecorder()
	s.handleR4_2IPv6Mode(w, httptest.NewRequest(http.MethodPost, "/api/v1/v2/ipv6/mode", strings.NewReader(`{"mode":"dual_stack"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 saving dual_stack preference, got %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		DesiredMode   string `json:"desired_mode"`
		EffectiveMode string `json:"effective_mode"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.DesiredMode != config.IPv6ModeDualStack || resp.EffectiveMode != config.IPv6ModeIPv4Compat {
		t.Fatalf("expected desired=dual_stack effective=ipv4_compat without IPv6 VPN, got %+v", resp)
	}
}

func TestR4_2_QualityTraceFallbackParser(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("fl=test\nip=203.0.113.42\nloc=US\n"))
	}))
	defer srv.Close()
	ms, ip := qualityHTTPTrace(context.Background(), srv.URL, nil)
	if ms == nil || ip != "203.0.113.42" {
		t.Fatalf("expected 203.0.113.42 from trace fallback, got ms=%v ip=%q", ms, ip)
	}
}
