package controlapi

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"open-mihomo-gateway/internal/routeradapter"
)

type probeFailRouter struct {
	probeErr error
	loginErr error
}

func (r probeFailRouter) Probe(context.Context, string) error                       { return r.probeErr }
func (r probeFailRouter) Login(context.Context, string) error                       { return r.loginErr }
func (r probeFailRouter) ReadSnapshot(context.Context) (routeradapter.Snapshot, error) { return routeradapter.Snapshot{}, nil }
func (r probeFailRouter) ApplyGateway(context.Context, routeradapter.ApplyPlan) error { return nil }
func (r probeFailRouter) RestoreSnapshot(context.Context, routeradapter.Snapshot) error { return nil }

func TestR10BatchSelectedPreservesManualDirect(t *testing.T) {
	s, h := proxyFixture(t)
	id := "dev_aabbccddee15"
	if body := proxyRequest(t, s, id, `{"enabled":false}`, 200); !strings.Contains(body, `"ok":true`) {
		t.Fatal(body)
	}
	summary, err := s.batchProxy(context.Background(), true, false, []string{id}, false)
	if err != nil {
		t.Fatal(err)
	}
	if summary.TargetCount != 0 {
		t.Fatalf("expected MANUAL_DIRECT skipped when all=false reset=false, got %#v", summary)
	}
	st, err := s.store.V2Settings()
	if err != nil || st.ManualPolicyOverrides[id] != PolicySourceManualDirect {
		t.Fatalf("expected MANUAL_DIRECT preserved, got %#v err=%v", st.ManualPolicyOverrides, err)
	}
	summary, err = s.batchProxy(context.Background(), true, false, []string{id}, true)
	if err != nil || summary.TargetCount != 1 || len(h.syncedDevices) == 0 {
		t.Fatalf("expected reset=true to re-enable device, got %#v err=%v", summary, err)
	}
}

func TestR10QuoteSecurityArgRejectsControlChars(t *testing.T) {
	got, err := quoteSecurityArg(`p"a\ss`)
	if err != nil || got != `"p\"a\\ss"` {
		t.Fatalf("got (%q, %v)", got, err)
	}
	for _, bad := range []string{"a\nb", "a\rb", "a\x00b"} {
		if _, err := quoteSecurityArg(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestR10RouterAuthDistinguishesUnavailableFromWrongPassword(t *testing.T) {
	s, _, _ := newTestV2Server(t)
	defer deploymentManagers.Delete(s)
	m := s.deployMgr()
	m.network.Run = func(_ context.Context, _ string, a ...string) (string, error) {
		switch a[0] {
		case "-listnetworkserviceorder":
			return "(1) Ethernet\n(Hardware Port: Ethernet, Device: en0)", nil
		case "-getinfo":
			return "Manual Configuration\nIP address: 10.3.2.254\nSubnet mask: 255.255.255.0\nRouter: 10.3.2.1", nil
		case "getifaddr":
			return "10.3.2.254", nil
		case "-getdnsservers":
			return "10.3.2.1", nil
		}
		return "", nil
	}
	cases := []struct {
		name     string
		adapter  probeFailRouter
		wantCode int
	}{
		{"probe unavailable", probeFailRouter{probeErr: errRouterUnavailable}, 502},
		{"login timeout", probeFailRouter{loginErr: routeradapter.ErrUnavailable}, 502},
		{"model mismatch", probeFailRouter{loginErr: routeradapter.ErrMismatch}, 409},
		{"wrong password", probeFailRouter{loginErr: routeradapter.ErrAuthFailed}, 401},
	}
	for _, tc := range cases {
		m.adapter = tc.adapter
		w := httptest.NewRecorder()
		s.handleRouterAuth(w, httptest.NewRequest("POST", "/api/v1/v2/deployment/auth", strings.NewReader(`{"router_password":"pw"}`)))
		if w.Code != tc.wantCode {
			t.Fatalf("%s: expected %d, got %d %s", tc.name, tc.wantCode, w.Code, w.Body.String())
		}
	}
}
