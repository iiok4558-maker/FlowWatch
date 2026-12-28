package routeradapter

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUnknownRouterCompatibility(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			_ = json.NewEncoder(w).Encode(object{"error_code": 0, "stok": "tok"})
			return
		}
		_ = json.NewEncoder(w).Encode(object{
			"error_code":  0,
			"device_info": object{"info": object{"device_model": "Unknown-Home-Router-X99", "sw_version": "9.9.9"}},
		})
	}))
	defer srv.Close()

	adapter := &TPLinkXDR6010Adapter{base: srv.URL}
	if err := adapter.Login(context.Background(), "demo-secret"); err == nil {
		t.Fatal("expected unknown router model to be rejected cleanly")
	}
	if adapter.stok != "" {
		t.Fatal("failed compatibility check must clear session token")
	}

	// GenericRouterAdapter must fail closed with ErrUnsupportedCapability instead of modifying anything.
	gen := GenericRouterAdapter{RouterIP: "192.0.2.1", Model: "Unknown-Home-Router-X99"}
	if err := gen.ApplyGateway(context.Background(), ApplyPlan{Gateway: "192.0.2.254"}); !errors.Is(err, ErrUnsupportedCapability) {
		t.Fatalf("expected ErrUnsupportedCapability from generic adapter, got %v", err)
	}
	report := EvaluateRouterCompatibility(CompatibilityInput{
		AdapterID: "generic_manual",
		RouterIP:  "192.0.2.1",
		LANIP:     "192.0.2.254",
		LANPrefix: "192.0.2.0/24",
	})
	if report.DeploymentMode == "" || report.SupportsAutoApply {
		t.Fatalf("unexpected compatibility report for unknown router: %+v", report)
	}
}
