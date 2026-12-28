package controlapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestQualityTLSFailure(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	var diag probeDiagnostic
	ms, ip := qualityRequest(context.Background(), server.URL, nil, true, true, &diag)
	if ms != nil || ip != "" || diag.Stage != "tls_handshake" || diag.Error == "" {
		t.Fatal(ms, ip, diag)
	}
}
