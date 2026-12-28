package controlapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"open-mihomo-gateway/internal/macosnetwork"
	"strings"
	"time"
)

func (c HelperClient) V2Start(ctx context.Context, configPath string, req V2StartRequest) (V2RuntimeStatus, error) {
	return callV2Helper[V2RuntimeStatus](ctx, c, "v2-start", configPath, req)
}

func (c HelperClient) V2Stop(ctx context.Context, configPath string) (V2RuntimeStatus, error) {
	return callV2Helper[V2RuntimeStatus](ctx, c, "v2-stop", configPath, nil)
}

func (c HelperClient) V2Reload(ctx context.Context, configPath string, req V2StartRequest) (V2RuntimeStatus, error) {
	return callV2Helper[V2RuntimeStatus](ctx, c, "v2-reload", configPath, req)
}

func (c HelperClient) V2Status(ctx context.Context, configPath string) (V2RuntimeStatus, error) {
	return callV2Helper[V2RuntimeStatus](ctx, c, "v2-status", configPath, nil)
}

func (c HelperClient) V2SyncDevices(ctx context.Context, configPath string, req V2SyncDevicesRequest) (V2RuntimeStatus, error) {
	return callV2Helper[V2RuntimeStatus](ctx, c, "v2-sync-devices", configPath, req)
}

func (c HelperClient) V2SetDeviceProxy(ctx context.Context, configPath string, req V2SetDeviceProxyRequest) error {
	_, err := callV2Helper[map[string]any](ctx, c, "v2-set-device-proxy", configPath, req)
	return err
}

func (c HelperClient) V2Traffic(ctx context.Context, configPath string, req V2TrafficWindowRequest) (V2LedgerSnapshot, error) {
	return callV2Helper[V2LedgerSnapshot](ctx, c, "v2-traffic", configPath, req)
}

func (c HelperClient) V2Logs(ctx context.Context, configPath string) (V2LogsPayload, error) {
	return callV2Helper[V2LogsPayload](ctx, c, "v2-logs", configPath, nil)
}

func (c HelperClient) V2SwitchCustomProvider(ctx context.Context, configPath string, req V2SwitchCustomProviderRequest) (V2SwitchCustomProviderResponse, error) {
	return callV2Helper[V2SwitchCustomProviderResponse](ctx, c, "v2-switch-custom-provider", configPath, req)
}

func (c HelperClient) V2LedgerV3Status(ctx context.Context, configPath string, req V2LedgerV3QueryRequest) (V2LedgerV3StatusResponse, error) {
	return callV2Helper[V2LedgerV3StatusResponse](ctx, c, "v2-ledger-v3-status", configPath, req)
}

func (c HelperClient) V2SetIPv6Mode(ctx context.Context, configPath string, req V2SetIPv6ModeRequest) (V2IPv6ModeStatus, error) {
	return callV2Helper[V2IPv6ModeStatus](ctx, c, "v2-set-ipv6-mode", configPath, req)
}

type V2RouterHTTPRequest struct {
	Method      string `json:"method"`
	URL         string `json:"url"`
	ContentType string `json:"content_type,omitempty"`
	Referer     string `json:"referer,omitempty"`
	Body        []byte `json:"body,omitempty"`
}

type V2RouterHTTPResponse struct {
	StatusCode int    `json:"status_code"`
	Body       []byte `json:"body"`
}

func (c HelperClient) V2RouterHTTP(ctx context.Context, configPath string, req V2RouterHTTPRequest) (V2RouterHTTPResponse, error) {
	return callV2Helper[V2RouterHTTPResponse](ctx, c, "v2-router-http", configPath, req)
}

func callV2Helper[T any](ctx context.Context, c HelperClient, action, configPath string, reqBody any) (T, error) {
	var zero T
	var payload []byte
	if reqBody != nil {
		var err error
		payload, err = json.Marshal(reqBody)
		if err != nil {
			return zero, err
		}
	}
	resp, err := c.call(ctx, HelperRequest{
		Action:     action,
		ConfigPath: configPath,
		Payload:    payload,
	})
	if len(resp.Payload) > 0 {
		var out T
		if uErr := json.Unmarshal(resp.Payload, &out); uErr == nil {
			return out, err
		} else if err == nil {
			return zero, uErr
		}
	}
	if err != nil {
		return zero, err
	}
	return zero, nil
}

func executeV2HelperAction(ctx context.Context, rt *V2HelperRuntime, action string, rawPayload []byte) ([]byte, error) {
	switch action {
	case "v2-start":
		var req V2StartRequest
		if len(rawPayload) > 0 {
			if err := json.Unmarshal(rawPayload, &req); err != nil {
				return nil, err
			}
		}
		st, err := rt.Start(ctx, req)
		if err != nil {
			return nil, err
		}
		return json.Marshal(st)
	case "v2-stop":
		st, err := rt.Stop(ctx)
		if err != nil {
			return nil, err
		}
		return json.Marshal(st)
	case "v2-reload":
		var req V2StartRequest
		if len(rawPayload) > 0 {
			if err := json.Unmarshal(rawPayload, &req); err != nil {
				return nil, err
			}
		}
		st, err := rt.Reload(ctx, req)
		if err != nil {
			return nil, err
		}
		return json.Marshal(st)
	case "v2-status":
		return json.Marshal(rt.Status(ctx))
	case "v2-sync-devices":
		var req V2SyncDevicesRequest
		if len(rawPayload) > 0 {
			if err := json.Unmarshal(rawPayload, &req); err != nil {
				return nil, err
			}
		}
		st, err := rt.SyncDevices(ctx, req)
		if err != nil {
			return nil, err
		}
		return json.Marshal(st)
	case "v2-set-device-proxy":
		var req V2SetDeviceProxyRequest
		if err := json.Unmarshal(rawPayload, &req); err != nil {
			return nil, err
		}
		if err := rt.SetDeviceProxy(ctx, req); err != nil {
			return nil, err
		}
		return json.Marshal(map[string]bool{"ok": true})
	case "v2-traffic":
		var req V2TrafficWindowRequest
		if len(rawPayload) > 0 {
			if err := json.Unmarshal(rawPayload, &req); err != nil {
				return nil, err
			}
		}
		return json.Marshal(rt.Traffic(ctx, req))
	case "v2-logs":
		return json.Marshal(rt.Logs(ctx))
	case "v2-switch-custom-provider":
		var req V2SwitchCustomProviderRequest
		if err := json.Unmarshal(rawPayload, &req); err != nil {
			return nil, err
		}
		resp, err := rt.SwitchCustomProvider(ctx, req)
		if err != nil {
			// Still encode structured runtime/rollback status alongside error if present.
			if raw, mErr := json.Marshal(resp); mErr == nil {
				return raw, err
			}
			return nil, err
		}
		return json.Marshal(resp)
	case "v2-ledger-v3-status":
		var req V2LedgerV3QueryRequest
		if len(rawPayload) > 0 {
			if err := json.Unmarshal(rawPayload, &req); err != nil {
				return nil, err
			}
		}
		return json.Marshal(rt.LedgerV3Status(ctx, req))
	case "v2-set-ipv6-mode":
		var req V2SetIPv6ModeRequest
		if err := json.Unmarshal(rawPayload, &req); err != nil {
			return nil, err
		}
		st, err := rt.SetIPv6Mode(ctx, req)
		if err != nil {
			if raw, mErr := json.Marshal(st); mErr == nil {
				return raw, err
			}
			return nil, err
		}
		return json.Marshal(st)
	case "v2-router-http":
		var req V2RouterHTTPRequest
		if err := json.Unmarshal(rawPayload, &req); err != nil {
			return nil, err
		}
		resp, err := executeV2RouterHTTP(ctx, rt.Status(ctx).LANInterface, req)
		if err != nil {
			return nil, err
		}
		return json.Marshal(resp)
	default:
		return nil, fmt.Errorf("unsupported v2 helper action %q", action)
	}
}

func validTPLinkStokPath(escapedPath string) bool {
	if escapedPath == "/" {
		return true
	}
	if !strings.HasPrefix(escapedPath, "/stok=") || !strings.HasSuffix(escapedPath, "/ds") {
		return false
	}
	stok := strings.TrimSuffix(strings.TrimPrefix(escapedPath, "/stok="), "/ds")
	if stok == "" || len(stok) > 256 {
		return false
	}
	for i := 0; i < len(stok); i++ {
		c := stok[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '%', '.', '_', '~', '!', '$', '(', ')', '*', ',', '-', '+':
			continue
		default:
			return false
		}
	}
	return true
}

func executeV2RouterHTTP(ctx context.Context, gatewayIface string, req V2RouterHTTPRequest) (V2RouterHTTPResponse, error) {
	var zero V2RouterHTTPResponse
	if req.Method != http.MethodGet && req.Method != http.MethodPost {
		return zero, fmt.Errorf("unsupported router http method")
	}
	if len(req.Body) > 64*1024 {
		return zero, fmt.Errorf("router request body too large")
	}
	if strings.ContainsAny(req.URL, "?#") {
		return zero, fmt.Errorf("router url must not contain query or fragment")
	}
	u, err := url.Parse(req.URL)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Hostname() == "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return zero, fmt.Errorf("invalid router url")
	}
	if !validTPLinkStokPath(u.EscapedPath()) {
		return zero, fmt.Errorf("unsupported router management path")
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil || !addr.Is4() || !addr.IsPrivate() || addr.IsLoopback() {
		return zero, fmt.Errorf("router url must target a private LAN IPv4 address")
	}
	if port := u.Port(); port != "" && port != "80" {
		return zero, fmt.Errorf("unsupported router port")
	}
	var netCfg macosnetwork.Configurator
	ifaces, err := netCfg.Discover(ctx)
	if err != nil {
		return zero, fmt.Errorf("failed to discover active LAN router: %w", err)
	}
	primary, err := netCfg.Primary(ctx, ifaces, gatewayIface)
	if err != nil || primary.Router == "" || u.Hostname() != primary.Router {
		return zero, fmt.Errorf("router url host %q does not match active LAN router %q", u.Hostname(), primary.Router)
	}
	var bodyReader io.Reader
	if len(req.Body) > 0 {
		bodyReader = bytes.NewReader(req.Body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, req.Method, u.String(), bodyReader)
	if err != nil {
		return zero, err
	}
	if req.ContentType != "" {
		httpReq.Header.Set("Content-Type", req.ContentType)
	}
	httpReq.Header.Set("Referer", "http://"+primary.Router+"/")
	hc := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	res, err := hc.Do(httpReq)
	if err != nil {
		return zero, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 2<<20))
	if err != nil {
		return zero, err
	}
	return V2RouterHTTPResponse{StatusCode: res.StatusCode, Body: raw}, nil
}
