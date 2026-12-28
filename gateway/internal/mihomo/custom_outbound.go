package mihomo

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"open-mihomo-gateway/internal/vpnprovider"
)

// CustomOutboundOptions configures standalone/loopback or gateway Mihomo YAML
// generation for vendor-neutral custom VPN providers.
type CustomOutboundOptions struct {
	MixedPort  int
	APIAddr    string
	APISecret  string
	AllowLAN   bool
	IPv6       bool
	LogLevel   string
	DirectLAN  bool
	RejectOnly bool // Fail-closed mode when active provider is deleted with no replacement
}

// BuildConfigWithCustomOutbound is an isolated test-only helper for standalone
// loopback syntax/proxy checks. Production provider switching MUST use the
// authoritative mihomo.RenderConfig pipeline inside V2HelperRuntime so TUN, DNS,
// fake-ip, cn_split, Tailscale guards, and per-device selectors are preserved.
func BuildConfigWithCustomOutbound(opts CustomOutboundOptions, p vpnprovider.ProviderConfig, secret string) (string, error) {
	if opts.MixedPort <= 0 {
		opts.MixedPort = 17890
	}
	if strings.TrimSpace(opts.APIAddr) == "" {
		opts.APIAddr = "127.0.0.1:19090"
	}
	if strings.TrimSpace(opts.LogLevel) == "" {
		opts.LogLevel = "warning"
	}
	bind := `"127.0.0.1"`
	if opts.AllowLAN {
		bind = `"*"`
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("mixed-port: %d\n", opts.MixedPort))
	b.WriteString(fmt.Sprintf("allow-lan: %t\n", opts.AllowLAN))
	b.WriteString(fmt.Sprintf("bind-address: %s\n", bind))
	b.WriteString("mode: rule\n")
	b.WriteString(fmt.Sprintf("ipv6: %t\n", opts.IPv6))
	b.WriteString(fmt.Sprintf("log-level: %s\n", opts.LogLevel))
	b.WriteString(fmt.Sprintf("external-controller: %s\n", opts.APIAddr))
	if opts.APISecret != "" {
		b.WriteString(fmt.Sprintf("secret: %q\n", opts.APISecret))
	}
	b.WriteString("dns:\n  enable: false\n\n")

	if opts.RejectOnly {
		b.WriteString("proxies: []\n\n")
		b.WriteString("proxy-groups:\n")
		b.WriteString("  - name: \"open-surge-egress\"\n    type: select\n    proxies:\n      - \"REJECT\"\n\n")
	} else {
		p.Secret = secret
		outbound, err := vpnprovider.RenderMihomoOutboundYAML(p)
		if err != nil {
			return "", err
		}
		b.WriteString("proxies:\n")
		b.WriteString(outbound)
		b.WriteString("\nproxy-groups:\n")
		b.WriteString(fmt.Sprintf("  - name: \"open-surge-egress\"\n    type: select\n    proxies:\n      - %q\n      - \"REJECT\"\n\n", p.Name))
	}

	b.WriteString("rules:\n")
	if opts.DirectLAN {
		b.WriteString("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n")
		b.WriteString("  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n")
		b.WriteString("  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n")
		b.WriteString("  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n")
		b.WriteString("  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve\n")
		b.WriteString("  - IP-CIDR6,fd7a:115c:a1e0::/48,DIRECT,no-resolve\n")
	}
	b.WriteString("  - MATCH,open-surge-egress\n")
	return b.String(), nil
}

// ValidateConfigWithBinary writes yamlContent to a 0600 temp file and executes
// `mihomo -d <workDir> -t -f <file>`, removing the temp file immediately.
func ValidateConfigWithBinary(ctx context.Context, mihomoBin, workDir, yamlContent string) error {
	tmpFile, err := os.CreateTemp(workDir, "fw-check-*.yaml")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.WriteString(yamlContent); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	out, err := exec.CommandContext(ctx, mihomoBin, "-d", workDir, "-t", "-f", tmpPath).CombinedOutput()
	if err != nil {
		return fmt.Errorf("mihomo config validation failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// HotReloadConfigAt pushes a new config file path to a running Mihomo controller
// via PUT /configs?force=true without restarting the Gateway process.
func HotReloadConfigAt(ctx context.Context, apiAddr, secret, configPath string) error {
	body, err := json.Marshal(map[string]string{"path": filepath.Clean(configPath)})
	if err != nil {
		return err
	}
	u := "http://" + strings.TrimSpace(apiAddr) + "/configs?force=true"
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("mihomo hot-reload request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("mihomo hot-reload HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

// ReadActiveProxyFromGroup queries GET /proxies/<groupName> and returns the
// currently active outbound name ("now").
func ReadActiveProxyFromGroup(ctx context.Context, apiAddr, secret, groupName string) (string, error) {
	u := "http://" + strings.TrimSpace(apiAddr) + "/proxies/" + url.PathEscape(groupName)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("mihomo readback HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Now string `json:"now"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&parsed); err != nil {
		return "", err
	}
	return strings.TrimSpace(parsed.Now), nil
}
