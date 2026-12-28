package gateway

import (
	"context"
	"errors"
	"strings"
	"testing"

	"open-mihomo-gateway/internal/config"
)

func TestOS1AResolveEffectiveConfigKeepsRuntimeEndpointOutOfDesiredConfig(t *testing.T) {
	cfg := config.Default()
	cfg.UpstreamProxy.Enabled = true
	cfg.UpstreamProxy.Source = config.UpstreamProxySourceVeee
	cfg.UpstreamProxy.Mode = config.UpstreamProxyModeAll
	cfg.UpstreamProxy.Type = "socks5"
	cfg.UpstreamProxy.Server = ""
	cfg.UpstreamProxy.Port = 0
	m := Manager{cfg: cfg, deps: gatewayDeps{
		resolveVeee: func(context.Context) (config.RuntimeProxyEndpoint, error) {
			return config.RuntimeProxyEndpoint{Server: "127.0.0.1", Port: 12345}, nil
		},
	}}
	effective, err := m.resolveEffectiveConfig(context.Background(), m.deps)
	if err != nil {
		t.Fatalf("resolveEffectiveConfig() error = %v", err)
	}
	if effective.UpstreamProxy.RuntimeEndpoint == nil || effective.UpstreamProxy.RuntimeEndpoint.Port != 12345 {
		t.Fatalf("effective runtime endpoint = %#v", effective.UpstreamProxy.RuntimeEndpoint)
	}
	if m.cfg.UpstreamProxy.RuntimeEndpoint != nil {
		t.Fatalf("desired config was mutated")
	}
}

func TestOS1AResolveEffectiveConfigBlocksBeforeDataPlaneWhenVeeeUnavailable(t *testing.T) {
	cfg := config.Default()
	cfg.UpstreamProxy.Enabled = true
	cfg.UpstreamProxy.Source = config.UpstreamProxySourceVeee
	cfg.UpstreamProxy.Mode = config.UpstreamProxyModeAll
	cfg.UpstreamProxy.Type = "socks5"
	m := Manager{cfg: cfg, deps: gatewayDeps{
		resolveVeee: func(context.Context) (config.RuntimeProxyEndpoint, error) {
			return config.RuntimeProxyEndpoint{}, errors.New("HEALTH_FAILED")
		},
	}}
	_, err := m.resolveEffectiveConfig(context.Background(), m.deps)
	if err == nil || !strings.Contains(err.Error(), "Veee upstream is not ready") {
		t.Fatalf("resolveEffectiveConfig() error = %v", err)
	}
	if strings.Contains(err.Error(), "12345") {
		t.Fatalf("error exposed runtime port: %v", err)
	}
}
