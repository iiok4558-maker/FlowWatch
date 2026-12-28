package pf

import (
	"bytes"
	"text/template"

	"open-mihomo-gateway/internal/config"
)

const anchorTemplate = `{{ if .SelectiveL2 }}table <fw_selected_v4> persist
nat on {{ .UpstreamInterface }} from <fw_selected_v4> to ! {{ .LanCIDR }} -> ({{ .UpstreamInterface }})
{{ if .DNSEnabled }}rdr on {{ .UpstreamInterface }} proto { tcp, udp } from <fw_selected_v4> to any port 53 -> 127.0.0.1 port 1053
{{ end }}
pass in quick on {{ .UpstreamInterface }} from <fw_selected_v4> to any keep state
pass out all
{{ else if .SameLAN }}nat on {{ .UpstreamInterface }} from {{ .LanCIDR }} to ! {{ .LanCIDR }} -> ({{ .UpstreamInterface }})

pass in all
pass out all
{{ else }}nat on {{ .UpstreamInterface }} from {{ .LanCIDR }} to any -> ({{ .UpstreamInterface }})

pass in all
pass out all
{{ end }}`

type templateData struct {
	UpstreamInterface string
	LanCIDR           string
	SameLAN           bool
	SelectiveL2       bool
	DNSEnabled        bool
}

func RenderAnchor(cfg config.Config) (string, error) {
	lanCIDR, err := cfg.LANPrefix24()
	if err != nil {
		return "", err
	}
	data := templateData{
		UpstreamInterface: cfg.Gateway.UpstreamInterface,
		LanCIDR:           lanCIDR,
		SameLAN:           cfg.Gateway.SameLAN(),
		SelectiveL2:       cfg.Gateway.SelectiveL2(),
		DNSEnabled:        cfg.DNS.IsEnabled(),
	}

	tmpl, err := template.New("pf-anchor").Parse(anchorTemplate)
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	if err := tmpl.Execute(&out, data); err != nil {
		return "", err
	}
	return out.String(), nil
}
