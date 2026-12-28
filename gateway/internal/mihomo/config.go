package mihomo

import (
	"bytes"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"text/template"

	"open-mihomo-gateway/internal/config"
)

const configTemplate = `mixed-port: {{ .MixedPort }}
allow-lan: {{ not .LocalListeners }}
bind-address: {{ if .LocalListeners }}"127.0.0.1"{{ else }}"*"{{ end }}
mode: rule
ipv6: true
log-level: info
{{ if .TUNEnabled }}
interface-name: {{ .UpstreamInterface }}
{{ end }}

external-controller: {{ .APIAddr }}
{{- if .Secret }}
secret: {{ .Secret }}
{{- end }}

profile:
  store-selected: true

# Use MetaCubeX's documented CDN endpoints instead of the GitHub release URLs
# baked into mihomo. Imported profiles can contain GEOIP/GEOSITE/GEOASN rules,
# and engine validation must not depend on a slow GitHub asset download.
geox-url:
{{ if .GeoIPData }}
  geoip: {{ .GeoIPData }}
  geosite: {{ .GeoSiteData }}
geo-auto-update: false
geodata-mode: true
{{ else }}
  geoip: https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat
  geosite: https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat
  mmdb: https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.metadb
  asn: https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/GeoLite2-ASN.mmdb
{{ end }}

{{ if .DNSEnabled }}
dns:
  enable: true
  listen: {{ if .LocalListeners }}127.0.0.1{{ else }}0.0.0.0{{ end }}:1053
  ipv6: {{ .DNSIPv6 }}
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
{{ if .DualStackFakeIPRange6 }}  fake-ip-range6: {{ .DualStackFakeIPRange6 }}
  fake-ip-ttl: 1
{{ end }}{{ .DNSResolverFields }}
{{ else }}
dns:
  enable: false
{{ end }}

{{ if .TUNEnabled }}
tun:
  enable: true
  stack: {{ .TUNStack }}
  inet6-address:
    - fdfe:dcba:9876::1/126
  inet4-address:
    - 198.19.0.1/30
{{ if .TUNDevice }}  device: {{ .TUNDevice }}
{{ end }}  auto-route: {{ .TUNAutoRoute }}
  auto-detect-interface: {{ .TUNAutoDetectInterface }}
  strict-route: {{ .TUNStrictRoute }}
{{ if .DNSEnabled }}  dns-hijack:
    - any:53
{{ end }}  route-exclude-address:
    - {{ .LANPrefix }}
    - fe80::/10
    - ff00::/8
{{ range .LANIPv6Prefixes }}    - {{ . }}
{{ end }}
    - 127.0.0.0/8
    - 10.0.0.0/8
    - 172.16.0.0/12
    - 192.168.0.0/16
    - 224.0.0.0/4
    - 255.255.255.255/32

{{ end }}
{{ .PolicySections }}
`

func RenderConfig(cfg config.Config) (string, error) {
	tmpl, err := template.New("mihomo").Parse(configTemplate)
	if err != nil {
		return "", err
	}
	data, err := newTemplateData(cfg)
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	if err := tmpl.Execute(&out, data); err != nil {
		return "", err
	}
	return out.String(), nil
}

type templateData struct {
	config.MihomoConfig
	LocalListeners         bool
	DNSEnabled             bool
	DNSIPv6                bool
	GeoIPData              string
	GeoSiteData            string
	TUNEnabled             bool
	TUNDevice              string
	TUNStack               string
	TUNAutoRoute           bool
	TUNAutoDetectInterface bool
	TUNStrictRoute         bool
	UpstreamInterface      string
	LANPrefix              string
	LANIPv6Prefixes        []string
	DualStackFakeIPRange6  string
	UpstreamProxy          config.UpstreamProxyConfig
	DNSResolverFields      string
	PolicySections         string
}

func newTemplateData(cfg config.Config) (templateData, error) {
	lanPrefix, err := cfg.LANPrefix()
	if err != nil {
		return templateData{}, err
	}
	var imported *importedProfile
	geoIPData := ""
	geoSiteData := ""
	dnsResolverFields := defaultDNSResolverFieldsYAML
	if cfg.UpstreamProxy.VeeeCNSplit() {
		runtimeHome := filepath.Dir(cfg.Mihomo.Config)
		geoIPData = filepath.Join(runtimeHome, "geoip.dat")
		geoSiteData = filepath.Join(runtimeHome, "geosite.dat")
		dnsResolverFields = cnSplitDNSResolverFields
	} else if cfg.UpstreamProxy.ManagedGlobal() && cfg.UpstreamProxy.Source == config.UpstreamProxySourceProvider {
		// Full proxy mode has no domestic exception or staged GeoSite data.
		dnsResolverFields = providerDNSResolverFields
	}
	if cfg.Mihomo.ProfileMode == config.MihomoProfileModeImported {
		loaded, err := loadImportedProfile(cfg.Mihomo.Profile)
		if err != nil {
			return templateData{}, err
		}
		imported = &loaded
		dnsResolverFields = loaded.dnsResolverFields
	}
	policySections, err := renderPolicySections(cfg, imported)
	if err != nil {
		return templateData{}, err
	}
	lanV6Prefixes := lanIPv6Prefixes(cfg.Gateway.UpstreamInterface)
	dualStackFakeIP6 := ""
	if cfg.IPv6.Enabled && cfg.IPv6.Mode == config.IPv6ModeDualStack {
		fake6 := cfg.IPv6.FakeIPRange
		if fake6 == "" {
			fake6 = config.DefaultIPv6FakeIPRange
		}
		protected := append([]string{cfg.IPv6.TUNAddress}, lanV6Prefixes...)
		if err := CheckFakeIPv6Overlaps(fake6, protected); err != nil {
			return templateData{}, err
		}
		dualStackFakeIP6 = fake6
	}
	transparent := cfg.Transparent
	return templateData{
		MihomoConfig:           cfg.Mihomo,
		LocalListeners:         cfg.UpstreamProxy.Source == config.UpstreamProxySourceProvider,
		DNSEnabled:             cfg.DNS.IsEnabled(),
		DNSIPv6:                cfg.IPv6.EffectiveDNSIPv6(),
		GeoIPData:              geoIPData,
		GeoSiteData:            geoSiteData,
		TUNEnabled:             transparent.TUNEnabled(),
		TUNDevice:              transparent.TUNDevice,
		TUNStack:               transparent.TUNStack,
		TUNAutoRoute:           transparent.TUNAutoRoute,
		TUNAutoDetectInterface: transparent.TUNAutoDetectInterface,
		TUNStrictRoute:         transparent.TUNStrictRoute,
		UpstreamInterface:      cfg.Gateway.UpstreamInterface,
		LANPrefix:              lanPrefix,
		LANIPv6Prefixes:        lanV6Prefixes,
		DualStackFakeIPRange6:  dualStackFakeIP6,
		UpstreamProxy:          cfg.UpstreamProxy,
		DNSResolverFields:      indentYAMLBlock(dnsResolverFields, "  "),
		PolicySections:         policySections,
	}, nil
}

// Only bootstrap, proxy hostnames and domestic lookups use local resolvers.
// Keep uncategorized real DNS queries (including non-A queries) on the proxy.
const providerDNSResolverFields = `default-nameserver:
  - 223.5.5.5
  - 119.29.29.29
proxy-server-nameserver:
  - 223.5.5.5
  - 119.29.29.29
nameserver:
  - "https://1.1.1.1/dns-query#open-surge-egress"`

const cnSplitDNSResolverFields = providerDNSResolverFields + `
nameserver-policy:
  "geosite:cn": ["223.5.5.5", "119.29.29.29"]
fake-ip-filter:
  - "*.lan"
  - "*.local"
  - "localhost.ptlogin2.qq.com"
  - "time.*.com"
  - "ntp.*.com"`

func indentYAMLBlock(value, indent string) string {
	lines := strings.Split(strings.TrimRight(value, "\n"), "\n")
	for i := range lines {
		lines[i] = indent + lines[i]
	}
	return strings.Join(lines, "\n")
}

// LANIPv6Addresses returns the current native unicast addresses with prefix lengths.
func LANIPv6Addresses(name string) []netip.Prefix {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, addr := range addrs {
		p, err := netip.ParsePrefix(addr.String())
		if err == nil && p.Addr().Is6() && !p.Addr().Is4In6() && p.Addr().IsGlobalUnicast() && p.Masked().Addr().IsGlobalUnicast() {
			out = append(out, p)
		}
	}
	return out
}

func lanIPv6Prefixes(name string) []string {
	seen := map[netip.Prefix]bool{}
	var out []string
	for _, p := range LANIPv6Addresses(name) {
		prefix := p.Masked()
		if !seen[prefix] {
			seen[prefix] = true
			out = append(out, prefix.String())
		}
	}
	return out
}
