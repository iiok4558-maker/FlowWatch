package controlapi

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"open-mihomo-gateway/internal/macosnetwork"
)

// RTAdvDSpec defines safe, dynamic macOS rtadvd(8) parameters for single-host
// dual-stack RA takeover. This module never mutates production networks unless
// explicitly invoked after all preflight checks pass.
type RTAdvDSpec struct {
	Interface          string   `json:"interface"`
	Prefix             string   `json:"prefix"`
	RouterLifetimeSec  int      `json:"router_lifetime_sec"` // 0 withdraws default route
	PreferredLifetime  int      `json:"preferred_lifetime_sec"`
	ValidLifetime      int      `json:"valid_lifetime_sec"`
	Preference         string   `json:"preference"` // high | medium | low
	RDNSSAddrs         []string `json:"rdnss_addrs,omitempty"`
	DNSSLDomains       []string `json:"dnssl_domains,omitempty"`
	MTU                int      `json:"mtu,omitempty"`
	AcceptRTAdvCleared bool     `json:"accept_rtadv_cleared"`
}

var rtadvdIfacePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,31}$`)
var rtadvdDomainPattern = regexp.MustCompile(`^[A-Za-z0-9.-]{1,128}$`)

// CheckRAPreflight enforces mandatory safety gates before rtadvd may start:
//  1. Single active LAN interface (no dual-LAN prefix conflict).
//  2. Zero external active RA routers on the LAN (prevents dual-RA races).
//  3. IPv6 forwarding enabled, rtadvd and pfctl present.
//  4. accept_rtadv cleared on managed interface (prevents self-default-route loop).
func CheckRAPreflight(spec RTAdvDSpec, caps macosnetwork.IPv6HostCapabilities) error {
	if !rtadvdIfacePattern.MatchString(strings.TrimSpace(spec.Interface)) {
		return fmt.Errorf("invalid rtadvd interface %q", spec.Interface)
	}
	evaluated := macosnetwork.EvaluateIPv6Capabilities(caps)
	if !evaluated.ReadyForRATakeover {
		return fmt.Errorf("RA takeover preflight blocked: %s", strings.Join(evaluated.Blockers, ", "))
	}
	if !spec.AcceptRTAdvCleared {
		return fmt.Errorf("accept_rtadv must be disabled on managed interface %s to avoid default-route self-hijack", spec.Interface)
	}
	return validateRTAdvDSpec(spec)
}

func validateRTAdvDSpec(spec RTAdvDSpec) error {
	if !rtadvdIfacePattern.MatchString(strings.TrimSpace(spec.Interface)) {
		return fmt.Errorf("invalid rtadvd interface %q", spec.Interface)
	}
	prefix, err := netip.ParsePrefix(strings.TrimSpace(spec.Prefix))
	if err != nil || !prefix.Addr().Is6() || prefix.Addr().Is4In6() || prefix.Bits() != 64 {
		return fmt.Errorf("rtadvd prefix must be a valid IPv6 /64 prefix (got %q)", spec.Prefix)
	}
	if spec.RouterLifetimeSec < 0 || spec.RouterLifetimeSec > 9000 {
		return fmt.Errorf("router_lifetime_sec must be 0..9000 (got %d)", spec.RouterLifetimeSec)
	}
	switch strings.ToLower(strings.TrimSpace(spec.Preference)) {
	case "", "high", "medium", "low":
	default:
		return fmt.Errorf("invalid RA preference %q", spec.Preference)
	}
	for _, raw := range spec.RDNSSAddrs {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
			return fmt.Errorf("invalid RDNSS IPv6 address %q", raw)
		}
	}
	for _, dom := range spec.DNSSLDomains {
		if !rtadvdDomainPattern.MatchString(strings.TrimSpace(dom)) {
			return fmt.Errorf("invalid DNSSL domain %q", dom)
		}
	}
	if spec.MTU != 0 && (spec.MTU < 1280 || spec.MTU > 9000) {
		return fmt.Errorf("invalid RA MTU %d (must be 1280..9000)", spec.MTU)
	}
	return nil
}

// RenderRTAdvDConfig renders a strict KAME/macOS rtadvd.conf block including
// optional RFC 8106 RDNSS/DNSSL options. Passing RouterLifetimeSec=0 produces a
// graceful withdrawal advertisement to clear clients' default routes on rollback.
func RenderRTAdvDConfig(spec RTAdvDSpec) (string, error) {
	if err := validateRTAdvDSpec(spec); err != nil {
		return "", err
	}
	prefix := netip.MustParsePrefix(strings.TrimSpace(spec.Prefix)).Masked()
	pltime := spec.PreferredLifetime
	vltime := spec.ValidLifetime
	if spec.RouterLifetimeSec == 0 {
		pltime = 0
		vltime = 0
	} else {
		if pltime <= 0 {
			pltime = 600
		}
		if vltime <= 0 {
			vltime = 1800
		}
	}
	prefFlag := ""
	switch strings.ToLower(strings.TrimSpace(spec.Preference)) {
	case "high":
		prefFlag = "h"
	case "low":
		prefFlag = "l"
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("%s:\\\n", spec.Interface))
	b.WriteString(fmt.Sprintf("\t:addr=\"%s\":prefixlen#64:\\\n", prefix.Addr().String()))
	b.WriteString(fmt.Sprintf("\t:pltime#%d:vltime#%d:rltime#%d", pltime, vltime, spec.RouterLifetimeSec))
	if prefFlag != "" {
		// macOS 27.0 / KAME rtadvd.conf(5) encodes router preference inside raflags
		// ('h' = high, omitted = medium, 'l' = low). There is no rtpref capability.
		b.WriteString(fmt.Sprintf(":\\\n\t:raflags=\"%s\"", prefFlag))
	}
	if spec.MTU > 0 {
		b.WriteString(fmt.Sprintf(":\\\n\t:mtu#%d", spec.MTU))
	}
	if len(spec.RDNSSAddrs) > 0 {
		// macOS 27.0 rtadvd.conf(5): rdnssaddrs is an integer count; addresses use
		// indexed rdnssaddr0, rdnssaddr1, ... (or rdnssaddr for a single entry).
		rdnssLife := max(vltime, 300)
		b.WriteString(fmt.Sprintf(":\\\n\t:rdnssaddrs#%d:rdnsslifetime#%d", len(spec.RDNSSAddrs), rdnssLife))
		for i, addr := range spec.RDNSSAddrs {
			if len(spec.RDNSSAddrs) == 1 {
				b.WriteString(fmt.Sprintf(":rdnssaddr=\"%s\"", strings.TrimSpace(addr)))
			} else {
				b.WriteString(fmt.Sprintf(":rdnssaddr%d=\"%s\"", i, strings.TrimSpace(addr)))
			}
		}
	}
	if len(spec.DNSSLDomains) > 0 {
		// macOS 27.0 rtadvd.conf(5): dnssldomains is an integer count; domains use
		// indexed dnssldomain0, dnssldomain1, ... (or dnssldomain for a single entry).
		dnsslLife := max(vltime, 300)
		b.WriteString(fmt.Sprintf(":\\\n\t:dnssldomains#%d:dnssllifetime#%d", len(spec.DNSSLDomains), dnsslLife))
		for i, dom := range spec.DNSSLDomains {
			if len(spec.DNSSLDomains) == 1 {
				b.WriteString(fmt.Sprintf(":dnssldomain=\"%s\"", strings.TrimSpace(dom)))
			} else {
				b.WriteString(fmt.Sprintf(":dnssldomain%d=\"%s\"", i, strings.TrimSpace(dom)))
			}
		}
	}
	b.WriteString(":\n")
	return b.String(), nil
}

// RenderRTAdvDWithdrawal returns the mandatory rollback RA config with
// router_lifetime=0, pltime=0, vltime=0 so clients drop M6 immediately.
func RenderRTAdvDWithdrawal(iface, prefix string) (string, error) {
	return RenderRTAdvDConfig(RTAdvDSpec{
		Interface:         iface,
		Prefix:            prefix,
		RouterLifetimeSec: 0,
		PreferredLifetime: 0,
		ValidLifetime:     0,
		Preference:        "low",
	})
}
