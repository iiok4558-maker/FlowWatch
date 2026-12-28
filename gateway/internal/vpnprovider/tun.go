package vpnprovider

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

type NetworkInterface struct {
	Name      string
	Flags     net.Flags
	Addresses []string
}

type InterfaceLister func(context.Context) ([]NetworkInterface, error)

// TUNEgressVerifier must prove that traffic is sent through info.Interface to
// an expected VPN egress, with fallback through another interface ruled out.
// It reports only capabilities established by that verification. It must
// honor context cancellation and must not reconfigure system networking.
type TUNEgressVerifier func(ctx context.Context, info TUNInfo) (ProtocolCapabilities, error)

type TUNProvider struct {
	RunCommand     CommandRunner
	ListInterfaces InterfaceLister
	// OwnInterfaces must include FlowWatch's runtime TUN names when it is
	// running with custom interface addresses.
	OwnInterfaces []string
	// PeerAddresses are known outer VPN transport endpoints. A route to one
	// through the candidate or a FlowWatch TUN is a recursion risk.
	PeerAddresses []netip.Addr
	VerifyEgress  TUNEgressVerifier
	Timeout       time.Duration
}

func (p TUNProvider) Describe(ctx context.Context) (Descriptor, error) {
	ds, err := p.DescribeAll(ctx)
	return ds[0], err
}

func (p TUNProvider) Resolve(ctx context.Context) (Descriptor, error) {
	return resolve(p.Describe(ctx))
}

func (p TUNProvider) DescribeAll(ctx context.Context) ([]Descriptor, error) {
	if err := ctx.Err(); err != nil {
		return tunInspectionFailed(fmt.Errorf("inspect VPN tunnels: %w", err))
	}
	list := p.ListInterfaces
	if list == nil {
		list = listInterfaces
	}
	interfaces, err := list(ctx)
	if err != nil {
		return tunInspectionFailed(fmt.Errorf("list network interfaces: %w", err))
	}
	run := p.RunCommand
	if run == nil {
		run = runCommand
	}
	routes, err := readRoutes(ctx, run)
	if err != nil {
		return tunInspectionFailed(err)
	}

	own := make(map[string]bool, len(p.OwnInterfaces))
	for _, name := range p.OwnInterfaces {
		own[name] = true
	}
	for _, iface := range interfaces {
		if isUTUN(iface.Name) && hasAddressIn(iface, flowWatchRanges) {
			own[iface.Name] = true
		}
	}

	var excluded []string
	var candidates []TUNInfo
	for _, iface := range interfaces {
		if own[iface.Name] || iface.Name == "utun0" || isVirtualLAN(iface.Name) ||
			isUTUN(iface.Name) && isTailscale(iface, routes) {
			excluded = append(excluded, iface.Name)
			continue
		}
		if !isUTUN(iface.Name) || iface.Flags&net.FlagUp == 0 {
			continue
		}
		info := TUNInfo{Interface: iface.Name, Addresses: append([]string(nil), iface.Addresses...)}
		info.MatchedRoutes, info.DefaultRoute = tunnelRoutes(iface, routes)
		if len(info.MatchedRoutes) == 0 {
			excluded = append(excluded, iface.Name)
			continue
		}
		info.IsLoopRisk = hasLoopRisk(info, routes, own, p.PeerAddresses)
		candidates = append(candidates, info)
	}
	sort.Strings(excluded)

	var ds []Descriptor
	for _, info := range candidates {
		info.ExcludedInterfaces = append([]string(nil), excluded...)
		d := p.describeCandidate(ctx, info)
		ds = append(ds, d)
	}
	if len(ds) == 0 {
		info := TUNInfo{
			ExcludedInterfaces: excluded,
			VerificationStatus: VerificationStatusNoExternalVPNTUN,
			Reason:             "No external VPN tunnel with a usable default or split route was found",
		}
		ds = append(ds, tunDescriptor(info))
	}
	sort.Slice(ds, func(i, j int) bool {
		a, b := ds[i], ds[j]
		if a.Available != b.Available {
			return a.Available
		}
		if a.TUN.IsLoopRisk != b.TUN.IsLoopRisk {
			return !a.TUN.IsLoopRisk
		}
		if a.TUN.DefaultRoute != b.TUN.DefaultRoute {
			return a.TUN.DefaultRoute
		}
		return a.Endpoint.Interface < b.Endpoint.Interface
	})
	return ds, ctx.Err()
}

func tunInspectionFailed(err error) ([]Descriptor, error) {
	info := TUNInfo{
		VerificationStatus: VerificationStatusUnverifiedExternalTUN,
		Reason:             "External VPN tunnel inspection did not complete",
	}
	return []Descriptor{tunDescriptor(info)}, err
}

func tunDescriptor(info TUNInfo) Descriptor {
	id := "system_tun"
	if info.Interface != "" {
		id += "/" + info.Interface
	}
	return Descriptor{
		ID: id, Name: "System VPN TUN", Kind: ProviderKindTUN, Source: "system_tun",
		State: ProviderStateUnavailable, Endpoint: Endpoint{Interface: info.Interface},
		TUN: &info, Detail: info.Reason,
	}
}

func (p TUNProvider) describeCandidate(ctx context.Context, info TUNInfo) Descriptor {
	info.VerificationStatus = VerificationStatusUnverifiedExternalTUN
	info.Reason = "External tunnel routes found without independent egress verification"
	if info.IsLoopRisk {
		info.Reason = "VPN route or transport peer can recurse through a managed tunnel"
		return tunDescriptor(info)
	}
	if p.VerifyEgress == nil || ctx.Err() != nil {
		return tunDescriptor(info)
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// Give the verifier its own slices so the inspection snapshot stays intact.
	probeInfo := info
	probeInfo.Addresses = append([]string(nil), info.Addresses...)
	probeInfo.MatchedRoutes = append([]string(nil), info.MatchedRoutes...)
	probeInfo.ExcludedInterfaces = append([]string(nil), info.ExcludedInterfaces...)
	caps, err := p.VerifyEgress(probeCtx, probeInfo)
	if err != nil || probeCtx.Err() != nil || !(caps.TCP || caps.UDP) || !(caps.IPv4 || caps.IPv6) {
		info.Reason = "External tunnel egress verification did not succeed"
		return tunDescriptor(info)
	}
	info.Reason = "External VPN egress verified through " + info.Interface
	info.VerificationStatus = VerificationStatusVerifiedEgress
	d := tunDescriptor(info)
	d.State, d.Available, d.VerifiedAt = ProviderStateReady, true, time.Now().UTC()
	d.Capabilities, d.EgressSummary = caps, info.Reason
	return d
}

func listInterfaces(ctx context.Context) ([]NetworkInterface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	result := make([]NetworkInterface, 0, len(ifaces))
	for _, iface := range ifaces {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		info := NetworkInterface{Name: iface.Name, Flags: iface.Flags}
		// Address assignments are only needed for utun identification.
		if isUTUN(iface.Name) {
			addresses, err := iface.Addrs()
			if err != nil {
				return nil, err
			}
			for _, addr := range addresses {
				info.Addresses = append(info.Addresses, addr.String())
			}
		}
		result = append(result, info)
	}
	return result, nil
}

func isUTUN(name string) bool {
	suffix, ok := strings.CutPrefix(name, "utun")
	if !ok || suffix == "" {
		return false
	}
	for _, digit := range suffix {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

func isVirtualLAN(name string) bool {
	return strings.HasPrefix(name, "vmenet") || strings.HasPrefix(name, "bridge") || strings.HasPrefix(name, "vmnet")
}

var (
	flowWatchRanges = []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("fdfe:dcba:9876::/48")}
	tailscaleRanges = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48")}
	tailscaleDNS    = netip.MustParseAddr("100.100.100.100")
)

func hasAddressIn(iface NetworkInterface, prefixes []netip.Prefix) bool {
	for _, raw := range iface.Addresses {
		host, _, _ := strings.Cut(raw, "/")
		ip, err := netip.ParseAddr(host)
		if err != nil {
			continue
		}
		for _, prefix := range prefixes {
			if prefix.Contains(ip.WithZone("").Unmap()) {
				return true
			}
		}
	}
	return false
}

func isTailscale(iface NetworkInterface, routes []route) bool {
	if hasAddressIn(iface, tailscaleRanges) {
		return true
	}
	for _, r := range routes {
		if r.iface == iface.Name && (r.dst == netip.PrefixFrom(tailscaleDNS, 32) ||
			r.dst == tailscaleRanges[0] || r.dst == tailscaleRanges[1]) {
			return true
		}
	}
	return false
}

type route struct {
	dst                 netip.Prefix
	iface, flags, label string
	gateway             netip.Addr
}

func readRoutes(ctx context.Context, run CommandRunner) ([]route, error) {
	var result []route
	for _, family := range []string{"inet", "inet6"} {
		out, err := run(ctx, "/usr/sbin/netstat", "-rn", "-f", family)
		if err != nil {
			return nil, fmt.Errorf("read %s routing table: %w", family, err)
		}
		routes, err := parseRoutes(string(out), family == "inet6")
		if err != nil {
			return nil, fmt.Errorf("parse %s routing table: %w", family, err)
		}
		result = append(result, routes...)
	}
	return result, nil
}

func parseRoutes(output string, ipv6 bool) ([]route, error) {
	var routes []route
	netif := -1
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[0] == "Destination" && fields[1] == "Gateway" && fields[2] == "Flags" {
			for i, field := range fields {
				if field == "Netif" {
					netif = i
					break
				}
			}
			continue
		}
		if netif < 0 || len(fields) <= netif {
			continue
		}
		dst, ok := routePrefix(fields[0], ipv6)
		if !ok || !strings.Contains(fields[2], "U") || strings.ContainsAny(fields[2], "BR") {
			continue
		}
		gw, _ := netip.ParseAddr(fields[1])
		routes = append(routes, route{dst: dst, iface: fields[netif], flags: fields[2], label: fields[0], gateway: gw})
	}
	// macOS omits the header for an empty address-family table.
	if netif < 0 && strings.TrimSpace(output) != "Routing tables" {
		return nil, errors.New("missing Netif routing table header")
	}
	return routes, nil
}

func routePrefix(raw string, ipv6 bool) (netip.Prefix, bool) {
	if raw == "default" {
		if ipv6 {
			return netip.PrefixFrom(netip.IPv6Unspecified(), 0), true
		}
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0), true
	}
	host, mask, hasMask := strings.Cut(raw, "/")
	host, _, _ = strings.Cut(host, "%")
	bits := -1
	if hasMask {
		var err error
		bits, err = strconv.Atoi(mask)
		if err != nil || bits < 0 {
			return netip.Prefix{}, false
		}
	}
	// Darwin abbreviates IPv4 routes, e.g. 128/1 and 10.22/16.
	if !ipv6 {
		parts := strings.Split(host, ".")
		if len(parts) < 4 {
			if bits < 0 {
				bits = len(parts) * 8
			}
			host += strings.Repeat(".0", 4-len(parts))
		}
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Is6() != ipv6 {
		return netip.Prefix{}, false
	}
	if bits < 0 {
		bits = ip.BitLen()
	}
	prefix := netip.PrefixFrom(ip, bits).Masked()
	return prefix, prefix.IsValid()
}

func tunnelRoutes(iface NetworkInterface, routes []route) ([]string, bool) {
	var matched []string
	seen := make(map[netip.Prefix]bool)
	defaultRoute := false
	for _, r := range routes {
		if r.iface != iface.Name || seen[r.dst] || strings.Contains(r.flags, "I") || !isVPNRoute(r.dst) {
			continue
		}
		// Cloned host routes and host routes for the interface's own
		// addresses do not establish a routed VPN destination.
		if r.dst.Bits() == r.dst.Addr().BitLen() &&
			(strings.Contains(r.flags, "W") || hasAddressIn(iface, []netip.Prefix{r.dst})) {
			continue
		}
		seen[r.dst] = true
		matched = append(matched, r.label)
		defaultRoute = defaultRoute || r.dst.Bits() == 0
	}
	for _, pair := range [][2]string{{"0.0.0.0/1", "128.0.0.0/1"}, {"::/1", "8000::/1"}} {
		defaultRoute = defaultRoute || seen[netip.MustParsePrefix(pair[0])] && seen[netip.MustParsePrefix(pair[1])]
	}
	sort.Strings(matched)
	return matched, defaultRoute
}

func isVPNRoute(dst netip.Prefix) bool {
	if dst.Bits() <= 1 {
		return true
	}
	return dst.Addr().IsGlobalUnicast()
}

func hasLoopRisk(info TUNInfo, routes []route, own map[string]bool, peers []netip.Addr) bool {
	for _, r := range routes {
		if r.iface != info.Interface || !r.gateway.IsValid() {
			continue
		}
		if zone := r.gateway.Zone(); zone != "" {
			if own[zone] {
				return true
			}
			continue
		}
		if !r.gateway.IsLinkLocalUnicast() && hasBestRouteThrough(r.gateway, routes, own, "") {
			return true
		}
	}
	for _, peer := range peers {
		if hasBestRouteThrough(peer, routes, own, info.Interface) {
			return true
		}
	}
	return false
}

func hasBestRouteThrough(ip netip.Addr, routes []route, own map[string]bool, candidate string) bool {
	ip = ip.WithZone("").Unmap()
	best := -1
	risk := false
	for _, r := range routes {
		bits := r.dst.Bits()
		if bits < best || strings.Contains(r.flags, "I") || !r.dst.Contains(ip) {
			continue
		}
		if bits > best {
			best, risk = bits, false
		}
		risk = risk || own[r.iface] || r.iface == candidate
	}
	return risk
}

var _ Provider = TUNProvider{}
