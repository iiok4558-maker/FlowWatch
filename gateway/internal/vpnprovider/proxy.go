package vpnprovider

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"open-mihomo-gateway/internal/veee"
)

type probeConfig struct {
	probeRealUDP      bool
	directIPv6        string
	expectedIPv4      string
	forceProbe        bool
	disableProbeCache bool
	udpDNSAddr        string
	udpSTUNAddr       string
	lookupIPv6ASN     func(context.Context, string) (string, string, error)
}

type capabilityCacheKey struct {
	endpoint     string
	providerID   string
	directIPv6   string
	expectedIPv4 string
	probeRealUDP bool
}

type capabilityCacheEntry struct {
	expires time.Time
	caps    ProtocolCapabilities
	detail  string
}

var (
	capabilityCacheMu sync.Mutex
	capabilityCache   = map[capabilityCacheKey]capabilityCacheEntry{}
	ipv6ProbeRootCAs  *x509.CertPool
)

const (
	defaultUDPProbeDNS  = "1.1.1.1:53"
	defaultUDPProbeSTUN = "162.159.207.0:3478"
	stunMagicCookie     = 0x2112A442
)

// SOCKS5Provider tests a configured endpoint with a no-auth SOCKS5 greeting.
type SOCKS5Provider struct {
	Endpoint    Endpoint
	DialContext DialContextFunc
	Timeout     time.Duration
	// UDP enables the advertised UDP ASSOCIATE capability for a known provider.
	// The greeting checks TCP and authentication only.
	UDP               bool
	ProbeUDP          bool
	DirectIPv6        string
	ExpectedIPv4      string
	ForceProbe        bool
	DisableProbeCache bool
	UDPProbeDNS       string
	UDPProbeSTUN      string
	LookupIPv6ASN     func(context.Context, string) (string, string, error)
}

func (p SOCKS5Provider) Describe(ctx context.Context) (Descriptor, error) {
	d := proxyDescriptor("SOCKS5", ProviderKindSOCKS5, "manual_socks5", p.Endpoint)
	cfg := probeConfig{
		probeRealUDP:      p.ProbeUDP,
		directIPv6:        p.DirectIPv6,
		expectedIPv4:      p.ExpectedIPv4,
		forceProbe:        p.ForceProbe,
		disableProbeCache: p.DisableProbeCache,
		udpDNSAddr:        p.UDPProbeDNS,
		udpSTUNAddr:       p.UDPProbeSTUN,
		lookupIPv6ASN:     p.LookupIPv6ASN,
	}
	return probeProxyWithConfig(ctx, d, p.DialContext, p.Timeout, p.UDP, cfg)
}

func (p SOCKS5Provider) Resolve(ctx context.Context) (Descriptor, error) {
	return resolve(p.Describe(ctx))
}

// HTTPProvider tests an explicit endpoint, or reads enabled macOS HTTP and
// HTTPS proxy settings when Endpoint is zero. Its probe checks TCP reachability.
type HTTPProvider struct {
	Endpoint    Endpoint
	RunCommand  CommandRunner
	DialContext DialContextFunc
	Timeout     time.Duration
}

func (p HTTPProvider) Describe(ctx context.Context) (Descriptor, error) {
	ds, err := p.DescribeAll(ctx)
	for _, d := range ds {
		if d.Available {
			return d, err
		}
	}
	return ds[0], err
}

func (p HTTPProvider) Resolve(ctx context.Context) (Descriptor, error) {
	return resolve(p.Describe(ctx))
}

func (p HTTPProvider) DescribeAll(ctx context.Context) ([]Descriptor, error) {
	if p.Endpoint != (Endpoint{}) {
		d, err := p.describeEndpoint(ctx, p.Endpoint)
		return []Descriptor{d}, err
	}
	proxies, err := readSystemProxies(ctx, p.RunCommand)
	if len(proxies.http) == 0 {
		d := proxyDescriptor("HTTP proxy", ProviderKindHTTP, "manual_http", Endpoint{})
		d.State, d.Detail = ProviderStateDisabled, "No system HTTP or HTTPS proxy is enabled"
		if err != nil {
			d.State, d.Detail = ProviderStateUnknown, "System proxy settings could not be fully inspected"
		}
		return []Descriptor{d}, err
	}
	ds := make([]Descriptor, 0, len(proxies.http))
	for _, endpoint := range proxies.http {
		d, probeErr := p.describeEndpoint(ctx, endpoint)
		ds = append(ds, d)
		err = errors.Join(err, probeErr)
	}
	return ds, err
}

func (p HTTPProvider) describeEndpoint(ctx context.Context, ep Endpoint) (Descriptor, error) {
	return probeProxy(ctx, proxyDescriptor("HTTP proxy", ProviderKindHTTP, "manual_http", ep), p.DialContext, p.Timeout, false)
}

// VeeeAdapter attributes enabled loopback proxy settings to the listening Veee
// process before probing them. It can report SOCKS5 and HTTP independently.
type VeeeAdapter struct {
	RunCommand        CommandRunner
	DialContext       DialContextFunc
	Timeout           time.Duration
	UDP               bool
	DisableUDPProbe   bool
	DirectIPv6        string
	ExpectedIPv4      string
	ForceProbe        bool
	DisableProbeCache bool
	UDPProbeDNS       string
	UDPProbeSTUN      string
	LookupIPv6ASN     func(context.Context, string) (string, string, error)
}

func (a VeeeAdapter) Describe(ctx context.Context) (Descriptor, error) {
	ds, err := a.DescribeAll(ctx)
	for _, d := range ds {
		if d.Available {
			return d, err
		}
	}
	if len(ds) > 0 {
		return ds[0], err
	}
	d := proxyDescriptor("Veee", ProviderKindSOCKS5, "veee", Endpoint{})
	d.State, d.Detail = ProviderStateUnavailable, "No enabled system proxy was attributed to Veee"
	if err != nil {
		d.State, d.Detail = ProviderStateUnknown, "Veee proxy inspection did not complete"
	}
	return d, err
}

func (a VeeeAdapter) Resolve(ctx context.Context) (Descriptor, error) {
	return resolve(a.Describe(ctx))
}

func (a VeeeAdapter) DescribeAll(ctx context.Context) ([]Descriptor, error) {
	settings, err := readSystemProxies(ctx, a.RunCommand)
	ds, probeErr := a.describeAll(ctx, settings)
	return ds, errors.Join(err, probeErr)
}

func (a VeeeAdapter) describeAll(ctx context.Context, settings systemProxies) ([]Descriptor, error) {
	var ds []Descriptor
	var errs []error
	add := func(kind ProviderKind, ep Endpoint) {
		if !ep.validProxy() || !a.ownsListener(ctx, ep) {
			return
		}
		d := proxyDescriptor("Veee", kind, "veee", ep)
		cfg := probeConfig{
			probeRealUDP:      kind == ProviderKindSOCKS5 && a.DialContext == nil && !a.DisableUDPProbe,
			directIPv6:        a.DirectIPv6,
			expectedIPv4:      a.ExpectedIPv4,
			forceProbe:        a.ForceProbe,
			disableProbeCache: a.DisableProbeCache,
			udpDNSAddr:        a.UDPProbeDNS,
			udpSTUNAddr:       a.UDPProbeSTUN,
			lookupIPv6ASN:     a.LookupIPv6ASN,
		}
		d, err := probeProxyWithConfig(ctx, d, a.DialContext, a.Timeout, a.UDP, cfg)
		ds = append(ds, d)
		errs = append(errs, err)
	}
	add(ProviderKindSOCKS5, settings.socks)
	for _, ep := range settings.http {
		add(ProviderKindHTTP, ep)
	}
	return ds, errors.Join(append(errs, ctx.Err())...)
}

func (a VeeeAdapter) ownsListener(ctx context.Context, ep Endpoint) bool {
	host := ep.Host
	if strings.EqualFold(host, "localhost") {
		host = "localhost"
	} else if ip, err := netip.ParseAddr(host); err != nil || !ip.IsLoopback() {
		return false
	}
	run := a.RunCommand
	if run == nil {
		run = runCommand
	}
	out, err := run(ctx, "/usr/sbin/lsof", "-nP", "-a", "-sTCP:LISTEN", "-iTCP@"+net.JoinHostPort(host, strconv.Itoa(ep.Port)), "-Fp")
	if err != nil {
		return false
	}
	pids := make(map[int]struct{})
	for _, line := range strings.Split(string(out), "\n") {
		if pidText, ok := strings.CutPrefix(line, "p"); ok {
			if pid, err := strconv.Atoi(pidText); err == nil && pid > 0 {
				pids[pid] = struct{}{}
			}
		}
	}
	if len(pids) != 1 {
		return false
	}
	for pid := range pids {
		command, err := run(ctx, "/bin/ps", "-p", strconv.Itoa(pid), "-o", "comm=")
		name := filepath.Base(strings.TrimSpace(string(command)))
		return err == nil && len(strings.Fields(name)) == 1 && veee.IsVeeeCommand(name)
	}
	return false
}

func proxyDescriptor(name string, kind ProviderKind, source string, ep Endpoint) Descriptor {
	proto := strings.ToUpper(string(kind))
	if kind == ProviderKindTUN {
		proto = "TUN"
	}
	return Descriptor{
		ID:            source + "/" + string(kind) + "/" + ep.address(),
		Name:          name,
		ServiceKey:    source,
		ProtocolLabel: proto,
		Kind:          kind,
		Source:        source,
		Endpoint:      ep,
	}
}

func probeProxy(ctx context.Context, d Descriptor, dial DialContextFunc, timeout time.Duration, udp bool) (Descriptor, error) {
	return probeProxyWithConfig(ctx, d, dial, timeout, udp, probeConfig{})
}

func probeProxyWithConfig(ctx context.Context, d Descriptor, dial DialContextFunc, timeout time.Duration, udp bool, cfg probeConfig) (Descriptor, error) {
	d.State = ProviderStateUnavailable
	if err := ctx.Err(); err != nil {
		return d, err
	}
	if !d.Endpoint.validProxy() {
		d.Detail = "Proxy endpoint is incomplete or invalid"
		return d, nil
	}
	if cfg.forceProbe && ctx.Err() == nil && !cfg.disableProbeCache {
		// Invalidate stale entries before dialing so a failed forced refresh
		// cannot fall back to an older verified cache entry.
		epAddr := d.Endpoint.address()
		capabilityCacheMu.Lock()
		for k := range capabilityCache {
			if k.endpoint == epAddr || (d.ID != "" && k.providerID == d.ID) {
				delete(capabilityCache, k)
			}
		}
		capabilityCacheMu.Unlock()
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(probeCtx, "tcp", d.Endpoint.address())
	if err != nil {
		d.Detail = "TCP connection to proxy failed"
		return d, ctx.Err()
	}
	defer conn.Close()
	if d.Kind == ProviderKindSOCKS5 {
		// Cancel a blocked greeting immediately, then release the greeting timer
		// before starting longer-lived optional capability probes on this conn.
		stopGreet := context.AfterFunc(probeCtx, func() { _ = conn.Close() })
		err := socksGreeting(conn)
		stopGreet()
		if err != nil {
			d.State, d.Detail = ProviderStateDegraded, err.Error()
			return d, ctx.Err()
		}
		d.Detail = "SOCKS5 no-auth greeting accepted"
	} else {
		stop := context.AfterFunc(probeCtx, func() { _ = conn.Close() })
		err := httpProxyHandshake(conn)
		stop()
		if err != nil {
			d.State, d.Detail = ProviderStateDegraded, err.Error()
			return d, ctx.Err()
		}
		d.Detail = "HTTP proxy protocol handshake accepted"
	}
	if err := ctx.Err(); err != nil {
		return d, err
	}
	if probeCtx.Err() != nil {
		d.Detail = "Proxy probe timed out"
		return d, nil
	}
	d.Capabilities.TCP = true
	d.Capabilities.UDP = d.Kind == ProviderKindSOCKS5 && udp
	if d.Capabilities.UDP {
		d.Capabilities.UDPState = CapabilityStateUnknown
		d.Capabilities.UDPDetail = "UDP enabled by static configuration"
	} else {
		d.Capabilities.UDPState = CapabilityStateUnsupported
	}
	// IPv4 describes proxy access. IPv6 requires an actual remote IPv6 egress IP.
	if peer, ok := conn.RemoteAddr().(*net.TCPAddr); ok && peer.IP != nil {
		d.Capabilities.IPv4 = peer.IP.To4() != nil
	}
	if d.Kind == ProviderKindSOCKS5 {
		canUseCache := !cfg.disableProbeCache && cfg.lookupIPv6ASN == nil && cfg.udpDNSAddr == "" && cfg.udpSTUNAddr == "" && (cfg.probeRealUDP || cfg.directIPv6 != "")
		cacheKey := capabilityCacheKey{
			endpoint:     d.Endpoint.address(),
			providerID:   d.ID,
			directIPv6:   strings.TrimSpace(cfg.directIPv6),
			expectedIPv4: strings.TrimSpace(cfg.expectedIPv4),
			probeRealUDP: cfg.probeRealUDP,
		}
		if canUseCache && !cfg.forceProbe {
			capabilityCacheMu.Lock()
			entry, ok := capabilityCache[cacheKey]
			if ok && !time.Now().Before(entry.expires) {
				delete(capabilityCache, cacheKey)
				ok = false
			}
			capabilityCacheMu.Unlock()
			if ok {
				d.Capabilities.IPv6 = entry.caps.IPv6
				d.Capabilities.IPv6State = entry.caps.IPv6State
				d.Capabilities.IPv6EgressIP = entry.caps.IPv6EgressIP
				d.Capabilities.IPv6EgressASN = entry.caps.IPv6EgressASN
				d.Capabilities.IPv6EgressOrg = entry.caps.IPv6EgressOrg
				d.Capabilities.IPv6EgressLoc = entry.caps.IPv6EgressLoc
				d.Capabilities.IPv6DirectIP = entry.caps.IPv6DirectIP
				d.Capabilities.IPv6LocalISPLeak = entry.caps.IPv6LocalISPLeak
				d.Capabilities.IPv6Detail = entry.caps.IPv6Detail
				d.Capabilities.IPv6CheckedAt = entry.caps.IPv6CheckedAt
				if cfg.probeRealUDP {
					d.Capabilities.UDP = entry.caps.UDP
					d.Capabilities.UDPState = entry.caps.UDPState
					d.Capabilities.UDPRelayAddr = entry.caps.UDPRelayAddr
					d.Capabilities.UDPMappedIP = entry.caps.UDPMappedIP
					d.Capabilities.UDPRTTMs = entry.caps.UDPRTTMs
					d.Capabilities.UDPDetail = entry.caps.UDPDetail
					d.Capabilities.UDPCheckedAt = entry.caps.UDPCheckedAt
				}
				if entry.detail != "" {
					d.Detail += entry.detail
				}
				d.State, d.Available, d.VerifiedAt = ProviderStateReady, true, time.Now().UTC()
				d.EgressSummary = string(d.Kind) + " via " + d.Endpoint.address()
				return d, nil
			}
		}

		var wg sync.WaitGroup
		var v6Res ipv6ProbeResult
		var udpRes udpProbeResult
		// Give optional capability probes dedicated bounded contexts so they do
		// not get cut short by the 2s SOCKS greeting timeout.
		v6Ctx, v6Cancel := context.WithTimeout(ctx, max(timeout, 4*time.Second))
		defer v6Cancel()
		wg.Add(1)
		go func() {
			defer wg.Done()
			v6Res = verifyIPv6Egress(v6Ctx, conn, cfg)
		}()
		if cfg.probeRealUDP {
			udpCtx, udpCancel := context.WithTimeout(ctx, max(timeout, 5*time.Second))
			defer udpCancel()
			wg.Add(1)
			go func() {
				defer wg.Done()
				udpRes = probeSOCKS5UDP(udpCtx, d.Endpoint, dial, cfg)
			}()
		}
		wg.Wait()
		if err := ctx.Err(); err != nil {
			return d, err
		}

		d.Capabilities.IPv6 = v6Res.verified
		d.Capabilities.IPv6State = v6Res.state
		d.Capabilities.IPv6EgressIP = v6Res.egressIP
		d.Capabilities.IPv6EgressASN = v6Res.egressASN
		d.Capabilities.IPv6EgressOrg = v6Res.egressOrg
		d.Capabilities.IPv6EgressLoc = v6Res.egressLoc
		d.Capabilities.IPv6DirectIP = cfg.directIPv6
		d.Capabilities.IPv6LocalISPLeak = v6Res.localISPLeak
		d.Capabilities.IPv6Detail = v6Res.detail
		d.Capabilities.IPv6CheckedAt = time.Now().UTC()
		detailSuffix := ""
		if v6Res.verified {
			detailSuffix += "; IPv6 http_egress OK (" + v6Res.egressIP + ")"
		} else {
			detailSuffix += "; IPv6 " + v6Res.stage + ": " + v6Res.detail
		}
		if cfg.probeRealUDP {
			d.Capabilities.UDP = udpRes.verified
			d.Capabilities.UDPState = udpRes.state
			d.Capabilities.UDPRelayAddr = udpRes.relayAddr
			d.Capabilities.UDPMappedIP = udpRes.mappedIP
			d.Capabilities.UDPRTTMs = udpRes.rttMs
			d.Capabilities.UDPDetail = udpRes.detail
			d.Capabilities.UDPCheckedAt = time.Now().UTC()
			if udpRes.verified {
				detailSuffix += "; UDP relay OK (" + udpRes.mappedIP + ")"
			} else {
				detailSuffix += "; UDP " + udpRes.state + ": " + udpRes.detail
			}
		}
		d.Detail += detailSuffix
		if canUseCache {
			ttl := 2 * time.Minute
			if v6Res.state == CapabilityStateProbeFailed || (cfg.probeRealUDP && udpRes.state == CapabilityStateProbeFailed) {
				ttl = 60 * time.Second
			}
			now := time.Now()
			capabilityCacheMu.Lock()
			for k, v := range capabilityCache {
				if !now.Before(v.expires) || (cfg.forceProbe && (k.endpoint == cacheKey.endpoint || (cacheKey.providerID != "" && k.providerID == cacheKey.providerID))) {
					delete(capabilityCache, k)
				}
			}
			if len(capabilityCache) < 64 {
				capabilityCache[cacheKey] = capabilityCacheEntry{
					expires: now.Add(ttl),
					caps:    d.Capabilities,
					detail:  detailSuffix,
				}
			}
			capabilityCacheMu.Unlock()
		}
	}
	d.State, d.Available, d.VerifiedAt = ProviderStateReady, true, time.Now().UTC()
	d.EgressSummary = string(d.Kind) + " via " + d.Endpoint.address()
	return d, nil
}

type ipv6ProbeResult struct {
	verified     bool
	state        string
	stage        string
	egressIP     string
	egressASN    string
	egressOrg    string
	egressLoc    string
	localISPLeak bool
	detail       string
}

type udpProbeResult struct {
	verified  bool
	state     string
	relayAddr string
	mappedIP  string
	rttMs     int64
	detail    string
}

// verifyIPv6Egress verifies real IPv6 egress rather than trusting a literal
// IPv6 CONNECT alone (some SOCKS5 proxies translate IPv6 targets to IPv4).
func verifyIPv6Egress(ctx context.Context, conn net.Conn, cfg probeConfig) ipv6ProbeResult {
	res := ipv6ProbeResult{state: CapabilityStateProbeFailed, egressASN: "UNKNOWN"}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	rep, ok := socksIPv6Connect(conn)
	if !ok {
		res.stage = "socks_connect"
		if rep != 0 {
			res.state = CapabilityStateUnsupported
			res.detail = fmt.Sprintf("IPv6 CONNECT rejected (rep=%d)", rep)
		} else {
			res.state = CapabilityStateProbeFailed
			res.detail = "IPv6 CONNECT failed"
		}
		return res
	}
	secure := tls.Client(conn, &tls.Config{ServerName: "one.one.one.one", MinVersion: tls.VersionTLS12, RootCAs: ipv6ProbeRootCAs})
	if err := secure.HandshakeContext(ctx); err != nil {
		res.stage = "tls_handshake"
		res.state = CapabilityStateProbeFailed
		res.detail = err.Error()
		return res
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://one.one.one.one/cdn-cgi/trace", nil)
	if err != nil {
		res.stage = "http_egress"
		res.detail = err.Error()
		return res
	}
	req.Close = true
	if err = req.Write(secure); err != nil {
		res.stage = "http_egress"
		res.detail = err.Error()
		return res
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(secure, 32768)), req)
	if err != nil {
		res.stage = "http_egress"
		res.detail = err.Error()
		return res
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		res.stage = "http_egress"
		res.detail = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return res
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		res.stage = "http_egress"
		res.detail = err.Error()
		return res
	}
	trace := parseCloudflareTrace(string(body))
	egressAddr, parseErr := netip.ParseAddr(trace["ip"])
	if parseErr != nil || !egressAddr.IsValid() {
		res.stage = "http_egress"
		res.state = CapabilityStateProbeFailed
		res.detail = "trace response missing valid egress IP"
		return res
	}
	res.egressIP = egressAddr.String()
	res.egressLoc = trace["loc"]
	if egressAddr.Is4() || egressAddr.Is4In6() {
		res.stage = "ipv4_translated"
		res.state = CapabilityStateUnsupported
		res.detail = "IPv6 CONNECT exited via IPv4 " + egressAddr.String()
		return res
	}
	if egressAddr.Zone() != "" || !egressAddr.IsGlobalUnicast() || egressAddr.IsPrivate() {
		res.stage = "invalid_ipv6"
		res.state = CapabilityStateProbeFailed
		res.detail = "egress IPv6 is not global unicast: " + egressAddr.String()
		return res
	}
	directRaw := strings.TrimSpace(cfg.directIPv6)
	if directRaw != "" {
		directAddr, dErr := netip.ParseAddr(directRaw)
		if dErr != nil || !directAddr.Is6() || directAddr.Is4In6() || directAddr.Zone() != "" || !directAddr.IsGlobalUnicast() {
			res.stage = "invalid_direct_baseline"
			res.state = CapabilityStateProbeFailed
			res.detail = "direct IPv6 baseline is invalid: " + directRaw
			return res
		}
		if sameIPv6Prefix64(egressAddr.String(), directAddr.String()) {
			res.stage = "local_isp_leak"
			res.state = CapabilityStateUnsupported
			res.localISPLeak = true
			res.detail = "IPv6 egress matches local ISP /64 prefix (" + egressAddr.String() + ")"
			return res
		}
	}
	lookup := cfg.lookupIPv6ASN
	if lookup == nil {
		lookup = defaultLookupIPv6ASN
	}
	asn, org, lErr := lookup(ctx, egressAddr.String())
	if ctx.Err() != nil {
		res.stage = "cancelled"
		res.state = CapabilityStateProbeFailed
		res.detail = ctx.Err().Error()
		return res
	}
	if lErr != nil || !validASNString(asn) {
		res.stage = "ownership_unknown"
		res.state = CapabilityStateProbeFailed
		res.detail = "IPv6 egress ASN/ownership verification failed"
		if lErr != nil {
			res.detail += ": " + lErr.Error()
		}
		return res
	}
	res.egressASN = strings.TrimSpace(asn)
	res.egressOrg = strings.TrimSpace(org)
	// Never claim verified IPv6 VPN when the egress is inside CN without
	// verified distinct non-local-ISP evidence.
	if strings.EqualFold(res.egressLoc, "CN") && directRaw == "" {
		res.stage = "local_isp_unknown"
		res.state = CapabilityStateProbeFailed
		res.detail = "IPv6 egress resolved to CN without direct baseline comparison"
		return res
	}
	if err := ctx.Err(); err != nil {
		res.stage = "cancelled"
		res.state = CapabilityStateProbeFailed
		res.detail = err.Error()
		return res
	}
	res.verified = true
	res.state = CapabilityStateVerified
	res.stage = "http_egress"
	res.detail = "Verified global IPv6 VPN egress " + egressAddr.String()
	return res
}

func validASNString(asn string) bool {
	s := strings.ToUpper(strings.TrimSpace(asn))
	if !strings.HasPrefix(s, "AS") || len(s) < 3 {
		return false
	}
	digits := s[2:]
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}
	v, err := strconv.ParseUint(digits, 10, 32)
	return err == nil && v >= 1
}

func parseCloudflareTrace(body string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(body, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out
}

func sameIPv6Prefix64(a, b string) bool {
	pa, ea := netip.ParseAddr(strings.TrimSpace(a))
	pb, eb := netip.ParseAddr(strings.TrimSpace(b))
	if ea != nil || eb != nil || !pa.Is6() || !pb.Is6() {
		return false
	}
	if pa == pb {
		return true
	}
	p64a := netip.PrefixFrom(pa, 64).Masked()
	p64b := netip.PrefixFrom(pb, 64).Masked()
	return p64a == p64b
}

func defaultLookupIPv6ASN(ctx context.Context, ip string) (string, string, error) {
	parsed, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || !parsed.Is6() || parsed.Is4In6() || parsed.Zone() != "" || !parsed.IsGlobalUnicast() {
		return "UNKNOWN", "", errors.New("invalid IPv6 for ASN lookup")
	}
	lCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(lCtx, http.MethodGet, "https://ipwho.is/"+parsed.String(), nil)
	if err != nil {
		return "UNKNOWN", "", err
	}
	client := http.Client{
		Timeout:       2 * time.Second,
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return "UNKNOWN", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "UNKNOWN", "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Success    bool `json:"success"`
		Connection struct {
			ASN int    `json:"asn"`
			Org string `json:"org"`
			ISP string `json:"isp"`
		} `json:"connection"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&payload); err != nil {
		return "UNKNOWN", "", err
	}
	if !payload.Success || payload.Connection.ASN <= 0 {
		return "UNKNOWN", "", errors.New("ASN missing in lookup response")
	}
	return fmt.Sprintf("AS%d", payload.Connection.ASN), strings.TrimSpace(firstNonEmptyString(payload.Connection.Org, payload.Connection.ISP)), nil
}

func fetchSOCKS5IPv4Egress(ctx context.Context, ep Endpoint, dial DialContextFunc) (string, error) {
	c, err := dial(ctx, "tcp", ep.address())
	if err != nil {
		return "", err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if err := socksGreeting(c); err != nil {
		return "", err
	}
	target := netip.MustParseAddr("1.1.1.1").As4()
	reqBytes := []byte{5, 1, 0, 1, target[0], target[1], target[2], target[3], 1, 187}
	if n, err := c.Write(reqBytes); err != nil || n != len(reqBytes) {
		return "", errors.New("SOCKS5 IPv4 CONNECT write failed")
	}
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 5 || hdr[1] != 0 || hdr[2] != 0 {
		return "", errors.New("SOCKS5 IPv4 CONNECT failed")
	}
	var sz int64
	switch hdr[3] {
	case 1:
		sz = 4
	case 4:
		sz = 16
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil || l[0] == 0 {
			return "", errors.New("SOCKS5 IPv4 CONNECT atyp length invalid")
		}
		sz = int64(l[0])
	default:
		return "", errors.New("SOCKS5 IPv4 CONNECT invalid atyp")
	}
	if _, err := io.CopyN(io.Discard, c, sz+2); err != nil {
		return "", err
	}
	secure := tls.Client(c, &tls.Config{ServerName: "one.one.one.one", MinVersion: tls.VersionTLS12, RootCAs: ipv6ProbeRootCAs})
	if err := secure.HandshakeContext(ctx); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://one.one.one.one/cdn-cgi/trace", nil)
	if err != nil {
		return "", err
	}
	req.Close = true
	if err := req.Write(secure); err != nil {
		return "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(secure, 32768)), req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	trace := parseCloudflareTrace(string(body))
	ip, err := netip.ParseAddr(trace["ip"])
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return "", errors.New("SOCKS5 IPv4 trace missing valid global IPv4")
	}
	return ip.String(), nil
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// probeSOCKS5UDP performs real end-to-end SOCKS5 UDP relay verification:
// UDP ASSOCIATE + remote DNS query + RFC 8489 STUN Binding Request.
// Control handshake alone never sets verified=true.
func probeSOCKS5UDP(ctx context.Context, ep Endpoint, dial DialContextFunc, cfg probeConfig) udpProbeResult {
	res := udpProbeResult{state: CapabilityStateProbeFailed}
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	tcp, err := dial(ctx, "tcp", ep.address())
	if err != nil {
		res.detail = "UDP control TCP dial failed"
		return res
	}
	defer tcp.Close()
	stop := context.AfterFunc(ctx, func() { _ = tcp.Close() })
	defer stop()
	if err := socksGreeting(tcp); err != nil {
		res.detail = err.Error()
		return res
	}
	if _, err := tcp.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		res.detail = "UDP ASSOCIATE write failed"
		return res
	}
	var hdr [4]byte
	if _, err := io.ReadFull(tcp, hdr[:]); err != nil {
		res.detail = "UDP ASSOCIATE reply incomplete"
		return res
	}
	if hdr[0] != 5 || hdr[1] != 0 || hdr[2] != 0 {
		res.state = CapabilityStateUnsupported
		res.detail = fmt.Sprintf("UDP ASSOCIATE rejected (rep=%d)", hdr[1])
		return res
	}
	var relayAddr string
	switch hdr[3] {
	case 1:
		var addr [6]byte
		if _, err := io.ReadFull(tcp, addr[:]); err != nil {
			res.detail = "UDP ASSOCIATE IPv4 relay address incomplete"
			return res
		}
		ip := net.IP(addr[:4]).String()
		port := binary.BigEndian.Uint16(addr[4:6])
		if ip == "0.0.0.0" {
			ip = ep.Host
		}
		if port == 0 {
			res.state = CapabilityStateUnsupported
			res.detail = "UDP ASSOCIATE returned port 0"
			return res
		}
		relayAddr = net.JoinHostPort(ip, strconv.Itoa(int(port)))
	case 4:
		var addr [18]byte
		if _, err := io.ReadFull(tcp, addr[:]); err != nil {
			res.detail = "UDP ASSOCIATE IPv6 relay address incomplete"
			return res
		}
		ip := net.IP(addr[:16]).String()
		port := binary.BigEndian.Uint16(addr[16:18])
		if ip == "::" {
			ip = ep.Host
		}
		if port == 0 {
			res.state = CapabilityStateUnsupported
			res.detail = "UDP ASSOCIATE returned port 0"
			return res
		}
		relayAddr = net.JoinHostPort(ip, strconv.Itoa(int(port)))
	default:
		res.state = CapabilityStateUnsupported
		res.detail = fmt.Sprintf("UDP ASSOCIATE unsupported atyp=%d", hdr[3])
		return res
	}
	res.relayAddr = relayAddr
	relayParsed, rErr := netip.ParseAddrPort(relayAddr)
	if rErr != nil || relayParsed.Addr().Zone() != "" || relayParsed.Addr().IsMulticast() || relayParsed.Addr().IsUnspecified() || relayParsed.Port() == 0 {
		res.state = CapabilityStateUnsupported
		res.detail = "UDP ASSOCIATE returned untrusted relay address"
		return res
	}
	isLoopbackProxy := strings.EqualFold(ep.Host, "localhost")
	if epAddr, eErr := netip.ParseAddr(ep.Host); eErr == nil && epAddr.IsLoopback() {
		isLoopbackProxy = true
	}
	if isLoopbackProxy && !relayParsed.Addr().IsLoopback() {
		res.state = CapabilityStateUnsupported
		res.detail = "loopback proxy returned non-loopback UDP relay address"
		return res
	}
	expectedV4 := strings.TrimSpace(cfg.expectedIPv4)
	if expectedV4 == "" {
		v4, v4Err := fetchSOCKS5IPv4Egress(ctx, ep, dial)
		if v4Err != nil {
			res.detail = "unable to verify VPN IPv4 egress baseline for UDP: " + v4Err.Error()
			return res
		}
		expectedV4 = v4
	} else if parsed, pErr := netip.ParseAddr(expectedV4); pErr != nil || !parsed.Is4() || !parsed.IsGlobalUnicast() || parsed.IsPrivate() {
		res.detail = "invalid expectedIPv4 baseline for UDP verification"
		return res
	}
	raddr, err := net.ResolveUDPAddr("udp", relayAddr)
	if err != nil {
		res.detail = "invalid UDP relay address"
		return res
	}
	udpConn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		res.detail = "dial UDP relay failed: " + err.Error()
		return res
	}
	defer udpConn.Close()
	udpStop := context.AfterFunc(ctx, func() { _ = udpConn.Close() })
	defer udpStop()
	if dl, ok := ctx.Deadline(); ok {
		_ = udpConn.SetDeadline(dl)
	} else {
		_ = udpConn.SetDeadline(time.Now().Add(3 * time.Second))
	}

	dnsTarget := firstNonEmptyString(cfg.udpDNSAddr, defaultUDPProbeDNS)
	stunTarget := firstNonEmptyString(cfg.udpSTUNAddr, defaultUDPProbeSTUN)
	t0 := time.Now()
	if err := verifySOCKS5UDPDNS(udpConn, dnsTarget); err != nil {
		res.detail = "UDP DNS relay failed: " + err.Error()
		return res
	}
	mappedIP, mismatch, err := verifySOCKS5UDPSTUN(udpConn, stunTarget, expectedV4)
	if err != nil {
		if mismatch {
			res.state = CapabilityStateUnsupported
		}
		res.detail = "UDP STUN relay failed: " + err.Error()
		return res
	}
	if ctx.Err() != nil {
		res.detail = ctx.Err().Error()
		return res
	}
	res.verified = true
	res.state = CapabilityStateVerified
	res.mappedIP = mappedIP
	res.rttMs = time.Since(t0).Milliseconds()
	res.detail = "UDP DNS + STUN relay verified (" + mappedIP + ")"
	return res
}

func encodeSOCKS5UDPDatagram(target string, payload []byte) ([]byte, netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(target)
	if err != nil || !ap.Addr().Is4() {
		return nil, netip.AddrPort{}, fmt.Errorf("invalid IPv4 UDP target %q", target)
	}
	b := make([]byte, 0, 10+len(payload))
	ip4 := ap.Addr().As4()
	b = append(b, 0, 0, 0, 1, ip4[0], ip4[1], ip4[2], ip4[3])
	b = binary.BigEndian.AppendUint16(b, ap.Port())
	b = append(b, payload...)
	return b, ap, nil
}

func decodeSOCKS5UDPDatagram(pkt []byte) (netip.AddrPort, []byte, error) {
	if len(pkt) < 10 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 1 {
		return netip.AddrPort{}, nil, errors.New("unexpected SOCKS5 UDP reply header")
	}
	addr := netip.AddrFrom4([4]byte(pkt[4:8]))
	port := binary.BigEndian.Uint16(pkt[8:10])
	return netip.AddrPortFrom(addr, port), pkt[10:], nil
}

func verifySOCKS5UDPDNS(conn *net.UDPConn, target string) error {
	var txid [2]byte
	if _, err := rand.Read(txid[:]); err != nil {
		return err
	}
	query := []byte{
		txid[0], txid[1], 0x01, 0x00,
		0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		3, 'o', 'n', 'e', 3, 'o', 'n', 'e', 3, 'o', 'n', 'e', 3, 'o', 'n', 'e', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	pkt, wantSrc, err := encodeSOCKS5UDPDatagram(target, query)
	if err != nil {
		return err
	}
	if _, err := conn.Write(pkt); err != nil {
		return err
	}
	var buf [1500]byte
	n, err := conn.Read(buf[:])
	if err != nil {
		return err
	}
	src, body, err := decodeSOCKS5UDPDatagram(buf[:n])
	if err != nil {
		return err
	}
	if src != wantSrc {
		return errors.New("DNS UDP reply source mismatch")
	}
	if err := validateDNSAReply(body, txid, []string{"one", "one", "one", "one"}); err != nil {
		return err
	}
	return nil
}

func readDNSName(msg []byte, offset int) ([]string, int, error) {
	var labels []string
	jumped := false
	nextOffset := offset
	cur := offset
	for hops := 0; hops < 64; hops++ {
		if cur < 0 || cur >= len(msg) {
			return nil, 0, errors.New("DNS name out of bounds")
		}
		l := int(msg[cur])
		if l == 0 {
			if !jumped {
				nextOffset = cur + 1
			}
			return labels, nextOffset, nil
		}
		if l&0xc0 == 0xc0 {
			if cur+1 >= len(msg) {
				return nil, 0, errors.New("truncated DNS compression pointer")
			}
			ptr := ((l & 0x3f) << 8) | int(msg[cur+1])
			if ptr >= len(msg) || ptr == cur {
				return nil, 0, errors.New("invalid DNS compression pointer")
			}
			if !jumped {
				nextOffset = cur + 2
				jumped = true
			}
			cur = ptr
			continue
		}
		if l&0xc0 != 0 || cur+1+l > len(msg) {
			return nil, 0, errors.New("invalid DNS label")
		}
		labels = append(labels, strings.ToLower(string(msg[cur+1:cur+1+l])))
		cur += 1 + l
	}
	return nil, 0, errors.New("DNS compression loop detected")
}

func validateDNSAReply(body []byte, txid [2]byte, wantLabels []string) error {
	if len(body) < 12 || body[0] != txid[0] || body[1] != txid[1] {
		return errors.New("DNS UDP reply mismatch")
	}
	flags := binary.BigEndian.Uint16(body[2:4])
	if flags&0x8000 == 0 || flags&0x0200 != 0 || flags&0x000f != 0 {
		return errors.New("DNS UDP reply invalid flags or error rcode")
	}
	qdcount := int(binary.BigEndian.Uint16(body[4:6]))
	ancount := int(binary.BigEndian.Uint16(body[6:8]))
	if qdcount != 1 || ancount < 1 {
		return errors.New("DNS UDP reply missing question or answer")
	}
	qlabels, idx, err := readDNSName(body, 12)
	if err != nil || idx+4 > len(body) {
		return errors.New("DNS UDP question malformed")
	}
	if len(qlabels) != len(wantLabels) {
		return errors.New("DNS UDP question name mismatch")
	}
	for i := range wantLabels {
		if qlabels[i] != wantLabels[i] {
			return errors.New("DNS UDP question name mismatch")
		}
	}
	qtype := binary.BigEndian.Uint16(body[idx : idx+2])
	qclass := binary.BigEndian.Uint16(body[idx+2 : idx+4])
	idx += 4
	if qtype != 1 || qclass != 1 {
		return errors.New("DNS UDP question type/class mismatch")
	}
	validA := false
	dnsNameKey := func(labels []string) string {
		var b strings.Builder
		for _, l := range labels {
			b.WriteString(strconv.Itoa(len(l)))
			b.WriteByte(':')
			b.WriteString(l)
			b.WriteByte(';')
		}
		return b.String()
	}
	acceptedNames := map[string]bool{dnsNameKey(wantLabels): true}
	for i := 0; i < ancount; i++ {
		owner, next, err := readDNSName(body, idx)
		if err != nil || next+10 > len(body) {
			return errors.New("DNS UDP answer record truncated")
		}
		rtype := binary.BigEndian.Uint16(body[next : next+2])
		rclass := binary.BigEndian.Uint16(body[next+2 : next+4])
		rdlen := int(binary.BigEndian.Uint16(body[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdlen > len(body) {
			return errors.New("DNS UDP answer rdata truncated")
		}
		ownerKey := dnsNameKey(owner)
		if rclass == 1 && acceptedNames[ownerKey] {
			if rtype == 5 {
				// CNAME target must consume exactly rdlen bytes.
				targetLabels, cEnd, cErr := readDNSName(body, rdataStart)
				if cErr != nil || len(targetLabels) == 0 || cEnd != rdataStart+rdlen {
					return errors.New("DNS UDP CNAME record malformed")
				}
				acceptedNames[dnsNameKey(targetLabels)] = true
			} else if rtype == 1 {
				if rdlen != 4 {
					return errors.New("DNS UDP A record invalid length")
				}
				validA = true
			}
		}
		idx = rdataStart + rdlen
	}
	if !validA {
		return errors.New("DNS UDP reply contained no valid A record matching question")
	}
	return nil
}

func verifySOCKS5UDPSTUN(conn *net.UDPConn, target, expectedIPv4 string) (string, bool, error) {
	var req [20]byte
	binary.BigEndian.PutUint16(req[0:2], 0x0001) // Binding Request
	binary.BigEndian.PutUint16(req[2:4], 0)
	binary.BigEndian.PutUint32(req[4:8], stunMagicCookie)
	if _, err := rand.Read(req[8:20]); err != nil {
		return "", false, err
	}
	pkt, wantSrc, err := encodeSOCKS5UDPDatagram(target, req[:])
	if err != nil {
		return "", false, err
	}
	if _, err := conn.Write(pkt); err != nil {
		return "", false, err
	}
	var buf [1500]byte
	n, err := conn.Read(buf[:])
	if err != nil {
		return "", false, err
	}
	src, body, err := decodeSOCKS5UDPDatagram(buf[:n])
	if err != nil {
		return "", false, err
	}
	if src != wantSrc || len(body) < 20 {
		return "", false, errors.New("STUN UDP reply mismatch")
	}
	mtype := binary.BigEndian.Uint16(body[0:2])
	mlen := int(binary.BigEndian.Uint16(body[2:4]))
	cookie := binary.BigEndian.Uint32(body[4:8])
	if mtype != 0x0101 || cookie != stunMagicCookie || string(body[8:20]) != string(req[8:20]) || mlen%4 != 0 || 20+mlen != len(body) {
		return "", false, errors.New("STUN Binding Response invalid")
	}
	mappedIP := ""
	mismatch := false
	var mismatchErr error
	for i := 20; i < len(body); {
		if i+4 > len(body) {
			return "", false, errors.New("STUN attribute header truncated")
		}
		at := binary.BigEndian.Uint16(body[i : i+2])
		al := int(binary.BigEndian.Uint16(body[i+2 : i+4]))
		i += 4
		padded := (al + 3) &^ 3
		if i+padded > len(body) {
			return "", false, errors.New("STUN attribute truncated")
		}
		if at == 0x0020 {
			if mappedIP != "" {
				return "", false, errors.New("STUN reply contained duplicate XOR-MAPPED-ADDRESS")
			}
			if al != 8 || body[i] != 0 || body[i+1] != 1 {
				return "", false, errors.New("STUN XOR-MAPPED-ADDRESS invalid")
			}
			var mc [4]byte
			binary.BigEndian.PutUint32(mc[:], stunMagicCookie)
			port := binary.BigEndian.Uint16(body[i+2:i+4]) ^ uint16(stunMagicCookie>>16)
			if port == 0 {
				return "", false, errors.New("STUN mapped port is 0")
			}
			ip := netip.AddrFrom4([4]byte{body[i+4] ^ mc[0], body[i+5] ^ mc[1], body[i+6] ^ mc[2], body[i+7] ^ mc[3]})
			if !ip.IsGlobalUnicast() || ip.IsPrivate() {
				return "", false, fmt.Errorf("STUN mapped IP not global unicast: %s", ip)
			}
			if expectedIPv4 == "" {
				return "", false, errors.New("STUN missing expected VPN IPv4 baseline")
			}
			if ip.String() != expectedIPv4 {
				mismatch = true
				mismatchErr = fmt.Errorf("STUN mapped IP %s != expected VPN IP %s", ip, expectedIPv4)
			}
			mappedIP = ip.String()
		}
		i += padded
	}
	if mappedIP == "" {
		return "", false, errors.New("STUN reply missing XOR-MAPPED-ADDRESS")
	}
	if mismatch {
		return "", true, mismatchErr
	}
	return mappedIP, false, nil
}

func socksIPv6Connect(conn net.Conn) (byte, bool) {
	target := netip.MustParseAddr("2606:4700:4700::1111")
	req := append([]byte{5, 1, 0, 4}, target.AsSlice()...)
	req = append(req, 1, 187) // port 443
	if n, err := conn.Write(req); err != nil || n != len(req) {
		return 0, false
	}
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil || header[0] != 5 || header[2] != 0 {
		return 0, false
	}
	if header[1] != 0 {
		return header[1], false
	}
	var size int64
	switch header[3] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil || length[0] == 0 {
			return 0, false
		}
		size = int64(length[0])
	default:
		return 0, false
	}
	_, err := io.CopyN(io.Discard, conn, size+2)
	return 0, err == nil
}

func socksGreeting(conn net.Conn) error {
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return errors.New("SOCKS5 greeting write failed")
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return errors.New("SOCKS5 greeting response incomplete")
	}
	if reply != [2]byte{5, 0} {
		return errors.New("SOCKS5 proxy did not accept no-auth negotiation")
	}
	return nil
}

func httpProxyHandshake(conn net.Conn) error {
	if _, err := io.WriteString(conn, "OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"); err != nil {
		return errors.New("HTTP proxy probe write failed")
	}
	var head [16]byte
	n, err := conn.Read(head[:])
	if err != nil && n == 0 {
		return errors.New("HTTP proxy probe response missing")
	}
	if !strings.HasPrefix(string(head[:n]), "HTTP/1.") && !strings.HasPrefix(string(head[:n]), "HTTP/2") {
		return errors.New("endpoint did not answer with an HTTP status line")
	}
	return nil
}

type systemProxies struct {
	socks Endpoint
	http  []Endpoint
}

func readSystemProxies(ctx context.Context, run CommandRunner) (systemProxies, error) {
	if run == nil {
		run = runCommand
	}
	out, err := run(ctx, "/usr/sbin/scutil", "--proxy")
	if err != nil {
		return systemProxies{}, fmt.Errorf("read system proxy settings: %w", err)
	}
	keys := make(map[string]string)
	conflicts := make(map[string]bool)
	depth := 0
	for _, raw := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasSuffix(line, "{") {
			depth++
			continue
		}
		if line == "}" {
			depth--
			continue
		}
		if depth > 1 {
			continue
		}
		if key, value, ok := strings.Cut(line, ":"); ok {
			key, value = strings.TrimSpace(key), strings.TrimSpace(value)
			if prev, seen := keys[key]; seen && prev != value {
				conflicts[key] = true
			}
			keys[key] = value
		}
	}
	var errs []error
	endpoint := func(prefix string) Endpoint {
		enable, host, port := prefix+"Enable", prefix+"Proxy", prefix+"Port"
		if conflicts[enable] || (keys[enable] != "" && keys[enable] != "0" && keys[enable] != "1") {
			errs = append(errs, fmt.Errorf("invalid system %s proxy enable setting", prefix))
			return Endpoint{}
		}
		if keys[enable] != "1" {
			return Endpoint{}
		}
		n, err := strconv.Atoi(keys[port])
		ep := Endpoint{Host: keys[host], Port: n}
		if err != nil || conflicts[host] || conflicts[port] || !ep.validProxy() {
			errs = append(errs, fmt.Errorf("invalid system %s proxy endpoint", prefix))
			return Endpoint{}
		}
		return ep
	}
	p := systemProxies{socks: endpoint("SOCKS")}
	for _, prefix := range []string{"HTTP", "HTTPS"} {
		if ep := endpoint(prefix); ep.validProxy() && (len(p.http) == 0 || p.http[0] != ep) {
			p.http = append(p.http, ep)
		}
	}
	return p, errors.Join(errs...)
}

var (
	_ Provider = SOCKS5Provider{}
	_ Provider = HTTPProvider{}
	_ Provider = VeeeAdapter{}
)
