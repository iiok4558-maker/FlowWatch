package macosnetwork

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strings"
)

// InterfaceRole classifies a dynamically discovered interface without assuming
// fixed names such as en0, en1, or utun5.
type InterfaceRole string

const (
	RoleLAN         InterfaceRole = "lan"
	RoleUpstream    InterfaceRole = "upstream"
	RoleStandby     InterfaceRole = "standby"
	RoleVPNTUN      InterfaceRole = "vpn_tun"
	RoleManagement  InterfaceRole = "management"
	RoleFlowWatch   InterfaceRole = "flowwatch_tun"
	RoleVirtualMisc InterfaceRole = "virtual"
)

// NetworkInterface describes a single discovered OS interface with real CIDR
// prefixes and classification role.
type NetworkInterface struct {
	Index          int           `json:"index"`
	Name           string        `json:"name"`
	NetworkService string        `json:"network_service,omitempty"`
	HardwareType   string        `json:"hardware_type"` // ethernet | wifi | usb_ethernet | tunnel | virtual
	MAC            string        `json:"mac,omitempty"`
	Up             bool          `json:"up"`
	Running        bool          `json:"running"`
	Role           InterfaceRole `json:"role"`
	IPv4           string        `json:"ipv4,omitempty"`
	IPv4Mask       string        `json:"ipv4_mask,omitempty"`
	IPv4Prefix     string        `json:"ipv4_prefix,omitempty"`
	IPv4Gateway    string        `json:"ipv4_gateway,omitempty"`
	DHCPv4Active   bool          `json:"dhcpv4_active"`
	IPv6Global     []string      `json:"ipv6_global,omitempty"`
	IPv6ULA        []string      `json:"ipv6_ula,omitempty"`
	IPv6LinkLocal  string        `json:"ipv6_link_local,omitempty"`
	IPv6Prefixes   []string      `json:"ipv6_prefixes,omitempty"`
	LoopRisk       bool          `json:"loop_risk,omitempty"`
	LoopReason     string        `json:"loop_reason,omitempty"`
}

// LANPrefix holds a validated IPv4 or IPv6 subnet discovered from the host.
type LANPrefix struct {
	Family    int    `json:"family"` // 4 or 6
	Prefix    string `json:"prefix"`
	Interface string `json:"interface"`
	Scope     string `json:"scope,omitempty"` // private | ula | global
}

// UpstreamRoute represents an effective default or scoped upstream route.
type UpstreamRoute struct {
	Family    int    `json:"family"` // 4 or 6
	Gateway   string `json:"gateway"`
	Interface string `json:"interface"`
	Flags     string `json:"flags,omitempty"`
	IsSelfRef bool   `json:"is_self_ref,omitempty"`
}

// DNSConfiguration captures effective DNS resolvers and their sources.
type DNSConfiguration struct {
	Servers []string `json:"servers,omitempty"`
	Source  string   `json:"source,omitempty"`
	HasIPv6 bool     `json:"has_ipv6"`
}

// GatewayIdentity identifies the host Mac running FlowWatch without personal hardcoding.
type GatewayIdentity struct {
	Hostname string `json:"hostname,omitempty"`
	OS       string `json:"os,omitempty"`
	Arch     string `json:"arch,omitempty"`
	Model    string `json:"model,omitempty"`
}

// NetworkTopology summarizes relationships and conflicts across interfaces.
type NetworkTopology struct {
	PrimaryLANInterface      string   `json:"primary_lan_interface,omitempty"`
	PrimaryUpstreamInterface string   `json:"primary_upstream_interface,omitempty"`
	RecommendedInterface     string   `json:"recommended_interface,omitempty"`
	StandbyInterfaces        []string `json:"standby_interfaces,omitempty"`
	ManagementInterfaces     []string `json:"management_interfaces,omitempty"`
	ExternalVPNTUNs          []string `json:"external_vpn_tuns,omitempty"`
	FlowWatchTUN             string   `json:"flowwatch_tun,omitempty"`
	SameL2Conflict           bool     `json:"same_l2_conflict"`
	ConflictInterfaces       []string `json:"conflict_interfaces,omitempty"`
	LoopRiskDetected         bool     `json:"loop_risk_detected"`
	LoopDetails              []string `json:"loop_details,omitempty"`
	SingleLANMode            bool     `json:"single_lan_mode"`
}

// NetworkCapabilities summarizes what the current Mac network stack supports.
type NetworkCapabilities struct {
	IPv4Forwarding   bool     `json:"ipv4_forwarding"`
	IPv6Forwarding   bool     `json:"ipv6_forwarding"`
	AcceptRTAdv      bool     `json:"accept_rtadv"`
	RTAdvDAvailable  bool     `json:"rtadvd_available"`
	PFCTLAvailable   bool     `json:"pfctl_available"`
	HasIPv4Internet  bool     `json:"has_ipv4_internet"`
	HasIPv6Network   bool     `json:"has_ipv6_network"`
	ExternalRAActive bool     `json:"external_ra_active"`
	IPv6TakeoverOK   bool     `json:"ipv6_takeover_ready"`
	Blockers         []string `json:"blockers,omitempty"`
}

// NetworkDeploymentPlan provides a non-mutating recommendation for the discovered network.
type NetworkDeploymentPlan struct {
	RecommendedInterface string   `json:"recommended_interface,omitempty"`
	RecommendedLANIP     string   `json:"recommended_lan_ip,omitempty"`
	RouterIP             string   `json:"router_ip,omitempty"`
	LANPrefix            string   `json:"lan_prefix,omitempty"`
	Warnings             []string `json:"warnings,omitempty"`
	AutoDisableWiFi      bool     `json:"auto_disable_wifi"` // always false by safety policy
}

// NetworkEnvironment is the unified, vendor-neutral model of the host network.
type NetworkEnvironment struct {
	Identity     GatewayIdentity       `json:"identity"`
	Interfaces   []NetworkInterface    `json:"interfaces"`
	Topology     NetworkTopology       `json:"topology"`
	LANPrefixes  []LANPrefix           `json:"lan_prefixes"`
	Upstream     []UpstreamRoute       `json:"upstream_routes"`
	DNS          DNSConfiguration      `json:"dns"`
	Capabilities NetworkCapabilities   `json:"capabilities"`
	Plan         NetworkDeploymentPlan `json:"deployment_plan"`
}

// SameSubnetIPv4 reports whether a and b fall inside the real subnet defined by
// subnetMask (dotted-quad or prefix bits string like "24"). Never assumes /24.
func SameSubnetIPv4(a, b, subnetMask string) bool {
	pa, err := netip.ParseAddr(strings.TrimSpace(a))
	if err != nil || !pa.Is4() {
		return false
	}
	pb, err := netip.ParseAddr(strings.TrimSpace(b))
	if err != nil || !pb.Is4() {
		return false
	}
	ones, ok := maskToPrefixLen(subnetMask)
	if !ok || ones <= 0 || ones >= 32 {
		return false
	}
	pA := netip.PrefixFrom(pa, ones).Masked()
	return pA.Contains(pb)
}

func maskToPrefixLen(raw string) (int, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	if ip := net.ParseIP(s).To4(); ip != nil {
		ones, bits := net.IPMask(ip).Size()
		return ones, bits == 32 && ones > 0 && ones < 32
	}
	return 0, false
}

// BuildNetworkEnvironment computes topology, conflict detection, loop risk, and
// safe recommendations from raw discovered inputs. It never mutates OS state.
func BuildNetworkEnvironment(
	identity GatewayIdentity,
	ifaces []NetworkInterface,
	upstream []UpstreamRoute,
	dns DNSConfiguration,
	ipv6Caps IPv6HostCapabilities,
	ipv4Forwarding bool,
	flowWatchTUN string,
) NetworkEnvironment {
	env := NetworkEnvironment{
		Identity:     identity,
		Interfaces:   make([]NetworkInterface, len(ifaces)),
		Upstream:     append([]UpstreamRoute(nil), upstream...),
		DNS:          dns,
		Capabilities: NetworkCapabilities{
			IPv4Forwarding:   ipv4Forwarding,
			IPv6Forwarding:   ipv6Caps.IPv6ForwardingEnabled,
			AcceptRTAdv:      ipv6Caps.AcceptRTAdv,
			RTAdvDAvailable:  ipv6Caps.RTAdvDAvailable,
			PFCTLAvailable:   ipv6Caps.PFCTLAvailable,
			ExternalRAActive: ipv6Caps.HasExternalRA,
			IPv6TakeoverOK:   ipv6Caps.ReadyForRATakeover,
			Blockers:         append([]string(nil), ipv6Caps.Blockers...),
		},
	}
	copy(env.Interfaces, ifaces)

	// Collect all host IPv4 addresses to detect self-referential default routes.
	hostIPv4 := map[string]string{}
	for _, it := range env.Interfaces {
		if it.IPv4 != "" {
			hostIPv4[it.IPv4] = it.Name
		}
	}

	// Mark self-referential upstream routes (e.g. Wi-Fi pointing at M6's Ethernet IP).
	for i := range env.Upstream {
		rt := &env.Upstream[i]
		if rt.Family == 4 {
			if owner, ok := hostIPv4[rt.Gateway]; ok {
				rt.IsSelfRef = true
				env.Topology.LoopRiskDetected = true
				env.Topology.LoopDetails = append(env.Topology.LoopDetails,
					rt.Interface+" default gateway "+rt.Gateway+" points back to local interface "+owner)
			}
		}
	}

	// Classify roles & group physical interfaces by IPv4 subnet to detect same-L2 conflicts.
	subnetOwners := map[string][]int{}
	for i := range env.Interfaces {
		it := &env.Interfaces[i]
		if flowWatchTUN != "" && it.Name == flowWatchTUN {
			it.Role = RoleFlowWatch
			env.Topology.FlowWatchTUN = it.Name
			continue
		}
		if isTailscaleInterface(*it) {
			it.Role = RoleManagement
			env.Topology.ManagementInterfaces = append(env.Topology.ManagementInterfaces, it.Name)
			continue
		}
		if strings.HasPrefix(it.Name, "utun") || it.HardwareType == "tunnel" {
			if it.IPv4 != "" || len(it.IPv6Global) > 0 {
				it.Role = RoleVPNTUN
				env.Topology.ExternalVPNTUNs = append(env.Topology.ExternalVPNTUNs, it.Name)
			} else {
				it.Role = RoleVirtualMisc
			}
			continue
		}
		if isSkippedVirtual(it.Name) {
			it.Role = RoleVirtualMisc
			continue
		}

		// Populate IPv4 prefix using real mask.
		if it.IPv4 != "" && it.IPv4Mask != "" {
			if addr, err := netip.ParseAddr(it.IPv4); err == nil && addr.Is4() {
				if ones, ok := maskToPrefixLen(it.IPv4Mask); ok {
					prefix := netip.PrefixFrom(addr, ones).Masked().String()
					it.IPv4Prefix = prefix
					if it.Up && it.Running {
						subnetOwners[prefix] = append(subnetOwners[prefix], i)
						env.LANPrefixes = append(env.LANPrefixes, LANPrefix{
							Family: 4, Prefix: prefix, Interface: it.Name, Scope: "private",
						})
					}
				}
			}
		}
		// Record IPv6 prefixes with interface scope.
		for _, raw := range it.IPv6Prefixes {
			if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Is6() && !p.Addr().IsLinkLocalUnicast() {
				scope := "global"
				if p.Addr().IsPrivate() {
					scope = "ula"
				}
				env.LANPrefixes = append(env.LANPrefixes, LANPrefix{
					Family: 6, Prefix: p.Masked().String(), Interface: it.Name, Scope: scope,
				})
				env.Capabilities.HasIPv6Network = true
			}
		}
		// Check self-ref loop on interface itself.
		if it.IPv4Gateway != "" {
			if owner, ok := hostIPv4[it.IPv4Gateway]; ok {
				it.LoopRisk = true
				it.LoopReason = "default gateway points to local interface " + owner
				env.Topology.LoopRiskDetected = true
			}
		}
		if it.Up && it.Running && it.IPv4 != "" {
			env.Capabilities.HasIPv4Internet = true
		}
	}

	// Detect same-L2 multi-NIC IPv4 or IPv6 prefix overlap.
	conflictSet := map[string]bool{}
	for _, idxs := range subnetOwners {
		if len(idxs) > 1 {
			env.Topology.SameL2Conflict = true
			for _, idx := range idxs {
				conflictSet[env.Interfaces[idx].Name] = true
			}
		}
	}
	if ipv6Caps.DualLANConflict {
		env.Topology.SameL2Conflict = true
		for _, lan := range ipv6Caps.PhysicalLANs {
			if lan.Active && len(lan.IPv6Prefixes) > 0 {
				conflictSet[lan.Name] = true
			}
		}
	}
	for name := range conflictSet {
		env.Topology.ConflictInterfaces = append(env.Topology.ConflictInterfaces, name)
	}
	sort.Strings(env.Topology.ConflictInterfaces)

	// Pick best LAN interface deterministically: prefer wired/USB ethernet without loop risk over Wi-Fi.
	bestIdx := -1
	bestScore := -1
	for i, it := range env.Interfaces {
		if it.Role != "" || !it.Up || !it.Running || it.IPv4 == "" {
			continue
		}
		score := 0
		switch it.HardwareType {
		case "ethernet":
			score += 100
		case "usb_ethernet":
			score += 85
		case "wifi":
			score += 50
		default:
			score += 20
		}
		if !it.LoopRisk {
			score += 30
		}
		if !it.DHCPv4Active {
			score += 10
		}
		if it.IPv4Gateway != "" {
			score += 5
		}
		if score > bestScore {
			bestScore = score
			bestIdx = i
		}
	}

	if bestIdx >= 0 {
		env.Interfaces[bestIdx].Role = RoleLAN
		primary := env.Interfaces[bestIdx]
		env.Topology.PrimaryLANInterface = primary.Name
		env.Topology.PrimaryUpstreamInterface = primary.Name
		env.Topology.RecommendedInterface = primary.Name
		env.Plan = NetworkDeploymentPlan{
			RecommendedInterface: primary.Name,
			RecommendedLANIP:     primary.IPv4,
			RouterIP:             primary.IPv4Gateway,
			LANPrefix:            primary.IPv4Prefix,
			AutoDisableWiFi:      false,
		}
	}
	for i := range env.Interfaces {
		if env.Interfaces[i].Role == "" {
			if env.Interfaces[i].Up && env.Interfaces[i].IPv4 != "" {
				env.Interfaces[i].Role = RoleStandby
				env.Topology.StandbyInterfaces = append(env.Topology.StandbyInterfaces, env.Interfaces[i].Name)
			} else {
				env.Interfaces[i].Role = RoleVirtualMisc
			}
		}
	}
	env.Topology.SingleLANMode = env.Topology.PrimaryLANInterface != "" && !env.Topology.SameL2Conflict
	if env.Topology.SameL2Conflict {
		env.Plan.Warnings = append(env.Plan.Warnings,
			"检测到多张活动网卡处于同一局域网，建议使用有线网卡并手动确认是否停用备用 Wi-Fi（FlowWatch 不会自动关闭 Wi-Fi）")
	}
	if env.Topology.LoopRiskDetected {
		env.Plan.Warnings = append(env.Plan.Warnings,
			"检测到自引用默认网关风险，请检查备用网卡网关设置")
	}
	return env
}

func isTailscaleInterface(it NetworkInterface) bool {
	if !strings.HasPrefix(it.Name, "utun") {
		return false
	}
	for _, p := range it.IPv6Prefixes {
		if strings.HasPrefix(strings.ToLower(p), "fd7a:115c:a1e0:") {
			return true
		}
	}
	if addr, err := netip.ParseAddr(it.IPv4); err == nil && addr.Is4() {
		cgnat := netip.MustParsePrefix("100.64.0.0/10")
		if cgnat.Contains(addr) {
			return true
		}
	}
	return false
}

func isSkippedVirtual(name string) bool {
	for _, p := range []string{"lo", "awdl", "llw", "nan", "anpi", "gif", "stf", "bridge", "ap"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func inferHardwareType(ifaceName, serviceName string) string {
	low := strings.ToLower(ifaceName + " " + serviceName)
	switch {
	case strings.HasPrefix(ifaceName, "utun"):
		return "tunnel"
	case strings.Contains(low, "wi-fi") || strings.Contains(low, "wifi") || strings.Contains(low, "airport"):
		return "wifi"
	case strings.Contains(low, "usb"):
		return "usb_ethernet"
	case strings.Contains(low, "ethernet") || strings.Contains(low, "lan"):
		return "ethernet"
	default:
		if isSkippedVirtual(ifaceName) {
			return "virtual"
		}
		return "ethernet"
	}
}

// InspectNetworkEnvironment performs strictly read-only dynamic discovery of the
// running macOS host network environment.
func InspectNetworkEnvironment(ctx context.Context, flowWatchTUN string) NetworkEnvironment {
	host, _ := DiscoverHostIdentity(ctx)
	id := GatewayIdentity{
		Hostname: host.Name,
		OS:       "darwin",
		Arch:     "arm64",
	}
	ipv6Caps := InspectIPv6HostCapabilities(ctx)
	v4Fwd := false
	if out, err := runCommand(ctx, "/usr/sbin/sysctl", "-n", "net.inet.ip.forwarding"); err == nil {
		v4Fwd = strings.TrimSpace(out) == "1"
	}
	serviceByIface := map[string]string{}
	if opts, err := ListInterfaces(ctx); err == nil {
		for _, o := range opts {
			serviceByIface[o.Interface] = o.NetworkService
		}
	}
	var ifaces []NetworkInterface
	if netIfaces, err := net.Interfaces(); err == nil {
		for _, nif := range netIfaces {
			svc := serviceByIface[nif.Name]
			ni := NetworkInterface{
				Index:          nif.Index,
				Name:           nif.Name,
				NetworkService: svc,
				HardwareType:   inferHardwareType(nif.Name, svc),
				MAC:            nif.HardwareAddr.String(),
				Up:             nif.Flags&net.FlagUp != 0,
				Running:        nif.Flags&net.FlagRunning != 0,
			}
			if addrs, err := nif.Addrs(); err == nil {
				for _, a := range addrs {
					ipn, ok := a.(*net.IPNet)
					if !ok || ipn.IP == nil {
						continue
					}
					if ip4 := ipn.IP.To4(); ip4 != nil {
						if ni.IPv4 == "" {
							ni.IPv4 = ip4.String()
							ni.IPv4Mask = net.IP(ipn.Mask).String()
						}
						continue
					}
					addr, ok := netip.AddrFromSlice(ipn.IP.To16())
					if !ok || !addr.Is6() || addr.Is4In6() {
						continue
					}
					if addr.IsLinkLocalUnicast() {
						if ni.IPv6LinkLocal == "" {
							ni.IPv6LinkLocal = addr.String()
						}
						continue
					}
					ones, _ := ipn.Mask.Size()
					if ones <= 0 || ones > 128 {
						ones = 64
					}
					prefix := netip.PrefixFrom(addr, ones).Masked().String()
					ni.IPv6Prefixes = append(ni.IPv6Prefixes, prefix)
					if addr.IsPrivate() {
						ni.IPv6ULA = append(ni.IPv6ULA, addr.String())
					} else if addr.IsGlobalUnicast() {
						ni.IPv6Global = append(ni.IPv6Global, addr.String())
					}
				}
			}
			ifaces = append(ifaces, ni)
		}
	}
	var upstream []UpstreamRoute
	if out, err := runCommand(ctx, "/usr/sbin/netstat", "-rn", "-f", "inet"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) >= 4 && f[0] == "default" {
				upstream = append(upstream, UpstreamRoute{Family: 4, Gateway: f[1], Interface: f[3], Flags: f[2]})
				for i := range ifaces {
					if ifaces[i].Name == f[3] && ifaces[i].IPv4Gateway == "" && net.ParseIP(f[1]) != nil {
						ifaces[i].IPv4Gateway = f[1]
					}
				}
			}
		}
	}
	for _, r := range ipv6Caps.DefaultIPv6Routes {
		gw, iface, ok := strings.Cut(r, "%")
		if ok {
			upstream = append(upstream, UpstreamRoute{Family: 6, Gateway: gw, Interface: iface})
		}
	}
	var dnsCfg DNSConfiguration
	if out, err := runCommand(ctx, "/usr/sbin/scutil", "--dns"); err == nil {
		seen := map[string]bool{}
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "nameserver[") {
				_, val, ok := strings.Cut(line, ":")
				if ok {
					srv := strings.TrimSpace(val)
					if srv != "" && !seen[srv] {
						seen[srv] = true
						dnsCfg.Servers = append(dnsCfg.Servers, srv)
						if addr, err := netip.ParseAddr(srv); err == nil && addr.Is6() {
							dnsCfg.HasIPv6 = true
						}
					}
				}
			}
		}
		dnsCfg.Source = "scutil"
	}
	return BuildNetworkEnvironment(id, ifaces, upstream, dnsCfg, ipv6Caps, v4Fwd, flowWatchTUN)
}
