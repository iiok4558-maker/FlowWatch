package controlapi

import (
	"context"
	"encoding/hex"
	"fmt"
	"log"
	"maps"
	"net"
	"strings"
	"time"

	"open-mihomo-gateway/internal/macosnetwork"
	"open-mihomo-gateway/internal/routeradapter"
)

func clientMAC(raw string) string {
	m := normalizeMAC(raw)
	b, err := net.ParseMAC(m)
	if err != nil || b[0]&1 != 0 || m == "00:00:00:00:00:00" || m == "02:00:00:00:00:00" {
		return ""
	}
	return m
}

func deviceIDMAC(id string) string {
	if len(id) != 16 || !strings.HasPrefix(id, "dev_") || id != strings.ToLower(id) {
		return ""
	}
	raw, err := hex.DecodeString(id[4:])
	if err != nil {
		return ""
	}
	return clientMAC(net.HardwareAddr(raw).String())
}

type v2IdentityIndex struct {
	host       macosnetwork.HostIdentity
	roles      map[string]string
	arp, byMAC map[string]string
	protected  map[string]bool
	ipv6       map[string][]string
	info       map[string]macosnetwork.Neighbor
}

type RouterDeviceHint struct {
	MAC        string `json:"mac"`
	IP         string `json:"ip"`
	Hostname   string `json:"hostname"`
	IsMeshNode bool   `json:"is_mesh_node"`
}

func (s *Server) routerHints() []RouterDeviceHint {
	clients, _ := s.CachedRouterClients()
	hints := make([]RouterDeviceHint, 0, len(clients))
	for _, c := range clients {
		hints = append(hints, RouterDeviceHint{MAC: c.MAC, IP: c.IP, Hostname: c.Hostname, IsMeshNode: c.IsMeshNode})
	}
	return hints
}

func indexV2Neighbors(ns []macosnetwork.Neighbor, lan, router string, hints ...[]RouterDeviceHint) v2IdentityIndex {
	x := v2IdentityIndex{
		roles: map[string]string{}, arp: map[string]string{}, byMAC: map[string]string{},
		protected: map[string]bool{}, ipv6: map[string][]string{}, info: map[string]macosnetwork.Neighbor{},
	}
	for _, n := range ns {
		m := clientMAC(n.MAC)
		ip := net.ParseIP(n.IP)
		if m == "" || ip == nil {
			continue
		}
		if n.IP == router {
			x.roles[m] = "main_router"
			x.protected[m] = true
		}
		if n.IP == lan {
			x.roles[m] = "gateway_host"
			x.protected[m] = true
			continue
		}
		if n.IP != router && ip.To4() != nil && !sameLANSourceIPv4(n.IP, lan) {
			continue
		}
		old := x.info[m]
		if old.Hostname == "" && n.Hostname != "" {
			old.Hostname, old.NameSource = n.Hostname, n.NameSource
		}
		old.Vendor = firstNonEmpty(old.Vendor, n.Vendor)
		old.DeviceType = firstNonEmpty(old.DeviceType, n.DeviceType)
		x.info[m] = old
		if ip.To4() == nil {
			x.ipv6[m] = append(x.ipv6[m], ip.String())
			continue
		}
		if prev := x.byMAC[m]; prev != "" && prev != n.IP {
			x.protected[m] = true
		}
		if prev := x.arp[n.IP]; prev != "" && prev != m {
			x.protected[m] = true
			x.protected[prev] = true
		}
		if x.byMAC[m] != router || router == "" {
			x.byMAC[m] = n.IP
		}
		x.arp[n.IP] = m
	}
	for _, group := range hints {
		for _, h := range group {
			m := clientMAC(h.MAC)
			if m == "" {
				continue
			}
			if h.IsMeshNode && h.IP != "" && x.byMAC[m] != "" && x.byMAC[m] != h.IP {
				x.protected[m] = true
				continue
			}
			if h.IsMeshNode && x.roles[m] == "" {
				x.roles[m] = "mesh_node"
				x.protected[m] = true
			}
			if h.IP != "" && x.byMAC[m] != "" && x.byMAC[m] != h.IP {
				continue
			}
			n := x.info[m]
			if name := strings.TrimSpace(h.Hostname); name != "" && n.Hostname == "" {
				n.Hostname = name
				n.NameSource = "router"
				x.info[m] = n
			}
		}
	}
	return x
}

// Keep the enrollment and its preference while withdrawing an unsafe binding.
// A changed address always requires fresh client-originated traffic.
func (x v2IdentityIndex) reconcile(ds []V2EnrolledDevice, lan, router string) bool {
	changed := false
	for i := range ds {
		d := &ds[i]
		m := clientMAC(d.MAC)
		ip := x.byMAC[m]
		blocked := m == "" || x.protected[m] || router == "" || x.host.ProtectedIPs[ip]
		if ip == "" {
			ip = d.IP
			blocked = blocked || x.host.ProtectedIPs[ip] || d.Suspended || x.arp[ip] != "" || !sameLANSourceIPv4(ip, lan) || ip == router
		}
		if (x.roles[m] == "mesh_node" || x.roles[m] == "main_router") && d.ProxyEnabled {
			d.ProxyEnabled = false
			changed = true
		}
		if blocked {
			ip = d.IP
		}
		if d.Suspended != blocked || d.IP != ip {
			d.IP, d.Suspended, d.LastConfirmedAt = ip, blocked, nil
			d.BindingSince = time.Now().UTC()
			changed = true
		}
	}
	return changed
}

func policyDevices(ds []V2EnrolledDevice) []V2EnrolledDevice {
	out := make([]V2EnrolledDevice, 0, len(ds))
	for _, d := range ds {
		if d.PolicySource != PolicySourceProtected && !d.Suspended && clientMAC(d.MAC) != "" {
			out = append(out, d)
		}
	}
	return out
}

func (x v2IdentityIndex) describe(v *V2DeviceView) {
	n := x.info[v.MAC]
	v.DeviceType, v.Vendor, v.NameSource = n.DeviceType, n.Vendor, n.NameSource
	// Alias stays separate so clearing it immediately restores the automatic label.
	if n.Hostname != "" {
		v.Name = n.Hostname
		return
	}
	if n.Vendor != "" {
		label := map[string]string{"phone": "手机", "tablet": "平板", "tv": "电视", "computer": "电脑", "speaker": "音箱", "console": "游戏机", "appliance": "家电"}[n.DeviceType]
		v.Name = strings.TrimSpace(n.Vendor + " " + label)
		return
	}
	if v.Name == "" || strings.HasPrefix(v.Name, "设备 · ") || strings.HasPrefix(v.Name, "发现设备 · ") {
		v.Name = "发现设备 · " + firstNonEmpty(v.IP, v.MAC)
	}

}

// Resolve statistics by MAC only. Connections have only a source IP, so use
// the current unambiguous neighbor snapshot, never a historical lease.
func (s *Server) deviceLabels(ctx context.Context, runner V2HelperRunner, hints ...[]RouterDeviceHint) (map[string]V2DeviceView, map[string]V2DeviceView) {
	st, err := runner.V2Status(ctx, s.configPath)
	var ns []macosnetwork.Neighbor
	if err == nil {
		ns, _ = s.v2Neighbors(ctx, st)
	}
	x := indexV2Neighbors(ns, st.LANIP, st.RouterIP, append(hints, s.routerHints())...)
	s.store.enrichLabels(x)
	settings, _ := s.store.V2Settings()
	host := macosnetwork.HostIdentity{}
	if st.Host != nil && (len(st.Host.Interfaces) > 0 || len(st.Host.ProtectedIPs) > 0) {
		host = *st.Host
	} else {
		host, _ = s.discoverHostIdentity(ctx)
	}
	x.protect(host, settings.ConfirmedInfrastructure, settings.ConfirmedInfrastructureIPs)
	ds, _ := s.store.V2Devices()
	byMAC, byIP := map[string]V2DeviceView{}, map[string]V2DeviceView{}
	for _, d := range ds {
		if m := clientMAC(d.MAC); m != "" {
			byMAC[m] = V2DeviceView{ID: d.ID, MAC: m, Name: d.Name, Alias: d.Alias, IP: d.IP}
		}
	}
	for m := range x.info {
		v := byMAC[m]
		v.ID, v.MAC, v.IP = normalizeV2DeviceID(m, ""), m, firstNonEmpty(x.byMAC[m], v.IP)
		x.describe(&v)
		byMAC[m] = v
	}
	for id, alias := range settings.Aliases {
		m := deviceIDMAC(id)
		if m == "" {
			continue
		}
		v := byMAC[m]
		if v.ID == "" {
			v.ID, v.MAC = id, m
		}
		if v.Alias == "" {
			v.Alias = alias
		}
		byMAC[m] = v
	}
	for ip, m := range x.arp {
		if !x.protected[m] {
			byIP[ip] = byMAC[m]
		}
	}
	return byMAC, byIP
}

func (x *v2IdentityIndex) protect(h macosnetwork.HostIdentity, confirmed map[string]string, addresses ...map[string]string) {
	h.ProtectedIPs = maps.Clone(h.ProtectedIPs)
	h.ProtectedMACs = maps.Clone(h.ProtectedMACs)
	if h.ProtectedIPs == nil {
		h.ProtectedIPs = map[string]bool{}
	}
	if h.ProtectedMACs == nil {
		h.ProtectedMACs = map[string]bool{}
	}
	for _, p := range h.Interfaces {
		if p.IPv4 != "" {
			h.ProtectedIPs[p.IPv4] = true
		}
		for _, ip := range p.IPv6 {
			h.ProtectedIPs[ip] = true
		}
		if p.MAC != "" {
			h.ProtectedMACs[p.MAC] = true
		}
	}
	x.host = h
	for raw, role := range confirmed {
		if m := clientMAC(raw); m != "" && x.roles[m] == "" && (role == "mesh_node" || role == "infrastructure" || role == "gateway_host" || role == "identity_conflict" || role == "main_router") {
			if len(addresses) > 0 && addresses[0][m] != "" && x.byMAC[m] != "" && addresses[0][m] != x.byMAC[m] {
				// A moved identity needs fresh router evidence. Quarantine the MAC, never the old address.
				x.protected[m] = true
				continue
			}
			x.roles[m] = role
			x.protected[m] = true
		}
	}
	for raw := range h.ProtectedMACs {
		if m := clientMAC(raw); m != "" {
			x.roles[m] = "gateway_host"
			x.protected[m] = true
		}
	}
	for m, ip := range x.byMAC {
		if h.ProtectedIPs[ip] {
			x.roles[m] = "gateway_host"
			x.protected[m] = true
		}
	}
	for m, ips := range x.ipv6 {
		for _, ip := range ips {
			if h.ProtectedIPs[ip] {
				x.roles[m] = "gateway_host"
				x.protected[m] = true
			}
		}
	}
}

func (s *Server) deviceIndex(ctx context.Context, ns []macosnetwork.Neighbor, st V2RuntimeStatus, hints ...[]RouterDeviceHint) (v2IdentityIndex, V2SettingsState, error) {
	x := indexV2Neighbors(ns, st.LANIP, st.RouterIP, append(hints, s.routerHints())...)
	s.store.enrichLabels(x)
	settings, err := s.store.V2Settings()
	if err != nil {
		return x, settings, err
	}
	var host macosnetwork.HostIdentity
	if st.Host != nil && (len(st.Host.Interfaces) > 0 || len(st.Host.ProtectedIPs) > 0) {
		host = *st.Host
	} else {
		host, err = s.discoverHostIdentity(ctx)
	}
	x.protect(host, settings.ConfirmedInfrastructure, settings.ConfirmedInfrastructureIPs)
	return x, settings, err
}

type V2HostInterface = macosnetwork.HostInterface

func (x v2IdentityIndex) hostView(lan string) V2DeviceView {
	v := V2DeviceView{ID: "host_gateway", Role: "gateway_host", Name: firstNonEmpty(x.host.Name, "Mac 网关主机"), IP: lan, DeviceType: "computer", Protected: true, Presence: "online", EnrollmentState: V2StateNotEnrolled, Interfaces: x.host.Interfaces}
	for _, p := range v.Interfaces {
		if v.IP == "" {
			v.IP = p.IPv4
		}
		if v.IP != "" && p.IPv4 == v.IP {
			v.MAC = p.MAC
		}
		v.IPv6 = append(v.IPv6, p.IPv6...)
	}
	v.IPv6 = uniqueNonEmptyStrings(v.IPv6)
	return v
}

func (s *Server) syncConfirmedInfrastructure(clients []routeradapter.ClientEntry, routers ...routeradapter.Snapshot) (err error) {
	if s.store == nil {
		return fmt.Errorf("infrastructure store unavailable")
	}
	s.v2DevicesMu.Lock()
	defer s.v2DevicesMu.Unlock()
	defer func() {
		if err != nil {
			log.Printf("sync confirmed infrastructure: %v", err)
		}
	}()
	settings, err := s.store.V2Settings()
	if err != nil {
		return fmt.Errorf("read v2-settings.json: %w", err)
	}
	changed := false
	confirm := func(raw, ip, role string) {
		m := clientMAC(raw)
		if m == "" {
			return
		}
		if settings.ConfirmedInfrastructure == nil {
			settings.ConfirmedInfrastructure = map[string]string{}
		}
		if settings.ConfirmedInfrastructure[m] != role {
			settings.ConfirmedInfrastructure[m] = role
			changed = true
		}
		if addr := net.ParseIP(ip).To4(); addr != nil && !addr.IsUnspecified() && settings.ConfirmedInfrastructureIPs[m] != addr.String() {
			if settings.ConfirmedInfrastructureIPs == nil {
				settings.ConfirmedInfrastructureIPs = map[string]string{}
			}
			settings.ConfirmedInfrastructureIPs[m] = addr.String()
			changed = true
		}
	}
	for _, c := range clients {
		if c.IsMeshNode {
			confirm(c.MAC, c.IP, "mesh_node")
		}
	}
	for _, router := range routers {
		if net.ParseIP(router.Router).To4() != nil {
			confirm(router.MAC, router.Router, "main_router")
		}
	}
	if changed {
		if err = s.store.SaveV2Settings(settings); err != nil {
			return fmt.Errorf("save v2-settings.json: %w", err)
		}
	}
	ds, err := s.store.V2Devices()
	if err != nil {
		return fmt.Errorf("read v2-devices.json: %w", err)
	}
	dirty := false
	for i := range ds {
		d := &ds[i]
		role := settings.ConfirmedInfrastructure[clientMAC(d.MAC)]
		if (role == "mesh_node" || role == "main_router") && (!d.Suspended || d.ProxyEnabled || d.LastConfirmedAt != nil) {
			d.Suspended, d.LastConfirmedAt = true, nil
			d.setPolicy(PolicySourceProtected, time.Now().UTC())
			dirty = true
		}
	}
	if !dirty {
		return nil
	}
	runner := s.v2Runner()
	if runner == nil {
		return fmt.Errorf("infrastructure policy helper unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	devices := policyDevices(ds)
	if s.v2Mode {
		if ok, _, _ := s.DeploymentPolicyMutable(); !ok {
			devices = nil
		}
	}
	if _, err = runner.V2SyncDevices(ctx, s.configPath, V2SyncDevicesRequest{Devices: devices}); err != nil {
		return fmt.Errorf("withdraw infrastructure policy: %w", err)
	}
	if err = s.store.SaveV2Devices(ds); err != nil {
		return fmt.Errorf("persist infrastructure policy: %w", err)
	}
	return nil
}
