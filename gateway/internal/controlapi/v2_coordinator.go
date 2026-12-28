package controlapi

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"time"
)

// Only these fields affect PF and the compiled selectors. Compare canonical
// tuples directly so label changes and observation timestamps never reload.
type policyBinding struct {
	id, mac, ip string
	enabled     bool
}

func policyDigest(ds []V2EnrolledDevice) []policyBinding {
	out := make([]policyBinding, 0, len(ds))
	for _, d := range policyDevices(ds) {
		out = append(out, policyBinding{d.ID, clientMAC(d.MAC), d.IP, d.ProxyEnabled})
	}
	slices.SortFunc(out, func(a, b policyBinding) int {
		return cmp.Or(cmp.Compare(a.id, b.id), cmp.Compare(a.mac, b.mac), cmp.Compare(a.ip, b.ip))
	})
	return out
}
func sameBindings(a, b []policyBinding) bool {
	return slices.EqualFunc(a, b, func(x, y policyBinding) bool { return x.id == y.id && x.mac == y.mac && x.ip == y.ip })
}

func (s *Server) nudgePolicyCoordinator() {
	select {
	case s.policyWake <- struct{}{}:
	default:
	}
}

func (s *Server) runPolicyCoordinator(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	s.nudgePolicyCoordinator()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.policyWake:
		}
		if ctx.Err() != nil {
			return
		}
		cycle, cancel := context.WithTimeout(ctx, 12*time.Second)
		_ = s.policyCycle(cycle)
		cancel()
	}
}

func (s *Server) policyCycle(ctx context.Context) error {
	m := s.deployMgr()
	// Serialize with restore and startup recovery. A nudge may arrive while
	// deployment still holds the manager lock.
	m.Lock()
	defer m.Unlock()
	if m.closed || ctx.Err() != nil {
		return ctx.Err()
	}
	s.v2DevicesMu.Lock()
	defer s.v2DevicesMu.Unlock()
	if err := s.migrateR10PoliciesLocked(); err != nil {
		return err
	}
	state, _, _, _, _ := s.DeploymentStateSnapshot()
	if state != DeployStateDeployed {
		s.lastPolicy = nil
		return nil
	}
	runner := s.v2Runner()
	st, err := runner.V2Status(ctx, s.configPath)
	if err != nil || st.GatewayState != "running" || !st.TUNVerified || st.RouterIP == "" || st.LANIP == "" {
		s.lastPolicy = nil
		return err
	}
	if st.LANMask != "" {
		setActiveLANSubnetMask(st.LANMask)
	}
	ns, err := s.v2Neighbors(ctx, st)
	if err != nil {
		return err
	}
	x, settings, err := s.deviceIndex(ctx, ns, st)
	if err != nil {
		return err
	}
	ds, err := s.store.V2Devices()
	if err != nil {
		return err
	}
	dirty := x.reconcile(ds, st.LANIP, st.RouterIP)
	now := time.Now().UTC()
	seen := map[string]bool{}
	for i := range ds {
		d := &ds[i]
		mac := clientMAC(d.MAC)
		seen[mac] = true
		protected := x.protected[mac] || mac == "" || deviceIDMAC(d.ID) != mac || d.IP == st.RouterIP || x.host.ProtectedIPs[d.IP]
		if d.setPolicy(policySource(settings, d.ID, protected), now) {
			dirty = true
		}
		// A cached DHCP address alone is insufficient evidence for PF.
		if !protected && x.byMAC[mac] == "" && x.arp[d.IP] == "" && !d.Suspended {
			d.Suspended, d.OfflinePreference = true, true
			dirty = true
		}
		if !d.Suspended && d.OfflinePreference && x.byMAC[mac] != "" {
			d.OfflinePreference = false
			dirty = true
		}
	}
	candidates := maps.Clone(x.byMAC)
	for _, hint := range s.routerHints() {
		mac := clientMAC(hint.MAC)
		if mac != "" && !hint.IsMeshNode && x.byMAC[mac] == "" && x.arp[hint.IP] == "" {
			candidates[mac] = hint.IP
		}
	}
	for _, mac := range slices.Sorted(maps.Keys(candidates)) {
		ip := candidates[mac]
		pending := x.byMAC[mac] == ""
		if seen[mac] || x.protected[mac] || x.host.ProtectedIPs[ip] || (!pending && x.arp[ip] != mac) || ip == st.RouterIP || !sameLANSourceIPv4WithMask(ip, st.LANIP, firstNonEmpty(st.LANMask, activeLANSubnetMask())) {
			continue
		}
		id := normalizeV2DeviceID(mac, ip)
		src := policySource(settings, id, false)
		if src == PolicySourceManualDirect {
			continue
		}
		d := V2EnrolledDevice{
			ID: id, IP: ip, MAC: mac, Name: firstNonEmpty(x.info[mac].Hostname, "设备 · "+ip),
			Alias: settings.Aliases[id], EnrollmentMode: V2EnrollmentManualGateway,
			EnrolledAt: now, BindingSince: now, Suspended: pending, OfflinePreference: pending,
		}
		d.setPolicy(src, now)
		ds = append(ds, d)
		dirty = true
	}
	next := policyDigest(ds)
	if !slices.Equal(next, s.lastPolicy) || s.lastPolicy == nil && len(st.Selectors) > 0 {
		full := !sameBindings(s.lastPolicy, next) || s.lastPolicy == nil
		if !full {
			for i, b := range next {
				if b.enabled == s.lastPolicy[i].enabled {
					continue
				}
				if err = runner.V2SetDeviceProxy(ctx, s.configPath, V2SetDeviceProxyRequest{DeviceID: b.id, Enabled: b.enabled}); err != nil {
					return err
				}
			}
		} else if _, err = runner.V2SyncDevices(ctx, s.configPath, V2SyncDevicesRequest{Devices: policyDevices(ds)}); err != nil {
			return err
		}
	}
	if dirty {
		if err = s.store.SaveV2Devices(ds); err != nil {
			return err
		}
	}
	s.lastPolicy = next
	return nil
}
