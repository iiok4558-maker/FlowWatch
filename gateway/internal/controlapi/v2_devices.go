package controlapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"open-mihomo-gateway/internal/device"
	"open-mihomo-gateway/internal/mihomo"
)

type V2EnrollmentMode string

const (
	V2EnrollmentManualGateway V2EnrollmentMode = "manual_default_gateway"
	V2EnrollmentL2Transparent V2EnrollmentMode = "l2_transparent"
)

type V2EnrollmentState string

const (
	V2StateNotEnrolled        V2EnrollmentState = "not_enrolled"
	V2StatePending            V2EnrollmentState = "pending"
	V2StateEnrolledSmartSplit V2EnrollmentState = "enrolled_smart_split"
	V2StateEnrolledDirectOnly V2EnrollmentState = "enrolled_direct_only"
	V2StateUnknown            V2EnrollmentState = "unknown"
)

type V2EnrolledDevice struct {
	PolicySource      string           `json:"policy_source,omitempty"`
	PolicyUpdatedAt   *time.Time       `json:"policy_updated_at,omitempty"`
	OfflinePreference bool             `json:"offline_preference,omitempty"`
	Suspended         bool             `json:"suspended,omitempty"`
	BindingSince      time.Time        `json:"binding_since,omitzero"`
	ID                string           `json:"id"`
	Name              string           `json:"name,omitempty"`
	Alias             string           `json:"alias,omitempty"`
	IP                string           `json:"ip"`
	MAC               string           `json:"mac,omitempty"`
	EnrollmentMode    V2EnrollmentMode `json:"enrollment_mode"`
	ProxyEnabled      bool             `json:"proxy_enabled"`
	EnrolledAt        time.Time        `json:"enrolled_at"`
	LastConfirmedAt   *time.Time       `json:"last_confirmed_at,omitempty"`
}

type V2SettingsState struct {
	DefaultPolicy              string            `json:"default_policy,omitempty"`
	PolicySchemaVersion        int               `json:"policy_schema_version,omitempty"`
	ManualPolicyOverrides      map[string]string `json:"manual_policy_overrides,omitempty"`
	ConfirmedInfrastructureIPs map[string]string `json:"confirmed_infrastructure_ips,omitempty"`
	ConfirmedInfrastructure    map[string]string `json:"confirmed_infrastructure,omitempty"`
	Aliases                    map[string]string `json:"device_aliases,omitempty"`
	ActiveProviderID           string            `json:"active_provider_id,omitempty"`
	PolicyMode                 string            `json:"policy_mode,omitempty"`
}

func (s *Store) V2Devices() ([]V2EnrolledDevice, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var devices []V2EnrolledDevice
	err := readJSON(filepath.Join(s.dir, "v2-devices.json"), &devices)
	if errors.Is(err, os.ErrNotExist) {
		return []V2EnrolledDevice{}, nil
	}
	if devices == nil {
		devices = []V2EnrolledDevice{}
	}
	return devices, err
}

func (s *Store) SaveV2Devices(devices []V2EnrolledDevice) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if devices == nil {
		devices = []V2EnrolledDevice{}
	}
	data, err := json.MarshalIndent(devices, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(s.dir, "v2-devices.json"), append(data, '\n'), 0o600)
}

func (s *Store) V2Settings() (V2SettingsState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := V2SettingsState{DefaultPolicy: PolicySourceDefaultSmartSplit}
	err := readJSON(filepath.Join(s.dir, "v2-settings.json"), &st)
	if errors.Is(err, os.ErrNotExist) {
		return V2SettingsState{DefaultPolicy: PolicySourceDefaultSmartSplit, PolicyMode: "cn_split"}, nil
	}
	if st.PolicyMode == "" {
		st.PolicyMode = "cn_split"
	}
	return st, err
}

func (s *Store) SaveV2Settings(st V2SettingsState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.PolicyMode == "" {
		st.PolicyMode = "cn_split"
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(s.dir, "v2-settings.json"), append(data, '\n'), 0o600)
}

func normalizeV2DeviceID(mac, ip string) string {
	normMAC := clientMAC(mac)
	if normMAC != "" {
		return "dev_" + strings.ReplaceAll(normMAC, ":", "")
	}
	normIP := normalizeTrafficIP(ip)
	sum := sha256.Sum256([]byte(normIP))
	return "dev_ip_" + hex.EncodeToString(sum[:6])
}

func validateV2EnrollInput(ipStr, macStr string, mode V2EnrollmentMode, gatewayLANIP, routerIP string) (string, string, V2EnrollmentMode, error) {
	ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.Equal(net.IPv4bcast) {
		return "", "", "", fmt.Errorf("valid client LAN IPv4 address is required")
	}
	cleanIP := ip.String()
	if gatewayLANIP != "" && cleanIP == gatewayLANIP {
		return "", "", "", fmt.Errorf("cannot enroll the FlowWatch gateway IP itself")
	}
	if routerIP != "" && cleanIP == routerIP {
		return "", "", "", fmt.Errorf("cannot enroll the primary router IP")
	}
	cleanMAC := clientMAC(macStr)
	if strings.TrimSpace(macStr) != "" && cleanMAC == "" {
		return "", "", "", fmt.Errorf("invalid MAC address format")
	}
	if mode == "" {
		mode = V2EnrollmentManualGateway
	}
	if mode != V2EnrollmentManualGateway && mode != V2EnrollmentL2Transparent {
		return "", "", "", fmt.Errorf("unsupported enrollment mode %q", mode)
	}
	return cleanIP, cleanMAC, mode, nil
}

// compileV2DevicePolicyBundle converts enrolled V2 devices into a validated
// device.PolicyBundle so Mihomo creates per-device `device/<id>/foreign`
// selectors with zero-restart switching.
func compileV2DevicePolicyBundle(devices []V2EnrolledDevice) (*device.PolicyBundle, error) {
	if len(devices) == 0 {
		return nil, nil
	}
	managed := make([]device.ManagedDevice, 0, len(devices))
	for _, item := range devices {
		ip := normalizeTrafficIP(item.IP)
		if ip == "" {
			continue
		}
		mac := clientMAC(item.MAC)
		if mac == "" || item.Suspended {
			continue
		}
		// PF alone switches paths. Even stale TUN traffic must never get a DIRECT selector.
		managed = append(managed, device.ManagedDevice{
			ID:         item.ID,
			Name:       item.Name,
			MAC:        mac,
			IPv4:       ip,
			Profile:    "v2_smart_split",
			EgressMode: device.EgressModeDedicated,
		})
	}
	if len(managed) == 0 {
		return nil, nil
	}
	policySet := device.PolicySet{
		Profiles: []device.Profile{
			{ID: "v2_smart_split", DefaultPolicies: []string{"open-surge-egress"}},
		},
		Devices: managed,
	}
	bundle, err := device.CompilePolicyBundle(policySet)
	if err != nil {
		return nil, err
	}
	return &bundle, nil
}

func activeSourceIPs(connections mihomo.ConnectionsSnapshot) map[string]bool {
	activeIPs := map[string]bool{}
	for _, conn := range connections.Connections {
		if src := normalizeTrafficIP(metadataString(conn.Metadata, "sourceIP")); src != "" {
			activeIPs[src] = true
		}
	}
	return activeIPs
}

func buildV2DeviceViews(
	enrolled []V2EnrolledDevice,
	x v2IdentityIndex,
	connections mihomo.ConnectionsSnapshot,
	traffic *DeviceTrafficLogicalSnapshot,
	gatewayLANIP, routerIP string, recent map[string]time.Time, unified ...bool,
) ([]V2DeviceView, bool) {
	activeIPs := activeSourceIPs(connections)
	now := time.Now().UTC()

	arp, byMAC, protected, ipv6 := x.arp, x.byMAC, x.protected, x.ipv6
	history := map[string]DeviceTrafficLogicalRow{}
	rows := map[string]DeviceTrafficLogicalRow{}
	if traffic != nil {
		for _, r := range traffic.Devices {
			if r.SubjectType != SubjectTypeClient || !sameLANSourceIPv4(r.IP, gatewayLANIP) || r.IP == routerIP {
				continue
			}
			m := clientMAC(r.MAC)
			if m != "" {
				history[m] = r
			}
			if (arp[r.IP] != "" && arp[r.IP] != m) || (byMAC[m] != "" && byMAC[m] != r.IP) {
				continue
			}
			rows[r.IP] = r
		}
	}
	views := []V2DeviceView{}
	seen := map[string]bool{}
	add := func(v V2DeviceView) {
		if x.roles[v.MAC] == "gateway_host" || v.IP != "" && (v.IP == gatewayLANIP || x.host.ProtectedIPs[v.IP]) {
			return
		}
		if v.MAC == "" && seen[v.IP] || v.MAC != "" && seen[v.MAC] {
			return
		}
		seen[v.IP] = true
		seen[v.MAC] = true
		v.IPv6 = ipv6[v.MAC]
		v.Role = x.roles[v.MAC]
		if v.IP == routerIP && routerIP != "" {
			v.Role = "main_router"
		}
		if v.Role == "" {
			v.Role = "client"
			if v.Protected || protected[v.MAC] || v.MAC == "" || v.IP != "" && !sameLANSourceIPv4(v.IP, gatewayLANIP) {
				v.Role = "identity_conflict"
				v.EnrollmentState = V2StateUnknown
			}
		}
		v.Protected = v.Role != "client"
		v.Presence = "unknown"
		active := activeIPs[v.IP]
		for _, ip := range v.IPv6 {
			active = active || activeIPs[ip]
		}
		if active && !v.Protected && (recent == nil || (v.LastSeen != nil && now.Sub(*v.LastSeen) <= time.Minute)) {
			v.Presence = "online"
			v.LastSeen = &now
		}
		r, ok := history[v.MAC]
		if v.MAC == "" {
			r, ok = rows[v.IP]
		}
		if ok {
			total := r.Download24h + r.Upload24h
			v.Traffic = &V2TrafficAmounts{Download: &r.Download24h, Upload: &r.Upload24h, Total: &total}
			if !v.Protected && r.IP == v.IP {
				v.Live = &V2TrafficAmounts{Download: &r.DownloadRate, Upload: &r.UploadRate}
			}
			v.Parts = r.EgressBreakdown
			if v.Name == "" {
				v.Name = r.Hostname
			}
			if v.LastSeen == nil && v.ProxyEnabled == nil {
				v.LastSeen = r.LastSeen
			}
		}
		x.describe(&v)

		if v.Presence == "unknown" && arp[v.IP] == "" && len(v.IPv6) == 0 && (v.ProxyEnabled != nil && !v.Protected || v.LastSeen != nil && now.Sub(*v.LastSeen) > 30*time.Minute) {
			v.Presence = "offline"
		}
		switch {
		case v.Role == "identity_conflict":
			v.IdentityGroup = "identity_pending"
		case v.Protected:
			v.IdentityGroup = "protected"
		case v.Presence == "offline":
			v.IdentityGroup = "history"
		default:
			v.IdentityGroup = "current"
		}
		if v.ProxyEnabled == nil {
			v.PolicyPreference = "none"
		} else if *v.ProxyEnabled {
			v.PolicyPreference = "smart_split"
		} else {
			v.PolicyPreference = "direct"
		}
		switch v.EnrollmentState {
		case V2StateEnrolledSmartSplit:
			v.EffectiveState = "smart_split"
		case V2StateEnrolledDirectOnly:
			v.EffectiveState = "direct"
		case V2StatePending:
			if v.PendingReason == "awaiting_dhcp_lease" {
				v.EffectiveState = "pending_dhcp"
			} else if v.PendingReason == "awaiting_first_gateway_traffic" {
				v.EffectiveState = "pending_traffic"
			} else if v.PendingReason == "offline" {
				v.EffectiveState = "offline"
			} else {
				v.EffectiveState = "pending_apply"
			}
		case V2StateUnknown:
			v.EffectiveState = "unknown"
		default:
			v.EffectiveState = "unmanaged"
		}
		views = append(views, v)
	}
	changed := false
	for i := range enrolled {
		d := &enrolled[i]
		mac := clientMAC(d.MAC)
		waiting := d.Suspended && d.OfflinePreference && byMAC[mac] == "" && arp[d.IP] == "" && !x.host.ProtectedIPs[d.IP] && d.IP != routerIP && sameLANSourceIPv4(d.IP, gatewayLANIP) && deviceIDMAC(d.ID) == mac
		conflict := (d.Suspended && !waiting) || mac == "" || protected[mac] || arp[d.IP] != "" && arp[d.IP] != mac || byMAC[mac] != "" && byMAC[mac] != d.IP
		observed := recent[sourceKey(*d)]
		if recent == nil && d.BindingSince.IsZero() && activeIPs[d.IP] {
			observed = now
		}
		lastSeen := d.LastConfirmedAt
		if !conflict && mac != "" && arp[d.IP] == mac && validObservation(*d, observed, now) {
			// Presence follows the newest observation even when its write is batched.
			if lastSeen == nil || observed.After(*lastSeen) {
				lastSeen = &observed
			}
			if recordV2Observation(d, observed, now) {
				changed = true
				lastSeen = d.LastConfirmedAt
			}
		}
		reason := "awaiting_first_gateway_traffic"
		if waiting {
			if d.LastConfirmedAt != nil && now.Sub(*d.LastConfirmedAt) > 24*time.Hour {
				reason = "offline"
			} else {
				reason = "awaiting_dhcp_lease"
			}
		} else if arp[d.IP] == "" {
			reason = "offline"
		}
		// The UI keeps a verified enrollment while the same MAC still owns the
		// address. Manual policy changes still require recent traffic (confirmedV2).
		sameBinding := mac != "" && arp[d.IP] == mac
		unifiedBinding := len(unified) > 0 && unified[0] && mac != "" && deviceIDMAC(d.ID) == mac
		state := V2StatePending
		if conflict {
			state = V2StateUnknown
			reason = "identity_conflict"
			if x.roles[mac] != "" {
				reason = ""
			}
		} else if (sameBinding || unifiedBinding) && confirmedV2(*d, now, true) {
			reason = ""
			state = V2StateEnrolledDirectOnly
			if d.ProxyEnabled {
				state = V2StateEnrolledSmartSplit
			}
		}
		displayIP := d.IP
		if !waiting && (d.Suspended || arp[d.IP] != "") && arp[d.IP] != mac {
			displayIP = ""
		}
		add(V2DeviceView{PolicySource: d.PolicySource, ID: d.ID, IP: displayIP, MAC: mac, Name: d.Name, Alias: d.Alias, LastSeen: lastSeen, Protected: conflict, PendingReason: reason, EnrollmentMethod: d.EnrollmentMode, EnrollmentState: state, ProxyEnabled: &d.ProxyEnabled})
	}
	discover := func(ip, mac string) {
		add(V2DeviceView{ID: normalizeV2DeviceID(mac, ip), IP: ip, MAC: mac, EnrollmentState: V2StateNotEnrolled})
	}
	for mac, ip := range byMAC {
		discover(ip, mac)
	}
	for ip, r := range rows {
		discover(ip, clientMAC(r.MAC))
	}
	for mac := range ipv6 {
		discover("", mac)
	}
	sort.SliceStable(views, func(i, j int) bool {
		a, b := views[i], views[j]
		if (a.ProxyEnabled != nil) != (b.ProxyEnabled != nil) {
			return a.ProxyEnabled != nil
		}
		return a.IP+a.MAC < b.IP+b.MAC
	})
	hostView := x.hostView(gatewayLANIP)
	if traffic != nil {
		var down24, up24, downRate, upRate int64
		hasHostTraffic := false
		for _, r := range traffic.Devices {
			m := clientMAC(r.MAC)
			isHostRow := r.SubjectType == SubjectTypeHost || (m != "" && x.host.ProtectedMACs[m]) || (r.IP != "" && x.host.ProtectedIPs[r.IP])
			if !isHostRow {
				continue
			}
			hasHostTraffic = true
			down24 += r.Download24h
			up24 += r.Upload24h
			downRate += r.DownloadRate
			upRate += r.UploadRate
		}
		if hasHostTraffic {
			tot := down24 + up24
			hostView.Traffic = &V2TrafficAmounts{Download: &down24, Upload: &up24, Total: &tot}
			hostView.Live = &V2TrafficAmounts{Download: &downRate, Upload: &upRate}
		}
	}
	hostView.IdentityGroup = "protected"
	hostView.PolicyPreference = "none"
	hostView.EffectiveState = "unmanaged"
	out := append(views, hostView)
	nameFreq := map[string]int{}
	for _, v := range out {
		label := strings.ToLower(strings.TrimSpace(firstNonEmpty(v.Alias, v.Name)))
		if label != "" {
			nameFreq[label]++
		}
	}
	for i := range out {
		label := strings.ToLower(strings.TrimSpace(firstNonEmpty(out[i].Alias, out[i].Name)))
		if nameFreq[label] > 1 {
			out[i].SameNameCount = nameFreq[label]
		}
	}
	return out, changed
}

func confirmedV2(d V2EnrolledDevice, now time.Time, unified ...bool) bool {
	at := d.LastConfirmedAt
	stable := len(unified) > 0 && unified[0] && deviceIDMAC(d.ID) != "" && deviceIDMAC(d.ID) == clientMAC(d.MAC) && net.ParseIP(d.IP).To4() != nil
	return !d.Suspended && at != nil && !at.Before(d.BindingSince) && !at.Before(d.EnrolledAt) && !at.After(now) && (stable || now.Sub(*at) <= 5*time.Minute)
}

func validObservation(d V2EnrolledDevice, observed, now time.Time) bool {
	return !observed.Before(d.BindingSince) && !observed.Before(d.EnrolledAt) && !observed.After(now) && now.Sub(observed) <= 5*time.Minute
}

func recordV2Observation(d *V2EnrolledDevice, observed, now time.Time) bool {
	if !validObservation(*d, observed, now) {
		return false
	}
	// Align heartbeats to shared windows so a poll saves all active clients together.
	// A new binding or a first confirmation is always durable immediately.
	if last := d.LastConfirmedAt; last != nil && !last.Before(d.BindingSince) && !last.Before(d.EnrolledAt) && !last.After(now) {
		const bucket = 2 * time.Minute
		if !observed.After(*last) || (observed.Truncate(bucket).Equal(last.Truncate(bucket)) && now.Sub(*last) <= 5*time.Minute) {
			return false
		}
	}
	d.LastConfirmedAt = &observed
	return true
}
