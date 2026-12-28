package controlapi

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Read calendar totals and hourly device history under the same lock as
// pending bucket commits. Empty intervals are gaps, not measured zeroes.
func (l *DeviceTrafficLedger) dashboardHistory(ctx context.Context, now time.Time) (*int64, map[string][]*int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).Unix()
	first := now.Truncate(time.Hour).Add(-23 * time.Hour).Unix()
	rows, err := queryDeviceLedgerSQLite(ctx, l.dbPath, fmt.Sprintf(`SELECT subject_id,bucket_timestamp/3600*3600,SUM(download_bytes+upload_bytes),SUM(CASE WHEN bucket_timestamp >= %d THEN download_bytes+upload_bytes ELSE 0 END) FROM gateway_traffic_buckets WHERE bucket_timestamp >= %d GROUP BY subject_id,bucket_timestamp/3600;`, midnight, min(first, midnight)))
	if err != nil {
		return nil, nil
	}
	var today int64
	series := map[string][]*int64{}
	add := func(id string, ts, n int64) {
		if ts < first || ts > now.Unix() {
			return
		}
		id = l.resolveIdentityID(id)
		if series[id] == nil {
			series[id] = make([]*int64, 24)
		}
		i := (ts - first) / 3600
		if series[id][i] == nil {
			series[id][i] = new(int64)
		}
		*series[id][i] += n
	}
	for _, row := range rows {
		if len(row) != 4 {
			return nil, nil
		}
		ts, e1 := strconv.ParseInt(row[1], 10, 64)
		n, e2 := strconv.ParseInt(row[2], 10, 64)
		d, e3 := strconv.ParseInt(row[3], 10, 64)
		if e1 != nil || e2 != nil || e3 != nil {
			return nil, nil
		}
		today += d
		add(row[0], ts, n)
	}
	for _, p := range l.pending {
		if p.BucketTimestamp >= midnight {
			today += p.Download + p.Upload
		}
		add(p.SubjectID, p.BucketTimestamp, p.Download+p.Upload)
	}
	return &today, series
}

func deviceSnapshot(t V2LedgerSnapshot) *DeviceTrafficLogicalSnapshot {
	if t.Unavailable {
		return nil
	}
	if t.RawSnapshot != nil {
		return t.RawSnapshot
	}
	snap := &DeviceTrafficLogicalSnapshot{}
	for _, d := range t.Devices {
		snap.Devices = append(snap.Devices, DeviceTrafficLogicalRow{
			DeviceID: d.DeviceID, SubjectType: SubjectTypeClient, IP: d.IP, MAC: d.MAC, Hostname: d.Hostname, LastSeen: d.LastSeen,
			Download24h: d.Download24h, Upload24h: d.Upload24h, DownloadRate: int64(d.DownloadRate), UploadRate: int64(d.UploadRate), EgressBreakdown: d.Parts})
	}
	return snap
}
func hasRoutableIPv6(addrs []string) bool {
	for _, raw := range addrs {
		ip := net.ParseIP(raw)
		if ip != nil && ip.To4() == nil && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() {
			return true
		}
	}
	return false
}

func deviceIPv6Status(d V2DeviceView, status V2RuntimeStatus) string {
	if d.Role == "gateway_host" {
		if len(d.IPv6) > 0 {
			return "双栈接入"
		}
		return "仅 IPv4"
	}
	if d.Protected {
		return "受保护（未纳管）"
	}
	if status.GatewayState != "running" {
		return "网关未运行"
	}
	if len(d.IPv6) == 0 {
		return "未观测到地址"
	}
	if !hasRoutableIPv6(d.IPv6) {
		return "仅链路本地"
	}
	if status.IPv6Mode == "full_proxy" {
		if d.ProxyEnabled != nil && *d.ProxyEnabled {
			return "规则就绪（受限于路由器 RA）"
		}
		return "正常直连"
	}
	if status.IPv6Mode == "controlled_compat" {
		return "受控兼容"
	}
	if status.IPv6Mode == "vpn_unsupported" {
		return "IPv6 存在绕行风险（VPN 不支持）"
	}
	if status.IPv6Mode == "probe_failed" {
		return "IPv6 出口检测失败"
	}
	return "未接管（路由器 RA）"
}

func applySelectors(views []V2DeviceView, status V2RuntimeStatus) {
	for i := range views {
		d := &views[i]
		d.Protected = d.Protected || d.IP == status.RouterIP || !sameLANSourceIPv4(d.IP, status.LANIP)
		if d.ProxyEnabled == nil {
			d.IPv6Status = deviceIPv6Status(*d, status)
			continue
		}
		if d.Protected || status.GatewayState != "running" {
			d.EnrollmentState = V2StateUnknown
			d.EffectiveState = "unknown"
			d.ProxyEnabled = nil
			d.IPv6Status = deviceIPv6Status(*d, status)
			continue
		}
		if d.EnrollmentState == V2StatePending {
			d.IPv6Status = deviceIPv6Status(*d, status)
			continue
		}
		enabled := false
		switch status.Selectors["device/"+d.ID+"/foreign"] {
		case "DIRECT":
			d.EnrollmentState = V2StateEnrolledDirectOnly
			d.EffectiveState = "direct"
		case "open-surge-egress":
			enabled = true
			d.EnrollmentState = V2StateEnrolledSmartSplit
			d.EffectiveState = "smart_split"
		default:
			d.EnrollmentState = V2StateUnknown
			d.EffectiveState = "unknown"
			d.ProxyEnabled = nil
			d.IPv6Status = deviceIPv6Status(*d, status)
			continue
		}
		d.ProxyEnabled = &enabled
		d.IPv6Status = deviceIPv6Status(*d, status)
	}
}
func (s *Server) handleAlias(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Alias string `json:"alias"`
	}
	if decodeJSON(r, &req, 1024) != nil || len([]rune(req.Alias)) > 48 || strings.ContainsAny(req.Alias, "\r\n\x00") {
		writeError(w, 422, "invalid_alias", "别名最多 48 字")
		return
	}
	s.v2DevicesMu.Lock()
	defer s.v2DevicesMu.Unlock()
	ds, e := s.store.V2Devices()
	if e != nil {
		writeError(w, 500, "read_failed", "读取设备失败")
		return
	}
	alias := strings.TrimSpace(req.Alias)
	// A label for a discovered MAC never enrolls the device or changes policy.
	id := r.PathValue("id")
	if id != "host_gateway" && deviceIDMAC(id) == "" {
		writeError(w, 422, "identity_required", "需有效 MAC 地址")
		return
	}
	if err := s.store.saveDeviceAlias(id, alias); err != nil {
		writeError(w, 500, "save_failed", "保存失败")
		return
	}
	for i := range ds {
		if ds[i].ID == id && ds[i].Alias != alias {
			ds[i].Alias = alias
			if s.store.SaveV2Devices(ds) != nil {
				writeError(w, 500, "save_failed", "保存失败")
				return
			}
			break
		}
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Store) saveDeviceAlias(id, alias string) error {
	settings, err := s.V2Settings()
	if err != nil || settings.Aliases[id] == alias {
		return err
	}
	if alias == "" {
		delete(settings.Aliases, id)
	} else {
		if settings.Aliases == nil {
			settings.Aliases = map[string]string{}
		}
		settings.Aliases[id] = alias
	}
	return s.SaveV2Settings(settings)
}
