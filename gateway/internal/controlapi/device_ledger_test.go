package controlapi

import (
	"context"
	"fmt"
	"testing"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/mihomo"
)

func TestDeviceLedgerUsesStableMACIdentityAndPreservesOfflineHistory(t *testing.T) {
	root := t.TempDir()
	ledger := newDeviceTrafficLedger(root)
	base := time.Date(2026, 9, 15, 2, 0, 0, 0, time.UTC)
	cfg := config.Config{Gateway: config.GatewayConfig{LANIP: "192.168.50.1"}}
	mac := "aa:bb:cc:dd:ee:ff"
	status := OwnerGatewayStatus{
		State:              OwnerStateOn,
		ObservedAt:         base,
		LANInterface:       "en0",
		LANInterfaceKind:   "ETHERNET",
		LANInterfaceActive: true,
		ProviderID:         "veee",
		ProviderState:      OwnerProviderReady,
		ProviderHealth:     OwnerProviderHealthy,
		Devices: []OwnerDeviceStatus{{
			DeviceID: "mac:" + mac, MAC: mac, IP: "192.168.50.100", Hostname: "living-room", Online: true,
			FirstSeen: timePointer(base), LastSeen: base,
		}},
	}

	first := mihomo.ConnectionsSnapshot{Connections: []mihomo.Connection{
		{ID: "direct-flow", Start: base.Format(time.RFC3339), Download: 10, Upload: 1, Chains: []string{"DIRECT"}, Metadata: map[string]any{"sourceIP": "192.168.50.100", "type": "tun"}},
		{ID: "vpn-flow", Start: base.Format(time.RFC3339), Download: 20, Upload: 2, Chains: []string{"veee"}, Metadata: map[string]any{"sourceIP": "192.168.50.100", "type": "tun"}},
	}}
	ledger.recordSample(status, cfg, first, nil, base)

	// The address changes, but the MAC remains the stable device identity.
	status.ObservedAt = base.Add(2 * time.Second)
	status.Devices[0].IP = "192.168.50.101"
	status.Devices[0].LastSeen = base.Add(2 * time.Second)
	second := mihomo.ConnectionsSnapshot{Connections: []mihomo.Connection{
		{ID: "direct-flow", Start: base.Format(time.RFC3339), Download: 110, Upload: 11, Chains: []string{"DIRECT"}, Metadata: map[string]any{"sourceIP": "192.168.50.101", "type": "tun"}},
		{ID: "vpn-flow", Start: base.Format(time.RFC3339), Download: 220, Upload: 22, Chains: []string{"veee"}, Metadata: map[string]any{"sourceIP": "192.168.50.101", "type": "tun"}},
	}}
	ledger.recordSample(status, cfg, second, nil, base.Add(2*time.Second))

	// Replaying the same cumulative source snapshot must not add another delta.
	ledger.recordSample(status, cfg, second, nil, base.Add(4*time.Second))

	snapshot := ledger.readSnapshot(context.Background(), status, true)
	if snapshot.AccountingVersion != GatewayAccountingVersion || snapshot.GatewaySchema != GatewaySchemaVersion {
		t.Fatalf("snapshot version=%#v", snapshot)
	}
	var device *DeviceTrafficLogicalRow
	for index := range snapshot.Devices {
		if snapshot.Devices[index].DeviceID == "mac:"+mac {
			device = &snapshot.Devices[index]
			break
		}
	}
	if device == nil {
		t.Fatalf("stable MAC device missing: %#v", snapshot.Devices)
	}
	if device.IP != "192.168.50.101" || device.Download24h != 300 || device.Upload24h != 30 {
		t.Fatalf("unexpected device identity/bytes=%#v", *device)
	}
	if snapshot.Totals.Download24h != 300 || snapshot.Totals.Upload24h != 30 {
		t.Fatalf("replay duplicated totals=%#v", snapshot.Totals)
	}

	// An expired lease keeps the identity and its history, but marks it offline.
	status.ObservedAt = base.Add(8 * time.Second)
	status.Devices[0].Online = false
	status.Devices[0].LastSeen = base.Add(2 * time.Second)
	ledger.recordSample(status, cfg, mihomo.ConnectionsSnapshot{}, nil, base.Add(8*time.Second))
	offline := ledger.readSnapshot(context.Background(), status, true)
	for _, row := range offline.Devices {
		if row.DeviceID == "mac:"+mac {
			if row.Online || row.Download24h != 300 {
				t.Fatalf("offline history was not retained=%#v", row)
			}
			return
		}
	}
	t.Fatalf("offline device identity disappeared: %#v", offline.Devices)
}

func TestDeviceLedgerClassifiesHostUnattributedAndEgress(t *testing.T) {
	base := time.Date(2026, 9, 15, 2, 0, 0, 0, time.UTC)
	status := OwnerGatewayStatus{
		State:         OwnerStateOn,
		ObservedAt:    base,
		ProviderID:    "veee",
		ProviderState: OwnerProviderReady,
	}
	local := mihomo.Connection{ID: "host", Metadata: map[string]any{"sourceIP": "127.0.0.1", "process": "curl"}}
	if identity := classifyLedgerIdentity(local, nil, status, "192.168.50.1", nil); identity.SubjectType != SubjectTypeHost || identity.DeviceID != HostDeviceID {
		t.Fatalf("host identity=%#v", identity)
	}
	// A real TUN-originated host flow may not expose process metadata.  The
	// configured TUN address is still an owner-local source and must not be
	// mistaken for an unknown device.
	tunLocal := mihomo.Connection{ID: "tun-host", Metadata: map[string]any{"sourceIP": "198.18.0.1", "type": "tun"}}
	if identity := classifyLedgerIdentity(tunLocal, nil, status, "192.168.50.1", map[string]struct{}{"198.18.0.1": {}}); identity.SubjectType != SubjectTypeHost || identity.DeviceID != HostDeviceID {
		t.Fatalf("TUN host identity=%#v", identity)
	}
	unknown := mihomo.Connection{ID: "unknown", Metadata: map[string]any{"sourceIP": "10.0.0.8"}}
	if identity := classifyLedgerIdentity(unknown, nil, status, "192.168.50.1", nil); identity.SubjectType != SubjectTypeSystemUnattributed || identity.DeviceID != SystemUnattributedDeviceID {
		t.Fatalf("unattributed identity=%#v", identity)
	}
	if egress, provider := classifyLedgerEgress([]string{"DIRECT"}, status); egress != EgressTypeDirect || provider != "" {
		t.Fatalf("direct egress=%s provider=%s", egress, provider)
	}
	if egress, provider := classifyLedgerEgress([]string{"Veee"}, status); egress != EgressTypeVPN || provider != "veee" {
		t.Fatalf("VPN egress=%s provider=%s", egress, provider)
	}
	if egress, provider := classifyLedgerEgress([]string{"DIRECT", "Veee"}, status); egress != EgressTypeVPN || provider != "veee" {
		t.Fatalf("terminal VPN decision was not authoritative egress=%s provider=%s", egress, provider)
	}
	if egress, provider := classifyLedgerEgress([]string{"Veee", "DIRECT"}, status); egress != EgressTypeDirect || provider != "" {
		t.Fatalf("terminal DIRECT decision was not authoritative egress=%s provider=%s", egress, provider)
	}
	status.ProviderState = OwnerProviderUnknown
	if egress, provider := classifyLedgerEgress([]string{"Veee"}, status); egress != EgressTypeUnknown || provider != "" {
		t.Fatalf("unknown egress=%s provider=%s", egress, provider)
	}
}

func TestDeviceLedgerUpgradesUnambiguousProvisionalIdentityToMAC(t *testing.T) {
	root := t.TempDir()
	ledger := newDeviceTrafficLedger(root)
	base := time.Date(2026, 9, 15, 5, 0, 0, 0, time.UTC)
	provisional := provisionalDeviceID("192.168.50.100")
	ledger.identities[provisional] = ledgerIdentity{
		DeviceID: provisional, SubjectType: SubjectTypeClient, IP: "192.168.50.100",
		Hostname: "old-name", UserAlias: "我的设备", FirstSeen: base.Add(-time.Hour), LastSeen: base,
		IdentitySource: "observed_traffic", Online: false,
	}
	mac := "aa:bb:cc:dd:ee:ff"
	status := OwnerGatewayStatus{
		State: OwnerStateOn, ObservedAt: base.Add(time.Minute),
		Devices: []OwnerDeviceStatus{{MAC: mac, IP: "192.168.50.100", Hostname: "new-name", Online: true, LastSeen: base.Add(time.Minute)}},
	}
	ledger.updateIdentities(status, "192.168.50.1", status.ObservedAt)
	stable := "mac:" + mac
	if ledger.identityAliases[provisional] != stable {
		t.Fatalf("missing provisional alias map=%#v", ledger.identityAliases)
	}
	if ledger.identities[provisional].SupersededBy != stable {
		t.Fatalf("old identity was not superseded=%#v", ledger.identities[provisional])
	}
	if got := ledger.identities[stable]; got.UserAlias != "我的设备" || got.FirstSeen != base.Add(-time.Hour) || got.IP != "192.168.50.100" {
		t.Fatalf("stable identity lost metadata=%#v", got)
	}
	if got := ledger.resolveIdentityID(provisional); got != stable {
		t.Fatalf("history resolution=%q", got)
	}
}

func TestDeviceLedgerResetsCumulativeBaselineWithoutPhantomBytes(t *testing.T) {
	root := t.TempDir()
	ledger := newDeviceTrafficLedger(root)
	base := time.Date(2026, 9, 15, 3, 0, 0, 0, time.UTC)
	cfg := config.Config{Gateway: config.GatewayConfig{LANIP: "192.168.50.1"}}
	status := OwnerGatewayStatus{State: OwnerStateOn, ObservedAt: base, ProviderID: "veee", ProviderState: OwnerProviderReady}
	connection := func(value int64) mihomo.ConnectionsSnapshot {
		return mihomo.ConnectionsSnapshot{Connections: []mihomo.Connection{{ID: "flow", Start: "stable", Download: value, Chains: []string{"DIRECT"}, Metadata: map[string]any{"sourceIP": "192.168.50.1", "process": "host"}}}}
	}
	ledger.recordSample(status, cfg, connection(1_000), nil, base)
	ledger.recordSample(status, cfg, connection(1_200), nil, base.Add(2*time.Second))
	// Counter reset establishes a new baseline and contributes nothing.
	ledger.recordSample(status, cfg, connection(20), nil, base.Add(4*time.Second))
	snapshot := ledger.readSnapshot(context.Background(), status, true)
	if snapshot.Totals.Download24h != 200 {
		t.Fatalf("counter reset created phantom bytes=%d", snapshot.Totals.Download24h)
	}
}

func TestDeviceLedgerKeepsPendingDeltaVisibleUntilMinuteCommit(t *testing.T) {
	root := t.TempDir()
	ledger := newDeviceTrafficLedger(root)
	base := time.Date(2026, 9, 15, 4, 0, 0, 0, time.UTC)
	cfg := config.Config{Gateway: config.GatewayConfig{LANIP: "192.168.60.1"}}
	status := OwnerGatewayStatus{State: OwnerStateOn, ObservedAt: base, ProviderID: "veee", ProviderState: OwnerProviderReady}
	snapshot := func(value int64) mihomo.ConnectionsSnapshot {
		return mihomo.ConnectionsSnapshot{Connections: []mihomo.Connection{{
			ID: "pending-flow", Start: "stable", Download: value, Upload: 0,
			Chains: []string{"DIRECT"}, Metadata: map[string]any{"sourceIP": "192.168.60.100"},
		}}}
	}
	ledger.recordSample(status, cfg, snapshot(100), nil, base)
	ledger.recordSample(status, cfg, snapshot(250), nil, base.Add(2*time.Second))
	read := ledger.readSnapshot(context.Background(), status, true)
	if read.Totals.Download24h != 150 {
		t.Fatalf("pending delta missing from immutable read=%d", read.Totals.Download24h)
	}
	rows, err := queryDeviceLedgerSQLite(context.Background(), ledger.dbPath, "SELECT COALESCE(SUM(download_bytes),0) FROM gateway_traffic_buckets;")
	if err != nil {
		t.Fatalf("query buckets: %v", err)
	}
	if len(rows) != 1 || len(rows[0]) != 1 || rows[0][0] != "0" {
		t.Fatalf("read forced an early SQLite commit=%v", rows)
	}
	ledger.recordSample(status, cfg, snapshot(300), nil, base.Add(12*time.Second))
	ledger.recordSample(status, cfg, snapshot(300), nil, base.Add(62*time.Second))
	rows, err = queryDeviceLedgerSQLite(context.Background(), ledger.dbPath, "SELECT COALESCE(SUM(download_bytes),0) FROM gateway_traffic_buckets;")
	if err != nil {
		t.Fatalf("query committed buckets: %v", err)
	}
	if len(rows) != 1 || len(rows[0]) != 1 || rows[0][0] != "200" {
		t.Fatalf("minute commit total=%v", rows)
	}
}

func TestLegacyDirectEgressMigrationPreservesAllBytesAsUnknown(t *testing.T) {
	root := t.TempDir()
	ledger := newDeviceTrafficLedger(root)
	if err := ledger.ensure(context.Background()); err != nil {
		t.Fatalf("initial ledger: %v", err)
	}
	stamp := time.Date(2026, 9, 15, 8, 0, 0, 0, time.UTC).Unix()
	seed := `
INSERT INTO gateway_traffic_buckets(bucket_timestamp,subject_type,subject_id,egress_type,provider_id,download_bytes,upload_bytes,source_revision,accounting_version) VALUES (` +
		fmt.Sprintf("%d,'CLIENT','mac:aa:bb:cc:dd:ee:ff','DIRECT','',123,4,'legacy',1", stamp) + `);
INSERT INTO gateway_traffic_buckets(bucket_timestamp,subject_type,subject_id,egress_type,provider_id,download_bytes,upload_bytes,source_revision,accounting_version) VALUES (` +
		fmt.Sprintf("%d,'CLIENT','mac:aa:bb:cc:dd:ee:ff','VPN','veee',7,8,'legacy',1", stamp) + `);
UPDATE gateway_metadata SET value='1' WHERE key='gateway_accounting_version';
DELETE FROM gateway_metadata WHERE key='gateway_egress_migration_v2';
`
	if err := runDeviceLedgerSQLite(context.Background(), ledger.dbPath, seed); err != nil {
		t.Fatalf("seed old ledger: %v", err)
	}
	migrated := newDeviceTrafficLedger(root)
	if err := migrated.ensure(context.Background()); err != nil {
		t.Fatalf("migrate ledger: %v", err)
	}
	rows, err := queryDeviceLedgerSQLite(context.Background(), migrated.dbPath, `SELECT egress_type,COALESCE(SUM(download_bytes),0),COALESCE(SUM(upload_bytes),0) FROM gateway_traffic_buckets GROUP BY egress_type ORDER BY egress_type;`)
	if err != nil {
		t.Fatalf("query migrated ledger: %v", err)
	}
	if len(rows) != 2 || rows[0][0] != "UNKNOWN" || rows[0][1] != "123" || rows[0][2] != "4" || rows[1][0] != "VPN" || rows[1][1] != "7" || rows[1][2] != "8" {
		t.Fatalf("unexpected migrated egress=%v", rows)
	}
	total, err := queryDeviceLedgerSQLite(context.Background(), migrated.dbPath, `SELECT COALESCE(SUM(download_bytes),0),COALESCE(SUM(upload_bytes),0) FROM gateway_traffic_buckets;`)
	if err != nil || len(total) != 1 || total[0][0] != "130" || total[0][1] != "12" {
		t.Fatalf("logical total changed during migration=%v err=%v", total, err)
	}
}

func TestEgressTraceCarriesFinalDecisionAndLedgerDelta(t *testing.T) {
	root := t.TempDir()
	ledger := newDeviceTrafficLedger(root)
	base := time.Date(2026, 9, 15, 9, 0, 0, 0, time.UTC)
	cfg := config.Config{Gateway: config.GatewayConfig{LANIP: "192.168.50.1"}}
	status := OwnerGatewayStatus{State: OwnerStateOn, ObservedAt: base, ProviderID: "veee", ProviderState: OwnerProviderReady, ProviderHealth: OwnerProviderHealthy, Devices: []OwnerDeviceStatus{{DeviceID: "mac:aa:bb:cc:dd:ee:ff", MAC: "aa:bb:cc:dd:ee:ff", IP: "192.168.50.100", Online: true}}}
	first := mihomo.ConnectionsSnapshot{Connections: []mihomo.Connection{{ID: "codex-flow", Start: "stable", Download: 10, Upload: 4, Chains: []string{"open-surge-egress", "Veee"}, Rule: "MATCH", RulePayload: "hashed-only", Metadata: map[string]any{"sourceIP": "192.168.50.100", "host": "api.example.test", "network": "udp"}}}}
	ledger.recordSample(status, cfg, first, nil, base)
	second := mihomo.ConnectionsSnapshot{Connections: []mihomo.Connection{{ID: "codex-flow", Start: "stable", Download: 110, Upload: 14, Chains: []string{"open-surge-egress", "Veee"}, Rule: "MATCH", RulePayload: "hashed-only", Metadata: map[string]any{"sourceIP": "192.168.50.100", "host": "api.example.test", "network": "udp"}}}}
	traces := ledger.buildEgressTraceRecords(status, cfg, second, base.Add(2*time.Second))
	if len(traces) != 1 {
		t.Fatalf("trace count=%d", len(traces))
	}
	trace := traces[0]
	if trace.SubjectID != "mac:aa:bb:cc:dd:ee:ff" || trace.LedgerEgress != EgressTypeVPN || trace.ActualOutbound != "VPN:veee" || trace.FinalDecision != "Veee" {
		t.Fatalf("unexpected trace=%#v", trace)
	}
	if trace.DownloadDelta != 100 || trace.UploadDelta != 10 || trace.NetworkProtocol != "UDP" || trace.DestinationHost != "api.example.test" || trace.RuleTag == "" || len(trace.FlowIDHash) != 16 {
		t.Fatalf("trace lost sanitized evidence=%#v", trace)
	}
}

func TestDeviceLedgerReusedIPDoesNotReplayAlias(t *testing.T) {
	l := newDeviceTrafficLedger(t.TempDir())
	const ip = "192.168.50.100"
	const old = "aa:bb:cc:dd:ee:02"
	const next = "aa:bb:cc:dd:ee:04"
	cfg := config.Config{Gateway: config.GatewayConfig{LANIP: "192.168.50.1"}}
	base := time.Now().UTC()
	sample := func(i int, mac string) {
		at := base.Add(time.Duration(i) * time.Second)
		st := OwnerGatewayStatus{State: OwnerStateOn, ObservedAt: at}
		if mac != "" {
			st.Devices = []OwnerDeviceStatus{{IP: ip, MAC: mac, Online: true, LastSeen: at}}
		}
		c := mihomo.Connection{ID: "flow", Download: int64(i * 10), Metadata: map[string]any{"sourceIP": ip}}
		l.recordSample(st, cfg, mihomo.ConnectionsSnapshot{Connections: []mihomo.Connection{c}}, nil, at)
	}
	for i, m := range []string{"", "", old, old, "", "", next, next} {
		sample(i, m)
	}
	if l.resolveIdentityID(provisionalDeviceID(ip)) != "mac:"+old {
		t.Fatal(l.identityAliases)
	}
	totals := map[string]int64{}
	for _, e := range l.pending {
		totals[l.resolveIdentityID(e.SubjectID)] += e.Download
	}
	if totals["mac:"+old] != 20 || totals[SystemUnattributedDeviceID] != 10 || totals["mac:"+next] != 10 {
		t.Fatal(totals)
	}
}

func TestDeviceLedgerConflictingLeaseKeepsProvisionalHistorySeparate(t *testing.T) {
	l := newDeviceTrafficLedger(t.TempDir())
	const ip = "192.168.50.100"
	const old = "aa:bb:cc:dd:ee:02"
	const next = "aa:bb:cc:dd:ee:04"
	id := provisionalDeviceID(ip)
	now := time.Now().UTC()
	l.identities["mac:"+old] = ledgerIdentity{DeviceID: "mac:" + old, SubjectType: SubjectTypeClient, IP: ip, MAC: old}
	l.identities[id] = ledgerIdentity{DeviceID: id, SubjectType: SubjectTypeClient, IP: ip, UserAlias: "unverified", LastSeen: now}
	l.updateIdentities(OwnerGatewayStatus{Devices: []OwnerDeviceStatus{{IP: ip, MAC: next}}}, "192.168.50.1", now)
	if l.resolveIdentityID(id) != id || l.identities["mac:"+next].UserAlias != "" {
		t.Fatal(l.identities, l.identityAliases)
	}
}

func TestDeviceLedgerDualStackAndReadOnlyWindows(t *testing.T) {
	now := time.Now().UTC()
	const mac = "aa:bb:cc:dd:ee:12"
	owner := OwnerDeviceStatus{MAC: mac, IP: "172.27.41.12", IPv6s: []string{"fd00::12", "2001:db8::1234"}, Online: true, LastSeen: now}
	st := OwnerGatewayStatus{State: OwnerStateOn, ObservedAt: now, Devices: []OwnerDeviceStatus{owner}}
	cfg := config.Config{Gateway: config.GatewayConfig{LANIP: "172.27.41.1"}}
	l := newDeviceTrafficLedger(t.TempDir())
	snap := mihomo.ConnectionsSnapshot{}
	for _, src := range []string{owner.IP, "fd00:0::12", "2001:db8::1234"} {
		snap.Connections = append(snap.Connections, mihomo.Connection{ID: src, Start: now.Add(-time.Minute).Format(time.RFC3339), Chains: []string{"DIRECT"}, Metadata: map[string]any{"sourceIP": src}})
	}
	l.recordSample(st, cfg, snap, nil, now.Add(-2*time.Second))
	for i := range snap.Connections {
		snap.Connections[i].Download = 100
	}
	l.recordSample(st, cfg, snap, nil, now)
	r := V2HelperRuntime{ledger: l}
	for _, window := range []string{"live", "24h"} {
		out := r.Traffic(context.Background(), V2TrafficWindowRequest{Window: window})
		found := false
		for _, row := range out.RawSnapshot.Devices {
			if row.SubjectType != SubjectTypeClient {
				continue
			}
			if found || row.DeviceID != "mac:"+mac || row.IP != owner.IP || row.Download24h != 300 || row.DownloadRate != 150 {
				t.Fatal(row)
			}
			found = true
		}
		if !found {
			t.Fatal(out)
		}
		r.samplerCancel = func() {}
		l.liveObservedAt = now.Add(-3 * time.Second)
	}
	other := owner
	other.MAC = "aa:bb:cc:dd:ee:13"
	other.IP = "172.27.41.13"
	if _, ok := leaseIdentityByIP([]OwnerDeviceStatus{owner, other})["fd00::12"]; ok {
		t.Fatal("ambiguous IPv6 owner")
	}
}
