package controlapi

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"open-mihomo-gateway/internal/mihomo"
)

func seedV2LedgerDB(t *testing.T, dbPath string, rows int) (int64, int64) {
	t.Helper()
	ctx := context.Background()
	if err := runDeviceLedgerSQLite(ctx, dbPath, deviceLedgerSchema); err != nil {
		t.Fatalf("seed v2 schema: %v", err)
	}
	baseTS := int64(1798350000)
	var sql strings.Builder
	sql.WriteString("BEGIN IMMEDIATE;\n")
	sql.WriteString(fmt.Sprintf(
		"INSERT INTO gateway_devices(device_id,subject_type,mac,ip,hostname,first_seen,last_seen,online,identity_source,user_alias,superseded_by) VALUES('mac:aa:bb:cc:00:00:01','CLIENT','aa:bb:cc:00:00:01','192.0.2.10','phone',%d,%d,1,'dhcp_lease','MyPhone','');\n",
		baseTS-3600, baseTS,
	))
	sql.WriteString(fmt.Sprintf(
		"INSERT INTO gateway_devices(device_id,subject_type,mac,ip,hostname,first_seen,last_seen,online,identity_source,user_alias,superseded_by) VALUES('mac:aa:bb:cc:00:00:02','CLIENT','aa:bb:cc:00:00:02','192.0.2.11','mesh-ap',%d,%d,1,'dhcp_lease','MeshAP','');\n",
		baseTS-3600, baseTS,
	))
	var wantDL, wantUL int64
	for i := 0; i < rows; i++ {
		dev := "mac:aa:bb:cc:00:00:01"
		subj := "CLIENT"
		egress := "VPN"
		prov := "provider-a"
		switch i % 3 {
		case 1:
			egress = "DIRECT"
			prov = ""
		case 2:
			dev = "system:unattributed"
			subj = "SYSTEM_UNATTRIBUTED"
			egress = "UNKNOWN"
			prov = ""
		}
		dl := int64(1000 + i)
		ul := int64(250 + (i % 100))
		wantDL += dl
		wantUL += ul
		sql.WriteString(fmt.Sprintf(
			"INSERT INTO gateway_traffic_buckets(bucket_timestamp,subject_type,subject_id,egress_type,provider_id,download_bytes,upload_bytes,source_revision,accounting_version) VALUES(%d,%s,%s,%s,%s,%d,%d,%s,2);\n",
			baseTS+int64(i*60), sqlQuote(subj), sqlQuote(dev), sqlQuote(egress), sqlQuote(prov), dl, ul, sqlQuote(fmt.Sprintf("seed-%d", i)),
		))
	}
	sql.WriteString("COMMIT;\n")
	if err := runDeviceLedgerSQLite(ctx, dbPath, sql.String()); err != nil {
		t.Fatalf("seed v2 rows: %v", err)
	}
	return wantDL, wantUL
}

func TestLedgerV3MigrationBackupRestoreAndIdempotency(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "ledger.sqlite")
	backupPath := filepath.Join(dir, "ledger.v2.backup.sqlite")

	wantDL, wantUL := seedV2LedgerDB(t, dbPath, 60)
	if err := BackupSQLiteDB(dbPath, backupPath); err != nil {
		t.Fatalf("backup failed: %v", err)
	}

	rep, err := MigrateLedgerV2ToV3(ctx, dbPath)
	if err != nil {
		t.Fatalf("migration failed: %v", err)
	}
	if rep.SchemaVersion != 3 || !rep.IntegrityOK || !rep.ByteTotalsMatch || !rep.RowCountsMatch || !rep.EventUniqueOK {
		t.Fatalf("unexpected migration report: %+v", rep)
	}
	if rep.V3DownloadBytes != wantDL || rep.V3UploadBytes != wantUL || rep.V3MigratedRows != 60 {
		t.Fatalf("byte/row mismatch: got dl=%d ul=%d rows=%d want dl=%d ul=%d rows=60",
			rep.V3DownloadBytes, rep.V3UploadBytes, rep.V3MigratedRows, wantDL, wantUL)
	}
	if rep.DeviceCount != 2 || rep.AddressCount != 2 {
		t.Fatalf("expected 2 devices and 2 seeded IPv4 addresses, got dev=%d addr=%d", rep.DeviceCount, rep.AddressCount)
	}
	// Alias preserved on migrated V2 table.
	alias, err := querySingleScalar(ctx, dbPath, `SELECT user_alias FROM gateway_devices WHERE device_id='mac:aa:bb:cc:00:00:01';`)
	if err != nil || alias != "MyPhone" {
		t.Fatalf("expected preserved alias MyPhone, got %q err=%v", alias, err)
	}

	// Repeated execution must be idempotent.
	rep2, err := MigrateLedgerV2ToV3(ctx, dbPath)
	if err != nil || !rep2.AlreadyMigrated || rep2.V3DownloadBytes != wantDL || rep2.V3UploadBytes != wantUL {
		t.Fatalf("repeated migration failed idempotency: %+v err=%v", rep2, err)
	}

	// Restore backup restores V2 state cleanly.
	if err := RestoreSQLiteDB(backupPath, dbPath); err != nil {
		t.Fatalf("restore failed: %v", err)
	}
	ver, _ := querySingleScalar(ctx, dbPath, `SELECT value FROM gateway_metadata WHERE key='gateway_accounting_version';`)
	if ver != "2" {
		t.Fatalf("expected restored schema version 2, got %q", ver)
	}
}

func TestLedgerV3EmptyAndLargeDBMigration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	// Empty DB migration.
	emptyDB := filepath.Join(dir, "empty.sqlite")
	repEmpty, err := MigrateLedgerV2ToV3(ctx, emptyDB)
	if err != nil || repEmpty.SchemaVersion != 3 || !repEmpty.IntegrityOK || repEmpty.V3MigratedRows != 0 {
		t.Fatalf("empty db migration failed: %+v err=%v", repEmpty, err)
	}

	// Large DB migration (5,000 V2 buckets).
	largeDB := filepath.Join(dir, "large.sqlite")
	wantDL, wantUL := seedV2LedgerDB(t, largeDB, 5000)
	start := time.Now()
	repLarge, err := MigrateLedgerV2ToV3(ctx, largeDB)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("large db migration failed: %v", err)
	}
	if repLarge.V3MigratedRows != 5000 || repLarge.V3DownloadBytes != wantDL || repLarge.V3UploadBytes != wantUL || !repLarge.IntegrityOK {
		t.Fatalf("large db integrity mismatch: %+v", repLarge)
	}
	t.Logf("large_db_migration_5000_rows=%s", elapsed)
}

func TestLedgerV3LoudConstraintRejectionAndRollback(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "fault.sqlite")
	if _, err := MigrateLedgerV2ToV3(ctx, dbPath); err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1798360000, 0).UTC()
	goodEv := TrafficEventV3{
		EventID:            BuildDeterministicEventID("sess", "c1", 1, 6, RouteTypeVPN),
		DeviceID:           "mac:11:22:33:44:55:66",
		MACAddress:         "11:22:33:44:55:66",
		SourceIP:           "2001:db8::10",
		DestinationIP:      "2001:db8:99::1",
		IPVersion:          6,
		Protocol:           "tcp",
		TrafficDirection:   "bidirectional",
		DownloadBytes:      4096,
		UploadBytes:        1024,
		RouteType:          RouteTypeVPN,
		ConnectionID:       "c1",
		ObservedAt:         now,
		IdentityConfidence: ConfidenceHigh,
		AccountingSource:   "mihomo_connections",
		ProviderID:         "dual-1",
	}
	if err := InsertTrafficEventsV3(ctx, dbPath, []TrafficEventV3{goodEv}); err != nil {
		t.Fatalf("insert valid event failed: %v", err)
	}
	// Duplicate replay must be idempotent (zero double count).
	if err := InsertTrafficEventsV3(ctx, dbPath, []TrafficEventV3{goodEv}); err != nil {
		t.Fatalf("duplicate replay should succeed idempotently: %v", err)
	}
	total, _ := querySingleInt64(ctx, dbPath, `SELECT COALESCE(SUM(download_bytes+upload_bytes),0) FROM gateway_traffic_buckets_v3;`)
	if total != 5120 {
		t.Fatalf("expected 5120 bytes after idempotent replay, got %d", total)
	}

	// Illegal SQL bypassing Go validator MUST fail loudly (NOT INSERT OR IGNORE!) and roll back.
	badSQL := fmt.Sprintf(`
BEGIN IMMEDIATE;
INSERT INTO gateway_traffic_events_v3 VALUES('ok-before-fail','mac:11:22:33:44:55:66','','','',6,'tcp','bidirectional',999,1,'DIRECT','c2',%d,'high','test','');
INSERT INTO gateway_traffic_events_v3 VALUES('bad-route','mac:11:22:33:44:55:66','','','',6,'tcp','bidirectional',10,10,'FAKE_DIRECT','c3',%d,'high','test','');
COMMIT;
`, now.Unix(), now.Unix())
	if err := runLedgerV3SQLite(ctx, dbPath, badSQL); err == nil {
		t.Fatal("CHECK constraint violation on route_type must fail loudly")
	}
	okBeforeFailCount, _ := querySingleInt64(ctx, dbPath, `SELECT COUNT(*) FROM gateway_traffic_events_v3 WHERE event_id='ok-before-fail';`)
	if okBeforeFailCount != 0 {
		t.Fatal("mid-transaction failure must roll back earlier statement in same transaction")
	}

	// Go validator rejects illegal values before hitting DB.
	badEv := goodEv
	badEv.EventID = "bad-neg"
	badEv.UploadBytes = -10
	if err := InsertTrafficEventsV3(ctx, dbPath, []TrafficEventV3{badEv}); err == nil {
		t.Fatal("negative bytes must be rejected")
	}
	badVer := goodEv
	badVer.EventID = "bad-ver"
	badVer.IPVersion = 5
	if err := InsertTrafficEventsV3(ctx, dbPath, []TrafficEventV3{badVer}); err == nil {
		t.Fatal("invalid ip_version must be rejected")
	}
}

func TestDeviceAddressRegistryIPv6LifecycleAndAttribution(t *testing.T) {
	reg := NewDeviceAddressRegistry(2 * time.Hour)
	base := time.Unix(1798360000, 0).UTC()

	// Preserve alias, manual policy, and Mesh protection across updates.
	reg.UpsertDevice(DeviceIdentityRecord{
		DeviceID:      "dev-a",
		MACAddress:    "aa:bb:cc:11:22:33",
		UserAlias:     "Alice-iPhone",
		PolicyMode:    "smart_split",
		ProtectedMesh: true,
		Online:        true,
	})
	reg.UpsertDevice(DeviceIdentityRecord{DeviceID: "dev-a", Hostname: "iphone.lan", Online: true})
	reg.BindAddress("dev-a", "aa:bb:cc:11:22:33", "192.0.2.20", AttrSourceDHCPLease, ConfidenceHigh, false, base, 2*time.Hour)
	reg.BindAddress("dev-a", "aa:bb:cc:11:22:33", "2001:db8::20", AttrSourceNDPNeighbor, ConfidenceHigh, false, base, 2*time.Hour)
	reg.BindAddress("dev-a", "aa:bb:cc:11:22:33", "2001:db8::cafe:1", AttrSourceNDPNeighbor, ConfidenceMedium, true, base, 30*time.Minute)
	reg.BindAddress("dev-a", "aa:bb:cc:11:22:33", "2001:db8::cafe:2", AttrSourceNDPNeighbor, ConfidenceMedium, true, base.Add(10*time.Minute), 30*time.Minute)

	// Single device, multiple IPv6 addresses, zero device explosion.
	if reg.DeviceCount() != 1 {
		t.Fatalf("expected 1 device, got %d", reg.DeviceCount())
	}
	if got := len(reg.DeviceIPv6Addresses("dev-a")); got != 3 {
		t.Fatalf("expected 3 IPv6 addresses (1 stable + 2 temp), got %d", got)
	}

	// Tier 1 > Tier 2 > Tier 3 > Tier 4 > Tier 5 attribution priority.
	r1 := reg.Attribute(AttributionEvidence{SourceIP: "2001:db8::cafe:2", ObservedMAC: "aa:bb:cc:11:22:33", ObservedAt: base.Add(15 * time.Minute)})
	if r1.DeviceID != "dev-a" || r1.AttributionSource != AttrSourceMACExact || r1.IdentityConfidence != ConfidenceHigh {
		t.Fatalf("unexpected tier-1 result: %+v", r1)
	}
	r4 := reg.Attribute(AttributionEvidence{SourceIP: "2001:db8::cafe:1", ObservedAt: base.Add(15 * time.Minute)})
	if r4.DeviceID != "dev-a" || r4.AttributionSource != AttrSourceIPHistory || r4.IdentityConfidence != ConfidenceMedium {
		t.Fatalf("unexpected tier-4 history result: %+v", r4)
	}

	// Conflict detection when second device claims same active IPv6.
	reg.BindAddress("dev-b", "de:ad:be:00:00:02", "2001:db8::beef:1", AttrSourceNDPNeighbor, ConfidenceMedium, false, base, 2*time.Hour)
	_, clean := reg.BindAddress("dev-a", "aa:bb:cc:11:22:33", "2001:db8::beef:1", AttrSourceNDPNeighbor, ConfidenceMedium, false, base.Add(time.Minute), 2*time.Hour)
	if clean {
		t.Fatal("expected conflict flag when two active devices claim same IP")
	}
	rConflict := reg.Attribute(AttributionEvidence{SourceIP: "2001:db8::beef:1", ObservedAt: base.Add(2 * time.Minute)})
	if rConflict.DeviceID != SystemUnattributedDeviceID || !rConflict.PendingConflict || rConflict.AttributionSource != AttrSourceConflict {
		t.Fatalf("conflicted IP must go to SYSTEM_UNATTRIBUTED, got %+v", rConflict)
	}
	// Resolve conflict restores unambiguous attribution.
	if !reg.ResolveConflict("2001:db8::beef:1", "dev-b", base.Add(3*time.Minute)) {
		t.Fatal("expected conflict resolution to succeed")
	}
	rResolved := reg.Attribute(AttributionEvidence{SourceIP: "2001:db8::beef:1", ObservedAt: base.Add(4 * time.Minute)})
	if rResolved.DeviceID != "dev-b" || rResolved.PendingConflict {
		t.Fatalf("expected resolved owner dev-b, got %+v", rResolved)
	}

	// Expiry + IP reuse by another device cleanly succeeds after expiration.
	expired := reg.ExpireAddresses(base.Add(45 * time.Minute))
	if expired < 2 {
		t.Fatalf("expected at least 2 temp IPv6 addresses expired, got %d", expired)
	}
	_, reuseClean := reg.BindAddress("dev-c", "ca:fe:ba:be:00:03", "2001:db8::cafe:1", AttrSourceDHCPLease, ConfidenceHigh, true, base.Add(50*time.Minute), time.Hour)
	if !reuseClean {
		t.Fatal("IP reuse after expiry must not conflict")
	}

	// MAC rotation creates honest new identity while keeping old device intact.
	reg.UpsertDevice(DeviceIdentityRecord{DeviceID: "dev-a-rot", MACAddress: "02:aa:bb:cc:dd:ee", Online: true})
	rRot := reg.Attribute(AttributionEvidence{ObservedMAC: "02:aa:bb:cc:dd:ee", ObservedAt: base.Add(time.Hour)})
	if rRot.DeviceID != "dev-a-rot" {
		t.Fatalf("rotated MAC must map to new device identity, got %+v", rRot)
	}
	// Missing NDP/context falls back to SYSTEM_UNATTRIBUTED (never guessed!).
	rMiss := reg.Attribute(AttributionEvidence{SourceIP: "2001:db8::9999", ObservedAt: base.Add(time.Hour)})
	if rMiss.DeviceID != SystemUnattributedDeviceID || rMiss.IdentityConfidence != ConfidenceUnknown {
		t.Fatalf("unknown source IP must be unattributed, got %+v", rMiss)
	}

	// Verify concurrent safety under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := fmt.Sprintf("2001:db8:0:%x::1", id)
			reg.BindAddress("dev-a", "aa:bb:cc:11:22:33", ip, AttrSourceNDPNeighbor, ConfidenceMedium, true, base, time.Hour)
			_ = reg.Attribute(AttributionEvidence{SourceIP: ip, ObservedAt: base})
		}(i)
	}
	wg.Wait()
}

func TestUnifiedRouteClassifierAndMeasurementStates(t *testing.T) {
	// IPv6 provider unsupported + proxy requested + unexpected DIRECT -> UNKNOWN + fail-closed!
	cDowngrade := ClassifyUnifiedRoute(RouteEvidence{
		IPVersion:             6,
		IdentityRecognized:    true,
		ObservedByGateway:     true,
		TerminalChain:         "DIRECT",
		ProxyPolicyRequested:  true,
		ProviderIPv6Verified:  false,
		FailClosedPolicyArmed: true,
	})
	if cDowngrade.RouteType != RouteTypeUNKNOWN || cDowngrade.FailClosedAction != "reject_no_direct_fallback" || cDowngrade.ActuallyTraversedVPN {
		t.Fatalf("unexpected silent downgrade handling: %+v", cDowngrade)
	}

	// Bypass detected -> UNKNOWN + block_bypass_leak.
	cBypass := ClassifyUnifiedRoute(RouteEvidence{
		IPVersion:            6,
		IdentityRecognized:   true,
		ObservedByGateway:    false,
		BypassDetected:       true,
		ProxyPolicyRequested: true,
	})
	if cBypass.RouteType != RouteTypeUNKNOWN || cBypass.FailClosedAction != "block_bypass_leak" {
		t.Fatalf("unexpected bypass handling: %+v", cBypass)
	}

	// DNS failure & kill-switch abnormal -> UNKNOWN + fail-closed.
	for _, tc := range []RouteEvidence{
		{IPVersion: 6, ObservedByGateway: true, DNSFailed: true, ProxyPolicyRequested: true, FailClosedPolicyArmed: true},
		{IPVersion: 6, ObservedByGateway: true, KillSwitchAbnormal: true, ProxyPolicyRequested: true, FailClosedPolicyArmed: true},
	} {
		got := ClassifyUnifiedRoute(tc)
		if got.RouteType != RouteTypeUNKNOWN || got.FailClosedAction != "reject_no_direct_fallback" {
			t.Fatalf("expected fail-closed UNKNOWN, got %+v", got)
		}
	}

	// Verified IPv6 VPN flow from Mihomo connection.
	conn := mihomo.Connection{
		ID:       "conn-v6",
		Metadata: map[string]any{"sourceIP": "2001:db8::10", "destinationIP": "2001:db8:99::1", "network": "tcp"},
		Chains:   []string{"dual-node", "open-surge-egress"},
	}
	cVPN := ClassifyConnectionRoute(conn, true, "dual-node", true, true, true, true)
	if cVPN.RouteType != RouteTypeVPN || !cVPN.ActuallyTraversedVPN || !cVPN.PathRecognized {
		t.Fatalf("expected verified IPv6 VPN, got %+v", cVPN)
	}
	// Same connection when provider IPv6 is NOT verified -> UNKNOWN (never VPN!).
	cUnv := ClassifyConnectionRoute(conn, true, "veee", true, false, true, true)
	if cUnv.RouteType != RouteTypeUNKNOWN || cUnv.ActuallyTraversedVPN {
		t.Fatalf("unverified IPv6 provider must never classify VPN, got %+v", cUnv)
	}

	// Measurement state distinguishes missing data from zero bytes.
	if s := DetermineMeasurementState(MeasurementInput{CollectorRunning: false}); s != MeasurementStateUnavailable {
		t.Fatalf("stopped collector = %s, want UNAVAILABLE", s)
	}
	if s := DetermineMeasurementState(MeasurementInput{CollectorRunning: true, SourceAvailable: true, SampleObserved: false}); s != MeasurementStateUnknown {
		t.Fatalf("no sample = %s, want UNKNOWN", s)
	}
	if s := DetermineMeasurementState(MeasurementInput{CollectorRunning: true, SourceAvailable: true, SampleObserved: true, HasIPv6BypassGap: true, TotalBytesInWindow: 100}); s != MeasurementStatePartial {
		t.Fatalf("bypass gap = %s, want PARTIAL", s)
	}
	if s := DetermineMeasurementState(MeasurementInput{CollectorRunning: true, SourceAvailable: true, SampleObserved: true, TotalBytesInWindow: 0}); s != MeasurementStateIdle {
		t.Fatalf("zero bytes with healthy sample = %s, want IDLE", s)
	}
	if s := DetermineMeasurementState(MeasurementInput{CollectorRunning: true, SourceAvailable: true, SampleObserved: true, TotalBytesInWindow: 50}); s != MeasurementStateActive {
		t.Fatalf("nonzero bytes = %s, want ACTIVE", s)
	}
}

func TestAPIBackwardCompatibilityAdditiveFields(t *testing.T) {
	// Ensure legacy V3.0.0 consumers decoding without new fields still match cleanly.
	snap := DeviceTrafficLogicalSnapshot{
		SchemaVersion:     SchemaVersion,
		GatewaySchema:     GatewaySchemaVersion,
		AccountingVersion: AccountingV3Version,
		Revision:          "r3-1:1",
		SampledAt:         time.Unix(1798360000, 0).UTC(),
		Scope:             DeviceTrafficLogicalScope,
		GatewayState:      OwnerStateOn,
		AccountingOwner:   "VeeeGateway",
		MeasurementState:  MeasurementStatePartial,
		IPVersionTotals: &IPVersionTrafficTotals{
			IPv4Download: 1000, IPv4Upload: 200,
			IPv6Download: 500, IPv6Upload: 100,
			VPNBytes: 1200, DirectBytes: 400, UnknownBytes: 200,
		},
		Devices: []DeviceTrafficLogicalRow{{
			DeviceID:           "mac:aa:bb:cc:00:00:01",
			SubjectType:        SubjectTypeClient,
			DisplayName:        "Phone",
			IP:                 "192.0.2.10",
			MAC:                "aa:bb:cc:00:00:01",
			Download24h:        1500,
			Upload24h:          300,
			IPv4Download24h:    1000,
			IPv4Upload24h:      200,
			IPv6Download24h:    500,
			IPv6Upload24h:      100,
			IPv6Addresses:      []string{"2001:db8::10"},
			IdentityConfidence: ConfidenceHigh,
			AttributionSource:  AttrSourceNDPNeighbor,
		}},
		Totals: DeviceTrafficLogicalTotals{Download24h: 1500, Upload24h: 300},
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	var legacy struct {
		SchemaVersion int `json:"schema_version"`
		Totals        struct {
			Download24h int64 `json:"download_24h"`
			Upload24h   int64 `json:"upload_24h"`
		} `json:"totals"`
		Devices []struct {
			DeviceID    string `json:"device_id"`
			Download24h int64  `json:"download_24h"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(raw, &legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.Totals.Download24h != 1500 || legacy.Totals.Upload24h != 300 || len(legacy.Devices) != 1 || legacy.Devices[0].Download24h != 1500 {
		t.Fatalf("legacy API decode mismatch: %+v", legacy)
	}
}

func benchmarkRegistryScale(b *testing.B, count int) {
	reg := NewDeviceAddressRegistry(24 * time.Hour)
	now := time.Unix(1798360000, 0).UTC()
	ips := make([]string, count)
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("dev-%d", i)
		mac := fmt.Sprintf("02:00:%02x:%02x:%02x:%02x", (i>>24)&0xff, (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		ip6 := fmt.Sprintf("2001:db8:0:%x::1", i+1)
		ips[i] = ip6
		reg.BindAddress(id, mac, ip6, AttrSourceNDPNeighbor, ConfidenceMedium, true, now, time.Hour)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = reg.Attribute(AttributionEvidence{SourceIP: ips[i%count], ObservedAt: now})
	}
}

func BenchmarkLedgerV3Attribution25(b *testing.B)  { benchmarkRegistryScale(b, 25) }
func BenchmarkLedgerV3Attribution100(b *testing.B) { benchmarkRegistryScale(b, 100) }
func BenchmarkLedgerV3Attribution300(b *testing.B) { benchmarkRegistryScale(b, 300) }
func BenchmarkLedgerV3Attribution500(b *testing.B) { benchmarkRegistryScale(b, 500) }
