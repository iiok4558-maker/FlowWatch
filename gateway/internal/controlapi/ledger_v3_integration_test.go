package controlapi

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"open-mihomo-gateway/internal/mihomo"
)

func TestLedgerV3IngestorDualStackMergeAndClassification(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "ingest_v3.sqlite")
	if _, err := MigrateLedgerV2ToV3(ctx, dbPath); err != nil {
		t.Fatal(err)
	}

	reg := NewDeviceAddressRegistry(24 * time.Hour)
	base := time.Unix(1798370000, 0).UTC()
	reg.UpsertDevice(DeviceIdentityRecord{DeviceID: "dev-phone", MACAddress: "aa:bb:cc:11:22:33", Online: true})
	reg.BindAddress("dev-phone", "aa:bb:cc:11:22:33", "192.0.2.20", AttrSourceDHCPLease, ConfidenceHigh, false, base, time.Hour)
	reg.BindAddress("dev-phone", "aa:bb:cc:11:22:33", "2001:db8::cafe:1", AttrSourceNDPNeighbor, ConfidenceMedium, true, base, time.Hour)

	ing := NewLedgerV3Ingestor("r32-sess", reg)
	opts := IngestOptions{
		SourceAvailable:      true,
		HasIPv6BypassGap:     false,
		ProviderID:           "dualstack-wg",
		ProviderReady:        true,
		ProviderIPv6Verified: true,
		FailClosedArmed:      true,
		ObservedAt:           base,
		ProxyRequestedByDev:  map[string]bool{"dev-phone": true},
	}

	// Sample 1: establish initial baseline (no deltas emitted yet).
	snap1 := mihomo.ConnectionsSnapshot{
		Connections: []mihomo.Connection{
			{ID: "c-v4", Start: "t1", Metadata: map[string]any{"sourceIP": "192.0.2.20", "destinationIP": "198.51.100.1", "network": "tcp"}, Chains: []string{"dualstack-wg"}, Upload: 100, Download: 200},
			{ID: "c-v6-vpn", Start: "t1", Metadata: map[string]any{"sourceIP": "2001:db8::cafe:1", "destinationIP": "2001:db8:99::1", "network": "udp"}, Chains: []string{"dualstack-wg"}, Upload: 300, Download: 400},
			{ID: "c-v6-dir", Start: "t1", Metadata: map[string]any{"sourceIP": "2001:db8::cafe:1", "destinationIP": "2001:db8:cn::1", "network": "tcp"}, Chains: []string{"DIRECT"}, Upload: 50, Download: 100},
		},
	}
	r1, err := ing.IngestAndPersist(ctx, dbPath, snap1, opts)
	if err != nil {
		t.Fatal(err)
	}
	if r1.MeasurementState != MeasurementStateIdle || len(r1.Events) != 0 {
		t.Fatalf("initial baseline should be IDLE with 0 events, got %+v", r1)
	}

	// Sample 2: deltas across IPv4 VPN, IPv6 VPN, IPv6 DIRECT + new unattributed IPv6 connection.
	opts.ObservedAt = base.Add(2 * time.Second)
	snap2 := mihomo.ConnectionsSnapshot{
		Connections: []mihomo.Connection{
			{ID: "c-v4", Start: "t1", Metadata: map[string]any{"sourceIP": "192.0.2.20", "destinationIP": "198.51.100.1", "network": "tcp"}, Chains: []string{"dualstack-wg"}, Upload: 200, Download: 700},
			{ID: "c-v6-vpn", Start: "t1", Metadata: map[string]any{"sourceIP": "2001:db8::cafe:1", "destinationIP": "2001:db8:99::1", "network": "udp"}, Chains: []string{"dualstack-wg"}, Upload: 500, Download: 1400},
			{ID: "c-v6-dir", Start: "t1", Metadata: map[string]any{"sourceIP": "2001:db8::cafe:1", "destinationIP": "2001:db8:cn::1", "network": "tcp"}, Chains: []string{"DIRECT"}, Upload: 150, Download: 500},
			{ID: "c-v6-unk", Start: "t2", Metadata: map[string]any{"sourceIP": "2001:db8::dead:99", "destinationIP": "2001:db8:88::1", "network": "tcp"}, Chains: []string{"dualstack-wg"}, Upload: 40, Download: 60},
		},
	}
	r2, err := ing.IngestAndPersist(ctx, dbPath, snap2, opts)
	if err != nil {
		t.Fatal(err)
	}
	if r2.MeasurementState != MeasurementStateActive {
		t.Fatalf("expected ACTIVE, got %s", r2.MeasurementState)
	}
	// Deltas: c-v4=600, c-v6-vpn=1200, c-v6-dir=500, c-v6-unk=100 => total=2400
	if r2.IPv4Bytes != 600 || r2.IPv6Bytes != 1800 || r2.VPNBytes != 1900 || r2.DirectBytes != 500 || r2.UnknownBytes != 0 {
		t.Fatalf("unexpected totals: %+v", r2)
	}
	// Verify DB persists merged dev-phone across both IPv4 & IPv6 + system:unattributed for unknown source IP.
	phoneSum, _ := querySingleInt64(ctx, dbPath, `SELECT COALESCE(SUM(download_bytes+upload_bytes),0) FROM gateway_traffic_buckets_v3 WHERE device_id='dev-phone';`)
	unkSum, _ := querySingleInt64(ctx, dbPath, `SELECT COALESCE(SUM(download_bytes+upload_bytes),0) FROM gateway_traffic_buckets_v3 WHERE device_id='system:unattributed';`)
	if phoneSum != 2300 || unkSum != 100 {
		t.Fatalf("unexpected DB sums: phone=%d unattributed=%d", phoneSum, unkSum)
	}

	// Sample 3: provider loses IPv6 verification -> new IPv6 VPN delta MUST classify UNKNOWN (never VPN!).
	opts.ObservedAt = base.Add(4 * time.Second)
	opts.ProviderIPv6Verified = false
	opts.HasIPv6BypassGap = true
	snap3 := mihomo.ConnectionsSnapshot{
		Connections: []mihomo.Connection{
			{ID: "c-v6-vpn", Start: "t1", Metadata: map[string]any{"sourceIP": "2001:db8::cafe:1", "destinationIP": "2001:db8:99::1", "network": "udp"}, Chains: []string{"dualstack-wg"}, Upload: 600, Download: 1700},
		},
	}
	r3, err := ing.IngestAndPersist(ctx, dbPath, snap3, opts)
	if err != nil {
		t.Fatal(err)
	}
	if r3.MeasurementState != MeasurementStatePartial || r3.UnknownBytes != 400 || r3.VPNBytes != 0 {
		t.Fatalf("unverified IPv6 provider must emit PARTIAL + UNKNOWN bytes, got %+v", r3)
	}

	// Sample 4: source unavailable -> UNAVAILABLE (never zero/IDLE).
	r4 := ing.IngestSnapshot(mihomo.ConnectionsSnapshot{}, IngestOptions{SourceAvailable: false})
	if r4.MeasurementState != MeasurementStateUnavailable {
		t.Fatalf("expected UNAVAILABLE, got %s", r4.MeasurementState)
	}
}
