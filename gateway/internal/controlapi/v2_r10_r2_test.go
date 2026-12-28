package controlapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"open-mihomo-gateway/internal/macosnetwork"
	"open-mihomo-gateway/internal/routeradapter"
	"open-mihomo-gateway/internal/vpnprovider"
)

func TestUnifiedIPv6StatusMachine(t *testing.T) {
	cases := []struct {
		name     string
		status   V2RuntimeStatus
		directV6 string
		wantCode string
		wantVPN  string
		wantRisk bool
	}{
		{
			name:     "gateway_stopped",
			status:   V2RuntimeStatus{GatewayState: "stopped"},
			wantCode: IPv6StatusUnmanaged,
			wantVPN:  IPv6StatusUnmanaged,
			wantRisk: false,
		},
		{
			name: "veee_ipv4_translated_with_router_ra",
			status: V2RuntimeStatus{
				GatewayState: "running",
				IPv6Mode:     "vpn_unsupported",
				ActiveProvider: &vpnprovider.Descriptor{
					Available: true,
					Capabilities: vpnprovider.ProtocolCapabilities{
						IPv6:         false,
						IPv6State:    vpnprovider.CapabilityStateUnsupported,
						IPv6EgressIP: "203.0.113.17",
					},
				},
			},
			directV6: "2001:db8:31:20::1",
			wantCode: IPv6StatusBypassRisk,
			wantVPN:  IPv6StatusVPNUnsupported,
			wantRisk: true,
		},
		{
			name: "probe_failed_stays_unknown",
			status: V2RuntimeStatus{
				GatewayState: "running",
				IPv6Mode:     "probe_failed",
				ActiveProvider: &vpnprovider.Descriptor{
					Available: true,
					Capabilities: vpnprovider.ProtocolCapabilities{
						IPv6:      false,
						IPv6State: vpnprovider.CapabilityStateProbeFailed,
					},
				},
			},
			wantCode: IPv6StatusProbeFailed,
			wantVPN:  IPv6StatusProbeFailed,
			wantRisk: true,
		},
		{
			name: "verified_global_ipv6_non_local",
			status: V2RuntimeStatus{
				GatewayState: "running",
				IPv6Mode:     "full_proxy",
				ActiveProvider: &vpnprovider.Descriptor{
					Available: true,
					Capabilities: vpnprovider.ProtocolCapabilities{
						IPv6:             true,
						IPv6State:        vpnprovider.CapabilityStateVerified,
						IPv6EgressIP:     "2606:4700:100::5",
						IPv6EgressASN:    "AS13335",
						IPv6LocalISPLeak: false,
					},
				},
			},
			wantCode: IPv6StatusVPNVerified,
			wantVPN:  IPv6StatusVPNVerified,
			wantRisk: true, // router still manages LAN RA
		},
		{
			name: "direct_only_policy",
			status: V2RuntimeStatus{
				GatewayState: "running",
				PolicyMode:   "direct_only",
			},
			wantCode: IPv6StatusDirect,
			wantVPN:  IPv6StatusUnmanaged,
			wantRisk: false,
		},
		{
			name: "missing_state_never_infers_verified",
			status: V2RuntimeStatus{
				GatewayState: "running",
				IPv6Mode:     "full_proxy",
				ActiveProvider: &vpnprovider.Descriptor{
					Available:    true,
					Capabilities: vpnprovider.ProtocolCapabilities{IPv6: true},
				},
			},
			wantCode: IPv6StatusProbeFailed,
			wantVPN:  IPv6StatusProbeFailed,
			wantRisk: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep := buildIPv6StatusReport(tc.status, "", tc.directV6)
			if rep.Code != tc.wantCode || rep.VPNCode != tc.wantVPN || rep.BypassRisk != tc.wantRisk {
				t.Fatalf("got %+v, want code=%s vpn=%s risk=%v", rep, tc.wantCode, tc.wantVPN, tc.wantRisk)
			}
			if describeIPv6Policy(tc.status) != rep.Label {
				t.Fatalf("describeIPv6Policy mismatch: %q vs %q", describeIPv6Policy(tc.status), rep.Label)
			}
		})
	}
}

func TestComputeDeviceCountsDisjointInvariant(t *testing.T) {
	yes := true
	views := []V2DeviceView{
		{ID: "host_gateway", Role: "gateway_host", Protected: true, Presence: "online"},
		{ID: "router", Role: "main_router", Protected: true, Presence: "online"},
		{ID: "conflict_1", Role: "identity_conflict", Protected: true, Presence: "offline"},
		{ID: "dev_cur", Role: "client", IP: "172.27.41.9", MAC: "02:42:10:20:30:11", Presence: "online", EnrollmentState: V2StateEnrolledSmartSplit, ProxyEnabled: &yes, PolicySource: PolicySourceDefaultSmartSplit},
		{ID: "dev_off", Role: "client", IP: "172.27.41.4", MAC: "02:42:10:20:30:02", Presence: "offline", EnrollmentState: V2StatePending, PendingReason: "offline"},
	}
	c := computeDeviceCounts(views)
	if c.IdentityPending != 1 || c.ProtectedCount != 2 || c.CurrentClients != 1 || c.HistoryOffline != 1 {
		t.Fatalf("unexpected counts: %+v", c)
	}
	sum := c.IdentityPending + c.ProtectedCount + c.CurrentClients + c.HistoryOffline
	if sum != c.TotalRecords {
		t.Fatalf("partition sum %d != TotalRecords %d (%+v)", sum, c.TotalRecords, c)
	}
}

func TestBenignMallocStackLoggingFiltered(t *testing.T) {
	noise := "opensurge-helper(45829) MallocStackLogging: can't turn off malloc stack logging because it was not enabled."
	if !isBenignSystemNoise(noise) {
		t.Fatal("expected MallocStackLogging to be classified as benign system noise")
	}
	if lvl := classifyLogLevel("stderr", noise); lvl != "info" {
		t.Fatalf("expected info for benign stderr noise, got %q", lvl)
	}
	realErr := "pfctl: Anchor does not exist"
	if isBenignSystemNoise(realErr) {
		t.Fatal("unexpected noise classification for real error")
	}
	if lvl := classifyLogLevel("stderr", realErr); lvl != "error" {
		t.Fatalf("expected error for real stderr line, got %q", lvl)
	}
	// Arbitrary stderr line merely mentioning mallocstacklogging MUST remain error.
	otherMalloc := "opensurge-helper(1) mallocstacklogging fatal corruption"
	if isBenignSystemNoise(otherMalloc) || classifyLogLevel("stderr", otherMalloc) != "error" {
		t.Fatalf("expected arbitrary mallocstacklogging stderr line to remain error")
	}
}

func TestCancelDrainUpdatesLastDeployedAtPreservingFirst(t *testing.T) {
	routerSnap := routeradapter.Snapshot{
		Router: "172.27.41.1",
		DHCP:   routeradapter.DHCPConfig{Start: "172.27.41.2", End: "172.27.41.253", Gateway: "172.27.41.1", DNS: "0.0.0.0", DNS2: "0.0.0.0"},
	}
	s, _, _, _ := setupR9DeployFixture(t, routerSnap)
	now := time.Date(2026, 12, 26, 14, 31, 14, 0, time.UTC)
	s.deployMgr().nowFn = func() time.Time { return now }
	snap := deploymentSnapshot{
		At:           "2026-12-15T16:19:03Z",
		Phase:        "draining",
		DesiredState: DesiredDraining,
		Generation:   1,
		OperationID:  "restore-old",
		Gateway:      "172.27.41.254",
		DrainStarted: now.Add(-time.Hour),
		Mac:          macosnetwork.MacNetworkSnapshot{Mode: macosnetwork.IPv4ModeDHCP, IPv6Mode: "Automatic", Snapshot: macosnetwork.Snapshot{NetworkService: "Ethernet", Interface: "en0", IPv4: "172.27.41.14", Router: "172.27.41.1", SubnetMask: "255.255.255.0"}},
		Router:       routerSnap,
	}
	if err := saveDeployment(s.snapshotPath(), snap); err != nil {
		t.Fatal(err)
	}
	if err := saveDeployment(s.recordPath(), deploymentRecord{At: snap.At, Phase: "draining", OperationID: snap.OperationID, Generation: 1}); err != nil {
		t.Fatal(err)
	}
	code, out := deployPost(t, s, `{"action":"cancel_drain","router_password":"pw"}`, "idem-r2-ts")
	if code != http.StatusOK {
		t.Fatalf("cancel_drain failed: %d %v", code, out)
	}
	if out["first_deployed_at"] != "2026-12-15T16:19:03Z" {
		t.Fatalf("first_deployed_at = %v, want 2026-12-15T16:19:03Z", out["first_deployed_at"])
	}
	if out["last_deployed_at"] != "2026-12-26T14:31:14Z" || out["deployed_at"] != "2026-12-26T14:31:14Z" {
		t.Fatalf("last_deployed_at/deployed_at = %v/%v, want 2026-12-26T14:31:14Z", out["last_deployed_at"], out["deployed_at"])
	}
}

func TestHandleV2DeviceResetPolicy(t *testing.T) {
	routerSnap := routeradapter.Snapshot{
		Router: "172.27.41.1",
		DHCP:   routeradapter.DHCPConfig{Start: "172.27.41.2", End: "172.27.41.253", Gateway: "172.27.41.1", DNS: "0.0.0.0", DNS2: "0.0.0.0"},
	}
	s, h, _, _ := setupR9DeployFixture(t, routerSnap)
	h.status.GatewayState = "running"
	h.status.LANInterface = "en0"
	h.status.LANIP = "172.27.41.254"
	h.status.RouterIP = "172.27.41.1"
	mac := "aa:bb:cc:dd:ee:11"
	protMAC := "02:42:10:20:30:12"
	h.status.LANNeighbors = []macosnetwork.Neighbor{
		{IP: "172.27.41.50", MAC: mac, Interface: "en0"},
		{IP: "172.27.41.106", MAC: protMAC, Interface: "en0"},
	}
	now := time.Now().UTC()
	if err := saveDeployment(s.snapshotPath(), deploymentSnapshot{
		At: now.Format(time.RFC3339), Phase: "deployed", DesiredState: DesiredDeployed,
		Generation: 1, OperationID: "dep-r2", Gateway: "172.27.41.254",
		Mac:    macosnetwork.MacNetworkSnapshot{Mode: macosnetwork.IPv4ModeDHCP, IPv6Mode: "Automatic", Snapshot: macosnetwork.Snapshot{NetworkService: "Ethernet", Interface: "en0", IPv4: "172.27.41.14", Router: "172.27.41.1", SubnetMask: "255.255.255.0"}},
		Router: routerSnap,
	}); err != nil {
		t.Fatal(err)
	}
	if err := saveDeployment(s.recordPath(), deploymentRecord{At: now.Format(time.RFC3339), Router: "172.27.41.1", Gateway: "172.27.41.254", Phase: "deployed", Generation: 1}); err != nil {
		t.Fatal(err)
	}
	store := s.store
	id := normalizeV2DeviceID(mac, "172.27.41.50")
	protID := normalizeV2DeviceID(protMAC, "172.27.41.106")
	conflictMAC := "02:42:10:20:30:09"
	conflictID := normalizeV2DeviceID(conflictMAC, "172.27.41.8")
	orphanID := normalizeV2DeviceID("12:34:56:78:9a:bc", "172.27.41.88")
	if err := store.SaveV2Settings(V2SettingsState{
		DefaultPolicy:           PolicySourceDefaultSmartSplit,
		PolicySchemaVersion:     2,
		ManualPolicyOverrides:   map[string]string{id: PolicySourceManualDirect, orphanID: PolicySourceManualDirect, conflictID: PolicySourceManualDirect},
		Aliases:                 map[string]string{id: "MyPhone"},
		ConfirmedInfrastructure: map[string]string{protMAC: "mesh_node"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveV2Devices([]V2EnrolledDevice{
		{
			ID: id, IP: "172.27.41.50", MAC: mac, Alias: "MyPhone",
			PolicySource: PolicySourceManualDirect, ProxyEnabled: false, EnrolledAt: now,
		},
		{
			ID: conflictID, IP: "172.27.41.8", MAC: conflictMAC, Suspended: true,
			PolicySource: PolicySourceManualDirect, ProxyEnabled: false, EnrolledAt: now,
		},
		{
			ID: protID, IP: "172.27.41.106", MAC: protMAC,
			PolicySource: PolicySourceDefaultSmartSplit, ProxyEnabled: false, EnrolledAt: now,
		},
	}); err != nil {
		t.Fatal(err)
	}
	// Protected, dynamic identity_conflict, and orphan override devices MUST be rejected with 409.
	for _, badID := range []string{protID, conflictID, orphanID} {
		pReq := httptest.NewRequest(http.MethodPost, "/api/v1/v2/devices/"+badID+"/reset-policy", nil)
		pReq.SetPathValue("id", badID)
		pRec := httptest.NewRecorder()
		s.handleV2DeviceResetPolicy(pRec, pReq)
		if pRec.Code != http.StatusConflict {
			t.Fatalf("expected 409 for device %s reset-policy, got %d %s", badID, pRec.Code, pRec.Body.String())
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/v2/devices/"+id+"/reset-policy", nil)
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	s.handleV2DeviceResetPolicy(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("reset-policy failed: %d %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	st, _ := store.V2Settings()
	if _, still := st.ManualPolicyOverrides[id]; still {
		t.Fatalf("expected override deleted, got %#v", st.ManualPolicyOverrides)
	}
	if st.Aliases[id] != "MyPhone" {
		t.Fatalf("expected alias preserved, got %#v", st.Aliases)
	}
	ds, _ := store.V2Devices()
	if len(ds) != 3 {
		t.Fatalf("unexpected device count after reset: %+v", ds)
	}
	for _, d := range ds {
		if d.ID == id && (d.PolicySource != PolicySourceDefaultSmartSplit || !d.ProxyEnabled) {
			t.Fatalf("unexpected reset device: %+v", d)
		}
		if d.ID == conflictID && d.PolicySource != PolicySourceManualDirect {
			t.Fatalf("conflict device unexpectedly modified: %+v", d)
		}
	}
}

func TestRecordFromSnapshotPreservesTimestamps(t *testing.T) {
	snap := deploymentSnapshot{
		At:              "2026-12-15T16:19:03Z",
		FirstDeployedAt: "2026-12-15T16:19:03Z",
		LastDeployedAt:  "2026-12-26T14:31:14Z",
		Router:          routeradapter.Snapshot{Router: "172.27.41.1", DHCP: routeradapter.DHCPConfig{DNS: "0.0.0.0"}},
		Gateway:         "172.27.41.254",
		OperationID:     "op-1",
		Generation:      2,
	}
	rec := recordFromSnapshot(snap, "draining")
	if rec.FirstDeployedAt != "2026-12-15T16:19:03Z" || rec.LastDeployedAt != "2026-12-26T14:31:14Z" || rec.At != "2026-12-26T14:31:14Z" {
		t.Fatalf("unexpected record timestamps: %+v", rec)
	}
	restored := recordFromSnapshot(snap, "restored")
	if restored.FirstDeployedAt != "2026-12-15T16:19:03Z" || restored.LastDeployedAt != "2026-12-26T14:31:14Z" || restored.Phase != "restored" {
		t.Fatalf("unexpected restored record: %+v", restored)
	}
}
