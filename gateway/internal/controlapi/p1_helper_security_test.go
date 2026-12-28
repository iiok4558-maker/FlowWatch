package controlapi

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"open-mihomo-gateway/internal/runtime"
)

func shortUnixSocketPath(t *testing.T, name string) string {
	t.Helper()
	// Keep AF_UNIX path well below Darwin's 104-byte sun_path limit.
	path := filepath.Join("/tmp", "fw-p1-"+name+"-"+time.Now().Format("150405.000000000")+".sock")
	t.Cleanup(func() { _ = os.Remove(path) })
	return path
}

func TestHelperPrimitiveAllowlistRejectsArbitraryCommandsAndPaths(t *testing.T) {
	valid := []HelperPrimitiveRequest{
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveSysctlSnapshotEnable},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveSysctlRestore},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitivePFOwnershipAcquire},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitivePFAnchorLoad, AnchorName: "com.apple/open_mihomo_gateway"},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitivePFTableSyncSelected, AnchorName: "com.apple/open_mihomo_gateway", SelectedIPv4: []string{"192.168.1.50"}},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitivePFAnchorUnload, AnchorName: "com.apple/open_mihomo_gateway"},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitivePFOwnershipRelease, PFToken: "123456"},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveL2TakeoverPrepare, Interface: "en0", GatewayIP: "192.168.1.20", GatewayMAC: "02:11:22:33:44:55"},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveL2TakeoverReleaseAll},
	}
	for _, req := range valid {
		if err := ValidateHelperPrimitiveRequest(req); err != nil {
			t.Fatalf("expected valid primitive %s, got error: %v", req.Primitive, err)
		}
	}

	invalid := []HelperPrimitiveRequest{
		{ContractVersion: 99, Primitive: HelperPrimitiveSysctlSnapshotEnable},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveOp("EXEC_SHELL")},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitivePFAnchorLoad, AnchorName: "../../etc/pf.conf"},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitivePFAnchorLoad, AnchorName: "test;rm -rf /"},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitivePFTableSyncSelected, AnchorName: "com.apple/open_mihomo_gateway", SelectedIPv4: []string{"127.0.0.1"}},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitivePFOwnershipRelease, PFToken: "not-numeric"},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveL2TakeoverPrepare, Interface: "en0;id", GatewayIP: "192.168.1.20", GatewayMAC: "02:11:22:33:44:55"},
	}
	for _, req := range invalid {
		if err := ValidateHelperPrimitiveRequest(req); err == nil {
			t.Fatalf("expected primitive %#v to be rejected", req)
		}
	}
}

func TestServeOwnerHelperPermissionsSymlinkRefusalAndPeerCreds(t *testing.T) {
	t.Run("refuses_symlink_socket_target", func(t *testing.T) {
		target := filepath.Join(t.TempDir(), "real.sock")
		if err := os.WriteFile(target, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		symlinkSock := filepath.Join(t.TempDir(), "link.sock")
		if err := os.Symlink(target, symlinkSock); err != nil {
			t.Fatal(err)
		}
		err := serveOwnerHelper(context.Background(), ownerHelperOptions{
			socketPath:  symlinkSock,
			requireRoot: false,
		})
		if err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink error, got %v", err)
		}
	})

	t.Run("enforces_0660_socket_permissions_and_real_darwin_peercred", func(t *testing.T) {
		sockPath := shortUnixSocketPath(t, "perm")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		root := t.TempDir()
		owner := productionOwnerForRoot(root)
		owner.bootSessionID = func() (string, error) { return "boot-test", nil }

		var seenCreds ownerPeerCredentials
		var credsMu sync.Mutex

		errCh := make(chan error, 1)
		go func() {
			errCh <- serveOwnerHelper(ctx, ownerHelperOptions{
				socketPath:  sockPath,
				requireRoot: false,
				ownerRoot:   root,
				owner:       owner,
				peerCreds: func(conn net.Conn) (ownerPeerCredentials, error) {
					creds, err := readUnixPeerCredentials(conn)
					credsMu.Lock()
					seenCreds = creds
					credsMu.Unlock()
					return creds, err
				},
			})
		}()

		var info os.FileInfo
		for range 50 {
			var statErr error
			info, statErr = os.Lstat(sockPath)
			if statErr == nil {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if info == nil {
			t.Fatal("owner helper socket did not appear")
		}
		if info.Mode().Perm() != 0o660 {
			t.Fatalf("socket mode = %o, want 0660", info.Mode().Perm())
		}

		resp := (OwnerHelperClient{SocketPath: sockPath}).Execute(context.Background(), OwnerOperationSnapshotStatus)
		if !resp.OK || resp.Snapshot == nil || resp.Snapshot.StatePresent {
			t.Fatalf("SNAPSHOT_STATUS response=%#v", resp)
		}

		credsMu.Lock()
		gotCreds := seenCreds
		credsMu.Unlock()
		if !gotCreds.Supported || !gotCreds.Valid || gotCreds.UID != uint32(os.Geteuid()) || gotCreds.PID != os.Getpid() {
			t.Fatalf("unexpected kernel peer credentials: %#v (want uid=%d pid=%d)", gotCreds, os.Geteuid(), os.Getpid())
		}

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("serveOwnerHelper error = %v", err)
		}
	})

	t.Run("rejects_unauthorized_peer_uid_before_owner_execution", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		defer clientConn.Close()
		var called atomic.Bool
		owner := ownerExecutorFunc(func(_ context.Context, op OwnerOperation) OwnerBoundaryResponse {
			called.Store(true)
			return OwnerBoundaryResponse{ContractVersion: OwnerBoundaryContractVersion, Operation: op, OK: true}
		})
		go handleOwnerHelperConnWithAuth(
			context.Background(),
			serverConn,
			owner,
			func(net.Conn) (ownerPeerCredentials, error) {
				return ownerPeerCredentials{Supported: true, Valid: true, UID: 65534}, nil
			},
			func(creds ownerPeerCredentials) bool {
				return authorizeOwnerPeer(creds, uint32(os.Geteuid()), nil)
			},
		)
		go func() {
			_, _ = clientConn.Write([]byte(`{"contract_version":1,"operation":"STATUS"}` + "\n"))
		}()
		var resp OwnerBoundaryResponse
		if err := json.NewDecoder(clientConn).Decode(&resp); err != nil {
			t.Fatal(err)
		}
		if resp.OK || resp.ErrorCode != OwnerErrorUnauthenticated {
			t.Fatalf("expected UNAUTHENTICATED, got %#v", resp)
		}
		if called.Load() {
			t.Fatalf("unauthorized peer was allowed to invoke owner executor")
		}
	})
}

func TestProductionOwnerSingleOwnerConcurrencyExclusion(t *testing.T) {
	root := t.TempDir()
	owner := productionOwnerForRoot(root)
	owner.bootSessionID = func() (string, error) { return "boot-lock", nil }

	enteredStart := make(chan struct{})
	releaseStart := make(chan struct{})
	var startCalls atomic.Int32
	var statusCalls atomic.Int32

	owner.command = func(_ context.Context, scriptName, _ string, _ time.Duration) ([]byte, error) {
		switch scriptName {
		case "status-production.sh":
			n := statusCalls.Add(1)
			if n <= 1 {
				return ownerFixtureStatus("STOPPED", "DISABLED"), nil
			}
			return ownerFixtureStatus("RUNNING", "READY"), nil
		case "start-production.sh":
			startCalls.Add(1)
			close(enteredStart)
			<-releaseStart
			return []byte("started"), nil
		default:
			return nil, nil
		}
	}

	firstDone := make(chan OwnerBoundaryResponse, 1)
	go func() {
		firstDone <- owner.Execute(context.Background(), OwnerOperationStart)
	}()

	<-enteredStart

	// Concurrent second START while first START owns lifecycle lock must fail closed with OWNER_CONFLICT.
	secondResp := owner.Execute(context.Background(), OwnerOperationStart)
	if secondResp.OK || secondResp.ErrorCode != OwnerErrorOwnerConflict {
		close(releaseStart)
		t.Fatalf("concurrent second START expected OWNER_CONFLICT, got %#v", secondResp)
	}

	// Second independent ProductionOwner pointing at the same canonical root is also excluded via flock.
	secondOwner := productionOwnerForRoot(root)
	secondOwnerResp := secondOwner.Execute(context.Background(), OwnerOperationStart)
	if secondOwnerResp.OK || secondOwnerResp.ErrorCode != OwnerErrorOwnerConflict {
		close(releaseStart)
		t.Fatalf("cross-instance concurrent START expected OWNER_CONFLICT, got %#v", secondOwnerResp)
	}

	close(releaseStart)
	firstResp := <-firstDone
	if !firstResp.OK || firstResp.Result != "STARTED" {
		t.Fatalf("first START failed: %#v", firstResp)
	}
	if startCalls.Load() != 1 {
		t.Fatalf("start-production.sh called %d times, want 1", startCalls.Load())
	}
}

func TestProductionOwnerSnapshotAndRecoveryCheckAcrossBootSessions(t *testing.T) {
	root := t.TempDir()
	rtDir := filepath.Join(root, "runtime")
	if err := os.MkdirAll(rtDir, 0o755); err != nil {
		t.Fatal(err)
	}
	state := runtime.State{
		GatewayMode:      "same_lan_selective_l2",
		BootSessionID:    "boot-old",
		PFAnchorName:     "com.apple/open_mihomo_gateway",
		PFAnchorLoaded:   true,
		PFOwnershipState: runtime.PFOwnershipOwned,
		PFReferenceToken: "777",
		L2TakeoverActive: true,
		RecoveryStage:    runtime.RecoveryStageActive,
		SysctlBefore: &runtime.SysctlSnapshot{
			IPv4Forwarding: runtime.SysctlKeySnapshot{Key: "net.inet.ip.forwarding", Before: "0", Applied: "1", Modified: true},
			IPv4Redirect:   &runtime.SysctlKeySnapshot{Key: "net.inet.ip.redirect", Before: "1", Applied: "0", Modified: true},
		},
		StartedAt: time.Now().UTC(),
	}
	if err := runtime.SaveState(filepath.Join(rtDir, "state.json"), state); err != nil {
		t.Fatal(err)
	}

	owner := productionOwnerForRoot(root)
	owner.bootSessionID = func() (string, error) { return "boot-new", nil }

	resp := owner.Execute(context.Background(), OwnerOperationRecoveryCheck)
	if !resp.OK || resp.Result != "RECOVERY_REQUIRED" || resp.Snapshot == nil {
		t.Fatalf("RECOVERY_CHECK response=%#v", resp)
	}
	if !resp.Snapshot.StatePresent || !resp.Snapshot.RecoveryRequired || resp.Snapshot.SameBootSession || resp.Snapshot.SysctlModifiedKeys != 2 {
		t.Fatalf("snapshot mismatch: %#v", resp.Snapshot)
	}
}

func TestPeerCredentialFailClosedAuthorizationMatrix(t *testing.T) {
	allowedGID := 80
	helperUID := uint32(501)

	if authorizeOwnerPeer(ownerPeerCredentials{Supported: false, Valid: true, UID: 0}, helperUID, &allowedGID) {
		t.Fatalf("unsupported kernel peer credentials MUST fail closed")
	}
	if authorizeOwnerPeer(ownerPeerCredentials{Supported: true, Valid: false, UID: 0}, helperUID, &allowedGID) {
		t.Fatalf("invalid peer credentials MUST fail closed")
	}
	if authorizeOwnerPeer(ownerPeerCredentials{Supported: true, Valid: true, UID: 65534, Groups: []uint32{20}}, helperUID, &allowedGID) {
		t.Fatalf("mismatched UID and GID MUST fail closed")
	}
	if authorizeOwnerPeer(ownerPeerCredentials{Supported: true, Valid: true, UID: 502, Groups: []uint32{80}}, helperUID, nil) {
		t.Fatalf("mismatched UID without matching allowedGID MUST fail closed")
	}
	if !authorizeOwnerPeer(ownerPeerCredentials{Supported: true, Valid: true, UID: 65534, Groups: []uint32{80}}, helperUID, &allowedGID) {
		t.Fatalf("member of allowed GID 80 should be authorized")
	}
	if !authorizeOwnerPeer(ownerPeerCredentials{Supported: true, Valid: true, UID: 0}, helperUID, &allowedGID) {
		t.Fatalf("root UID 0 should be authorized")
	}

	// Default handleOwnerHelperConn over net.Pipe() (non-Unixconn => Supported: false)
	// MUST reject with UNAUTHENTICATED rather than failing open.
	t.Run("default_conn_rejects_unsupported_and_read_errors", func(t *testing.T) {
		cases := []struct {
			name      string
			peerCreds func(net.Conn) (ownerPeerCredentials, error)
		}{
			{
				name: "unsupported_transport",
				peerCreds: func(conn net.Conn) (ownerPeerCredentials, error) {
					return readUnixPeerCredentials(conn) // returns Supported=false on net.Pipe
				},
			},
			{
				name: "peer_cred_read_error",
				peerCreds: func(net.Conn) (ownerPeerCredentials, error) {
					return ownerPeerCredentials{}, errors.New("getsockopt LOCAL_PEERCRED failed")
				},
			},
			{
				name: "gid_mismatch",
				peerCreds: func(net.Conn) (ownerPeerCredentials, error) {
					return ownerPeerCredentials{Supported: true, Valid: true, UID: 65534, Groups: []uint32{999}}, nil
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				serverConn, clientConn := net.Pipe()
				defer clientConn.Close()
				var ownerCalled atomic.Bool
				owner := ownerExecutorFunc(func(_ context.Context, op OwnerOperation) OwnerBoundaryResponse {
					ownerCalled.Store(true)
					return OwnerBoundaryResponse{ContractVersion: OwnerBoundaryContractVersion, Operation: op, OK: true}
				})
				go handleOwnerHelperConnWithAuth(context.Background(), serverConn, owner, tc.peerCreds, func(creds ownerPeerCredentials) bool {
					return authorizeOwnerPeer(creds, uint32(os.Geteuid()), &allowedGID)
				})
				go func() {
					_, _ = clientConn.Write([]byte(`{"contract_version":1,"operation":"STATUS"}` + "\n"))
				}()
				var resp OwnerBoundaryResponse
				if err := json.NewDecoder(clientConn).Decode(&resp); err != nil {
					t.Fatal(err)
				}
				if resp.OK || resp.ErrorCode != OwnerErrorUnauthenticated {
					t.Fatalf("expected UNAUTHENTICATED for %s, got %#v", tc.name, resp)
				}
				if ownerCalled.Load() {
					t.Fatalf("owner was invoked for unauthorized case %s", tc.name)
				}
			})
		}
	})
}

func TestOwnerHelperPrimitiveIPCEndToEnd(t *testing.T) {
	sockPath := shortUnixSocketPath(t, "prim")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	root := t.TempDir()
	owner := productionOwnerForRoot(root)
	owner.bootSessionID = func() (string, error) { return "boot-prim", nil }

	var callsMu sync.Mutex
	var recorded []HelperPrimitiveOp
	var failAnchor bool
	owner.primitiveOps = &ownerPrimitiveOps{
		sysctlSnapshotEnable: func(context.Context) (string, error) {
			callsMu.Lock()
			recorded = append(recorded, HelperPrimitiveSysctlSnapshotEnable)
			callsMu.Unlock()
			return "applied", nil
		},
		sysctlRestore: func(context.Context) (string, error) {
			callsMu.Lock()
			recorded = append(recorded, HelperPrimitiveSysctlRestore)
			callsMu.Unlock()
			return "restored", nil
		},
		pfAcquire: func(context.Context) (string, error) {
			callsMu.Lock()
			recorded = append(recorded, HelperPrimitivePFOwnershipAcquire)
			callsMu.Unlock()
			return "888", nil
		},
		pfLoadAnchor: func(_ context.Context, anchor string) error {
			callsMu.Lock()
			recorded = append(recorded, HelperPrimitivePFAnchorLoad)
			shouldFail := failAnchor
			callsMu.Unlock()
			if shouldFail {
				return errors.New("anchor syntax rejected")
			}
			return nil
		},
		pfSyncSelected: func(_ context.Context, _ string, ips []string) error {
			callsMu.Lock()
			recorded = append(recorded, HelperPrimitivePFTableSyncSelected)
			callsMu.Unlock()
			return nil
		},
		pfUnloadAnchor: func(context.Context, string) error {
			callsMu.Lock()
			recorded = append(recorded, HelperPrimitivePFAnchorUnload)
			callsMu.Unlock()
			return nil
		},
		pfRelease: func(context.Context, string) error {
			callsMu.Lock()
			recorded = append(recorded, HelperPrimitivePFOwnershipRelease)
			callsMu.Unlock()
			return nil
		},
		// L2 controller intentionally omitted / DisabledController in P1!
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- serveOwnerHelper(ctx, ownerHelperOptions{
			socketPath:  sockPath,
			requireRoot: false,
			ownerRoot:   root,
			owner:       owner,
		})
	}()

	for range 50 {
		if _, err := os.Lstat(sockPath); err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	client := OwnerHelperClient{SocketPath: sockPath}

	// 1. Valid PF + sysctl primitives dispatch to single ProductionOwner over Unix socket.
	resp := client.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitivePFOwnershipAcquire,
	})
	if !resp.OK || resp.PrimitiveResult == nil || resp.PrimitiveResult.Token != "888" {
		t.Fatalf("PF_OWNERSHIP_ACQUIRE response=%#v", resp)
	}

	resp = client.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitivePFTableSyncSelected,
		AnchorName:      "com.apple/open_mihomo_gateway",
		SelectedIPv4:    []string{"192.168.1.50"},
	})
	if !resp.OK || resp.Result != "EXECUTED" {
		t.Fatalf("PF_TABLE_SYNC_SELECTED response=%#v", resp)
	}

	// 2. Owner backend error propagates cleanly with structured status.
	callsMu.Lock()
	failAnchor = true
	callsMu.Unlock()
	resp = client.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitivePFAnchorLoad,
		AnchorName:      "com.apple/open_mihomo_gateway",
	})
	if resp.OK || resp.ErrorCode != OwnerErrorInternal || resp.PrimitiveResult == nil || resp.PrimitiveResult.Status != "FAILED" {
		t.Fatalf("failed PF_ANCHOR_LOAD response=%#v", resp)
	}

	// 3. L2 operations in P1 MUST return explicit Disabled state over IPC without touching BPF.
	for _, l2Req := range []HelperPrimitiveRequest{
		{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveL2TakeoverPrepare,
			Interface:       "en0",
			GatewayIP:       "192.168.1.20",
			GatewayMAC:      "02:11:22:33:44:55",
		},
		{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveL2TakeoverReleaseAll,
		},
	} {
		l2Resp := client.ExecutePrimitive(context.Background(), l2Req)
		if l2Resp.OK || l2Resp.ErrorCode != OwnerErrorFeatureDisabled || l2Resp.Result != "DISABLED" ||
			l2Resp.PrimitiveResult == nil || l2Resp.PrimitiveResult.Status != "DISABLED" {
			t.Fatalf("expected explicit DISABLED status for P1 L2 primitive %s, got %#v", l2Req.Primitive, l2Resp)
		}
	}

	// 4. Raw socket smuggling arbitrary commands or unknown JSON fields inside primitive MUST be rejected.
	rawConn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rawConn.Write([]byte(`{"contract_version":1,"operation":"HELPER_PRIMITIVE","primitive":{"contract_version":1,"primitive":"PF_ANCHOR_LOAD","anchor_name":"com.apple/open_mihomo_gateway","command":"id"}}` + "\n"))
	var rawResp OwnerBoundaryResponse
	if err := json.NewDecoder(rawConn).Decode(&rawResp); err != nil {
		t.Fatal(err)
	}
	_ = rawConn.Close()
	if rawResp.OK || rawResp.ErrorCode != OwnerErrorInternal {
		t.Fatalf("expected unknown field command injection inside primitive rejected, got %#v", rawResp)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("serveOwnerHelper error = %v", err)
	}
}
