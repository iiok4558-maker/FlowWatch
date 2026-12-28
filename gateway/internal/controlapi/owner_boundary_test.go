package controlapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"open-mihomo-gateway/internal/macosnetwork"
	"open-mihomo-gateway/internal/mihomo"
)

type ownerExecutorFunc func(context.Context, OwnerOperation) OwnerBoundaryResponse

func (f ownerExecutorFunc) Execute(ctx context.Context, operation OwnerOperation) OwnerBoundaryResponse {
	return f(ctx, operation)
}

func newOwnerBoundaryTestServer(t *testing.T, executor OwnerBoundaryExecutor) *Server {
	t.Helper()
	server, err := New(Options{
		OwnerMode:     true,
		Addr:          DefaultOwnerListenAddr,
		StoreDir:      filepath.Join(t.TempDir(), "owner-control"),
		OwnerExecutor: executor,
		Credentials:   &memoryCredentialStore{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return server
}

func ownerFixtureStatus(runtime, veee string) []byte {
	return []byte(fmt.Sprintf("production_runtime=%s\nselected_interface=en7\ninterface_kind=ETHERNET\ninterface_active=yes\nprovider_id=veee\nprovider_display_name=Veee\nveee_status=%s\nclient_count=2\ncn_direct=ACTIVE\nforeign_egress=open-surge-egress\n", runtime, veee))
}

func TestOwnerModeExposesOnlyAuthenticatedNarrowRoutes(t *testing.T) {
	var operations []OwnerOperation
	server := newOwnerBoundaryTestServer(t, ownerExecutorFunc(func(_ context.Context, operation OwnerOperation) OwnerBoundaryResponse {
		operations = append(operations, operation)
		return OwnerBoundaryResponse{
			ContractVersion: OwnerBoundaryContractVersion,
			Operation:       operation,
			OK:              true,
			Result:          "STATUS",
			Status: &OwnerGatewayStatus{
				ContractVersion: OwnerBoundaryContractVersion,
				State:           OwnerStateOn,
			},
		}
	}))

	unauthorized := httptest.NewRecorder()
	unauthorizedRequest := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:61767/api/v1/owner/status", nil)
	unauthorizedRequest.Host = "127.0.0.1:61767"
	server.Handler().ServeHTTP(unauthorized, unauthorizedRequest)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized status=%d body=%s", unauthorized.Code, unauthorized.Body.String())
	}

	authorized := httptest.NewRecorder()
	authorizedRequest := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:61767/api/v1/owner/status", nil)
	authorizedRequest.Host = "127.0.0.1:61767"
	authorizedRequest.Header.Set("Authorization", "Bearer "+server.token)
	server.Handler().ServeHTTP(authorized, authorizedRequest)
	if authorized.Code != http.StatusOK || !strings.Contains(authorized.Body.String(), `"state":"ON"`) {
		t.Fatalf("authorized status=%d body=%s", authorized.Code, authorized.Body.String())
	}

	legacy := httptest.NewRecorder()
	legacyRequest := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:61767/api/v1/overview", nil)
	legacyRequest.Host = "127.0.0.1:61767"
	legacyRequest.Header.Set("Authorization", "Bearer "+server.token)
	server.Handler().ServeHTTP(legacy, legacyRequest)
	if legacy.Code != http.StatusNotFound {
		t.Fatalf("legacy route status=%d body=%s", legacy.Code, legacy.Body.String())
	}
	if !reflect.DeepEqual(operations, []OwnerOperation{OwnerOperationStatus}) {
		t.Fatalf("operations=%v", operations)
	}
}

func TestOwnerModeRejectsBodyAndRoutesFixedOperations(t *testing.T) {
	var operations []OwnerOperation
	server := newOwnerBoundaryTestServer(t, ownerExecutorFunc(func(_ context.Context, operation OwnerOperation) OwnerBoundaryResponse {
		operations = append(operations, operation)
		return OwnerBoundaryResponse{ContractVersion: OwnerBoundaryContractVersion, Operation: operation, OK: true, Result: string(operation)}
	}))

	withBody := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:61767/api/v1/owner/start", bytes.NewBufferString(`{"command":"/bin/sh"}`))
	request.Host = "127.0.0.1:61767"
	request.Header.Set("Authorization", "Bearer "+server.token)
	server.Handler().ServeHTTP(withBody, request)
	if withBody.Code != http.StatusBadRequest {
		t.Fatalf("body status=%d body=%s", withBody.Code, withBody.Body.String())
	}

	for _, path := range []string{"/api/v1/owner/start", "/api/v1/owner/stop"} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:61767"+path, nil)
		request.Host = "127.0.0.1:61767"
		request.Header.Set("Authorization", "Bearer "+server.token)
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("path=%s status=%d body=%s", path, response.Code, response.Body.String())
		}
	}
	if !reflect.DeepEqual(operations, []OwnerOperation{OwnerOperationStart, OwnerOperationStop}) {
		t.Fatalf("operations=%v", operations)
	}
}

func TestOwnerHelperRejectsUnknownFieldsAndProtocolVersions(t *testing.T) {
	owner := ownerExecutorFunc(func(_ context.Context, operation OwnerOperation) OwnerBoundaryResponse {
		return OwnerBoundaryResponse{ContractVersion: OwnerBoundaryContractVersion, Operation: operation, OK: true}
	})

	tests := []struct {
		name string
		body string
		code OwnerErrorCode
	}{
		{name: "arbitrary command", body: `{"contract_version":1,"operation":"STATUS","command":"id"}`, code: OwnerErrorInternal},
		{name: "arbitrary path", body: `{"contract_version":1,"operation":"STATUS","config_path":"/tmp/x"}`, code: OwnerErrorInternal},
		{name: "wrong version", body: `{"contract_version":99,"operation":"STATUS"}`, code: OwnerErrorProtocol},
		{name: "invalid operation", body: `{"contract_version":1,"operation":"RELOAD"}`, code: OwnerErrorInvalidOperation},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			serverConn, clientConn := net.Pipe()
			defer clientConn.Close()
			done := make(chan struct{})
			go func() {
				handleOwnerHelperConnWithAuth(
					context.Background(),
					serverConn,
					owner,
					func(net.Conn) (ownerPeerCredentials, error) {
						return ownerPeerCredentials{Supported: true, Valid: true, UID: 0}, nil
					},
					func(creds ownerPeerCredentials) bool {
						return authorizeOwnerPeer(creds, 0, nil)
					},
				)
				close(done)
			}()
			if _, err := clientConn.Write([]byte(test.body + "\n")); err != nil {
				t.Fatal(err)
			}
			var response OwnerBoundaryResponse
			if err := json.NewDecoder(bufio.NewReader(clientConn)).Decode(&response); err != nil {
				t.Fatal(err)
			}
			if response.ErrorCode != test.code {
				t.Fatalf("response=%#v", response)
			}
			_ = clientConn.Close()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("helper connection did not finish")
			}
		})
	}
}

func TestOwnerHelperClientUsesFixedOperationAndMapsUnavailable(t *testing.T) {
	client := OwnerHelperClient{SocketPath: filepath.Join(t.TempDir(), "missing.sock")}
	response := client.Execute(context.Background(), OwnerOperation("RELOAD"))
	if response.ErrorCode != OwnerErrorInvalidOperation {
		t.Fatalf("invalid operation response=%#v", response)
	}
	response = client.Execute(context.Background(), OwnerOperationStatus)
	if response.ErrorCode != OwnerErrorHelperUnavailable || response.Message == "" {
		t.Fatalf("unavailable response=%#v", response)
	}
}

func TestOwnerHelperClientRejectsIncompatibleResponse(t *testing.T) {
	socketPath := filepath.Join("/tmp", fmt.Sprintf("veeegateway-owner-%d.sock", time.Now().UnixNano()))
	t.Cleanup(func() { _ = os.Remove(socketPath) })
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		var req OwnerBoundaryRequest
		_ = json.NewDecoder(conn).Decode(&req)
		_ = json.NewEncoder(conn).Encode(OwnerBoundaryResponse{
			ContractVersion: 99,
			Operation:       OwnerOperationStatus,
			OK:              true,
		})
	}()

	response := (OwnerHelperClient{SocketPath: socketPath}).Execute(context.Background(), OwnerOperationStatus)
	if response.ErrorCode != OwnerErrorProtocol || response.Operation != OwnerOperationStatus || response.ContractVersion != OwnerBoundaryContractVersion {
		t.Fatalf("response=%#v", response)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("helper test server did not finish")
	}
}

func TestParseProductionStatusMapsOwnerContract(t *testing.T) {
	observed := time.Date(2026, 9, 14, 1, 2, 3, 0, time.FixedZone("CST", 8*60*60))
	status, err := ParseProductionStatus(append(ownerFixtureStatus("RUNNING", "READY"), []byte("engine_revision=manifest-sha\n")...), observed)
	if err != nil {
		t.Fatal(err)
	}
	if status.State != OwnerStateOn || status.LANInterface != "en7" || status.LANInterfaceKind != "ETHERNET" || !status.LANInterfaceActive || status.ProviderID != "veee" || status.ProviderState != OwnerProviderReady || status.ProviderHealth != OwnerProviderHealthy || status.ConnectedClientCount != 2 || status.EngineRevision != "manifest-sha" {
		t.Fatalf("status=%#v", status)
	}
	if !status.ObservedAt.Equal(observed.UTC()) || status.AccountingRevision != "NOT_IMPLEMENTED_BY_DESIGN" {
		t.Fatalf("status timing/accounting=%#v", status)
	}

	degraded, err := ParseProductionStatus([]byte("production_runtime=DEGRADED\nselected_interface=utun7\ninterface_active=no\nveee_status=HEALTH_FAILED\nclient_count=-2\n"), observed)
	if err != nil {
		t.Fatal(err)
	}
	if degraded.State != OwnerStateDegraded || degraded.ProviderState != OwnerProviderDegraded || degraded.ProviderHealth != OwnerProviderDegradedH || degraded.ConnectedClientCount != 0 || degraded.LANInterfaceKind != "UNKNOWN" {
		t.Fatalf("degraded=%#v", degraded)
	}

	providerFailedWhileDirectAlive, err := ParseProductionStatus([]byte("production_runtime=RUNNING\nselected_interface=en0\ninterface_kind=ETHERNET\ninterface_active=yes\nveee_status=DISABLED\ncn_direct=ACTIVE\nforeign_direct_fallback=no\nfail_closed_mode=ACTIVE\n"), observed)
	if err != nil {
		t.Fatal(err)
	}
	if providerFailedWhileDirectAlive.State != OwnerStateDegraded || providerFailedWhileDirectAlive.ProviderHealth != OwnerProviderUnavailable {
		t.Fatalf("provider failure must degrade without marking Gateway OFF: %#v", providerFailedWhileDirectAlive)
	}

	failed, err := ParseProductionStatus([]byte("production_runtime=FAILED\nveee_status=INVALID_ENDPOINT\n"), observed)
	if err != nil {
		t.Fatal(err)
	}
	if failed.State != OwnerStateFailed || failed.ProviderState != OwnerProviderFailed || failed.ProviderHealth != OwnerProviderUnavailable {
		t.Fatalf("failed=%#v", failed)
	}
}

func TestEnrichOwnerDevicesWithObservedNeighborMACs(t *testing.T) {
	now := time.Date(2026, 9, 15, 6, 0, 0, 0, time.UTC)
	status := OwnerGatewayStatus{State: OwnerStateOn, ObservedAt: now}
	connections := mihomo.ConnectionsSnapshot{Connections: []mihomo.Connection{
		{ID: "client-a", Metadata: map[string]any{"sourceIP": "172.27.41.152"}},
		{ID: "client-b", Metadata: map[string]any{"sourceIP": "172.27.41.180"}},
		{ID: "gateway", Metadata: map[string]any{"sourceIP": "172.27.41.131", "process": "curl"}},
	}}
	neighbors := []macosnetwork.Neighbor{
		{IP: "172.27.41.1", MAC: "02:42:10:20:30:15", Interface: "en0"},
		{IP: "172.27.41.152", MAC: "02:42:10:20:30:04", Interface: "en0"},
		{IP: "172.27.41.180", MAC: "02:42:10:20:30:08", Interface: "en0"},
	}
	// Pass the neighbors through the pure mapping logic by temporarily
	// asserting the same result shape used by the command-backed helper.
	got := enrichOwnerDevicesFromNeighbors(status, "172.27.41.131", "en0", neighbors, connections)
	if len(got.Devices) != 2 {
		t.Fatalf("devices=%#v", got.Devices)
	}
	byIP := map[string]OwnerDeviceStatus{}
	for _, device := range got.Devices {
		byIP[device.IP] = device
	}
	if byIP["172.27.41.152"].DeviceID != "mac:02:42:10:20:30:04" || byIP["172.27.41.180"].DeviceID != "mac:02:42:10:20:30:08" {
		t.Fatalf("MAC identities=%#v", byIP)
	}
}

func TestNormalizeMACAcceptsCompactMacOSARPOctets(t *testing.T) {
	if got := normalizeMAC("2:42:10:20:30:08"); got != "02:42:10:20:30:08" {
		t.Fatalf("normalized compact ARP MAC = %q", got)
	}
	if got := normalizeMAC("02-42-10-20-30-08"); got != "02:42:10:20:30:08" {
		t.Fatalf("normalized dashed MAC = %q", got)
	}
	if got := normalizeMAC("172.27.41.180"); got != "" {
		t.Fatalf("IP was accepted as MAC: %q", got)
	}
}

func TestProductionOwnerReadsLiveLeaseIdentitiesWithoutCreatingTrafficLedger(t *testing.T) {
	root := t.TempDir()
	leaseDir := filepath.Join(root, "runtime", "os5-production")
	if err := os.MkdirAll(leaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 14, 1, 2, 3, 0, time.UTC)
	leaseData := fmt.Sprintf("%d AA-BB-CC-DD-EE-FF 192.168.1.20 Phone client-a\n0 11:22:33:44:55:66 192.168.1.21 * client-b\n", now.Add(10*time.Minute).Unix())
	if err := os.WriteFile(filepath.Join(leaseDir, "dnsmasq.leases"), []byte(leaseData), 0o600); err != nil {
		t.Fatal(err)
	}
	owner := productionOwnerForRoot(root)
	owner.now = func() time.Time { return now }
	owner.command = func(_ context.Context, scriptName, _ string, _ time.Duration) ([]byte, error) {
		if scriptName != "status-production.sh" {
			t.Fatalf("unexpected command: %s", scriptName)
		}
		return []byte("production_runtime=RUNNING\nselected_interface=en7\ninterface_kind=ETHERNET\ninterface_active=yes\nveee_status=READY\nclient_count=2\n"), nil
	}
	response := owner.Execute(context.Background(), OwnerOperationStatus)
	if !response.OK || response.Status == nil || len(response.Status.Devices) != 2 {
		t.Fatalf("response=%#v", response)
	}
	byID := map[string]OwnerDeviceStatus{}
	for _, device := range response.Status.Devices {
		byID[device.DeviceID] = device
	}
	first := byID["mac:aa:bb:cc:dd:ee:ff"]
	if first.Hostname != "Phone" || !first.Online {
		t.Fatalf("phone device=%#v", first)
	}
	second := byID["mac:11:22:33:44:55:66"]
	if second.Hostname != "" || !second.Online {
		t.Fatalf("second device=%#v", second)
	}
}

func TestProductionOwnerStartStopAreIdempotentAndReuseFixedScripts(t *testing.T) {
	owner := productionOwnerForRoot(t.TempDir())
	var mu sync.Mutex
	runtime := "STOPPED"
	var calls []string
	owner.command = func(_ context.Context, scriptName, _ string, _ time.Duration) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, scriptName)
		switch scriptName {
		case "status-production.sh":
			return ownerFixtureStatus(runtime, "READY"), nil
		case "start-production.sh":
			runtime = "RUNNING"
			return []byte("started\n"), nil
		case "stop-production.sh":
			runtime = "STOPPED"
			return []byte("stopped\n"), nil
		default:
			return nil, errors.New("unexpected script")
		}
	}

	started := owner.Execute(context.Background(), OwnerOperationStart)
	if !started.OK || started.Result != "STARTED" || started.Status == nil || started.Status.State != OwnerStateOn {
		t.Fatalf("start=%#v", started)
	}
	alreadyRunning := owner.Execute(context.Background(), OwnerOperationStart)
	if !alreadyRunning.OK || alreadyRunning.Result != string(OwnerErrorAlreadyRunning) {
		t.Fatalf("already running=%#v", alreadyRunning)
	}
	stopped := owner.Execute(context.Background(), OwnerOperationStop)
	if !stopped.OK || stopped.Result != "STOPPED" || stopped.Status == nil || stopped.Status.State != OwnerStateOff {
		t.Fatalf("stop=%#v", stopped)
	}
	alreadyStopped := owner.Execute(context.Background(), OwnerOperationStop)
	if !alreadyStopped.OK || alreadyStopped.Result != string(OwnerErrorAlreadyStopped) {
		t.Fatalf("already stopped=%#v", alreadyStopped)
	}

	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(calls, []string{"status-production.sh", "start-production.sh", "status-production.sh", "status-production.sh", "status-production.sh", "stop-production.sh", "status-production.sh", "status-production.sh"}) {
		t.Fatalf("calls=%v", calls)
	}
}

func TestProductionOwnerRejectsUnsafeLifecycleState(t *testing.T) {
	owner := productionOwnerForRoot(t.TempDir())
	var startCalls int
	owner.command = func(_ context.Context, scriptName, _ string, _ time.Duration) ([]byte, error) {
		if scriptName == "start-production.sh" {
			startCalls++
		}
		return []byte("production_runtime=DEGRADED\nselected_interface=en7\ninterface_active=yes\nveee_status=READY\n"), nil
	}
	response := owner.Execute(context.Background(), OwnerOperationStart)
	if response.OK || response.ErrorCode != OwnerErrorOwnerConflict || startCalls != 0 {
		t.Fatalf("response=%#v startCalls=%d", response, startCalls)
	}
}

func TestProductionOwnerRejectsInactiveEthernetBeforeStart(t *testing.T) {
	owner := productionOwnerForRoot(t.TempDir())
	var startCalls int
	owner.command = func(_ context.Context, scriptName, _ string, _ time.Duration) ([]byte, error) {
		if scriptName == "start-production.sh" {
			startCalls++
		}
		return []byte("production_runtime=STOPPED\nselected_interface=en7\ninterface_kind=ETHERNET\ninterface_active=no\nveee_status=READY\n"), nil
	}
	response := owner.Execute(context.Background(), OwnerOperationStart)
	if response.OK || response.ErrorCode != OwnerErrorEthernetInactive || startCalls != 0 {
		t.Fatalf("response=%#v startCalls=%d", response, startCalls)
	}
}

func TestProductionOwnerMapsMissingAndTimeoutWithoutLeakingCommandDetails(t *testing.T) {
	owner := productionOwnerForRoot(t.TempDir())
	owner.command = func(_ context.Context, scriptName, _ string, _ time.Duration) ([]byte, error) {
		if scriptName != "status-production.sh" {
			return nil, os.ErrNotExist
		}
		return nil, context.DeadlineExceeded
	}
	response := owner.Execute(context.Background(), OwnerOperationStatus)
	if response.OK || response.ErrorCode != OwnerErrorTimeout || strings.Contains(response.Message, "status-production") {
		t.Fatalf("response=%#v", response)
	}
}

func TestProductionOwnerDetachesLongLivedStartEntry(t *testing.T) {
	root := t.TempDir()
	scriptDir := filepath.Join(root, "mac-mini", "scripts")
	if err := os.MkdirAll(scriptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	startPath := filepath.Join(scriptDir, "start-production.sh")
	if err := os.WriteFile(startPath, []byte("#!/bin/bash\nsleep 0.05\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	owner := productionOwnerForRoot(root)
	startedAt := time.Now()
	if _, err := owner.runScript(context.Background(), "start-production.sh", "start", time.Second); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(startedAt); elapsed > 500*time.Millisecond {
		t.Fatalf("start entry was not detached: elapsed=%s", elapsed)
	}
}
