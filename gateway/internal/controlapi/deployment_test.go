package controlapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"open-mihomo-gateway/internal/routeradapter"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type deploymentRouter struct {
	mu       sync.Mutex
	snapshot routeradapter.Snapshot
	fail     bool
}

func (d *deploymentRouter) Probe(context.Context, string) error { return nil }
func (d *deploymentRouter) Login(context.Context, string) error { return nil }
func (d *deploymentRouter) ReadSnapshot(context.Context) (routeradapter.Snapshot, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.snapshot
	s.Clients = append([]routeradapter.ClientEntry(nil), d.snapshot.Clients...)
	return s, nil
}
func (d *deploymentRouter) ApplyGateway(_ context.Context, p routeradapter.ApplyPlan) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.snapshot.DHCP.Gateway = p.Gateway
	if d.fail {
		return errors.New("write timeout")
	}
	return nil
}
func (d *deploymentRouter) RestoreSnapshot(_ context.Context, s routeradapter.Snapshot) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.snapshot.DHCP = s.DHCP
	return nil
}
func (d *deploymentRouter) setClients(clients []routeradapter.ClientEntry) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.snapshot.Clients = clients
}
func (d *deploymentRouter) dhcp() routeradapter.DHCPConfig {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.snapshot.DHCP
}
func TestDeploymentLifecycle(t *testing.T) {
	for _, bad := range []bool{false, true} {
		s, h, _ := newTestV2Server(t)
		defer deploymentManagers.Delete(s)
		h.status = V2RuntimeStatus{GatewayState: "stopped", LANInterface: "en7", RouterIP: "10.3.2.1", LANIP: "10.3.2.254", Forwarding: "ipv4=enabled", RecentSources: map[string]time.Time{}}
		m := s.deployMgr()
		d := &deploymentRouter{snapshot: routeradapter.Snapshot{Router: h.status.RouterIP, DHCP: routeradapter.DHCPConfig{Start: "10.3.2.30", End: "10.3.2.200", Gateway: h.status.RouterIP}}, fail: bad}
		m.adapter = d
		mode, ip := "DHCP", "10.3.2.32"
		m.network.Run = func(_ context.Context, _ string, a ...string) (string, error) {
			switch a[0] {
			case "-listnetworkserviceorder":
				return "(2) USB LAN\n(Hardware Port: LAN, Device: en7)", nil
			case "-getinfo":
				return mode + " Configuration\nIP address: " + ip + "\nSubnet mask: 255.255.255.0\nRouter: 10.3.2.1", nil
			case "getifaddr":
				return ip, nil
			case "-getdnsservers":
				return "10.3.2.1", nil
			case "-setmanual":
				mode, ip = "Manual", a[2]
			case "-setdhcp":
				mode = "DHCP"
			case "-an", "-setdnsservers":
			default:
				t.Fatal(a)
			}
			return "", nil
		}
		m.network.Probe = func(context.Context, string, string) (bool, error) { return false, nil }
		post := func(body string, code int) map[string]any {
			w := httptest.NewRecorder()
			s.deployment(w, httptest.NewRequest("POST", "/api/v1/v2/deployment", strings.NewReader(body)))
			if w.Code != code {
				t.Fatal(w.Code, w.Body.String())
			}
			var out map[string]any
			json.Unmarshal(w.Body.Bytes(), &out)
			return out
		}
		post(`{"action":"deploy"}`, 409)
		token := post(`{"action":"preview","router_password":"sensitive"}`, 200)["token"].(string)
		req := `{"action":"deploy","token":"` + token + `"}`
		if bad {
			post(req, 409)
		} else {
			post(req, 200)
			post(req, 409)
			b, e := os.ReadFile(filepath.Join(filepath.Dir(s.deploymentRecordPath), "v2-deployment-snapshot.json"))
			if e != nil || strings.Contains(string(b), "sensitive") {
				t.Fatal(e)
			}
			h.status.ConnectionsCount = 1
			post(`{"action":"restore"}`, 202)
			if mode != "Manual" || h.stopCalls != 0 {
				t.Fatal("unsafe stop")
			}
			h.status.ConnectionsCount = 0
			post(`{"action":"restore"}`, 200)
		}
		if mode != "DHCP" || d.snapshot.DHCP.Gateway != h.status.RouterIP || h.stopCalls != 1 {
			t.Fatal(mode, d.snapshot, h.stopCalls)
		}
	}
}
func TestDeploymentLegacy(t *testing.T) {
	s, _, _ := newTestV2Server(t)
	if e := saveDeployment(s.recordPath(), deploymentRecord{At: "old"}); e != nil {
		t.Fatal(e)
	}
	w := httptest.NewRecorder()
	s.deployment(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"action":"restore"}`)))
	if w.Code != 409 || strings.Contains(w.Body.String(), "legacy") || !strings.Contains(w.Body.String(), `"needs_migration":true`) || !strings.Contains(w.Body.String(), `"error":{`) {
		t.Fatal(w.Body.String())
	}
}

func TestDeploymentDrain(t *testing.T) {
	st := V2RuntimeStatus{GatewayState: "running", TUNVerified: true}
	r := routeradapter.Snapshot{Clients: []routeradapter.ClientEntry{{IP: "10.2.1.2", Source: "dhcp_clients"}}}
	snap := deploymentSnapshot{Gateway: "10.2.1.3", DrainStarted: time.Now()}
	if !pendingLeases(st, r, snap) {
		t.Fatal("lease still pending")
	}
	// R9 WP1: elapsed time alone does NOT prove a lingering DHCP lease was released.
	snap.DrainStarted = time.Now().Add(-6 * time.Minute)
	if !pendingLeases(st, r, snap) {
		t.Fatal("fixed timeout must not dismiss lingering DHCP lease")
	}
	// Stopped gateway with lingering DHCP lease MUST also stay blocked.
	stopped := V2RuntimeStatus{GatewayState: "stopped"}
	if !pendingLeases(stopped, r, snap) {
		t.Fatal("stopped gateway with lingering lease must stay blocked")
	}
	// Absence of lingering DHCP clients or explicit verified lease release allows completion.
	if pendingLeases(st, routeradapter.Snapshot{Router: "10.2.1.1"}, snap) {
		t.Fatal("empty client leases should pass")
	}
	snap.Phase = "draining"
	snap.OperationID = "op-drain-1"
	snap.Generation = 1
	snap.DrainLeaseVerified = true
	snap.DrainLeaseVerifiedOpID = snap.OperationID
	snap.DrainLeaseVerifiedGen = snap.Generation
	if pendingLeases(st, r, snap) {
		t.Fatal("explicitly verified lease release should pass")
	}
}

func TestPrivateSnapshotRejected(t *testing.T) {
	if r5Record(deploymentRecord{At: "legacy", Router: "192.0.2.1", Gateway: "192.0.2.2"}) {
		t.Fatal("unsafe migration")
	}
}
