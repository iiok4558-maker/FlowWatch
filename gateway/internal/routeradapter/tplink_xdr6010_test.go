package routeradapter

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestXDR6010(t *testing.T) {
	var reject, ignore atomic.Bool
	dhcp := object{"start": "10.1.2.10", "end": "10.1.2.99", "gateway": "10.1.2.1", "pri_dns": "1.1.1.1", "snd_dns": "8.8.8.8"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q object
		json.NewDecoder(r.Body).Decode(&q)
		o := object{"error_code": 0}
		if r.URL.Path == "/" {
			if str(obj(q["login"]), "password") != orgAuthPwd("secret") {
				t.Error("bad login")
			}
			o["stok"] = "token"
		} else {
			if r.URL.Path != "/stok=token/ds" {
				t.Error(r.URL.Path)
			}
			model := "TL-XDR6010易展版"
			if reject.Load() {
				model += "X"
			}
			o["device_info"] = object{"info": object{"model": model, "sw_version": "1.0.4 Build 1"}}
			if q["method"] == "set" && !ignore.Load() {
				for k, v := range obj(obj(q["dhcpd"])["udhcpd"]) {
					dhcp[k] = v
				}
			}
			o["network"] = object{"lan": object{"ipaddr": "10.1.2.1"}, "lanv6": object{"prefix": "fd00::"}}
			o["dhcpd"] = object{"udhcpd": dhcp, "dhcp_clients": []object{{"mac": "aa-bb-cc-dd-ee-ff"}}}
			o["hyfi"] = object{"connected_ext": []object{{"ext_1": object{"mac": "AA:BB:CC:DD:EE:FF"}}}}
		}
		json.NewEncoder(w).Encode(o)
	}))
	defer server.Close()
	a := &TPLinkXDR6010Adapter{base: server.URL}
	ctx := context.Background()
	if e := a.Login(ctx, "secret"); e != nil {
		t.Fatal(e)
	}
	s, e := a.ReadSnapshot(ctx)
	if e != nil || len(s.Clients) != 2 || !s.Clients[0].IsMeshNode || s.IPv6.CustomGateway {
		t.Fatal(s, e)
	}
	p := ApplyPlan{s, "10.1.2.200"}
	if e = a.ApplyGateway(ctx, p); e != nil {
		t.Fatal(e)
	}
	original := s
	original.DHCP = DHCPConfig{Start: "10.1.2.2", End: "10.1.2.254", Gateway: "0.0.0.0", DNS: "0.0.0.0", DNS2: "0.0.0.0"}
	ignore.Store(true)
	if a.RestoreSnapshot(ctx, original) == nil {
		t.Fatal("ignored restore")
	}
	ignore.Store(false)
	if e = a.RestoreSnapshot(ctx, original); e != nil {
		t.Fatal(e)
	}
	got, err := a.ReadSnapshot(ctx)
	if err != nil || got.DHCP != original.DHCP {
		t.Fatal(got, err)
	}
	if e = a.RestoreSnapshot(ctx, s); e != nil {
		t.Fatal(e)
	}
	ignore.Store(true)
	if a.ApplyGateway(ctx, p) == nil {
		t.Fatal("ignored write")
	}
	reject.Store(true)
	if a.Login(ctx, "secret") == nil || a.stok != "" {
		t.Fatal("unsupported model")
	}
}

func TestXDR6010RealSchemaPoolKeysAndStatus(t *testing.T) {
	dhcp := object{"pool_start": "172.27.41.2", "pool_end": "172.27.41.252", "gateway": "0.0.0.0", "pri_dns": "0.0.0.0", "snd_dns": "0.0.0.0", "enable": "1"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q object
		json.NewDecoder(r.Body).Decode(&q)
		o := object{"error_code": 0}
		if r.URL.Path == "/" {
			o["stok"] = "V%299%2C%7C%2E0jKeC%28f910lDcE%7D9B%24%7EOauQ%2A%7D%7D"
		} else {
			if r.URL.EscapedPath() != "/stok=V%299%2C%7C%2E0jKeC%28f910lDcE%7D9B%24%7EOauQ%2A%7D%7D/ds" {
				t.Fatalf("unexpected ds path: %s", r.URL.EscapedPath())
			}
			o["device_info"] = object{"info": object{"device_model": "TL-XDR6010易展版", "sw_version": "1.0.4 Build 20221129 Rel.26726"}}
			if q["method"] == "set" {
				u := obj(obj(q["dhcpd"])["udhcpd"])
				if _, ok := u["pool_start"]; !ok {
					t.Fatalf("expected pool_start key, got %v", u)
				}
				for k, v := range u {
					dhcp[k] = v
				}
			}
			o["network"] = object{
				"lan":          object{"ipaddr": "172.27.41.1", "macaddr": "02-42-10-20-30-01"},
				"wan_status":   object{"ipaddr": "192.168.1.2"},
				"lanv6_status": object{"ip6addr": "fd00:1234:abcd:9876:42:10ff:fe20:3001", "prefix": "fd00:1234:abcd:9876::", "proto": "dhcpsv6"},
			}
			o["dhcpd"] = object{"udhcpd": dhcp, "dhcp_clients": []object{{"dhcp_clients_0": object{"ip": "172.27.41.106", "mac": "02-42-10-20-30-12", "hostname": "TL%2DWDR5620%E5%8D%83%E5%85%86%E6%98%93%E5%B1%95%E7%89%88%5F5AF3"}}}}
			o["hyfi"] = object{"connected_ext": []object{{"ext_1": object{"mac": "02-42-10-20-30-12", "ipaddr": "172.27.41.106"}}}}
		}
		json.NewEncoder(w).Encode(o)
	}))
	defer server.Close()
	a := &TPLinkXDR6010Adapter{base: server.URL}
	ctx := context.Background()
	if err := a.Login(ctx, "secret"); err != nil {
		t.Fatal(err)
	}
	s, err := a.ReadSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s.DHCP.Start != "172.27.41.2" || s.DHCP.End != "172.27.41.252" || s.StartKey != "pool_start" || s.EndKey != "pool_end" || s.WAN != "192.168.1.2" {
		t.Fatalf("unexpected snapshot: %+v", s)
	}
	if s.IPv6.LAN != "fd00:1234:abcd:9876::" || !s.Clients[0].IsMeshNode {
		t.Fatalf("unexpected ipv6/clients: %+v %+v", s.IPv6, s.Clients)
	}
	if err := a.ApplyGateway(ctx, ApplyPlan{Before: s, Gateway: "172.27.41.254"}); err != nil {
		t.Fatal(err)
	}
	if err := a.RestoreSnapshot(ctx, s); err != nil {
		t.Fatal(err)
	}
}

func TestXDR6010LoginErrorClassification(t *testing.T) {
	cases := []struct {
		name string
		body string
		want error
	}{
		{"empty object", `{}`, ErrUnavailable},
		{"null body", `null`, ErrUnavailable},
		{"string code", `{"error_code":"-40401"}`, ErrUnavailable},
		{"wrong password", `{"error_code":-40401}`, ErrAuthFailed},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(tc.body))
		}))
		a := &TPLinkXDR6010Adapter{base: srv.URL}
		err := a.Login(context.Background(), "pw")
		srv.Close()
		if !errors.Is(err, tc.want) {
			t.Fatalf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
}
