package macosnetwork

import (
	"context"
	"strings"
	"testing"
)

func TestConfigurator(t *testing.T) {
	ctx := context.Background()
	ip, mode, dns := "10.0.1.60", "DHCP", "There aren't any DNS Servers"
	c := Configurator{Run: func(_ context.Context, _ string, a ...string) (string, error) {
		switch a[0] {
		case "-listnetworkserviceorder":
			return "(1) Dock LAN\n(Hardware Port: Ethernet, Device: en12)", nil
		case "-getinfo":
			return mode + " Configuration\nIP address: " + ip + "\nSubnet mask: 255.255.255.0\nRouter: 10.0.1.1", nil
		case "getifaddr":
			return ip, nil
		case "getoption":
			return "10.0.1.2", nil
		case "-getdnsservers":
			return dns, nil
		case "-an":
			return "? (10.0.1.253) at mac", nil
		case "-setmanual":
			mode, ip = "Manual", a[2]
		case "-setdnsservers":
			dns = a[2]
			if dns == "Empty" {
				dns = "There aren't any DNS Servers"
			}
		case "-setdhcp":
			mode = "DHCP"
		default:
			t.Fatal(a)
		}
		return "", nil
	}, Probe: func(_ context.Context, iface, v string) (bool, error) { return strings.HasSuffix(v, ".252"), nil }}
	list, e := c.Discover(ctx)
	if e != nil {
		t.Fatal(e)
	}
	m := list[0]
	v, e := c.Candidate(ctx, m, "10.0.1.10", "10.0.1.200", []string{"10.0.1.254"})
	if e != nil || v != "10.0.1.251" {
		t.Fatal(v, e)
	}
	if c.Apply(ctx, m, v) != nil || dns != "10.0.1.2" || mode != "Manual" {
		t.Fatal(mode, dns)
	}
	if c.Restore(ctx, m) != nil || mode != "DHCP" || !strings.Contains(dns, "aren't") {
		t.Fatal(mode, dns)
	}
	if _, e = c.Candidate(ctx, m, "10.0.1.1", "10.0.1.254", nil); e == nil {
		t.Fatal("full pool")
	}
}

func TestPrimaryLAN(t *testing.T) {
	c := Configurator{Run: func(context.Context, string, ...string) (string, error) { return "interface: en1", nil }}
	list := []MacNetworkSnapshot{{Snapshot: Snapshot{Interface: "en0"}}, {Snapshot: Snapshot{Interface: "en1"}}}
	for requested, want := range map[string]string{"": "en1", "en0": "en0", "en8": ""} {
		got, e := c.Primary(context.Background(), list, requested)
		if got.Interface != want || (e != nil) != (want == "") {
			t.Fatal(requested, got, e)
		}
	}
}
