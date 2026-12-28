package macosnetwork

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDiscoverCachedNames(t *testing.T) {
	oldRun, oldNames := runCommand, lanNames
	defer func() { runCommand, lanNames = oldRun, oldNames }()
	runCommand = func(context.Context, string, ...string) (string, error) {
		return `? (192.168.1.2) at 02:0:0:0:0:1 on en0
? (192.168.1.3) at 04:f9:f8:0:0:2 on en0
? (203.0.113.1) at 02:0:0:0:0:3 on en0`, nil
	}
	var calls atomic.Int32
	gate := make(chan struct{})
	defer close(gate)
	lanNames = newNameCache(func(k nameKey) string {
		calls.Add(1)
		<-gate
		if k.ip == "192.168.1.2" {
			return "Demo-iPhone"
		}
		return ""
	})
	read := func() []Neighbor {
		rows, err := DiscoverNeighbors(context.Background(), "en0")
		if err != nil || len(rows) != 3 {
			t.Fatal(rows, err)
		}
		return rows
	}
	for range 5 {
		if rows := read(); rows[0].Hostname != "" || rows[1].Vendor != "TP-Link" || len(lanNames.slots) != 2 {
			t.Fatal(rows)
		}
	}
	for range 2 {
		select {
		case gate <- struct{}{}:
		case <-time.After(time.Second):
			t.Fatal("missing worker")
		}
	}
	deadline := time.Now().Add(time.Second)
	for len(lanNames.slots) > 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	rows := read()
	if n := rows[0]; n.Hostname != "Demo-iPhone" || n.DeviceType != "phone" || n.Vendor != "Apple" || n.NameSource != "mdns" {
		t.Fatal(rows)
	}
	if rows[1].NameSource != "" || calls.Load() != 2 || len(lanNames.slots) != 0 {
		t.Fatal("negative or public lookup repeated")
	}
}

func TestNameCacheIsolationAndExpiry(t *testing.T) {
	c := newNameCache(func(nameKey) string { return "" })
	key := nameKey{"en0", "10.1.1.1", "02:00:00:00:00:01"}
	c.entries[key] = nameEntry{"iPad", time.Now().Add(time.Minute)}
	rows := []Neighbor{{Interface: key.iface, IP: key.ip, MAC: "02:00:00:00:00:02"}, {Interface: "en1", IP: key.ip, MAC: key.mac}}
	c.enrich(rows)
	if rows[0].Hostname != "" || rows[1].Hostname != "" {
		t.Fatal(rows)
	}
	c.Lock()
	c.entries[key] = nameEntry{"iPad", time.Now().Add(-time.Minute)}
	c.Unlock()
	rows = []Neighbor{{Interface: key.iface, IP: key.ip, MAC: key.mac}}
	c.enrich(rows)
	if rows[0].Hostname != "" {
		t.Fatal(rows)
	}
}

func TestBonjourScope(t *testing.T) {
	const owner = "2.1.168.192.in-addr.arpa."
	line := "12:00:00.001 Add 2 6 " + owner + " PTR IN 小明-iPad.local."
	if got := parseBonjour(line, "6", owner); got != "小明-iPad" {
		t.Fatal(got)
	}
	for _, pair := range [][2]string{{"Add", "Rmv"}, {" 6 ", " 7 "}, {"local", "com"}, {"小明", "<script>"}, {"PTR", "TXT"}, {owner, "other."}} {
		if got := parseBonjour(strings.Replace(line, pair[0], pair[1], 1), "6", owner); got != "" {
			t.Fatal(got)
		}
	}
	if typ, vendor := deviceHints("notiphone", "06:f9:f8:00:00:01"); typ != "" || vendor != "" {
		t.Fatal(typ, vendor)
	}
}

func TestInvalidNeighbors(t *testing.T) {
	for _, ip := range []string{"0.0.0.0", "0.1.2.3", "127.0.0.1", "169.254.1.1", "255.255.255.255", "240.1.2.3"} {
		if len(parseNeighbors(fmt.Sprintf("? (%s) at 02:0:0:0:0:1 on en0", ip), "en0")) != 0 {
			t.Fatal(ip)
		}
	}
	for _, mac := range []string{"ff:ff:ff:ff:ff:ff", "0:0:0:0:0:0", "01:00:5e:01:02:03", "02::1:2:3:4:5"} {
		if _, ok := normalizeNeighborMAC(mac); ok {
			t.Fatal(mac)
		}
	}
}

func TestBonjourFamilySuffix(t *testing.T) {
	for name, want := range map[string]string{"exampledeiPhone-2": "phone", "ownerdeiPad": "tablet", "sampleMacBook-Pro-2": "computer", "notiphone": "", "iPhoneBackup": ""} {
		if got, _ := deviceHints(name, "02:aa:bb:cc:dd:ee"); got != want {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestEscapedBonjour(t *testing.T) {
	if got := parseBonjour(`12 Add 2 6 owner PTR IN \229\174\162厅\032TV.local.`, "6", "owner"); got != "客厅 TV" {
		t.Fatal(got)
	}
}

func TestDiscoveryPacketScope(t *testing.T) {
	packet := make([]byte, 12)
	packet[2] = 132
	packet[7] = 1
	packet = append(packet, "\x08_airplay\x04_tcp\x05local\x00"...)
	instance := "客厅 TV"
	packet = append(packet, 0, 12, 0, 1, 0, 0, 0, 60, 0, byte(len(instance)+3), byte(len(instance)))
	packet = append(packet, instance...)
	packet = append(packet, 192, 12)
	if got := serviceName(packet); got != instance {
		t.Fatal(got)
	}
	for i := range packet {
		if serviceName(packet[:i]) != "" {
			t.Fatal("accepted truncated packet", i)
		}
	}
	if _, end := dnsLabels([]byte{192, 0}, 0); end != -1 {
		t.Fatal("compression cycle")
	}
	const ip = "192.168.1.2"
	if !validLocation("http://192.168.1.2:8080/desc.xml", ip) {
		t.Fatal("local device")
	}
	for _, loc := range []string{"http://127.0.0.1/", "http://192.168.1.3/", "http://192.168.1.2@example.com/", "https://192.168.1.2/"} {
		if validLocation(loc, ip) {
			t.Fatal(loc)
		}
	}
}
