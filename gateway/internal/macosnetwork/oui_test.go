package macosnetwork

import "testing"

func TestOfflinePrefixes(t *testing.T) {
	if len(vendors) < 50_000 {
		t.Fatalf("expected bundled Wireshark manuf database (>=50k entries), got %d", len(vendors))
	}
	m := map[string]string{"001122": "L", "0011223": "M", "001122334": "S", "021122": "random"}
	for mac, want := range map[string]string{"00:11:22:33:4a:bc": "S", "00:11:22:30:aa:bc": "M", "00:11:22:40:aa:bc": "L", "02:11:22:00:00:01": ""} {
		if got := lookupOUI(mac, m); got != want {
			t.Fatalf("%s: got %q want %q", mac, got, want)
		}
	}
	// Verify real bundled prefix lookups (Cisco, randomized MAC must stay empty).
	if got := lookupOUI("00:00:0C:11:22:33", vendors); got == "" {
		t.Fatal("expected vendor for 00:00:0C (Cisco)")
	}
	if got := lookupOUI("02:00:00:11:22:33", vendors); got != "" {
		t.Fatalf("expected empty vendor for locally administered MAC, got %q", got)
	}
	if got := lookupOUI("00:1B:C5:00:00:01", vendors); got == "" {
		t.Fatal("expected MA-S /36 vendor lookup for 00:1B:C5:00:00")
	}
}
