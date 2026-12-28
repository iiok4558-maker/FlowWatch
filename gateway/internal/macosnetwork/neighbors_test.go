package macosnetwork

import "testing"

func TestParseNeighborsKeepsCompleteIPv4EntriesOnRequestedInterface(t *testing.T) {
	output := `? (192.168.5.124) at AA:BB:CC:DD:EE:24 on en0 ifscope [ethernet]
? (192.168.5.125) at (incomplete) on en0 ifscope [ethernet]
? (192.168.5.126) at aa:bb:cc:dd:ee:26 on en7 ifscope [ethernet]
? (192.168.5.127) at 2:42:10:20:30:08 on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
`
	neighbors := parseNeighbors(output, "en0")
	if len(neighbors) != 2 {
		t.Fatalf("parseNeighbors() = %#v", neighbors)
	}
	if neighbors[0].IP != "192.168.5.124" || neighbors[0].MAC != "aa:bb:cc:dd:ee:24" || neighbors[0].Interface != "en0" {
		t.Fatalf("first neighbor = %#v", neighbors[0])
	}
	if neighbors[1].IP != "192.168.5.127" || neighbors[1].MAC != "02:42:10:20:30:08" {
		t.Fatalf("compact ARP neighbor = %#v", neighbors[1])
	}
}

func TestNDPBoundToInterface(t *testing.T) {
	rows := parseNDP("fe80::1234%en0 2:a:b:c:d:e en0 22s S\nfe80::1%en1 2:0:0:0:0:1 en1 2s S\nff02::1%en0 33:33:00:00:00:01 en0 permanent R", "en0")
	if len(rows) != 1 || rows[0].IP != "fe80::1234" || rows[0].MAC != "02:0a:0b:0c:0d:0e" {
		t.Fatal(rows)
	}
}
