package macosnetwork

import "testing"

func TestHardwareLabels(t *testing.T) {
	labels := hardwareLabels("Hardware Port: USB LAN\nDevice: en42\nEthernet Address: ignored\n\nHardware Port: Wi-Fi\nDevice: en7\n")
	if len(labels) != 2 || labels["en42"] != "USB LAN" || labels["en7"] != "Wi-Fi" {
		t.Fatal(labels)
	}
}

func TestParseIfconfigMAC(t *testing.T) {
	if got := parseIfconfigMAC("en1: flags=8863\n\tether 02:42:10:20:30:03 \n\tinet 172.27.41.253\n"); got != "02:42:10:20:30:03" {
		t.Fatalf("got %q", got)
	}
	if got := parseIfconfigMAC("en1: flags=8863\n\tether 02:00:00:00:00:00\n"); got != "" {
		t.Fatalf("placeholder leaked: %q", got)
	}
}
