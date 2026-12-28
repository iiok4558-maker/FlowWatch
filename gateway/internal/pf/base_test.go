package pf

import (
	"os"
	"strings"
	"testing"
)

func TestBaseLAN(t *testing.T) {
	s := PathBSpec{Interface: "en0", LanCIDR: "192.168.9.0/24", BaseLAN: "192.168.9.0/24", SelectedIPv4s: []string{"192.168.9.20"}, FullTraffic: true, RequireVPNBlock: true}
	for _, mode := range []string{"block", "split"} {
		raw, e := RenderPathBAnchor(s)
		if e != nil || !strings.Contains(raw, "inet from 192.168.9.0/24 to !") || !strings.Contains(raw, "block drop") || strings.Contains(raw, "route-to") == s.RequireVPNBlock {
			t.Fatal(e, raw)
		}
		if d := os.Getenv("FW_R4_RULES_DIR"); d != "" {
			if e = os.WriteFile(d+"/"+mode+".pf", []byte(raw), 0600); e != nil {
				t.Fatal(e)
			}
		}
		s.RequireVPNBlock = false
		s.TUNDevice = "utun9"
	}
	s.BaseLAN = "0.0.0.0/0"
	if _, e := RenderPathBAnchor(s); e == nil {
		t.Fatal("unbounded LAN")
	}
}
