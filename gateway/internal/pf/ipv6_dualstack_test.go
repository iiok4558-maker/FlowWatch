package pf

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderDualStackIPv6AnchorAndPFCTLDryRun(t *testing.T) {
	rules, err := RenderDualStackIPv6Anchor(DualStackIPv6AnchorSpec{
		AnchorName:    PathBAnchorName,
		Interface:     "en0",
		TUNDevice:     "utun5",
		LANIPv6Prefix: "fd00:db8:1::/64",
		SelectedIPv6s: []string{"fd00:db8:1::10", "2001:db8:1::20"},
		KillSwitch:    true,
	})
	if err != nil {
		t.Fatalf("render failed: %v", err)
	}
	if strings.Contains(rules, "mld-listener-query") {
		t.Fatal("must not emit unsupported symbolic mld-listener-query on macOS 27.0")
	}
	for _, want := range []string{
		"table <fw_selected_v6> persist",
		"fd7a:115c:a1e0::/48",
		"130, 131, 132, 133, 134, 135, 136, 143",
		"route-to utun5 inet6",
		"block drop in quick on en0 inet6 from <fw_selected_v6> to ! <fw_bypass_v6>",
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing %q in rendered rules:\n%s", want, rules)
		}
	}

	// Non-privileged read-only parser verification with macOS pfctl -n -v -f.
	if pfctl, err := exec.LookPath("pfctl"); err == nil {
		tmp := filepath.Join(t.TempDir(), "dualstack_v6.conf")
		if wErr := os.WriteFile(tmp, []byte(rules), 0o600); wErr != nil {
			t.Fatal(wErr)
		}
		cmd := exec.Command(pfctl, "-n", "-v", "-f", tmp)
		out, pErr := cmd.CombinedOutput()
		if pErr != nil {
			t.Fatalf("pfctl -n -v rejected generated rules: %v\n%s", pErr, string(out))
		}
	}
}

func TestRenderDualStackIPv6AnchorRejectsAppleNamespace(t *testing.T) {
	if _, err := RenderDualStackIPv6Anchor(DualStackIPv6AnchorSpec{
		AnchorName: "com.apple/evil",
		Interface:  "en0",
		TUNDevice:  "utun5",
	}); err == nil {
		t.Fatal("must reject com.apple/* anchor namespace")
	}
}
