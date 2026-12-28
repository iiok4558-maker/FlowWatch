package l2takeover

import (
	"errors"
	"testing"
)

func TestDisabledControllerBlocksLiveBPFInP1(t *testing.T) {
	ctrl := DisabledController{}
	if err := ctrl.Check(); err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if err := ctrl.Prepare(PrepareSpec{
		Interface:  "en0",
		GatewayIP:  "192.168.1.20",
		GatewayMAC: "02:11:22:33:44:55",
	}); !errors.Is(err, ErrRealBPFTakeoverDisabled) {
		t.Fatalf("Prepare() error = %v, want ErrRealBPFTakeoverDisabled", err)
	}
	if err := ctrl.SyncSelected(nil); !errors.Is(err, ErrRealBPFTakeoverDisabled) {
		t.Fatalf("SyncSelected() error = %v, want ErrRealBPFTakeoverDisabled", err)
	}
	if err := ctrl.ReleaseAll(); err != nil {
		t.Fatalf("ReleaseAll() error = %v", err)
	}
}

func TestParseTargetHostValidation(t *testing.T) {
	if _, err := ParseTargetHost("192.168.1.50", "aa:bb:cc:dd:ee:ff"); err != nil {
		t.Fatalf("ParseTargetHost valid host failed: %v", err)
	}
	badCases := [][2]string{
		{"", "aa:bb:cc:dd:ee:ff"},
		{"127.0.0.1", "aa:bb:cc:dd:ee:ff"},
		{"224.0.0.1", "aa:bb:cc:dd:ee:ff"},
		{"255.255.255.255", "aa:bb:cc:dd:ee:ff"},
		{"192.168.1.50", "00:00:00:00:00:00"},
		{"192.168.1.50", "ff:ff:ff:ff:ff:ff"},
		{"192.168.1.50", "01:00:5e:00:00:01"},
	}
	for _, tc := range badCases {
		if _, err := ParseTargetHost(tc[0], tc[1]); err == nil {
			t.Fatalf("ParseTargetHost(%q, %q) unexpectedly succeeded", tc[0], tc[1])
		}
	}
}
