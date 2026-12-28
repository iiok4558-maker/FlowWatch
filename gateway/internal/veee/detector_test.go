package veee

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestParseProxySettingsRealScutilShape(t *testing.T) {
	state, endpoint, err := ParseProxySettings("\tSOCKSEnable : 1\n\tSOCKSProxy : localhost\n\tSOCKSPort : 12345\n")
	if err != nil || state != StateReady || endpoint != (Endpoint{Host: "localhost", Port: 12345}) {
		t.Fatalf("ParseProxySettings() = %v, %#v, %v", state, endpoint, err)
	}
}

func TestParseProxySettingsRejectsUnsafeOrAmbiguousValues(t *testing.T) {
	cases := []struct {
		name string
		text string
		want State
	}{
		{name: "disabled", text: "SOCKSEnable : 0\n", want: StateDisabled},
		{name: "non loopback", text: "SOCKSEnable : 1\nSOCKSProxy : 192.0.2.1\nSOCKSPort : 1\n", want: StateInvalidEndpoint},
		{name: "bad port", text: "SOCKSEnable : 1\nSOCKSProxy : 127.0.0.1\nSOCKSPort : 65536\n", want: StateInvalidEndpoint},
		{name: "conflicting duplicate", text: "SOCKSEnable : 1\nSOCKSProxy : 127.0.0.1\nSOCKSProxy : localhost\nSOCKSPort : 1\n", want: StateInvalidEndpoint},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state, _, _ := ParseProxySettings(tc.text)
			if state != tc.want {
				t.Fatalf("state = %s, want %s", state, tc.want)
			}
		})
	}
}

func TestIsVeeeCommandUsesExecutableOnly(t *testing.T) {
	for _, command := range []string{
		"/Applications/Veee.app/Contents/MacOS/Veee",
		"/Applications/Veee.app/Contents/MacOS/Veee+ --background",
		"/Applications/Veee.app/Contents/MacOS/VeeePlus --profile /tmp/profile",
		"/Applications/Veee.app/Contents/MacOS/veee",
	} {
		if !IsVeeeCommand(command) {
			t.Errorf("IsVeeeCommand(%q) = false", command)
		}
	}
	for _, command := range []string{
		"/usr/bin/helper --name veee",
		"/scripts/phase_0_d2r_b2_recover_and_preflight.sh",
		"/Applications/Veee.app/Contents/MacOS/VeeeHelper",
		"",
	} {
		if IsVeeeCommand(command) {
			t.Errorf("IsVeeeCommand(%q) = true", command)
		}
	}
}

func TestDetectorRequiresUniqueVeeeListenerAndHealthyGreeting(t *testing.T) {
	base := Detector{
		RunCommand: func(context.Context, string, ...string) ([]byte, error) {
			return []byte("SOCKSEnable : 1\nSOCKSProxy : 127.0.0.1\nSOCKSPort : 12345\n"), nil
		},
		ListenerPIDs: func(context.Context, Endpoint) ([]int, error) { return []int{42}, nil },
		ProcessCommand: func(context.Context, int) (string, error) {
			return "/Applications/Veee.app/Contents/MacOS/Veee+ --node", nil
		},
		Health: func(context.Context, Endpoint) error { return nil },
	}
	result, err := base.Detect(context.Background())
	if err != nil || result.State != StateReady {
		t.Fatalf("Detect() = %#v, %v", result, err)
	}

	base.ListenerPIDs = func(context.Context, Endpoint) ([]int, error) { return []int{42, 43}, nil }
	result, err = base.Detect(context.Background())
	if err != nil || result.State != StateListenerMissing {
		t.Fatalf("multiple listeners = %#v, %v", result, err)
	}

	base.ListenerPIDs = func(context.Context, Endpoint) ([]int, error) { return []int{42}, nil }
	base.ProcessCommand = func(context.Context, int) (string, error) { return "/usr/bin/other-proxy", nil }
	result, err = base.Detect(context.Background())
	if err != nil || result.State != StateListenerMissing {
		t.Fatalf("non-Veee listener = %#v, %v", result, err)
	}

	base.ProcessCommand = func(context.Context, int) (string, error) { return "/Applications/Veee.app/Contents/MacOS/Veee", nil }
	base.Health = func(context.Context, Endpoint) error { return errors.New("greeting failed") }
	result, err = base.Detect(context.Background())
	if err != nil || result.State != StateHealthFailed {
		t.Fatalf("failed greeting = %#v, %v", result, err)
	}
	if strings.Contains(errString(err), "12345") || strings.Contains(string(result.State), "12345") {
		t.Fatal("detector exposed endpoint port in status")
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
