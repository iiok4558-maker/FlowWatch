package pf

import (
	"fmt"
	"strings"
	"testing"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/runtime"
)

func TestNormalizeToken(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "decimal", input: "9782614659941713109", want: "9782614659941713109"},
		{name: "hex", input: "0xfeed01", want: "16706817"},
		{name: "max uint64", input: "18446744073709551615", want: "18446744073709551615"},
		{name: "negative", input: "-1", wantErr: true},
		{name: "fraction", input: "1.5", wantErr: true},
		{name: "overflow", input: "18446744073709551616", wantErr: true},
		{name: "hex overflow", input: "0x10000000000000000", wantErr: true},
		{name: "empty", input: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizeToken(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("NormalizeToken(%q) succeeded with %q", tt.input, got)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("NormalizeToken(%q) = %q, %v; want %q", tt.input, got, err, tt.want)
			}
		})
	}
}

func TestParseReferenceOutputTable(t *testing.T) {
	output := `No ALTQ support in kernel
ALTQ related functions disabled
TOKENS:
PID      Process Name                         TOKEN                    TIMESTAMP
618      socketfilterfw                       9813589183660731843      0 days 00:03:31
671      pfctl helper                         18446744073709551615     1 day 02:10:03
`
	got, err := ParseReferenceOutput(output)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"9813589183660731843", "18446744073709551615"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("ParseReferenceOutput() = %#v, want %#v", got, want)
	}
}

func TestParseReferenceOutputStatesAndMalformedRows(t *testing.T) {
	for _, output := range []string{
		"No ALTQ support in kernel\nALTQ related functions disabled\npfctl: pf not enabled\n",
		"No ALTQ support in kernel\nALTQ related functions disabled\npf disabled\n",
		"TOKENS:\nPID      Process Name                 TOKEN                    TIMESTAMP\n",
	} {
		got, err := ParseReferenceOutput(output)
		if err != nil || len(got) != 0 {
			t.Fatalf("empty/disabled References = %#v, %v", got, err)
		}
	}
	for _, output := range []string{
		"TOKENS:\nPID TOKEN TIMESTAMP\nnot-a-row\n",
		"TOKENS:\nPID Process Name TOKEN TIMESTAMP\n1 helper 1 0 days 99:00:00\n",
	} {
		if _, err := ParseReferenceOutput(output); err == nil {
			t.Fatalf("malformed References unexpectedly parsed: %q", output)
		}
	}
}

func TestParseReferenceOutputLegacyTokenAndDeduplication(t *testing.T) {
	got, err := ParseReferenceOutput("ALTQ warning\nToken : 0xfeed01\nToken : 16706817\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "16706817" {
		t.Fatalf("legacy token parse = %#v", got)
	}
}

func TestParsePFEnabledPrefixes(t *testing.T) {
	for _, tt := range []struct {
		input string
		want  bool
	}{
		{"Status: Enabled\n", true},
		{"Status: Enabled for 0 days 00:01:00\n", true},
		{"Status: Disabled\n", false},
		{"Status: Disabled for 0 days 00:01:00\n", false},
	} {
		got, err := ParsePFEnabled(tt.input)
		if err != nil || got != tt.want {
			t.Fatalf("ParsePFEnabled(%q) = %v, %v; want %v", tt.input, got, err, tt.want)
		}
	}
	if _, err := ParsePFEnabled("Status: Unknown\n"); err == nil {
		t.Fatal("unknown PF status unexpectedly parsed")
	}
}

type parserRunner struct {
	enabled   bool
	refs      []string
	acquire   string
	afterAdd  []string
	enableErr bool
	seen      [][]string
}

func (r *parserRunner) Run(name string, args ...string) CommandResult {
	r.seen = append(r.seen, append([]string{name}, args...))
	if len(args) == 2 && args[0] == "-s" && args[1] == "info" {
		if r.enabled {
			return CommandResult{Stdout: "Status: Enabled\n"}
		}
		return CommandResult{Stdout: "Status: Disabled\n"}
	}
	if len(args) == 2 && args[0] == "-s" && args[1] == "References" {
		return CommandResult{Stdout: referenceTable(r.enabled, r.refs)}
	}
	if len(args) == 1 && args[0] == "-E" {
		if r.enableErr {
			return CommandResult{ExitCode: 1, Stderr: "pfctl enable failed\n"}
		}
		r.enabled = true
		if r.acquire != "" {
			r.refs = append(r.refs, r.acquire)
		}
		r.refs = append(r.refs, r.afterAdd...)
		return CommandResult{Stderr: "Token : " + r.acquire + "\n"}
	}
	if len(args) == 2 && args[0] == "-X" {
		for i, token := range r.refs {
			if token == args[1] {
				r.refs = append(r.refs[:i], r.refs[i+1:]...)
				break
			}
		}
		return CommandResult{}
	}
	return CommandResult{}
}

func referenceTable(enabled bool, tokens []string) string {
	if !enabled {
		return "pfctl: pf not enabled\n"
	}
	lines := []string{"TOKENS:", "PID      Process Name                 TOKEN                    TIMESTAMP"}
	for index, token := range tokens {
		lines = append(lines, fmt.Sprintf("%d      helper process                 %s      0 days 00:00:01", 100+index, token))
	}
	return strings.Join(lines, "\n") + "\n"
}

func TestAcquireReferenceUsesUniqueDifferenceAndRelease(t *testing.T) {
	runner := &parserRunner{enabled: false, acquire: "9782614659941713109"}
	cfg := config.Default()
	manager := NewWithRunner(cfg, runtime.NewPaths(cfg), runner)
	token, err := manager.AcquireReference(ReferenceSnapshot{PFEnabled: false})
	if err != nil || token != "9782614659941713109" {
		t.Fatalf("AcquireReference() = %q, %v", token, err)
	}
	if err := manager.ReleaseReference("0x878c6b6b1d5c6b15"); err != nil {
		t.Fatal(err)
	}
	if got := runner.seen[len(runner.seen)-1]; strings.Join(got, " ") != "pfctl -X 9767299799658031893" {
		t.Fatalf("release command = %#v", got)
	}
}

func TestAcquireReferenceRejectsAmbiguousDifference(t *testing.T) {
	runner := &parserRunner{enabled: false, acquire: "123"}
	// The runner adds exactly one token for -E; a second pre-existing token
	// in the after snapshot is deliberately represented by the same call path.
	runner.refs = []string{"456", "789"}
	manager := NewWithRunner(config.Default(), runtime.NewPaths(config.Default()), runner)
	if _, err := manager.AcquireReference(ReferenceSnapshot{PFEnabled: false, Tokens: []string{"456"}}); err == nil {
		t.Fatal("ambiguous acquisition unexpectedly succeeded")
	}
}

func TestAcquireReferenceUsesDifferenceWhenEnableOutputHasNoToken(t *testing.T) {
	runner := &parserRunner{enabled: false, afterAdd: []string{"123"}}
	manager := NewWithRunner(config.Default(), runtime.NewPaths(config.Default()), runner)
	token, err := manager.AcquireReference(ReferenceSnapshot{PFEnabled: false})
	if err != nil || token != "123" {
		t.Fatalf("difference recovery = %q, %v", token, err)
	}
}

func TestAcquireReferenceRejectsZeroOrMultipleDifferencesAndPreexistingToken(t *testing.T) {
	cases := []struct {
		name   string
		runner *parserRunner
		before []string
	}{
		{name: "zero", runner: &parserRunner{enabled: false}, before: nil},
		{name: "multiple", runner: &parserRunner{enabled: false, afterAdd: []string{"123", "456"}}, before: nil},
		{name: "preexisting", runner: &parserRunner{enabled: false, acquire: "123", refs: []string{"123"}}, before: []string{"123"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			manager := NewWithRunner(config.Default(), runtime.NewPaths(config.Default()), tc.runner)
			if _, err := manager.AcquireReference(ReferenceSnapshot{PFEnabled: false, Tokens: tc.before}); err == nil {
				t.Fatal("unsafe PF reference acquisition unexpectedly succeeded")
			}
		})
	}
}

func TestAcquireReferenceNonzeroEnableDoesNotCreateOwnership(t *testing.T) {
	runner := &parserRunner{enabled: false, enableErr: true}
	manager := NewWithRunner(config.Default(), runtime.NewPaths(config.Default()), runner)
	if _, err := manager.AcquireReference(ReferenceSnapshot{PFEnabled: false}); err == nil {
		t.Fatal("failed pfctl -E unexpectedly acquired a token")
	}
	if len(runner.refs) != 0 {
		t.Fatalf("failed acquisition changed references: %#v", runner.refs)
	}
}
