package pf

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/runtime"
)

type fakeB2Runner struct {
	pfEnabled     bool
	pfConfAnchors []string
	filterRules   []string
	natRules      []string
	dummynetRules []string
	tokens        []string
	appleSub      []string
	internetRules []string
	internetSub   []string
	rootTables    []string
	subTables     map[string][]string
	tableEntries  map[string][]string
	failOnArgs    string
}

func (r *fakeB2Runner) Run(_ string, args ...string) CommandResult {
	joined := strings.Join(args, " ")
	if r.failOnArgs != "" && joined == r.failOnArgs {
		return CommandResult{ExitCode: 1, Stderr: "injected pfctl error\n"}
	}
	switch joined {
	case "-s info":
		if r.pfEnabled {
			return CommandResult{Stdout: "Status: Enabled\n"}
		}
		return CommandResult{Stdout: "Status: Disabled\n"}
	case "-s References":
		return CommandResult{Stdout: referenceTable(r.pfEnabled, r.tokens)}
	case "-sr":
		return CommandResult{Stdout: strings.Join(r.filterRules, "\n") + "\n"}
	case "-sn":
		return CommandResult{Stdout: strings.Join(r.natRules, "\n") + "\n"}
	case "-s dummynet":
		return CommandResult{Stdout: strings.Join(r.dummynetRules, "\n") + "\n"}
	case "-s Anchors":
		return CommandResult{Stdout: strings.Join(r.pfConfAnchors, "\n") + "\n"}
	case "-s Tables":
		return CommandResult{Stdout: strings.Join(r.rootTables, "\n") + "\n"}
	case "-a com.apple -sr":
		return CommandResult{Stdout: "anchor \"200.AirDrop/*\" all\nanchor \"250.ApplicationFirewall/*\" all\n"}
	case "-a com.apple -sn", "-a com.apple -s Tables":
		return CommandResult{}
	case "-a com.apple -s Anchors":
		return CommandResult{Stdout: strings.Join(r.appleSub, "\n") + "\n"}
	case "-a com.apple/200.AirDrop -sr", "-a com.apple/200.AirDrop -sn", "-a com.apple/200.AirDrop -s Tables", "-a com.apple/200.AirDrop -s Anchors":
		return CommandResult{}
	case "-a com.apple/250.ApplicationFirewall -sr", "-a com.apple/250.ApplicationFirewall -sn", "-a com.apple/250.ApplicationFirewall -s Tables", "-a com.apple/250.ApplicationFirewall -s Anchors":
		return CommandResult{}
	case "-a com.apple.internet-sharing -sr":
		return CommandResult{Stdout: strings.Join(r.internetRules, "\n") + "\n"}
	case "-a com.apple.internet-sharing -sn", "-a com.apple.internet-sharing -s Tables":
		return CommandResult{}
	case "-a com.apple.internet-sharing -s Anchors":
		return CommandResult{Stdout: strings.Join(r.internetSub, "\n") + "\n"}
	case "-a com.apple.internet-sharing/shared_v4 -sr", "-a com.apple.internet-sharing/shared_v4 -sn", "-a com.apple.internet-sharing/shared_v4 -s Tables", "-a com.apple.internet-sharing/shared_v4 -s Anchors":
		return CommandResult{}
	default:
		if len(args) >= 6 && args[0] == "-a" && args[2] == "-t" && args[4] == "-T" && args[5] == "show" {
			key := args[1] + ":" + args[3]
			return CommandResult{Stdout: strings.Join(r.tableEntries[key], "\n") + "\n"}
		}
		if len(args) == 4 && args[0] == "-a" && args[2] == "-s" && args[3] == "Tables" {
			return CommandResult{Stdout: strings.Join(r.subTables[args[1]], "\n") + "\n"}
		}
		return CommandResult{}
	}
}

func TestB2RootRulesetDriftGuardErrorsAndExpectedTokenTolerance(t *testing.T) {
	dir := t.TempDir()
	pfConf := filepath.Join(dir, "pf.conf")
	appleAnchor := filepath.Join(dir, "com.apple")
	if err := os.WriteFile(pfConf, []byte("anchor \"com.apple/*\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(appleAnchor, []byte("anchor \"200.AirDrop/*\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := &fakeB2Runner{
		pfEnabled:     true,
		pfConfAnchors: []string{"com.apple", "com.apple.internet-sharing"},
		filterRules: []string{
			`scrub-anchor "com.apple/*" all fragment reassemble`,
			`scrub-anchor "com.apple.internet-sharing" all fragment reassemble`,
			`anchor "com.apple/*" all`,
			`anchor "com.apple.internet-sharing" all`,
		},
		natRules: []string{
			`nat-anchor "com.apple/*" all`,
			`nat-anchor "com.apple.internet-sharing" all`,
			`rdr-anchor "com.apple/*" all`,
			`rdr-anchor "com.apple.internet-sharing" all`,
		},
		dummynetRules: []string{`dummynet-anchor "com.apple/*" all`},
		tokens:        []string{"111222333444555666"},
		appleSub:      []string{"com.apple/200.AirDrop", "com.apple/250.ApplicationFirewall"},
		internetRules: []string{`anchor "shared_v4" all`},
		internetSub:   []string{"com.apple.internet-sharing/shared_v4"},
	}

	cfg := config.Default()
	cfg.Runtime.Dir = filepath.Join(dir, "runtime")
	mgr := NewWithRunner(cfg, runtime.NewPaths(cfg), runner)

	preflightSnap, err := mgr.CaptureRootSnapshot(pfConf, appleAnchor)
	if err != nil {
		t.Fatalf("CaptureRootSnapshot() error = %v", err)
	}
	if !preflightSnap.PFEnabled {
		t.Fatalf("expected PFEnabled=true recorded in snapshot")
	}
	if _, ok := preflightSnap.SubAnchors["com.apple/200.AirDrop"]; !ok {
		t.Fatalf("expected recursive com.apple/200.AirDrop capture")
	}
	if _, ok := preflightSnap.SubAnchors["com.apple.internet-sharing/shared_v4"]; !ok {
		t.Fatalf("expected recursive com.apple.internet-sharing/shared_v4 capture")
	}

	// Query errors on Tables or Anchors MUST fail closed rather than being ignored.
	for _, failCmd := range []string{
		"-a com.apple -s Tables",
		"-a com.apple.internet-sharing -s Anchors",
	} {
		errRunner := *runner
		errRunner.failOnArgs = failCmd
		if _, capErr := NewWithRunner(cfg, runtime.NewPaths(cfg), &errRunner).CaptureRootSnapshot(pfConf, appleAnchor); capErr == nil {
			t.Fatalf("CaptureRootSnapshot must fail when %q fails", failCmd)
		}
	}

	// Expected FlowWatch token alongside baseline pfd token 111222333444555666 MUST be allowed.
	withOwnedRunner := *runner
	withOwnedRunner.tokens = []string{"111222333444555666", "999000111222"}
	liveOwned, err := NewWithRunner(cfg, runtime.NewPaths(cfg), &withOwnedRunner).CaptureRootSnapshot(pfConf, appleAnchor)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyB2BaselineForApply(preflightSnap, liveOwned, "999000111222"); err != nil {
		t.Fatalf("expected FlowWatch owned token to be tolerated beyond baseline pfd token: %v", err)
	}

	// Unrecognized external token MUST be rejected as ErrB2BaselineDrift.
	extraTokenRunner := *runner
	extraTokenRunner.tokens = []string{"111222333444555666", "999000111222", "777777"}
	liveExtra, err := NewWithRunner(cfg, runtime.NewPaths(cfg), &extraTokenRunner).CaptureRootSnapshot(pfConf, appleAnchor)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyB2BaselineForApply(preflightSnap, liveExtra, "999000111222"); !errors.Is(err, ErrB2BaselineDrift) {
		t.Fatalf("expected ErrB2BaselineDrift on extra external token, got %v", err)
	}

	// Root rule drift test.
	driftedRunner := *runner
	driftedRunner.filterRules = append(append([]string(nil), runner.filterRules...), `anchor "com.apple.dynamic" all`)
	driftedSnap, err := NewWithRunner(cfg, runtime.NewPaths(cfg), &driftedRunner).CaptureRootSnapshot(pfConf, appleAnchor)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyB2BaselineUnchanged(preflightSnap, driftedSnap); !errors.Is(err, ErrB2BaselineDrift) {
		t.Fatalf("expected ErrB2BaselineDrift on root rules, got %v", err)
	}

	candidate, err := BuildB2CandidateRootRuleset(preflightSnap)
	if err != nil {
		t.Fatalf("BuildB2CandidateRootRuleset() error = %v", err)
	}
	if !strings.Contains(candidate, `anchor "com.flowwatch.owner"`) || !strings.Contains(candidate, `anchor "com.apple.internet-sharing"`) {
		t.Fatalf("candidate root ruleset missing required anchors:\n%s", candidate)
	}

	// Safe rollback preserves newly added service rules while removing ONLY com.flowwatch.owner.
	liveBeforeRollback := preflightSnap
	liveBeforeRollback.FilterRules = append(append([]string(nil), preflightSnap.FilterRules...),
		`anchor "com.flowwatch.owner" all`,
		`anchor "com.vendor.later-service" all`,
	)
	liveBeforeRollback.NATRules = append(append([]string(nil), preflightSnap.NATRules...),
		`nat-anchor "com.flowwatch.owner" all`,
		`rdr-anchor "com.flowwatch.owner" all`,
	)
	rollbackRules, err := BuildSafeB2RollbackRuleset(liveBeforeRollback)
	if err != nil {
		t.Fatalf("BuildSafeB2RollbackRuleset() error = %v", err)
	}
	if strings.Contains(rollbackRules, PathBAnchorName) {
		t.Fatalf("rollback ruleset still contains %s:\n%s", PathBAnchorName, rollbackRules)
	}
	if !strings.Contains(rollbackRules, `anchor "com.vendor.later-service"`) || !strings.Contains(rollbackRules, `anchor "com.apple.internet-sharing"`) {
		t.Fatalf("rollback ruleset clobbered later service or internet-sharing rule:\n%s", rollbackRules)
	}
	if strings.Contains(candidate, "load anchor") || strings.Contains(rollbackRules, "load anchor") {
		t.Fatalf("candidate/rollback MUST NOT emit load anchor \"com.apple\" (risks overwriting runtime sub-anchors)")
	}
	if !strings.Contains(candidate, `scrub-anchor "com.apple/*" all fragment reassemble`) || !strings.Contains(candidate, `anchor "com.apple.internet-sharing" all`) {
		t.Fatalf("expected verbatim rule attributes preserved cleanly:\n%s", candidate)
	}
}

func TestR4B2SemanticFidelityOrderDriftTablesAndNonLosslessBlocking(t *testing.T) {
	dir := t.TempDir()
	pfConf := filepath.Join(dir, "pf.conf")
	appleAnchor := filepath.Join(dir, "com.apple")
	if err := os.WriteFile(pfConf, []byte("anchor \"com.apple/*\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(appleAnchor, []byte("anchor \"250.ApplicationFirewall/*\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	baseRunner := &fakeB2Runner{
		pfEnabled:     true,
		pfConfAnchors: []string{"com.apple", "com.apple.internet-sharing"},
		filterRules: []string{
			`scrub-anchor "com.apple/*" all fragment reassemble`,
			`scrub-anchor "com.apple.internet-sharing" all fragment reassemble`,
			`anchor "com.apple/*" all`,
			`anchor "com.vendor.alpha" all`,
			`anchor "com.apple.internet-sharing" all`,
		},
		natRules: []string{
			`nat-anchor "com.apple/*" all`,
			`nat-anchor "com.apple.internet-sharing" all`,
			`rdr-anchor "com.apple/*" all`,
			`rdr-anchor "com.apple.internet-sharing" all`,
		},
		dummynetRules: []string{`dummynet-anchor "com.apple/*" all`},
		tokens:        []string{"111222333444555666"},
		appleSub:      []string{"com.apple/200.AirDrop", "com.apple/250.ApplicationFirewall"},
		internetRules: []string{`anchor "network_isolation" all`},
		internetSub:   []string{"com.apple.internet-sharing/network_isolation"},
		subTables: map[string][]string{
			"com.apple.internet-sharing/network_isolation": {"network_isolation_table_v4"},
		},
		tableEntries: map[string][]string{
			"com.apple.internet-sharing/network_isolation:network_isolation_table_v4": {"192.168.64.0/24"},
		},
	}

	cfg := config.Default()
	cfg.Runtime.Dir = filepath.Join(dir, "runtime")
	preSnap, err := NewWithRunner(cfg, runtime.NewPaths(cfg), baseRunner).CaptureRootSnapshot(pfConf, appleAnchor)
	if err != nil {
		t.Fatal(err)
	}
	isoSub := preSnap.SubAnchors["com.apple.internet-sharing/network_isolation"]
	if len(isoSub.TableEntries["network_isolation_table_v4"]) != 1 || isoSub.TableEntries["network_isolation_table_v4"][0] != "192.168.64.0/24" {
		t.Fatalf("expected sub-anchor table entries captured, got %#v", isoSub)
	}

	// 1. Sub-anchor table entry drift MUST be caught even when table name unchanged!
	tableDriftRunner := *baseRunner
	tableDriftRunner.tableEntries = map[string][]string{
		"com.apple.internet-sharing/network_isolation:network_isolation_table_v4": {"192.168.65.0/24"},
	}
	tableDriftSnap, err := NewWithRunner(cfg, runtime.NewPaths(cfg), &tableDriftRunner).CaptureRootSnapshot(pfConf, appleAnchor)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyB2BaselineUnchanged(preSnap, tableDriftSnap); !errors.Is(err, ErrB2BaselineDrift) {
		t.Fatalf("expected ErrB2BaselineDrift when sub-anchor table entries change, got %v", err)
	}

	// 2. Root rule execution order swap MUST trigger ErrB2BaselineDrift (no sort-masking!).
	reorderedRunner := *baseRunner
	reorderedRunner.filterRules = []string{
		`scrub-anchor "com.apple/*" all fragment reassemble`,
		`scrub-anchor "com.apple.internet-sharing" all fragment reassemble`,
		`anchor "com.vendor.alpha" all`,
		`anchor "com.apple/*" all`,
		`anchor "com.apple.internet-sharing" all`,
	}
	reorderedSnap, err := NewWithRunner(cfg, runtime.NewPaths(cfg), &reorderedRunner).CaptureRootSnapshot(pfConf, appleAnchor)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyB2BaselineUnchanged(preSnap, reorderedSnap); !errors.Is(err, ErrB2BaselineDrift) {
		t.Fatalf("expected ErrB2BaselineDrift when rule execution order changes, got %v", err)
	}

	// 3. Candidate preserves exact relative order & full attributes.
	cand, err := BuildB2CandidateRootRuleset(preSnap)
	if err != nil {
		t.Fatal(err)
	}
	idxApple := strings.Index(cand, "\nanchor \"com.apple/*\" all")
	idxVendor := strings.Index(cand, "\nanchor \"com.vendor.alpha\" all")
	idxSharing := strings.Index(cand, "\nanchor \"com.apple.internet-sharing\" all")
	if !(idxApple >= 0 && idxApple < idxVendor && idxVendor < idxSharing) {
		t.Fatalf("candidate altered execution order:\n%s", cand)
	}

	// 4. Non-lossless constructs MUST be rejected explicitly.
	nonLossless1 := preSnap
	nonLossless1.RootTables = []string{"custom_global_tbl"}
	if _, err := BuildB2CandidateRootRuleset(nonLossless1); err == nil {
		t.Fatal("expected rejection when global root tables exist")
	}
	nonLossless2 := preSnap
	nonLossless2.FilterRules = append(append([]string(nil), preSnap.FilterRules...), `pass in quick on en0 from <tbl> to any`)
	if _, err := BuildB2CandidateRootRuleset(nonLossless2); err == nil {
		t.Fatal("expected rejection for non-lossless inline root filter rule")
	}
	nonLossless3 := preSnap
	nonLossless3.FilterRules = append(append([]string(nil), preSnap.FilterRules...), `anchor "/*" all`)
	if _, err := BuildB2CandidateRootRuleset(nonLossless3); err == nil {
		t.Fatal("expected rejection for unanchored wildcard rule /*")
	}
}

func TestDarwinOptionCEmptyAnchorNodeAndRollbackVerification(t *testing.T) {
	dir := t.TempDir()
	pfConf := filepath.Join(dir, "pf.conf")
	appleAnchor := filepath.Join(dir, "com.apple")
	if err := os.WriteFile(pfConf, []byte("anchor \"com.apple/*\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(appleAnchor, []byte("anchor \"200.AirDrop/*\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Simulate real XNU/Darwin PF behavior after `pfctl -f rollback.conf` and
	// `pfctl -a com.flowwatch.owner -F all`: root -sr/-sn and child rules/nat/Tables
	// are completely clear, while root `pfctl -s Anchors` may still display the
	// empty `com.flowwatch.owner` RB-tree slot.
	darwinRunner := &fakeB2Runner{
		pfEnabled: true,
		tokens:    []string{"111222333444555666"},
		filterRules: []string{
			`scrub-anchor "com.apple/*" all fragment reassemble`,
			`anchor "com.apple/*" all`,
		},
		natRules: []string{
			`nat-anchor "com.apple/*" all`,
			`rdr-anchor "com.apple/*" all`,
		},
		pfConfAnchors: []string{"com.apple", PathBAnchorName},
		appleSub:      []string{"200.AirDrop"},
	}

	cfg := config.Default()
	cfg.Runtime.Dir = filepath.Join(dir, "runtime")
	mgr := NewWithRunner(cfg, runtime.NewPaths(cfg), darwinRunner)

	loaded, err := mgr.Loaded(PathBAnchorName)
	if err != nil {
		t.Fatalf("Loaded() unexpected error: %v", err)
	}
	if loaded {
		t.Fatalf("expected Loaded(%q) = false when child rules/nat/Tables/sub-anchors are empty despite XNU -s Anchors entry", PathBAnchorName)
	}

	afterSnap, err := mgr.CaptureRootSnapshot(pfConf, appleAnchor)
	if err != nil {
		t.Fatal(err)
	}
	beforeSnap := afterSnap
	beforeSnap.FilterRules = append(append([]string(nil), afterSnap.FilterRules...), `anchor "com.flowwatch.owner" all`)
	beforeSnap.NATRules = append(append([]string(nil), afterSnap.NATRules...), `nat-anchor "com.flowwatch.owner" all`, `rdr-anchor "com.flowwatch.owner" all`)

	if err := VerifyB2RollbackResult(beforeSnap, afterSnap, &afterSnap); err != nil {
		t.Fatalf("expected VerifyB2RollbackResult to accept detached/empty XNU %s node, got %v", PathBAnchorName, err)
	}
}
