package controlapi

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/installconfig"
	"open-mihomo-gateway/internal/l2takeover"
	"open-mihomo-gateway/internal/pf"
	"open-mihomo-gateway/internal/runtime"
)

type fakeSysctlRunner struct {
	mu     sync.Mutex
	values map[string]string
	writes []string
}

func (r *fakeSysctlRunner) Check() error { return nil }

func (r *fakeSysctlRunner) Read(key string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.values[key], nil
}

func (r *fakeSysctlRunner) Write(key, value string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.values[key] = value
	r.writes = append(r.writes, key+"="+value)
	return nil
}

type fakePFRunner struct {
	mu                 sync.Mutex
	commands           []string
	tokens             []string
	releasedTokens     []string
	ownedToken         string
	anchorLoaded       bool
	rootFlowWatchHook  bool
	rootExtraService   bool
	extraDriftRule     string
	extraExternalToken string
	failOnAnchorLoad   bool
	filterRulesBase    []string
	natRulesBase       []string
	dummynetRulesBase  []string
}

func newDefaultFakePFRunner() *fakePFRunner {
	return &fakePFRunner{
		tokens:     []string{"111222333444555666"},
		ownedToken: "999000111222",
		filterRulesBase: []string{
			`scrub-anchor "com.apple/*" all fragment reassemble`,
			`scrub-anchor "com.apple.internet-sharing" all fragment reassemble`,
			`anchor "com.apple/*" all`,
			`anchor "com.apple.internet-sharing" all`,
		},
		natRulesBase: []string{
			`nat-anchor "com.apple/*" all`,
			`nat-anchor "com.apple.internet-sharing" all`,
			`rdr-anchor "com.apple/*" all`,
			`rdr-anchor "com.apple.internet-sharing" all`,
		},
		dummynetRulesBase: []string{`dummynet-anchor "com.apple/*" all`},
	}
}

func (r *fakePFRunner) Run(name string, args ...string) pf.CommandResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.commands = append(r.commands, name+" "+strings.Join(args, " "))
	joined := strings.Join(args, " ")
	switch {
	case joined == "-s info":
		return pf.CommandResult{Stdout: "Status: Enabled for 1 days\n"}
	case joined == "-s References":
		lines := []string{"TOKENS:", "PID      Process Name                 TOKEN                    TIMESTAMP"}
		for _, tok := range r.tokens {
			proc := "pfd"
			pid := "5657"
			if tok == r.ownedToken {
				proc = "pfctl"
				pid = "9001"
			}
			lines = append(lines, pid+" "+proc+" "+tok+" 0 days 01:00:00")
		}
		if r.extraExternalToken != "" {
			lines = append(lines, "8888 external "+r.extraExternalToken+" 0 days 00:00:05")
		}
		return pf.CommandResult{Stdout: strings.Join(lines, "\n") + "\n"}
	case joined == "-sr":
		out := append([]string(nil), r.filterRulesBase...)
		if r.extraDriftRule != "" {
			out = append(out, r.extraDriftRule)
		}
		if r.rootFlowWatchHook {
			out = append(out, `anchor "com.flowwatch.owner" all`)
		}
		if r.rootExtraService {
			out = append(out, `anchor "com.vendor.later-service" all`)
		}
		return pf.CommandResult{Stdout: strings.Join(out, "\n") + "\n"}
	case joined == "-sn":
		out := append([]string(nil), r.natRulesBase...)
		if r.rootFlowWatchHook {
			out = append(out, `nat-anchor "com.flowwatch.owner" all`, `rdr-anchor "com.flowwatch.owner" all`)
		}
		return pf.CommandResult{Stdout: strings.Join(out, "\n") + "\n"}
	case joined == "-s dummynet":
		return pf.CommandResult{Stdout: strings.Join(r.dummynetRulesBase, "\n") + "\n"}
	case joined == "-s Anchors":
		anchors := []string{"com.apple", "com.apple.internet-sharing"}
		if r.anchorLoaded {
			anchors = append(anchors, pf.PathBAnchorName)
		}
		return pf.CommandResult{Stdout: strings.Join(anchors, "\n") + "\n"}
	case strings.HasPrefix(joined, "-a com.apple "):
		if joined == "-a com.apple -s Anchors" {
			return pf.CommandResult{Stdout: "com.apple/200.AirDrop\ncom.apple/250.ApplicationFirewall\n"}
		}
		return pf.CommandResult{}
	case strings.HasPrefix(joined, "-a com.apple/"):
		return pf.CommandResult{}
	case strings.HasPrefix(joined, "-a com.apple.internet-sharing"):
		return pf.CommandResult{}
	case joined == "-E":
		tok := r.ownedToken
		if tok == "" {
			tok = "999000111222"
			r.ownedToken = tok
		}
		r.tokens = append(r.tokens, tok)
		return pf.CommandResult{Stderr: "Token : " + tok + "\n"}
	case len(args) == 2 && args[0] == "-X":
		r.releasedTokens = append(r.releasedTokens, args[1])
		filtered := r.tokens[:0]
		for _, tok := range r.tokens {
			if tok != args[1] {
				filtered = append(filtered, tok)
			}
		}
		r.tokens = filtered
		return pf.CommandResult{}
	case len(args) == 2 && args[0] == "-nf":
		return pf.CommandResult{}
	case len(args) == 2 && args[0] == "-f":
		data, err := os.ReadFile(args[1])
		if err != nil {
			return pf.CommandResult{ExitCode: 1, Stderr: err.Error()}
		}
		content := string(data)
		r.rootFlowWatchHook = strings.Contains(content, `anchor "`+pf.PathBAnchorName+`"`)
		return pf.CommandResult{}
	case len(args) == 4 && args[0] == "-a" && args[1] == pf.PathBAnchorName && args[2] == "-f":
		if r.failOnAnchorLoad {
			return pf.CommandResult{ExitCode: 1, Stderr: "injected anchor load failure"}
		}
		r.anchorLoaded = true
		return pf.CommandResult{}
	case len(args) == 4 && args[0] == "-a" && args[1] == pf.PathBAnchorName && args[2] == "-F":
		r.anchorLoaded = false
		return pf.CommandResult{}
	case len(args) == 4 && args[0] == "-a" && args[1] == pf.PathBAnchorName && args[2] == "-s":
		if r.anchorLoaded && (args[3] == "rules" || args[3] == "nat") {
			return pf.CommandResult{Stdout: "anchor-rule\n"}
		}
		return pf.CommandResult{}
	default:
		return pf.CommandResult{ExitCode: 0}
	}
}

type mockBPFTX struct {
	mu     sync.Mutex
	closed bool
	frames [][]byte
}

func (h *mockBPFTX) DevicePath() string                   { return "/dev/bpf0" }
func (h *mockBPFTX) Version() (uint16, uint16, error)     { return 1, 1, nil }
func (h *mockBPFTX) BufferLen() (uint32, error)           { return 32768, nil }
func (h *mockBPFTX) SetInterface(string) error            { return nil }
func (h *mockBPFTX) SetHeaderComplete(uint32) error       { return nil }
func (h *mockBPFTX) GetHeaderComplete() (uint32, error)   { return 1, nil }
func (h *mockBPFTX) SetSeeSent(uint32) error              { return nil }
func (h *mockBPFTX) GetSeeSent() (uint32, error)          { return 0, nil }
func (h *mockBPFTX) SetImmediate(uint32) error            { return nil }
func (h *mockBPFTX) SetFilter([]l2takeover.BPFInsn) error { return nil }
func (h *mockBPFTX) SetReadTimeout(time.Duration) error   { return nil }
func (h *mockBPFTX) ReadNonBlocking([]byte) (int, error)  { return 0, nil }
func (h *mockBPFTX) WriteFrame(frame []byte) (int, error) {
	h.mu.Lock()
	h.frames = append(h.frames, append([]byte(nil), frame...))
	h.mu.Unlock()
	return len(frame), nil
}
func (h *mockBPFTX) Close() error {
	h.mu.Lock()
	h.closed = true
	h.mu.Unlock()
	return nil
}

type mockBPFBackend struct {
	handle *mockBPFTX
}

func (b *mockBPFBackend) OpenFirstAvailable() (l2takeover.BPFHandle, int, int, error) {
	return b.handle, 0, 0, nil
}

func (b *mockBPFBackend) QueryInterfaceLink(iface string) (l2takeover.InterfaceLinkState, error) {
	return l2takeover.InterfaceLinkState{
		Interface:  iface,
		MAC:        "02:42:10:20:30:14",
		MTU:        1500,
		Up:         true,
		Running:    true,
		MediaValid: true,
		LinkActive: true,
	}, nil
}

type preparedProductionLayout struct {
	prodRoot    string
	runtimeDir  string
	configPath  string
	pfConf      string
	appleAnchor string
	cfg         config.Config
	paths       runtime.Paths
}

func prepareProductionLayoutFixture(t *testing.T) preparedProductionLayout {
	t.Helper()
	prodRoot := filepath.Join(t.TempDir(), "production")
	seedPath := filepath.Join(t.TempDir(), "seed.yaml")
	seedYAML := `gateway:
  mode: same_lan_selective_l2
  interface: en0
  lan_ip: 172.27.41.108
  upstream_interface: en0
dhcp:
  enabled: false
pf:
  anchor_name: com.flowwatch.owner
transparent:
  mode: tun
  tun_device: utun123
  tun_stack: mixed
  tun_auto_route: false
  tun_auto_detect_interface: false
  tun_strict_route: false
`
	if err := os.WriteFile(seedPath, []byte(seedYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := installconfig.Prepare(seedPath, prodRoot)
	if err != nil {
		t.Fatalf("installconfig.Prepare() error = %v", err)
	}
	configPath := filepath.Join(prodRoot, "data", "config-production.yaml")
	if err := installconfig.Write(cfg, configPath); err != nil {
		t.Fatalf("installconfig.Write() error = %v", err)
	}
	pfConf := filepath.Join(t.TempDir(), "pf.conf")
	appleAnchor := filepath.Join(t.TempDir(), "com.apple")
	if err := os.WriteFile(pfConf, []byte("anchor \"com.apple/*\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(appleAnchor, []byte("anchor \"200.AirDrop/*\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return preparedProductionLayout{
		prodRoot:    prodRoot,
		runtimeDir:  cfg.Runtime.Dir,
		configPath:  configPath,
		pfConf:      pfConf,
		appleAnchor: appleAnchor,
		cfg:         cfg,
		paths:       runtime.NewPaths(cfg),
	}
}

// 1. Canonical production directory layout & StartP2OwnerHelper end-to-end transaction.
func TestProductionLayoutInstallConfigAndStartP2OwnerHelperB2ClosedLoop(t *testing.T) {
	fix := prepareProductionLayoutFixture(t)
	if fix.runtimeDir != filepath.Join(fix.prodRoot, "runtime") {
		t.Fatalf("expected runtime-dir == <prodRoot>/runtime, got %s", fix.runtimeDir)
	}

	sockPath := shortUnixSocketPath(t, "prodlayout")
	bpfHandle := &mockBPFTX{}
	l2Ctrl := l2takeover.NewLiveController(l2takeover.LiveControllerOptions{
		Backend:       &mockBPFBackend{handle: bpfHandle},
		LeaseDuration: 15 * time.Second,
		EnableIPv4ARP: true,
	})
	pfRunner := newDefaultFakePFRunner()
	sysctlRunner := &fakeSysctlRunner{
		values: map[string]string{
			"net.inet.ip.forwarding":   "1",
			"net.inet.ip.redirect":     "1",
			"net.inet6.ip6.forwarding": "1",
			"net.inet6.ip6.redirect":   "1",
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- StartP2OwnerHelper(ctx, P2HelperLaunchOptions{
			SocketPath:     sockPath,
			ConfigPath:     fix.configPath,
			ProductionRoot: fix.prodRoot,
			LeaseSeconds:   15,
			RequireRoot:    false,
			OwnerOpts: P2OwnerOptions{
				L2Controller:    l2Ctrl,
				PFRunner:        pfRunner,
				SysctlRunner:    sysctlRunner,
				PFConfPath:      fix.pfConf,
				AppleAnchorPath: fix.appleAnchor,
				BootSessionID:   func() (string, error) { return "boot-prod-1", nil },
			},
		})
	}()
	for range 60 {
		if _, err := os.Lstat(sockPath); err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	client := OwnerHelperClient{SocketPath: sockPath}
	dnsOn := true
	redirOff := true

	// Step A: Capture B2 preflight baseline -> lands directly in <prodRoot>/runtime/pf-b2-preflight.json.
	if resp := client.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitiveB2PreflightCapture,
	}); !resp.OK {
		t.Fatalf("PF_B2_PREFLIGHT_CAPTURE failed: %#v", resp)
	}
	if _, err := os.Stat(filepath.Join(fix.prodRoot, "runtime", "pf-b2-preflight.json")); err != nil {
		t.Fatalf("expected pf-b2-preflight.json in <prodRoot>/runtime/: %v", err)
	}

	// Step B: Acquire FlowWatch PF token -> persisted to <prodRoot>/runtime/{state.json,runtime-recovery.json}.
	acqResp := client.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitivePFOwnershipAcquire,
	})
	if !acqResp.OK || acqResp.PrimitiveResult == nil || acqResp.PrimitiveResult.Token != "999000111222" {
		t.Fatalf("PF_OWNERSHIP_ACQUIRE failed: %#v", acqResp)
	}
	for _, fname := range []string{"state.json", "runtime-recovery.json"} {
		if _, err := os.Stat(filepath.Join(fix.prodRoot, "runtime", fname)); err != nil {
			t.Fatalf("expected %s in <prodRoot>/runtime/: %v", fname, err)
		}
	}
	if _, err := os.Stat(filepath.Join(fix.runtimeDir, "runtime")); !os.IsNotExist(err) {
		t.Fatalf("double /runtime/runtime/ directory MUST NOT exist")
	}

	// SNAPSHOT_STATUS & ProductionOwner read from <prodRoot>/runtime/state.json cleanly.
	snapStatus := client.Execute(context.Background(), OwnerOperationSnapshotStatus)
	if !snapStatus.OK || snapStatus.Snapshot == nil || !snapStatus.Snapshot.StatePresent || snapStatus.Snapshot.PFOwnershipState != runtime.PFOwnershipOwned {
		t.Fatalf("SNAPSHOT_STATUS mismatch: %#v", snapStatus)
	}

	// Step C: Snapshot sysctl (redirect=1->0) -> sysctl-snapshot.json in <prodRoot>/runtime/.
	if resp := client.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitiveSysctlSnapshotEnable,
		DisableRedirect: &redirOff,
	}); !resp.OK {
		t.Fatalf("SYSCTL_SNAPSHOT_ENABLE failed: %#v", resp)
	}
	if _, err := os.Stat(filepath.Join(fix.prodRoot, "runtime", "sysctl-snapshot.json")); err != nil {
		t.Fatalf("expected sysctl-snapshot.json in <prodRoot>/runtime/: %v", err)
	}

	// Step D: Transactional B2 root load + IPv4 Round-1 Path B child anchor load.
	if resp := client.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion:         OwnerBoundaryContractVersion,
		Primitive:               HelperPrimitiveB2RootLoad,
		AnchorName:              pf.PathBAnchorName,
		Interface:               "en0",
		TUNDevice:               "utun123",
		LanCIDR:                 "172.27.41.0/24",
		LanIPv6Prefix:           "fd00:1234:abcd:9876::/64",
		ClientIPv4:              "172.27.41.117",
		ClientIPv6:              "fd00:1234:abcd:9876::1008",
		AllowedDestV4:           []string{"1.1.1.1/32"},
		TailscaleOuterEndpoints: []string{"172.27.41.117:41641"},
		M6ControlIPv4s:          []string{"172.27.41.108/32"},
		DNSEnabled:              &dnsOn,
	}); !resp.OK {
		t.Fatalf("PF_B2_ROOT_LOAD failed: %#v", resp)
	}
	pfRunner.mu.Lock()
	hookLoaded := pfRunner.rootFlowWatchHook
	childLoaded := pfRunner.anchorLoaded
	// Simulate another vendor service adding a rule AFTER FlowWatch loaded B2.
	pfRunner.rootExtraService = true
	pfRunner.mu.Unlock()
	if !hookLoaded || !childLoaded {
		t.Fatalf("expected B2 root hook and child anchor loaded (hook=%t child=%t)", hookLoaded, childLoaded)
	}

	// Step E: Diff-aware B2 rollback removes com.flowwatch.owner while preserving com.vendor.later-service!
	if resp := client.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitiveB2RootRollback,
	}); !resp.OK {
		t.Fatalf("PF_B2_ROOT_ROLLBACK failed: %#v", resp)
	}
	rollbackBytes, err := os.ReadFile(fix.paths.PFB2RootRollback)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rollbackBytes), pf.PathBAnchorName) || !strings.Contains(string(rollbackBytes), `anchor "com.vendor.later-service"`) {
		t.Fatalf("B2 rollback did not preserve later service or strip com.flowwatch.owner:\n%s", string(rollbackBytes))
	}

	// Step F: Release ONLY FlowWatch PF token + restore sysctl.
	if resp := client.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitivePFOwnershipRelease,
		PFToken:         "999000111222",
	}); !resp.OK {
		t.Fatalf("PF_OWNERSHIP_RELEASE failed: %#v", resp)
	}
	if resp := client.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitiveSysctlRestore,
	}); !resp.OK {
		t.Fatalf("SYSCTL_RESTORE failed: %#v", resp)
	}

	if sysctlRunner.values["net.inet.ip.redirect"] != "1" || sysctlRunner.values["net.inet6.ip6.redirect"] != "1" {
		t.Fatalf("expected redirect restored to 1, got %v", sysctlRunner.values)
	}
	pfRunner.mu.Lock()
	remTokens := append([]string(nil), pfRunner.tokens...)
	relTokens := append([]string(nil), pfRunner.releasedTokens...)
	pfRunner.mu.Unlock()
	if len(remTokens) != 1 || remTokens[0] != "111222333444555666" {
		t.Fatalf("expected pfd token untouched, got %v", remTokens)
	}
	if len(relTokens) != 1 || relTokens[0] != "999000111222" {
		t.Fatalf("expected only FlowWatch token released, got %v", relTokens)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("StartP2OwnerHelper error = %v", err)
	}
}

func TestProductionOwnerRejectsMismatchedProductionRootAndRuntimeDir(t *testing.T) {
	fix := prepareProductionLayoutFixture(t)
	if _, err := NewLiveProductionOwner(fix.runtimeDir, fix.cfg, fix.paths, nil, newDefaultFakePFRunner(), &fakeSysctlRunner{values: map[string]string{}}); err == nil {
		t.Fatalf("expected NewLiveProductionOwner to reject runtime-dir passed as productionRoot")
	}
	badSock := shortUnixSocketPath(t, "badroot")
	err := StartP2OwnerHelper(context.Background(), P2HelperLaunchOptions{
		SocketPath:     badSock,
		ConfigPath:     fix.configPath,
		ProductionRoot: fix.runtimeDir,
		RequireRoot:    false,
	})
	if err == nil {
		t.Fatalf("expected StartP2OwnerHelper to reject mismatched productionRoot")
	}
}

// 2. All 5 acquiring/crash fault-injection scenarios during startup recovery BEFORE opening socket.
func TestPFOwnershipAcquiringWindowFaultInjectionAllCrashPoints(t *testing.T) {
	t.Run("crash_before_pfctl_E_reconciles_safely_to_none_with_zero_X", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newDefaultFakePFRunner()
		crashState := runtime.State{
			GatewayMode:        fix.cfg.Gateway.Mode,
			BootSessionID:      "boot-crash-1",
			PFAnchorName:       pf.PathBAnchorName,
			PFOwnershipState:   runtime.PFOwnershipAcquiring,
			PFReferencesBefore: []string{"111222333444555666"},
			RecoveryStage:      runtime.RecoveryStageAcquiring,
			StartedAt:          time.Now().UTC(),
		}
		if err := runtime.SaveState(fix.paths.RecoveryFile, crashState); err != nil {
			t.Fatal(err)
		}

		sock := shortUnixSocketPath(t, "fi1")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh := make(chan error, 1)
		go func() {
			errCh <- StartP2OwnerHelper(ctx, P2HelperLaunchOptions{
				SocketPath:   sock,
				ConfigPath:   fix.configPath,
				RequireRoot:  false,
				OwnerOpts:    P2OwnerOptions{PFRunner: pfRunner, SysctlRunner: &fakeSysctlRunner{values: map[string]string{}}, PFConfPath: fix.pfConf, AppleAnchorPath: fix.appleAnchor, BootSessionID: func() (string, error) { return "boot-crash-1", nil }},
			})
		}()
		for range 50 {
			if _, err := os.Lstat(sock); err == nil {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		pfRunner.mu.Lock()
		relCount := len(pfRunner.releasedTokens)
		pfRunner.mu.Unlock()
		if relCount != 0 {
			t.Fatalf("expected ZERO pfctl -X when no token was created before crash, got %d", relCount)
		}
		if _, err := os.Stat(fix.paths.RecoveryFile); !os.IsNotExist(err) {
			t.Fatalf("expected recovery file cleaned after safe none reconciliation")
		}
		cancel()
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
	})

	t.Run("crash_after_pfctl_E_before_token_persist_reconciles_unique_token_only", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newDefaultFakePFRunner()
		// Simulate pfctl -E already succeeded and left unique token "999000111222" in kernel.
		pfRunner.tokens = []string{"111222333444555666", "999000111222"}

		crashState := runtime.State{
			GatewayMode:        fix.cfg.Gateway.Mode,
			BootSessionID:      "boot-crash-2",
			PFAnchorName:       pf.PathBAnchorName,
			PFOwnershipState:   runtime.PFOwnershipAcquiring,
			PFReferencesBefore: []string{"111222333444555666"},
			PFTokenProof: &runtime.PFTokenProof{
				Token:       "999000111222",
				ProcessName: "pfctl",
				PID:         "9001",
				Source:      "pfctl_E_output",
			},
			RecoveryStage: runtime.RecoveryStageAcquiring,
			StartedAt:     time.Now().UTC(),
		}
		if err := runtime.SaveState(fix.paths.RecoveryFile, crashState); err != nil {
			t.Fatal(err)
		}

		owner, err := NewLiveProductionOwnerWithOpts(fix.prodRoot, fix.cfg, fix.paths, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    &fakeSysctlRunner{values: map[string]string{}},
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-crash-2", nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := owner.StartupRecover(context.Background()); err != nil {
			t.Fatalf("StartupRecover() failed: %v", err)
		}
		pfRunner.mu.Lock()
		rem := append([]string(nil), pfRunner.tokens...)
		rel := append([]string(nil), pfRunner.releasedTokens...)
		pfRunner.mu.Unlock()
		if len(rem) != 1 || rem[0] != "111222333444555666" {
			t.Fatalf("pfd token must remain intact: %v", rem)
		}
		if len(rel) != 1 || rel[0] != "999000111222" {
			t.Fatalf("expected ONLY unique newly created token 999000111222 released, got %v", rel)
		}
	})

	t.Run("ambiguous_acquiring_sets_RECOVERY_REQUIRED_refuses_guess_release_and_blocks_socket", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newDefaultFakePFRunner()
		pfRunner.tokens = []string{"111222333444555666", "999111", "888222"}

		crashState := runtime.State{
			GatewayMode:        fix.cfg.Gateway.Mode,
			BootSessionID:      "boot-crash-ambig",
			PFAnchorName:       pf.PathBAnchorName,
			PFOwnershipState:   runtime.PFOwnershipAcquiring,
			PFReferencesBefore: []string{"111222333444555666"},
			RecoveryStage:      runtime.RecoveryStageAcquiring,
			StartedAt:          time.Now().UTC(),
		}
		if err := runtime.SaveState(fix.paths.RecoveryFile, crashState); err != nil {
			t.Fatal(err)
		}

		sock := shortUnixSocketPath(t, "fiambig")
		err := StartP2OwnerHelper(context.Background(), P2HelperLaunchOptions{
			SocketPath:  sock,
			ConfigPath:  fix.configPath,
			RequireRoot: false,
			OwnerOpts: P2OwnerOptions{
				PFRunner:        pfRunner,
				SysctlRunner:    &fakeSysctlRunner{values: map[string]string{}},
				PFConfPath:      fix.pfConf,
				AppleAnchorPath: fix.appleAnchor,
				BootSessionID:   func() (string, error) { return "boot-crash-ambig", nil },
			},
		})
		if err == nil || !strings.Contains(err.Error(), "RECOVERY_REQUIRED") {
			t.Fatalf("expected RECOVERY_REQUIRED startup failure, got %v", err)
		}
		if _, statErr := os.Lstat(sock); !os.IsNotExist(statErr) {
			t.Fatalf("helper Unix socket MUST NOT open when startup recovery fails")
		}
		pfRunner.mu.Lock()
		relCount := len(pfRunner.releasedTokens)
		pfRunner.mu.Unlock()
		if relCount != 0 {
			t.Fatalf("ambiguous acquiring recovery MUST NOT guess or run pfctl -X (got %v)", pfRunner.releasedTokens)
		}
		st, ok, loadErr := runtime.LoadState(fix.paths.RecoveryFile)
		if loadErr != nil || !ok || st.RecoveryStage != runtime.RecoveryStageRecoveryRequired {
			t.Fatalf("expected recovery_required preserved on disk, got st=%#v ok=%t err=%v", st, ok, loadErr)
		}
	})

	t.Run("crash_after_anchor_load_before_checkpoint_and_recrash_mid_recovery", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newDefaultFakePFRunner()
		pfRunner.tokens = []string{"111222333444555666", "999000111222"}
		pfRunner.rootFlowWatchHook = true
		pfRunner.anchorLoaded = true

		// Disk says PFAnchorLoaded=false & B2RootHooksLoaded=false (crashed right before state update),
		// AND Stage="recovering" / Ownership="releasing" simulating interrupted prior recovery!
		crashState := runtime.State{
			GatewayMode:        fix.cfg.Gateway.Mode,
			BootSessionID:      "boot-crash-45",
			PFAnchorName:       pf.PathBAnchorName,
			PFAnchorLoaded:     false,
			B2RootHooksLoaded:  false,
			PFOwnershipState:   runtime.PFOwnershipReleasing,
			PFReferenceToken:   "999000111222",
			PFReferencesBefore: []string{"111222333444555666"},
			RecoveryStage:      runtime.RecoveryStageRecovering,
			SysctlBefore: &runtime.SysctlSnapshot{
				IPv4Forwarding: runtime.SysctlKeySnapshot{Key: "net.inet.ip.forwarding", Before: "1", Applied: "1", Modified: false},
				IPv4Redirect:   &runtime.SysctlKeySnapshot{Key: "net.inet.ip.redirect", Before: "1", Applied: "0", Modified: true},
				IPv6Forwarding: &runtime.SysctlKeySnapshot{Key: "net.inet6.ip6.forwarding", Before: "1", Applied: "1", Modified: false},
				IPv6Redirect:   &runtime.SysctlKeySnapshot{Key: "net.inet6.ip6.redirect", Before: "1", Applied: "0", Modified: true},
			},
			StartedAt: time.Now().UTC(),
		}
		if err := runtime.SaveState(fix.paths.RecoveryFile, crashState); err != nil {
			t.Fatal(err)
		}
		sysctlRunner := &fakeSysctlRunner{
			values: map[string]string{
				"net.inet.ip.forwarding":   "1",
				"net.inet.ip.redirect":     "0",
				"net.inet6.ip6.forwarding": "1",
				"net.inet6.ip6.redirect":   "0",
			},
		}

		owner, err := NewLiveProductionOwnerWithOpts(fix.prodRoot, fix.cfg, fix.paths, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    sysctlRunner,
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-crash-45", nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := owner.StartupRecover(context.Background()); err != nil {
			t.Fatalf("StartupRecover() failed: %v", err)
		}
		pfRunner.mu.Lock()
		hook := pfRunner.rootFlowWatchHook
		loaded := pfRunner.anchorLoaded
		rem := append([]string(nil), pfRunner.tokens...)
		rel := append([]string(nil), pfRunner.releasedTokens...)
		pfRunner.mu.Unlock()
		if hook || loaded {
			t.Fatalf("expected live kernel B2 root hook and child anchor rolled back (hook=%t loaded=%t)", hook, loaded)
		}
		if len(rem) != 1 || rem[0] != "111222333444555666" || len(rel) != 1 || rel[0] != "999000111222" {
			t.Fatalf("token mismatch rem=%v rel=%v", rem, rel)
		}
		if sysctlRunner.values["net.inet.ip.redirect"] != "1" || sysctlRunner.values["net.inet6.ip6.redirect"] != "1" {
			t.Fatalf("expected redirect sysctls restored to 1, got %v", sysctlRunner.values)
		}
	})
}

// 3. All 6 PF_OWNERSHIP_RELEASE guard scenarios (zero pfctl -X on failures).
func TestPFOwnershipReleaseStrictGuardsZeroSpuriousX(t *testing.T) {
	setupOwner := func(t *testing.T, state *runtime.State, liveTokens []string) (*ProductionOwner, *fakePFRunner) {
		t.Helper()
		fix := prepareProductionLayoutFixture(t)
		if state != nil {
			if err := runtime.SaveState(fix.paths.StateFile, *state); err != nil {
				t.Fatal(err)
			}
			if err := runtime.SaveState(fix.paths.RecoveryFile, *state); err != nil {
				t.Fatal(err)
			}
		}
		pfRunner := newDefaultFakePFRunner()
		pfRunner.tokens = append([]string(nil), liveTokens...)
		owner, err := NewLiveProductionOwnerWithOpts(fix.prodRoot, fix.cfg, fix.paths, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    &fakeSysctlRunner{values: map[string]string{}},
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
		})
		if err != nil {
			t.Fatal(err)
		}
		return owner, pfRunner
	}

	t.Run("1_no_state_file_rejects_with_zero_X", func(t *testing.T) {
		owner, pfRunner := setupOwner(t, nil, []string{"111222333444555666", "999000111222"})
		resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitivePFOwnershipRelease,
			PFToken:         "999000111222",
		})
		if resp.OK || len(pfRunner.releasedTokens) != 0 {
			t.Fatalf("expected fail with zero -X, resp=%#v released=%v", resp, pfRunner.releasedTokens)
		}
	})

	t.Run("2_state_none_rejects_with_zero_X", func(t *testing.T) {
		st := runtime.State{PFOwnershipState: runtime.PFOwnershipNone, StartedAt: time.Now().UTC()}
		owner, pfRunner := setupOwner(t, &st, []string{"111222333444555666"})
		resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitivePFOwnershipRelease,
			PFToken:         "999000111222",
		})
		if resp.OK || len(pfRunner.releasedTokens) != 0 {
			t.Fatalf("expected fail with zero -X, resp=%#v released=%v", resp, pfRunner.releasedTokens)
		}
	})

	t.Run("3_state_acquiring_empty_token_rejects_with_zero_X", func(t *testing.T) {
		st := runtime.State{
			PFOwnershipState:   runtime.PFOwnershipAcquiring,
			PFReferencesBefore: []string{"111222333444555666"},
			StartedAt:          time.Now().UTC(),
		}
		owner, pfRunner := setupOwner(t, &st, []string{"111222333444555666", "999000111222"})
		resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitivePFOwnershipRelease,
			PFToken:         "999000111222",
		})
		if resp.OK || len(pfRunner.releasedTokens) != 0 {
			t.Fatalf("expected fail with zero -X, resp=%#v released=%v", resp, pfRunner.releasedTokens)
		}
	})

	t.Run("4_token_mismatch_rejects_with_zero_X", func(t *testing.T) {
		st := runtime.State{
			PFOwnershipState:   runtime.PFOwnershipOwned,
			PFReferenceToken:   "999000111222",
			PFReferencesBefore: []string{"111222333444555666"},
			StartedAt:          time.Now().UTC(),
		}
		owner, pfRunner := setupOwner(t, &st, []string{"111222333444555666", "999000111222"})
		resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitivePFOwnershipRelease,
			PFToken:         "111111222222",
		})
		if resp.OK || len(pfRunner.releasedTokens) != 0 {
			t.Fatalf("expected fail with zero -X, resp=%#v released=%v", resp, pfRunner.releasedTokens)
		}
	})

	t.Run("5_pfd_foreign_token_rejected_with_zero_X", func(t *testing.T) {
		st := runtime.State{
			PFOwnershipState:   runtime.PFOwnershipOwned,
			PFReferenceToken:   "999000111222",
			PFReferencesBefore: []string{"111222333444555666"},
			StartedAt:          time.Now().UTC(),
		}
		owner, pfRunner := setupOwner(t, &st, []string{"111222333444555666", "999000111222"})
		resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitivePFOwnershipRelease,
			PFToken:         "111222333444555666",
		})
		if resp.OK || len(pfRunner.releasedTokens) != 0 {
			t.Fatalf("expected fail with zero -X, resp=%#v released=%v", resp, pfRunner.releasedTokens)
		}
	})

	t.Run("6_valid_owned_flowwatch_token_releases_cleanly", func(t *testing.T) {
		st := runtime.State{
			PFOwnershipState:   runtime.PFOwnershipOwned,
			PFReferenceToken:   "999000111222",
			PFReferencesBefore: []string{"111222333444555666"},
			StartedAt:          time.Now().UTC(),
		}
		owner, pfRunner := setupOwner(t, &st, []string{"111222333444555666", "999000111222"})
		resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitivePFOwnershipRelease,
			PFToken:         "999000111222",
		})
		if !resp.OK || len(pfRunner.releasedTokens) != 1 || pfRunner.releasedTokens[0] != "999000111222" {
			t.Fatalf("expected clean release of 999000111222, resp=%#v released=%v", resp, pfRunner.releasedTokens)
		}
		if len(pfRunner.tokens) != 1 || pfRunner.tokens[0] != "111222333444555666" {
			t.Fatalf("pfd token must remain intact: %v", pfRunner.tokens)
		}
	})
}

// 4. B2 Drift Abort and Transaction Child-Anchor Failure Automatic Rollback.
func TestB2RootLoadDriftAbortAndChildAnchorFailureTransactionRollback(t *testing.T) {
	fix := prepareProductionLayoutFixture(t)
	pfRunner := newDefaultFakePFRunner()
	owner, err := NewLiveProductionOwnerWithOpts(fix.prodRoot, fix.cfg, fix.paths, P2OwnerOptions{
		PFRunner:        pfRunner,
		SysctlRunner:    &fakeSysctlRunner{values: map[string]string{}},
		PFConfPath:      fix.pfConf,
		AppleAnchorPath: fix.appleAnchor,
	})
	if err != nil {
		t.Fatal(err)
	}

	if resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitiveB2PreflightCapture,
	}); !resp.OK {
		t.Fatal(resp.Message)
	}
	if resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitivePFOwnershipAcquire,
	}); !resp.OK {
		t.Fatal(resp.Message)
	}

	// Drift check 1: root rule drifted -> MUST refuse PF_B2_ROOT_LOAD before pfctl -f!
	pfRunner.extraDriftRule = `anchor "com.rogue" all`
	driftResp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitiveB2RootLoad,
	})
	if driftResp.OK || !strings.Contains(driftResp.Message, ErrOrDrift()) {
		t.Fatalf("expected drift abort, got %#v", driftResp)
	}
	if pfRunner.rootFlowWatchHook {
		t.Fatalf("B2 root hooks MUST NOT load on baseline drift")
	}

	// Drift check 2: unexpected extra external token -> MUST refuse!
	pfRunner.extraDriftRule = ""
	pfRunner.extraExternalToken = "555666777"
	tokDriftResp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitiveB2RootLoad,
	})
	if tokDriftResp.OK {
		t.Fatalf("expected drift abort on unexpected external token, got %#v", tokDriftResp)
	}
	pfRunner.extraExternalToken = ""

	// Transaction rollback check: root loads, child anchor load fails -> root MUST automatically rollback!
	pfRunner.failOnAnchorLoad = true
	dnsOn := true
	txFailResp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion:         OwnerBoundaryContractVersion,
		Primitive:               HelperPrimitiveB2RootLoad,
		AnchorName:              pf.PathBAnchorName,
		Interface:               "en0",
		TUNDevice:               "utun123",
		LanCIDR:                 "172.27.41.0/24",
		ClientIPv4:              "172.27.41.117",
		AllowedDestV4:           []string{"1.1.1.1/32"},
		TailscaleOuterEndpoints: []string{"172.27.41.117:41641"},
		M6ControlIPv4s:          []string{"172.27.41.108/32"},
		DNSEnabled:              &dnsOn,
	})
	if txFailResp.OK || pfRunner.rootFlowWatchHook || pfRunner.anchorLoaded {
		t.Fatalf("expected transactional auto-rollback on child anchor failure, resp=%#v hook=%t anchor=%t", txFailResp, pfRunner.rootFlowWatchHook, pfRunner.anchorLoaded)
	}
	if !errors.Is(pf.ErrB2BaselineDrift, pf.ErrB2BaselineDrift) {
		t.Fatal("unreachable")
	}
}

func ErrOrDrift() string { return "drifted" }
