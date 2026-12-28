package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"open-mihomo-gateway/internal/config"
)

type Paths struct {
	ProductionRoot      string
	Dir                 string
	LogDir              string
	StateFile           string
	RecoveryFile        string
	SysctlSnapshotFile  string
	PFB2PreflightFile   string
	DNSMasqConf         string
	DNSMasqPIDFile      string
	DNSMasqLog          string
	MihomoConfig        string
	MihomoLog           string
	PFAnchor            string
	PFB2RootCandidate   string
	PFB2RootRollback    string
	LeaseFile           string
	DevicePolicyApplied string
	LockFile            string
}

// ResolveProductionRoot enforces the canonical <production-root>/runtime layout
// so production startup and tests share the identical directory contract.
func ResolveProductionRoot(runtimeDir string) (productionRoot string, cleanRuntimeDir string, err error) {
	cleaned := filepath.Clean(strings.TrimSpace(runtimeDir))
	if cleaned == "" || cleaned == "." {
		return "", "", fmt.Errorf("runtime.dir is empty")
	}
	absRuntime, err := filepath.Abs(cleaned)
	if err != nil {
		return "", "", fmt.Errorf("resolve runtime.dir %q: %w", runtimeDir, err)
	}
	if filepath.Base(absRuntime) != "runtime" {
		return "", "", fmt.Errorf("runtime.dir %q must be <production-root>/runtime", absRuntime)
	}
	prodRoot := filepath.Dir(absRuntime)
	if prodRoot == "" || prodRoot == absRuntime {
		return "", "", fmt.Errorf("invalid production-root derived from %q", absRuntime)
	}
	return prodRoot, absRuntime, nil
}

// ValidateProductionRootMatchesPaths verifies that productionRoot and
// paths.Dir obey the canonical paths.Dir == <productionRoot>/runtime contract.
func ValidateProductionRootMatchesPaths(productionRoot string, paths Paths) error {
	cleanProd := filepath.Clean(strings.TrimSpace(productionRoot))
	if cleanProd == "" || cleanProd == "." {
		return fmt.Errorf("production-root is required")
	}
	absProd, err := filepath.Abs(cleanProd)
	if err != nil {
		return fmt.Errorf("resolve production-root %q: %w", productionRoot, err)
	}
	expectedRuntime := filepath.Join(absProd, "runtime")
	absRuntime, err := filepath.Abs(filepath.Clean(paths.Dir))
	if err != nil {
		return fmt.Errorf("resolve runtime-dir %q: %w", paths.Dir, err)
	}
	if absRuntime != expectedRuntime {
		return fmt.Errorf("runtime-dir %q does not match canonical <production-root>/runtime (%q)", absRuntime, expectedRuntime)
	}
	return nil
}

func NewPaths(cfg config.Config) Paths {
	dir := cfg.Runtime.Dir
	prodRoot := ""
	if p, r, err := ResolveProductionRoot(dir); err == nil {
		prodRoot = p
		dir = r
	}
	return Paths{
		ProductionRoot:      prodRoot,
		Dir:                 dir,
		LogDir:              filepath.Join(dir, "logs"),
		StateFile:           filepath.Join(dir, "state.json"),
		RecoveryFile:        filepath.Join(dir, "runtime-recovery.json"),
		SysctlSnapshotFile:  filepath.Join(dir, "sysctl-snapshot.json"),
		PFB2PreflightFile:   filepath.Join(dir, "pf-b2-preflight.json"),
		DNSMasqConf:         filepath.Join(dir, "dnsmasq.conf"),
		DNSMasqPIDFile:      filepath.Join(dir, "dnsmasq.pid"),
		DNSMasqLog:          filepath.Join(dir, "logs", "dnsmasq.log"),
		MihomoConfig:        cfg.Mihomo.Config,
		MihomoLog:           filepath.Join(dir, "logs", "mihomo.log"),
		PFAnchor:            filepath.Join(dir, "pf.anchor"),
		PFB2RootCandidate:   filepath.Join(dir, "pf-b2-candidate-root.conf"),
		PFB2RootRollback:    filepath.Join(dir, "pf-b2-rollback-root.conf"),
		LeaseFile:           filepath.Join(dir, "dnsmasq.leases"),
		DevicePolicyApplied: filepath.Join(dir, "device-policy.applied.json"),
		LockFile:            filepath.Join(dir, "gateway.lock"),
	}
}

func Ensure(paths Paths) error {
	if err := os.MkdirAll(paths.Dir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(paths.LogDir, 0o755); err != nil {
		return err
	}
	return os.MkdirAll(filepath.Dir(paths.MihomoConfig), 0o755)
}
