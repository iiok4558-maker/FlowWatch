package pf

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/runtime"
)

// CommandResult preserves the separate streams and exit status needed for
// PF token ownership. Tests inject a Runner and never invoke the host pfctl.
type CommandResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

type Runner interface {
	Run(name string, args ...string) CommandResult
}

type RunnerFunc func(name string, args ...string) CommandResult

func (f RunnerFunc) Run(name string, args ...string) CommandResult { return f(name, args...) }

type Manager struct {
	cfg    config.Config
	paths  runtime.Paths
	runner Runner
}

// ReferenceEntry records one active kernel PF enable reference row with
// owning PID and process name metadata from `pfctl -s References`.
type ReferenceEntry struct {
	PID         string `json:"pid,omitempty"`
	ProcessName string `json:"process_name,omitempty"`
	Token       string `json:"token"`
	Timestamp   string `json:"timestamp,omitempty"`
}

type ReferenceSnapshot struct {
	PFEnabled bool
	Tokens    []string
	Entries   []ReferenceEntry
}

const (
	PFOwnershipNone      = "none"
	PFOwnershipAcquiring = "acquiring"
	PFOwnershipOwned     = "owned"
	PFOwnershipReleasing = "releasing"
)

var (
	tokenLinePattern = regexp.MustCompile(`^\s*Token\s*:\s*(\S+)\s*$`)
	tableRowPattern  = regexp.MustCompile(`^([0-9]+)[[:space:]]+(.+?)[[:space:]]+(0[xX][0-9A-Fa-f]+|[0-9]+)[[:space:]]+([0-9]+)[[:space:]]+(day|days)[[:space:]]+([0-9]{2}):([0-9]{2}):([0-9]{2})[[:space:]]*$`)
)

func New(cfg config.Config, paths runtime.Paths) Manager {
	return Manager{cfg: cfg, paths: paths, runner: systemRunner{}}
}

func NewWithRunner(cfg config.Config, paths runtime.Paths, runner Runner) Manager {
	if runner == nil {
		runner = systemRunner{}
	}
	return Manager{cfg: cfg, paths: paths, runner: runner}
}

func (m Manager) Check() error {
	if _, err := exec.LookPath("pfctl"); err != nil {
		return fmt.Errorf("pfctl not found in PATH")
	}
	return nil
}

func (m Manager) WriteAnchor() error {
	rendered, err := RenderAnchor(m.cfg)
	if err != nil {
		return err
	}
	return os.WriteFile(m.paths.PFAnchor, []byte(rendered), 0o640)
}

func (m Manager) WritePathBAnchor(spec PathBSpec) error {
	if err := ValidatePathBAnchorName(m.cfg.PF.AnchorName); err != nil {
		return err
	}
	rendered, err := RenderPathBAnchor(spec)
	if err != nil {
		return err
	}
	return os.WriteFile(m.paths.PFAnchor, []byte(rendered), 0o640)
}

func (m Manager) LoadPathBAnchor(anchorName string) error {
	if err := ValidatePathBAnchorName(anchorName); err != nil {
		return err
	}
	result := m.runner.Run("pfctl", "-a", PathBAnchorName, "-f", m.paths.PFAnchor)
	if result.ExitCode != 0 {
		return commandError("pf load pathb anchor", result)
	}
	return nil
}

func (m Manager) SyncPathBTable(anchorName, tableName string, entries []string) error {
	if anchorName == "" {
		anchorName = PathBAnchorName
	}
	cleanAnchor, err := exactAnchor(anchorName)
	if err != nil {
		return err
	}
	if err := ValidatePathBTableName(tableName); err != nil {
		return err
	}
	validated, err := ValidatePathBTableEntries(entries)
	if err != nil {
		return err
	}
	args := []string{"-a", cleanAnchor, "-t", strings.TrimSpace(tableName), "-T"}
	if len(validated) == 0 {
		args = append(args, "flush")
	} else {
		args = append(args, "replace")
		args = append(args, validated...)
	}
	result := m.runner.Run("pfctl", args...)
	if result.ExitCode != 0 {
		return commandError("pf sync pathb table", result)
	}
	return nil
}

func (m Manager) AnchorDigest() (string, error) {
	data, err := os.ReadFile(m.paths.PFAnchor)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

func (m Manager) Enabled() (bool, error) {
	result := m.runner.Run("pfctl", "-s", "info")
	if result.ExitCode != 0 {
		return false, commandError("pfctl status", result)
	}
	return ParsePFEnabled(result.Stdout + "\n" + result.Stderr)
}

func (m Manager) References() (ReferenceSnapshot, error) {
	enabled, err := m.Enabled()
	if err != nil {
		return ReferenceSnapshot{}, err
	}
	result := m.runner.Run("pfctl", "-s", "References")
	combined := result.Stdout + "\n" + result.Stderr
	if result.ExitCode != 0 && !containsPFDisabledMarker(combined) {
		return ReferenceSnapshot{}, commandError("pfctl references", result)
	}
	tokens, entries, parseErr := ParseReferenceEntriesOutput(combined)
	if parseErr != nil {
		return ReferenceSnapshot{}, parseErr
	}
	return ReferenceSnapshot{PFEnabled: enabled, Tokens: tokens, Entries: entries}, nil
}

func (m Manager) AcquireReference(before ReferenceSnapshot) (string, error) {
	return m.AcquireReferenceWithProof(before, nil)
}

// AcquireReferenceWithProof runs `pfctl -E`, correlates the output token with
// `pfctl -s References` row metadata, and invokes onProof (e.g., to persist
// PFTokenProof durably) BEFORE returning the acquired token to the caller.
func (m Manager) AcquireReferenceWithProof(before ReferenceSnapshot, onProof func(ReferenceEntry) error) (string, error) {
	beforeTokens := tokenSet(before.Tokens)
	result := m.runner.Run("pfctl", "-E")
	if result.ExitCode != 0 {
		return "", commandError("pfctl enable reference", result)
	}
	outputToken, err := ParseEnableTokenOutput(result.Stdout + "\n" + result.Stderr)
	if err != nil {
		return "", err
	}
	after, err := m.References()
	if err != nil {
		return "", err
	}
	newTokens := difference(after.Tokens, beforeTokens)
	var chosen string
	if outputToken != "" {
		if _, existed := beforeTokens[outputToken]; existed {
			return "", fmt.Errorf("pf enable reference already existed before acquisition")
		}
		if !containsToken(after.Tokens, outputToken) {
			return "", fmt.Errorf("pf enable reference output was not present after acquisition")
		}
		if len(newTokens) != 1 || newTokens[0] != outputToken {
			return "", fmt.Errorf("pf enable reference ownership difference was not unique")
		}
		chosen = outputToken
	} else {
		if len(newTokens) != 1 {
			return "", fmt.Errorf("PF_REFERENCE_OWNERSHIP_AMBIGUOUS")
		}
		chosen = newTokens[0]
	}

	if onProof != nil {
		proofEntry := ReferenceEntry{Token: chosen}
		for _, e := range after.Entries {
			if e.Token == chosen {
				proofEntry = e
				break
			}
		}
		if err := onProof(proofEntry); err != nil {
			_ = m.ReleaseReference(chosen)
			return "", err
		}
	}
	return chosen, nil
}

func (m Manager) ReleaseReference(token string) error {
	normalized, err := NormalizeToken(token)
	if err != nil {
		return err
	}
	result := m.runner.Run("pfctl", "-X", normalized)
	if result.ExitCode != 0 {
		return commandError("pf release reference", result)
	}
	return nil
}

func (m Manager) ReferencePresent(token string) (bool, error) {
	normalized, err := NormalizeToken(token)
	if err != nil {
		return false, err
	}
	snapshot, err := m.References()
	if err != nil {
		return false, err
	}
	return containsToken(snapshot.Tokens, normalized), nil
}

func (m Manager) LoadAnchor() error {
	anchorName, err := exactAnchor(m.cfg.PF.AnchorName)
	if err != nil {
		return err
	}
	result := m.runner.Run("pfctl", "-a", anchorName, "-f", m.paths.PFAnchor)
	if result.ExitCode != 0 {
		return commandError("pf load project anchor", result)
	}
	return nil
}

func (m Manager) UnloadAnchor(anchorName string) error {
	anchorName, err := exactAnchor(anchorName)
	if err != nil {
		return err
	}
	result := m.runner.Run("pfctl", "-a", anchorName, "-F", "all")
	if result.ExitCode != 0 {
		return commandError("pf unload project anchor", result)
	}
	return nil
}

func (m Manager) Loaded(anchorName string) (bool, error) {
	anchorName, err := exactAnchor(anchorName)
	if err != nil {
		return false, err
	}
	for _, kind := range []string{"rules", "nat", "Tables"} {
		result := m.runner.Run("pfctl", "-a", anchorName, "-s", kind)
		if result.ExitCode != 0 {
			return false, commandError("pf project anchor query", result)
		}
		if strings.TrimSpace(result.Stdout) != "" {
			return true, nil
		}
	}
	parent, child, nested := splitAnchor(anchorName)
	if anchorName == PathBAnchorName && !nested {
		// Under Option C B2 root mounting, root `pfctl -s Anchors` keeps the
		// placeholder hook `com.flowwatch.owner` registered across child
		// anchor disables. Verify no sub-anchors linger beneath it.
		result := m.runner.Run("pfctl", "-a", anchorName, "-s", "Anchors")
		if result.ExitCode != 0 {
			return false, commandError("pf project anchor sub-anchor query", result)
		}
		return strings.TrimSpace(result.Stdout) != "", nil
	}
	args := []string{"-s", "Anchors"}
	if nested {
		args = []string{"-a", parent, "-s", "Anchors"}
	}
	result := m.runner.Run("pfctl", args...)
	if result.ExitCode != 0 {
		return false, commandError("pf project anchor visibility query", result)
	}
	return anchorOutputContains(result.Stdout, child), nil
}

func NormalizeToken(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("PF token is empty")
	}
	base := 10
	digits := value
	if strings.HasPrefix(value, "0x") || strings.HasPrefix(value, "0X") {
		base = 16
		digits = value[2:]
		if len(digits) == 0 || len(digits) > 16 {
			return "", fmt.Errorf("PF token exceeds uint64 range")
		}
		for _, r := range digits {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
				return "", fmt.Errorf("PF token is not hexadecimal")
			}
		}
	} else {
		for _, r := range digits {
			if r < '0' || r > '9' {
				return "", fmt.Errorf("PF token is not decimal")
			}
		}
	}
	parsed, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return "", fmt.Errorf("PF token is outside uint64 range")
	}
	return strconv.FormatUint(parsed, 10), nil
}

func ParseEnableTokenOutput(output string) (string, error) {
	var found string
	for _, line := range strings.Split(output, "\n") {
		matches := tokenLinePattern.FindStringSubmatch(line)
		if len(matches) == 0 {
			continue
		}
		normalized, err := NormalizeToken(matches[1])
		if err != nil {
			return "", err
		}
		if found != "" && found != normalized {
			return "", fmt.Errorf("pf enable token is ambiguous")
		}
		found = normalized
	}
	return found, nil
}

func ParseReferenceOutput(output string) ([]string, error) {
	tokens, _, err := ParseReferenceEntriesOutput(output)
	return tokens, err
}

func ParseReferenceEntriesOutput(output string) ([]string, []ReferenceEntry, error) {
	var tokens []string
	var entries []ReferenceEntry
	seenEntry := make(map[string]struct{})
	inTable := false
	headerSeen := false
	legacyFound := false
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || isPFWarning(line) {
			continue
		}
		if line == "TOKENS:" {
			inTable = true
			continue
		}
		fields := strings.Fields(line)
		if inTable && len(fields) >= 4 && fields[0] == "PID" && containsField(fields, "TOKEN") && containsField(fields, "TIMESTAMP") {
			headerSeen = true
			continue
		}
		if matches := tokenLinePattern.FindStringSubmatch(line); len(matches) > 0 {
			legacyFound = true
			normalized, err := NormalizeToken(matches[1])
			if err != nil {
				return nil, nil, err
			}
			tokens = append(tokens, normalized)
			if _, ok := seenEntry[normalized]; !ok {
				seenEntry[normalized] = struct{}{}
				entries = append(entries, ReferenceEntry{Token: normalized})
			}
			continue
		}
		if inTable {
			if !headerSeen {
				return nil, nil, fmt.Errorf("PF References table header is missing")
			}
			matches := tableRowPattern.FindStringSubmatch(line)
			if len(matches) == 0 {
				return nil, nil, fmt.Errorf("PF References table row is malformed")
			}
			if _, err := strconv.ParseUint(matches[1], 10, 64); err != nil {
				return nil, nil, fmt.Errorf("PF References PID is invalid")
			}
			for _, value := range matches[6:] {
				parsed, err := strconv.Atoi(value)
				if err != nil || parsed < 0 || (value == matches[6] && parsed > 23) || (value == matches[7] && parsed > 59) || (value == matches[8] && parsed > 59) {
					return nil, nil, fmt.Errorf("PF References timestamp is invalid")
				}
			}
			normalized, err := NormalizeToken(matches[3])
			if err != nil {
				return nil, nil, err
			}
			tokens = append(tokens, normalized)
			if _, ok := seenEntry[normalized]; !ok {
				seenEntry[normalized] = struct{}{}
				entries = append(entries, ReferenceEntry{
					PID:         strings.TrimSpace(matches[1]),
					ProcessName: strings.TrimSpace(matches[2]),
					Token:       normalized,
					Timestamp:   fmt.Sprintf("%s %s %s:%s:%s", matches[4], matches[5], matches[6], matches[7], matches[8]),
				})
			}
			continue
		}
		if legacyFound {
			return nil, nil, fmt.Errorf("PF References output contains an unknown nonempty record")
		}
		if strings.Contains(line, "References") || strings.Contains(line, "TOKENS") {
			return nil, nil, fmt.Errorf("PF References output is unrecognized")
		}
	}
	return uniqueTokens(tokens), entries, nil
}

func containsField(fields []string, target string) bool {
	for _, field := range fields {
		if field == target {
			return true
		}
	}
	return false
}

// parseEnabled is retained for the existing PF template tests while all
// runtime callers use the error-returning parser above.
func parseEnabled(info string) bool {
	enabled, err := ParsePFEnabled(info)
	return err == nil && enabled
}

func ParsePFEnabled(info string) (bool, error) {
	for _, line := range strings.Split(info, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "Status:" {
			switch {
			case fields[1] == "Enabled" || strings.HasPrefix(fields[1], "Enabled"):
				return true, nil
			case fields[1] == "Disabled" || strings.HasPrefix(fields[1], "Disabled"):
				return false, nil
			}
		}
	}
	return false, fmt.Errorf("PF status is unknown")
}

func containsPFDisabledMarker(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "pf not enabled") || strings.Contains(lower, "pf disabled")
}

func isPFWarning(line string) bool {
	lower := strings.ToLower(strings.TrimSpace(line))
	return strings.HasPrefix(lower, "no altq support") || strings.HasPrefix(lower, "altq related functions disabled") || strings.HasPrefix(lower, "pfctl: pf not enabled") || lower == "pf disabled"
}

func exactAnchor(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || strings.ContainsAny(name, " \t\r\n") || strings.Contains(name, "..") || strings.ContainsAny(name, "*;|&") {
		return "", fmt.Errorf("PF anchor name is unsafe")
	}
	return name, nil
}

func commandError(operation string, result CommandResult) error {
	return fmt.Errorf("%s failed with exit code %d", operation, result.ExitCode)
}

func tokenSet(tokens []string) map[string]struct{} {
	set := make(map[string]struct{}, len(tokens))
	for _, token := range tokens {
		if normalized, err := NormalizeToken(token); err == nil {
			set[normalized] = struct{}{}
		}
	}
	return set
}

func difference(after []string, before map[string]struct{}) []string {
	var result []string
	for _, token := range uniqueTokens(after) {
		if _, exists := before[token]; !exists {
			result = append(result, token)
		}
	}
	return result
}

func containsToken(tokens []string, target string) bool {
	for _, token := range tokens {
		if token == target {
			return true
		}
	}
	return false
}

func uniqueTokens(tokens []string) []string {
	seen := make(map[string]struct{}, len(tokens))
	result := make([]string, 0, len(tokens))
	for _, token := range tokens {
		if _, exists := seen[token]; !exists {
			seen[token] = struct{}{}
			result = append(result, token)
		}
	}
	return result
}

func splitAnchor(anchorName string) (parent string, child string, nested bool) {
	anchorName = strings.Trim(anchorName, "/")
	if anchorName == "" {
		return "", "", false
	}
	idx := strings.LastIndex(anchorName, "/")
	if idx < 0 {
		return "", anchorName, false
	}
	return anchorName[:idx], anchorName[idx+1:], true
}

func anchorOutputContains(output string, anchorName string) bool {
	for _, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) == anchorName {
			return true
		}
	}
	return false
}

type systemRunner struct{}

func (systemRunner) Run(name string, args ...string) CommandResult {
	cmd := exec.Command(name, args...)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		exitCode = 1
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		}
	}
	return CommandResult{Stdout: stdout.String(), Stderr: stderr.String(), ExitCode: exitCode}
}
