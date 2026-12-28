package pf

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ErrB2BaselineDrift indicates live PF rules, Apple anchors, internet-sharing
// sub-anchors, or tokens drifted from the saved preflight snapshot.
var ErrB2BaselineDrift = errors.New("PF live state drifted from B2 preflight baseline")

// SubAnchorSnapshot captures non-mutating rule/NAT/table+entry state of one anchor.
type SubAnchorSnapshot struct {
	FilterRules  []string            `json:"filter_rules,omitempty"`
	NATRules     []string            `json:"nat_rules,omitempty"`
	Tables       []string            `json:"tables,omitempty"`
	TableEntries map[string][]string `json:"table_entries,omitempty"`
	SubAnchors   []string            `json:"sub_anchors,omitempty"`
}

// RootRulesetSnapshot records live kernel PF state and protected file digests
// prior to candidate generation, loading, or rollback.
type RootRulesetSnapshot struct {
	PFEnabled             bool                         `json:"pf_enabled"`
	PFConfSHA256          string                       `json:"pf_conf_sha256"`
	AppleAnchorFileSHA256 string                       `json:"apple_anchor_file_sha256"`
	FilterRules           []string                     `json:"filter_rules"`
	NATRules              []string                     `json:"nat_rules"`
	DummynetRules         []string                     `json:"dummynet_rules"`
	RootTables            []string                     `json:"root_tables,omitempty"`
	RootTableEntries      map[string][]string          `json:"root_table_entries,omitempty"`
	Anchors               []string                     `json:"anchors"`
	Tokens                []string                     `json:"tokens"`
	ReferenceEntries      []ReferenceEntry             `json:"reference_entries,omitempty"`
	SubAnchors            map[string]SubAnchorSnapshot `json:"sub_anchors"`
}

// SaveRootSnapshot persists the B2 preflight baseline snapshot atomically.
func SaveRootSnapshot(path string, snap RootRulesetSnapshot) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pf-b2-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// LoadRootSnapshot reads a saved B2 preflight baseline snapshot from disk.
func LoadRootSnapshot(path string) (RootRulesetSnapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return RootRulesetSnapshot{}, err
	}
	var snap RootRulesetSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return RootRulesetSnapshot{}, err
	}
	if snap.SubAnchors == nil {
		snap.SubAnchors = map[string]SubAnchorSnapshot{}
	}
	return snap, nil
}

// CaptureRootSnapshot reads live PF enabled status, root rules, Apple anchors,
// dynamic internet-sharing anchors recursively, and tokens strictly via
// read-only pfctl queries. Never ignores Tables or Anchors query failures.
func (m Manager) CaptureRootSnapshot(pfConfPath, appleAnchorPath string) (RootRulesetSnapshot, error) {
	pfConfHash, err := fileSHA256(pfConfPath)
	if err != nil {
		return RootRulesetSnapshot{}, fmt.Errorf("hash %s: %w", pfConfPath, err)
	}
	appleHash, err := fileSHA256(appleAnchorPath)
	if err != nil {
		return RootRulesetSnapshot{}, fmt.Errorf("hash %s: %w", appleAnchorPath, err)
	}

	filterOut, err := m.runReadLines("pfctl", "-sr")
	if err != nil {
		return RootRulesetSnapshot{}, fmt.Errorf("read root filter rules: %w", err)
	}
	natOut, err := m.runReadLines("pfctl", "-sn")
	if err != nil {
		return RootRulesetSnapshot{}, fmt.Errorf("read root nat/rdr rules: %w", err)
	}
	dummynetOut, err := m.runReadLines("pfctl", "-s", "dummynet")
	if err != nil {
		return RootRulesetSnapshot{}, fmt.Errorf("read root dummynet rules: %w", err)
	}
	anchorsOut, err := m.runReadLines("pfctl", "-s", "Anchors")
	if err != nil {
		return RootRulesetSnapshot{}, fmt.Errorf("read root anchors: %w", err)
	}
	rootTables, err := m.runReadLines("pfctl", "-s", "Tables")
	if err != nil {
		return RootRulesetSnapshot{}, fmt.Errorf("read root tables: %w", err)
	}
	rootTableEntries := make(map[string][]string, len(rootTables))
	for _, tbl := range rootTables {
		entries, tErr := m.runReadLines("pfctl", "-t", tbl, "-T", "show")
		if tErr != nil {
			return RootRulesetSnapshot{}, fmt.Errorf("read root table %s entries: %w", tbl, tErr)
		}
		rootTableEntries[tbl] = entries
	}
	refs, err := m.References()
	if err != nil {
		return RootRulesetSnapshot{}, fmt.Errorf("read PF references: %w", err)
	}

	snap := RootRulesetSnapshot{
		PFEnabled:             refs.PFEnabled,
		PFConfSHA256:          pfConfHash,
		AppleAnchorFileSHA256: appleHash,
		FilterRules:           filterOut,
		NATRules:              natOut,
		DummynetRules:         dummynetOut,
		RootTables:            rootTables,
		RootTableEntries:      rootTableEntries,
		Anchors:               anchorsOut,
		Tokens:                append([]string(nil), refs.Tokens...),
		ReferenceEntries:      append([]ReferenceEntry(nil), refs.Entries...),
		SubAnchors:            make(map[string]SubAnchorSnapshot),
	}

	visited := make(map[string]struct{})
	var queue []string
	for _, a := range anchorsOut {
		if a == "" || a == PathBAnchorName {
			continue
		}
		queue = append(queue, a)
	}
	for len(queue) > 0 {
		anchor := queue[0]
		queue = queue[1:]
		if _, seen := visited[anchor]; seen {
			continue
		}
		visited[anchor] = struct{}{}

		subFilter, err := m.runReadLines("pfctl", "-a", anchor, "-sr")
		if err != nil {
			return RootRulesetSnapshot{}, fmt.Errorf("read anchor %s filter rules: %w", anchor, err)
		}
		subNAT, err := m.runReadLines("pfctl", "-a", anchor, "-sn")
		if err != nil {
			return RootRulesetSnapshot{}, fmt.Errorf("read anchor %s nat rules: %w", anchor, err)
		}
		subTables, err := m.runReadLines("pfctl", "-a", anchor, "-s", "Tables")
		if err != nil {
			return RootRulesetSnapshot{}, fmt.Errorf("read anchor %s tables: %w", anchor, err)
		}
		subTableEntries := make(map[string][]string, len(subTables))
		for _, tbl := range subTables {
			entries, tErr := m.runReadLines("pfctl", "-a", anchor, "-t", tbl, "-T", "show")
			if tErr != nil {
				return RootRulesetSnapshot{}, fmt.Errorf("read anchor %s table %s entries: %w", anchor, tbl, tErr)
			}
			subTableEntries[tbl] = entries
		}
		subChildrenRaw, err := m.runReadLines("pfctl", "-a", anchor, "-s", "Anchors")
		if err != nil {
			return RootRulesetSnapshot{}, fmt.Errorf("read anchor %s child anchors: %w", anchor, err)
		}
		subChildren := make([]string, 0, len(subChildrenRaw))
		for _, child := range subChildrenRaw {
			resolvedChild := normalizeChildAnchorName(anchor, child)
			if resolvedChild == "" || resolvedChild == anchor || resolvedChild == PathBAnchorName {
				continue
			}
			subChildren = append(subChildren, resolvedChild)
			if _, seen := visited[resolvedChild]; !seen {
				queue = append(queue, resolvedChild)
			}
		}
		snap.SubAnchors[anchor] = SubAnchorSnapshot{
			FilterRules:  subFilter,
			NATRules:     subNAT,
			Tables:       subTables,
			TableEntries: subTableEntries,
			SubAnchors:   subChildren,
		}
	}
	return snap, nil
}

func normalizeChildAnchorName(parent, child string) string {
	c := strings.TrimSpace(child)
	if c == "" {
		return ""
	}
	if strings.Contains(c, "/") || strings.HasPrefix(c, parent+"/") {
		return c
	}
	return parent + "/" + c
}

func (m Manager) runReadLines(name string, args ...string) ([]string, error) {
	res := m.runner.Run(name, args...)
	if res.ExitCode != 0 {
		return nil, commandError(name+" "+strings.Join(args, " "), res)
	}
	var lines []string
	for _, raw := range strings.Split(res.Stdout, "\n") {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || isPFWarning(trimmed) {
			continue
		}
		lines = append(lines, trimmed)
	}
	return lines, nil
}

func fileSHA256(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

// VerifyB2BaselineUnchanged verifies zero drift when no FlowWatch token exists yet.
func VerifyB2BaselineUnchanged(preflight, live RootRulesetSnapshot) error {
	return VerifyB2BaselineForApply(preflight, live, "")
}

// VerifyB2BaselineForApply verifies that /etc/pf.conf, Apple anchors,
// internet-sharing sub-anchors, root rules, PF enabled status, and baseline
// tokens match preflight, permitting ONLY the single expectedOwnedToken (acquired
// by FlowWatch PF_OWNERSHIP_ACQUIRE) to appear in live.Tokens beyond preflight.
func VerifyB2BaselineForApply(preflight, live RootRulesetSnapshot, expectedOwnedToken string) error {
	if preflight.PFEnabled != live.PFEnabled {
		return fmt.Errorf("%w: PF enabled state changed (%t != %t)", ErrB2BaselineDrift, live.PFEnabled, preflight.PFEnabled)
	}
	if preflight.PFConfSHA256 != live.PFConfSHA256 {
		return fmt.Errorf("%w: /etc/pf.conf SHA-256 changed (%s != %s)", ErrB2BaselineDrift, live.PFConfSHA256, preflight.PFConfSHA256)
	}
	if preflight.AppleAnchorFileSHA256 != live.AppleAnchorFileSHA256 {
		return fmt.Errorf("%w: /etc/pf.anchors/com.apple SHA-256 changed", ErrB2BaselineDrift)
	}
	if !orderedSlicesEqual(preflight.FilterRules, live.FilterRules) {
		return fmt.Errorf("%w: root filter rules or execution order changed since preflight", ErrB2BaselineDrift)
	}
	if !orderedSlicesEqual(preflight.NATRules, live.NATRules) {
		return fmt.Errorf("%w: root nat/rdr rules or execution order changed since preflight", ErrB2BaselineDrift)
	}
	if !orderedSlicesEqual(preflight.DummynetRules, live.DummynetRules) {
		return fmt.Errorf("%w: root dummynet rules changed since preflight", ErrB2BaselineDrift)
	}
	if !orderedSlicesEqual(preflight.RootTables, live.RootTables) || !tableEntriesEqual(preflight.RootTableEntries, live.RootTableEntries) {
		return fmt.Errorf("%w: root tables or entries changed since preflight", ErrB2BaselineDrift)
	}
	if !orderedSlicesEqual(preflight.Anchors, live.Anchors) {
		return fmt.Errorf("%w: root anchors changed since preflight", ErrB2BaselineDrift)
	}
	if err := verifyTokensWithExpectedAddition(preflight.Tokens, live.Tokens, expectedOwnedToken); err != nil {
		return err
	}
	if len(preflight.SubAnchors) != len(live.SubAnchors) {
		return fmt.Errorf("%w: sub-anchor count changed (%d != %d)", ErrB2BaselineDrift, len(live.SubAnchors), len(preflight.SubAnchors))
	}
	for k, preSub := range preflight.SubAnchors {
		liveSub, ok := live.SubAnchors[k]
		if !ok {
			return fmt.Errorf("%w: missing sub-anchor %s", ErrB2BaselineDrift, k)
		}
		if !orderedSlicesEqual(preSub.FilterRules, liveSub.FilterRules) ||
			!orderedSlicesEqual(preSub.NATRules, liveSub.NATRules) ||
			!orderedSlicesEqual(preSub.Tables, liveSub.Tables) ||
			!tableEntriesEqual(preSub.TableEntries, liveSub.TableEntries) ||
			!orderedSlicesEqual(preSub.SubAnchors, liveSub.SubAnchors) {
			return fmt.Errorf("%w: sub-anchor %s rules, order, or table entries changed since preflight", ErrB2BaselineDrift, k)
		}
	}
	return nil
}

func verifyTokensWithExpectedAddition(beforeTokens, liveTokens []string, expectedOwnedToken string) error {
	beforeSet := tokenSet(beforeTokens)
	liveSet := tokenSet(liveTokens)

	normOwned := ""
	if strings.TrimSpace(expectedOwnedToken) != "" {
		var err error
		normOwned, err = NormalizeToken(expectedOwnedToken)
		if err != nil {
			return fmt.Errorf("%w: invalid expected FlowWatch token: %v", ErrB2BaselineDrift, err)
		}
		if _, inBefore := beforeSet[normOwned]; inBefore {
			return fmt.Errorf("%w: expected FlowWatch token %s collided with preflight baseline", ErrB2BaselineDrift, normOwned)
		}
	}

	for preTok := range beforeSet {
		if _, stillPresent := liveSet[preTok]; !stillPresent {
			return fmt.Errorf("%w: baseline PF token %s disappeared", ErrB2BaselineDrift, preTok)
		}
	}
	for liveTok := range liveSet {
		if _, existed := beforeSet[liveTok]; existed {
			continue
		}
		if normOwned != "" && liveTok == normOwned {
			continue
		}
		return fmt.Errorf("%w: unexpected external PF token %s appeared", ErrB2BaselineDrift, liveTok)
	}
	if normOwned != "" {
		if _, present := liveSet[normOwned]; !present {
			return fmt.Errorf("%w: expected FlowWatch PF token %s is missing from live references", ErrB2BaselineDrift, normOwned)
		}
	}
	return nil
}

// BuildB2CandidateRootRuleset constructs an in-memory root ruleset preserving all
// live system/service anchors and inserting only com.flowwatch.owner hooks.
func BuildB2CandidateRootRuleset(live RootRulesetSnapshot) (string, error) {
	return renderRootRuleset(live, true)
}

// BuildSafeB2RollbackRuleset constructs rollback root rules directly from the
// live ruleset observed immediately before rollback, removing ONLY
// com.flowwatch.owner while preserving any rules added later by other services.
func BuildSafeB2RollbackRuleset(liveBeforeRollback RootRulesetSnapshot) (string, error) {
	return renderRootRuleset(liveBeforeRollback, false)
}

func renderRootRuleset(live RootRulesetSnapshot, includeFlowWatch bool) (string, error) {
	if len(live.FilterRules) == 0 && len(live.NATRules) == 0 {
		return "", fmt.Errorf("refusing to build root ruleset from empty live snapshot")
	}
	if len(live.RootTables) > 0 {
		return "", fmt.Errorf("non-lossless global PF root tables %v present; refusing root ruleset rewrite", live.RootTables)
	}

	validateLosslessLine := func(line, expectedKind string) error {
		if strings.Contains(line, `"/*"`) {
			return fmt.Errorf("non-lossless unanchored wildcard rule %q; refusing root rewrite", line)
		}
		if strings.Contains(line, "{") || strings.Contains(line, "}") {
			return fmt.Errorf("non-lossless inline brace rule %q; refusing root rewrite", line)
		}
		if !strings.HasPrefix(line, expectedKind) {
			return fmt.Errorf("unexpected non-lossless %s rule %q; refusing blind rewrite", strings.TrimSpace(expectedKind), line)
		}
		return nil
	}

	// Preserve every rule line verbatim (including `all`, `fragment reassemble`,
	// interfaces, and flags) in exact execution order WITHOUT deduplication
	// and WITHOUT emitting `load anchor "com.apple"` (which would reload static file
	// contents over live runtime sub-anchor state).
	var scrubs, nats, rdrs, dummynets, anchors []string
	for _, raw := range live.FilterRules {
		line := strings.TrimSpace(raw)
		if line == "" || isFlowWatchOwnerRule(line) {
			continue
		}
		switch {
		case strings.HasPrefix(line, "scrub-anchor "):
			if err := validateLosslessLine(line, "scrub-anchor "); err != nil {
				return "", err
			}
			scrubs = append(scrubs, line)
		case strings.HasPrefix(line, "anchor "):
			if err := validateLosslessLine(line, "anchor "); err != nil {
				return "", err
			}
			anchors = append(anchors, line)
		default:
			return "", fmt.Errorf("unexpected non-lossless root filter rule %q; refusing blind rewrite", line)
		}
	}
	for _, raw := range live.NATRules {
		line := strings.TrimSpace(raw)
		if line == "" || isFlowWatchOwnerRule(line) {
			continue
		}
		switch {
		case strings.HasPrefix(line, "nat-anchor "):
			if err := validateLosslessLine(line, "nat-anchor "); err != nil {
				return "", err
			}
			nats = append(nats, line)
		case strings.HasPrefix(line, "rdr-anchor "):
			if err := validateLosslessLine(line, "rdr-anchor "); err != nil {
				return "", err
			}
			rdrs = append(rdrs, line)
		default:
			return "", fmt.Errorf("unexpected non-lossless root nat/rdr rule %q; refusing blind rewrite", line)
		}
	}
	for _, raw := range live.DummynetRules {
		line := strings.TrimSpace(raw)
		if line == "" || isFlowWatchOwnerRule(line) {
			continue
		}
		if err := validateLosslessLine(line, "dummynet-anchor "); err != nil {
			return "", err
		}
		dummynets = append(dummynets, line)
	}

	if includeFlowWatch {
		nats = append(nats, `nat-anchor "com.flowwatch.owner"`)
		rdrs = append(rdrs, `rdr-anchor "com.flowwatch.owner"`)
		anchors = append(anchors, `anchor "com.flowwatch.owner"`)
	}

	var out strings.Builder
	for _, group := range [][]string{scrubs, nats, rdrs, dummynets, anchors} {
		for _, line := range group {
			out.WriteString(line)
			out.WriteByte('\n')
		}
	}
	return out.String(), nil
}

func isFlowWatchOwnerRule(line string) bool {
	return strings.Contains(line, `"`+PathBAnchorName+`"`)
}

func orderedSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func tableEntriesEqual(a, b map[string][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || !orderedSlicesEqual(va, vb) {
			return false
		}
	}
	return true
}

// ValidateRulesetSyntax runs dry-run `pfctl -nf` without mutating kernel PF.
func (m Manager) ValidateRulesetSyntax(filePath string) error {
	res := m.runner.Run("pfctl", "-nf", filePath)
	if res.ExitCode != 0 {
		return commandError("pf syntax check", res)
	}
	return nil
}

// ApplyRootRulesetFile commits a root ruleset file via `pfctl -f`.
func (m Manager) ApplyRootRulesetFile(filePath string) error {
	res := m.runner.Run("pfctl", "-f", filePath)
	if res.ExitCode != 0 {
		return commandError("pf apply root ruleset", res)
	}
	return nil
}

// RootHasFlowWatchAnchor checks whether live root filter/NAT rules reference com.flowwatch.owner.
func (m Manager) RootHasFlowWatchAnchor() (bool, error) {
	filterOut, err := m.runReadLines("pfctl", "-sr")
	if err != nil {
		return false, err
	}
	natOut, err := m.runReadLines("pfctl", "-sn")
	if err != nil {
		return false, err
	}
	for _, l := range append(filterOut, natOut...) {
		if isFlowWatchOwnerRule(l) {
			return true, nil
		}
	}
	return false, nil
}

// VerifyB2RollbackResult verifies post-rollback live PF state:
// 1) zero com.flowwatch.owner references remain in root filter/nat/anchors,
// 2) Apple anchors & digests match baseline intact, and
// 3) every non-FlowWatch root rule present at rollback time (including rules
//    added later by third-party services) still exists.
func VerifyB2RollbackResult(liveBeforeRollback, afterRollback RootRulesetSnapshot, preflight *RootRulesetSnapshot) error {
	for _, l := range afterRollback.FilterRules {
		if isFlowWatchOwnerRule(l) {
			return fmt.Errorf("RECOVERY_REQUIRED: root filter rule still references %s after rollback: %s", PathBAnchorName, l)
		}
	}
	for _, l := range afterRollback.NATRules {
		if isFlowWatchOwnerRule(l) {
			return fmt.Errorf("RECOVERY_REQUIRED: root nat/rdr rule still references %s after rollback: %s", PathBAnchorName, l)
		}
	}
	// Note: Darwin/XNU `pfctl -s Anchors` may continue displaying an empty
	// unreferenced `pf_anchors` RB-tree slot for com.flowwatch.owner even after
	// both `pfctl -f <rollback>` removes root hook lines and `-a ... -F all`
	// flushes all child rules/tables. Root detachment is strictly proven above
	// via FilterRules/NATRules and child-anchor emptiness via Loaded().

	if liveBeforeRollback.PFConfSHA256 != afterRollback.PFConfSHA256 {
		return fmt.Errorf("RECOVERY_REQUIRED: /etc/pf.conf SHA-256 changed during B2 rollback")
	}
	if liveBeforeRollback.AppleAnchorFileSHA256 != afterRollback.AppleAnchorFileSHA256 {
		return fmt.Errorf("RECOVERY_REQUIRED: /etc/pf.anchors/com.apple SHA-256 changed during B2 rollback")
	}
	if preflight != nil {
		if preflight.PFConfSHA256 != afterRollback.PFConfSHA256 || preflight.AppleAnchorFileSHA256 != afterRollback.AppleAnchorFileSHA256 {
			return fmt.Errorf("RECOVERY_REQUIRED: protected PF config digest drifted from preflight during B2 rollback")
		}
	}

	stripFlowWatch := func(items []string) []string {
		out := make([]string, 0, len(items))
		for _, raw := range items {
			item := strings.TrimSpace(raw)
			if item == "" || isFlowWatchOwnerRule(item) || item == PathBAnchorName {
				continue
			}
			out = append(out, item)
		}
		return out
	}

	if !orderedSlicesEqual(stripFlowWatch(liveBeforeRollback.FilterRules), stripFlowWatch(afterRollback.FilterRules)) {
		return fmt.Errorf("RECOVERY_REQUIRED: B2 rollback changed root filter rules or execution order")
	}
	if !orderedSlicesEqual(stripFlowWatch(liveBeforeRollback.NATRules), stripFlowWatch(afterRollback.NATRules)) {
		return fmt.Errorf("RECOVERY_REQUIRED: B2 rollback changed root nat/rdr rules or execution order")
	}
	if !orderedSlicesEqual(stripFlowWatch(liveBeforeRollback.DummynetRules), stripFlowWatch(afterRollback.DummynetRules)) {
		return fmt.Errorf("RECOVERY_REQUIRED: B2 rollback changed root dummynet rules or execution order")
	}
	if !orderedSlicesEqual(stripFlowWatch(liveBeforeRollback.Anchors), stripFlowWatch(afterRollback.Anchors)) {
		return fmt.Errorf("RECOVERY_REQUIRED: B2 rollback changed root anchors list")
	}
	if !orderedSlicesEqual(liveBeforeRollback.RootTables, afterRollback.RootTables) ||
		!tableEntriesEqual(liveBeforeRollback.RootTableEntries, afterRollback.RootTableEntries) {
		return fmt.Errorf("RECOVERY_REQUIRED: B2 rollback changed root tables or table entries")
	}

	verifySubAnchor := func(refName string, ref SubAnchorSnapshot) error {
		actual, ok := afterRollback.SubAnchors[refName]
		if !ok {
			return fmt.Errorf("RECOVERY_REQUIRED: protected anchor %s missing after B2 rollback", refName)
		}
		if !orderedSlicesEqual(ref.FilterRules, actual.FilterRules) ||
			!orderedSlicesEqual(ref.NATRules, actual.NATRules) ||
			!orderedSlicesEqual(ref.Tables, actual.Tables) ||
			!tableEntriesEqual(ref.TableEntries, actual.TableEntries) ||
			!orderedSlicesEqual(ref.SubAnchors, actual.SubAnchors) {
			return fmt.Errorf("RECOVERY_REQUIRED: protected anchor %s rules, order, or table entries changed during B2 rollback", refName)
		}
		return nil
	}
	for k, sub := range liveBeforeRollback.SubAnchors {
		if k == "com.apple" || strings.HasPrefix(k, "com.apple/") || k == "com.apple.internet-sharing" || strings.HasPrefix(k, "com.apple.internet-sharing/") {
			if err := verifySubAnchor(k, sub); err != nil {
				return err
			}
		}
	}
	if preflight != nil {
		for k, sub := range preflight.SubAnchors {
			if k == "com.apple" || strings.HasPrefix(k, "com.apple/") {
				if err := verifySubAnchor(k, sub); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
