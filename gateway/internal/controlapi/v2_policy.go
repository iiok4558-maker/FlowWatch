package controlapi

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	PolicySourceProtected         = "PROTECTED"
	PolicySourceManualDirect      = "MANUAL_DIRECT"
	PolicySourceManualSmartSplit  = "MANUAL_SMART_SPLIT"
	PolicySourceDefaultSmartSplit = "DEFAULT_SMART_SPLIT"
)

func policySource(st V2SettingsState, id string, protected bool) string {
	if protected {
		return PolicySourceProtected
	}
	switch st.ManualPolicyOverrides[id] {
	case PolicySourceManualDirect, PolicySourceManualSmartSplit:
		return st.ManualPolicyOverrides[id]
	}
	return PolicySourceDefaultSmartSplit
}

func (d *V2EnrolledDevice) setPolicy(source string, now time.Time) bool {
	enabled := source == PolicySourceManualSmartSplit || source == PolicySourceDefaultSmartSplit
	if d.PolicySource == source && d.ProxyEnabled == enabled {
		return false
	}
	d.PolicySource, d.ProxyEnabled, d.PolicyUpdatedAt = source, enabled, &now
	return true
}

func (st *V2SettingsState) override(id, source string) {
	if source == PolicySourceDefaultSmartSplit {
		delete(st.ManualPolicyOverrides, id)
		return
	}
	if st.ManualPolicyOverrides == nil {
		st.ManualPolicyOverrides = map[string]string{}
	}
	st.ManualPolicyOverrides[id] = source
}

// Publish a complete backup before the first store write. A crash between the
// two store writes leaves the original evidence available for the retry.
func backupR10(dir string) error {
	root := filepath.Join(dir, "backups")
	if err := os.MkdirAll(root, 0700); err != nil {
		return err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), "r10-migration-") {
			return nil
		}
	}
	tmp, err := os.MkdirTemp(root, ".r10-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, file := range []string{"v2-devices.json", "v2-settings.json"} {
		b, err := os.ReadFile(filepath.Join(dir, file))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err = os.WriteFile(filepath.Join(tmp, file), b, 0600); err != nil {
			return err
		}
	}
	return os.Rename(tmp, filepath.Join(root, "r10-migration-"+time.Now().UTC().Format("20060102T150405.000000000Z")))
}

func (s *Server) migrateR10PoliciesLocked() error {
	st, err := s.store.V2Settings()
	if err != nil || st.PolicySchemaVersion >= 2 {
		return err
	}
	ds, err := s.store.V2Devices()
	if err != nil {
		return err
	}
	ops, err := s.store.OperationsBounded(0, 0)
	if err != nil {
		return err
	}
	if err = backupR10(s.store.dir); err != nil {
		return err
	}
	protected := map[string]bool{}
	for raw := range st.ConfirmedInfrastructure {
		protected[clientMAC(raw)] = true
	}
	now := time.Now().UTC()
	changed := false
	for i := range ds {
		d := &ds[i]
		mac := clientMAC(d.MAC)
		src := policySource(st, d.ID, mac == "" || protected[mac] || d.ID == "host_gateway")
		if src == PolicySourceDefaultSmartSplit && !d.ProxyEnabled {
			for _, op := range ops {
				if op.State != "succeeded" || !strings.Contains(op.Kind, "智能分流") || !strings.Contains(" "+op.Kind+" ", " "+d.ID+" ") {
					continue
				}
				if strings.HasSuffix(strings.TrimSpace(op.Kind), "智能分流 false") {
					src = PolicySourceManualDirect
					st.override(d.ID, src)
				}
				break
			}
		}
		if d.setPolicy(src, now) {
			changed = true
		}
	}
	if changed {
		if err = s.store.SaveV2Devices(ds); err != nil {
			return err
		}
	}
	st.PolicySchemaVersion, st.DefaultPolicy = 2, PolicySourceDefaultSmartSplit
	return s.store.SaveV2Settings(st)
}
