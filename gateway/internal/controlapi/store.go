package controlapi

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Store struct {
	dir string
	mu  sync.Mutex
}

func NewStore(dir string) *Store { return &Store{dir: dir} }

func (s *Store) Dir() string { return s.dir }

func validateSafeFileID(id string) error {
	if id == "" || len(id) > 80 || strings.HasPrefix(id, ".") || filepath.Base(id) != id {
		return fmt.Errorf("invalid identifier")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return fmt.Errorf("invalid identifier character")
	}
	if strings.Contains(id, "..") {
		return fmt.Errorf("invalid identifier path sequence")
	}
	return nil
}

func safeChildPath(baseDir, name string) (string, error) {
	if err := validateSafeFileID(strings.TrimSuffix(name, ".json")); err != nil {
		return "", err
	}
	cleanBase := filepath.Clean(baseDir)
	full := filepath.Clean(filepath.Join(cleanBase, name))
	if !strings.HasPrefix(full, cleanBase+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes store directory")
	}
	return full, nil
}

func (s *Store) Ensure() error {
	for _, dir := range []string{s.dir, filepath.Join(s.dir, "sources"), filepath.Join(s.dir, "operations"), filepath.Join(s.dir, "audits")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Token() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	path := filepath.Join(s.dir, "control-token")
	data, err := os.ReadFile(path)
	if err == nil {
		return string(data), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := hex.EncodeToString(buf)
	if err := writeAtomic(path, []byte(token), 0o600); err != nil {
		return "", err
	}
	return token, nil
}

func (s *Store) Recovery() (RecoveryState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var state RecoveryState
	err := readJSON(filepath.Join(s.dir, "recovery.json"), &state)
	if errors.Is(err, os.ErrNotExist) {
		return RecoveryState{SchemaVersion: SchemaVersion, Stage: RecoveryIdle}, nil
	}
	return state, err
}

func (s *Store) SaveRecovery(state RecoveryState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveRecoveryLocked(state)
}

func (s *Store) saveRecoveryLocked(state RecoveryState) error {
	state.SchemaVersion = SchemaVersion
	state.UpdatedAt = time.Now().UTC()
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(s.dir, "recovery.json"), append(data, '\n'), 0o600)
}

func (s *Store) SaveRecoveryCard(state RecoveryState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if state.NetworkSnapshot == nil {
		return fmt.Errorf("recovery card requires a network snapshot")
	}
	snapshot := state.NetworkSnapshot
	card := fmt.Sprintf(`OpenSurge for Mac - 同一 LAN DHCP 恢复卡

创建时间：%s
网络服务：%s
接口：%s
原始 IPv4：%s
子网掩码：%s
原始路由器：%s
原始 DNS：%s

推荐恢复顺序：
1. 在浏览器打开原始路由器地址，登录路由器管理后台。
2. 进入 LAN / 网络设置 / DHCP 服务器，重新开启路由器 DHCP 并保存；保留路由器 LAN IP 不变。
3. 确认另一台设备能够从路由器自动获得 IPv4、网关和 DNS。
4. 回到 OpenSurge 执行 OFFER 探测，再将 Mac 网络服务恢复为自动 DHCP；也可在终端运行：
   networksetup -setdhcp %q
   networksetup -setdnsservers %q Empty
5. 让客户端重新连接该 LAN（Wi-Fi 设备重连 Wi-Fi；有线设备重新获取地址），确认自动获取地址并能访问互联网。

重要：恢复自动获取的路径必须先确认路由器 DHCP 已恢复并通过 OFFER 探测，再把 Mac 切回自动 DHCP。
如果主动 OFFER 探测不可用，只能在人工确认路由器 DHCP 已恢复后，使用 Web GUI 中明确标注的
“跳过 OFFER 探测并恢复 Mac 自动 DHCP”兜底；该动作仍会真实恢复 Mac DHCP，不会只改状态标记。

如果你明确要让 Mac 长期保持当前静态 IPv4，可在 OpenSurge 网关停止后使用 Web GUI 的
“保留静态 IP 并结束”跳过路由器 DHCP 探测和 Mac 自动 DHCP 恢复。此选择不会验证或恢复
其他客户端的自动获取能力；其他设备必须使用有效静态配置，或由另一个 DHCP 服务器提供地址。
`, time.Now().UTC().Format(time.RFC3339), snapshot.NetworkService, snapshot.Interface, snapshot.IPv4, snapshot.SubnetMask, snapshot.Router, strings.Join(snapshot.DNS, ", "), snapshot.NetworkService, snapshot.NetworkService)
	return writeAtomic(filepath.Join(s.dir, "WIFI-DHCP-RECOVERY-CARD.txt"), []byte(card), 0o600)
}

func (s *Store) RecoveryCard() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return os.ReadFile(filepath.Join(s.dir, "WIFI-DHCP-RECOVERY-CARD.txt"))
}

func (s *Store) DiscardPreparedRecovery(topology string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var current RecoveryState
	if err := readJSON(filepath.Join(s.dir, "recovery.json"), &current); err != nil {
		return err
	}
	if current.Stage != RecoveryPrepared {
		return fmt.Errorf("only prepared recovery data can be discarded")
	}
	if err := s.saveRecoveryLocked(RecoveryState{SchemaVersion: SchemaVersion, Stage: RecoveryIdle, Topology: topology}); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(s.dir, "WIFI-DHCP-RECOVERY-CARD.txt")); err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = s.saveRecoveryLocked(current)
		return err
	}
	return nil
}

func (s *Store) SaveOperation(op Operation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	target, err := safeChildPath(filepath.Join(s.dir, "operations"), op.ID+".json")
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(op, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(target, append(data, '\n'), 0o600)
}

func (s *Store) Operation(id string) (Operation, error) {
	var op Operation
	target, err := safeChildPath(filepath.Join(s.dir, "operations"), id+".json")
	if err != nil {
		return op, err
	}
	err = readJSON(target, &op)
	return op, err
}

func (s *Store) Operations(limit int) ([]Operation, error) {
	return s.OperationsBounded(limit, 64)
}

// OperationsBounded avoids parsing every historical operation file on disk.
// It inspects directory metadata, sorts by modification time descending, and
// parses only up to maxScan newest JSON files to satisfy limit.
func (s *Store) OperationsBounded(limit, maxScan int) ([]Operation, error) {
	dir := filepath.Join(s.dir, "operations")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []Operation{}, nil
		}
		return nil, err
	}
	type fileMeta struct {
		name    string
		modTime time.Time
	}
	files := make([]fileMeta, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		info, iErr := entry.Info()
		if iErr != nil {
			continue
		}
		files = append(files, fileMeta{name: entry.Name(), modTime: info.ModTime()})
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].modTime.Equal(files[j].modTime) {
			return files[i].name > files[j].name
		}
		return files[i].modTime.After(files[j].modTime)
	})
	scanCap := len(files)
	if maxScan > 0 && maxScan < scanCap {
		scanCap = maxScan
	}
	if limit > 0 && limit*2 > 0 && limit*2 < scanCap && maxScan <= 0 {
		scanCap = limit * 2
	}
	operations := make([]Operation, 0, min(scanCap, max(limit, 16)))
	for i := 0; i < scanCap; i++ {
		var operation Operation
		if err := readJSON(filepath.Join(dir, files[i].name), &operation); err == nil {
			operations = append(operations, operation)
		}
	}
	sort.Slice(operations, func(i, j int) bool { return operations[i].UpdatedAt.After(operations[j].UpdatedAt) })
	if limit > 0 && len(operations) > limit {
		operations = operations[:limit]
	}
	return operations, nil
}

// PruneOperations removes old completed operation archives beyond maxFiles or
// maxAge while strictly protecting running operations, recovery artifacts, and
// any explicitly protected operation IDs.
func (s *Store) PruneOperations(maxFiles int, maxAge time.Duration, protectedIDs map[string]bool) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := filepath.Join(s.dir, "operations")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	type candidate struct {
		id        string
		path      string
		modTime   time.Time
		protected bool
	}
	var items []candidate
	cutoff := time.Time{}
	if maxAge > 0 {
		cutoff = time.Now().UTC().Add(-maxAge)
	}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		name := entry.Name()
		id := strings.TrimSuffix(name, ".json")
		full := filepath.Join(dir, name)
		info, iErr := entry.Info()
		if iErr != nil {
			continue
		}
		prot := protectedIDs[id] || strings.HasPrefix(id, "reconcile-") || strings.HasPrefix(id, "deploy-")
		if !prot {
			var op Operation
			if readJSON(full, &op) == nil {
				if op.State == "running" || op.State == "pending" || op.State == "draining" || protectedIDs[op.ID] {
					prot = true
				}
			} else {
				// Keep unreadable files out of blind deletion so diagnostics can inspect them.
				prot = true
			}
		}
		items = append(items, candidate{id: id, path: full, modTime: info.ModTime().UTC(), protected: prot})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].modTime.After(items[j].modTime) })
	removed := 0
	for idx, item := range items {
		if item.protected {
			continue
		}
		overCount := maxFiles > 0 && idx >= maxFiles
		overAge := !cutoff.IsZero() && item.modTime.Before(cutoff)
		if !overCount && !overAge {
			continue
		}
		if err := os.Remove(item.path); err == nil {
			removed++
		}
	}
	return removed, nil
}

// ArchiveSnapshot persists an auditable copy of a deployment or reconciliation
// snapshot under the dedicated store/audits/ directory (isolated from
// store/operations/) with 0600 permissions, and verifies the written JSON
// before returning.
func (s *Store) ArchiveSnapshot(id string, v any) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	auditDir := filepath.Join(s.dir, "audits")
	if err := os.MkdirAll(auditDir, 0o700); err != nil {
		return "", err
	}
	path, err := safeChildPath(auditDir, id+".json")
	if err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	if err := writeAtomic(path, append(data, '\n'), 0o600); err != nil {
		return "", err
	}
	var verify map[string]any
	if err := readJSON(path, &verify); err != nil || len(verify) == 0 {
		return "", fmt.Errorf("audit snapshot verification failed")
	}
	return path, nil
}

func (s *Store) Sources() ([]Source, error) {
	var sources []Source
	err := readJSON(filepath.Join(s.dir, "sources.json"), &sources)
	if errors.Is(err, os.ErrNotExist) {
		return []Source{}, nil
	}
	return sources, err
}

func (s *Store) SaveSources(sources []Source) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := json.MarshalIndent(sources, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(s.dir, "sources.json"), append(data, '\n'), 0o600)
}

func readJSON(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, value)
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".opensurge-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}
