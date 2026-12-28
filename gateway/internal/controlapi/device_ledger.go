package controlapi

// The device ledger is deliberately implemented at the Gateway owner's
// logical-flow boundary.  Mihomo's /connections endpoint exposes one logical
// session counter for both DIRECT and VPN flows.  This file converts those
// session deltas into stable HOST/CLIENT/SYSTEM_UNATTRIBUTED subjects and never
// reads or adds physical-interface, utun, Veee, or carrier transport counters.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/macosnetwork"
	"open-mihomo-gateway/internal/mihomo"
)

const (
	deviceLedgerStateVersion     = 2
	deviceLedgerSampleInterval   = 2 * time.Second
	deviceLedgerFlushInterval    = time.Minute
	deviceLedgerMetadataInterval = 30 * time.Second
	deviceLedgerRetention        = 30 * 24 * time.Hour
	deviceLedgerMaxSampleGap     = 15 * time.Second
	deviceLedgerSQLite           = "/usr/bin/sqlite3"
)

type deviceLedgerBaseline struct {
	Upload    int64  `json:"upload"`
	Download  int64  `json:"download"`
	Signature string `json:"signature"`
}

type deviceLedgerPending struct {
	EventID         string `json:"event_id"`
	BucketTimestamp int64  `json:"bucket_timestamp"`
	SubjectType     string `json:"subject_type"`
	SubjectID       string `json:"subject_id"`
	EgressType      string `json:"egress_type"`
	ProviderID      string `json:"provider_id"`
	Download        int64  `json:"download_bytes"`
	Upload          int64  `json:"upload_bytes"`
}

type deviceLedgerState struct {
	Version      int                             `json:"version"`
	SessionID    string                          `json:"session_id"`
	Sequence     uint64                          `json:"sequence"`
	LastSampleAt time.Time                       `json:"last_sample_at"`
	Baselines    map[string]deviceLedgerBaseline `json:"baselines"`
	Pending      []deviceLedgerPending           `json:"pending"`
}

type ledgerIdentity struct {
	DeviceID       string
	SubjectType    string
	DisplayName    string
	UserAlias      string
	SupersededBy   string
	IP             string
	MAC            string
	Hostname       string
	FirstSeen      time.Time
	LastSeen       time.Time
	Online         bool
	IdentitySource string
}

type ledgerAggregate struct {
	SubjectType string
	SubjectID   string
	EgressType  string
	ProviderID  string
	Download    int64
	Upload      int64
}

type DeviceTrafficLedger struct {
	root                string
	runtimeDir          string
	dbPath              string
	statePath           string
	mu                  sync.Mutex
	initialized         bool
	sessionID           string
	sequence            uint64
	lastSampleAt        time.Time
	lastFlushAt         time.Time
	lastMetadataPersist time.Time
	baselines           map[string]deviceLedgerBaseline
	pending             []deviceLedgerPending
	identities          map[string]ledgerIdentity
	identityAliases     map[string]string
	liveRates           map[string]TrafficRates
	liveEgress          map[string]map[string]DeviceTrafficEgressRow
	liveObservedAt      time.Time
	liveGatewayState    OwnerGatewayState
	lastError           string
}

func newDeviceTrafficLedger(root string) *DeviceTrafficLedger {
	return newDeviceTrafficLedgerInDir(root, filepath.Join(root, "runtime", "os5-production"))
}

func newDeviceTrafficLedgerInDir(root, runtimeDir string) *DeviceTrafficLedger {
	return &DeviceTrafficLedger{
		root:            root,
		runtimeDir:      runtimeDir,
		dbPath:          filepath.Join(runtimeDir, "device-traffic.sqlite"),
		statePath:       filepath.Join(runtimeDir, "device-traffic-state.json"),
		baselines:       map[string]deviceLedgerBaseline{},
		identities:      map[string]ledgerIdentity{},
		identityAliases: map[string]string{},
		liveRates:       map[string]TrafficRates{},
		liveEgress:      map[string]map[string]DeviceTrafficEgressRow{},
	}
}

func (l *DeviceTrafficLedger) ensure(ctx context.Context) error {
	if l.initialized {
		return nil
	}
	if err := os.MkdirAll(l.runtimeDir, 0o700); err != nil {
		return err
	}
	if err := runDeviceLedgerSQLite(ctx, l.dbPath, deviceLedgerSchema); err != nil {
		return err
	}
	if err := ensureDeviceLedgerSchema(ctx, l.dbPath); err != nil {
		return err
	}
	_ = os.Chmod(l.dbPath, 0o600)
	if err := l.loadState(); err != nil {
		return err
	}
	if err := l.loadIdentities(ctx); err != nil {
		return err
	}
	l.initialized = true
	return nil
}

const deviceLedgerSchema = `
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS gateway_metadata (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
INSERT OR IGNORE INTO gateway_metadata(key, value) VALUES ('gateway_schema_version', '1');
INSERT OR IGNORE INTO gateway_metadata(key, value) VALUES ('gateway_accounting_version', '2');
CREATE TABLE IF NOT EXISTS gateway_devices (
  device_id TEXT PRIMARY KEY,
  subject_type TEXT NOT NULL,
  mac TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  hostname TEXT NOT NULL DEFAULT '',
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  online INTEGER NOT NULL,
  identity_source TEXT NOT NULL DEFAULT '',
  user_alias TEXT NOT NULL DEFAULT '',
  superseded_by TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS gateway_traffic_buckets (
  bucket_timestamp INTEGER NOT NULL,
  subject_type TEXT NOT NULL CHECK(subject_type IN ('HOST','CLIENT','SYSTEM_UNATTRIBUTED')),
  subject_id TEXT NOT NULL,
  egress_type TEXT NOT NULL CHECK(egress_type IN ('DIRECT','VPN','UNKNOWN')),
  provider_id TEXT NOT NULL DEFAULT '',
  download_bytes INTEGER NOT NULL DEFAULT 0,
  upload_bytes INTEGER NOT NULL DEFAULT 0,
  source_revision TEXT NOT NULL,
  accounting_version INTEGER NOT NULL,
  PRIMARY KEY(bucket_timestamp, subject_type, subject_id, egress_type, provider_id)
);
CREATE TABLE IF NOT EXISTS gateway_traffic_events (
  event_id TEXT PRIMARY KEY,
  bucket_timestamp INTEGER NOT NULL,
  subject_type TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  egress_type TEXT NOT NULL,
  provider_id TEXT NOT NULL DEFAULT '',
  download_bytes INTEGER NOT NULL,
  upload_bytes INTEGER NOT NULL,
  source_revision TEXT NOT NULL,
  accounting_version INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_gateway_traffic_buckets_time ON gateway_traffic_buckets(bucket_timestamp);
CREATE INDEX IF NOT EXISTS idx_gateway_traffic_events_time ON gateway_traffic_events(bucket_timestamp);
CREATE TABLE IF NOT EXISTS gateway_device_identity_aliases (
  old_device_id TEXT PRIMARY KEY,
  new_device_id TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
`

// ensureDeviceLedgerSchema performs additive upgrades for ledgers created by
// the previous R1 build.  No traffic rows are rewritten or deleted: identity
// upgrades are represented by an alias map and resolved at query time, which
// keeps historical sums stable even when an old provisional ID and a new MAC
// ID would otherwise collide in a minute bucket.
func ensureDeviceLedgerSchema(ctx context.Context, path string) error {
	rows, err := queryDeviceLedgerSQLite(ctx, path, `PRAGMA table_info(gateway_devices);`)
	if err != nil {
		return err
	}
	columns := make(map[string]struct{}, len(rows))
	for _, fields := range rows {
		if len(fields) > 1 {
			columns[fields[1]] = struct{}{}
		}
	}
	var sql strings.Builder
	if _, ok := columns["user_alias"]; !ok {
		sql.WriteString("ALTER TABLE gateway_devices ADD COLUMN user_alias TEXT NOT NULL DEFAULT '';\n")
	}
	if _, ok := columns["superseded_by"]; !ok {
		sql.WriteString("ALTER TABLE gateway_devices ADD COLUMN superseded_by TEXT NOT NULL DEFAULT '';\n")
	}
	sql.WriteString(`CREATE TABLE IF NOT EXISTS gateway_device_identity_aliases (
  old_device_id TEXT PRIMARY KEY,
  new_device_id TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
`)
	if err := runDeviceLedgerSQLite(ctx, path, sql.String()); err != nil {
		return err
	}
	return migrateLegacyEgressAccounting(ctx, path)
}

// migrateLegacyEgressAccounting makes the egress revision explicit without
// changing the logical byte total.  Accounting V1 DIRECT rows did not retain
// enough evidence to prove that the final outbound was really DIRECT.  They
// are therefore moved to UNKNOWN, never guessed to VPN, and excluded from
// neither the rolling total nor the historical subject identity.
func migrateLegacyEgressAccounting(ctx context.Context, path string) error {
	rows, err := queryDeviceLedgerSQLite(ctx, path, `SELECT COALESCE(value,'') FROM gateway_metadata WHERE key='gateway_egress_migration_v2';`)
	if err != nil {
		return err
	}
	if len(rows) > 0 && len(rows[0]) > 0 && rows[0][0] == "complete" {
		return nil
	}
	const migration = `
BEGIN IMMEDIATE;
CREATE TEMP TABLE flowwatch_legacy_direct AS
SELECT bucket_timestamp, subject_type, subject_id,
       SUM(download_bytes) AS download_bytes,
       SUM(upload_bytes) AS upload_bytes
FROM gateway_traffic_buckets
WHERE accounting_version < 2 AND egress_type='DIRECT' AND provider_id=''
GROUP BY bucket_timestamp, subject_type, subject_id;

UPDATE gateway_traffic_buckets
SET download_bytes=download_bytes + COALESCE((SELECT download_bytes FROM flowwatch_legacy_direct f WHERE f.bucket_timestamp=gateway_traffic_buckets.bucket_timestamp AND f.subject_type=gateway_traffic_buckets.subject_type AND f.subject_id=gateway_traffic_buckets.subject_id),0),
    upload_bytes=upload_bytes + COALESCE((SELECT upload_bytes FROM flowwatch_legacy_direct f WHERE f.bucket_timestamp=gateway_traffic_buckets.bucket_timestamp AND f.subject_type=gateway_traffic_buckets.subject_type AND f.subject_id=gateway_traffic_buckets.subject_id),0),
    source_revision='legacy-direct-unknown-v2',
    accounting_version=2
WHERE egress_type='UNKNOWN' AND provider_id=''
  AND EXISTS (SELECT 1 FROM flowwatch_legacy_direct f WHERE f.bucket_timestamp=gateway_traffic_buckets.bucket_timestamp AND f.subject_type=gateway_traffic_buckets.subject_type AND f.subject_id=gateway_traffic_buckets.subject_id);

INSERT OR IGNORE INTO gateway_traffic_buckets(bucket_timestamp,subject_type,subject_id,egress_type,provider_id,download_bytes,upload_bytes,source_revision,accounting_version)
SELECT bucket_timestamp,subject_type,subject_id,'UNKNOWN','',download_bytes,upload_bytes,'legacy-direct-unknown-v2',2
FROM flowwatch_legacy_direct f
WHERE NOT EXISTS (SELECT 1 FROM gateway_traffic_buckets b WHERE b.bucket_timestamp=f.bucket_timestamp AND b.subject_type=f.subject_type AND b.subject_id=f.subject_id AND b.egress_type='UNKNOWN' AND b.provider_id='');

UPDATE gateway_traffic_events
SET egress_type='UNKNOWN', provider_id='', source_revision='legacy-direct-unknown-v2:'||event_id, accounting_version=2
WHERE accounting_version < 2 AND egress_type='DIRECT' AND provider_id='';

DELETE FROM gateway_traffic_buckets
WHERE accounting_version < 2 AND egress_type='DIRECT' AND provider_id='';
DROP TABLE flowwatch_legacy_direct;
INSERT OR REPLACE INTO gateway_metadata(key,value) VALUES('gateway_accounting_version','2');
INSERT OR REPLACE INTO gateway_metadata(key,value) VALUES('gateway_egress_migration_v2','complete');
COMMIT;
`
	return runDeviceLedgerSQLite(ctx, path, migration)
}

func (l *DeviceTrafficLedger) loadState() error {
	data, err := os.ReadFile(l.statePath)
	if err != nil {
		if os.IsNotExist(err) {
			l.sessionID = newLedgerSessionID()
			return nil
		}
		return err
	}
	var state deviceLedgerState
	if err := json.Unmarshal(data, &state); err != nil {
		return fmt.Errorf("device ledger state is invalid")
	}
	if state.SessionID == "" {
		state.SessionID = newLedgerSessionID()
	}
	if state.Version < deviceLedgerStateVersion {
		for index := range state.Pending {
			if state.Pending[index].EgressType == EgressTypeDirect {
				state.Pending[index].EgressType = EgressTypeUnknown
				state.Pending[index].ProviderID = ""
			}
		}
		// Existing cumulative counters were classified under the old egress
		// revision.  Preserve pending bytes, but force a fresh baseline so a
		// restart cannot replay the old counters into the new classifier.
		state.Baselines = map[string]deviceLedgerBaseline{}
		state.LastSampleAt = time.Time{}
		state.SessionID = newLedgerSessionID()
		state.Version = deviceLedgerStateVersion
	}
	l.sessionID = state.SessionID
	l.sequence = state.Sequence
	l.lastSampleAt = state.LastSampleAt
	if state.Baselines != nil {
		l.baselines = state.Baselines
	}
	if state.Pending != nil {
		l.pending = state.Pending
	}
	return nil
}

func (l *DeviceTrafficLedger) loadIdentities(ctx context.Context) error {
	rows, err := queryDeviceLedgerSQLite(ctx, l.dbPath, `SELECT device_id,subject_type,mac,ip,hostname,first_seen,last_seen,online,identity_source,COALESCE(user_alias,''),COALESCE(superseded_by,'') FROM gateway_devices ORDER BY device_id;`)
	if err != nil {
		return err
	}
	for _, fields := range rows {
		if len(fields) != 11 {
			continue
		}
		first := parseUnixTime(fields[5])
		last := parseUnixTime(fields[6])
		l.identities[fields[0]] = ledgerIdentity{
			DeviceID: fields[0], SubjectType: fields[1], MAC: fields[2], IP: fields[3],
			Hostname: fields[4], UserAlias: fields[9], SupersededBy: fields[10],
			DisplayName: displayNameForLedger(fields[1], fields[3], fields[4]),
			FirstSeen:   first, LastSeen: last, Online: fields[7] == "1", IdentitySource: fields[8],
		}
	}
	aliases, err := queryDeviceLedgerSQLite(ctx, l.dbPath, `SELECT old_device_id,new_device_id FROM gateway_device_identity_aliases ORDER BY old_device_id;`)
	if err != nil {
		return err
	}
	for _, fields := range aliases {
		if len(fields) == 2 && fields[0] != "" && fields[1] != "" {
			l.identityAliases[fields[0]] = fields[1]
		}
	}
	return nil
}

func (l *DeviceTrafficLedger) persistState() error {
	state := deviceLedgerState{
		Version: deviceLedgerStateVersion, SessionID: l.sessionID, Sequence: l.sequence,
		LastSampleAt: l.lastSampleAt, Baselines: l.baselines, Pending: l.pending,
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	tmp := l.statePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, l.statePath)
}

func (l *DeviceTrafficLedger) recordSample(status OwnerGatewayStatus, cfg config.Config, snapshot mihomo.ConnectionsSnapshot, connectionErr error, sampledAt time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.ensure(context.Background()); err != nil {
		l.lastError = "device ledger unavailable"
		return
	}
	if sampledAt.IsZero() {
		sampledAt = time.Now().UTC()
	}
	if l.lastFlushAt.IsZero() {
		// Establish the commit clock on the first successful observation so a
		// read request cannot turn the first delta into an immediate SQLite
		// transaction. Pending bytes remain visible through readSnapshot and
		// are committed on the one-minute boundary.
		l.lastFlushAt = sampledAt
	}
	l.lastError = ""
	l.updateIdentities(status, cfg.Gateway.LANIP, sampledAt)

	if connectionErr != nil || status.State != OwnerStateOn {
		l.baselines = map[string]deviceLedgerBaseline{}
		l.lastSampleAt = time.Time{}
		l.liveRates = map[string]TrafficRates{}
		l.liveEgress = map[string]map[string]DeviceTrafficEgressRow{}
		l.liveObservedAt = sampledAt
		l.liveGatewayState = status.State
		_ = l.persistMetadataIfNeeded(sampledAt)
		_ = l.persistState()
		return
	}

	localSources := gatewayLocalSourceIPs(snapshot, cfg.Gateway.LANIP, cfg.Transparent.TUNDevice)
	leaseByIP := leaseIdentityByIP(status.Devices)
	current := make(map[string]deviceLedgerBaseline, len(snapshot.Connections))
	aggregates := map[string]*ledgerAggregate{}
	newRates := map[string]TrafficRates{}
	newEgress := map[string]map[string]DeviceTrafficEgressRow{}
	elapsed := sampledAt.Sub(l.lastSampleAt)
	baselineValid := !l.lastSampleAt.IsZero() && elapsed > 0 && elapsed <= deviceLedgerMaxSampleGap
	l.sequence++
	sampleSequence := l.sequence

	for _, connection := range snapshot.Connections {
		id := strings.TrimSpace(connection.ID)
		if id == "" {
			// A connection without a stable ID cannot be replay-safe. It is
			// intentionally excluded from formal bytes instead of guessed.
			continue
		}
		identity := classifyLedgerIdentity(connection, leaseByIP, status, cfg.Gateway.LANIP, localSources)
		// The IP-derived key may already be a permanent alias for a past owner.
		if identity.IdentitySource == "observed_traffic" && l.identityAliases[identity.DeviceID] != "" {
			identity = unattributedIdentity(status)
		}
		egressType, providerID := classifyLedgerEgress(connection.Chains, status)
		signature := identity.SubjectType + "|" + identity.DeviceID + "|" + egressType + "|" + providerID
		key := ledgerConnectionKey(connection)
		current[key] = deviceLedgerBaseline{Upload: nonnegativeBytes(connection.Upload), Download: nonnegativeBytes(connection.Download), Signature: signature}
		l.identities[identity.DeviceID] = mergeLedgerIdentity(l.identities[identity.DeviceID], identity)
		if !baselineValid {
			continue
		}
		previous, exists := l.baselines[key]
		if !exists || previous.Signature != signature {
			continue
		}
		uploadDelta := counterDelta(connection.Upload, previous.Upload)
		downloadDelta := counterDelta(connection.Download, previous.Download)
		if uploadDelta == 0 && downloadDelta == 0 {
			continue
		}
		groupKey := identity.DeviceID + "\x00" + egressType + "\x00" + providerID
		aggregate := aggregates[groupKey]
		if aggregate == nil {
			aggregate = &ledgerAggregate{SubjectType: identity.SubjectType, SubjectID: identity.DeviceID, EgressType: egressType, ProviderID: providerID}
			aggregates[groupKey] = aggregate
		}
		aggregate.Upload += uploadDelta
		aggregate.Download += downloadDelta
		currentRate := newRates[identity.DeviceID]
		currentRate.Upload += bytesPerSecond(uploadDelta, elapsed)
		currentRate.Download += bytesPerSecond(downloadDelta, elapsed)
		newRates[identity.DeviceID] = currentRate
		egressKey := egressType + "\x00" + providerID
		byEgress := newEgress[identity.DeviceID]
		if byEgress == nil {
			byEgress = map[string]DeviceTrafficEgressRow{}
			newEgress[identity.DeviceID] = byEgress
		}
		part := byEgress[egressKey]
		part.EgressType, part.ProviderID = egressType, providerID
		part.UploadRate += bytesPerSecond(uploadDelta, elapsed)
		part.DownloadRate += bytesPerSecond(downloadDelta, elapsed)
		byEgress[egressKey] = part
	}

	l.baselines = current
	l.lastSampleAt = sampledAt
	l.liveRates = newRates
	l.liveEgress = newEgress
	l.liveObservedAt = sampledAt
	l.liveGatewayState = status.State
	for _, aggregate := range aggregates {
		eventID := ledgerEventID(l.sessionID, sampleSequence, aggregate)
		l.pending = append(l.pending, deviceLedgerPending{
			EventID: eventID, BucketTimestamp: sampledAt.Truncate(time.Minute).Unix(),
			SubjectType: aggregate.SubjectType, SubjectID: aggregate.SubjectID,
			EgressType: aggregate.EgressType, ProviderID: aggregate.ProviderID,
			Download: aggregate.Download, Upload: aggregate.Upload,
		})
	}
	if len(l.pending) > 0 && (l.lastFlushAt.IsZero() || sampledAt.Sub(l.lastFlushAt) >= deviceLedgerFlushInterval || len(l.pending) >= 512) {
		if err := l.flushPending(sampledAt); err != nil {
			l.lastError = "device ledger write unavailable"
		}
	}
	if err := l.persistMetadataIfNeeded(sampledAt); err != nil {
		l.lastError = "device metadata write unavailable"
	}
	if err := l.persistState(); err != nil {
		l.lastError = "device ledger state unavailable"
	}
}

func (l *DeviceTrafficLedger) readSnapshot(ctx context.Context, status OwnerGatewayStatus, history bool) DeviceTrafficLogicalSnapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	observedAt := l.liveObservedAt
	if observedAt.IsZero() {
		observedAt = status.ObservedAt
	}
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	if err := l.ensure(ctx); err != nil {
		return unavailableDeviceTrafficSnapshot(status, observedAt, "device ledger unavailable")
	}
	// Keep the one-minute bucket commit cadence independent of read traffic.
	// Pending deltas are folded into this immutable response below, so a
	// FlowWatch refresh never forces a per-request SQLite transaction.
	if err := l.persistMetadataIfNeeded(observedAt); err != nil {
		l.lastError = "device metadata write unavailable"
	}
	aggregates, err := l.historyAggregates(ctx, observedAt.Add(-24*time.Hour))
	if err != nil {
		return unavailableDeviceTrafficSnapshot(status, observedAt, "device history unavailable")
	}
	for _, pending := range l.pending {
		if pending.BucketTimestamp >= observedAt.Add(-24*time.Hour).Unix() {
			subjectID := l.resolveIdentityID(pending.SubjectID)
			key := subjectID + "\x00" + pending.EgressType + "\x00" + pending.ProviderID
			aggregate := aggregates[key]
			aggregate.SubjectType, aggregate.SubjectID = pending.SubjectType, subjectID
			aggregate.EgressType, aggregate.ProviderID = pending.EgressType, pending.ProviderID
			aggregate.Download += pending.Download
			aggregate.Upload += pending.Upload
			aggregates[key] = aggregate
		}
	}
	return l.buildSnapshot(status, observedAt, history, aggregates)
}

func (l *DeviceTrafficLedger) historyAggregates(ctx context.Context, cutoff time.Time) (map[string]ledgerAggregate, error) {
	rows, err := queryDeviceLedgerSQLite(ctx, l.dbPath, fmt.Sprintf(`SELECT subject_type,subject_id,egress_type,provider_id,COALESCE(SUM(download_bytes),0),COALESCE(SUM(upload_bytes),0) FROM gateway_traffic_buckets WHERE bucket_timestamp >= %d GROUP BY subject_type,subject_id,egress_type,provider_id;`, cutoff.Unix()))
	if err != nil {
		return nil, err
	}
	result := make(map[string]ledgerAggregate, len(rows))
	for _, fields := range rows {
		if len(fields) != 6 {
			continue
		}
		download, _ := strconv.ParseInt(fields[4], 10, 64)
		upload, _ := strconv.ParseInt(fields[5], 10, 64)
		subjectID := l.resolveIdentityID(fields[1])
		key := subjectID + "\x00" + fields[2] + "\x00" + fields[3]
		aggregate := result[key]
		aggregate.SubjectType, aggregate.SubjectID = fields[0], subjectID
		aggregate.EgressType, aggregate.ProviderID = fields[2], fields[3]
		aggregate.Download += nonnegativeBytes(download)
		aggregate.Upload += nonnegativeBytes(upload)
		result[key] = aggregate
	}
	return result, nil
}

func (l *DeviceTrafficLedger) buildSnapshot(status OwnerGatewayStatus, observedAt time.Time, history bool, aggregates map[string]ledgerAggregate) DeviceTrafficLogicalSnapshot {
	rowsByID := map[string]*DeviceTrafficLogicalRow{}
	ensureRow := func(identity ledgerIdentity) *DeviceTrafficLogicalRow {
		row := rowsByID[identity.DeviceID]
		if row == nil {
			first := identity.FirstSeen
			last := identity.LastSeen
			row = &DeviceTrafficLogicalRow{DeviceID: identity.DeviceID, SubjectType: identity.SubjectType, DisplayName: displayNameForIdentity(identity), UserAlias: identity.UserAlias, IP: identity.IP, MAC: identity.MAC, Hostname: identity.Hostname, Online: identity.Online, FirstSeen: timePointer(first), LastSeen: timePointer(last)}
			rowsByID[identity.DeviceID] = row
		} else {
			row.Online = identity.Online
			if identity.IP != "" {
				row.IP = identity.IP
			}
			if identity.MAC != "" {
				row.MAC = identity.MAC
			}
			if identity.Hostname != "" {
				row.Hostname = identity.Hostname
			}
			if identity.UserAlias != "" {
				row.UserAlias = identity.UserAlias
			}
			row.DisplayName = displayNameForIdentity(identity)
		}
		return row
	}

	host := l.identities[HostDeviceID]
	if host.DeviceID == "" {
		host = ledgerIdentity{DeviceID: HostDeviceID, SubjectType: SubjectTypeHost, DisplayName: "Mac mini", FirstSeen: observedAt, LastSeen: observedAt, Online: status.State == OwnerStateOn, IdentitySource: "gateway_host"}
	}
	ensureRow(host)
	for _, identity := range l.identities {
		if identity.SubjectType == SubjectTypeClient && identity.SupersededBy == "" {
			ensureRow(identity)
		}
	}
	for _, aggregate := range aggregates {
		identity := l.identities[aggregate.SubjectID]
		if identity.DeviceID == "" {
			identity = ledgerIdentity{DeviceID: aggregate.SubjectID, SubjectType: aggregate.SubjectType, FirstSeen: observedAt, LastSeen: observedAt, IdentitySource: "logical_traffic"}
			if aggregate.SubjectType == SubjectTypeSystemUnattributed {
				identity.DisplayName = "系统 / 未归因"
			}
		}
		if identity.SupersededBy != "" {
			continue
		}
		row := ensureRow(identity)
		row.Download24h += aggregate.Download
		row.Upload24h += aggregate.Upload
		partKey := aggregate.EgressType + "\x00" + aggregate.ProviderID
		parts := make(map[string]DeviceTrafficEgressRow, len(row.EgressBreakdown)+1)
		for _, part := range row.EgressBreakdown {
			parts[part.EgressType+"\x00"+part.ProviderID] = part
		}
		part := parts[partKey]
		part.EgressType, part.ProviderID = aggregate.EgressType, aggregate.ProviderID
		part.Download += aggregate.Download
		part.Upload += aggregate.Upload
		parts[partKey] = part
		row.EgressBreakdown = row.EgressBreakdown[:0]
		for _, value := range parts {
			row.EgressBreakdown = append(row.EgressBreakdown, value)
		}
	}
	// The history portion above is the authoritative rolling-24h byte count.
	// Add only the current immutable sample's per-egress rates here.  The live
	// map deliberately does not add bytes again, because those same deltas are
	// already folded into pending/history aggregates.  This keeps ALL equal to
	// DIRECT + VPN + UNKNOWN without a second transport-level counter.
	for deviceID, liveParts := range l.liveEgress {
		row := rowsByID[deviceID]
		if row == nil {
			continue
		}
		parts := make(map[string]DeviceTrafficEgressRow, len(row.EgressBreakdown)+len(liveParts))
		for _, part := range row.EgressBreakdown {
			parts[part.EgressType+"\x00"+part.ProviderID] = part
		}
		for key, livePart := range liveParts {
			part := parts[key]
			part.EgressType, part.ProviderID = livePart.EgressType, livePart.ProviderID
			part.DownloadRate += livePart.DownloadRate
			part.UploadRate += livePart.UploadRate
			parts[key] = part
		}
		row.EgressBreakdown = row.EgressBreakdown[:0]
		for _, value := range parts {
			row.EgressBreakdown = append(row.EgressBreakdown, value)
		}
	}
	for id, rate := range l.liveRates {
		if row := rowsByID[id]; row != nil {
			row.DownloadRate, row.UploadRate = rate.Download, rate.Upload
		}
	}

	rows := make([]DeviceTrafficLogicalRow, 0, len(rowsByID))
	var totals DeviceTrafficLogicalTotals
	for _, row := range rowsByID {
		if !history {
			// Live mode still includes the rolling totals so the UI can update
			// both cards from the same immutable owner snapshot.
		}
		totals.DownloadRate += row.DownloadRate
		totals.UploadRate += row.UploadRate
		totals.Download24h += row.Download24h
		totals.Upload24h += row.Upload24h
		rows = append(rows, *row)
	}
	sortLogicalDeviceRows(rows)
	connectionError := l.lastError
	if connectionError == "" && status.LastError != "" {
		connectionError = status.LastError
	}
	return DeviceTrafficLogicalSnapshot{
		SchemaVersion: SchemaVersion, GatewaySchema: GatewaySchemaVersion, AccountingVersion: GatewayAccountingVersion,
		Revision: fmt.Sprintf("%s:%d", l.sessionID, l.sequence), SampledAt: observedAt, Scope: DeviceTrafficLogicalScope,
		GatewayState: status.State, AccountingOwner: "VeeeGateway", Devices: rows, Totals: totals, ConnectionError: connectionError,
	}
}

func (l *DeviceTrafficLedger) updateIdentities(status OwnerGatewayStatus, gatewayIP string, observedAt time.Time) {
	current := map[string]struct{}{HostDeviceID: {}}
	host := l.identities[HostDeviceID]
	if host.DeviceID == "" {
		host = ledgerIdentity{DeviceID: HostDeviceID, SubjectType: SubjectTypeHost, FirstSeen: observedAt, IdentitySource: "gateway_host"}
	}
	host.LastSeen, host.Online, host.DisplayName = observedAt, status.State == OwnerStateOn, "Mac mini"
	host.IP = normalizeTrafficIP(gatewayIP)
	l.identities[HostDeviceID] = host
	for _, item := range status.Devices {
		id := ownerDeviceID(item)
		if id == "" {
			continue
		}
		identity := ledgerIdentity{DeviceID: id, SubjectType: SubjectTypeClient, MAC: normalizeMAC(item.MAC), IP: normalizeTrafficIP(item.IP), Hostname: strings.TrimSpace(item.Hostname), FirstSeen: observedAt, LastSeen: observedAt, Online: item.Online, IdentitySource: "dhcp_lease"}
		if item.FirstSeen != nil && !item.FirstSeen.IsZero() {
			identity.FirstSeen = item.FirstSeen.UTC()
		}
		if !item.LastSeen.IsZero() {
			identity.LastSeen = item.LastSeen.UTC()
		}
		if strings.HasPrefix(id, "mac:") {
			if provisionalID := l.uniqueProvisionalForIP(identity.IP); provisionalID != "" && provisionalID != id {
				l.upgradeProvisionalIdentity(provisionalID, id, identity, observedAt)
			}
		}
		l.identities[id] = mergeLedgerIdentity(l.identities[id], identity)
		current[id] = struct{}{}
	}
	for id, identity := range l.identities {
		if identity.SubjectType == SubjectTypeClient && identity.SupersededBy == "" {
			if _, exists := current[id]; !exists {
				identity.Online = false
				l.identities[id] = identity
			}
		}
	}
}

// upgradeKnownProvisionalByNeighbors reconciles an identity that was already
// observed in the logical ledger with the current ARP cache. It does not turn
// an arbitrary neighbor into a device: only an existing, recently observed
// provisional CLIENT whose current IP has an unambiguous MAC is eligible.
// This covers a client that is online but quiet between two connection polls
// while still avoiding IP-only identity creation or broad ARP-cache import.
func (l *DeviceTrafficLedger) upgradeKnownProvisionalByNeighbors(ctx context.Context, gatewayIP, interfaceName string, observedAt time.Time) {
	if strings.TrimSpace(interfaceName) == "" {
		return
	}
	neighbors, err := macosnetwork.DiscoverNeighbors(ctx, interfaceName)
	if err != nil {
		return
	}
	macByIP := make(map[string]string, len(neighbors))
	for _, neighbor := range neighbors {
		if neighbor.Interface != "" && neighbor.Interface != interfaceName {
			continue
		}
		ip := normalizeTrafficIP(neighbor.IP)
		mac := normalizeMAC(neighbor.MAC)
		if ip == "" || mac == "" || !sameLANSourceIPv4(ip, gatewayIP) {
			continue
		}
		if previous := macByIP[ip]; previous != "" && previous != mac {
			delete(macByIP, ip)
			continue
		}
		macByIP[ip] = mac
	}
	if len(macByIP) == 0 {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.initialized {
		return
	}
	changed := false
	for oldID, identity := range l.identities {
		if identity.SubjectType != SubjectTypeClient || identity.SupersededBy != "" || !strings.HasPrefix(oldID, "provisional:") {
			continue
		}
		ip := normalizeTrafficIP(identity.IP)
		mac := macByIP[ip]
		if ip == "" || mac == "" || identity.LastSeen.IsZero() || observedAt.Sub(identity.LastSeen) > 30*time.Minute {
			continue
		}
		newID := "mac:" + mac
		if newID == oldID {
			continue
		}
		l.upgradeProvisionalIdentity(oldID, newID, ledgerIdentity{
			DeviceID: newID, SubjectType: SubjectTypeClient, MAC: mac,
			IP: ip, Hostname: identity.Hostname, FirstSeen: identity.FirstSeen,
			LastSeen: identity.LastSeen, Online: identity.Online,
			IdentitySource: "arp_neighbor",
		}, observedAt)
		changed = true
	}
	if !changed {
		return
	}
	_ = l.persistMetadataIfNeeded(observedAt)
	_ = l.persistState()
}

func (l *DeviceTrafficLedger) resolveIdentityID(id string) string {
	current := strings.TrimSpace(id)
	seen := map[string]struct{}{}
	for current != "" {
		if _, exists := seen[current]; exists {
			return current
		}
		seen[current] = struct{}{}
		next, exists := l.identityAliases[current]
		if !exists || strings.TrimSpace(next) == "" {
			return current
		}
		current = strings.TrimSpace(next)
	}
	return id
}

// uniqueProvisionalForIP only upgrades when exactly one unsuperseded
// provisional identity owns the address. An IP match by itself is never used
// to merge two identities; the upgrade is triggered by the newly observed MAC
// lease and an unambiguous, single candidate.
func (l *DeviceTrafficLedger) uniqueProvisionalForIP(ip string) string {
	ip = normalizeTrafficIP(ip)
	if ip == "" {
		return ""
	}
	match := ""
	for id, identity := range l.identities {
		if identity.SubjectType != SubjectTypeClient || identity.SupersededBy != "" || !strings.HasPrefix(id, "provisional:") || identity.IP != ip {
			continue
		}
		if match != "" {
			return ""
		}
		match = id
	}
	return match
}

func (l *DeviceTrafficLedger) upgradeProvisionalIdentity(oldID, newID string, current ledgerIdentity, observedAt time.Time) {
	old, exists := l.identities[oldID]
	if !exists || oldID == newID || old.SupersededBy != "" || l.identityAliases[oldID] != "" {
		return
	}
	// Neither DHCP nor ARP can retroactively identify traffic across a lease change.
	for _, known := range l.identities {
		if known.IP == old.IP && known.MAC != "" && known.MAC != current.MAC {
			return
		}
	}
	if old.IP != current.IP {
		return
	}
	stable := l.identities[newID]
	if stable.DeviceID == "" {
		stable = current
	}
	if stable.FirstSeen.IsZero() || (!old.FirstSeen.IsZero() && old.FirstSeen.Before(stable.FirstSeen)) {
		stable.FirstSeen = old.FirstSeen
	}
	if stable.LastSeen.Before(old.LastSeen) {
		stable.LastSeen = old.LastSeen
	}
	if stable.IP == "" {
		stable.IP = old.IP
	}
	if stable.Hostname == "" {
		stable.Hostname = old.Hostname
	}
	if stable.UserAlias == "" {
		stable.UserAlias = old.UserAlias
	}
	stable.SubjectType = SubjectTypeClient
	stable.DeviceID = newID
	stable.MAC = normalizeMAC(current.MAC)
	stable.Online = current.Online
	if stable.LastSeen.IsZero() {
		stable.LastSeen = observedAt
	}
	if stable.IdentitySource == "" {
		stable.IdentitySource = current.IdentitySource
	}
	l.identities[newID] = stable
	old.SupersededBy = newID
	old.Online = false
	if old.LastSeen.IsZero() {
		old.LastSeen = observedAt
	}
	l.identities[oldID] = old
	l.identityAliases[oldID] = newID
}

func (l *DeviceTrafficLedger) persistMetadataIfNeeded(now time.Time) error {
	if !l.lastMetadataPersist.IsZero() && now.Sub(l.lastMetadataPersist) < deviceLedgerMetadataInterval {
		return nil
	}
	if len(l.identities) == 0 {
		return nil
	}
	var sql strings.Builder
	sql.WriteString("BEGIN IMMEDIATE;\n")
	for _, identity := range l.identities {
		first := identity.FirstSeen
		if first.IsZero() {
			first = now
		}
		last := identity.LastSeen
		if last.IsZero() {
			last = first
		}
		sql.WriteString(fmt.Sprintf("INSERT INTO gateway_devices(device_id,subject_type,mac,ip,hostname,first_seen,last_seen,online,identity_source,user_alias,superseded_by) VALUES(%s,%s,%s,%s,%s,%d,%d,%d,%s,%s,%s) ON CONFLICT(device_id) DO UPDATE SET subject_type=excluded.subject_type,mac=CASE WHEN excluded.mac<>'' THEN excluded.mac ELSE gateway_devices.mac END,ip=CASE WHEN excluded.ip<>'' THEN excluded.ip ELSE gateway_devices.ip END,hostname=CASE WHEN excluded.hostname<>'' THEN excluded.hostname ELSE gateway_devices.hostname END,first_seen=MIN(gateway_devices.first_seen,excluded.first_seen),last_seen=MAX(gateway_devices.last_seen,excluded.last_seen),online=excluded.online,identity_source=excluded.identity_source,user_alias=CASE WHEN excluded.user_alias<>'' THEN excluded.user_alias ELSE gateway_devices.user_alias END,superseded_by=CASE WHEN excluded.superseded_by<>'' THEN excluded.superseded_by ELSE gateway_devices.superseded_by END;\n", sqlQuote(identity.DeviceID), sqlQuote(identity.SubjectType), sqlQuote(identity.MAC), sqlQuote(identity.IP), sqlQuote(sanitizeLedgerText(identity.Hostname)), first.Unix(), last.Unix(), boolInt(identity.Online), sqlQuote(identity.IdentitySource), sqlQuote(sanitizeLedgerText(identity.UserAlias)), sqlQuote(identity.SupersededBy)))
	}
	for oldID, newID := range l.identityAliases {
		sql.WriteString(fmt.Sprintf("INSERT INTO gateway_device_identity_aliases(old_device_id,new_device_id,created_at) VALUES(%s,%s,%d) ON CONFLICT(old_device_id) DO UPDATE SET new_device_id=excluded.new_device_id;\n", sqlQuote(oldID), sqlQuote(newID), now.Unix()))
	}
	sql.WriteString("COMMIT;\n")
	if err := runDeviceLedgerSQLite(context.Background(), l.dbPath, sql.String()); err != nil {
		return err
	}
	l.lastMetadataPersist = now
	return nil
}

func (l *DeviceTrafficLedger) flushPending(now time.Time) error {
	if len(l.pending) == 0 {
		l.lastFlushAt = now
		return nil
	}
	cutoff := now.Add(-deviceLedgerRetention).Unix()
	var sql strings.Builder
	sql.WriteString("BEGIN IMMEDIATE;\n")
	for _, pending := range l.pending {
		sql.WriteString(fmt.Sprintf("INSERT OR IGNORE INTO gateway_traffic_events(event_id,bucket_timestamp,subject_type,subject_id,egress_type,provider_id,download_bytes,upload_bytes,source_revision,accounting_version) VALUES(%s,%d,%s,%s,%s,%s,%d,%d,%s,%d);\n", sqlQuote(pending.EventID), pending.BucketTimestamp, sqlQuote(pending.SubjectType), sqlQuote(pending.SubjectID), sqlQuote(pending.EgressType), sqlQuote(pending.ProviderID), pending.Download, pending.Upload, sqlQuote(pending.EventID), GatewayAccountingVersion))
		sql.WriteString(fmt.Sprintf("INSERT INTO gateway_traffic_buckets(bucket_timestamp,subject_type,subject_id,egress_type,provider_id,download_bytes,upload_bytes,source_revision,accounting_version) SELECT %d,%s,%s,%s,%s,%d,%d,%s,%d WHERE changes()=1 ON CONFLICT(bucket_timestamp,subject_type,subject_id,egress_type,provider_id) DO UPDATE SET download_bytes=gateway_traffic_buckets.download_bytes+excluded.download_bytes,upload_bytes=gateway_traffic_buckets.upload_bytes+excluded.upload_bytes,source_revision=excluded.source_revision,accounting_version=excluded.accounting_version;\n", pending.BucketTimestamp, sqlQuote(pending.SubjectType), sqlQuote(pending.SubjectID), sqlQuote(pending.EgressType), sqlQuote(pending.ProviderID), pending.Download, pending.Upload, sqlQuote(pending.EventID), GatewayAccountingVersion))
	}
	sql.WriteString(fmt.Sprintf("DELETE FROM gateway_traffic_events WHERE bucket_timestamp < %d;\nDELETE FROM gateway_traffic_buckets WHERE bucket_timestamp < %d;\nCOMMIT;\n", cutoff, cutoff))
	if err := runDeviceLedgerSQLite(context.Background(), l.dbPath, sql.String()); err != nil {
		return err
	}
	l.pending = nil
	l.lastFlushAt = now
	return nil
}

func classifyLedgerIdentity(connection mihomo.Connection, leases map[string]ledgerIdentity, status OwnerGatewayStatus, gatewayIP string, localSources map[string]struct{}) ledgerIdentity {
	if isGatewayLocalConnection(connection, gatewayIP, localSources) {
		return ledgerIdentity{DeviceID: HostDeviceID, SubjectType: SubjectTypeHost, DisplayName: "Mac mini", IP: normalizeTrafficIP(gatewayIP), FirstSeen: status.ObservedAt, LastSeen: status.ObservedAt, Online: true, IdentitySource: "gateway_local"}
	}
	sourceIP := normalizeTrafficIP(metadataString(connection.Metadata, "sourceIP"))
	if identity, ok := leases[sourceIP]; ok {
		return identity
	}
	if sameLANSourceIPv4(sourceIP, gatewayIP) {
		return ledgerIdentity{DeviceID: provisionalDeviceID(sourceIP), SubjectType: SubjectTypeClient, DisplayName: "设备 · " + sourceIP, IP: sourceIP, FirstSeen: status.ObservedAt, LastSeen: status.ObservedAt, Online: true, IdentitySource: "observed_traffic"}
	}
	return unattributedIdentity(status)
}

func unattributedIdentity(status OwnerGatewayStatus) ledgerIdentity {
	return ledgerIdentity{DeviceID: SystemUnattributedDeviceID, SubjectType: SubjectTypeSystemUnattributed, DisplayName: "系统 / 未归因", FirstSeen: status.ObservedAt, LastSeen: status.ObservedAt, Online: false, IdentitySource: "system_unattributed"}
}

func classifyLedgerEgress(chains []string, status OwnerGatewayStatus) (string, string) {
	// Mihomo exposes Chains as the selected routing path.  The terminal
	// non-empty element is the final owner decision; an earlier group name is
	// not itself an egress decision.  Looking for DIRECT anywhere in the path
	// could misclassify a proxy path whose group metadata contains a direct
	// fallback.  Record the decision exactly once, at this producer boundary.
	terminal := finalConnectionChain(chains)
	if terminal == "" {
		return EgressTypeUnknown, ""
	}
	if strings.EqualFold(terminal, EgressTypeDirect) || strings.EqualFold(terminal, "PASS") {
		return EgressTypeDirect, ""
	}
	if strings.EqualFold(terminal, "REJECT") || strings.EqualFold(terminal, "REJECT-DROP") {
		return EgressTypeUnknown, ""
	}
	providerID := strings.TrimSpace(status.ProviderID)
	if providerID != "" && providerID != "unknown" && (status.ProviderState == OwnerProviderReady || status.ProviderState == OwnerProviderStarting) {
		return EgressTypeVPN, providerID
	}
	return EgressTypeUnknown, ""
}

func leaseIdentityByIP(devices []OwnerDeviceStatus) map[string]ledgerIdentity {
	result := make(map[string]ledgerIdentity, len(devices))
	ambiguous := map[string]bool{}
	for _, item := range devices {
		ip := normalizeTrafficIP(item.IP)
		if ip == "" && len(item.IPv6s) == 0 {
			continue
		}
		id := ownerDeviceID(item)
		if id == "" {
			continue
		}
		candidate := ledgerIdentity{DeviceID: id, SubjectType: SubjectTypeClient, MAC: normalizeMAC(item.MAC), IP: ip, Hostname: strings.TrimSpace(item.Hostname), FirstSeen: item.LastSeen, LastSeen: item.LastSeen, Online: item.Online, IdentitySource: "dhcp_lease"}
		if item.FirstSeen != nil && !item.FirstSeen.IsZero() {
			candidate.FirstSeen = item.FirstSeen.UTC()
		}
		if current, exists := result[ip]; ip != "" && (!exists || candidate.Online || !current.Online) {
			result[ip] = candidate
		}
		if clientMAC(item.MAC) == "" {
			continue
		}
		for _, raw := range item.IPv6s {
			addr := net.ParseIP(normalizeTrafficIP(raw))
			if addr.To4() != nil || !addr.IsGlobalUnicast() {
				continue
			}
			key := addr.String()
			if other, exists := result[key]; exists && other.DeviceID != id {
				ambiguous[key] = true
				delete(result, key)
			}
			if !ambiguous[key] {
				result[key] = candidate
			}
		}
	}
	return result
}

func mergeLedgerIdentity(previous, current ledgerIdentity) ledgerIdentity {
	if previous.DeviceID == "" {
		return current
	}
	if current.IP != "" {
		previous.IP = current.IP
	}
	if current.MAC != "" {
		previous.MAC = current.MAC
	}
	if current.Hostname != "" {
		previous.Hostname = current.Hostname
	}
	if current.DisplayName != "" {
		previous.DisplayName = current.DisplayName
	}
	if previous.FirstSeen.IsZero() || (!current.FirstSeen.IsZero() && current.FirstSeen.Before(previous.FirstSeen)) {
		previous.FirstSeen = current.FirstSeen
	}
	if current.LastSeen.After(previous.LastSeen) {
		previous.LastSeen = current.LastSeen
	}
	previous.SubjectType = current.SubjectType
	previous.Online = current.Online
	if current.IdentitySource != "" {
		previous.IdentitySource = current.IdentitySource
	}
	return previous
}

func sortLogicalDeviceRows(rows []DeviceTrafficLogicalRow) {
	sort.SliceStable(rows, func(i, j int) bool {
		left := rows[i].Download24h + rows[i].Upload24h
		right := rows[j].Download24h + rows[j].Upload24h
		if left != right {
			return left > right
		}
		if rows[i].Online != rows[j].Online {
			return rows[i].Online
		}
		return rows[i].DisplayName < rows[j].DisplayName
	})
}

func ledgerConnectionKey(connection mihomo.Connection) string {
	id := strings.TrimSpace(connection.ID)
	start := strings.TrimSpace(connection.Start)
	if start == "" {
		return id
	}
	return id + "|" + start
}

func ledgerEventID(session string, sequence uint64, aggregate *ledgerAggregate) string {
	raw := fmt.Sprintf("%s:%d:%s:%s:%s:%s", session, sequence, aggregate.SubjectType, aggregate.SubjectID, aggregate.EgressType, aggregate.ProviderID)
	digest := sha256.Sum256([]byte(raw))
	return session + ":" + strconv.FormatUint(sequence, 10) + ":" + hex.EncodeToString(digest[:8])
}

func ownerDeviceID(item OwnerDeviceStatus) string {
	if mac := normalizeMAC(item.MAC); mac != "" {
		return "mac:" + mac
	}
	if ip := normalizeTrafficIP(item.IP); ip != "" {
		return provisionalDeviceID(ip)
	}
	return ""
}

func provisionalDeviceID(ip string) string {
	digest := sha256.Sum256([]byte("provisional:" + normalizeTrafficIP(ip)))
	return "provisional:" + hex.EncodeToString(digest[:8])
}

func newLedgerSessionID() string {
	var data [16]byte
	if _, err := rand.Read(data[:]); err == nil {
		return hex.EncodeToString(data[:])
	}
	digest := sha256.Sum256([]byte(time.Now().UTC().String()))
	return hex.EncodeToString(digest[:16])
}

func displayNameForLedger(subjectType, ip, hostname string) string {
	if subjectType == SubjectTypeHost {
		return "Mac mini"
	}
	if subjectType == SubjectTypeSystemUnattributed {
		return "系统 / 未归因"
	}
	if value := strings.TrimSpace(hostname); value != "" && value != "*" {
		return value
	}
	if value := normalizeTrafficIP(ip); value != "" {
		return "设备 · " + value
	}
	return "未命名设备"
}

func displayNameForIdentity(identity ledgerIdentity) string {
	if alias := strings.TrimSpace(identity.UserAlias); alias != "" {
		return alias
	}
	return displayNameForLedger(identity.SubjectType, identity.IP, identity.Hostname)
}

func timePointer(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	value = value.UTC()
	return &value
}

func parseUnixTime(value string) time.Time {
	seconds, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || seconds <= 0 {
		return time.Time{}
	}
	return time.Unix(seconds, 0).UTC()
}

func sanitizeLedgerText(value string) string {
	return strings.NewReplacer("\x00", "", "\r", " ", "\n", " ", "\t", " ").Replace(value)
}

func sqlQuote(value string) string {
	return "'" + strings.ReplaceAll(sanitizeLedgerText(value), "'", "''") + "'"
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func runDeviceLedgerSQLite(ctx context.Context, path, sql string) error {
	commandCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	command := exec.CommandContext(commandCtx, deviceLedgerSQLite, "-batch", path)
	command.Stdin = strings.NewReader(sql)
	var stdout bytes.Buffer
	command.Stdout = &stdout
	if err := command.Run(); err != nil {
		if commandCtx.Err() != nil {
			return commandCtx.Err()
		}
		return fmt.Errorf("sqlite command failed")
	}
	return nil
}

func queryDeviceLedgerSQLite(ctx context.Context, path, sql string) ([][]string, error) {
	commandCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	command := exec.CommandContext(commandCtx, deviceLedgerSQLite, "-batch", "-noheader", "-separator", "\t", path)
	command.Stdin = strings.NewReader(sql)
	output, err := command.Output()
	if err != nil {
		if commandCtx.Err() != nil {
			return nil, commandCtx.Err()
		}
		return nil, fmt.Errorf("sqlite query failed")
	}
	lines := strings.Split(strings.TrimSuffix(string(output), "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return nil, nil
	}
	rows := make([][]string, 0, len(lines))
	for _, line := range lines {
		rows = append(rows, strings.Split(line, "\t"))
	}
	return rows, nil
}

func unavailableDeviceTrafficSnapshot(status OwnerGatewayStatus, observedAt time.Time, message string) DeviceTrafficLogicalSnapshot {
	return DeviceTrafficLogicalSnapshot{SchemaVersion: SchemaVersion, GatewaySchema: GatewaySchemaVersion, AccountingVersion: GatewayAccountingVersion, Revision: "unavailable", SampledAt: observedAt, Scope: DeviceTrafficLogicalScope, GatewayState: status.State, AccountingOwner: "VeeeGateway", Devices: []DeviceTrafficLogicalRow{}, ConnectionError: message}
}
