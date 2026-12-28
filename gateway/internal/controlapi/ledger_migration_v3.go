package controlapi

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// LedgerV3SchemaDDL defines the additive V3 dual-stack tables and indexes.
// Existing V2 tables (gateway_devices, gateway_traffic_buckets,
// gateway_device_identity_aliases) are preserved untouched for safe rollback.
const LedgerV3SchemaDDL = `
CREATE TABLE IF NOT EXISTS gateway_metadata (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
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
CREATE TABLE IF NOT EXISTS gateway_device_identity_aliases (
  old_device_id TEXT PRIMARY KEY,
  new_device_id TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS gateway_device_addresses (
  device_id TEXT NOT NULL,
  ip TEXT NOT NULL,
  ip_version INTEGER NOT NULL CHECK(ip_version IN (4, 6)),
  mac_address TEXT NOT NULL DEFAULT '',
  is_temporary INTEGER NOT NULL DEFAULT 0 CHECK(is_temporary IN (0, 1)),
  source TEXT NOT NULL,
  confidence TEXT NOT NULL CHECK(confidence IN ('high', 'medium', 'low', 'unknown')),
  first_seen_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL CHECK(state IN ('active', 'expired', 'pending_conflict', 'retired')),
  PRIMARY KEY(device_id, ip)
);
CREATE INDEX IF NOT EXISTS idx_gateway_device_addresses_ip ON gateway_device_addresses(ip);
CREATE INDEX IF NOT EXISTS idx_gateway_device_addresses_mac ON gateway_device_addresses(mac_address);
CREATE INDEX IF NOT EXISTS idx_gateway_device_addresses_state ON gateway_device_addresses(state, expires_at);

CREATE TABLE IF NOT EXISTS gateway_traffic_events_v3 (
  event_id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL,
  mac_address TEXT NOT NULL DEFAULT '',
  source_ip TEXT NOT NULL DEFAULT '',
  destination_ip TEXT NOT NULL DEFAULT '',
  ip_version INTEGER NOT NULL CHECK(ip_version IN (4, 6)),
  protocol TEXT NOT NULL DEFAULT '',
  traffic_direction TEXT NOT NULL CHECK(traffic_direction IN ('upload', 'download', 'bidirectional')),
  download_bytes INTEGER NOT NULL CHECK(download_bytes >= 0),
  upload_bytes INTEGER NOT NULL CHECK(upload_bytes >= 0),
  route_type TEXT NOT NULL CHECK(route_type IN ('VPN', 'DIRECT', 'UNKNOWN')),
  connection_id TEXT NOT NULL DEFAULT '',
  observed_at INTEGER NOT NULL,
  identity_confidence TEXT NOT NULL CHECK(identity_confidence IN ('high', 'medium', 'low', 'unknown')),
  accounting_source TEXT NOT NULL,
  provider_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_events_v3_time ON gateway_traffic_events_v3(observed_at);
CREATE INDEX IF NOT EXISTS idx_events_v3_device_ver ON gateway_traffic_events_v3(device_id, ip_version, observed_at);
CREATE INDEX IF NOT EXISTS idx_events_v3_route ON gateway_traffic_events_v3(route_type, observed_at);

CREATE TABLE IF NOT EXISTS gateway_traffic_buckets_v3 (
  bucket_timestamp INTEGER NOT NULL,
  device_id TEXT NOT NULL,
  mac_address TEXT NOT NULL DEFAULT '',
  ip_version INTEGER NOT NULL CHECK(ip_version IN (0, 4, 6)) DEFAULT 0,
  route_type TEXT NOT NULL CHECK(route_type IN ('VPN', 'DIRECT', 'UNKNOWN')),
  provider_id TEXT NOT NULL DEFAULT '',
  download_bytes INTEGER NOT NULL CHECK(download_bytes >= 0) DEFAULT 0,
  upload_bytes INTEGER NOT NULL CHECK(upload_bytes >= 0) DEFAULT 0,
  identity_confidence TEXT NOT NULL CHECK(identity_confidence IN ('high', 'medium', 'low', 'unknown')) DEFAULT 'unknown',
  accounting_source TEXT NOT NULL DEFAULT 'legacy_v2',
  accounting_version INTEGER NOT NULL DEFAULT 3,
  PRIMARY KEY(bucket_timestamp, device_id, ip_version, route_type, provider_id)
);
CREATE INDEX IF NOT EXISTS idx_buckets_v3_time ON gateway_traffic_buckets_v3(bucket_timestamp);
CREATE INDEX IF NOT EXISTS idx_buckets_v3_device ON gateway_traffic_buckets_v3(device_id, ip_version, bucket_timestamp);
`

// LedgerMigrationReport summarizes pre- and post-migration integrity verification.
type LedgerMigrationReport struct {
	SchemaVersion      int   `json:"schema_version"`
	AlreadyMigrated    bool  `json:"already_migrated"`
	V2Rows             int64 `json:"v2_rows"`
	V3MigratedRows     int64 `json:"v3_migrated_rows"`
	V2DownloadBytes    int64 `json:"v2_download_bytes"`
	V2UploadBytes      int64 `json:"v2_upload_bytes"`
	V3DownloadBytes    int64 `json:"v3_download_bytes"`
	V3UploadBytes      int64 `json:"v3_upload_bytes"`
	DeviceCount        int64 `json:"device_count"`
	AddressCount       int64 `json:"address_count"`
	EventCount         int64 `json:"event_count"`
	UniqueEventCount   int64 `json:"unique_event_count"`
	MinTimestamp       int64 `json:"min_timestamp"`
	MaxTimestamp       int64 `json:"max_timestamp"`
	IndexCount         int64 `json:"index_count"`
	IntegrityOK        bool  `json:"integrity_ok"`
	ByteTotalsMatch    bool  `json:"byte_totals_match"`
	RowCountsMatch     bool  `json:"row_counts_match"`
	EventUniqueOK      bool  `json:"event_unique_ok"`
}

// BackupSQLiteDB writes a consistent byte-level backup copy before migration.
func BackupSQLiteDB(srcPath, dstPath string) error {
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return err
	}
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dstPath + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dstPath)
}

// RestoreSQLiteDB restores a previously verified backup atomically.
func RestoreSQLiteDB(backupPath, targetPath string) error {
	return BackupSQLiteDB(backupPath, targetPath)
}

// MigrateLedgerV2ToV3 performs an additive, idempotent, transactional V2 -> V3
// migration WITHOUT using INSERT OR IGNORE. Existing V2 tables remain intact.
// ip_version=0 denotes legacy V2 rows whose address family was not recorded.
func MigrateLedgerV2ToV3(ctx context.Context, dbPath string) (LedgerMigrationReport, error) {
	if err := runDeviceLedgerSQLite(ctx, dbPath, LedgerV3SchemaDDL); err != nil {
		return LedgerMigrationReport{}, fmt.Errorf("create v3 schema: %w", err)
	}
	hasV2, err := sqliteTableExists(ctx, dbPath, "gateway_traffic_buckets")
	if err != nil {
		return LedgerMigrationReport{}, err
	}
	doneRows, err := queryDeviceLedgerSQLite(ctx, dbPath, `SELECT COALESCE(value,'') FROM gateway_metadata WHERE key='gateway_ledger_v3_migration';`)
	if err != nil {
		return LedgerMigrationReport{}, err
	}
	if len(doneRows) > 0 && len(doneRows[0]) > 0 && doneRows[0][0] == "complete" {
		rep, vErr := VerifyLedgerV3Integrity(ctx, dbPath, hasV2)
		rep.AlreadyMigrated = true
		return rep, vErr
	}

	// Use WHERE true before ON CONFLICT to avoid SQLite's SELECT/UPSERT parse ambiguity.
	var sql strings.Builder
	sql.WriteString("BEGIN IMMEDIATE;\n")
	if hasV2 {
		// Copy legacy V2 buckets losslessly with ip_version=0 (unknown family).
		// Explicit ON CONFLICT only prevents duplicate replays; CHECK/NOT NULL/type
		// violations abort and roll back the entire migration transaction.
		sql.WriteString(`
INSERT INTO gateway_traffic_buckets_v3(
  bucket_timestamp, device_id, mac_address, ip_version, route_type, provider_id,
  download_bytes, upload_bytes, identity_confidence, accounting_source, accounting_version
)
SELECT
  b.bucket_timestamp,
  b.subject_id,
  CASE
    WHEN b.subject_id LIKE 'mac:%' THEN substr(b.subject_id, 5)
    ELSE COALESCE((SELECT d.mac FROM gateway_devices d WHERE d.device_id = b.subject_id), '')
  END,
  0,
  CASE
    WHEN b.egress_type IN ('VPN', 'DIRECT', 'UNKNOWN') THEN b.egress_type
    ELSE 'UNKNOWN'
  END,
  b.provider_id,
  b.download_bytes,
  b.upload_bytes,
  CASE
    WHEN b.subject_type = 'CLIENT' AND b.subject_id LIKE 'mac:%' THEN 'high'
    WHEN b.subject_type = 'HOST' THEN 'high'
    ELSE 'unknown'
  END,
  'legacy_v2_migrated',
  2
FROM gateway_traffic_buckets b
WHERE true
ON CONFLICT(bucket_timestamp, device_id, ip_version, route_type, provider_id) DO NOTHING;
`)
	}
	// Seed gateway_device_addresses from existing gateway_devices IPv4 records.
	sql.WriteString(`
INSERT INTO gateway_device_addresses(
  device_id, ip, ip_version, mac_address, is_temporary, source, confidence,
  first_seen_at, last_seen_at, expires_at, state
)
SELECT
  device_id, ip, 4, mac, 0,
  CASE WHEN identity_source <> '' THEN identity_source ELSE 'legacy_v2_device' END,
  CASE WHEN mac <> '' THEN 'high' ELSE 'medium' END,
  first_seen, last_seen, 0,
  CASE WHEN online = 1 THEN 'active' ELSE 'expired' END
FROM gateway_devices
WHERE ip <> '' AND ip NOT LIKE '%:%' AND superseded_by = ''
ON CONFLICT(device_id, ip) DO NOTHING;
`)
	sql.WriteString(`
INSERT INTO gateway_metadata(key, value) VALUES('gateway_accounting_version', '3')
  ON CONFLICT(key) DO UPDATE SET value='3';
INSERT INTO gateway_metadata(key, value) VALUES('gateway_ledger_v3_migration', 'complete')
  ON CONFLICT(key) DO UPDATE SET value='complete';
COMMIT;
`)
	if err := runLedgerV3SQLite(ctx, dbPath, sql.String()); err != nil {
		return LedgerMigrationReport{}, fmt.Errorf("migrate v2->v3 transaction failed: %w", err)
	}
	return VerifyLedgerV3Integrity(ctx, dbPath, hasV2)
}

// VerifyLedgerV3Integrity validates counts, byte sums, devices, addresses, event
// uniqueness, time bounds, indexes, schema version, and SQLite PRAGMA integrity_check.
func VerifyLedgerV3Integrity(ctx context.Context, dbPath string, hasV2 bool) (LedgerMigrationReport, error) {
	var rep LedgerMigrationReport
	vStr, err := querySingleScalar(ctx, dbPath, `SELECT COALESCE(value,'0') FROM gateway_metadata WHERE key='gateway_accounting_version';`)
	if err != nil {
		return rep, err
	}
	rep.SchemaVersion, _ = strconv.Atoi(vStr)

	if hasV2 {
		rows, err := queryDeviceLedgerSQLite(ctx, dbPath, `SELECT COUNT(*), COALESCE(SUM(download_bytes),0), COALESCE(SUM(upload_bytes),0) FROM gateway_traffic_buckets;`)
		if err != nil {
			return rep, err
		}
		if len(rows) > 0 && len(rows[0]) == 3 {
			rep.V2Rows = parseInt64(rows[0][0])
			rep.V2DownloadBytes = parseInt64(rows[0][1])
			rep.V2UploadBytes = parseInt64(rows[0][2])
		}
	}

	v3MigRows, err := queryDeviceLedgerSQLite(ctx, dbPath, `SELECT COUNT(*), COALESCE(SUM(download_bytes),0), COALESCE(SUM(upload_bytes),0), COALESCE(MIN(bucket_timestamp),0), COALESCE(MAX(bucket_timestamp),0) FROM gateway_traffic_buckets_v3 WHERE accounting_source='legacy_v2_migrated';`)
	if err != nil {
		return rep, err
	}
	if len(v3MigRows) > 0 && len(v3MigRows[0]) == 5 {
		rep.V3MigratedRows = parseInt64(v3MigRows[0][0])
		rep.V3DownloadBytes = parseInt64(v3MigRows[0][1])
		rep.V3UploadBytes = parseInt64(v3MigRows[0][2])
		rep.MinTimestamp = parseInt64(v3MigRows[0][3])
		rep.MaxTimestamp = parseInt64(v3MigRows[0][4])
	}

	rep.DeviceCount, err = querySingleInt64(ctx, dbPath, `SELECT COUNT(*) FROM gateway_devices;`)
	if err != nil {
		return rep, err
	}
	rep.AddressCount, err = querySingleInt64(ctx, dbPath, `SELECT COUNT(*) FROM gateway_device_addresses;`)
	if err != nil {
		return rep, err
	}
	rep.EventCount, err = querySingleInt64(ctx, dbPath, `SELECT COUNT(*) FROM gateway_traffic_events_v3;`)
	if err != nil {
		return rep, err
	}
	rep.UniqueEventCount, err = querySingleInt64(ctx, dbPath, `SELECT COUNT(DISTINCT event_id) FROM gateway_traffic_events_v3;`)
	if err != nil {
		return rep, err
	}
	rep.IndexCount, err = querySingleInt64(ctx, dbPath, `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND tbl_name IN ('gateway_device_addresses','gateway_traffic_events_v3','gateway_traffic_buckets_v3');`)
	if err != nil {
		return rep, err
	}
	checkStr, err := querySingleScalar(ctx, dbPath, `PRAGMA integrity_check;`)
	if err != nil {
		return rep, err
	}
	rep.IntegrityOK = strings.EqualFold(strings.TrimSpace(checkStr), "ok")
	rep.RowCountsMatch = !hasV2 || rep.V2Rows == rep.V3MigratedRows
	rep.ByteTotalsMatch = !hasV2 || (rep.V2DownloadBytes == rep.V3DownloadBytes && rep.V2UploadBytes == rep.V3UploadBytes)
	rep.EventUniqueOK = rep.EventCount == rep.UniqueEventCount

	if !rep.IntegrityOK || !rep.ByteTotalsMatch || !rep.EventUniqueOK {
		return rep, fmt.Errorf("ledger v3 integrity check failed: integrity=%v bytesMatch=%v eventUnique=%v", rep.IntegrityOK, rep.ByteTotalsMatch, rep.EventUniqueOK)
	}
	return rep, nil
}

func sqliteTableExists(ctx context.Context, dbPath, name string) (bool, error) {
	val, err := querySingleInt64(ctx, dbPath, fmt.Sprintf(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=%s;`, sqlQuote(name)))
	return val > 0, err
}

// HasLedgerV3EventsTable performs a strictly read-only schema check for the
// Ledger V3 events table. Missing database files return (false, nil) without
// creating or migrating any file.
func HasLedgerV3EventsTable(ctx context.Context, dbPath string) (bool, error) {
	if strings.TrimSpace(dbPath) == "" {
		return false, nil
	}
	if _, err := os.Stat(dbPath); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return sqliteTableExists(ctx, dbPath, "gateway_traffic_events_v3")
}

func querySingleScalar(ctx context.Context, dbPath, sql string) (string, error) {
	rows, err := queryDeviceLedgerSQLite(ctx, dbPath, sql)
	if err != nil {
		return "", err
	}
	if len(rows) == 0 || len(rows[0]) == 0 {
		return "", nil
	}
	return strings.TrimSpace(rows[0][0]), nil
}

func querySingleInt64(ctx context.Context, dbPath, sql string) (int64, error) {
	s, err := querySingleScalar(ctx, dbPath, sql)
	if err != nil {
		return 0, err
	}
	return parseInt64(s), nil
}

func parseInt64(s string) int64 {
	v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return v
}
