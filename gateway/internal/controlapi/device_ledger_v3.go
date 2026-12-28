package controlapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// AccountingV3Version marks the unified dual-stack IPv4/IPv6 ledger schema.
const AccountingV3Version = 3

// Identity confidence levels for Ledger V3 attribution.
const (
	ConfidenceHigh    = "high"
	ConfidenceMedium  = "medium"
	ConfidenceLow     = "low"
	ConfidenceUnknown = "unknown"
)

// Attribution sources ordered by trust priority:
//  1. mac_exact (reliable MAC association)
//  2. dhcp_lease (DHCP lease + device identity)
//  3. ndp_neighbor (NDP neighbor table within validity TTL)
//  4. ip_history (recent unambiguous historical IP mapping)
//  5. connection_context (trusted connection context)
const (
	AttrSourceMACExact          = "mac_exact"
	AttrSourceDHCPLease         = "dhcp_lease"
	AttrSourceNDPNeighbor       = "ndp_neighbor"
	AttrSourceIPHistory         = "ip_history"
	AttrSourceConnectionContext = "connection_context"
	AttrSourceConflict          = "identity_conflict"
	AttrSourceUnattributed      = "system_unattributed"
	AttrSourceGatewayLocal      = "gateway_local"
)

// TrafficEventV3 is the canonical 15-field unified IPv4/IPv6 accounting event.
type TrafficEventV3 struct {
	EventID            string    `json:"event_id"`
	DeviceID           string    `json:"device_id"`
	MACAddress         string    `json:"mac_address,omitempty"`
	SourceIP           string    `json:"source_ip,omitempty"`
	DestinationIP      string    `json:"destination_ip,omitempty"`
	IPVersion          int       `json:"ip_version"` // 4 or 6 (0 only for legacy migrated rows)
	Protocol           string    `json:"protocol"`
	TrafficDirection   string    `json:"traffic_direction"` // upload, download, bidirectional
	DownloadBytes      int64     `json:"download_bytes"`
	UploadBytes        int64     `json:"upload_bytes"`
	RouteType          string    `json:"route_type"` // VPN, DIRECT, UNKNOWN
	ConnectionID       string    `json:"connection_id"`
	ObservedAt         time.Time `json:"observed_at"`
	IdentityConfidence string    `json:"identity_confidence"`
	AccountingSource   string    `json:"accounting_source"`
	ProviderID         string    `json:"provider_id,omitempty"`
}

// DeviceAddressRecord tracks one IPv4 or IPv6 address associated with a stable device_id.
type DeviceAddressRecord struct {
	DeviceID    string     `json:"device_id"`
	MACAddress  string     `json:"mac_address,omitempty"`
	IP          string     `json:"ip"`
	IPVersion   int        `json:"ip_version"`
	IsTemporary bool       `json:"is_temporary,omitempty"` // RFC 8981 temporary SLAAC address
	Source      string     `json:"source"`
	Confidence  string     `json:"confidence"`
	FirstSeenAt time.Time  `json:"first_seen_at"`
	LastSeenAt  time.Time  `json:"last_seen_at"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	State       string     `json:"state"` // active, expired, pending_conflict, retired
}

// DeviceIdentityRecord holds the stable device entity metadata preserved across
// temporary IPv6 rotations, offline cycles, and alias updates.
type DeviceIdentityRecord struct {
	DeviceID        string `json:"device_id"`
	MACAddress      string `json:"mac_address,omitempty"`
	UserAlias       string `json:"user_alias,omitempty"`
	Hostname        string `json:"hostname,omitempty"`
	PolicyMode      string `json:"policy_mode,omitempty"` // smart_split, direct_only, unmanaged
	ProtectedMesh   bool   `json:"protected_mesh,omitempty"`
	Online          bool   `json:"online"`
	SupersededBy    string `json:"superseded_by,omitempty"`
}

// AttributionEvidence supplies all signals available when attributing a source IP.
type AttributionEvidence struct {
	SourceIP          string
	ObservedMAC       string
	DHCPLeaseDeviceID string
	DHCPLeaseMAC      string
	NDPDeviceID       string
	NDPMAC            string
	NDPValid          bool
	ContextDeviceID   string
	ContextMAC        string
	IsGatewayLocal    bool
	ObservedAt        time.Time
}

// AttributionResult is the resolved identity with explicit confidence and source.
type AttributionResult struct {
	DeviceID           string `json:"device_id"`
	SubjectType        string `json:"subject_type"`
	MACAddress         string `json:"mac_address,omitempty"`
	IdentityConfidence string `json:"identity_confidence"`
	AttributionSource  string `json:"attribution_source"`
	PendingConflict    bool   `json:"pending_conflict,omitempty"`
}

// DeviceAddressRegistry maintains thread-safe multi-address IPv4/IPv6 mappings
// keyed by stable device_id without treating MAC or IP as forever immutable.
type DeviceAddressRegistry struct {
	mu         sync.RWMutex
	devices    map[string]DeviceIdentityRecord
	byIP       map[string][]DeviceAddressRecord // IP -> records (supports reuse & conflict detection)
	byDevice   map[string]map[string]DeviceAddressRecord
	macOwner   map[string]string // MAC -> latest stable device_id
	conflicts  map[string]string // IP -> reason
	defaultTTL time.Duration
}

func NewDeviceAddressRegistry(defaultTTL time.Duration) *DeviceAddressRegistry {
	if defaultTTL <= 0 {
		defaultTTL = 24 * time.Hour
	}
	return &DeviceAddressRegistry{
		devices:    make(map[string]DeviceIdentityRecord),
		byIP:       make(map[string][]DeviceAddressRecord),
		byDevice:   make(map[string]map[string]DeviceAddressRecord),
		macOwner:   make(map[string]string),
		conflicts:  make(map[string]string),
		defaultTTL: defaultTTL,
	}
}

func normalizeCanonicalIP(raw string) (string, int, bool) {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, '%'); idx > 0 {
		s = s[:idx]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.IsValid() {
		return "", 0, false
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	ver := 6
	if addr.Is4() {
		ver = 4
	}
	return addr.String(), ver, true
}

// UpsertDevice registers or updates a stable device while preserving existing
// aliases, manual policies, and Mesh protection flags.
func (r *DeviceAddressRegistry) UpsertDevice(rec DeviceIdentityRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := strings.TrimSpace(rec.DeviceID)
	if id == "" {
		return
	}
	mac := normalizeMAC(rec.MACAddress)
	rec.MACAddress = mac
	if prev, ok := r.devices[id]; ok {
		if rec.UserAlias == "" {
			rec.UserAlias = prev.UserAlias
		}
		if rec.PolicyMode == "" {
			rec.PolicyMode = prev.PolicyMode
		}
		if prev.ProtectedMesh {
			rec.ProtectedMesh = true
		}
		if rec.Hostname == "" {
			rec.Hostname = prev.Hostname
		}
		if rec.MACAddress == "" {
			rec.MACAddress = prev.MACAddress
		}
	}
	r.devices[id] = rec
	if mac != "" {
		r.macOwner[mac] = id
	}
}

// BindAddress associates an IPv4 or IPv6 address (including RFC 8981 temporary
// addresses) with deviceID. If a different active non-expired device currently
// owns the same IP, both entries transition to pending_conflict until resolved.
func (r *DeviceAddressRegistry) BindAddress(deviceID, mac, rawIP, source, confidence string, isTemporary bool, observedAt time.Time, ttl time.Duration) (DeviceAddressRecord, bool) {
	ip, ver, ok := normalizeCanonicalIP(rawIP)
	if !ok || strings.TrimSpace(deviceID) == "" {
		return DeviceAddressRecord{}, false
	}
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	if ttl <= 0 {
		ttl = r.defaultTTL
	}
	exp := observedAt.Add(ttl)
	normMAC := normalizeMAC(mac)

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.devices[deviceID]; !exists {
		r.devices[deviceID] = DeviceIdentityRecord{
			DeviceID:   deviceID,
			MACAddress: normMAC,
			Online:     true,
		}
	}
	if normMAC != "" {
		r.macOwner[normMAC] = deviceID
	}

	// Check for active conflict with another device holding the same IP.
	existing := r.byIP[ip]
	conflict := false
	for i := range existing {
		e := &existing[i]
		if e.DeviceID == deviceID {
			continue
		}
		if e.State == "active" && (e.ExpiresAt == nil || observedAt.Before(*e.ExpiresAt)) {
			// If a newer authoritative lease/MAC arrives after expiry, reuse is allowed;
			// while still active simultaneously, mark both as pending_conflict.
			e.State = "pending_conflict"
			if devMap := r.byDevice[e.DeviceID]; devMap != nil {
				devMap[ip] = *e
			}
			conflict = true
		}
	}

	state := "active"
	if conflict {
		state = "pending_conflict"
		r.conflicts[ip] = "simultaneous_active_owners"
	} else {
		delete(r.conflicts, ip)
	}

	firstSeen := observedAt
	if devMap := r.byDevice[deviceID]; devMap != nil {
		if prev, hasPrev := devMap[ip]; hasPrev && !prev.FirstSeenAt.IsZero() {
			firstSeen = prev.FirstSeenAt
		}
	} else {
		r.byDevice[deviceID] = make(map[string]DeviceAddressRecord)
	}

	rec := DeviceAddressRecord{
		DeviceID:    deviceID,
		MACAddress:  normMAC,
		IP:          ip,
		IPVersion:   ver,
		IsTemporary: isTemporary,
		Source:      source,
		Confidence:  confidence,
		FirstSeenAt: firstSeen,
		LastSeenAt:  observedAt,
		ExpiresAt:   &exp,
		State:       state,
	}
	r.byDevice[deviceID][ip] = rec

	replaced := false
	for i := range existing {
		if existing[i].DeviceID == deviceID {
			existing[i] = rec
			replaced = true
			break
		}
	}
	if !replaced {
		existing = append(existing, rec)
	}
	r.byIP[ip] = existing
	return rec, !conflict
}

// ExpireAddresses retires expired IPv6/IPv4 bindings while keeping historical
// records so past flows retain traceability.
func (r *DeviceAddressRegistry) ExpireAddresses(now time.Time) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	expired := 0
	for ip, list := range r.byIP {
		activeOwners := 0
		for i := range list {
			if list[i].State == "active" && list[i].ExpiresAt != nil && !now.Before(*list[i].ExpiresAt) {
				list[i].State = "expired"
				if m := r.byDevice[list[i].DeviceID]; m != nil {
					m[ip] = list[i]
				}
				expired++
			}
			if list[i].State == "active" || list[i].State == "pending_conflict" {
				activeOwners++
			}
		}
		if activeOwners <= 1 {
			delete(r.conflicts, ip)
		}
		r.byIP[ip] = list
	}
	return expired
}

// ResolveConflict restores unambiguous ownership for an IP after fresh authoritative evidence.
func (r *DeviceAddressRegistry) ResolveConflict(rawIP, winnerDeviceID string, observedAt time.Time) bool {
	ip, _, ok := normalizeCanonicalIP(rawIP)
	if !ok {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.byIP[ip]
	found := false
	for i := range list {
		if list[i].DeviceID == winnerDeviceID {
			list[i].State = "active"
			list[i].LastSeenAt = observedAt
			found = true
		} else if list[i].State == "pending_conflict" || list[i].State == "active" {
			list[i].State = "retired"
		}
		if m := r.byDevice[list[i].DeviceID]; m != nil {
			m[ip] = list[i]
		}
	}
	if found {
		delete(r.conflicts, ip)
		r.byIP[ip] = list
	}
	return found
}

// Attribute implements the strict 5-tier attribution priority:
//  1. Reliable MAC association
//  2. DHCP lease + device identity
//  3. NDP neighbor table within validity TTL
//  4. Existing unambiguous device IP history mapping
//  5. Trusted connection context
// Any active conflict falls back cleanly to SYSTEM_UNATTRIBUTED.
func (r *DeviceAddressRegistry) Attribute(ev AttributionEvidence) AttributionResult {
	if ev.IsGatewayLocal {
		return AttributionResult{
			DeviceID:           HostDeviceID,
			SubjectType:        SubjectTypeHost,
			IdentityConfidence: ConfidenceHigh,
			AttributionSource:  AttrSourceGatewayLocal,
		}
	}
	now := ev.ObservedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	// Check conflict flag on source IP first (never force-attribute conflicted IP).
	ip, _, hasIP := normalizeCanonicalIP(ev.SourceIP)
	if hasIP {
		if _, conflicted := r.conflicts[ip]; conflicted {
			return AttributionResult{
				DeviceID:           SystemUnattributedDeviceID,
				SubjectType:        SubjectTypeSystemUnattributed,
				IdentityConfidence: ConfidenceUnknown,
				AttributionSource:  AttrSourceConflict,
				PendingConflict:    true,
			}
		}
	}

	// Tier 1: Reliable MAC association.
	if mac := normalizeMAC(ev.ObservedMAC); mac != "" {
		if devID, ok := r.macOwner[mac]; ok && devID != "" {
			return AttributionResult{
				DeviceID:           devID,
				SubjectType:        SubjectTypeClient,
				MACAddress:         mac,
				IdentityConfidence: ConfidenceHigh,
				AttributionSource:  AttrSourceMACExact,
			}
		}
	}

	// Tier 2: DHCP lease + device identity.
	if strings.TrimSpace(ev.DHCPLeaseDeviceID) != "" {
		return AttributionResult{
			DeviceID:           strings.TrimSpace(ev.DHCPLeaseDeviceID),
			SubjectType:        SubjectTypeClient,
			MACAddress:         normalizeMAC(ev.DHCPLeaseMAC),
			IdentityConfidence: ConfidenceHigh,
			AttributionSource:  AttrSourceDHCPLease,
		}
	}

	// Tier 3: Valid NDP neighbor table entry.
	if ev.NDPValid && strings.TrimSpace(ev.NDPDeviceID) != "" {
		return AttributionResult{
			DeviceID:           strings.TrimSpace(ev.NDPDeviceID),
			SubjectType:        SubjectTypeClient,
			MACAddress:         normalizeMAC(ev.NDPMAC),
			IdentityConfidence: ConfidenceMedium,
			AttributionSource:  AttrSourceNDPNeighbor,
		}
	}

	// Tier 4: Existing unambiguous active/recent IP history mapping.
	if hasIP {
		var candidate *DeviceAddressRecord
		ambiguous := false
		for i := range r.byIP[ip] {
			rec := &r.byIP[ip][i]
			if rec.State == "pending_conflict" {
				ambiguous = true
				break
			}
			if rec.State == "active" && (rec.ExpiresAt == nil || now.Before(*rec.ExpiresAt)) {
				if candidate != nil && candidate.DeviceID != rec.DeviceID {
					ambiguous = true
					break
				}
				candidate = rec
			}
		}
		if ambiguous {
			return AttributionResult{
				DeviceID:           SystemUnattributedDeviceID,
				SubjectType:        SubjectTypeSystemUnattributed,
				IdentityConfidence: ConfidenceUnknown,
				AttributionSource:  AttrSourceConflict,
				PendingConflict:    true,
			}
		}
		if candidate != nil {
			return AttributionResult{
				DeviceID:           candidate.DeviceID,
				SubjectType:        SubjectTypeClient,
				MACAddress:         candidate.MACAddress,
				IdentityConfidence: ConfidenceMedium,
				AttributionSource:  AttrSourceIPHistory,
			}
		}
	}

	// Tier 5: Trusted connection context.
	if strings.TrimSpace(ev.ContextDeviceID) != "" {
		return AttributionResult{
			DeviceID:           strings.TrimSpace(ev.ContextDeviceID),
			SubjectType:        SubjectTypeClient,
			MACAddress:         normalizeMAC(ev.ContextMAC),
			IdentityConfidence: ConfidenceLow,
			AttributionSource:  AttrSourceConnectionContext,
		}
	}

	return AttributionResult{
		DeviceID:           SystemUnattributedDeviceID,
		SubjectType:        SubjectTypeSystemUnattributed,
		IdentityConfidence: ConfidenceUnknown,
		AttributionSource:  AttrSourceUnattributed,
	}
}

// DeviceIPv6Addresses returns all non-retired IPv6 addresses known for deviceID.
func (r *DeviceAddressRegistry) DeviceIPv6Addresses(deviceID string) []DeviceAddressRecord {
	r.mu.RLock()
	defer r.mu.RUnlock()
	devMap := r.byDevice[deviceID]
	var out []DeviceAddressRecord
	for _, rec := range devMap {
		if rec.IPVersion == 6 && rec.State != "retired" {
			out = append(out, rec)
		}
	}
	return out
}

// DeviceCount returns the count of registered stable device entities.
func (r *DeviceAddressRegistry) DeviceCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.devices)
}

// BuildDeterministicEventID derives a stable idempotent event ID for a single
// logical connection counter delta to guarantee zero double-counting across retries.
func BuildDeterministicEventID(sessionID, connectionID string, seq uint64, ipVersion int, routeType string) string {
	raw := fmt.Sprintf("%s|%s|%d|%d|%s", sessionID, connectionID, seq, ipVersion, routeType)
	sum := sha256.Sum256([]byte(raw))
	return "v3:" + hex.EncodeToString(sum[:12])
}

// ValidateTrafficEventV3 rejects invalid events loudly before persistence.
func ValidateTrafficEventV3(ev TrafficEventV3) error {
	if strings.TrimSpace(ev.EventID) == "" {
		return fmt.Errorf("event_id is required")
	}
	if strings.TrimSpace(ev.DeviceID) == "" {
		return fmt.Errorf("device_id is required")
	}
	if ev.IPVersion != 4 && ev.IPVersion != 6 {
		return fmt.Errorf("ip_version must be 4 or 6 (got %d)", ev.IPVersion)
	}
	switch ev.RouteType {
	case RouteTypeVPN, RouteTypeDIRECT, RouteTypeUNKNOWN:
	default:
		return fmt.Errorf("route_type must be VPN, DIRECT, or UNKNOWN (got %q)", ev.RouteType)
	}
	if ev.DownloadBytes < 0 || ev.UploadBytes < 0 {
		return fmt.Errorf("byte counters must be non-negative")
	}
	switch ev.TrafficDirection {
	case "upload", "download", "bidirectional":
	default:
		return fmt.Errorf("invalid traffic_direction %q", ev.TrafficDirection)
	}
	switch ev.IdentityConfidence {
	case ConfidenceHigh, ConfidenceMedium, ConfidenceLow, ConfidenceUnknown:
	default:
		return fmt.Errorf("invalid identity_confidence %q", ev.IdentityConfidence)
	}
	if strings.TrimSpace(ev.AccountingSource) == "" {
		return fmt.Errorf("accounting_source is required")
	}
	if ev.ObservedAt.IsZero() {
		return fmt.Errorf("observed_at is required")
	}
	return nil
}

// runLedgerV3SQLite executes sqlite3 with -bail so ANY constraint, NOT NULL, or
// syntax error inside BEGIN IMMEDIATE ... COMMIT stops immediately before COMMIT
// and rolls back the entire transaction cleanly.
func runLedgerV3SQLite(ctx context.Context, path, sql string) error {
	commandCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	command := exec.CommandContext(commandCtx, deviceLedgerSQLite, "-batch", "-bail", path)
	command.Stdin = strings.NewReader(sql)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		if commandCtx.Err() != nil {
			return commandCtx.Err()
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			return fmt.Errorf("sqlite v3 command failed: %w", err)
		}
		return fmt.Errorf("sqlite v3 command failed: %s", msg)
	}
	return nil
}

// InsertTrafficEventsV3 persists a batch of V3 events atomically using
// ON CONFLICT(event_id) DO NOTHING (NEVER INSERT OR IGNORE), so CHECK, NOT NULL,
// and type errors fail loudly and roll back the entire transaction.
func InsertTrafficEventsV3(ctx context.Context, dbPath string, events []TrafficEventV3) error {
	if len(events) == 0 {
		return nil
	}
	var sql strings.Builder
	sql.WriteString("PRAGMA foreign_keys=ON;\nBEGIN IMMEDIATE;\n")
	for _, ev := range events {
		if err := ValidateTrafficEventV3(ev); err != nil {
			return err
		}
		bucket := ev.ObservedAt.Truncate(time.Minute).Unix()
		obs := ev.ObservedAt.Unix()
		// Explicit ON CONFLICT(event_id) DO NOTHING ensures ONLY duplicate event_id
		// replays are ignored; CHECK/NOT NULL/type violations raise errors loudly.
		sql.WriteString(fmt.Sprintf(
			"INSERT INTO gateway_traffic_events_v3(event_id,device_id,mac_address,source_ip,destination_ip,ip_version,protocol,traffic_direction,download_bytes,upload_bytes,route_type,connection_id,observed_at,identity_confidence,accounting_source,provider_id) VALUES(%s,%s,%s,%s,%s,%d,%s,%s,%d,%d,%s,%s,%d,%s,%s,%s) ON CONFLICT(event_id) DO NOTHING;\n",
			sqlQuote(ev.EventID), sqlQuote(ev.DeviceID), sqlQuote(ev.MACAddress),
			sqlQuote(ev.SourceIP), sqlQuote(ev.DestinationIP), ev.IPVersion,
			sqlQuote(ev.Protocol), sqlQuote(ev.TrafficDirection),
			ev.DownloadBytes, ev.UploadBytes, sqlQuote(ev.RouteType),
			sqlQuote(ev.ConnectionID), obs, sqlQuote(ev.IdentityConfidence),
			sqlQuote(ev.AccountingSource), sqlQuote(ev.ProviderID),
		))
		sql.WriteString(fmt.Sprintf(
			"INSERT INTO gateway_traffic_buckets_v3(bucket_timestamp,device_id,mac_address,ip_version,route_type,provider_id,download_bytes,upload_bytes,identity_confidence,accounting_source,accounting_version) SELECT %d,%s,%s,%d,%s,%s,%d,%d,%s,%s,%d WHERE changes()=1 ON CONFLICT(bucket_timestamp,device_id,ip_version,route_type,provider_id) DO UPDATE SET download_bytes=gateway_traffic_buckets_v3.download_bytes+excluded.download_bytes,upload_bytes=gateway_traffic_buckets_v3.upload_bytes+excluded.upload_bytes,identity_confidence=CASE WHEN excluded.identity_confidence='high' THEN 'high' ELSE gateway_traffic_buckets_v3.identity_confidence END;\n",
			bucket, sqlQuote(ev.DeviceID), sqlQuote(ev.MACAddress), ev.IPVersion,
			sqlQuote(ev.RouteType), sqlQuote(ev.ProviderID),
			ev.DownloadBytes, ev.UploadBytes, sqlQuote(ev.IdentityConfidence),
			sqlQuote(ev.AccountingSource), AccountingV3Version,
		))
	}
	sql.WriteString("COMMIT;\n")
	return runLedgerV3SQLite(ctx, dbPath, sql.String())
}

// PersistDeviceAddressesV3 persists device IPv4/IPv6 address associations cleanly.
func PersistDeviceAddressesV3(ctx context.Context, dbPath string, records []DeviceAddressRecord) error {
	if len(records) == 0 {
		return nil
	}
	var sql strings.Builder
	sql.WriteString("BEGIN IMMEDIATE;\n")
	for _, rec := range records {
		exp := int64(0)
		if rec.ExpiresAt != nil && !rec.ExpiresAt.IsZero() {
			exp = rec.ExpiresAt.Unix()
		}
		sql.WriteString(fmt.Sprintf(
			"INSERT INTO gateway_device_addresses(device_id,ip,ip_version,mac_address,is_temporary,source,confidence,first_seen_at,last_seen_at,expires_at,state) VALUES(%s,%s,%d,%s,%d,%s,%s,%d,%d,%d,%s) ON CONFLICT(device_id,ip) DO UPDATE SET mac_address=CASE WHEN excluded.mac_address<>'' THEN excluded.mac_address ELSE gateway_device_addresses.mac_address END,is_temporary=excluded.is_temporary,source=excluded.source,confidence=excluded.confidence,first_seen_at=MIN(gateway_device_addresses.first_seen_at,excluded.first_seen_at),last_seen_at=MAX(gateway_device_addresses.last_seen_at,excluded.last_seen_at),expires_at=excluded.expires_at,state=excluded.state;\n",
			sqlQuote(rec.DeviceID), sqlQuote(rec.IP), rec.IPVersion,
			sqlQuote(rec.MACAddress), boolInt(rec.IsTemporary),
			sqlQuote(rec.Source), sqlQuote(rec.Confidence),
			rec.FirstSeenAt.Unix(), rec.LastSeenAt.Unix(), exp, sqlQuote(rec.State),
		))
	}
	sql.WriteString("COMMIT;\n")
	return runLedgerV3SQLite(ctx, dbPath, sql.String())
}
