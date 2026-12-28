package controlapi

import (
	"context"
	"strings"
	"sync"
	"time"

	"open-mihomo-gateway/internal/mihomo"
)

type ingestConnBaseline struct {
	Upload   int64
	Download int64
	Info     mihomo.Connection
}

// LedgerV3Ingestor bridges real Mihomo /connections snapshots to R3.1 Ledger V3
// (DeviceAddressRegistry + ClassifyConnectionRoute + InsertTrafficEventsV3).
// It handles both active-session deltas and closed-connection final tracking
// with deterministic idempotent event IDs (zero double-counting).
type LedgerV3Ingestor struct {
	mu           sync.Mutex
	sessionID    string
	seq          uint64
	registry     *DeviceAddressRegistry
	baselines    map[string]ingestConnBaseline
	lastSampleAt time.Time
}

func NewLedgerV3Ingestor(sessionID string, registry *DeviceAddressRegistry) *LedgerV3Ingestor {
	if registry == nil {
		registry = NewDeviceAddressRegistry(24 * time.Hour)
	}
	if strings.TrimSpace(sessionID) == "" {
		sessionID = newLedgerSessionID()
	}
	return &LedgerV3Ingestor{
		sessionID: sessionID,
		registry:  registry,
		baselines: make(map[string]ingestConnBaseline),
	}
}

// IngestResult reports the produced V3 events and honest measurement state.
type IngestResult struct {
	Events           []TrafficEventV3 `json:"events"`
	MeasurementState string           `json:"measurement_state"`
	IPv4Bytes        int64            `json:"ipv4_bytes"`
	IPv6Bytes        int64            `json:"ipv6_bytes"`
	VPNBytes         int64            `json:"vpn_bytes"`
	DirectBytes      int64            `json:"direct_bytes"`
	UnknownBytes     int64            `json:"unknown_bytes"`
}

// IngestOptions supplies runtime evidence without guessing VPN capability.
type IngestOptions struct {
	SourceAvailable      bool
	HasIPv6BypassGap     bool
	ProviderID           string
	ProviderReady        bool
	ProviderIPv6Verified bool
	FailClosedArmed      bool
	GatewayLocalIPs      map[string]bool
	ObservedAt           time.Time
	EvidenceByIP         map[string]AttributionEvidence
	ProxyRequestedByDev  map[string]bool
}

// IngestSnapshot converts one Mihomo /connections snapshot into idempotent
// TrafficEventV3 deltas and updates the measurement state honestly.
func (ing *LedgerV3Ingestor) IngestSnapshot(snapshot mihomo.ConnectionsSnapshot, opts IngestOptions) IngestResult {
	ing.mu.Lock()
	defer ing.mu.Unlock()

	now := opts.ObservedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !opts.SourceAvailable {
		return IngestResult{MeasurementState: MeasurementStateUnavailable}
	}

	current := make(map[string]ingestConnBaseline, len(snapshot.Connections))
	var events []TrafficEventV3
	var totalBytes int64
	res := IngestResult{}

	ing.seq++
	sampleSeq := ing.seq

	for _, conn := range snapshot.Connections {
		key := ledgerConnectionKey(conn)
		if key == "" {
			continue
		}
		info := mihomo.InspectConnectionEgress(conn)
		if info.IPVersion == 0 {
			continue
		}
		curUL := nonnegativeBytes(info.Upload)
		curDL := nonnegativeBytes(info.Download)
		current[key] = ingestConnBaseline{Upload: curUL, Download: curDL, Info: conn}

		var deltaUL, deltaDL int64
		if prev, exists := ing.baselines[key]; exists {
			deltaUL = counterDelta(curUL, prev.Upload)
			deltaDL = counterDelta(curDL, prev.Download)
		} else if !ing.lastSampleAt.IsZero() {
			// New connection observed after baseline initialization: capture initial bytes.
			deltaUL = curUL
			deltaDL = curDL
		}
		if deltaUL == 0 && deltaDL == 0 {
			continue
		}

		attrEv := AttributionEvidence{
			SourceIP:       info.SourceIP,
			IsGatewayLocal: opts.GatewayLocalIPs[info.SourceIP],
			ObservedAt:     now,
		}
		if extra, ok := opts.EvidenceByIP[info.SourceIP]; ok {
			extra.SourceIP = info.SourceIP
			if extra.ObservedAt.IsZero() {
				extra.ObservedAt = now
			}
			attrEv = extra
		}
		attr := ing.registry.Attribute(attrEv)
		identityOK := attr.SubjectType != SubjectTypeSystemUnattributed && !attr.PendingConflict
		proxyRequested := opts.ProxyRequestedByDev[attr.DeviceID]

		route := ClassifyConnectionRoute(
			conn,
			identityOK,
			opts.ProviderID,
			opts.ProviderReady,
			opts.ProviderIPv6Verified,
			proxyRequested,
			opts.FailClosedArmed,
		)

		dir := "bidirectional"
		if deltaUL > 0 && deltaDL == 0 {
			dir = "upload"
		} else if deltaDL > 0 && deltaUL == 0 {
			dir = "download"
		}

		ev := TrafficEventV3{
			EventID:            BuildDeterministicEventID(ing.sessionID, key, sampleSeq, info.IPVersion, route.RouteType),
			DeviceID:           attr.DeviceID,
			MACAddress:         attr.MACAddress,
			SourceIP:           info.SourceIP,
			DestinationIP:      info.DestinationIP,
			IPVersion:          info.IPVersion,
			Protocol:           info.Protocol,
			TrafficDirection:   dir,
			DownloadBytes:      deltaDL,
			UploadBytes:        deltaUL,
			RouteType:          route.RouteType,
			ConnectionID:       info.ConnectionID,
			ObservedAt:         now,
			IdentityConfidence: attr.IdentityConfidence,
			AccountingSource:   "mihomo_connections",
			ProviderID:         route.ProviderID,
		}
		events = append(events, ev)

		sum := deltaUL + deltaDL
		totalBytes += sum
		if info.IPVersion == 4 {
			res.IPv4Bytes += sum
		} else {
			res.IPv6Bytes += sum
		}
		switch route.RouteType {
		case RouteTypeVPN:
			res.VPNBytes += sum
		case RouteTypeDIRECT:
			res.DirectBytes += sum
		default:
			res.UnknownBytes += sum
		}
	}

	ing.baselines = current
	ing.lastSampleAt = now
	res.Events = events
	res.MeasurementState = DetermineMeasurementState(MeasurementInput{
		CollectorRunning:   true,
		SourceAvailable:    true,
		HasIPv6BypassGap:   opts.HasIPv6BypassGap,
		SampleObserved:     true,
		TotalBytesInWindow: totalBytes,
	})
	return res
}

// IngestAndPersist runs one sample cycle and persists resulting V3 events atomically.
func (ing *LedgerV3Ingestor) IngestAndPersist(ctx context.Context, dbPath string, snapshot mihomo.ConnectionsSnapshot, opts IngestOptions) (IngestResult, error) {
	res := ing.IngestSnapshot(snapshot, opts)
	if len(res.Events) > 0 {
		if err := InsertTrafficEventsV3(ctx, dbPath, res.Events); err != nil {
			return res, err
		}
	}
	return res, nil
}
