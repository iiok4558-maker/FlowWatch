package controlapi

// This file contains a deliberately narrow, diagnostic-only view of the
// logical-flow accounting boundary.  It never exposes payloads, URLs, session
// IDs, credentials, or raw rule payloads.  The purpose is to make a real
// routing/egress/accounting investigation reproducible without turning the
// owner boundary into a packet-capture API.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"sort"
	"strings"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/mihomo"
)

// EgressTraceRecord is safe to return through the authenticated owner
// boundary.  DestinationHost is hostname-only and optional; RuleTag is a
// digest of the rule payload.  No field contains a request body or URL path.
type EgressTraceRecord struct {
	Timestamp       time.Time `json:"timestamp"`
	SubjectType     string    `json:"subject_type"`
	SubjectID       string    `json:"subject_id"`
	FlowIDHash      string    `json:"flow_id_hash"`
	NetworkProtocol string    `json:"network_protocol,omitempty"`
	RuleClass       string    `json:"rule_class,omitempty"`
	RuleTag         string    `json:"rule_tag,omitempty"`
	DestinationHost string    `json:"destination_host,omitempty"`
	FinalDecision   string    `json:"final_decision"`
	ActualOutbound  string    `json:"actual_outbound"`
	ProviderID      string    `json:"provider_id,omitempty"`
	LedgerEgress    string    `json:"ledger_egress"`
	DownloadDelta   int64     `json:"download_delta"`
	UploadDelta     int64     `json:"upload_delta"`
}

func (l *DeviceTrafficLedger) buildEgressTraceRecords(status OwnerGatewayStatus, cfg config.Config, snapshot mihomo.ConnectionsSnapshot, sampledAt time.Time) []EgressTraceRecord {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.ensure(context.Background()); err != nil {
		return nil
	}
	if sampledAt.IsZero() {
		sampledAt = time.Now().UTC()
	}
	localSources := gatewayLocalSourceIPs(snapshot, cfg.Gateway.LANIP, cfg.Transparent.TUNDevice)
	leaseByIP := leaseIdentityByIP(status.Devices)
	elapsed := sampledAt.Sub(l.lastSampleAt)
	baselineValid := !l.lastSampleAt.IsZero() && elapsed > 0 && elapsed <= deviceLedgerMaxSampleGap
	traces := make([]EgressTraceRecord, 0, len(snapshot.Connections))
	for _, connection := range snapshot.Connections {
		id := strings.TrimSpace(connection.ID)
		if id == "" {
			continue
		}
		identity := classifyLedgerIdentity(connection, leaseByIP, status, cfg.Gateway.LANIP, localSources)
		egressType, providerID := classifyLedgerEgress(connection.Chains, status)
		signature := identity.SubjectType + "|" + identity.DeviceID + "|" + egressType + "|" + providerID
		downloadDelta, uploadDelta := int64(0), int64(0)
		if baselineValid {
			if previous, exists := l.baselines[ledgerConnectionKey(connection)]; exists && previous.Signature == signature {
				downloadDelta = counterDelta(connection.Download, previous.Download)
				uploadDelta = counterDelta(connection.Upload, previous.Upload)
			}
		}
		terminal := finalConnectionChain(connection.Chains)
		traces = append(traces, EgressTraceRecord{
			Timestamp:       sampledAt.UTC(),
			SubjectType:     identity.SubjectType,
			SubjectID:       identity.DeviceID,
			FlowIDHash:      shortFlowHash(connection.ID, connection.Start),
			NetworkProtocol: traceProtocol(connection.Metadata),
			RuleClass:       sanitizeTraceToken(connection.Rule),
			RuleTag:         tracePayloadTag(connection.RulePayload),
			DestinationHost: sanitizedDestinationHost(connection.Metadata),
			FinalDecision:   sanitizeTraceToken(terminal),
			ActualOutbound:  actualOutboundForTrace(egressType, providerID),
			ProviderID:      providerID,
			LedgerEgress:    egressType,
			DownloadDelta:   downloadDelta,
			UploadDelta:     uploadDelta,
		})
	}
	sort.SliceStable(traces, func(i, j int) bool {
		if traces[i].SubjectID != traces[j].SubjectID {
			return traces[i].SubjectID < traces[j].SubjectID
		}
		return traces[i].FlowIDHash < traces[j].FlowIDHash
	})
	return traces
}

func finalConnectionChain(chains []string) string {
	for index := len(chains) - 1; index >= 0; index-- {
		if value := strings.TrimSpace(chains[index]); value != "" {
			return value
		}
	}
	return ""
}

func actualOutboundForTrace(egressType, providerID string) string {
	switch egressType {
	case EgressTypeDirect:
		return EgressTypeDirect
	case EgressTypeVPN:
		if providerID != "" {
			return EgressTypeVPN + ":" + providerID
		}
		return EgressTypeVPN
	default:
		return EgressTypeUnknown
	}
}

func shortFlowHash(id, start string) string {
	digest := sha256.Sum256([]byte(strings.TrimSpace(id) + "|" + strings.TrimSpace(start)))
	return hex.EncodeToString(digest[:8])
}

func tracePayloadTag(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:8])
}

func traceProtocol(metadata map[string]any) string {
	for _, key := range []string{"network", "protocol", "type"} {
		if value := sanitizeTraceToken(metadataString(metadata, key)); value != "" {
			return strings.ToUpper(value)
		}
	}
	return ""
}

func sanitizedDestinationHost(metadata map[string]any) string {
	value := strings.TrimSpace(metadataString(metadata, "host"))
	if value == "" {
		value = strings.TrimSpace(metadataString(metadata, "destinationHost"))
	}
	if value == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	if index := strings.IndexAny(value, "/?#"); index >= 0 {
		value = value[:index]
	}
	value = strings.Trim(strings.ToLower(strings.TrimSpace(value)), "[]")
	if len(value) == 0 || len(value) > 253 || net.ParseIP(value) != nil {
		return ""
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			continue
		}
		return ""
	}
	return value
}

func sanitizeTraceToken(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 96 {
		value = value[:96]
	}
	var builder strings.Builder
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("._-:/ ", r) {
			builder.WriteRune(r)
		}
	}
	return strings.TrimSpace(builder.String())
}
