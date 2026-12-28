package routeradapter

import (
	"context"
	"errors"
)

var (
	ErrAuthFailed  = errors.New("router authentication failed")
	ErrUnavailable = errors.New("router unavailable")
	ErrMismatch    = errors.New("router identity mismatch")
)

type Adapter interface {
	Probe(context.Context, string) error
	Login(context.Context, string) error
	ReadSnapshot(context.Context) (Snapshot, error)
	ApplyGateway(context.Context, ApplyPlan) error
	RestoreSnapshot(context.Context, Snapshot) error
}
type DHCPConfig struct{ Start, End, Gateway, DNS, DNS2 string }
type ClientEntry struct {
	Hostname, MAC, IP, IPv6 string
	Online, IsMeshNode      bool
	Source                  string
}
type IPv6Config struct {
	Status, LAN, Gateway string
	CustomGateway        bool
}
type Snapshot struct {
	Model, Firmware, Router, MAC, WAN string
	DHCP                              DHCPConfig
	DNSKey, DNS2Key                   string
	StartKey, EndKey                  string
	Clients                           []ClientEntry
	IPv6                              IPv6Config
}
type ApplyPlan struct {
	Before  Snapshot
	Gateway string
}
