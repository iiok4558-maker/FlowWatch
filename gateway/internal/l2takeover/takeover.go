package l2takeover

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// ErrRealBPFTakeoverDisabled is returned by the default P1 host backend so no
// test or accidental invocation can emit live BPF ARP/NDP frames in P1.
var ErrRealBPFTakeoverDisabled = errors.New("live BPF L2 takeover backend is disabled in P1")

// TargetHost identifies one LAN client selected for L2 takeover.
type TargetHost struct {
	IPv4 net.IP
	MAC  net.HardwareAddr
}

// PrepareSpec bounds the interface and gateway L2 identities permitted for
// takeover preparation without permitting arbitrary commands or paths.
type PrepareSpec struct {
	Interface  string
	GatewayIP  string
	GatewayMAC string
	RouterIP   string
	RouterMAC  string
}

// Controller is the mockable privilege boundary for selective L2 takeover.
type Controller interface {
	Check() error
	Prepare(PrepareSpec) error
	SyncSelected([]TargetHost) error
	ReleaseAll() error
}

// DisabledController is the P1 fail-safe controller installed by default in
// Gateway Manager so live /dev/bpf* transmission cannot occur before P2.
type DisabledController struct{}

func (DisabledController) Check() error {
	return nil
}

func (DisabledController) Prepare(PrepareSpec) error {
	return ErrRealBPFTakeoverDisabled
}

func (DisabledController) SyncSelected([]TargetHost) error {
	return ErrRealBPFTakeoverDisabled
}

func (DisabledController) ReleaseAll() error {
	return nil
}

// ParseTargetHost validates one IPv4 + 6-octet unicast MAC pair.
func ParseTargetHost(ipStr, macStr string) (TargetHost, error) {
	ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip == nil {
		return TargetHost{}, fmt.Errorf("target IPv4 %q is invalid", ipStr)
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.Equal(net.IPv4bcast) {
		return TargetHost{}, fmt.Errorf("target IPv4 %q is not a unicast LAN host", ipStr)
	}
	mac, err := net.ParseMAC(strings.TrimSpace(macStr))
	if err != nil || len(mac) != 6 {
		return TargetHost{}, fmt.Errorf("target MAC %q is invalid", macStr)
	}
	var allZero, broadcast = true, true
	for _, b := range mac {
		if b != 0x00 {
			allZero = false
		}
		if b != 0xff {
			broadcast = false
		}
	}
	if allZero || broadcast || mac[0]&0x01 == 0x01 {
		return TargetHost{}, fmt.Errorf("target MAC %q must be a unicast address", macStr)
	}
	return TargetHost{IPv4: ip, MAC: mac}, nil
}

// ValidatePrepareSpec ensures L2 preparation parameters are well-formed and
// cannot smuggle invalid interface or protected LAN identities.
func ValidatePrepareSpec(spec PrepareSpec) error {
	iface := strings.TrimSpace(spec.Interface)
	if iface == "" || strings.ContainsAny(iface, " /..\t\r\n;|&$") {
		return fmt.Errorf("l2 takeover interface %q is invalid", spec.Interface)
	}
	if _, err := ParseTargetHost(spec.GatewayIP, spec.GatewayMAC); err != nil {
		return fmt.Errorf("gateway identity invalid: %w", err)
	}
	if spec.RouterIP != "" || spec.RouterMAC != "" {
		if _, err := ParseTargetHost(spec.RouterIP, spec.RouterMAC); err != nil {
			return fmt.Errorf("router identity invalid: %w", err)
		}
	}
	return nil
}
