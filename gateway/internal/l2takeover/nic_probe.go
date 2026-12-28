package l2takeover

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	// MaxBPFDevices bounds dynamic scanning across /dev/bpf0 .. /dev/bpf255.
	MaxBPFDevices = 256

	// NarrowFilterSnapLen limits BPF packet capture to L2 + ARP / NDP headers.
	NarrowFilterSnapLen = 1600
)

var (
	ErrBPFPermissionDenied     = errors.New("permission denied opening /dev/bpf* devices (requires root)")
	ErrNoAvailableBPF          = errors.New("no available /dev/bpf0..255 device found")
	ErrPromiscuousModeDetected = errors.New("interface entered promiscuous mode")
	ErrNarrowFilterRejected    = errors.New("BPF filter is not acceptably narrow")
)

// BPFInsn is a platform-neutral classic BPF instruction matching syscall.BpfInsn.
type BPFInsn struct {
	Code uint16 `json:"code"`
	Jt   uint8  `json:"jt"`
	Jf   uint8  `json:"jf"`
	K    uint32 `json:"k"`
}

// InterfaceLinkState captures kernel interface flags and active physical media state.
type InterfaceLinkState struct {
	Interface   string    `json:"interface"`
	MAC         string    `json:"mac,omitempty"`
	MTU         int       `json:"mtu"`
	Up          bool      `json:"up"`
	Running     bool      `json:"running"`
	Promiscuous bool      `json:"promiscuous"`
	MediaValid  bool      `json:"media_valid"`
	LinkActive  bool      `json:"link_active"`
	ObservedAt  time.Time `json:"observed_at"`
}

// ProbeReport summarizes P2-A NIC + BPF capability verification without
// transmitting any L2 frames or mutating PF, sysctl, or host routes.
type ProbeReport struct {
	Interface             string               `json:"interface"`
	BPFDevice             string               `json:"bpf_device"`
	RebindBPFDevice       string               `json:"rebind_bpf_device"`
	BPFVersionMajor       uint16               `json:"bpf_version_major"`
	BPFVersionMinor       uint16               `json:"bpf_version_minor"`
	BPFBufferLen          uint32               `json:"bpf_buffer_len"`
	HeaderCompleteSet     uint32               `json:"header_complete_set"`
	SeeSentSet            uint32               `json:"see_sent_set"`
	BIOCPROMISCInvoked    bool                 `json:"biocpromisc_invoked"`
	PromiscuousBefore     bool                 `json:"promiscuous_before"`
	PromiscuousAfterBind  bool                 `json:"promiscuous_after_bind"`
	NarrowFilterInsns     int                  `json:"narrow_filter_insns"`
	PassiveReadBytes      int                  `json:"passive_read_bytes"`
	FDReleasedAndRebound  bool                 `json:"fd_released_and_rebound"`
	LinkBefore            InterfaceLinkState   `json:"link_before"`
	LinkAfter             InterfaceLinkState   `json:"link_after"`
	ScannedBPFBusyCount   int                  `json:"scanned_bpf_busy_count"`
	ScannedBPFDeniedCount int                  `json:"scanned_bpf_denied_count"`
	ProbedAt              time.Time            `json:"probed_at"`
}

// BPFHandle represents one opened BPF descriptor bound lifecycle.
type BPFHandle interface {
	DevicePath() string
	Version() (uint16, uint16, error)
	BufferLen() (uint32, error)
	SetInterface(iface string) error
	SetHeaderComplete(v uint32) error
	GetHeaderComplete() (uint32, error)
	SetSeeSent(v uint32) error
	GetSeeSent() (uint32, error)
	SetImmediate(v uint32) error
	SetFilter(insns []BPFInsn) error
	SetReadTimeout(d time.Duration) error
	ReadNonBlocking(buf []byte) (int, error)
	Close() error
}

// BPFBackend abstracts BPF + socket ioctls for unit testing and Darwin syscalls.
type BPFBackend interface {
	OpenFirstAvailable() (BPFHandle, int, int, error)
	QueryInterfaceLink(iface string) (InterfaceLinkState, error)
}

// NarrowARPNDPFilter returns a strict classic BPF program accepting ONLY
// Ethernet ARP (0x0806) or IPv6 (0x86dd) ICMPv6 (proto 58) NDP types 133..136.
func NarrowARPNDPFilter() []BPFInsn {
	return []BPFInsn{
		{Code: 0x28, Jt: 0, Jf: 0, K: 12},     // 0: ld #h [12] EtherType
		{Code: 0x15, Jt: 6, Jf: 0, K: 0x0806}, // 1: jeq #0x0806 -> accept (#8)
		{Code: 0x15, Jt: 0, Jf: 6, K: 0x86dd}, // 2: jeq #0x86dd else reject (#9)
		{Code: 0x30, Jt: 0, Jf: 0, K: 20},     // 3: ld #b [20] IPv6 next header
		{Code: 0x15, Jt: 0, Jf: 4, K: 58},     // 4: jeq #58 (ICMPv6) else reject (#9)
		{Code: 0x30, Jt: 0, Jf: 0, K: 54},     // 5: ld #b [54] ICMPv6 type
		{Code: 0x35, Jt: 0, Jf: 2, K: 133},    // 6: jge #133 else reject (#9)
		{Code: 0x25, Jt: 1, Jf: 0, K: 136},    // 7: jgt #136 -> reject (#9) else accept (#8)
		{Code: 0x06, Jt: 0, Jf: 0, K: NarrowFilterSnapLen},
		{Code: 0x06, Jt: 0, Jf: 0, K: 0},
	}
}

// ValidateNarrowFilter rejects promiscuous catch-all filters and validates
// bytecode bounds and expected ARP/NDP EtherType predicates.
func ValidateNarrowFilter(insns []BPFInsn) error {
	if len(insns) < 4 || len(insns) > 64 {
		return fmt.Errorf("%w: unexpected instruction length %d", ErrNarrowFilterRejected, len(insns))
	}
	if insns[0].Code != 0x28 || insns[0].K != 12 {
		return fmt.Errorf("%w: filter must inspect EtherType at offset 12 first", ErrNarrowFilterRejected)
	}
	hasARP := false
	hasIPv6 := false
	hasZeroReturn := false
	for _, insn := range insns {
		if insn.Code == 0x15 && insn.K == 0x0806 {
			hasARP = true
		}
		if insn.Code == 0x15 && insn.K == 0x86dd {
			hasIPv6 = true
		}
		if insn.Code == 0x06 && insn.K == 0 {
			hasZeroReturn = true
		}
		if insn.Code == 0x06 && insn.K == 0xffffffff {
			return fmt.Errorf("%w: unbounded snaplen catch-all forbidden", ErrNarrowFilterRejected)
		}
	}
	if !hasARP || !hasIPv6 || !hasZeroReturn {
		return fmt.Errorf("%w: missing ARP, IPv6 NDP, or default-drop termination", ErrNarrowFilterRejected)
	}
	return nil
}

// DiscoverPrimaryPhysicalInterface dynamically locates the active non-loopback,
// non-TUN Ethernet-style physical interface with an IPv4 address (never assuming en0).
func DiscoverPrimaryPhysicalInterface(backend BPFBackend) (string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		if len(iface.HardwareAddr) != 6 || strings.HasPrefix(iface.Name, "bridge") || strings.HasPrefix(iface.Name, "awdl") || strings.HasPrefix(iface.Name, "llw") || strings.HasPrefix(iface.Name, "vmenet") || strings.HasPrefix(iface.Name, "ap") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		hasV4 := false
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.To4() != nil && !ipNet.IP.IsLoopback() {
				hasV4 = true
				break
			}
		}
		if !hasV4 {
			continue
		}
		if backend != nil {
			link, linkErr := backend.QueryInterfaceLink(iface.Name)
			if linkErr == nil && link.MediaValid && !link.LinkActive {
				continue
			}
		}
		return iface.Name, nil
	}
	return "", fmt.Errorf("no active physical interface with IPv4 address found")
}

// NICCapabilityProbe verifies P2-A physical NIC & BPF readiness without sending
// frames or calling BIOCPROMISC.
type NICCapabilityProbe struct {
	Backend BPFBackend
	Now     func() time.Time
}

func NewNICCapabilityProbe() NICCapabilityProbe {
	return NICCapabilityProbe{
		Backend: newPlatformBPFBackend(),
		Now:     func() time.Time { return time.Now().UTC() },
	}
}

func (p NICCapabilityProbe) effectiveNow() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now().UTC()
}

// Probe executes the full P2-A non-mutating BPF verification sequence, including
// FD bind, BIOCSHDRCMPLT=1, BIOCSSEESENT=0, narrow filter BIOCSETF, non-promiscuous
// flag check, brief passive read, FD close, and clean rebind + close.
func (p NICCapabilityProbe) Probe(iface string, passiveReadWindow time.Duration) (ProbeReport, error) {
	if p.Backend == nil {
		return ProbeReport{}, fmt.Errorf("BPF backend is nil")
	}
	iface = strings.TrimSpace(iface)
	if iface == "" || strings.ContainsAny(iface, " /..\t\r\n;|&$") {
		return ProbeReport{}, fmt.Errorf("invalid interface name %q", iface)
	}
	filter := NarrowARPNDPFilter()
	if err := ValidateNarrowFilter(filter); err != nil {
		return ProbeReport{}, err
	}

	linkBefore, err := p.Backend.QueryInterfaceLink(iface)
	if err != nil {
		return ProbeReport{}, fmt.Errorf("query interface %s before probe: %w", iface, err)
	}
	if linkBefore.Promiscuous {
		return ProbeReport{}, fmt.Errorf("%w before probe on %s", ErrPromiscuousModeDetected, iface)
	}

	handle, busyCount, deniedCount, err := p.Backend.OpenFirstAvailable()
	if err != nil {
		return ProbeReport{
			Interface:             iface,
			ScannedBPFBusyCount:   busyCount,
			ScannedBPFDeniedCount: deniedCount,
			LinkBefore:            linkBefore,
			ProbedAt:              p.effectiveNow(),
		}, err
	}

	var report ProbeReport
	report.Interface = iface
	report.BPFDevice = handle.DevicePath()
	report.ScannedBPFBusyCount = busyCount
	report.ScannedBPFDeniedCount = deniedCount
	report.LinkBefore = linkBefore
	report.PromiscuousBefore = linkBefore.Promiscuous
	report.BIOCPROMISCInvoked = false
	report.NarrowFilterInsns = len(filter)
	report.ProbedAt = p.effectiveNow()

	configureAndVerify := func(h BPFHandle) (uint32, error) {
		linkMid, bufLen, err := configureNonPromiscuousHandle(p.Backend, h, iface, filter)
		if err != nil {
			return 0, err
		}
		if hdr, hErr := h.GetHeaderComplete(); hErr == nil {
			report.HeaderCompleteSet = hdr
		}
		if seen, sErr := h.GetSeeSent(); sErr == nil {
			report.SeeSentSet = seen
		}
		report.PromiscuousAfterBind = linkMid.Promiscuous
		report.LinkAfter = linkMid
		return bufLen, nil
	}

	var probeErr error
	func() {
		defer func() {
			if closeErr := handle.Close(); closeErr != nil && probeErr == nil {
				probeErr = fmt.Errorf("close initial BPF handle: %w", closeErr)
			}
		}()

		maj, min, err := handle.Version()
		if err != nil {
			probeErr = fmt.Errorf("BIOCVERSION: %w", err)
			return
		}
		report.BPFVersionMajor = maj
		report.BPFVersionMinor = min

		bufLen, err := configureAndVerify(handle)
		if err != nil {
			probeErr = err
			return
		}
		report.BPFBufferLen = bufLen

		if passiveReadWindow > 0 {
			_ = handle.SetReadTimeout(passiveReadWindow)
			buf := make([]byte, max(int(bufLen), 4096))
			n, _ := handle.ReadNonBlocking(buf)
			report.PassiveReadBytes = n
		}
	}()
	if probeErr != nil {
		return report, probeErr
	}

	// Verify release and clean re-bind without busy leak or lingering descriptor.
	rebindHandle, _, _, err := p.Backend.OpenFirstAvailable()
	if err != nil {
		return report, fmt.Errorf("re-open BPF device after release: %w", err)
	}
	report.RebindBPFDevice = rebindHandle.DevicePath()
	defer func() {
		if closeErr := rebindHandle.Close(); closeErr != nil && probeErr == nil {
			probeErr = fmt.Errorf("close rebind BPF handle: %w", closeErr)
		}
	}()

	if _, err := configureAndVerify(rebindHandle); err != nil {
		return report, fmt.Errorf("rebind verification failed: %w", err)
	}
	report.FDReleasedAndRebound = true
	return report, probeErr
}

// LinkChangeEvent records an observed physical NIC link or flag transition.
type LinkChangeEvent struct {
	Previous InterfaceLinkState `json:"previous"`
	Current  InterfaceLinkState `json:"current"`
}

// MonitorInterfaceChanges polls physical interface link/up/promiscuous state
// and emits LinkChangeEvent records until ctx is canceled.
func MonitorInterfaceChanges(ctx context.Context, backend BPFBackend, iface string, interval time.Duration) ([]LinkChangeEvent, error) {
	if backend == nil {
		return nil, fmt.Errorf("BPF backend is nil")
	}
	if interval <= 0 {
		interval = 100 * time.Millisecond
	}
	prev, err := backend.QueryInterfaceLink(iface)
	if err != nil {
		return nil, err
	}
	var events []LinkChangeEvent
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return events, nil
		case <-ticker.C:
			curr, qErr := backend.QueryInterfaceLink(iface)
			if qErr != nil {
				curr = InterfaceLinkState{
					Interface:  iface,
					Up:         false,
					Running:    false,
					LinkActive: false,
					ObservedAt: time.Now().UTC(),
				}
			}
			if curr.Up != prev.Up || curr.Running != prev.Running || curr.LinkActive != prev.LinkActive || curr.Promiscuous != prev.Promiscuous || curr.MAC != prev.MAC {
				events = append(events, LinkChangeEvent{Previous: prev, Current: curr})
				prev = curr
			}
		}
	}
}

func configureNonPromiscuousHandle(backend BPFBackend, h BPFHandle, iface string, filter []BPFInsn) (InterfaceLinkState, uint32, error) {
	if err := h.SetInterface(iface); err != nil {
		return InterfaceLinkState{}, 0, fmt.Errorf("BIOCSETIF %s: %w", iface, err)
	}
	if err := h.SetHeaderComplete(1); err != nil {
		return InterfaceLinkState{}, 0, fmt.Errorf("BIOCSHDRCMPLT=1: %w", err)
	}
	hdr, err := h.GetHeaderComplete()
	if err != nil || hdr != 1 {
		return InterfaceLinkState{}, 0, fmt.Errorf("BIOCGHDRCMPLT=%d err=%v (want 1)", hdr, err)
	}
	if err := h.SetSeeSent(0); err != nil {
		return InterfaceLinkState{}, 0, fmt.Errorf("BIOCSSEESENT=0: %w", err)
	}
	seen, err := h.GetSeeSent()
	if err != nil || seen != 0 {
		return InterfaceLinkState{}, 0, fmt.Errorf("BIOCGSEESENT=%d err=%v (want 0)", seen, err)
	}
	if err := h.SetImmediate(1); err != nil {
		return InterfaceLinkState{}, 0, fmt.Errorf("BIOCIMMEDIATE=1: %w", err)
	}
	if err := h.SetFilter(filter); err != nil {
		return InterfaceLinkState{}, 0, fmt.Errorf("BIOCSETF narrow filter: %w", err)
	}
	linkMid, err := backend.QueryInterfaceLink(iface)
	if err != nil {
		return InterfaceLinkState{}, 0, fmt.Errorf("query interface %s after bind: %w", iface, err)
	}
	if linkMid.Promiscuous {
		return InterfaceLinkState{}, 0, fmt.Errorf("%w after BIOCSETIF on %s", ErrPromiscuousModeDetected, iface)
	}
	bufLen, err := h.BufferLen()
	if err != nil {
		return InterfaceLinkState{}, 0, err
	}
	return linkMid, bufLen, nil
}

// OpenConfiguredBPFTXHandle opens and binds a non-promiscuous BPF descriptor
// configured with BIOCSHDRCMPLT=1, BIOCSSEESENT=0, and NarrowARPNDPFilter.
func OpenConfiguredBPFTXHandle(backend BPFBackend, iface string) (BPFTXHandle, error) {
	if backend == nil {
		backend = newPlatformBPFBackend()
	}
	iface = strings.TrimSpace(iface)
	if iface == "" || strings.ContainsAny(iface, " /..\t\r\n;|&$") {
		return nil, fmt.Errorf("invalid interface name %q", iface)
	}
	filter := NarrowARPNDPFilter()
	if err := ValidateNarrowFilter(filter); err != nil {
		return nil, err
	}
	linkBefore, err := backend.QueryInterfaceLink(iface)
	if err != nil {
		return nil, fmt.Errorf("query interface %s before bind: %w", iface, err)
	}
	if linkBefore.Promiscuous {
		return nil, fmt.Errorf("%w before bind on %s", ErrPromiscuousModeDetected, iface)
	}
	if !linkBefore.Up || !linkBefore.Running || (linkBefore.MediaValid && !linkBefore.LinkActive) {
		return nil, fmt.Errorf("interface %s is not active and running", iface)
	}
	h, _, _, err := backend.OpenFirstAvailable()
	if err != nil {
		return nil, err
	}
	if _, _, err := configureNonPromiscuousHandle(backend, h, iface, filter); err != nil {
		_ = h.Close()
		return nil, err
	}
	txHandle, ok := h.(BPFTXHandle)
	if !ok {
		_ = h.Close()
		return nil, fmt.Errorf("BPF handle %s does not support outbound frame TX", h.DevicePath())
	}
	return txHandle, nil
}
