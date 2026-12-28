//go:build darwin

package l2takeover

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
	"unsafe"
)

const (
	darwinIFMAValid = 0x00000001
	darwinIFMActive = 0x00000002
)

type darwinBPFBackend struct{}

func newPlatformBPFBackend() BPFBackend {
	return darwinBPFBackend{}
}

type darwinBPFHandle struct {
	file *os.File
	path string
}

func (darwinBPFBackend) OpenFirstAvailable() (BPFHandle, int, int, error) {
	busyCount := 0
	deniedCount := 0
	for i := 0; i < MaxBPFDevices; i++ {
		path := fmt.Sprintf("/dev/bpf%d", i)
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err == nil {
			return &darwinBPFHandle{file: f, path: path}, busyCount, deniedCount, nil
		}
		switch {
		case errors.Is(err, syscall.EBUSY):
			busyCount++
			continue
		case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
			deniedCount++
			return nil, busyCount, deniedCount, fmt.Errorf("%w: %s (%v)", ErrBPFPermissionDenied, path, err)
		case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ENOENT):
			// Once the kernel stops dynamically cloning /dev/bpfN or hits non-existent nodes, stop scanning.
			if i > 0 {
				return nil, busyCount, deniedCount, fmt.Errorf("%w (busy=%d denied=%d)", ErrNoAvailableBPF, busyCount, deniedCount)
			}
		default:
			return nil, busyCount, deniedCount, fmt.Errorf("open %s: %w", path, err)
		}
	}
	return nil, busyCount, deniedCount, fmt.Errorf("%w (busy=%d denied=%d)", ErrNoAvailableBPF, busyCount, deniedCount)
}

func (darwinBPFBackend) QueryInterfaceLink(ifaceName string) (InterfaceLinkState, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return InterfaceLinkState{}, err
	}
	sock, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return InterfaceLinkState{}, fmt.Errorf("open ioctl socket: %w", err)
	}
	defer syscall.Close(sock)

	// Query SIOCGIFFLAGS via exact 32-byte ifreq.
	var ifr [32]byte
	copy(ifr[:16], ifaceName)
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(sock), uintptr(syscall.SIOCGIFFLAGS), uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 {
		return InterfaceLinkState{}, fmt.Errorf("SIOCGIFFLAGS %s: %w", ifaceName, errno)
	}
	flags := binary.NativeEndian.Uint16(ifr[16:18])

	// Query SIOCGIFMEDIA via exact 44-byte packed ifmediareq (#pragma pack(4)).
	var ifmr [44]byte
	copy(ifmr[:16], ifaceName)
	_, _, mediaErrno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(sock), uintptr(syscall.SIOCGIFMEDIA), uintptr(unsafe.Pointer(&ifmr[0])))
	mediaValid := false
	linkActive := false
	if mediaErrno == 0 {
		status := binary.NativeEndian.Uint32(ifmr[24:28])
		if status&darwinIFMAValid != 0 {
			mediaValid = true
			linkActive = (status & darwinIFMActive) != 0
		}
	}

	return InterfaceLinkState{
		Interface:   ifaceName,
		MAC:         iface.HardwareAddr.String(),
		MTU:         iface.MTU,
		Up:          flags&syscall.IFF_UP != 0,
		Running:     flags&syscall.IFF_RUNNING != 0,
		Promiscuous: flags&syscall.IFF_PROMISC != 0,
		MediaValid:  mediaValid,
		LinkActive:  linkActive,
		ObservedAt:  time.Now().UTC(),
	}, nil
}

func (h *darwinBPFHandle) DevicePath() string { return h.path }

func (h *darwinBPFHandle) fd() uintptr { return h.file.Fd() }

func (h *darwinBPFHandle) Version() (uint16, uint16, error) {
	var ver syscall.BpfVersion
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, h.fd(), uintptr(syscall.BIOCVERSION), uintptr(unsafe.Pointer(&ver)))
	if errno != 0 {
		return 0, 0, errno
	}
	return ver.Major, ver.Minor, nil
}

func (h *darwinBPFHandle) BufferLen() (uint32, error) {
	var blen uint32
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, h.fd(), uintptr(syscall.BIOCGBLEN), uintptr(unsafe.Pointer(&blen)))
	if errno != 0 {
		return 0, errno
	}
	return blen, nil
}

func (h *darwinBPFHandle) SetInterface(iface string) error {
	if len(iface) >= 16 {
		return fmt.Errorf("interface name %q exceeds IFNAMSIZ", iface)
	}
	var ifr [32]byte
	copy(ifr[:16], iface)
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, h.fd(), uintptr(syscall.BIOCSETIF), uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 {
		return errno
	}
	return nil
}

func (h *darwinBPFHandle) SetHeaderComplete(v uint32) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, h.fd(), uintptr(syscall.BIOCSHDRCMPLT), uintptr(unsafe.Pointer(&v)))
	if errno != 0 {
		return errno
	}
	return nil
}

func (h *darwinBPFHandle) GetHeaderComplete() (uint32, error) {
	var v uint32
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, h.fd(), uintptr(syscall.BIOCGHDRCMPLT), uintptr(unsafe.Pointer(&v)))
	if errno != 0 {
		return 0, errno
	}
	return v, nil
}

func (h *darwinBPFHandle) SetSeeSent(v uint32) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, h.fd(), uintptr(syscall.BIOCSSEESENT), uintptr(unsafe.Pointer(&v)))
	if errno != 0 {
		return errno
	}
	return nil
}

func (h *darwinBPFHandle) GetSeeSent() (uint32, error) {
	var v uint32
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, h.fd(), uintptr(syscall.BIOCGSEESENT), uintptr(unsafe.Pointer(&v)))
	if errno != 0 {
		return 0, errno
	}
	return v, nil
}

func (h *darwinBPFHandle) SetImmediate(v uint32) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, h.fd(), uintptr(syscall.BIOCIMMEDIATE), uintptr(unsafe.Pointer(&v)))
	if errno != 0 {
		return errno
	}
	return nil
}

func (h *darwinBPFHandle) SetFilter(insns []BPFInsn) error {
	if len(insns) == 0 {
		return fmt.Errorf("empty BPF filter")
	}
	sysInsns := make([]syscall.BpfInsn, len(insns))
	for i, insn := range insns {
		sysInsns[i] = syscall.BpfInsn{
			Code: insn.Code,
			Jt:   insn.Jt,
			Jf:   insn.Jf,
			K:    insn.K,
		}
	}
	prog := syscall.BpfProgram{
		Len:   uint32(len(sysInsns)),
		Insns: &sysInsns[0],
	}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, h.fd(), uintptr(syscall.BIOCSETF), uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		return errno
	}
	return nil
}

func (h *darwinBPFHandle) SetReadTimeout(d time.Duration) error {
	tv := syscall.NsecToTimeval(d.Nanoseconds())
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, h.fd(), uintptr(syscall.BIOCSRTIMEOUT), uintptr(unsafe.Pointer(&tv)))
	if errno != 0 {
		return errno
	}
	return nil
}

func (h *darwinBPFHandle) ReadNonBlocking(buf []byte) (int, error) {
	n, err := h.file.Read(buf)
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (h *darwinBPFHandle) WriteFrame(frame []byte) (int, error) {
	if h.file == nil {
		return 0, fmt.Errorf("bpf handle is closed")
	}
	return h.file.Write(frame)
}

func (h *darwinBPFHandle) Close() error {
	if h.file == nil {
		return nil
	}
	err := h.file.Close()
	h.file = nil
	return err
}
