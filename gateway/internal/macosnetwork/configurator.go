package macosnetwork

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os/exec"
	"slices"
	"strings"
	"time"
)

type MacNetworkSnapshot struct {
	Snapshot
	Mode, ClientID, IPv6Mode string
	EffectiveDNS             []string
}
type Configurator struct {
	Run   func(context.Context, string, ...string) (string, error)
	Probe func(context.Context, string, string) (bool, error)
}

const setup = "/usr/sbin/networksetup"

var errLAN = errors.New("无法核验 LAN 服务、地址或 DNS")

func (c Configurator) cmd(ctx context.Context, path string, args ...string) (string, error) {
	if c.Run != nil {
		return c.Run(ctx, path, args...)
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	b, e := cmd.Output()
	return strings.TrimSpace(string(b)), e
}
func (c Configurator) Discover(ctx context.Context) ([]MacNetworkSnapshot, error) {
	order, e := c.cmd(ctx, setup, "-listnetworkserviceorder")
	if e != nil {
		return nil, e
	}
	var results []MacNetworkSnapshot
	for _, opt := range interfaceOptions(parseServiceOrder(order)) {
		info, e := c.cmd(ctx, setup, "-getinfo", opt.NetworkService)
		if e != nil {
			continue
		}
		s := parseNetworkInfo(info)
		if s.IPv4Mode == "" || net.ParseIP(s.IPv4).To4() == nil || net.ParseIP(s.SubnetMask).To4() == nil || !net.ParseIP(s.Router).IsPrivate() {
			continue
		}
		ip, e := c.cmd(ctx, "/usr/sbin/ipconfig", "getifaddr", opt.Interface)
		if e != nil || ip != s.IPv4 {
			continue
		}
		raw, e := c.cmd(ctx, setup, "-getdnsservers", opt.NetworkService)
		if e != nil {
			continue
		}
		s.DNS = parseDNS(raw)
		if len(s.DNS) == 0 && !strings.Contains(raw, "There aren't any DNS Servers") {
			continue
		}
		s.NetworkService, s.Interface = opt.NetworkService, opt.Interface
		m := MacNetworkSnapshot{Snapshot: s, Mode: s.IPv4Mode, EffectiveDNS: s.DNS}
		for _, line := range strings.Split(info, "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "IPv6:"); ok {
				m.IPv6Mode = strings.TrimSpace(v)
			}
			if id, ok := strings.CutPrefix(strings.TrimSpace(line), "Client ID:"); ok {
				m.ClientID = strings.TrimSpace(id)
			}
		}
		if len(s.DNS) == 0 && m.Mode == IPv4ModeDHCP {
			dns, _ := c.cmd(ctx, "/usr/sbin/ipconfig", "getoption", s.Interface, "domain_name_server")
			for _, v := range strings.Fields(strings.Trim(dns, "{} ")) {
				if ip := strings.Trim(v, ","); net.ParseIP(ip) != nil {
					m.EffectiveDNS = append(m.EffectiveDNS, ip)
				}
			}
		}
		results = append(results, m)
	}
	if len(results) == 0 {
		return nil, errLAN
	}
	return results, nil
}

// Primary honors an explicit interface and otherwise follows the IPv4 default route.
func (c Configurator) Primary(ctx context.Context, list []MacNetworkSnapshot, iface string) (MacNetworkSnapshot, error) {
	if iface == "" && len(list) == 1 {
		return list[0], nil
	}
	if iface == "" {
		route, e := c.cmd(ctx, "/sbin/route", "-n", "get", "default")
		if e != nil {
			return MacNetworkSnapshot{}, e
		}
		for _, line := range strings.Split(route, "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "interface:"); ok {
				iface = strings.TrimSpace(v)
				break
			}
		}
	}
	for _, v := range list {
		if v.Interface == iface && iface != "" {
			return v, nil
		}
	}
	return MacNetworkSnapshot{}, errLAN
}
func (c Configurator) busy(ctx context.Context, m MacNetworkSnapshot, ip string) (bool, error) {
	if c.Probe != nil {
		return c.Probe(ctx, m.Interface, ip)
	}
	_, e := c.cmd(ctx, "/sbin/ping", "-S", m.IPv4, "-c", "1", "-W", "600", ip)
	if e == nil {
		return true, nil
	}
	var exit *exec.ExitError
	if !errors.As(e, &exit) || exit.ExitCode() != 2 {
		return false, e
	}
	return false, ctx.Err()
}
func (c Configurator) Candidate(ctx context.Context, m MacNetworkSnapshot, start, end string, used []string) (string, error) {
	for _, v := range []string{m.IPv4, m.SubnetMask, m.Router, start, end} {
		if net.ParseIP(v).To4() == nil {
			return "", errLAN
		}
	}
	num := func(v string) uint32 { return binary.BigEndian.Uint32(net.ParseIP(v).To4()) }
	mask := num(m.SubnetMask)
	network := num(m.IPv4) & mask
	last := network | ^mask
	lo, hi := num(start), num(end)
	if ^mask < 3 || ^mask > 65535 || ^mask&(^mask+1) != 0 || lo <= network || hi >= last || hi < lo || num(m.Router)&mask != network {
		return "", errLAN
	}
	arp, e := c.cmd(ctx, "/usr/sbin/arp", "-an", "-i", m.Interface)
	if e != nil {
		return "", e
	}
	var taken = map[string]bool{}
	for _, line := range strings.Split(arp, "\n") {
		if strings.Contains(line, "(incomplete)") {
			continue
		}
		if _, rest, ok := strings.Cut(line, "("); ok {
			ip, _, _ := strings.Cut(rest, ")")
			taken[ip] = true
		}
	}
	for n := last - 1; n > network; n-- {
		if n >= lo && n <= hi {
			continue
		}
		ip := net.IP(make([]byte, 4))
		binary.BigEndian.PutUint32(ip, n)
		v := ip.String()
		if v == m.Router || v == m.IPv4 || slices.Contains(used, v) || taken[v] {
			continue
		}
		busy, e := c.busy(ctx, m, v)
		if e != nil {
			return "", e
		}
		if busy {
			continue
		}
		after, e := c.cmd(ctx, "/usr/sbin/arp", "-an", "-i", m.Interface)
		if e != nil {
			return "", e
		}
		occupied := false
		for _, line := range strings.Split(after, "\n") {
			if strings.Contains(line, "("+v+")") && !strings.Contains(line, "(incomplete)") {
				occupied = true
			}
		}
		if !occupied {
			return v, nil
		}
	}
	return "", errLAN
}
func (c Configurator) Apply(ctx context.Context, m MacNetworkSnapshot, ip string) error {
	m.IPv6Mode = "" // IPv4 deployment leaves IPv6 unchanged.
	m.Mode = IPv4ModeManual
	m.IPv4 = ip
	m.DNS = m.EffectiveDNS
	if len(m.DNS) == 0 {
		m.DNS = []string{m.Router}
	}
	return c.Restore(ctx, m)
}
func (c Configurator) Restore(ctx context.Context, m MacNetworkSnapshot) error {
	order, e := c.cmd(ctx, setup, "-listnetworkserviceorder")
	if e != nil || m.Interface == "" || parseServiceOrder(order)[m.NetworkService] != m.Interface {
		return errLAN
	}
	args := []string{"-setdhcp", m.NetworkService}
	switch m.Mode {
	case IPv4ModeDHCP:
		if m.ClientID != "" {
			args = append(args, m.ClientID)
		}
	case IPv4ModeManual:
		args = []string{"-setmanual", m.NetworkService, m.IPv4, m.SubnetMask, m.Router}
	default:
		return errLAN
	}
	if _, e = c.cmd(ctx, setup, args...); e != nil {
		return e
	}
	if m.IPv6Mode == "Automatic" {
		info, err := c.cmd(ctx, setup, "-getinfo", m.NetworkService)
		if err != nil {
			return err
		}
		if !strings.Contains(info, "IPv6: Automatic") {
			if _, err = c.cmd(ctx, setup, "-setv6automatic", m.NetworkService); err != nil {
				return err
			}
		}
	}
	dns := m.DNS
	if len(dns) == 0 {
		dns = []string{"Empty"}
	}
	if _, e = c.cmd(ctx, setup, append([]string{"-setdnsservers", m.NetworkService}, dns...)...); e != nil {
		return e
	}
	for range 12 {
		info, iErr := c.cmd(ctx, setup, "-getinfo", m.NetworkService)
		rawDNS, dErr := c.cmd(ctx, setup, "-getdnsservers", m.NetworkService)
		if iErr == nil && dErr == nil {
			s := parseNetworkInfo(info)
			dnsOK := slices.Equal(parseDNS(rawDNS), m.DNS) && (len(m.DNS) > 0 || strings.Contains(rawDNS, "There aren't any DNS Servers"))
			ipv6OK := m.IPv6Mode == "" || strings.Contains(info, "IPv6: "+m.IPv6Mode)
			modeOK := s.IPv4Mode == m.Mode && (m.Mode == IPv4ModeDHCP || (s.Router == m.Router && s.IPv4 == m.IPv4 && s.SubnetMask == m.SubnetMask))
			if modeOK && ipv6OK && dnsOK {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return errLAN
}
