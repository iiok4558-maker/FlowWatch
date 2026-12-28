package macosnetwork

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"time"
)

// Shared multicast sweep per interface. Only the bounded name-cache workers
// dispatch requests. Never trust a response to establish a MAC/IP binding.
type sweep struct {
	until            time.Time
	names, locations map[string]string
}

var sweeps sync.Map

func discoverName(k nameKey) Neighbor {
	ip := net.ParseIP(k.ip).To4()
	if ip == nil || !ip.IsPrivate() {
		return Neighbor{}
	}
	nic, e := net.InterfaceByName(k.iface)
	if e != nil {
		return Neighbor{}
	}
	addrs, _ := nic.Addrs()
	var local net.IP
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.Contains(ip) && n.IP.IsPrivate() {
			local = n.IP.To4()
			break
		}
	}
	if local == nil {
		return Neighbor{}
	}
	scope := k.iface + "/" + local.String()
	s := sharedSweep(scope, func() *sweep { return scanLAN(local) })
	if name := s.names[k.ip]; name != "" {
		return Neighbor{Hostname: name, NameSource: "bonjour"}
	}
	if loc := s.locations[k.ip]; loc != "" {
		if d := readDescription(loc, k.ip); d.Hostname != "" || d.Vendor != "" {
			return d
		}
	}
	if name := bonjourPTR(k); name != "" {
		return Neighbor{Hostname: name, NameSource: "mdns"}
	}
	if name := nbstat(local, ip); name != "" {
		return Neighbor{Hostname: name, NameSource: "netbios"}
	}
	return Neighbor{}
}

type sweepSlot struct {
	sync.Mutex
	result *sweep
}

func sharedSweep(scope string, scan func() *sweep) *sweep {
	v, _ := sweeps.LoadOrStore(scope, &sweepSlot{})
	slot := v.(*sweepSlot)
	slot.Lock()
	defer slot.Unlock()
	if slot.result == nil || !time.Now().Before(slot.result.until) {
		slot.result = scan()
	}
	return slot.result
}

var services = []string{"_services._dns-sd._udp", "_airplay._tcp", "_companion-link._tcp", "_hap._tcp", "_googlecast._tcp", "_smb._tcp", "_ipp._tcp"}

func scanLAN(local net.IP) *sweep {
	s := &sweep{until: time.Now().Add(time.Minute), names: map[string]string{}, locations: map[string]string{}}
	c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: local})
	if e != nil {
		return s
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(1300 * time.Millisecond))
	// Ephemeral source port requests legacy unicast replies.
	q := make([]byte, 12)
	q[5] = byte(len(services))
	for _, svc := range services {
		for _, label := range strings.Split(svc+".local", ".") {
			q = append(q, byte(len(label)))
			q = append(q, label...)
		}
		q = append(q, 0, 0, 12, 0, 1)
	}
	c.WriteToUDP(q, &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353})
	c.WriteToUDP([]byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"), &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900})
	buf := make([]byte, 8192)
	for range 256 {
		n, src, e := c.ReadFromUDP(buf)
		if e != nil {
			break
		}
		if !src.IP.IsPrivate() {
			continue
		}
		ip := src.IP.String()
		if src.Port == 5353 {
			if name := serviceName(buf[:n]); name != "" {
				s.names[ip] = name
			}
		} else if r, e := http.ReadResponse(bufio.NewReader(bytes.NewReader(buf[:n])), nil); e == nil {
			if loc := r.Header.Get("Location"); r.StatusCode == 200 && validLocation(loc, ip) {
				s.locations[ip] = loc
			}
			r.Body.Close()
		}
	}
	return s
}

// Decode compressed DNS names with bounded jumps and label lengths.
func dnsLabels(p []byte, i int) ([]string, int) {
	var labels []string
	next := 0
	for range 64 {
		if i < 0 || i >= len(p) {
			break
		}
		n := int(p[i])
		i++
		if n == 0 {
			if next == 0 {
				next = i
			}
			return labels, next
		}
		if n&192 == 192 && i < len(p) {
			if next == 0 {
				next = i + 1
			}
			i = (n&63)<<8 | int(p[i])
			continue
		}
		if n > 63 || i+n > len(p) {
			break
		}
		labels = append(labels, string(p[i:i+n]))
		i += n
	}
	return nil, -1
}
func serviceName(p []byte) string {
	if len(p) < 12 || p[2]&128 == 0 {
		return ""
	}
	i := 12
	for range int(binary.BigEndian.Uint16(p[4:])) {
		_, next := dnsLabels(p, i)
		if next < 0 {
			return ""
		}
		i = next + 4
	}
	for range int(binary.BigEndian.Uint16(p[6:])) {
		owner, j := dnsLabels(p, i)
		if j < 0 || j+10 > len(p) {
			break
		}
		i = j + 10 + int(binary.BigEndian.Uint16(p[j+8:]))
		if i > len(p) {
			break
		}
		if binary.BigEndian.Uint16(p[j:]) != 12 {
			continue
		}
		target, end := dnsLabels(p, j+10)
		if end != i || len(target) != 4 || !strings.EqualFold(strings.Join(owner, "."), strings.Join(target[1:], ".")) {
			continue
		}
		for _, svc := range services[1:] {
			if strings.EqualFold(strings.Join(owner, "."), svc+".local") {
				return decodeLabel(target[0])
			}
		}
	}
	return ""
}
func validLocation(loc, ip string) bool {
	u, e := url.Parse(loc)
	return e == nil && u.Scheme == "http" && u.User == nil && u.Hostname() == ip && net.ParseIP(ip).IsPrivate()
}
func readDescription(loc, ip string) Neighbor {
	if !validLocation(loc, ip) {
		return Neighbor{}
	}
	client := http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 16384}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, e := client.Get(loc)
	if e != nil {
		return Neighbor{}
	}
	defer r.Body.Close()
	var desc struct {
		Name   string `xml:"device>friendlyName"`
		Vendor string `xml:"device>manufacturer"`
		Model  string `xml:"device>modelName"`
	}
	if r.StatusCode != 200 || xml.NewDecoder(io.LimitReader(r.Body, 65536)).Decode(&desc) != nil {
		return Neighbor{}
	}
	typ, v := vendorHint(displayText(desc.Vendor))
	if t, _ := deviceHints(desc.Model+" "+desc.Name, ""); t != "" {
		typ = t
	}
	return Neighbor{Hostname: displayText(desc.Name), Vendor: v, DeviceType: typ, NameSource: "ssdp"}
}
func nbstat(local, ip net.IP) string {
	c, e := net.DialUDP("udp4", &net.UDPAddr{IP: local}, &net.UDPAddr{IP: ip, Port: 137})
	if e != nil {
		return ""
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(450 * time.Millisecond))
	q := make([]byte, 12)
	rand.Read(q[:2])
	q[5] = 1
	q = append(q, 32, 'C', 'K')
	q = append(q, strings.Repeat("A", 30)...)
	q = append(q, 0, 0, 33, 0, 1)
	if _, e = c.Write(q); e != nil {
		return ""
	}
	p := make([]byte, 2048)
	n, e := c.Read(p)
	if e != nil || n < 12 || !bytes.Equal(p[:2], q[:2]) || p[2]&128 == 0 {
		return ""
	}
	_, i := dnsLabels(p[:n], 12)
	if i < 0 || i+11 > n || binary.BigEndian.Uint16(p[i:]) != 33 {
		return ""
	}
	count := int(p[i+10])
	i += 11
	for ; count > 0 && i+18 <= n; count-- {
		if p[i+15] == 0 && p[i+16]&128 == 0 {
			return displayText(string(p[i : i+15]))
		}
		i += 18
	}
	return ""
}
