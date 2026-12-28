package macosnetwork

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Display hints only. A PTR response is not proof of identity or enrollment.
type nameKey struct{ iface, ip, mac string }
type nameEntry struct {
	host    string
	expires time.Time
}
type nameCache struct {
	sync.Mutex
	entries map[nameKey]nameEntry
	slots   chan struct{}
	misses  map[nameKey]uint8
	details map[nameKey]Neighbor
	lookup  func(nameKey) string
}

var lanNames = newNameCache(nil)

func newNameCache(lookup func(nameKey) string) *nameCache {
	return &nameCache{misses: map[nameKey]uint8{}, details: map[nameKey]Neighbor{}, entries: make(map[nameKey]nameEntry), slots: make(chan struct{}, 2), lookup: lookup}
}

// No waiting or backlog on the Helper path. A later poll picks up misses.
func (c *nameCache) enrich(rows []Neighbor) {
	c.Lock()
	defer c.Unlock()
	now := time.Now()
	for k, v := range c.entries {
		if !v.expires.IsZero() && !now.Before(v.expires) {
			delete(c.entries, k)
			delete(c.details, k)
			if now.Sub(v.expires) > time.Minute {
				delete(c.misses, k)
			}
		}
	}
	if len(c.misses) > 512 {
		clear(c.misses)
	}
	for i := range rows {
		n := &rows[i]
		key := nameKey{n.Interface, n.IP, n.MAC}
		entry, found := c.entries[key]
		if entry.host != "" {
			n.Hostname = entry.host
			n.NameSource = "mdns"
		}
		n.DeviceType, n.Vendor = deviceHints(n.Hostname, n.MAC)
		if d := c.details[key]; d.NameSource != "" {
			n.NameSource = d.NameSource
			if d.Vendor != "" {
				n.Vendor = d.Vendor
			}
			if d.DeviceType != "" {
				n.DeviceType = d.DeviceType
			}
		}
		if found || len(c.entries) >= 512 || !net.ParseIP(n.IP).IsPrivate() {
			continue
		}
		select {
		case c.slots <- struct{}{}:
			c.entries[key] = nameEntry{} // pending
			go c.resolve(key)
		default:
		}
	}
}

func (c *nameCache) resolve(k nameKey) {
	var d Neighbor
	if c.lookup != nil {
		d.Hostname = c.lookup(k)
	} else {
		d = discoverName(k)
	}
	host := d.Hostname
	c.Lock()
	ttl := 5 * time.Minute
	if host == "" {
		ttl = 90 * time.Second << c.misses[k]
		c.misses[k] = min(3, c.misses[k]+1)
	} else {
		delete(c.misses, k)
	}
	c.details[k] = d
	c.entries[k] = nameEntry{host, time.Now().Add(ttl)}
	<-c.slots
	c.Unlock()
}

// Force multicast even for in-addr.arpa. Never fall back to system/unicast DNS.
func bonjourPTR(k nameKey) string {
	ip := net.ParseIP(k.ip).To4()
	if ip == nil || !ip.IsPrivate() {
		return ""
	}
	iface, err := net.InterfaceByName(k.iface)
	if err != nil || iface.Index <= 0 || iface.Flags&net.FlagMulticast == 0 {
		return ""
	}
	index := strconv.Itoa(iface.Index)
	owner := fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", ip[3], ip[2], ip[1], ip[0])
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/dns-sd", "-fmc", "-i", index, "-m", "-Q", owner, "PTR", "IN").Output()
	if err != nil && len(out) == 0 {
		return ""
	}
	return parseBonjour(string(out), index, owner)
}

func parseBonjour(out, index, owner string) string {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		l := len(f)
		if l < 8 || f[1] != "Add" || f[3] != index || !strings.EqualFold(f[4], owner) || f[5] != "PTR" || f[6] != "IN" {
			continue
		}
		target := strings.TrimSuffix(strings.Join(f[7:], " "), ".")
		host, domain, ok := strings.Cut(target, ".")
		host = decodeLabel(host)
		if !ok || !strings.EqualFold(domain, "local") || len(host) == 0 || len(host) > 63 || strings.HasPrefix(host, "-") || strings.HasSuffix(host, "-") {
			continue
		}
		return host
	}
	return ""
}

// Match model tokens and case-sensitive Bonjour suffixes. Never interpret randomized MACs as OUIs.
func deviceHints(host, mac string) (string, string) {
	for _, raw := range strings.FieldsFunc(host, func(r rune) bool { return r == '-' || r == '_' || unicode.IsSpace(r) }) {
		// Bonjour may concatenate an owner name and a product family.
		// These hints do not establish a hardware model or authorize policy.
		token := strings.ToLower(raw)
		for _, family := range []string{"iPhone", "iPad", "MacBook", "MacBookPro", "MacBookAir", "Macmini", "AppleTV"} {
			if strings.HasSuffix(raw, family) {
				token = strings.ToLower(family)
				break
			}
		}
		switch token {
		case "roborock", "nintendo", "msi":
			return vendorHint(token)
		case "iphone":
			return "phone", "Apple"
		case "ipad":
			return "tablet", "Apple"
		case "macbook", "macbookpro", "macbookair", "imac", "macmini", "macstudio":
			return "computer", "Apple"
		case "appletv":
			return "tv", "Apple"
		case "homepod":
			return "speaker", "Apple"
		case "raspberrypi":
			return "computer", "Raspberry Pi"
		}
	}
	return vendorHint(lookupOUI(mac, vendors))
}

func decodeLabel(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		i++
		if i >= len(s) {
			return ""
		}
		if i+3 <= len(s) {
			if n, e := strconv.ParseUint(s[i:i+3], 10, 8); e == nil {
				b.WriteByte(byte(n))
				i += 2
				continue
			}
		}
		if s[i] >= '0' && s[i] <= '9' {
			return ""
		}
		b.WriteByte(s[i])
	}
	return displayText(b.String())
}
func displayText(s string) string {
	if !utf8.ValidString(s) || strings.ContainsAny(s, "<>") || strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) || unicode.IsControl(r) }) >= 0 {
		return ""
	}
	return strings.TrimSpace(s)
}
