package controlapi

import (
	"encoding/json"
	"path/filepath"
	"sync"

	"open-mihomo-gateway/internal/macosnetwork"
)

type discoveryLabel struct {
	Hostname   string `json:"hostname,omitempty"`
	Vendor     string `json:"vendor,omitempty"`
	DeviceType string `json:"device_type,omitempty"`
	Source     string `json:"source,omitempty"`
}

var discoveryMu sync.Mutex

// Labels alone never populate ARP, role, protection or enrollment maps.
func (s *Store) enrichLabels(x v2IdentityIndex) {
	if s == nil || s.dir == "" {
		return
	}
	discoveryMu.Lock()
	defer discoveryMu.Unlock()
	path := filepath.Join(s.dir, "v2-discovery-cache.json")
	cache := map[string]discoveryLabel{}
	if readJSON(path, &cache) != nil || cache == nil {
		cache = map[string]discoveryLabel{}
	}
	dirty := false
	for m, n := range x.info {
		old := cache[m]
		if old.Hostname != "" && (n.Hostname == "" || n.NameSource == "router" && old.Source != "router") {
			n.Hostname, n.NameSource = old.Hostname, old.Source
		}
		typ, vendor := macosnetwork.DeviceHints(n.Hostname, m)
		n.Vendor = firstNonEmpty(n.Vendor, old.Vendor, vendor)
		n.DeviceType = firstNonEmpty(n.DeviceType, old.DeviceType, typ)
		if n.Hostname == "" && n.Vendor != "" && n.NameSource == "" {
			n.NameSource = "oui"
		}
		x.info[m] = n
		next := discoveryLabel{n.Hostname, n.Vendor, n.DeviceType, n.NameSource}
		if old != next {
			cache[m] = next
			dirty = true
		}
	}
	for m, l := range cache {
		if _, ok := x.info[m]; !ok && clientMAC(m) == m && m != "" {
			x.info[m] = macosnetwork.Neighbor{Hostname: l.Hostname, Vendor: l.Vendor, DeviceType: l.DeviceType, NameSource: l.Source}
		}
	}
	if dirty {
		if b, e := json.Marshal(cache); e == nil {
			_ = writeAtomic(path, b, 0600)
		}
	}
}
