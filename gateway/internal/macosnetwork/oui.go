package macosnetwork

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/hex"
	"io"
	"net"
	"strings"
)

//go:embed oui_db.tsv.gz
var ieeeDB []byte

// Load before any Helper requests, never on the forwarding path.
var vendors = func() map[string]string {
	r, err := gzip.NewReader(bytes.NewReader(ieeeDB))
	if err != nil {
		return map[string]string{}
	}
	defer r.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		return map[string]string{}
	}
	m := map[string]string{}
	for line := range strings.SplitSeq(string(data), "\n") {
		p, v, ok := strings.Cut(line, "\t")
		if ok {
			m[strings.ToUpper(p)] = strings.TrimSpace(v)
		}
	}
	return m
}()

func lookupOUI(mac string, table map[string]string) string {
	b, err := net.ParseMAC(mac)
	if err != nil || len(b) != 6 || b[0]&3 != 0 || bytes.Equal(b, make([]byte, 6)) {
		return ""
	}
	key := strings.ToUpper(hex.EncodeToString(b))
	for _, n := range []int{9, 7, 6} {
		if v := table[key[:n]]; v != "" {
			return v
		}
	}
	return ""
}

func DeviceHints(host, mac string) (string, string) {
	return deviceHints(host, mac)
}

func vendorHint(v string) (string, string) {
	s := strings.ToLower(v)
	switch {
	case strings.Contains(s, "roborock"):
		return "appliance", "Roborock"
	case strings.Contains(s, "nintendo"):
		return "console", "Nintendo"
	case strings.HasPrefix(s, "apple,") || strings.HasPrefix(s, "apple inc"):
		return "", "Apple"
	case strings.Contains(s, "micro-star") || strings.Contains(s, "micro star") || s == "msi":
		return "computer", "MSI"
	case strings.Contains(s, "raspberry pi"):
		return "computer", "Raspberry Pi"
	case strings.HasPrefix(s, "tp-link") || strings.HasPrefix(s, "tplink"):
		return "", "TP-Link"
	}
	return "", v
}
