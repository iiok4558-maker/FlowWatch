package routeradapter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode/utf16"
)

type TPLinkXDR6010Adapter struct {
	base, stok string
	HTTPClient *http.Client
}

func (a *TPLinkXDR6010Adapter) httpClient() *http.Client {
	if a.HTTPClient != nil {
		return a.HTTPClient
	}
	return client
}

var _ Adapter = (*TPLinkXDR6010Adapter)(nil)

type object = map[string]any

var errRPC = fmt.Errorf("%w: 路由器请求失败，请核对授权及固件", ErrUnavailable)
var errMismatch = fmt.Errorf("%w: 路由器型号、固件或配置回读不匹配", ErrMismatch)

func orgAuthPwd(p string) string {
	return securityEncode("RDpbLfCPsJZ7fiv", p, "yLwVl0zKqws7LgKPRQ84Mdt708T1qQ3Ha7xv3H7NyU84p21BriUWBU43odz3iP4rBL3cD02KZciXTysVXiV8ngg6vL48rPJyAUw0HurW20xqxv9aYb4M9wK1Ae0wlro510qXeU07kV57fQMc8L6aLgMLwygtc0F10a0Dg70TOoouyFhdysuRMO51yY5ZlOZZLEal1h0t9YQW0Ko7oBwmCAHoic4HYbUyVeU3sfQ1xtXcPcf1aT303wAQhv66qzW")
}
func securityEncode(key, password, alphabet string) string {
	a, b := utf16.Encode([]rune(key)), utf16.Encode([]rune(password))
	out := make([]byte, max(len(a), len(b)))
	for i := range out {
		x, y := uint16(187), uint16(187)
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		out[i] = alphabet[int(x^y)%len(alphabet)]
	}
	return string(out)
}

var client = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (a *TPLinkXDR6010Adapter) call(ctx context.Context, path string, v object) (object, error) {
	b, _ := json.Marshal(v)
	req, e := http.NewRequestWithContext(ctx, "POST", a.base+path, bytes.NewReader(b))
	if e != nil {
		return nil, errRPC
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Referer", a.base+"/")
	res, e := a.httpClient().Do(req)
	if e != nil {
		return nil, fmt.Errorf("%w: %v", errRPC, e)
	}
	defer res.Body.Close()
	var o object
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&o) != nil {
		return nil, fmt.Errorf("%w: status=%d", errRPC, res.StatusCode)
	}
	code, ok := o["error_code"].(float64)
	if !ok {
		return nil, fmt.Errorf("%w: missing or non-numeric error_code", errRPC)
	}
	if code != 0 {
		if path == "/" {
			return nil, fmt.Errorf("%w: error_code=%v", ErrAuthFailed, code)
		}
		return nil, fmt.Errorf("%w: status=%d error_code=%v", errRPC, res.StatusCode, code)
	}
	return o, nil
}
func (a *TPLinkXDR6010Adapter) Probe(ctx context.Context, ip string) error {
	hc := a.HTTPClient
	*a = TPLinkXDR6010Adapter{HTTPClient: hc}
	addr, e := netip.ParseAddr(ip)
	if e != nil || !addr.Is4() || !addr.IsPrivate() {
		return errMismatch
	}
	a.base = "http://" + ip
	req, _ := http.NewRequestWithContext(ctx, "GET", a.base+"/", nil)
	r, e := a.httpClient().Do(req)
	if e != nil {
		return fmt.Errorf("%w: probe %v", errRPC, e)
	}
	r.Body.Close()
	if r.StatusCode != 200 {
		return fmt.Errorf("%w: probe status=%d", errRPC, r.StatusCode)
	}
	return nil
}
func (a *TPLinkXDR6010Adapter) Login(ctx context.Context, p string) error {
	a.stok = ""
	if p == "" {
		return ErrAuthFailed
	}
	o, e := a.call(ctx, "/", object{"method": "do", "login": object{"password": orgAuthPwd(p)}})
	if e != nil {
		return e
	}
	a.stok = str(o, "stok")
	_, _, e = a.identity(ctx)
	if e != nil {
		a.stok = ""
	}
	return e
}
func (a *TPLinkXDR6010Adapter) ds(ctx context.Context, v object) (object, error) {
	if a.stok == "" {
		return nil, errRPC
	}
	return a.call(ctx, "/stok="+a.stok+"/ds", v)
}
func obj(v any) object { o, _ := v.(object); return o }
func str(o object, keys ...string) string {
	for _, k := range keys {
		if s, ok := o[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}
func decoded(s string) string {
	if v, e := url.PathUnescape(s); e == nil {
		return v
	}
	return s
}
func (a *TPLinkXDR6010Adapter) identity(ctx context.Context) (string, string, error) {
	o, e := a.ds(ctx, object{"method": "get", "device_info": object{"name": "info"}})
	if e != nil {
		return "", "", e
	}
	info := obj(obj(o["device_info"])["info"])
	m, f := decoded(str(info, "model", "device_model", "product_name")), decoded(str(info, "sw_version", "firmware"))
	if strings.ReplaceAll(m, " ", "") != "TL-XDR6010易展版" || !(f == "1.0.4" || strings.HasPrefix(f, "1.0.4 ")) {
		return "", "", errMismatch
	}
	return m, f, nil
}
func clients(v any, src string, out *[]ClientEntry) {
	switch t := v.(type) {
	case []any:
		for _, row := range t {
			clients(row, src, out)
		}
	case object:
		mac := strings.ToUpper(strings.ReplaceAll(str(t, "mac", "macaddr", "mac_addr"), "-", ":"))
		ip := str(t, "ip", "ipaddr", "ip_addr")
		if mac == "" && ip == "" {
			for k, row := range t {
				source := src
				if strings.Contains(k, "hyfi") {
					source = "hyfi"
				}
				clients(row, source, out)
			}
			return
		}
		name := decoded(str(t, "hostname", "host_name", "name", "device_name", "model"))
		label := strings.ToLower(name + " " + decoded(str(t, "model", "type", "dev_type")))
		mesh := strings.HasPrefix(src, "hyfi") || strings.Contains(label, "hyfi") || strings.Contains(label, "tl-wdr") && strings.Contains(label, "易展")
		online := src == "online_host" || strings.HasPrefix(src, "hyfi") || str(t, "online", "is_online") == "1" || t["online"] == true || t["online"] == float64(1)
		*out = append(*out, ClientEntry{name, mac, ip, str(t, "ipv6", "ipv6_addr"), online, mesh, src})
	}
}
func (a *TPLinkXDR6010Adapter) ReadSnapshot(ctx context.Context) (s Snapshot, e error) {
	s.Model, s.Firmware, e = a.identity(ctx)
	if e != nil {
		return
	}
	o, e := a.ds(ctx, object{"method": "get", "dhcpd": object{"name": "udhcpd", "table": "dhcp_clients"}, "network": object{"name": []string{"lan", "wan_status"}}})
	if e != nil {
		return
	}
	d, n := obj(o["dhcpd"]), obj(o["network"])
	u, l := obj(d["udhcpd"]), obj(n["lan"])
	s.Router = str(l, "ipaddr", "ip")
	s.MAC = str(l, "macaddr", "mac")
	s.WAN = str(obj(n["wan_status"]), "ipaddr", "ip")
	if s.WAN == "" {
		s.WAN = str(obj(n["wan"]), "ipaddr", "ip")
	}
	for _, k := range []string{"pool_start", "start"} {
		if _, ok := u[k]; ok {
			s.StartKey = k
			break
		}
	}
	for _, k := range []string{"pool_end", "end"} {
		if _, ok := u[k]; ok {
			s.EndKey = k
			break
		}
	}
	for _, k := range []string{"dns1", "pri_dns", "primary_dns"} {
		if _, ok := u[k]; ok {
			s.DNSKey = k
			break
		}
	}
	for _, k := range []string{"dns2", "snd_dns", "secondary_dns"} {
		if _, ok := u[k]; ok {
			s.DNS2Key = k
			break
		}
	}
	s.DHCP = DHCPConfig{str(u, s.StartKey), str(u, s.EndKey), str(u, "gateway"), str(u, s.DNSKey), str(u, s.DNS2Key)}
	if d["dhcp_clients"] == nil || u["gateway"] == nil || u["enable"] == "0" || u["enable"] == false || u["enable"] == float64(0) || u["enable"] == "off" || !valid4(s.Router) || !valid4(s.DHCP.Start) || !valid4(s.DHCP.End) {
		return s, errMismatch
	}
	clients(d["dhcp_clients"], "dhcp_clients", &s.Clients)
	for _, q := range [][2]string{{"hosts_info", "host_info"}, {"hosts_info", "online_host"}, {"hyfi", "connected_ext"}} {
		r, err := a.ds(ctx, object{"method": "get", q[0]: object{"table": q[1]}})
		if err == nil {
			source := q[1]
			if q[0] == "hyfi" {
				source = "hyfi.connected_ext"
			}
			clients(obj(r[q[0]])[q[1]], source, &s.Clients)
		}
	}
	for _, c := range s.Clients {
		if c.IsMeshNode && c.MAC != "" {
			for i := range s.Clients {
				if s.Clients[i].MAC == c.MAC {
					s.Clients[i].IsMeshNode = true
				}
			}
		}
	}
	s.IPv6.Status = "IPv6 LAN RA 未核验，未接管"
	if r, err := a.ds(ctx, object{"method": "get", "network": object{"name": []string{"lanv6_status", "wanv6_status"}}}); err == nil {
		netObj := obj(r["network"])
		if v := obj(netObj["lanv6_status"]); v != nil {
			proto := str(v, "proto")
			if proto == "" {
				proto = "RA"
			}
			s.IPv6 = IPv6Config{
				Status:  "路由器管理 IPv6 (" + proto + ")，不支持自定义 IPv6 网关",
				LAN:     str(v, "prefix", "ip6addr"),
				Gateway: str(v, "ip6addr", "local_ip6addr"),
			}
		} else if v := obj(netObj["lanv6"]); v != nil {
			s.IPv6 = IPv6Config{Status: "路由器管理 RA，未确认支持自定义 IPv6 网关", LAN: str(v, "ipaddr", "prefix"), Gateway: str(v, "gateway")}
		}
	}
	return
}
func valid4(ip string) bool { v, e := netip.ParseAddr(ip); return e == nil && v.Is4() }
func (a *TPLinkXDR6010Adapter) ApplyGateway(ctx context.Context, p ApplyPlan) error {
	if !valid4(p.Gateway) || p.Gateway == p.Before.Router {
		return errMismatch
	}
	return a.write(ctx, p.Before, p.Gateway, false)
}
func (a *TPLinkXDR6010Adapter) RestoreSnapshot(ctx context.Context, s Snapshot) error {
	return a.write(ctx, s, s.DHCP.Gateway, true)
}
func (a *TPLinkXDR6010Adapter) write(ctx context.Context, s Snapshot, gw string, restore bool) error {
	cur, e := a.ReadSnapshot(ctx)
	if e != nil {
		return e
	}
	if cur.Router != s.Router || cur.MAC != s.MAC || cur.Model != s.Model || cur.Firmware != s.Firmware || (!restore && cur.DHCP != s.DHCP) || cur.IPv6 != s.IPv6 {
		return errMismatch
	}
	want := s.DHCP
	if !restore {
		if gwAddr, ge := netip.ParseAddr(gw); ge == nil {
			if startAddr, se := netip.ParseAddr(want.Start); se == nil {
				if endAddr, ee := netip.ParseAddr(want.End); ee == nil && gwAddr.Compare(startAddr) > 0 && gwAddr.Compare(endAddr) <= 0 {
					want.End = gwAddr.Prev().String()
				}
			}
		}
	}
	if !valid4(want.Start) || !valid4(want.End) || (gw != "" && !valid4(gw)) || (want.DNS != "" && !valid4(want.DNS)) || (want.DNS2 != "" && !valid4(want.DNS2)) {
		return errMismatch
	}
	want.Gateway = gw
	if cur.DHCP == want {
		return nil
	}
	// Never change RA. Preserve automatic DNS settings, including empty values.
	startKey, endKey := cur.StartKey, cur.EndKey
	if startKey == "" {
		startKey = "start"
	}
	if endKey == "" {
		endKey = "end"
	}
	fields := object{startKey: want.Start, endKey: want.End, "gateway": gw}
	if cur.DHCP.DNS != want.DNS {
		if cur.DNSKey == "" {
			return errMismatch
		}
		fields[cur.DNSKey] = want.DNS
	}
	if cur.DHCP.DNS2 != want.DNS2 {
		if cur.DNS2Key == "" {
			return errMismatch
		}
		fields[cur.DNS2Key] = want.DNS2
	}
	if _, e = a.ds(ctx, object{"method": "set", "dhcpd": object{"udhcpd": fields}}); e != nil {
		return e
	}
	var got Snapshot
	for attempt := 0; attempt < 5; attempt++ {
		wait := 2 * time.Second
		if attempt == 0 {
			wait = 3 * time.Second
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		got, e = a.ReadSnapshot(ctx)
		if e == nil {
			break
		}
	}
	if e != nil {
		return e
	}
	if got.DHCP != want || got.IPv6 != s.IPv6 || got.Router != s.Router || got.MAC != s.MAC {
		return errMismatch
	}
	return nil
}
