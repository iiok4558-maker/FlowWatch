package controlapi

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestIdleManualPolicy(t *testing.T) {
	s, h, _ := newTestV2Server(t)
	at := time.Now().Add(-time.Hour)
	d := V2EnrolledDevice{MAC: "02:42:10:20:30:13", IP: "172.27.41.117", EnrollmentMode: V2EnrollmentManualGateway, LastConfirmedAt: &at}
	d.ID = normalizeV2DeviceID(d.MAC, d.IP)
	h.syncedDevices = []V2EnrolledDevice{d}
	if err := s.store.SaveV2Devices(h.syncedDevices); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{d.IP, "172.27.41.150"} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(`{"enabled":true,"ip":"`+ip+`"}`))
		r.SetPathValue("id", d.ID)
		w := httptest.NewRecorder()
		s.handleV2DeviceProxy(w, r)
		if ip == d.IP && (w.Code != 200 || !strings.Contains(w.Body.String(), `"result_state":"pending"`)) || ip != d.IP && w.Code != 409 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if len(h.proxyToggles) != 1 {
		t.Fatal(h.proxyToggles)
	}
}
