package controlapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func newFreshV2Server(t *testing.T) (*Server, string) {
	t.Helper()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("gateway:\n  mode: same_lan_selective_l2\n  interface: en0\n  lan_ip: 192.0.2.254\n  upstream_interface: en0\ndhcp:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	storeDir := filepath.Join(tmp, "store")
	srv, err := New(Options{
		ConfigPath: cfgPath,
		Addr:       "127.0.0.1:8080",
		StoreDir:   storeDir,
		V2Mode:     true,
		Version:    "1.0.0",
		V2Helper:   &fakeV2Helper{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv, storeDir
}

func readSetupTokenFromStore(t *testing.T, storeDir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(storeDir, setupTokenFile))
	if err != nil {
		t.Fatalf("expected setup-token file: %v", err)
	}
	var rec setupTokenRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Token == "" || rec.UID != os.Getuid() {
		t.Fatalf("unexpected setup-token record: uid=%d empty=%v", rec.UID, rec.Token == "")
	}
	return rec.Token
}

func TestV2FirstRunSetupFlowAndRejections(t *testing.T) {
	srv, storeDir := newFreshV2Server(t)
	h := srv.Handler()

	// Fresh install must NOT create plaintext admin-passcode.
	if _, err := os.Stat(filepath.Join(storeDir, adminPasscodeFile)); !os.IsNotExist(err) {
		t.Fatal("fresh install must not create plaintext admin-passcode")
	}

	// Session reports needs_setup=true, authenticated=false, setup_authorized=false.
	sessReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/auth/session", nil)
	sessReq.Host = "127.0.0.1:8080"
	sessReq.RemoteAddr = "127.0.0.1:50000"
	sessRec := httptest.NewRecorder()
	h.ServeHTTP(sessRec, sessReq)
	var sess WebSessionStatus
	if err := json.Unmarshal(sessRec.Body.Bytes(), &sess); err != nil {
		t.Fatal(err)
	}
	if !sess.NeedsSetup || sess.Authenticated || sess.SetupAuthorized {
		t.Fatalf("unexpected fresh session state: %+v", sess)
	}

	// Login must be refused while setup is pending.
	loginReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/auth/login", strings.NewReader(`{"passcode":"anything123"}`))
	loginReq.Host = "127.0.0.1:8080"
	loginReq.RemoteAddr = "127.0.0.1:50001"
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 login during setup, got %d", loginRec.Code)
	}

	token := readSetupTokenFromStore(t, storeDir)

	// Remote setup attempt (non-loopback RemoteAddr) must be rejected.
	remoteGrant := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/auth/setup/grant", nil)
	remoteGrant.Host = "127.0.0.1:8080"
	remoteGrant.RemoteAddr = "192.0.2.99:44321"
	remoteGrant.Header.Set("X-Setup-Token", token)
	remoteRec := httptest.NewRecorder()
	h.ServeHTTP(remoteRec, remoteGrant)
	if remoteRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for remote setup grant, got %d", remoteRec.Code)
	}

	// Proxied setup attempt (X-Forwarded-For) must be rejected.
	proxySetup := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/auth/setup", strings.NewReader(`{"password":"StrongPassword!1","confirm_password":"StrongPassword!1"}`))
	proxySetup.Host = "127.0.0.1:8080"
	proxySetup.RemoteAddr = "127.0.0.1:50002"
	proxySetup.Header.Set("X-Forwarded-For", "192.0.2.99")
	proxySetup.Header.Set("X-Setup-Token", token)
	proxyRec := httptest.NewRecorder()
	h.ServeHTTP(proxyRec, proxySetup)
	if proxyRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for forwarded setup, got %d", proxyRec.Code)
	}

	// Unauthenticated setup without cookie or token must be rejected.
	unauthSetup := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/auth/setup", strings.NewReader(`{"password":"StrongPassword!1","confirm_password":"StrongPassword!1"}`))
	unauthSetup.Host = "127.0.0.1:8080"
	unauthSetup.RemoteAddr = "127.0.0.1:50002"
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthSetup)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without setup token, got %d", unauthRec.Code)
	}

	// Launcher exchanges setup token for one-time bootstrap URL (never exposing token in URL).
	grantReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/auth/setup/grant", nil)
	grantReq.Host = "127.0.0.1:8080"
	grantReq.RemoteAddr = "127.0.0.1:50003"
	grantReq.Header.Set("X-Setup-Token", token)
	grantRec := httptest.NewRecorder()
	h.ServeHTTP(grantRec, grantReq)
	if grantRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 grant, got %d: %s", grantRec.Code, grantRec.Body.String())
	}
	var grantResp struct {
		BootstrapURL string `json:"bootstrap_url"`
	}
	if err := json.Unmarshal(grantRec.Body.Bytes(), &grantResp); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(grantResp.BootstrapURL, token) || !strings.Contains(grantResp.BootstrapURL, "/bootstrap?code=") {
		t.Fatalf("unexpected bootstrap URL: %s", grantResp.BootstrapURL)
	}

	// Redeem bootstrap code once -> redirects to / and sets setup-only cookie.
	bootReq := httptest.NewRequest(http.MethodGet, grantResp.BootstrapURL, nil)
	bootReq.Host = "127.0.0.1:8080"
	bootReq.RemoteAddr = "127.0.0.1:50004"
	bootRec := httptest.NewRecorder()
	h.ServeHTTP(bootRec, bootReq)
	if bootRec.Code != http.StatusFound || bootRec.Header().Get("Location") != "/" {
		t.Fatalf("expected 302 -> /, got %d %s", bootRec.Code, bootRec.Header().Get("Location"))
	}
	cookies := bootRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected setup cookie")
	}

	// Reusing the same bootstrap code must fail.
	bootReplay := httptest.NewRequest(http.MethodGet, grantResp.BootstrapURL, nil)
	bootReplay.Host = "127.0.0.1:8080"
	bootReplay.RemoteAddr = "127.0.0.1:50004"
	replayRec := httptest.NewRecorder()
	h.ServeHTTP(replayRec, bootReplay)
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 replaying bootstrap code, got %d", replayRec.Code)
	}

	// Setup-only cookie MUST NOT access authenticated API routes.
	privReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/v2/settings", nil)
	privReq.Host = "127.0.0.1:8080"
	privReq.RemoteAddr = "127.0.0.1:50004"
	privReq.AddCookie(cookies[0])
	privRec := httptest.NewRecorder()
	h.ServeHTTP(privRec, privReq)
	if privRec.Code != http.StatusUnauthorized {
		t.Fatalf("setup-only cookie must not access protected API, got %d", privRec.Code)
	}

	// Fetch session with setup cookie -> setup_authorized=true and CSRF token.
	authSessReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/auth/session", nil)
	authSessReq.Host = "127.0.0.1:8080"
	authSessReq.RemoteAddr = "127.0.0.1:50004"
	authSessReq.AddCookie(cookies[0])
	authSessRec := httptest.NewRecorder()
	h.ServeHTTP(authSessRec, authSessReq)
	var setupSess WebSessionStatus
	if err := json.Unmarshal(authSessRec.Body.Bytes(), &setupSess); err != nil {
		t.Fatal(err)
	}
	if !setupSess.NeedsSetup || !setupSess.SetupAuthorized || setupSess.Authenticated || setupSess.CSRFToken == "" {
		t.Fatalf("unexpected setup session: %+v", setupSess)
	}

	// Short password & mismatched confirm must fail cleanly.
	for _, body := range []string{
		`{"password":"short","confirm_password":"short"}`,
		`{"password":"ValidPassword!1","confirm_password":"OtherPassword!2"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/auth/setup", strings.NewReader(body))
		req.Host = "127.0.0.1:8080"
		req.RemoteAddr = "127.0.0.1:50004"
		req.Header.Set("Origin", "http://127.0.0.1:8080")
		req.Header.Set("X-CSRF-Token", setupSess.CSRFToken)
		req.AddCookie(cookies[0])
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d", body, rec.Code)
		}
	}

	// Valid setup succeeds, persists hash, deletes setup-token, and authenticates.
	okBody, _ := json.Marshal(map[string]string{"password": "FlowWatch!2026", "confirm_password": "FlowWatch!2026"})
	okReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/auth/setup", bytes.NewReader(okBody))
	okReq.Host = "127.0.0.1:8080"
	okReq.RemoteAddr = "127.0.0.1:50004"
	okReq.Header.Set("Origin", "http://127.0.0.1:8080")
	okReq.Header.Set("X-CSRF-Token", setupSess.CSRFToken)
	okReq.AddCookie(cookies[0])
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 setup, got %d: %s", okRec.Code, okRec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(storeDir, setupTokenFile)); !os.IsNotExist(err) {
		t.Fatal("setup-token must be removed after initialization")
	}
	hashData, err := os.ReadFile(filepath.Join(storeDir, adminPasscodeHashFile))
	if err != nil || !strings.HasPrefix(string(hashData), "pbkdf2-sha256$") || strings.Contains(string(hashData), "FlowWatch!2026") {
		t.Fatalf("expected salted pbkdf2 hash, got err=%v", err)
	}

	// Duplicate setup MUST be rejected (409).
	dupReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/auth/setup", bytes.NewReader(okBody))
	dupReq.Host = "127.0.0.1:8080"
	dupReq.RemoteAddr = "127.0.0.1:50005"
	dupReq.Header.Set("X-Setup-Token", token)
	dupRec := httptest.NewRecorder()
	h.ServeHTTP(dupRec, dupReq)
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate setup, got %d", dupRec.Code)
	}

	// Normal login works with the newly configured password.
	lReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/auth/login", strings.NewReader(`{"passcode":"FlowWatch!2026"}`))
	lReq.Host = "127.0.0.1:8080"
	lReq.RemoteAddr = "127.0.0.1:50006"
	lRec := httptest.NewRecorder()
	h.ServeHTTP(lRec, lReq)
	if lRec.Code != http.StatusOK {
		t.Fatalf("expected 200 login after setup, got %d", lRec.Code)
	}
}

func TestV2LegacyAdminPasscodeUpgradePreserved(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("gateway:\n  mode: same_lan_selective_l2\n  interface: en0\n  lan_ip: 192.0.2.254\n  upstream_interface: en0\ndhcp:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	storeDir := filepath.Join(tmp, "store")
	if err := os.MkdirAll(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const legacy = "legacy-existing-code"
	if err := os.WriteFile(filepath.Join(storeDir, adminPasscodeFile), []byte(legacy+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		ConfigPath: cfgPath,
		Addr:       "127.0.0.1:8080",
		StoreDir:   storeDir,
		V2Mode:     true,
		V2Helper:   &fakeV2Helper{},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Upgrade must NOT enter setup mode or create setup-token.
	sessReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/auth/session", nil)
	sessReq.Host = "127.0.0.1:8080"
	sessRec := httptest.NewRecorder()
	h.ServeHTTP(sessRec, sessReq)
	var sess WebSessionStatus
	_ = json.Unmarshal(sessRec.Body.Bytes(), &sess)
	if sess.NeedsSetup {
		t.Fatal("upgrade with existing admin-passcode must not re-enter setup")
	}
	if _, err := os.Stat(filepath.Join(storeDir, setupTokenFile)); !os.IsNotExist(err) {
		t.Fatal("upgrade must not create setup-token")
	}

	// Legacy password must continue to authenticate.
	lReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/auth/login", strings.NewReader(`{"passcode":"`+legacy+`"}`))
	lReq.Host = "127.0.0.1:8080"
	lRec := httptest.NewRecorder()
	h.ServeHTTP(lRec, lReq)
	if lRec.Code != http.StatusOK {
		t.Fatalf("expected legacy passcode login 200, got %d", lRec.Code)
	}

	// RefreshSetupToken must refuse when already initialized.
	if err := srv.store.RefreshSetupToken(); err == nil {
		t.Fatal("RefreshSetupToken must refuse initialized store")
	}

	// ResetAdminAuth clears existing credential and issues a fresh setup token.
	if err := srv.store.ResetAdminAuth(); err != nil {
		t.Fatal(err)
	}
	st, err := srv.store.LoadAdminAuthState()
	if err != nil || !st.NeedsSetup {
		t.Fatalf("expected NeedsSetup=true after ResetAdminAuth, got %+v err=%v", st, err)
	}
	_ = readSetupTokenFromStore(t, storeDir)
}

func TestV2ExpiredSetupTokenRejected(t *testing.T) {
	srv, storeDir := newFreshV2Server(t)
	expired := setupTokenRecord{Token: "expired-tok", ExpiresAt: time.Now().Add(-time.Minute), UID: os.Getuid()}
	raw, _ := json.Marshal(expired)
	if err := os.WriteFile(filepath.Join(storeDir, setupTokenFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/auth/setup/grant", nil)
	req.Host = "127.0.0.1:8080"
	req.RemoteAddr = "127.0.0.1:50010"
	req.Header.Set("X-Setup-Token", "expired-tok")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired token, got %d", rec.Code)
	}
}

func TestV2BootstrapCodeConcurrentSingleUseAndHeaders(t *testing.T) {
	srv, storeDir := newFreshV2Server(t)
	h := srv.Handler()
	token := readSetupTokenFromStore(t, storeDir)

	grantReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/auth/setup/grant", nil)
	grantReq.Host = "127.0.0.1:8080"
	grantReq.RemoteAddr = "127.0.0.1:51000"
	grantReq.Header.Set("X-Setup-Token", token)
	grantRec := httptest.NewRecorder()
	h.ServeHTTP(grantRec, grantReq)
	if grantRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 grant, got %d", grantRec.Code)
	}
	var resp struct {
		BootstrapURL string `json:"bootstrap_url"`
	}
	if err := json.Unmarshal(grantRec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(resp.BootstrapURL, token) {
		t.Fatal("bootstrap URL must never contain setup token")
	}

	const attempts = 10
	codes := make(chan int, attempts)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req := httptest.NewRequest(http.MethodGet, resp.BootstrapURL, nil)
			req.Host = "127.0.0.1:8080"
			req.RemoteAddr = "127.0.0.1:51001"
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code == http.StatusFound {
				if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Referrer-Policy") != "no-referrer" {
					codes <- -1
					return
				}
				if strings.Contains(rec.Header().Get("Location"), "code=") {
					codes <- -2
					return
				}
			}
			codes <- rec.Code
		}()
	}
	close(start)
	wg.Wait()
	close(codes)

	var okCount, deniedCount int
	for c := range codes {
		switch c {
		case http.StatusFound:
			okCount++
		case http.StatusUnauthorized:
			deniedCount++
		default:
			t.Fatalf("unexpected concurrent bootstrap status/header code: %d", c)
		}
	}
	if okCount != 1 || deniedCount != attempts-1 {
		t.Fatalf("expected strictly 1 success and %d rejections, got ok=%d denied=%d", attempts-1, okCount, deniedCount)
	}
}
