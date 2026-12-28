package controlapi

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	adminPasscodeFile     = "admin-passcode"
	adminPasscodeHashFile = "admin-passcode-hash"
	setupTokenFile        = "setup-token"
	setupTokenTTL         = 30 * time.Minute
	pbkdf2Iterations      = 210_000
	pbkdf2SaltBytes       = 16
	pbkdf2KeyBytes        = 32
	minAdminPasswordLen   = 8
	maxAdminPasswordLen   = 128
)

type webSession struct {
	Expires         time.Time
	CSRFToken       string
	SetupAuthorized bool
}

type WebSessionStatus struct {
	Authenticated   bool   `json:"authenticated"`
	NeedsSetup      bool   `json:"needs_setup,omitempty"`
	SetupAuthorized bool   `json:"setup_authorized,omitempty"`
	CSRFToken       string `json:"csrf_token,omitempty"`
}

type adminAuthState struct {
	Hash           string
	LegacyPasscode string
	NeedsSetup     bool
}

type setupTokenRecord struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
	UID       int       `json:"uid"`
}

func hashAdminPasscode(passcode string) (string, error) {
	salt := make([]byte, pbkdf2SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, passcode, salt, pbkdf2Iterations, pbkdf2KeyBytes)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdf2Iterations, hex.EncodeToString(salt), hex.EncodeToString(key)), nil
}

func verifyAdminPasscodeHash(passcode, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iters, err := strconv.Atoi(parts[1])
	if err != nil || iters < 10_000 || iters > 1_000_000 {
		return false
	}
	salt, err := hex.DecodeString(parts[2])
	if err != nil || len(salt) < 8 {
		return false
	}
	want, err := hex.DecodeString(parts[3])
	if err != nil || len(want) < 16 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, passcode, salt, iters, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// AdminPasscode returns the persistent per-installation web admin passcode
// stored with 0600 permissions inside the control store directory.
// It is retained for legacy upgrade compatibility and explicit test seeding;
// fresh V2 installs use LoadAdminAuthState + first-run web setup instead.
func (s *Store) AdminPasscode() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	path := filepath.Join(s.dir, adminPasscodeFile)
	data, err := os.ReadFile(path)
	if err == nil {
		code := strings.TrimSpace(string(data))
		if code != "" {
			return code, nil
		}
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	code := randomToken(12)
	if err := writeAtomic(path, []byte(code+"\n"), 0o600); err != nil {
		return "", err
	}
	return code, nil
}

// LoadAdminAuthState inspects persisted admin credentials without creating a
// plaintext default passcode file on a fresh installation.
func (s *Store) LoadAdminAuthState() (adminAuthState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadAdminAuthStateLocked()
}

func (s *Store) loadAdminAuthStateLocked() (adminAuthState, error) {
	hashPath := filepath.Join(s.dir, adminPasscodeHashFile)
	if data, err := os.ReadFile(hashPath); err == nil {
		h := strings.TrimSpace(string(data))
		if h != "" {
			return adminAuthState{Hash: h, NeedsSetup: false}, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return adminAuthState{}, err
	}

	legacyPath := filepath.Join(s.dir, adminPasscodeFile)
	if data, err := os.ReadFile(legacyPath); err == nil {
		code := strings.TrimSpace(string(data))
		if code != "" {
			return adminAuthState{LegacyPasscode: code, NeedsSetup: false}, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return adminAuthState{}, err
	}

	return adminAuthState{NeedsSetup: true}, nil
}

// SaveAdminPasscodeHash stores a hashed admin passcode, removes any legacy
// plaintext passcode file, and invalidates the single-use setup token.
func (s *Store) SaveAdminPasscodeHash(encodedHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := writeAtomic(filepath.Join(s.dir, adminPasscodeHashFile), []byte(encodedHash+"\n"), 0o600); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(s.dir, adminPasscodeFile))
	_ = os.Remove(filepath.Join(s.dir, setupTokenFile))
	return nil
}

// EnsureSetupToken ensures an unexpired single-use setup token exists while the
// installation awaits first-time admin initialization.
func (s *Store) EnsureSetupToken() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.loadAdminAuthStateLocked()
	if err != nil {
		return err
	}
	if !state.NeedsSetup {
		_ = os.Remove(filepath.Join(s.dir, setupTokenFile))
		return nil
	}
	if rec, err := s.readSetupTokenLocked(); err == nil && rec.Token != "" && rec.UID == os.Getuid() && time.Now().Before(rec.ExpiresAt) {
		return nil
	}
	return s.writeSetupTokenLocked()
}

// RefreshSetupToken replaces the setup token only if the installation has not
// yet been initialized. Refuses to overwrite an initialized admin credential.
func (s *Store) RefreshSetupToken() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.loadAdminAuthStateLocked()
	if err != nil {
		return err
	}
	if !state.NeedsSetup {
		return errors.New("admin password is already initialized")
	}
	return s.writeSetupTokenLocked()
}

// ResetAdminAuth clears existing admin credentials and issues a fresh local
// single-use setup token bound to the current OS user.
func (s *Store) ResetAdminAuth() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(s.dir, adminPasscodeHashFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(filepath.Join(s.dir, adminPasscodeFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return s.writeSetupTokenLocked()
}

func (s *Store) writeSetupTokenLocked() error {
	rec := setupTokenRecord{
		Token:     randomToken(32),
		ExpiresAt: time.Now().UTC().Add(setupTokenTTL),
		UID:       os.Getuid(),
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(s.dir, setupTokenFile), append(data, '\n'), 0o600)
}

func (s *Store) readSetupTokenLocked() (setupTokenRecord, error) {
	var rec setupTokenRecord
	data, err := os.ReadFile(filepath.Join(s.dir, setupTokenFile))
	if err != nil {
		return rec, err
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		return rec, err
	}
	return rec, nil
}

func (s *Store) verifySetupToken(candidate string) bool {
	trimmed := strings.TrimSpace(candidate)
	if trimmed == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.readSetupTokenLocked()
	if err != nil || rec.Token == "" {
		return false
	}
	if rec.UID != os.Getuid() || !time.Now().Before(rec.ExpiresAt) {
		return false
	}
	return secureEqual(trimmed, rec.Token)
}

func (s *Store) clearSetupToken() {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = os.Remove(filepath.Join(s.dir, setupTokenFile))
}

func (s *Server) normalizeAllowedHosts(primaryAddr string, extraAddrs []string) {
	hosts := map[string]bool{
		"127.0.0.1": true,
		"localhost": true,
	}
	origins := map[string]bool{}
	addOrigin := func(addr string) {
		host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
		if err != nil || host == "" || port == "" {
			return
		}
		hosts[host] = true
		origins["http://"+net.JoinHostPort(host, port)] = true
		if host == "127.0.0.1" {
			origins["http://localhost:"+port] = true
		}
		if host == "localhost" {
			origins["http://127.0.0.1:"+port] = true
		}
	}
	addOrigin(primaryAddr)
	for _, extra := range extraAddrs {
		addOrigin(extra)
	}
	s.allowedHosts = hosts
	s.allowedOrigins = origins
}

func (s *Server) hostAllowed(hostHeader string) bool {
	host := strings.TrimSpace(hostHeader)
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	if len(s.allowedHosts) == 0 {
		return host == "127.0.0.1" || host == "localhost"
	}
	return s.allowedHosts[host]
}

func isLoopbackHost(hostHeader string) bool {
	host := strings.TrimSpace(hostHeader)
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func isLocalLoopbackRequest(r *http.Request) bool {
	if r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-IP") != "" || r.Header.Get("Forwarded") != "" {
		return false
	}
	if !isLoopbackHost(r.Host) {
		return false
	}
	remoteHost := strings.TrimSpace(r.RemoteAddr)
	if parsed, _, err := net.SplitHostPort(remoteHost); err == nil {
		remoteHost = parsed
	}
	if remoteHost == "" {
		return false
	}
	ip := net.ParseIP(remoteHost)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) originAllowed(origin string) bool {
	trimmed := strings.TrimSpace(origin)
	if trimmed == "" {
		return false
	}
	if len(s.allowedOrigins) == 0 {
		return trimmed == s.baseURL
	}
	return s.allowedOrigins[trimmed]
}

func (s *Server) currentSessionRaw(r *http.Request) (string, webSession, bool) {
	cookie, err := r.Cookie("opensurge_session")
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		return "", webSession{}, false
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, exists := s.sessions[cookie.Value]
	if !exists {
		return "", webSession{}, false
	}
	if !now.Before(rec.Expires) {
		delete(s.sessions, cookie.Value)
		return "", webSession{}, false
	}
	rec.Expires = now.Add(webSessionIdleTimeout)
	if rec.CSRFToken == "" {
		rec.CSRFToken = randomToken(24)
	}
	s.sessions[cookie.Value] = rec
	return cookie.Value, rec, true
}

func (s *Server) currentSession(r *http.Request) (string, webSession, bool) {
	cookieVal, rec, ok := s.currentSessionRaw(r)
	if !ok || rec.SetupAuthorized {
		return "", webSession{}, false
	}
	return cookieVal, rec, true
}

func (s *Server) verifyAdminCredential(passcode string) bool {
	s.mu.Lock()
	hash := s.adminPasscodeHash
	legacy := s.adminPasscode
	token := s.token
	s.mu.Unlock()
	if hash != "" && verifyAdminPasscodeHash(passcode, hash) {
		return true
	}
	if legacy != "" && secureEqual(passcode, legacy) {
		return true
	}
	return secureEqual(passcode, token)
}

func (s *Server) handleAuthSession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	s.mu.Lock()
	needsSetup := s.needsSetup
	s.mu.Unlock()
	if needsSetup {
		setupAuth := false
		csrf := ""
		if isLocalLoopbackRequest(r) {
			if cookieVal, rec, ok := s.currentSessionRaw(r); ok && rec.SetupAuthorized {
				setupAuth = true
				csrf = rec.CSRFToken
				setWebSessionCookie(w, cookieVal, time.Now())
			}
		}
		writeJSON(w, http.StatusOK, WebSessionStatus{
			Authenticated:   false,
			NeedsSetup:      true,
			SetupAuthorized: setupAuth,
			CSRFToken:       csrf,
		})
		return
	}
	if cookieVal, rec, ok := s.currentSession(r); ok {
		setWebSessionCookie(w, cookieVal, time.Now())
		writeJSON(w, http.StatusOK, WebSessionStatus{
			Authenticated: true,
			NeedsSetup:    false,
			CSRFToken:     rec.CSRFToken,
		})
		return
	}
	writeJSON(w, http.StatusOK, WebSessionStatus{Authenticated: false, NeedsSetup: false})
}

// handleAuthSetupGrant allows the local native launcher (running as the install
// user) to exchange the 0600 setup-token file via HTTP header for a short-lived
// single-use browser bootstrap URL. Neither the setup token nor any password is
// ever placed in a URL.
func (s *Server) handleAuthSetupGrant(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !isLocalLoopbackRequest(r) {
		writeError(w, http.StatusForbidden, "local_only", "initial setup is allowed only from localhost")
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && !s.originAllowed(origin) {
		writeError(w, http.StatusForbidden, "origin_rejected", "setup origin is not allowed")
		return
	}
	s.mu.Lock()
	needsSetup := s.needsSetup
	s.mu.Unlock()
	if !needsSetup {
		writeError(w, http.StatusConflict, "setup_already_completed", "admin password is already initialized")
		return
	}
	setupToken := r.Header.Get("X-Setup-Token")
	if !s.store.verifySetupToken(setupToken) {
		writeError(w, http.StatusUnauthorized, "invalid_setup_token", "invalid or expired local setup token")
		return
	}
	code := randomToken(24)
	now := time.Now()
	expires := now.Add(60 * time.Second).UTC()
	s.mu.Lock()
	for k, g := range s.bootstraps {
		if now.After(g.expires) {
			delete(s.bootstraps, k)
		}
	}
	s.bootstraps[code] = bootstrapGrant{expires: expires, path: "", setup: true}
	s.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]any{
		"bootstrap_url": s.baseURL + "/bootstrap?code=" + code,
		"expires_at":    expires,
	})
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !isLocalLoopbackRequest(r) {
		writeError(w, http.StatusForbidden, "local_only", "initial setup is allowed only from localhost")
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && !s.originAllowed(origin) {
		writeError(w, http.StatusForbidden, "origin_rejected", "setup origin is not allowed")
		return
	}
	s.mu.Lock()
	needsSetup := s.needsSetup
	s.mu.Unlock()
	if !needsSetup {
		writeError(w, http.StatusConflict, "setup_already_completed", "admin password is already initialized")
		return
	}

	authorized := false
	if headerToken := r.Header.Get("X-Setup-Token"); headerToken != "" {
		if s.store.verifySetupToken(headerToken) {
			authorized = true
		}
	} else if _, rec, ok := s.currentSessionRaw(r); ok && rec.SetupAuthorized {
		if origin := r.Header.Get("Origin"); origin != "" && !s.originAllowed(origin) {
			writeError(w, http.StatusForbidden, "origin_rejected", "setup origin is not allowed")
			return
		}
		if secureEqual(r.Header.Get("X-CSRF-Token"), rec.CSRFToken) {
			authorized = true
		} else {
			writeError(w, http.StatusForbidden, "csrf_rejected", "missing or invalid CSRF token")
			return
		}
	}
	if !authorized {
		writeError(w, http.StatusUnauthorized, "setup_authorization_required", "open FlowWatch from Applications to authorize first-time setup")
		return
	}

	var req struct {
		Password        string `json:"password"`
		ConfirmPassword string `json:"confirm_password"`
	}
	if err := decodeJSON(r, &req, 4<<10); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if len(req.Password) < minAdminPasswordLen || len(req.Password) > maxAdminPasswordLen || strings.TrimSpace(req.Password) == "" {
		writeError(w, http.StatusBadRequest, "invalid_password", fmt.Sprintf("管理员密码长度须为 %d–%d 个字符", minAdminPasswordLen, maxAdminPasswordLen))
		return
	}
	if req.ConfirmPassword != "" && req.ConfirmPassword != req.Password {
		writeError(w, http.StatusBadRequest, "password_mismatch", "两次输入的密码不一致")
		return
	}

	encodedHash, err := hashAdminPasscode(req.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "setup_failed", "无法保存管理员密码")
		return
	}

	s.mu.Lock()
	if !s.needsSetup {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "setup_already_completed", "admin password is already initialized")
		return
	}
	if err := s.store.SaveAdminPasscodeHash(encodedHash); err != nil {
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "setup_failed", "无法写入管理员凭据")
		return
	}
	s.adminPasscodeHash = encodedHash
	s.adminPasscode = ""
	s.needsSetup = false
	s.failedLoginCount = 0
	s.loginBlockedUntil = time.Time{}
	// Invalidate all prior setup grants and sessions on initialization.
	for k, g := range s.bootstraps {
		if g.setup {
			delete(s.bootstraps, k)
		}
	}
	s.sessions = map[string]webSession{}
	sessionID := randomToken(32)
	csrfToken := randomToken(24)
	now := time.Now()
	s.sessions[sessionID] = webSession{
		Expires:   now.Add(webSessionIdleTimeout),
		CSRFToken: csrfToken,
	}
	s.mu.Unlock()

	setWebSessionCookie(w, sessionID, now)
	writeJSON(w, http.StatusOK, WebSessionStatus{
		Authenticated: true,
		NeedsSetup:    false,
		CSRFToken:     csrfToken,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if origin := r.Header.Get("Origin"); origin != "" && !s.originAllowed(origin) {
		writeError(w, http.StatusForbidden, "origin_rejected", "login origin is not allowed")
		return
	}
	s.mu.Lock()
	needsSetup := s.needsSetup
	s.mu.Unlock()
	if needsSetup {
		writeError(w, http.StatusConflict, "setup_required", "请先完成首次管理员密码设置")
		return
	}
	var req struct {
		Passcode string `json:"passcode"`
	}
	if err := decodeJSON(r, &req, 4<<10); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	now := time.Now()
	s.mu.Lock()
	if now.Before(s.loginBlockedUntil) {
		s.mu.Unlock()
		writeError(w, http.StatusTooManyRequests, "login_rate_limited", "too many failed login attempts; retry shortly")
		return
	}
	s.mu.Unlock()

	passcode := strings.TrimSpace(req.Passcode)
	if !s.verifyAdminCredential(passcode) {
		s.mu.Lock()
		s.failedLoginCount++
		if s.failedLoginCount >= 5 {
			s.loginBlockedUntil = now.Add(30 * time.Second)
			s.failedLoginCount = 0
		}
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid admin passcode")
		return
	}

	sessionID := randomToken(32)
	csrfToken := randomToken(24)
	s.mu.Lock()
	s.failedLoginCount = 0
	s.loginBlockedUntil = time.Time{}
	s.sessions[sessionID] = webSession{
		Expires:   now.Add(webSessionIdleTimeout),
		CSRFToken: csrfToken,
	}
	s.mu.Unlock()
	setWebSessionCookie(w, sessionID, now)
	writeJSON(w, http.StatusOK, WebSessionStatus{
		Authenticated: true,
		NeedsSetup:    false,
		CSRFToken:     csrfToken,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	cookieVal, rec, ok := s.currentSession(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication_required", "sign in first")
		return
	}
	if origin := r.Header.Get("Origin"); !s.originAllowed(origin) {
		writeError(w, http.StatusForbidden, "origin_rejected", "mutation origin is not allowed")
		return
	}
	if !secureEqual(r.Header.Get("X-CSRF-Token"), rec.CSRFToken) {
		writeError(w, http.StatusForbidden, "csrf_rejected", "missing or invalid CSRF token")
		return
	}
	s.mu.Lock()
	delete(s.sessions, cookieVal)
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     "opensurge_session",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
