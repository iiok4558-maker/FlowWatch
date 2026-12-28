package controlapi

import (
	"context"
	"errors"
	"net/http"
	"os/exec"
	"strings"

	"open-mihomo-gateway/internal/routeradapter"
)

type routerKeychain interface {
	Get(context.Context, string) (string, error)
	Set(context.Context, string, string) error
	Delete(context.Context, string) error
}

type securityKeychain struct{}

const routerService = "com.flowwatch.router-auth"

func (securityKeychain) Get(ctx context.Context, ip string) (string, error) {
	b, err := exec.CommandContext(ctx, "/usr/bin/security", "find-generic-password", "-a", ip, "-s", routerService, "-w").Output()
	return strings.TrimSuffix(string(b), "\n"), err
}
func quoteSecurityArg(s string) (string, error) {
	if strings.ContainsAny(s, "\r\n\x00") {
		return "", errors.New("invalid keychain argument")
	}
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + replacer.Replace(s) + `"`, nil
}

func (securityKeychain) Set(ctx context.Context, ip, pw string) error {
	qIP, err := quoteSecurityArg(ip)
	if err != nil {
		return err
	}
	qPW, err := quoteSecurityArg(pw)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/security", "-i")
	cmd.Stdin = strings.NewReader("add-generic-password -U -a " + qIP + " -s " + routerService + " -w " + qPW + "\n")
	return cmd.Run()
}
func (securityKeychain) Delete(ctx context.Context, ip string) error {
	err := exec.CommandContext(ctx, "/usr/bin/security", "delete-generic-password", "-a", ip, "-s", routerService).Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 44 {
		return nil
	}
	return err
}

type routerAuthStatus struct {
	Authenticated  bool   `json:"authenticated"`
	RouterIP       string `json:"router_ip"`
	RouterModel    string `json:"router_model"`
	RouterFirmware string `json:"router_firmware"`
	KeychainSaved  bool   `json:"keychain_saved"`
	Mode           string `json:"auth_mode"`
}

func (m *deploymentManager) authStatus(ip string) routerAuthStatus {
	ip = firstNonEmpty(ip, m.sessionIP, m.routerIP)
	a := routerAuthStatus{RouterIP: ip, Mode: "none", KeychainSaved: ip != "" && ip == m.savedIP}
	if ip == m.routerIP {
		a.RouterModel, a.RouterFirmware = m.routerModel, m.routerFirmware
	}
	if ip != "" && ip == m.sessionIP {
		a.Authenticated = true
		a.Mode = firstNonEmpty(m.authMode, "session")
	}
	return a
}

func (m *deploymentManager) clearSession() {
	m.sessionIP, m.pw, m.token, m.authMode = "", "", "", "none"
	if a, ok := m.adapter.(*routeradapter.TPLinkXDR6010Adapter); ok {
		m.adapter = &routeradapter.TPLinkXDR6010Adapter{HTTPClient: a.HTTPClient}
	}
	if s, ok := m.adapter.(interface{ ClearSession() }); ok {
		s.ClearSession()
	}
}

func (s *Server) handleRouterAuth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	m := s.deployMgr()
	if !m.TryLock() {
		writeError(w, 409, "operation_busy", "部署操作正在进行")
		return
	}
	defer m.Unlock()
	ctx := r.Context()
	ip := firstNonEmpty(m.sessionIP, m.routerIP)
	if r.Method == "GET" {
		if ip == "" && s.v2Runner() != nil {
			st, _ := s.v2Runner().V2Status(ctx, s.configPath)
			ip = st.RouterIP
		}
		writeJSON(w, 200, m.authStatus(ip))
		return
	}
	var q struct {
		Password string `json:"router_password"`
		Save     bool   `json:"save_to_keychain"`
		Forget   *bool  `json:"forget_keychain"`
	}
	if r.Body != nil && r.ContentLength != 0 && decodeJSON(r, &q, 8192) != nil {
		writeError(w, 400, "invalid_request", "请求无效")
		return
	}
	clear := r.Method == "DELETE" || strings.HasSuffix(r.URL.Path, "/clear")
	if clear {
		m.clearSession()
		forget := r.Method == "DELETE"
		if q.Forget != nil {
			forget = *q.Forget
		}
		if forget && m.keychain != nil {
			if ip == "" {
				ip = m.savedIP
			}
			if ip == "" && s.v2Runner() != nil {
				st, _ := s.v2Runner().V2Status(ctx, s.configPath)
				ip = st.RouterIP
			}
			if ip == "" || m.keychain.Delete(ctx, ip) != nil {
				writeError(w, 502, "keychain_delete_failed", "无法删除钥匙串授权")
				return
			}
			if m.savedIP == ip {
				m.savedIP = ""
			}
		}
	} else {
		list, err := m.network.Discover(ctx)
		mac, e := m.network.Primary(ctx, list, "")
		if err != nil || e != nil || mac.Router == "" {
			writeError(w, 409, "router_unavailable", "无法核验主 LAN 服务")
			return
		}
		ip = mac.Router
		m.clearSession()
		if _, err = m.read(ctx, ip, q.Password); err != nil {
			m.clearSession()
			switch {
			case errors.Is(err, errRouterAuthFailed):
				writeJSON(w, 401, map[string]any{"error": APIError{Code: "router_auth_failed", Message: "路由器管理密码错误，请重新输入"}})
			case errors.Is(err, errRouterMismatch):
				writeError(w, 409, "router_mismatch", "无法核验路由器型号或 LAN 地址")
			default:
				writeError(w, 502, "router_unavailable", "路由器暂时不可达或读取失败")
			}
			return
		}
		if q.Save {
			if m.keychain == nil || m.keychain.Set(ctx, ip, q.Password) != nil {
				writeError(w, 502, "keychain_save_failed", "无法保存至钥匙串")
				return
			}
			m.savedIP = ip
		}
	}
	writeJSON(w, 200, m.authStatus(ip))
}
