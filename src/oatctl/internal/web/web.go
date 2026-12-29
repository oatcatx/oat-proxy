package web

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"oatproxy.local/oatctl/assets"
	"oatproxy.local/oatctl/internal/common"
)

var staticAssets = map[string]string{
	"/style.css": "style.css",
	"/app.js":    "app.js",
	"/icon.svg":  "icon.svg",
}

var types = map[string]string{
	".html": "text/html; charset=utf-8",
	".css":  "text/css; charset=utf-8",
	".js":   "application/javascript; charset=utf-8",
	".svg":  "image/svg+xml",
}

const idleFor = 45 * time.Second

type nodeMeta struct {
	Name      string `json:"name"`
	Provider  string `json:"provider"`
	Region    string `json:"region"`
	Machine   string `json:"machine"`
	ProxyPort string `json:"proxyPort"`
	TLSMode   string `json:"tlsMode"`
}

type dashboard struct {
	address, port, root, webDir, kernelSock string
	meta                                    nodeMeta
	dialKernel                              func() (net.Conn, error)
	auth                                    *authStore
	proxy                                   *proxyClient
	tmpls                                   templateLoader
	last                                    atomic.Int64
	switching                               atomic.Int32
	mu                                      sync.Mutex
	failures                                map[string]counter
}

type counter struct {
	until int64
	n     int
}

type kernelReq struct {
	Kernel string `json:"kernel"`
}

type kernelResp struct {
	OK     bool   `json:"ok"`
	Engine string `json:"engine,omitempty"`
	Error  string `json:"error,omitempty"`
}

func (d *dashboard) validHost(host string) bool {
	if d.address == "*" {
		return true
	}
	if strings.EqualFold(host, d.address) {
		return true
	}
	p := d.port
	if p == "" {
		p = "443"
	}
	return strings.EqualFold(host, net.JoinHostPort(d.address, p))
}

func (d *dashboard) isRateLimited(remote string) bool {
	host, _, _ := net.SplitHostPort(remote)
	if host == "" {
		host = remote
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	b, ok := d.failures[host]
	return ok && b.until > time.Now().Unix() && b.n >= 12
}

func (d *dashboard) rateLimited(remote string, valid bool) bool {
	host, _, _ := net.SplitHostPort(remote)
	if host == "" {
		host = remote
	}
	t := time.Now().Unix()
	d.mu.Lock()
	defer d.mu.Unlock()
	b := d.failures[host]
	if b.until <= t {
		b = counter{until: t + 60}
	}
	if b.n >= 12 {
		return true
	}
	if valid {
		delete(d.failures, host)
		return false
	}
	if len(d.failures) >= 256 {
		for k, v := range d.failures {
			if v.until <= t {
				delete(d.failures, k)
			}
		}
		if len(d.failures) >= 256 {
			return true
		}
	}
	b.n++
	d.failures[host] = b
	return false
}

func writePayload(w http.ResponseWriter, r *http.Request, code int, contentType string, data []byte) {
	w.Header().Set("Content-Type", contentType)
	if len(data) >= 1024 && r != nil && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		var buf bytes.Buffer
		if gz, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed); err == nil {
			if _, werr := gz.Write(data); werr == nil && gz.Close() == nil && buf.Len() < len(data) {
				w.Header().Set("Content-Encoding", "gzip")
				w.Header().Set("Vary", "Accept-Encoding")
				w.Header().Set("Content-Length", fmt.Sprint(buf.Len()))
				w.WriteHeader(code)
				if r.Method != "HEAD" {
					_, _ = w.Write(buf.Bytes())
				}
				return
			}
		}
	}
	w.Header().Set("Content-Length", fmt.Sprint(len(data)))
	w.WriteHeader(code)
	if r == nil || r.Method != "HEAD" {
		_, _ = w.Write(data)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		w.WriteHeader(500)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", fmt.Sprint(len(b)))
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

func writeJSONGzip(w http.ResponseWriter, r *http.Request, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		w.WriteHeader(500)
		return
	}
	writePayload(w, r, code, "application/json; charset=utf-8", b)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"ok": false, "error": msg})
}

func checkSameOriginSite(r *http.Request) bool {
	sfs := r.Header.Get("Sec-Fetch-Site")
	return sfs == "" || sfs == "same-origin"
}

func checkSameOriginAPI(r *http.Request) bool {
	return checkSameOriginSite(r) && r.Header.Get("X-Requested-With") == "oat-web"
}

func decodeJSON(r *http.Request, maxBytes int64, dst any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBytes))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, dst)
}

func redirectNotice(w http.ResponseWriter, r *http.Request, base, key, msg string) {
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	http.Redirect(w, r, base+sep+key+"="+url.QueryEscape(msg), http.StatusSeeOther)
}

func (d *dashboard) currentUser(r *http.Request) (userRecord, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return userRecord{}, false
	}
	return d.auth.verifySession(c.Value)
}

func (d *dashboard) performKernelSwitch(target string) (kernelResp, int) {
	if d.kernelSock == "" && d.dialKernel == nil {
		return kernelResp{OK: false, Error: "kernel switch helper unavailable"}, 503
	}
	d.switching.Add(1)
	defer func() {
		d.last.Store(time.Now().Unix())
		d.switching.Add(-1)
	}()

	var conn net.Conn
	var err error
	if d.dialKernel != nil {
		conn, err = d.dialKernel()
	} else {
		conn, err = net.DialTimeout("unix", d.kernelSock, 2*time.Second)
	}
	if err != nil {
		return kernelResp{OK: false, Error: "kernel switch helper unavailable"}, 503
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.WriteString(conn, target+"\n"); err != nil {
		return kernelResp{OK: false, Error: "failed to send switch request"}, 502
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 4096)).ReadString('\n')
	if err != nil && len(line) == 0 {
		return kernelResp{OK: false, Error: "no response from kernel helper"}, 502
	}
	var resp kernelResp
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &resp); err != nil {
		return kernelResp{OK: false, Error: "invalid response from kernel helper"}, 502
	}
	if resp.OK {
		return resp, 200
	}
	code := 502
	if strings.Contains(strings.ToLower(resp.Error), "in progress") {
		code = 409
	}
	return resp, code
}

// ---- Pure-Go HTML Form Handlers ----

func (d *dashboard) handleThemeForm(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(405)
		return
	}
	if !checkSameOriginSite(r) {
		w.WriteHeader(403)
		return
	}
	_ = r.ParseForm()
	next := safeReturnPath(r.FormValue("next"), "/")
	val := "dark"
	if isDarkRequest(r) {
		val = "light"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "oat_theme",
		Value:    val,
		Path:     "/",
		MaxAge:   365 * 24 * 3600,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
	if r.Header.Get("X-Requested-With") == "oat-web" {
		writeJSON(w, 200, map[string]any{"ok": true, "theme": val})
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (d *dashboard) handleLoginPageOrForm(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" || r.Method == "HEAD" {
		if _, ok := d.currentUser(r); ok {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		d.renderLoginPage(w, r, 200, "", "")
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "GET, HEAD, POST")
		w.WriteHeader(405)
		return
	}
	if !checkSameOriginSite(r) {
		w.WriteHeader(403)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		d.renderLoginPage(w, r, 400, "", "Invalid form submission.")
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")

	if d.isRateLimited(r.RemoteAddr) {
		w.Header().Set("Retry-After", "60")
		d.renderLoginPage(w, r, 429, username, "Too many failed attempts. Retry in 60 seconds.")
		return
	}
	u, ok := d.auth.authenticate(username, password)
	if d.rateLimited(r.RemoteAddr, ok) {
		w.Header().Set("Retry-After", "60")
		d.renderLoginPage(w, r, 429, username, "Too many failed attempts. Retry in 60 seconds.")
		return
	}
	if !ok {
		d.renderLoginPage(w, r, 401, username, "Invalid username or password.")
		return
	}
	if err := d.auth.setCookie(w, u); err != nil {
		d.renderLoginPage(w, r, 500, username, "Failed to create session.")
		return
	}
	d.last.Store(time.Now().Unix())
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (d *dashboard) handleLogoutForm(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(405)
		return
	}
	if !checkSameOriginSite(r) {
		w.WriteHeader(403)
		return
	}
	_ = r.ParseForm()
	if !d.auth.verifyCSRF(r, r.FormValue("csrf")) {
		w.WriteHeader(403)
		return
	}
	clearSessionCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (d *dashboard) handlePasswordForm(w http.ResponseWriter, r *http.Request, u userRecord) {
	if r.Method == "GET" || r.Method == "HEAD" {
		d.renderPasswordPage(w, r, u)
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "GET, HEAD, POST")
		w.WriteHeader(405)
		return
	}
	if !checkSameOriginSite(r) {
		w.WriteHeader(403)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	_ = r.ParseForm()
	if !d.auth.verifyCSRF(r, r.FormValue("csrf")) {
		w.WriteHeader(403)
		return
	}
	updated, err := d.auth.changeOwnPassword(u.Username, r.FormValue("currentPassword"), r.FormValue("newPassword"))
	if err != nil {
		redirectNotice(w, r, "/password", "err", err.Error())
		return
	}
	_ = d.auth.setCookie(w, updated)
	redirectNotice(w, r, "/password", "ok", "Password updated.")
}

func (d *dashboard) handleKernelForm(w http.ResponseWriter, r *http.Request, actor userRecord) {
	if actor.Role != "admin" {
		w.WriteHeader(403)
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(405)
		return
	}
	if !checkSameOriginSite(r) {
		w.WriteHeader(403)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	_ = r.ParseForm()
	if !d.auth.verifyCSRF(r, r.FormValue("csrf")) {
		w.WriteHeader(403)
		return
	}
	period := r.FormValue("range")
	switch period {
	case "15m", "1h", "24h", "7d":
	default:
		period = "15m"
	}
	base := "/?range=" + url.QueryEscape(period)
	target, ok := common.NormalizeKernel(r.FormValue("kernel"))
	if !ok {
		redirectNotice(w, r, base, "err", "Invalid kernel.")
		return
	}
	resp, _ := d.performKernelSwitch(target)
	if !resp.OK {
		msg := resp.Error
		if msg == "" {
			msg = "Failed to switch kernel."
		}
		redirectNotice(w, r, base, "err", msg)
		return
	}
	// Briefly wait so collector writes the updated engine before redirect renders
	for i := 0; i < 6; i++ {
		if d.activeEngine() == target {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	redirectNotice(w, r, base, "ok", "Switched proxy kernel to "+target+".")
}

func (d *dashboard) handleConnectionsForm(w http.ResponseWriter, r *http.Request, actor userRecord) {
	if actor.Role != "admin" {
		w.WriteHeader(403)
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(405)
		return
	}
	if !checkSameOriginSite(r) {
		w.WriteHeader(403)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	_ = r.ParseForm()
	if !d.auth.verifyCSRF(r, r.FormValue("csrf")) {
		w.WriteHeader(403)
		return
	}
	if d.proxy == nil || d.proxy.secret == "" {
		redirectNotice(w, r, "/connections", "err", "Proxy control API unavailable.")
		return
	}
	eng := d.activeEngine()
	all := r.FormValue("all") == "1"
	group := r.FormValue("group") == "1"
	inbound := strings.TrimSpace(r.FormValue("inbound"))
	netw := strings.TrimSpace(r.FormValue("net"))
	target := strings.TrimSpace(r.FormValue("target"))
	ip := strings.TrimSpace(r.FormValue("ip"))
	id := strings.TrimSpace(r.FormValue("id"))

	if eng == "sing-box" {
		if !all {
			redirectNotice(w, r, "/connections", "err", "sing-box only supports disconnecting all connections.")
			return
		}
		if err := d.proxy.closeSingBoxAll(); err != nil {
			redirectNotice(w, r, "/connections", "err", err.Error())
			return
		}
		redirectNotice(w, r, "/connections", "ok", "Disconnected all proxy connections.")
		return
	}
	var (
		closed int
		err    error
		label  string
	)
	switch {
	case all:
		closed, err = d.proxy.closeClashAll()
		label = "all proxy connections"
	case group && ip != "" && target != "":
		closed, err = d.proxy.closeClashGroup(inbound, netw, ip, target)
		label = target
	case ip != "":
		closed, err = d.proxy.closeClashByIP(ip)
		label = ip
	case id != "":
		err = d.proxy.closeClashID(id)
		closed = 1
		label = "flow " + id
	default:
		err = errors.New("missing disconnect target")
	}
	if err != nil {
		redirectNotice(w, r, "/connections", "err", err.Error())
		return
	}
	redirectNotice(w, r, "/connections", "ok", fmt.Sprintf("Disconnected %s (%d flow(s)).", label, closed))
}

func (d *dashboard) handleAccountsForm(w http.ResponseWriter, r *http.Request, actor userRecord) {
	if actor.Role != "admin" {
		w.WriteHeader(403)
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(405)
		return
	}
	if !checkSameOriginSite(r) {
		w.WriteHeader(403)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	_ = r.ParseForm()
	if !d.auth.verifyCSRF(r, r.FormValue("csrf")) {
		w.WriteHeader(403)
		return
	}

	switch r.URL.Path {
	case "/accounts/create":
		username := strings.TrimSpace(r.FormValue("username"))
		role := r.FormValue("role")
		if role == "" {
			role = "user"
		}
		if _, err := d.auth.createUser(username, r.FormValue("password"), role); err != nil {
			redirectNotice(w, r, "/accounts", "err", err.Error())
			return
		}
		redirectNotice(w, r, "/accounts", "ok", fmt.Sprintf("Created account %s (%s).", username, role))

	case "/accounts/update":
		username := strings.TrimSpace(r.FormValue("username"))
		updated, err := d.auth.updateUser(username, r.FormValue("password"), r.FormValue("role"))
		if err != nil {
			redirectNotice(w, r, "/accounts", "err", err.Error())
			return
		}
		if updated.Username == actor.Username {
			_ = d.auth.setCookie(w, updated)
			if updated.Role != "admin" {
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}
		}
		redirectNotice(w, r, "/accounts", "ok", "Updated account "+username+".")

	case "/accounts/revoke":
		username := strings.TrimSpace(r.FormValue("username"))
		updated, err := d.auth.revokeUser(username)
		if err != nil {
			redirectNotice(w, r, "/accounts", "err", err.Error())
			return
		}
		if updated.Username == actor.Username {
			clearSessionCookie(w)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		redirectNotice(w, r, "/accounts", "ok", "Revoked active web sessions for "+username+".")

	case "/accounts/delete":
		username := strings.TrimSpace(r.FormValue("username"))
		if err := d.auth.deleteUser(actor.Username, username); err != nil {
			redirectNotice(w, r, "/accounts", "err", err.Error())
			return
		}
		redirectNotice(w, r, "/accounts", "ok", "Deleted account "+username+".")

	default:
		w.WriteHeader(404)
	}
}

// JSON API handlers

func (d *dashboard) handleLoginAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(405)
		return
	}
	if !checkSameOriginAPI(r) {
		writeErr(w, 403, "forbidden request origin")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, 1024, &req); err != nil {
		writeErr(w, 400, "invalid login request")
		return
	}
	if d.isRateLimited(r.RemoteAddr) {
		w.Header().Set("Retry-After", "60")
		writeErr(w, 429, "too many failed attempts, retry in 60s")
		return
	}
	u, ok := d.auth.authenticate(req.Username, req.Password)
	if d.rateLimited(r.RemoteAddr, ok) {
		w.Header().Set("Retry-After", "60")
		writeErr(w, 429, "too many failed attempts, retry in 60s")
		return
	}
	if !ok {
		writeErr(w, 401, "invalid username or password")
		return
	}
	if err := d.auth.setCookie(w, u); err != nil {
		writeErr(w, 500, "failed to create session")
		return
	}
	d.last.Store(time.Now().Unix())
	writeJSON(w, 200, map[string]any{
		"ok":   true,
		"user": map[string]any{"username": u.Username, "role": u.Role},
	})
}

func (d *dashboard) handleLogoutAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(405)
		return
	}
	if !checkSameOriginAPI(r) {
		writeErr(w, 403, "forbidden request origin")
		return
	}
	clearSessionCookie(w)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (d *dashboard) handleMeAPI(w http.ResponseWriter, r *http.Request, u userRecord) {
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(405)
		return
	}
	resp := map[string]any{"ok": true, "username": u.Username, "role": u.Role}
	if u.Role == "admin" && d.auth.path != "" {
		resp["usersFile"] = d.auth.path
	}
	writeJSON(w, 200, resp)
}

func (d *dashboard) handleOwnPasswordAPI(w http.ResponseWriter, r *http.Request, u userRecord) {
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(405)
		return
	}
	if !checkSameOriginAPI(r) {
		writeErr(w, 403, "forbidden request origin")
		return
	}
	var req struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
	}
	if err := decodeJSON(r, 1024, &req); err != nil {
		writeErr(w, 400, "invalid request body")
		return
	}
	updated, err := d.auth.changeOwnPassword(u.Username, req.CurrentPassword, req.NewPassword)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	_ = d.auth.setCookie(w, updated)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (d *dashboard) handleUsersAPI(w http.ResponseWriter, r *http.Request, actor userRecord) {
	if actor.Role != "admin" {
		writeErr(w, 403, "admin permission required")
		return
	}
	switch r.URL.Path {
	case "/api/users":
		if r.Method == "GET" {
			writeJSON(w, 200, map[string]any{"ok": true, "users": d.auth.listUsers(), "usersFile": d.auth.path})
			return
		}
		if r.Method != "POST" {
			w.Header().Set("Allow", "GET, POST")
			w.WriteHeader(405)
			return
		}
		if !checkSameOriginAPI(r) {
			writeErr(w, 403, "forbidden request origin")
			return
		}
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
			Role     string `json:"role"`
		}
		if err := decodeJSON(r, 1024, &req); err != nil {
			writeErr(w, 400, "invalid request body")
			return
		}
		if req.Role == "" {
			req.Role = "user"
		}
		u, err := d.auth.createUser(req.Username, req.Password, req.Role)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "user": u})

	case "/api/users/update":
		if r.Method != "POST" {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(405)
			return
		}
		if !checkSameOriginAPI(r) {
			writeErr(w, 403, "forbidden request origin")
			return
		}
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
			Role     string `json:"role"`
		}
		if err := decodeJSON(r, 1024, &req); err != nil {
			writeErr(w, 400, "invalid request body")
			return
		}
		updated, err := d.auth.updateUser(req.Username, req.Password, req.Role)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if updated.Username == actor.Username {
			_ = d.auth.setCookie(w, updated)
		}
		writeJSON(w, 200, map[string]any{"ok": true})

	case "/api/users/revoke":
		if r.Method != "POST" {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(405)
			return
		}
		if !checkSameOriginAPI(r) {
			writeErr(w, 403, "forbidden request origin")
			return
		}
		var req struct {
			Username string `json:"username"`
		}
		if err := decodeJSON(r, 512, &req); err != nil {
			writeErr(w, 400, "invalid request body")
			return
		}
		updated, err := d.auth.revokeUser(req.Username)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if updated.Username == actor.Username {
			clearSessionCookie(w)
		}
		writeJSON(w, 200, map[string]any{"ok": true})

	case "/api/users/delete":
		if r.Method != "POST" {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(405)
			return
		}
		if !checkSameOriginAPI(r) {
			writeErr(w, 403, "forbidden request origin")
			return
		}
		var req struct {
			Username string `json:"username"`
		}
		if err := decodeJSON(r, 512, &req); err != nil {
			writeErr(w, 400, "invalid request body")
			return
		}
		if err := d.auth.deleteUser(actor.Username, req.Username); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})

	default:
		w.WriteHeader(404)
	}
}

func (d *dashboard) handleConnectionsAPI(w http.ResponseWriter, r *http.Request, actor userRecord) {
	if actor.Role != "admin" {
		writeErr(w, 403, "admin permission required")
		return
	}
	if d.proxy == nil || d.proxy.secret == "" {
		writeErr(w, 503, "proxy control API unavailable")
		return
	}
	eng := d.activeEngine()

	if r.URL.Path == "/api/connections" {
		if r.Method != "GET" {
			w.Header().Set("Allow", "GET")
			w.WriteHeader(405)
			return
		}
		if eng == "sing-box" {
			writeJSON(w, 200, connectionsView{
				OK: true, Engine: eng, Supported: false,
				Message:     "Per-connection listing is available on concord / mihomo.",
				Clients:     []clientSummary{},
				Connections: []connItem{},
			})
			return
		}
		view, err := d.proxy.listClash(eng)
		if err != nil {
			writeErr(w, 502, err.Error())
			return
		}
		writeJSON(w, 200, view)
		return
	}

	if r.URL.Path == "/api/connections/disconnect" {
		if r.Method != "POST" {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(405)
			return
		}
		if !checkSameOriginAPI(r) {
			writeErr(w, 403, "forbidden request origin")
			return
		}
		var req struct {
			All     bool   `json:"all"`
			ID      string `json:"id"`
			IP      string `json:"ip"`
			Inbound string `json:"inbound"`
			Network string `json:"network"`
			Target  string `json:"target"`
		}
		if err := decodeJSON(r, 1024, &req); err != nil {
			writeErr(w, 400, "invalid disconnect request")
			return
		}
		if eng == "sing-box" {
			if !req.All {
				writeErr(w, 400, "sing-box only supports disconnecting all connections")
				return
			}
			if err := d.proxy.closeSingBoxAll(); err != nil {
				writeErr(w, 502, err.Error())
				return
			}
			writeJSON(w, 200, map[string]any{"ok": true, "scope": "all"})
			return
		}
		switch {
		case req.All:
			n, err := d.proxy.closeClashAll()
			if err != nil {
				writeErr(w, 502, err.Error())
				return
			}
			writeJSON(w, 200, map[string]any{"ok": true, "closed": n, "scope": "all"})
		case req.IP != "" && req.Target != "":
			n, err := d.proxy.closeClashGroup(req.Inbound, req.Network, req.IP, req.Target)
			if err != nil {
				writeErr(w, 502, err.Error())
				return
			}
			writeJSON(w, 200, map[string]any{"ok": true, "closed": n, "scope": "group"})
		case req.IP != "":
			n, err := d.proxy.closeClashByIP(req.IP)
			if err != nil {
				writeErr(w, 502, err.Error())
				return
			}
			writeJSON(w, 200, map[string]any{"ok": true, "closed": n, "scope": "ip"})
		case req.ID != "":
			if err := d.proxy.closeClashID(req.ID); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
			writeJSON(w, 200, map[string]any{"ok": true, "closed": 1, "scope": "id"})
		default:
			writeErr(w, 400, "specify all, group (ip+target), ip, or id")
		}
		return
	}
	w.WriteHeader(404)
}

func (d *dashboard) handleKernelAPI(w http.ResponseWriter, r *http.Request, actor userRecord) {
	if actor.Role != "admin" {
		writeErr(w, 403, "admin permission required")
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(405)
		return
	}
	if !checkSameOriginAPI(r) {
		writeErr(w, 403, "forbidden request origin")
		return
	}
	var req kernelReq
	if err := decodeJSON(r, 256, &req); err != nil {
		w.WriteHeader(400)
		return
	}
	target, ok := common.NormalizeKernel(req.Kernel)
	if !ok {
		w.WriteHeader(400)
		return
	}
	resp, code := d.performKernelSwitch(target)
	writeJSON(w, code, resp)
}

func (d *dashboard) serveAsset(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(405)
		return
	}
	var data []byte
	var err error
	if d.webDir != "" {
		data, err = os.ReadFile(filepath.Join(d.webDir, name))
	}
	if d.webDir == "" || err != nil {
		data, err = assets.Web.ReadFile("web/" + name)
	}
	if err != nil {
		w.WriteHeader(503)
		return
	}
	writePayload(w, r, 200, types[filepath.Ext(name)], data)
}

func (d *dashboard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")

	if !d.validHost(r.Host) {
		w.WriteHeader(421)
		return
	}
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" && r.Header.Get("Sec-Fetch-Mode") != "navigate" {
		w.WriteHeader(403)
		return
	}

	// Static assets (external webDir with embedded fallback)
	if name, found := staticAssets[r.URL.Path]; found {
		d.serveAsset(w, r, name)
		return
	}

	// Public auth & theme routes
	switch r.URL.Path {
	case "/login":
		d.handleLoginPageOrForm(w, r)
		return
	case "/theme":
		d.handleThemeForm(w, r)
		return
	case "/api/login":
		d.handleLoginAPI(w, r)
		return
	case "/api/logout":
		d.handleLogoutAPI(w, r)
		return
	}

	// Session check for all protected routes
	u, authed := d.currentUser(r)
	if !authed {
		if !strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/partial/") && r.URL.Path != "/healthz" && (r.Method == "GET" || r.Method == "HEAD") {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		writeErr(w, 401, "unauthorized")
		return
	}
	d.last.Store(time.Now().Unix())

	// Partial HTML fragment endpoints for seamless JS updates
	switch r.URL.Path {
	case "/partial/monitor":
		if r.Method != "GET" && r.Method != "HEAD" {
			h.Set("Allow", "GET, HEAD")
			w.WriteHeader(405)
			return
		}
		d.renderMonitorPartial(w, r, u)
		return
	case "/partial/connections":
		if r.Method != "GET" && r.Method != "HEAD" {
			h.Set("Allow", "GET, HEAD")
			w.WriteHeader(405)
			return
		}
		d.renderConnectionsPartial(w, r, u)
		return
	}

	// Pure-Go HTML pages & forms
	switch {
	case r.URL.Path == "/":
		if r.Method != "GET" && r.Method != "HEAD" {
			h.Set("Allow", "GET, HEAD")
			w.WriteHeader(405)
			return
		}
		d.renderMonitorPage(w, r, u)
		return
	case r.URL.Path == "/logout":
		d.handleLogoutForm(w, r)
		return
	case r.URL.Path == "/password":
		d.handlePasswordForm(w, r, u)
		return
	case r.URL.Path == "/kernel/switch":
		d.handleKernelForm(w, r, u)
		return
	case r.URL.Path == "/connections":
		if r.Method != "GET" && r.Method != "HEAD" {
			h.Set("Allow", "GET, HEAD")
			w.WriteHeader(405)
			return
		}
		d.renderConnectionsPage(w, r, u)
		return
	case r.URL.Path == "/connections/disconnect":
		d.handleConnectionsForm(w, r, u)
		return
	case r.URL.Path == "/accounts":
		if r.Method != "GET" && r.Method != "HEAD" {
			h.Set("Allow", "GET, HEAD")
			w.WriteHeader(405)
			return
		}
		d.renderAccountsPage(w, r, u)
		return
	case strings.HasPrefix(r.URL.Path, "/accounts/"):
		d.handleAccountsForm(w, r, u)
		return
	}

	// JSON APIs
	switch {
	case r.URL.Path == "/api/me":
		d.handleMeAPI(w, r, u)
		return
	case r.URL.Path == "/api/me/password":
		d.handleOwnPasswordAPI(w, r, u)
		return
	case r.URL.Path == "/api/kernel":
		d.handleKernelAPI(w, r, u)
		return
	case r.URL.Path == "/api/connections" || r.URL.Path == "/api/connections/disconnect":
		d.handleConnectionsAPI(w, r, u)
		return
	case r.URL.Path == "/api/users" || strings.HasPrefix(r.URL.Path, "/api/users/"):
		d.handleUsersAPI(w, r, u)
		return
	}

	if r.Method != "GET" && r.Method != "HEAD" {
		h.Set("Allow", "GET, HEAD")
		w.WriteHeader(405)
		return
	}

	var data []byte
	var err error
	if r.URL.Path == "/api/meta" {
		data, err = json.Marshal(d.meta)
		h.Set("Content-Type", "application/json; charset=utf-8")
	} else if r.URL.Path == "/api/state" || r.URL.Path == "/healthz" {
		period := r.URL.Query().Get("range")
		switch period {
		case "":
			period = "15m"
		case "15m", "1h", "24h", "7d":
		default:
			w.WriteHeader(400)
			return
		}
		file := filepath.Join(d.root, period+".json")
		st, e := os.Stat(file)
		if e != nil || !st.Mode().IsRegular() || st.Size() > 128*1024 || time.Since(st.ModTime()) > 20*time.Second {
			w.WriteHeader(503)
			return
		}
		if r.URL.Path == "/healthz" {
			data = []byte("{\"fresh\":true}")
		} else {
			data, err = os.ReadFile(file)
		}
		h.Set("Content-Type", "application/json; charset=utf-8")
	} else {
		w.WriteHeader(404)
		return
	}
	if err != nil {
		w.WriteHeader(503)
		return
	}
	writePayload(w, r, 200, h.Get("Content-Type"), data)
}

type limiter struct {
	net.Listener
	slots chan struct{}
}
type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	e := c.Conn.Close()
	c.once.Do(c.release)
	return e
}
func (l *limiter) Accept() (net.Conn, error) {
	l.slots <- struct{}{}
	c, e := l.Listener.Accept()
	if e != nil {
		<-l.slots
		return nil, e
	}
	return &limitedConn{Conn: c, release: func() { <-l.slots }}, nil
}

func systemctlQuiet(args ...string) bool {
	return exec.Command("systemctl", args...).Run() == nil
}

func systemctlMust(args ...string) {
	cmd := exec.Command("systemctl", args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		log.Fatal(err)
	}
}

func systemctlState(unit string) string {
	out, _ := exec.Command("systemctl", "is-active", unit).Output()
	s := strings.TrimSpace(string(out))
	if s == "" {
		return "unknown"
	}
	return s
}

func chownToOatWeb(path string) {
	if os.Geteuid() != 0 {
		return
	}
	u, err := user.Lookup("oat-web")
	if err != nil {
		return
	}
	uid, e1 := strconv.Atoi(u.Uid)
	gid, e2 := strconv.Atoi(u.Gid)
	if e1 == nil && e2 == nil {
		_ = os.Chown(path, uid, gid)
	}
}

func runUserCLI(args []string) {
	usersPath := common.EnvOr("OAT_USERS_FILE", filepath.Join(common.ResolveHome(), "state", "web", "users.json"))
	store, err := newAuthStore(usersPath, "")
	if err != nil {
		log.Fatal(err)
	}
	sub := "list"
	if len(args) > 0 {
		sub = args[0]
	}
	switch sub {
	case "list":
		fmt.Printf("Users file: %s\n", usersPath)
		for _, u := range store.listUsers() {
			fmt.Printf("  %-16s  role=%-5s  ver=%d\n", u.Username, u.Role, u.TokenVersion)
		}
	case "set":
		if len(args) != 4 {
			fmt.Fprintln(os.Stderr, "Usage: oatweb user set <username> <password> <admin|user>")
			os.Exit(2)
		}
		if err := store.upsertUser(args[1], args[2], args[3]); err != nil {
			log.Fatal(err)
		}
		chownToOatWeb(usersPath)
		fmt.Printf("Updated user %s (%s) in %s\n", args[1], args[3], usersPath)
	case "del":
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, "Usage: oatweb user del <username>")
			os.Exit(2)
		}
		if err := store.deleteUser("", args[1]); err != nil {
			log.Fatal(err)
		}
		chownToOatWeb(usersPath)
		fmt.Printf("Deleted user %s from %s\n", args[1], usersPath)
	default:
		fmt.Fprintln(os.Stderr, "Usage: oatweb user <list | set <user> <pass> <admin|user> | del <user>>")
		os.Exit(2)
	}
}

func printWebURL() {
	env := common.ReadEnvFile(filepath.Join(common.ResolveHome(), "config", "web", "public.env"))
	host := env["PUBLIC_IP"]
	if host == "" {
		return
	}
	if port := env["WEB_PORT"]; port != "" && port != "443" {
		host = net.JoinHostPort(host, port)
	}
	fmt.Printf("https://%s/\n", host)
}

func runDockerCLIStatus(cmd string) {
	if cmd == "on" || cmd == "off" {
		fmt.Println("容器模式下 oatweb 随容器生命周期常驻运行，无需 on/off（如需禁用可设环境变量 OAT_ENABLE_WEB=0）。")
		return
	}
	sock := common.EnvOr("OAT_KERNEL_SOCK", "/run/oat-kernel/switch.sock")
	eng := "unknown"
	if conn, err := net.DialTimeout("unix", sock, time.Second); err == nil {
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(conn, "status\n")
		if line, err := bufio.NewReader(conn).ReadString('\n'); err == nil {
			var resp kernelResp
			if json.Unmarshal([]byte(strings.TrimSpace(line)), &resp) == nil && resp.Engine != "" {
				eng = resp.Engine
			}
		}
	}
	fmt.Println("Web 已在容器内运行（常驻模式）")
	printWebURL()
	fmt.Printf("模式 docker-supervisor · 代理内核 %s\n", eng)
}

func runCLI(args []string) {
	cmd := "status"
	if len(args) > 0 {
		cmd = args[0]
	}
	switch cmd {
	case "-h", "--help", "help":
		fmt.Println("Usage: oatweb <on|off|status|user>")
		return
	case "user":
		runUserCLI(args[1:])
		return
	case "on", "off", "status":
		if common.InContainer() {
			runDockerCLIStatus(cmd)
			return
		}
	}
	switch cmd {
	case "on", "off":
		if os.Geteuid() != 0 {
			if err := common.ReexecWithSudo("web", []string{cmd}); err != nil {
				log.Fatal(err)
			}
		}
		if cmd == "on" {
			systemctlMust("enable", "--quiet", "--now", "oat-kernel.socket")
			systemctlMust("enable", "--quiet", "--now", "oat-web.socket")
			systemctlMust("start", "oat-web.service")
		} else {
			systemctlMust("disable", "--quiet", "--now", "oat-web.socket")
			systemctlMust("stop", "oat-web.service")
		}
	case "status":
	default:
		fmt.Fprintln(os.Stderr, "Usage: oatweb <on|off|status|user>")
		os.Exit(2)
	}

	if systemctlQuiet("is-active", "--quiet", "oat-web.socket") {
		if systemctlQuiet("is-active", "--quiet", "oat-web.service") {
			fmt.Println("Web 已开启，HTTPS 进程正在运行")
		} else {
			fmt.Println("Web 已开启，HTTPS 进程空闲已退出，收到请求时启动")
		}
		printWebURL()
	} else {
		fmt.Println("Web 已关闭")
	}

	proxyStr := "proxy inactive"
	for _, svc := range []string{"concord", "mihomo", "sing-box"} {
		if systemctlQuiet("is-active", "--quiet", svc+".service") {
			proxyStr = svc + " active"
			break
		}
	}
	fmt.Printf("采集器 %s · 切换器 %s · %s\n",
		systemctlState("oat-monitor.service"),
		systemctlState("oat-kernel.socket"),
		proxyStr)
}

func resolveWebDir() string {
	if v := strings.TrimSpace(os.Getenv("OAT_WEB_DIR")); v != "" {
		if st, err := os.Stat(filepath.Join(v, "monitor.html")); err == nil && !st.IsDir() {
			return v
		}
	}
	home := common.ResolveHome()
	for _, cand := range []string{
		filepath.Join(home, "web"),
		filepath.Join(home, "src", "oatctl", "assets", "web"),
	} {
		if st, err := os.Stat(filepath.Join(cand, "monitor.html")); err == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
}

func serve() {
	var ln net.Listener
	var err error
	socketActivated := false

	if os.Getenv("LISTEN_FDS") == "1" && os.Getenv("LISTEN_PID") == fmt.Sprint(os.Getpid()) {
		fd := os.NewFile(3, "https")
		ln, err = net.FileListener(fd)
		if err != nil {
			log.Fatal(err)
		}
		_ = fd.Close()
		socketActivated = true
	} else if listenAddr := common.EnvOr("OAT_WEB_LISTEN", ""); listenAddr != "" {
		ln, err = net.Listen("tcp", listenAddr)
		if err != nil {
			log.Fatal(err)
		}
	} else {
		log.Fatal("start via oat-web.socket or set OAT_WEB_LISTEN (e.g. 0.0.0.0:443)")
	}

	host := os.Getenv("PUBLIC_IP")
	port := common.EnvOr("WEB_PORT", "443")
	tlsMode := common.EnvOr("WEB_TLS_MODE", "auto")
	stateDir := common.EnvOr("OAT_STATE_DIR", os.Getenv("STATE_DIRECTORY"))
	runtimeDir := common.EnvOr("OAT_RUNTIME_DIR", "/run/oat-monitor")
	kernelSock := common.EnvOr("OAT_KERNEL_SOCK", "/run/oat-kernel/switch.sock")
	usersFile := common.EnvOr("OAT_USERS_FILE", filepath.Join(stateDir, "users.json"))
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "oatproxy"
	}

	issuer, err := newIssuer(host, port, tlsMode, stateDir)
	if err != nil {
		log.Fatal(err)
	}

	auth, err := newAuthStore(usersFile, stateDir)
	if err != nil {
		log.Fatal(err)
	}

	statsPath := common.EnvOr("OAT_STATS_SECRET_FILE", filepath.Join(common.ResolveHome(), "config", "proxy", "stats.secret"))
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		statsPath = filepath.Join(dir, "stats")
	}
	statsSecret, _ := os.ReadFile(statsPath)
	proxySecret := strings.TrimSpace(string(statsSecret))

	d := &dashboard{
		address:    host,
		port:       port,
		root:       runtimeDir,
		webDir:     resolveWebDir(),
		kernelSock: kernelSock,
		auth:       auth,
		proxy:      newProxyClient("", proxySecret),
		meta: nodeMeta{
			Name:      common.EnvOr("OAT_HOSTNAME", hostname),
			Provider:  common.EnvOr("OAT_PROVIDER", "Linux VPS"),
			Region:    common.EnvOr("OAT_REGION", ""),
			Machine:   common.EnvOr("OAT_MACHINE", ""),
			ProxyPort: common.EnvOr("PROXY_PORT", common.DefaultProxyPort),
			TLSMode:   issuer.mode,
		},
		failures: make(map[string]counter),
	}

	d.last.Store(time.Now().Unix())
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: issuer.config}
	srv := &http.Server{
		Handler:           d,
		ReadHeaderTimeout: 20 * time.Second,
		ReadTimeout:       25 * time.Second,
		WriteTimeout:      25 * time.Second,
		IdleTimeout:       8 * time.Second,
		MaxHeaderBytes:    8192,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() {
		issuer.refresh()
		close(issuer.first)
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		lastCheck := time.Now()
		for now := range tick.C {
			if socketActivated && now.Sub(time.Unix(d.last.Load(), 0)) >= idleFor && !issuer.renewing.Load() && d.switching.Load() == 0 {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_ = srv.Shutdown(ctx)
				cancel()
				return
			}
			if now.Sub(lastCheck) >= 15*time.Minute {
				lastCheck = now
				issuer.refresh()
			}
		}
	}()
	ln = &limiter{Listener: ln, slots: make(chan struct{}, 24)}
	if err = srv.Serve(tls.NewListener(ln, tlsCfg)); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

// EnsureAdminUser creates or updates an admin account in users.json directly
func EnsureAdminUser(usersPath, username, password string) error {
	users, err := readUsers(usersPath)
	if os.IsNotExist(err) {
		users = make(map[string]userRecord)
	} else if err != nil {
		return err
	}
	store := &authStore{path: usersPath, users: users}
	if err := store.upsertUser(username, password, "admin"); err != nil {
		return err
	}
	chownToOatWeb(usersPath)
	return nil
}

func Run(args []string) int {
	if (len(args) > 0 && args[0] == "--serve") || os.Getenv("LISTEN_FDS") == "1" {
		serve()
		return 0
	}
	runCLI(args)
	return 0
}
