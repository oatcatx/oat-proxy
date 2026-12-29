package web

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/acme"
)

func newTest(t *testing.T) *dashboard {
	t.Helper()
	dir := t.TempDir()
	usersPath := filepath.Join(dir, "users.json")
	if err := EnsureAdminUser(usersPath, "admin", "testpass"); err != nil {
		t.Fatal(err)
	}
	auth, err := newAuthStore(usersPath, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.upsertUser("user", "passwd", "user"); err != nil {
		t.Fatal(err)
	}
	d := &dashboard{
		address:  "203.0.113.32",
		port:     "443",
		root:     dir,
		webDir:   filepath.Join("..", "..", "assets", "web"),
		auth:     auth,
		meta:     nodeMeta{Name: "test-node", Provider: "Cloud", Region: "us-west1", Machine: "e2-micro", ProxyPort: "8443", TLSMode: "acme"},
		failures: make(map[string]counter),
	}
	sample := `{"ok":true,"time":1797950000,"since":1797913752,"engine":"concord","up":1024,"down":4096,"clients":1,"streams":4,"protocols":{"hy2":{"flows":4,"clients":1,"tcp":3,"udp":1,"totalUp":10000,"totalDown":20000,"up":1024,"down":4096,"peers":[{"ip":"198.51.100.10","flows":4,"tcp":3,"udp":1,"up":1024,"down":4096,"sumUp":500,"sumDown":2000,"totalUp":10000,"totalDown":20000}]},"trojan":{"flows":0,"clients":0,"tcp":0,"udp":0,"totalUp":0,"totalDown":0,"up":0,"down":0}},"totalUp":10000,"totalDown":20000,"sumUp":500,"sumDown":2000,"maxClients":1,"step":5,"span":900,"points":[[1797949990,512,2048],[1797949995,1024,4096]],"vm":{"cpu":1.5,"ram":100000,"ramMax":1000000,"disk":200000,"diskMax":1000000,"uptime":3600,"svcMem":7000000,"svcSeconds":600,"cores":2,"hostname":"oat-node","provider":"Google Cloud","region":"us-west1-a","machine":"e2-micro","ports":"UDP + TCP 8443"}}`
	for _, name := range []string{"15m", "1h", "24h", "7d"} {
		if e := os.WriteFile(filepath.Join(d.root, name+".json"), []byte(sample), 0600); e != nil {
			t.Fatal(e)
		}
	}
	return d
}

func loginFormAs(t *testing.T, d *dashboard, username, password string) (*http.Cookie, string) {
	t.Helper()
	form := url.Values{"username": {username}, "password": {password}}.Encode()
	r := httptest.NewRequest("POST", "https://"+d.address+"/login", strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 303 || w.Header().Get("Location") != "/" {
		t.Fatalf("loginFormAs(%s) expected 303 /, got %d %s", username, w.Code, w.Body.String())
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookieName {
			return c, d.auth.csrfToken(c.Value)
		}
	}
	t.Fatalf("loginFormAs(%s) missing session cookie", username)
	return nil, ""
}

func loginAPIAs(t *testing.T, d *dashboard, username, password string) *http.Cookie {
	t.Helper()
	r := httptest.NewRequest("POST", "https://"+d.address+"/api/login", strings.NewReader(`{"username":"`+username+`","password":"`+password+`"}`))
	r.Header.Set("X-Requested-With", "oat-web")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("loginAPIAs(%s) failed: %d %s", username, w.Code, w.Body.String())
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookieName {
			return c
		}
	}
	t.Fatalf("loginAPIAs(%s) missing session cookie", username)
	return nil
}

func TestExternalWebAssetsPartialsAndRBAC(t *testing.T) {
	d := newTest(t)

	// Unauthenticated root redirects to /login; /login & /app.js are public with script-src 'self'
	r := httptest.NewRequest("GET", "https://"+d.address+"/", nil)
	w := httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 302 || w.Header().Get("Location") != "/login" {
		t.Fatalf("expected 302 /login, got %d %s", w.Code, w.Header().Get("Location"))
	}
	r = httptest.NewRequest("GET", "https://"+d.address+"/login", nil)
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "<title>Sign in · OatProxy</title>") ||
		!strings.Contains(w.Body.String(), "<h1>OatProxy</h1>") || !strings.Contains(w.Body.String(), `src="/app.js"`) {
		t.Fatalf("login page invalid: code=%d", w.Code)
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("expected script-src 'self' CSP, got %s", w.Header().Get("Content-Security-Policy"))
	}
	r = httptest.NewRequest("GET", "https://"+d.address+"/app.js", nil)
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "javascript") || !strings.Contains(w.Body.String(), "/partial/monitor") {
		t.Fatalf("app.js asset invalid: code=%d ct=%s", w.Code, w.Header().Get("Content-Type"))
	}

	// Embedded asset fallback when webDir is unset (standalone binary / Docker mode)
	d.webDir = ""
	r = httptest.NewRequest("GET", "https://"+d.address+"/app.js", nil)
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "/partial/monitor") {
		t.Fatalf("embedded app.js fallback failed: code=%d", w.Code)
	}
	d.webDir = filepath.Join("..", "..", "assets", "web")

	// Unauthenticated partial returns 401 JSON (not 302 HTML)
	r = httptest.NewRequest("GET", "https://"+d.address+"/partial/monitor?range=1h", nil)
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("unauthenticated /partial/monitor expected 401, got %d", w.Code)
	}

	// Wrong login re-renders 401 login page
	r = httptest.NewRequest("POST", "https://"+d.address+"/login", strings.NewReader("username=admin&password=wrong"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 401 || !strings.Contains(w.Body.String(), "Invalid username or password") {
		t.Fatalf("wrong form login expected 401, got %d", w.Code)
	}

	// Regular user login via HTML form sees All time + Since + time window selector, no meta refresh
	userCookie, userCSRF := loginFormAs(t, d, "user", "passwd")
	r = httptest.NewRequest("GET", "https://"+d.address+"/", nil)
	r.AddCookie(userCookie)
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	body := w.Body.String()
	if !strings.Contains(body, "<title>OatProxy · oat-node") || !strings.Contains(body, "<strong>OatProxy</strong>") {
		t.Fatal("missing OatProxy dashboard title or brand")
	}
	if w.Code != 200 || !strings.Contains(body, `class="chart-svg"`) || !strings.Contains(body, "oat-node") || !strings.Contains(body, "Google Cloud") || !strings.Contains(body, "2026-12-22") || !strings.Contains(body, "All time") || strings.Contains(body, `http-equiv="refresh"`) {
		t.Fatalf("user monitor page invalid: code=%d", w.Code)
	}
	// Regular user must NOT see admin kernel switcher or Accounts/Connections nav
	if strings.Contains(body, "/accounts") || strings.Contains(body, "/connections") || strings.Contains(body, "confirm_kernel=") {
		t.Fatalf("regular user page leaked admin controls")
	}

	// Partial monitor endpoint serves independent card window vs chart window + per-IP breakdown
	r = httptest.NewRequest("GET", "https://"+d.address+"/partial/monitor?range=1h&chart=24h", nil)
	r.AddCookie(userCookie)
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("/partial/monitor expected 200, got %d", w.Code)
	}
	var partial struct {
		OK        bool   `json:"ok"`
		Range     string `json:"range"`
		Chart     string `json:"chart"`
		CardsHTML string `json:"cardsHtml"`
		ChartHTML string `json:"chartHtml"`
		HostHTML  string `json:"hostHtml"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &partial); err != nil || !partial.OK || partial.Range != "1h" || partial.Chart != "24h" {
		t.Fatalf("invalid partial response: %s", w.Body.String())
	}
	if !strings.Contains(partial.CardsHTML, "In 1h") || !strings.Contains(partial.CardsHTML, "2026-12-22") || !strings.Contains(partial.CardsHTML, "All time") || !strings.Contains(partial.CardsHTML, "<b>2.44</b><small>KiB</small>") || !strings.Contains(partial.CardsHTML, "All time <strong>29.3 KiB</strong>") || !strings.Contains(partial.CardsHTML, "Avg rate") || !strings.Contains(partial.CardsHTML, "↓ 80% · ↑ 20%") || !strings.Contains(partial.CardsHTML, "UDP flows") || !strings.Contains(partial.CardsHTML, "198.51.100.10") {
		t.Fatalf("partial cards html missing window total, avg rate, down/up split, udp flows, or per-IP row")
	}
	if !strings.Contains(partial.ChartHTML, "Downloaded (24h)") || !strings.Contains(partial.ChartHTML, `data-chart-range="24h" aria-current="page"`) {
		t.Fatalf("partial chart html did not independently render 24h chart window")
	}

	// Prefetch all 4 card windows and 4 chart windows with gzip compression
	r = httptest.NewRequest("GET", "https://"+d.address+"/partial/monitor?all=1", nil)
	r.AddCookie(userCookie)
	r.Header.Set("Accept-Encoding", "gzip")
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 200 || w.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("/partial/monitor?all=1 expected 200 gzip, got %d ce=%q", w.Code, w.Header().Get("Content-Encoding"))
	}
	gzr, err := gzip.NewReader(bytes.NewReader(w.Body.Bytes()))
	if err != nil {
		t.Fatalf("gzip reader failed: %v", err)
	}
	rawAll, err := io.ReadAll(gzr)
	_ = gzr.Close()
	if err != nil {
		t.Fatalf("gzip read failed: %v", err)
	}
	var allResp struct {
		OK     bool              `json:"ok"`
		Cards  map[string]string `json:"cards"`
		Charts map[string]string `json:"charts"`
	}
	if err := json.Unmarshal(rawAll, &allResp); err != nil || !allResp.OK || len(allResp.Cards) != 4 || len(allResp.Charts) != 4 {
		t.Fatalf("invalid /partial/monitor?all=1 payload: err=%v cards=%d charts=%d", err, len(allResp.Cards), len(allResp.Charts))
	}

	// Regular user forbidden from admin HTML pages, partials, & form POSTs
	for _, p := range []string{"/connections", "/accounts", "/partial/connections"} {
		r = httptest.NewRequest("GET", "https://"+d.address+p, nil)
		r.AddCookie(userCookie)
		w = httptest.NewRecorder()
		d.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Errorf("user GET %s expected 403, got %d", p, w.Code)
		}
	}
	r = httptest.NewRequest("POST", "https://"+d.address+"/kernel/switch", strings.NewReader("csrf="+userCSRF+"&kernel=mihomo"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(userCookie)
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("user POST /kernel/switch expected 403, got %d", w.Code)
	}

	// Admin login via HTML form sees kernel switcher, confirm modal, Accounts & Connections
	adminCookie, adminCSRF := loginFormAs(t, d, "admin", "testpass")
	d.meta.ProxyPort = "19443" // collector snapshot still has the old port
	r = httptest.NewRequest("GET", "https://"+d.address+"/?confirm_kernel=mihomo", nil)
	r.AddCookie(adminCookie)
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Switch proxy kernel") || !strings.Contains(w.Body.String(), "Switch to mihomo") {
		t.Fatalf("admin confirm modal missing: code=%d", w.Code)
	}

	body = w.Body.String()
	for _, want := range []string{"UDP 19443", "TCP 19443", "UDP &#43; TCP 19443", `data-confirm="Switch from concord to mihomo? Active connections on port 19443`, "<p>Switch from concord to mihomo? Active connections on port 19443"} {
		if !strings.Contains(body, want) || strings.Contains(body, "8443") {
			t.Errorf("expected %q and no stale port", want)
		}
	}

	// CSRF required on HTML form POSTs
	r = httptest.NewRequest("POST", "https://"+d.address+"/accounts/create", strings.NewReader("username=bob&password=bob123&role=user&csrf=badtoken"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(adminCookie)
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("bad CSRF expected 403, got %d", w.Code)
	}

	// Valid CSRF creates account via HTML form
	r = httptest.NewRequest("POST", "https://"+d.address+"/accounts/create", strings.NewReader("username=bob&password=bob123&role=user&csrf="+adminCSRF))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(adminCookie)
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 303 || !strings.Contains(w.Header().Get("Location"), "ok=") {
		t.Fatalf("create account form failed: %d %s", w.Code, w.Header().Get("Location"))
	}

	// Theme toggle via JS returns JSON and sets dark cookie; full render includes dark class
	r = httptest.NewRequest("POST", "https://"+d.address+"/theme", strings.NewReader("next=/"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("X-Requested-With", "oat-web")
	r.AddCookie(adminCookie)
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"theme":"dark"`) {
		t.Fatalf("JS theme toggle expected 200 dark JSON, got %d %s", w.Code, w.Body.String())
	}
	var themeCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == "oat_theme" && c.Value == "dark" {
			themeCookie = c
		}
	}
	if themeCookie == nil {
		t.Fatal("missing oat_theme=dark cookie")
	}
	r = httptest.NewRequest("GET", "https://"+d.address+"/", nil)
	r.AddCookie(adminCookie)
	r.AddCookie(themeCookie)
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), `<html lang="en" class="dark">`) {
		t.Fatal("dark theme class not rendered")
	}
}

func TestAdminAccountsAndSessionRevocation(t *testing.T) {
	d := newTest(t)
	adminCookie := loginAPIAs(t, d, "admin", "testpass")
	userCookie := loginAPIAs(t, d, "user", "passwd")

	r := httptest.NewRequest("POST", "https://"+d.address+"/api/users", strings.NewReader(`{"username":"alice","password":"alice123","role":"user"}`))
	r.AddCookie(adminCookie)
	r.Header.Set("X-Requested-With", "oat-web")
	w := httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("create user failed: %d %s", w.Code, w.Body.String())
	}

	r = httptest.NewRequest("POST", "https://"+d.address+"/api/users/delete", strings.NewReader(`{"username":"admin"}`))
	r.AddCookie(adminCookie)
	r.Header.Set("X-Requested-With", "oat-web")
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("deleting self/last admin should fail 400, got %d", w.Code)
	}

	r = httptest.NewRequest("POST", "https://"+d.address+"/api/users/revoke", strings.NewReader(`{"username":"user"}`))
	r.AddCookie(adminCookie)
	r.Header.Set("X-Requested-With", "oat-web")
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("revoke failed: %d %s", w.Code, w.Body.String())
	}

	r = httptest.NewRequest("GET", "https://"+d.address+"/api/me", nil)
	r.AddCookie(userCookie)
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("revoked user cookie should return 401, got %d", w.Code)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAdminConnectionsControl(t *testing.T) {
	var mu sync.Mutex
	closedIDs := []string{}
	closedAll := false
	mockTransport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp := &http.Response{Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(nil))}
		if r.Header.Get("Authorization") != "Bearer test-secret" {
			resp.StatusCode = 401
			return resp, nil
		}
		if r.Method == "GET" && r.URL.Path == "/connections" {
			b, _ := json.Marshal(map[string]any{
				"uploadTotal":   140,
				"downloadTotal": 280,
				"connections": []map[string]any{
					{"id": "c1", "upload": 40, "download": 80, "start": "2026-12-24T02:48:13Z", "metadata": map[string]any{"network": "tcp", "type": "Hysteria2", "sourceIP": "198.51.100.1", "sourcePort": "5001", "destinationIP": "142.250.1.1", "destinationPort": "443", "inboundName": "hy2"}},
					{"id": "c1b", "upload": 30, "download": 50, "start": "2026-12-24T02:50:00Z", "metadata": map[string]any{"network": "tcp", "type": "Hysteria2", "sourceIP": "198.51.100.1", "sourcePort": "5001", "destinationIP": "142.250.1.1", "destinationPort": "443", "inboundName": "hy2"}},
					{"id": "c2", "upload": 60, "download": 120, "start": "2026-12-24T03:00:00Z", "metadata": map[string]any{"network": "tcp", "type": "Trojan", "sourceIP": "198.51.100.2", "sourcePort": "5002", "host": "gemini.google.com", "destinationPort": "443", "inboundName": "trojan"}},
				},
			})
			resp.StatusCode = 200
			resp.Body = io.NopCloser(bytes.NewReader(b))
			return resp, nil
		}
		if r.Method == "DELETE" && r.URL.Path == "/connections" {
			mu.Lock()
			closedAll = true
			mu.Unlock()
			resp.StatusCode = 204
			return resp, nil
		}
		if r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/connections/") {
			mu.Lock()
			closedIDs = append(closedIDs, strings.TrimPrefix(r.URL.Path, "/connections/"))
			mu.Unlock()
			resp.StatusCode = 204
			return resp, nil
		}
		resp.StatusCode = 404
		return resp, nil
	})

	d := newTest(t)
	d.proxy = newProxyClient("http://clash.invalid", "test-secret")
	d.proxy.http = &http.Client{Transport: mockTransport}
	adminCookie, adminCSRF := loginFormAs(t, d, "admin", "testpass")

	// Render Connections HTML page with grouped flows
	r := httptest.NewRequest("GET", "https://"+d.address+"/connections", nil)
	r.AddCookie(adminCookie)
	w := httptest.NewRecorder()
	d.ServeHTTP(w, r)
	body := w.Body.String()
	if w.Code != 200 ||
		!strings.Contains(body, "2 targets · 3 flows") ||
		!strings.Contains(body, `class="flow-group"`) ||
		!strings.Contains(body, "×2") ||
		!strings.Contains(body, "Close (2)") ||
		!strings.Contains(body, "#c1b") ||
		!strings.Contains(body, "gemini.google.com:443") {
		t.Fatalf("connections grouped page invalid: code=%d", w.Code)
	}

	// Disconnect grouped target via form POST (closes c1 and c1b, leaving c2)
	form := url.Values{
		"csrf":    {adminCSRF},
		"group":   {"1"},
		"inbound": {"hy2"},
		"net":     {"TCP"},
		"ip":      {"198.51.100.1"},
		"target":  {"142.250.1.1:443"},
	}.Encode()
	r = httptest.NewRequest("POST", "https://"+d.address+"/connections/disconnect", strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(adminCookie)
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 303 || !strings.Contains(w.Header().Get("Location"), "ok=") {
		t.Fatalf("disconnect group form failed: %d %s", w.Code, w.Header().Get("Location"))
	}

	// Disconnect by ID via JSON API
	r = httptest.NewRequest("POST", "https://"+d.address+"/api/connections/disconnect", strings.NewReader(`{"id":"c2"}`))
	r.AddCookie(adminCookie)
	r.Header.Set("X-Requested-With", "oat-web")
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("disconnect by id failed: %d", w.Code)
	}

	// Disconnect all via form POST
	r = httptest.NewRequest("POST", "https://"+d.address+"/connections/disconnect", strings.NewReader("csrf="+adminCSRF+"&all=1"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(adminCookie)
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 303 {
		t.Fatalf("disconnect all form failed: %d", w.Code)
	}

	mu.Lock()
	defer mu.Unlock()
	if !closedAll || len(closedIDs) != 3 || closedIDs[0] != "c1" || closedIDs[1] != "c1b" || closedIDs[2] != "c2" {
		t.Fatalf("unexpected close calls: all=%v ids=%v", closedAll, closedIDs)
	}
}

func TestKernelSwitchFormAndAPI(t *testing.T) {
	d := newTest(t)
	d.dialKernel = func() (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			line, _ := bufio.NewReader(server).ReadString('\n')
			k := strings.TrimSpace(line)
			_, _ = server.Write([]byte(`{"ok":true,"engine":"` + k + `"}` + "\n"))
		}()
		return client, nil
	}
	adminCookie, adminCSRF := loginFormAs(t, d, "admin", "testpass")

	r := httptest.NewRequest("POST", "https://"+d.address+"/kernel/switch", strings.NewReader("csrf="+adminCSRF+"&kernel=mihomo&range=1h"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(adminCookie)
	w := httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 303 || !strings.Contains(w.Header().Get("Location"), "range=1h") || !strings.Contains(w.Header().Get("Location"), "Switched") {
		t.Fatalf("kernel switch form failed: %d %s", w.Code, w.Header().Get("Location"))
	}

	r = httptest.NewRequest("POST", "https://"+d.address+"/api/kernel", strings.NewReader(`{"kernel":"sing-box"}`))
	r.AddCookie(adminCookie)
	r.Header.Set("X-Requested-With", "oat-web")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"sing-box"`) {
		t.Fatalf("expected 200 with sing-box, got %d: %s", w.Code, w.Body.String())
	}
}

func TestLimit(t *testing.T) {
	d := newTest(t)
	for i := 0; i < 12; i++ {
		if d.rateLimited("192.0.2.1:3000", false) {
			t.Fatal("unexpected block")
		}
	}
	if !d.rateLimited("192.0.2.1:3001", false) {
		t.Error("missing rate limit")
	}
	if d.rateLimited("192.0.2.2:3001", true) {
		t.Error("unrelated address blocked")
	}
}

func TestOnlyACMEGetsChallenge(t *testing.T) {
	m, e := newIssuer("203.0.113.32", "443", "auto", t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if m.mode != "acme" {
		t.Fatalf("expected acme mode, got %s", m.mode)
	}
	m.challenge.Store(&tls.Certificate{})
	h := &tls.ClientHelloInfo{ServerName: "32.113.0.203.in-addr.arpa", SupportedProtos: []string{acme.ALPNProto}}
	if _, err := m.config(h); err != nil {
		t.Fatal(err)
	}
	h.ServerName = "example.org"
	if _, err := m.config(h); err == nil {
		t.Fatal("challenge available to wrong SNI")
	}
}

func TestLocalVPSSelfSignedCert(t *testing.T) {
	dir := t.TempDir()
	m, err := newIssuer("192.168.1.50", "443", "auto", dir)
	if err != nil {
		t.Fatal(err)
	}
	if m.mode != "self-signed" {
		t.Fatalf("expected self-signed mode, got %s", m.mode)
	}
	m.refresh()
	if m.active.Load() == nil {
		t.Fatal("self-signed cert not generated")
	}
	if _, err := os.Stat(filepath.Join(dir, "https.pem")); err != nil {
		t.Fatalf("https.pem not persisted: %v", err)
	}
}

func TestWildcardHostSelfSignedCert(t *testing.T) {
	dir := t.TempDir()
	m, err := newIssuer("*", "8444", "auto", dir)
	if err != nil {
		t.Fatal(err)
	}
	if m.mode != "self-signed" {
		t.Fatalf("expected self-signed mode for *, got %s", m.mode)
	}
	m.refresh()
	if m.active.Load() == nil {
		t.Fatal("wildcard self-signed cert not generated")
	}
	if _, err := m.config(&tls.ClientHelloInfo{ServerName: "localhost"}); err != nil {
		t.Fatalf("wildcard cert rejected localhost SNI: %v", err)
	}
	d := &dashboard{address: "*", port: "8444"}
	if !d.validHost("localhost:8444") || !d.validHost("127.0.0.1:8444") || !d.validHost("example.local") {
		t.Fatal("wildcard validHost should accept any host")
	}
}

func TestUsersFileRequiredForLoginAndSession(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	if _, err := newAuthStore(path, dir); !os.IsNotExist(err) {
		t.Fatalf("expected missing users file, got %v", err)
	}
	if err := EnsureAdminUser(path, "admin", "startpass"); err != nil {
		t.Fatal(err)
	}
	store, err := newAuthStore(path, dir)
	if err != nil {
		t.Fatal(err)
	}
	user, ok := store.authenticate("admin", "startpass")
	if !ok {
		t.Fatal("cannot authenticate initial admin")
	}
	token, err := store.signSession(user)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureAdminUser(path, "admin", "newpass"); err != nil {
		t.Fatal(err)
	}
	store, err = newAuthStore(path, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.verifySession(token); ok {
		t.Fatal("session survived password reset")
	}
	if _, ok := store.authenticate("admin", "newpass"); !ok {
		t.Fatal("new password was not saved")
	}

	missingVersion := user
	missingVersion.TokenVersion = 0
	for _, invalid := range []userFile{
		{Version: usersVersion + 1, Users: []userRecord{user}},
		{Version: usersVersion, Users: []userRecord{missingVersion}},
		{Version: usersVersion, Users: []userRecord{user, user}},
		{Version: usersVersion},
	} {
		raw, err := json.Marshal(invalid)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := newAuthStore(path, dir); err == nil {
			t.Fatal("accepted invalid users file")
		}
	}
}
