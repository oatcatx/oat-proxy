package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"oatproxy.local/oatctl/assets"
	"oatproxy.local/oatctl/internal/common"
)

type pageData struct {
	Title       string
	Dark        bool
	RefreshSec  int
	ActiveNav   string
	CurrentPath string
	User        string
	Role        string
	IsAdmin     bool
	CSRF        string
	OKMsg       string
	ErrMsg      string
	InfoMsg     string
	Engine      string

	// Monitor view (cards window vs independent chart window)
	Range         string
	ChartRange    string
	Paused        bool
	HostName      string
	ProxyPort     string
	MetaParts     []string
	StateLabel    string
	StateOK       bool
	StampText     string
	Kernels       []kernelBtn
	DownVal       string
	DownUnit      string
	UpVal         string
	UpUnit        string
	TotalVal      string
	TotalUnit     string
	PeriodVal     string
	PeriodUnit    string
	AllTimeTotal  string
	AvgDown       string
	AvgUp         string
	AvgTotal      string
	DownUpSplit   string
	TotalDown     string
	TotalUp       string
	SinceDate     string
	SinceShort    string
	SinceFull     string
	Clients       string
	Streams       string
	UDPFlows      string
	PeriodTotal   string
	StepText      string
	SumDown       string
	SumUp         string
	PeakIPs       string
	ChartStepText string
	ChartSumDown  string
	ChartSumUp    string
	ChartTotal    string
	ChartPeakIPs  string
	HY2           protoDisplay
	Trojan        protoDisplay
	ChartSVG      template.HTML
	MachineBadge  string
	CPUPct        string
	CPUVal        float64
	CPUText       string
	RAMPct        string
	RAMVal        float64
	RAMText       string
	DiskPct       string
	DiskVal       float64
	DiskText      string
	SvcMemLabel   string
	SvcMem        string
	SvcTime       string
	BootTime      string
	Confirm       *confirmPrompt

	// Connections view
	ConnView      connectionsView
	ConnCountText string
	ClientCount   string
	FlowCount     string

	// Accounts view
	Users         []userRow
	UserCountText string
	UsersFile     string
	PWModalUser   string

	// Login view
	LoginUser string
}

type kernelBtn struct {
	Prompt string
	Name   string
	Active bool
	Href   string
}

type peerDisplay struct {
	IP         string
	Online     bool
	Flows      int
	TCP        int
	UDP        int
	Down       string
	Up         string
	WinTotal   string
	WinTooltip string
	AllTotal   string
}

type protoDisplay struct {
	Flows   string
	Clients string
	TCP     string
	UDP     string
	Down    string
	Up      string
	Total   string
	Peers   []peerDisplay
}

type confirmPrompt struct {
	Title       string
	Desc        string
	Action      string
	SubmitLabel string
	Danger      bool
	CancelHref  string
	Fields      map[string]string
}

type userRow struct {
	Username    string
	Role        string
	IsAdmin     bool
	IsSelf      bool
	IsLastAdmin bool
	NextRole    string
	Updated     string
}

var embeddedTemplates = template.Must(template.New("").Funcs(template.FuncMap{
	"fmtSize": func(n uint64) string { return fmtSize(float64(n), false) },
}).ParseFS(assets.Web, "web/*.html"))

type templateLoader struct {
	mu        sync.Mutex
	dir       string
	modTime   time.Time
	count     int
	totalSize int64
	tmpl      *template.Template
}

func (d *dashboard) templates() (*template.Template, error) {
	dir := strings.TrimSpace(d.webDir)
	if dir == "" {
		return embeddedTemplates, nil
	}
	matches, err := filepath.Glob(filepath.Join(dir, "*.html"))
	if err != nil || len(matches) == 0 {
		return embeddedTemplates, nil
	}
	var newest time.Time
	var totalSize int64
	for _, m := range matches {
		if st, err := os.Stat(m); err == nil {
			totalSize += st.Size()
			if st.ModTime().After(newest) {
				newest = st.ModTime()
			}
		}
	}
	d.tmpls.mu.Lock()
	defer d.tmpls.mu.Unlock()
	if d.tmpls.tmpl != nil && d.tmpls.dir == dir && d.tmpls.count == len(matches) && d.tmpls.totalSize == totalSize && d.tmpls.modTime.Equal(newest) {
		return d.tmpls.tmpl, nil
	}
	t, err := template.New("").Funcs(template.FuncMap{
		"fmtSize": func(n uint64) string { return fmtSize(float64(n), false) },
	}).ParseFiles(matches...)
	if err != nil {
		return nil, err
	}
	d.tmpls.dir = dir
	d.tmpls.count = len(matches)
	d.tmpls.totalSize = totalSize
	d.tmpls.modTime = newest
	d.tmpls.tmpl = t
	return t, nil
}

func isDarkRequest(r *http.Request) bool {
	if c, err := r.Cookie("oat_theme"); err == nil {
		return c.Value == "dark"
	}
	return false
}

func (d *dashboard) readMonitorState(period string) (*monitorView, error) {
	file := filepath.Join(d.root, period+".json")
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var v monitorView
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func formatProto(p *monitorProto) protoDisplay {
	if p == nil {
		return protoDisplay{Flows: "—", Clients: "—", TCP: "—", UDP: "—", Down: "—", Up: "—", Total: "—"}
	}
	optInt := func(v *int) string {
		if v == nil {
			return "—"
		}
		return fmt.Sprint(*v)
	}
	optRate := func(v *float64) string {
		if v == nil {
			return "—"
		}
		return fmtSize(*v, true)
	}
	peers := make([]peerDisplay, 0, len(p.Peers))
	for _, peer := range p.Peers {
		downStr := "0 B/s"
		if peer.Down != nil {
			downStr = fmtSize(*peer.Down, true)
		}
		upStr := "0 B/s"
		if peer.Up != nil {
			upStr = fmtSize(*peer.Up, true)
		}
		peers = append(peers, peerDisplay{
			IP:         peer.IP,
			Online:     peer.Flows > 0,
			Flows:      peer.Flows,
			TCP:        peer.TCP,
			UDP:        peer.UDP,
			Down:       downStr,
			Up:         upStr,
			WinTotal:   fmtSize(float64(peer.SumDown+peer.SumUp), false),
			WinTooltip: fmt.Sprintf("↓ %s · ↑ %s", fmtSize(float64(peer.SumDown), false), fmtSize(float64(peer.SumUp), false)),
			AllTotal:   fmtSize(float64(peer.TotalDown+peer.TotalUp), false),
		})
	}
	return protoDisplay{
		Flows:   fmt.Sprint(p.Flows),
		Clients: optInt(p.Clients),
		TCP:     optInt(p.TCP),
		UDP:     optInt(p.UDP),
		Down:    optRate(p.Down),
		Up:      optRate(p.Up),
		Total:   fmtSize(float64(p.TotalDown+p.TotalUp), false),
		Peers:   peers,
	}
}

func (d *dashboard) basePage(r *http.Request, u userRecord, nav, title string) pageData {
	csrf := ""
	if c, err := r.Cookie(sessionCookieName); err == nil {
		csrf = d.auth.csrfToken(c.Value)
	}
	cur := r.URL.RequestURI()
	if cur == "" {
		cur = "/"
	}
	return pageData{
		Title:       title,
		Dark:        isDarkRequest(r),
		ActiveNav:   nav,
		CurrentPath: cur,
		User:        u.Username,
		Role:        u.Role,
		IsAdmin:     u.Role == "admin",
		CSRF:        csrf,
		OKMsg:       r.URL.Query().Get("ok"),
		ErrMsg:      r.URL.Query().Get("err"),
		InfoMsg:     r.URL.Query().Get("info"),
	}
}

func (d *dashboard) renderFragment(tmplName string, data pageData) (string, error) {
	t, err := d.templates()
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, tmplName, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func (d *dashboard) renderHTML(w http.ResponseWriter, r *http.Request, code int, tmplName string, data pageData) {
	t, err := d.templates()
	if err != nil {
		w.WriteHeader(500)
		return
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, tmplName, data); err != nil {
		w.WriteHeader(500)
		return
	}
	writePayload(w, r, code, "text/html; charset=utf-8", buf.Bytes())
}

func safeReturnPath(raw, fallback string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return fallback
	}
	return raw
}

func (d *dashboard) renderLoginPage(w http.ResponseWriter, r *http.Request, code int, username, errMsg string) {
	data := pageData{
		Title:       "Sign in · " + common.ProductName,
		Dark:        isDarkRequest(r),
		CurrentPath: "/login",
		LoginUser:   username,
		ErrMsg:      errMsg,
	}
	d.renderHTML(w, r, code, "login.html", data)
}

func normalizeRange(raw, fallback string) string {
	switch raw {
	case "15m", "1h", "24h", "7d":
		return raw
	default:
		return fallback
	}
}

func formatStepText(step int64) string {
	if step >= 60 {
		return fmt.Sprintf("%dmin per point", step/60)
	}
	if step > 0 {
		return fmt.Sprintf("%ds per point", step)
	}
	return ""
}

func (p *pageData) switchPrompt(target string) string {
	from := p.Engine
	if from == "" {
		from = "current"
	}
	return fmt.Sprintf("Switch from %s to %s? Active connections on port %s will briefly reconnect.", from, target, p.ProxyPort)
}

func (d *dashboard) buildMonitorData(r *http.Request, u userRecord, cardOverride, chartOverride string) pageData {
	period := normalizeRange(cardOverride, "")
	if period == "" {
		period = normalizeRange(r.URL.Query().Get("range"), "15m")
	}
	chartPeriod := normalizeRange(chartOverride, "")
	if chartPeriod == "" {
		chartPeriod = normalizeRange(r.URL.Query().Get("chart"), period)
	}
	paused := r.URL.Query().Get("pause") == "1"
	confirmKernel := r.URL.Query().Get("confirm_kernel")

	data := d.basePage(r, u, "monitor", common.ProductName)
	data.ProxyPort = d.meta.ProxyPort
	data.Range = period
	data.ChartRange = chartPeriod
	data.Paused = paused
	data.HY2 = formatProto(nil)
	data.Trojan = formatProto(nil)
	data.DownVal, data.UpVal, data.TotalVal, data.PeriodVal = "—", "—", "—", "—"
	data.TotalDown, data.TotalUp, data.AllTimeTotal, data.Clients, data.Streams, data.UDPFlows, data.PeriodTotal = "—", "—", "—", "—", "—", "—", "—"
	data.AvgDown, data.AvgUp, data.AvgTotal, data.DownUpSplit = "—", "—", "—", "—"
	data.SinceDate = "—"
	data.SumDown, data.SumUp, data.PeakIPs = "—", "—", "—"
	data.ChartSumDown, data.ChartSumUp, data.ChartTotal, data.ChartPeakIPs = "—", "—", "—", "—"
	data.CPUPct, data.RAMPct, data.DiskPct = "—", "—", "—"
	data.CPUText, data.RAMText, data.DiskText = "—", "—", "—"
	data.SvcMem, data.SvcTime, data.BootTime = "—", "—", "—"
	data.MachineBadge = "—"
	data.SvcMemLabel = "Proxy memory"
	data.HostName = d.meta.Name
	if data.HostName == "" {
		data.HostName = "host"
	}

	v, err := d.readMonitorState(period)
	if err != nil {
		data.StateLabel = "Disconnected"
		data.StateOK = false
		data.StampText = "No data"
		if data.ErrMsg == "" {
			data.ErrMsg = "Collector data is currently unavailable. Check oat-monitor on the host."
		}
		data.ChartSVG = buildTrafficSVG(nil)
	} else {
		if v.VM.Hostname != "" {
			data.HostName = v.VM.Hostname
		}
		data.Engine = v.Engine
		data.Title = common.ProductName + " · " + data.HostName
		if data.Engine != "" {
			data.Title += " / " + data.Engine
			data.SvcMemLabel = data.Engine + " memory"
		}

		// Meta parts: prefer live collector detection, fallback to env nodeMeta
		prov := v.VM.Provider
		if prov == "" {
			prov = d.meta.Provider
		}
		reg := v.VM.Region
		if reg == "" {
			reg = d.meta.Region
		}
		ports := "UDP + TCP " + data.ProxyPort
		for _, p := range []string{prov, reg, ports} {
			if p != "" {
				data.MetaParts = append(data.MetaParts, p)
			}
		}

		if v.OK {
			data.StateLabel = "Running"
			data.StateOK = true
		} else {
			data.StateLabel = "Unavailable"
			data.StateOK = false
			if data.ErrMsg == "" {
				data.ErrMsg = "Proxy statistics are unavailable. Check concord / mihomo / sing-box and oat-monitor."
			}
		}
		data.StampText = "Updated " + fmtClock(v.Time, "full")
		data.DownVal, data.DownUnit = fmtSizeSplit(v.Down, true)
		data.UpVal, data.UpUnit = fmtSizeSplit(v.Up, true)
		data.TotalVal, data.TotalUnit = fmtBytesSplit(v.TotalDown + v.TotalUp)
		data.AllTimeTotal = fmtSize(float64(v.TotalDown+v.TotalUp), false)
		data.PeriodVal, data.PeriodUnit = fmtBytesSplit(v.SumDown + v.SumUp)
		data.TotalDown = fmtSize(float64(v.TotalDown), false)
		data.TotalUp = fmtSize(float64(v.TotalUp), false)
		if v.Since > 0 {
			data.SinceDate = fmtClock(v.Since, "date")
			data.SinceShort = fmtClock(v.Since, "datetime")
			data.SinceFull = fmtClock(v.Since, "fulltime")
		}
		if v.Clients != nil {
			data.Clients = fmt.Sprint(*v.Clients)
		}
		if v.Streams != nil {
			data.Streams = fmt.Sprint(*v.Streams)
		}
		data.PeriodTotal = fmtSize(float64(v.SumDown+v.SumUp), false)
		data.StepText = formatStepText(v.Step)
		data.SumDown = fmtSize(float64(v.SumDown), false)
		data.SumUp = fmtSize(float64(v.SumUp), false)
		data.PeakIPs = fmt.Sprint(v.MaxClients)
		effSpan := v.Span
		if v.Since > 0 && v.Time >= v.Since {
			age := v.Time - v.Since
			if age < 1 {
				age = 1
			}
			if effSpan <= 0 || age < effSpan {
				effSpan = age
			}
		}
		if effSpan > 0 {
			data.AvgDown = fmtSize(float64(v.SumDown)/float64(effSpan), true)
			data.AvgUp = fmtSize(float64(v.SumUp)/float64(effSpan), true)
			data.AvgTotal = fmtSize(float64(v.SumDown+v.SumUp)/float64(effSpan), true)
		}
		if winTotal := v.SumDown + v.SumUp; winTotal > 0 {
			downPct := int(math.Round(100.0 * float64(v.SumDown) / float64(winTotal)))
			data.DownUpSplit = fmt.Sprintf("↓ %d%% · ↑ %d%%", downPct, 100-downPct)
		}
		if v.OK && v.Protocols != nil {
			data.HY2 = formatProto(&v.Protocols.HY2)
			data.Trojan = formatProto(&v.Protocols.Trojan)
			udp, hasUDP := 0, false
			if v.Protocols.HY2.UDP != nil {
				udp += *v.Protocols.HY2.UDP
				hasUDP = true
			}
			if v.Protocols.Trojan.UDP != nil {
				udp += *v.Protocols.Trojan.UDP
				hasUDP = true
			}
			if hasUDP {
				data.UDPFlows = fmt.Sprint(udp)
			}
		}

		// Independent chart view (reuses v when chartPeriod == period)
		vChart := v
		if chartPeriod != period {
			if vc, cerr := d.readMonitorState(chartPeriod); cerr == nil {
				vChart = vc
			} else {
				vChart = nil
			}
		}
		if vChart != nil {
			data.ChartStepText = formatStepText(vChart.Step)
			data.ChartSumDown = fmtSize(float64(vChart.SumDown), false)
			data.ChartSumUp = fmtSize(float64(vChart.SumUp), false)
			data.ChartTotal = fmtSize(float64(vChart.SumDown+vChart.SumUp), false)
			data.ChartPeakIPs = fmt.Sprint(vChart.MaxClients)
			data.ChartSVG = buildTrafficSVG(vChart)
		} else {
			data.ChartSVG = buildTrafficSVG(nil)
		}

		if v.VM.Machine != "" {
			data.MachineBadge = v.VM.Machine
		} else if d.meta.Machine != "" {
			data.MachineBadge = d.meta.Machine
		} else if v.VM.Cores > 0 {
			data.MachineBadge = fmt.Sprintf("%d vCPU", v.VM.Cores)
		}

		if v.VM.CPU != nil {
			p := math.Max(0, math.Min(100, *v.VM.CPU))
			data.CPUVal = p
			data.CPUPct = fmtDigits(math.Round(p*10)/10) + "%"
		}
		if v.VM.Cores > 0 {
			data.CPUText = fmt.Sprintf("%d vCPU", v.VM.Cores)
		}
		if v.VM.RAMMax > 0 {
			p := math.Max(0, math.Min(100, 100*float64(v.VM.RAM)/float64(v.VM.RAMMax)))
			data.RAMVal = p
			data.RAMPct = fmtDigits(math.Round(p*10)/10) + "%"
			data.RAMText = fmtSize(float64(v.VM.RAM), false) + " / " + fmtSize(float64(v.VM.RAMMax), false)
		}
		if v.VM.DiskMax > 0 {
			p := math.Max(0, math.Min(100, 100*float64(v.VM.Disk)/float64(v.VM.DiskMax)))
			data.DiskVal = p
			data.DiskPct = fmtDigits(math.Round(p*10)/10) + "%"
			data.DiskText = fmtSize(float64(v.VM.Disk), false) + " / " + fmtSize(float64(v.VM.DiskMax), false)
		}
		if v.VM.SvcMem != nil {
			data.SvcMem = fmtSize(float64(*v.VM.SvcMem), false)
		}
		if v.VM.SvcSeconds != nil {
			data.SvcTime = fmtDuration(*v.VM.SvcSeconds)
		}
		if v.VM.Uptime > 0 {
			data.BootTime = fmtDuration(v.VM.Uptime)
		}
	}

	// Build kernel buttons (admin only)
	kernels := []string{"concord", "mihomo", "sing-box"}
	for _, k := range kernels {
		href := fmt.Sprintf("/?range=%s&chart=%s&confirm_kernel=%s", url.QueryEscape(period), url.QueryEscape(chartPeriod), url.QueryEscape(k))
		if paused {
			href += "&pause=1"
		}
		data.Kernels = append(data.Kernels, kernelBtn{Name: k, Active: k == data.Engine, Href: href, Prompt: data.switchPrompt(k)})
	}

	// Confirmation modal for kernel switch (admin only; no-JS fallback)
	if data.IsAdmin && confirmKernel != "" {
		if target, ok := common.NormalizeKernel(confirmKernel); ok && target != data.Engine {
			cancelHref := fmt.Sprintf("/?range=%s&chart=%s", url.QueryEscape(period), url.QueryEscape(chartPeriod))
			if paused {
				cancelHref += "&pause=1"
			}
			data.Confirm = &confirmPrompt{
				Title:       "Switch proxy kernel",
				Desc:        data.switchPrompt(target),
				Action:      "/kernel/switch",
				SubmitLabel: "Switch to " + target,
				CancelHref:  cancelHref,
				Fields:      map[string]string{"kernel": target, "range": period},
			}
		}
	}

	return data
}

func (d *dashboard) renderMonitorPage(w http.ResponseWriter, r *http.Request, u userRecord) {
	data := d.buildMonitorData(r, u, "", "")
	d.renderHTML(w, r, 200, "monitor.html", data)
}

func (d *dashboard) monitorHeaderMap(data pageData) map[string]any {
	var kernelsHTML string
	if data.IsAdmin {
		kernelsHTML, _ = d.renderFragment("monitor_kernels", data)
	}
	return map[string]any{
		"ok":          true,
		"range":       data.Range,
		"chart":       data.ChartRange,
		"title":       data.Title,
		"hostName":    data.HostName,
		"engine":      data.Engine,
		"stateLabel":  data.StateLabel,
		"stateOK":     data.StateOK,
		"stampText":   data.StampText,
		"metaParts":   data.MetaParts,
		"errMsg":      data.ErrMsg,
		"kernelsHtml": kernelsHTML,
	}
}

func (d *dashboard) renderMonitorPartial(w http.ResponseWriter, r *http.Request, u userRecord) {
	q := r.URL.Query()
	if q.Get("all") == "1" {
		cards := make(map[string]string, 4)
		charts := make(map[string]string, 4)
		var baseData pageData
		for idx, p := range []string{"15m", "1h", "24h", "7d"} {
			data := d.buildMonitorData(r, u, p, p)
			if idx == 0 {
				baseData = data
			}
			cHTML, err := d.renderFragment("monitor_cards", data)
			if err != nil {
				writeErr(w, 500, "template render failed")
				return
			}
			gHTML, err := d.renderFragment("monitor_chart", data)
			if err != nil {
				writeErr(w, 500, "template render failed")
				return
			}
			cards[p] = cHTML
			charts[p] = gHTML
		}
		hostHTML, err := d.renderFragment("monitor_host", baseData)
		if err != nil {
			writeErr(w, 500, "template render failed")
			return
		}
		resp := d.monitorHeaderMap(baseData)
		resp["cards"] = cards
		resp["charts"] = charts
		resp["hostHtml"] = hostHTML
		writeJSONGzip(w, r, 200, resp)
		return
	}

	part := q.Get("part")
	data := d.buildMonitorData(r, u, "", "")
	resp := d.monitorHeaderMap(data)

	switch part {
	case "cards":
		cHTML, err := d.renderFragment("monitor_cards", data)
		if err != nil {
			writeErr(w, 500, "template render failed")
			return
		}
		resp["cardsHtml"] = cHTML
	case "chart":
		gHTML, err := d.renderFragment("monitor_chart", data)
		if err != nil {
			writeErr(w, 500, "template render failed")
			return
		}
		resp["chartHtml"] = gHTML
	default:
		cHTML, err := d.renderFragment("monitor_cards", data)
		if err != nil {
			writeErr(w, 500, "template render failed")
			return
		}
		gHTML, err := d.renderFragment("monitor_chart", data)
		if err != nil {
			writeErr(w, 500, "template render failed")
			return
		}
		hHTML, err := d.renderFragment("monitor_host", data)
		if err != nil {
			writeErr(w, 500, "template render failed")
			return
		}
		resp["cardsHtml"] = cHTML
		resp["chartHtml"] = gHTML
		resp["hostHtml"] = hHTML
	}
	writeJSONGzip(w, r, 200, resp)
}

func (d *dashboard) buildConnectionsData(r *http.Request, u userRecord) pageData {
	data := d.basePage(r, u, "connections", "Connections · "+common.ProductName)
	eng := d.activeEngine()
	data.Engine = eng

	if d.proxy == nil || d.proxy.secret == "" {
		data.ErrMsg = "Proxy control API unavailable (missing stats credential)."
	} else if eng == "sing-box" {
		data.ConnView = connectionsView{OK: true, Engine: eng, Supported: false, Message: "Per-connection listing is available on concord / mihomo. You can still disconnect all connections on sing-box."}
		data.InfoMsg = data.ConnView.Message
	} else {
		view, err := d.proxy.listClash(eng)
		if err != nil {
			data.ErrMsg = "Failed to query proxy connections: " + err.Error()
		} else {
			data.ConnView = view
		}
	}
	data.ConnCountText = fmt.Sprintf("%d active", data.ConnView.TotalFlows)
	data.ClientCount = fmt.Sprintf("%d IPs", len(data.ConnView.Clients))
	if len(data.ConnView.Groups) > 0 && len(data.ConnView.Groups) < data.ConnView.TotalFlows {
		data.FlowCount = fmt.Sprintf("%d targets · %d flows", len(data.ConnView.Groups), data.ConnView.TotalFlows)
	} else {
		data.FlowCount = fmt.Sprintf("%d flows", data.ConnView.TotalFlows)
	}

	q := r.URL.Query()
	switch {
	case q.Get("confirm_all") == "1":
		data.Confirm = &confirmPrompt{
			Title:       "Disconnect all proxy connections",
			Desc:        "Terminate all active proxy connections immediately? Clients will need to reconnect.",
			Action:      "/connections/disconnect",
			SubmitLabel: "Disconnect all",
			Danger:      true,
			CancelHref:  "/connections",
			Fields:      map[string]string{"all": "1"},
		}
	case q.Get("confirm_ip") != "":
		ip := q.Get("confirm_ip")
		data.Confirm = &confirmPrompt{
			Title:       "Disconnect client",
			Desc:        fmt.Sprintf("Disconnect all active proxy flows from %s?", ip),
			Action:      "/connections/disconnect",
			SubmitLabel: "Disconnect " + ip,
			Danger:      true,
			CancelHref:  "/connections",
			Fields:      map[string]string{"ip": ip},
		}
	case q.Get("confirm_group") == "1" && q.Get("ip") != "" && q.Get("target") != "":
		inb := q.Get("inbound")
		netw := q.Get("net")
		ip := q.Get("ip")
		target := q.Get("target")
		data.Confirm = &confirmPrompt{
			Title:       "Close flow group",
			Desc:        fmt.Sprintf("Close all active %s %s flows from %s to %s?", inb, netw, ip, target),
			Action:      "/connections/disconnect",
			SubmitLabel: "Close all to target",
			Danger:      true,
			CancelHref:  "/connections",
			Fields: map[string]string{
				"group":   "1",
				"inbound": inb,
				"net":     netw,
				"ip":      ip,
				"target":  target,
			},
		}
	case q.Get("confirm_id") != "":
		id := q.Get("confirm_id")
		data.Confirm = &confirmPrompt{
			Title:       "Close flow",
			Desc:        fmt.Sprintf("Close active proxy flow %s?", id),
			Action:      "/connections/disconnect",
			SubmitLabel: "Close flow",
			Danger:      true,
			CancelHref:  "/connections",
			Fields:      map[string]string{"id": id},
		}
	}
	return data
}

func (d *dashboard) renderConnectionsPage(w http.ResponseWriter, r *http.Request, u userRecord) {
	if u.Role != "admin" {
		w.WriteHeader(403)
		return
	}
	data := d.buildConnectionsData(r, u)
	d.renderHTML(w, r, 200, "connections.html", data)
}

func (d *dashboard) renderConnectionsPartial(w http.ResponseWriter, r *http.Request, u userRecord) {
	if u.Role != "admin" {
		writeErr(w, 403, "admin permission required")
		return
	}
	data := d.buildConnectionsData(r, u)
	liveHTML, err := d.renderFragment("connections_live", data)
	if err != nil {
		writeErr(w, 500, "template render failed")
		return
	}
	writeJSONGzip(w, r, 200, map[string]any{
		"ok":            true,
		"engine":        data.Engine,
		"connCountText": data.ConnCountText,
		"errMsg":        data.ErrMsg,
		"infoMsg":       data.InfoMsg,
		"liveHtml":      liveHTML,
	})
}

func (d *dashboard) renderAccountsPage(w http.ResponseWriter, r *http.Request, u userRecord) {
	if u.Role != "admin" {
		w.WriteHeader(403)
		return
	}
	data := d.basePage(r, u, "accounts", "Accounts · "+common.ProductName)
	data.Engine = d.activeEngine()
	data.UsersFile = d.auth.path

	list := d.auth.listUsers()
	admins := 0
	for _, rec := range list {
		if rec.Role == "admin" {
			admins++
		}
	}
	for _, rec := range list {
		nextRole := "admin"
		if rec.Role == "admin" {
			nextRole = "user"
		}
		data.Users = append(data.Users, userRow{
			Username:    rec.Username,
			Role:        rec.Role,
			IsAdmin:     rec.Role == "admin",
			IsSelf:      rec.Username == u.Username,
			IsLastAdmin: rec.Role == "admin" && admins <= 1,
			NextRole:    nextRole,
			Updated:     fmtClock(rec.UpdatedAt, "long"),
		})
	}
	data.UserCountText = fmt.Sprintf("%d accounts", len(list))

	q := r.URL.Query()
	switch {
	case q.Get("pw_user") != "":
		data.PWModalUser = q.Get("pw_user")
	case q.Get("confirm_delete") != "":
		target := q.Get("confirm_delete")
		data.Confirm = &confirmPrompt{
			Title:       "Delete account",
			Desc:        fmt.Sprintf("Permanently delete account %s?", target),
			Action:      "/accounts/delete",
			SubmitLabel: "Delete " + target,
			Danger:      true,
			CancelHref:  "/accounts",
			Fields:      map[string]string{"username": target},
		}
	case q.Get("confirm_revoke") != "":
		target := q.Get("confirm_revoke")
		data.Confirm = &confirmPrompt{
			Title:       "Force sign out",
			Desc:        fmt.Sprintf("Revoke all active web sessions for %s?", target),
			Action:      "/accounts/revoke",
			SubmitLabel: "Sign out " + target,
			Danger:      true,
			CancelHref:  "/accounts",
			Fields:      map[string]string{"username": target},
		}
	case q.Get("confirm_role") != "" && (q.Get("to") == "admin" || q.Get("to") == "user"):
		target := q.Get("confirm_role")
		toRole := q.Get("to")
		data.Confirm = &confirmPrompt{
			Title:       "Change role",
			Desc:        fmt.Sprintf("Change %s role to %s? Existing web sessions for this user will sign out.", target, toRole),
			Action:      "/accounts/update",
			SubmitLabel: "Set " + toRole,
			CancelHref:  "/accounts",
			Fields:      map[string]string{"username": target, "role": toRole},
		}
	}

	d.renderHTML(w, r, 200, "accounts.html", data)
}

func (d *dashboard) renderPasswordPage(w http.ResponseWriter, r *http.Request, u userRecord) {
	data := d.basePage(r, u, "password", "Change Password · "+common.ProductName)
	data.Engine = d.activeEngine()
	d.renderHTML(w, r, 200, "password.html", data)
}
