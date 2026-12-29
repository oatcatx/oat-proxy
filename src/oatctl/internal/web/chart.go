package web

import (
	"encoding/json"
	"fmt"
	"html/template"
	"math"
	"strings"
	"time"
)

type monitorView struct {
	OK         bool            `json:"ok"`
	Time       int64           `json:"time"`
	Engine     string          `json:"engine"`
	Kernels    []string        `json:"kernels"`
	Up         *float64        `json:"up"`
	Down       *float64        `json:"down"`
	Streams    *int            `json:"streams"`
	Clients    *int64          `json:"clients"`
	Protocols  *monitorProtos  `json:"protocols"`
	TotalUp    uint64          `json:"totalUp"`
	TotalDown  uint64          `json:"totalDown"`
	Since      int64           `json:"since"`
	VM         monitorVM       `json:"vm"`
	Step       int64           `json:"step"`
	Span       int64           `json:"span"`
	Points     [][]jsonOptNum  `json:"points"`
	SumUp      uint64          `json:"sumUp"`
	SumDown    uint64          `json:"sumDown"`
	MaxClients uint64          `json:"maxClients"`
}

type jsonOptNum struct {
	Valid bool
	Val   float64
}

func (n *jsonOptNum) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" {
		n.Valid = false
		return nil
	}
	var v float64
	if _, err := fmt.Sscanf(s, "%f", &v); err != nil {
		return err
	}
	n.Valid = true
	n.Val = v
	return nil
}

type monitorPeer struct {
	IP        string   `json:"ip"`
	Flows     int      `json:"flows"`
	TCP       int      `json:"tcp"`
	UDP       int      `json:"udp"`
	Up        *float64 `json:"up"`
	Down      *float64 `json:"down"`
	SumUp     uint64   `json:"sumUp"`
	SumDown   uint64   `json:"sumDown"`
	TotalUp   uint64   `json:"totalUp"`
	TotalDown uint64   `json:"totalDown"`
}

type monitorProto struct {
	Flows     int           `json:"flows"`
	Clients   *int          `json:"clients"`
	TCP       *int          `json:"tcp"`
	UDP       *int          `json:"udp"`
	TotalUp   uint64        `json:"totalUp"`
	TotalDown uint64        `json:"totalDown"`
	Up        *float64      `json:"up"`
	Down      *float64      `json:"down"`
	Peers     []monitorPeer `json:"peers"`
}

type monitorProtos struct {
	HY2    monitorProto `json:"hy2"`
	Trojan monitorProto `json:"trojan"`
}

type monitorVM struct {
	CPU        *float64 `json:"cpu"`
	RAM        uint64   `json:"ram"`
	RAMMax     uint64   `json:"ramMax"`
	Disk       uint64   `json:"disk"`
	DiskMax    uint64   `json:"diskMax"`
	Uptime     uint64   `json:"uptime"`
	SvcMem     *uint64  `json:"svcMem"`
	SvcSeconds *uint64  `json:"svcSeconds"`
	Cores      int      `json:"cores"`
	Hostname   string   `json:"hostname"`
	Provider   string   `json:"provider"`
	Region     string   `json:"region"`
	Machine    string   `json:"machine"`
}

var tzCST = time.FixedZone("UTC+8", 8*3600)

func fmtDigits(x float64) string {
	var s string
	switch {
	case x >= 100:
		s = fmt.Sprintf("%.0f", x)
	case x >= 10:
		s = fmt.Sprintf("%.1f", x)
	default:
		s = fmt.Sprintf("%.2f", x)
	}
	if strings.Contains(s, ".") {
		s = strings.TrimRight(s, "0")
		s = strings.TrimRight(s, ".")
	}
	return s
}

var sizeUnits = []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}

func fmtSize(n float64, isRate bool) string {
	if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 {
		return "—"
	}
	order := 0
	if n >= 1 {
		order = int(math.Floor(math.Log2(n) / 10))
		if order > 5 {
			order = 5
		}
	}
	val := n / math.Pow(1024, float64(order))
	u := sizeUnits[order]
	if isRate {
		u += "/s"
	}
	return fmtDigits(val) + " " + u
}

func fmtSizeSplit(n *float64, isRate bool) (string, string) {
	if n == nil {
		return "—", ""
	}
	parts := strings.SplitN(fmtSize(*n, isRate), " ", 2)
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return parts[0], ""
}

func fmtBytesSplit(n uint64) (string, string) {
	v := float64(n)
	return fmtSizeSplit(&v, false)
}

func fmtDuration(s uint64) string {
	m := s / 60
	h := m / 60
	d := h / 24
	switch {
	case d > 0:
		return fmt.Sprintf("%dd %dh", d, h%24)
	case h > 0:
		return fmt.Sprintf("%dh %dm", h, m%60)
	case m > 0:
		return fmt.Sprintf("%dm %ds", m, s%60)
	default:
		return fmt.Sprintf("%ds", s)
	}
}

func fmtClock(unix int64, kind string) string {
	if unix <= 0 {
		return "—"
	}
	t := time.Unix(unix, 0).In(tzCST)
	switch kind {
	case "date":
		return t.Format("2006-01-02")
	case "datetime":
		return t.Format("2006-01-02 15:04")
	case "fulltime":
		return t.Format("2006-01-02 15:04:05")
	case "long":
		return t.Format("1/2 15:04:05")
	case "full":
		return t.Format("15:04:05")
	case "day":
		return t.Format("1/2 15:04")
	default:
		return t.Format("15:04")
	}
}

type chartPoint struct {
	t    int64
	up   float64
	down float64
}

// buildTrafficSVG renders a crisp, responsive pure-SVG traffic chart with zero JavaScript
func buildTrafficSVG(v *monitorView) template.HTML {
	const (
		W      = 760.0
		H      = 236.0
		left   = 68.0
		right  = W - 12.0
		top    = 14.0
		bottom = H - 28.0
		width  = right - left
		height = bottom - top
	)

	var sb strings.Builder
	sb.WriteString(`<svg class="chart-svg" viewBox="0 0 760 236" role="img" aria-label="Download and upload traffic rates" xmlns="http://www.w3.org/2000/svg">`)
	sb.WriteString(`<defs>`)
	sb.WriteString(`<linearGradient id="gradDown" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" class="stop-down-top"/><stop offset="100%" class="stop-down-bot"/></linearGradient>`)
	sb.WriteString(`<linearGradient id="gradUp" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" class="stop-up-top"/><stop offset="100%" class="stop-up-bot"/></linearGradient>`)
	sb.WriteString(`</defs>`)

	if v == nil || v.Span <= 0 || v.Step <= 0 {
		sb.WriteString(`<text x="380" y="118" text-anchor="middle" class="svg-empty">Collecting samples</text></svg>`)
		return template.HTML(sb.String())
	}

	step := v.Step
	span := v.Span
	end := (v.Time / step) * step
	start := end - span

	var chunks [][]chartPoint
	peak := 0.0
	for _, row := range v.Points {
		if len(row) < 3 || !row[0].Valid || !row[1].Valid || !row[2].Valid {
			continue
		}
		pt := chartPoint{t: int64(row[0].Val), up: row[1].Val, down: row[2].Val}
		if pt.up > peak {
			peak = pt.up
		}
		if pt.down > peak {
			peak = pt.down
		}
		if len(chunks) == 0 {
			chunks = append(chunks, []chartPoint{pt})
		} else {
			last := chunks[len(chunks)-1]
			prev := last[len(last)-1]
			if float64(pt.t-prev.t) > float64(step)*1.5 {
				chunks = append(chunks, []chartPoint{pt})
			} else {
				chunks[len(chunks)-1] = append(last, pt)
			}
		}
	}

	unitOrder := 1 // default KiB/s
	if peak > 0 {
		unitOrder = int(math.Max(0, math.Floor(math.Log2(peak)/10)))
		if unitOrder > 5 {
			unitOrder = 5
		}
	}
	unit := math.Pow(1024, float64(unitOrder))
	raw := peak / unit / 4.0
	if peak == 0 {
		raw = 1024.0 / unit / 4.0
	}
	pow := math.Pow(10, math.Floor(math.Log10(raw)))
	nice := 10.0
	for _, n := range []float64{1, 1.5, 2, 2.5, 4, 5, 8, 10} {
		if n*pow >= raw {
			nice = n
			break
		}
	}
	tick := nice * pow * unit
	maxY := 4.0 * tick

	xOf := func(t int64) float64 {
		return left + width*float64(t-start)/float64(span)
	}
	yOf := func(val float64) float64 {
		if val < 0 {
			val = 0
		}
		if val > maxY {
			val = maxY
		}
		return bottom - height*val/maxY
	}

	// Horizontal grid lines + Y labels
	unitName := sizeUnits[unitOrder] + "/s"
	for j := 0; j <= 4; j++ {
		yy := yOf(float64(j) * tick)
		cls := "svg-grid"
		if j == 0 {
			cls = "svg-axis"
		}
		fmt.Fprintf(&sb, `<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" class="%s"/>`, left, yy, right, yy, cls)
		lbl := "0"
		if j > 0 {
			lbl = fmtDigits(float64(j)*tick/unit) + " " + unitName
		}
		fmt.Fprintf(&sb, `<text x="%.1f" y="%.1f" text-anchor="end" dominant-baseline="middle" class="svg-label">%s</text>`, left-8, yy, lbl)
	}

	// X-axis time labels
	numTicks := 5
	for j := 0; j <= numTicks; j++ {
		at := start + int64(float64(j)*float64(span)/float64(numTicks))
		anchor := "middle"
		if j == 0 {
			anchor = "start"
		} else if j == numTicks {
			anchor = "end"
		}
		kind := "short"
		if span > 86400 {
			kind = "day"
		}
		fmt.Fprintf(&sb, `<text x="%.1f" y="%.1f" text-anchor="%s" class="svg-label">%s</text>`, xOf(at), bottom+17, anchor, fmtClock(at, kind))
	}

	if len(chunks) == 0 {
		sb.WriteString(`<text x="410" y="112" text-anchor="middle" class="svg-empty">Collecting samples</text></svg>`)
		return template.HTML(sb.String())
	}

	// Draw Download (blue) then Upload (violet)
	drawSeries := func(isDown bool, lineCls, areaURL, dotCls string) {
		for _, grp := range chunks {
			if len(grp) == 0 {
				continue
			}
			var linePts, areaPts strings.Builder
			for idx, pt := range grp {
				val := pt.up
				if isDown {
					val = pt.down
				}
				px := xOf(pt.t)
				py := yOf(val)
				if idx > 0 {
					linePts.WriteByte(' ')
				}
				fmt.Fprintf(&linePts, "%.1f,%.1f", px, py)
				if idx == 0 {
					fmt.Fprintf(&areaPts, "M%.1f,%.1f", px, py)
				} else {
					fmt.Fprintf(&areaPts, " L%.1f,%.1f", px, py)
				}
			}
			firstX := xOf(grp[0].t)
			lastX := xOf(grp[len(grp)-1].t)
			fmt.Fprintf(&areaPts, " L%.1f,%.1f L%.1f,%.1f Z", lastX, bottom, firstX, bottom)
			fmt.Fprintf(&sb, `<path d="%s" fill="url(#%s)"/>`, areaPts.String(), areaURL)
			if len(grp) > 1 {
				fmt.Fprintf(&sb, `<polyline points="%s" class="%s"/>`, linePts.String(), lineCls)
			}
			last := grp[len(grp)-1]
			if len(grp) == 1 || last.t == end {
				val := last.up
				if isDown {
					val = last.down
				}
				fmt.Fprintf(&sb, `<circle cx="%.1f" cy="%.1f" r="3" class="%s"/>`, lastX, yOf(val), dotCls)
			}
		}
	}

	drawSeries(true, "svg-line-down", "gradDown", "svg-dot-down")
	drawSeries(false, "svg-line-up", "gradUp", "svg-dot-up")

	// Compact interactive hover payload (single JSON attribute instead of 120+ SVG DOM nodes)
	sb.WriteString(`<line x1="0" y1="14" x2="0" y2="208" class="svg-cursor" hidden/>`)
	sb.WriteString(`<circle cx="0" cy="0" r="3.5" class="svg-focus-down" hidden/>`)
	sb.WriteString(`<circle cx="0" cy="0" r="3.5" class="svg-focus-up" hidden/>`)
	totalPts := 0
	for _, grp := range chunks {
		totalPts += len(grp)
	}
	stride := 1
	if totalPts > 120 {
		stride = (totalPts + 119) / 120
	}
	hoverPts := make([][6]any, 0, min(totalPts, 120))
	idx := 0
	round1 := func(v float64) float64 { return math.Round(v*10) / 10 }
	for _, grp := range chunks {
		for _, pt := range grp {
			if idx%stride == 0 {
				hoverPts = append(hoverPts, [6]any{
					round1(xOf(pt.t)),
					round1(yOf(pt.down)),
					round1(yOf(pt.up)),
					fmtClock(pt.t, "long"),
					fmtSize(pt.down, true),
					fmtSize(pt.up, true),
				})
			}
			idx++
		}
	}
	if len(hoverPts) > 0 {
		if raw, err := json.Marshal(hoverPts); err == nil {
			fmt.Fprintf(&sb, `<g class="svg-pts" data-pts="%s"></g>`, template.HTMLEscapeString(string(raw)))
		}
	}

	sb.WriteString(`</svg>`)
	return template.HTML(sb.String())
}
