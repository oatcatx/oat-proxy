package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"oatproxy.local/oatctl/internal/common"
)

var validConnIDRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,128}$`)

type proxyClient struct {
	baseURL string
	secret  string
	http    *http.Client
}

type clashConnectionsResp struct {
	UploadTotal   uint64 `json:"uploadTotal"`
	DownloadTotal uint64 `json:"downloadTotal"`
	Connections   []struct {
		ID       string `json:"id"`
		Upload   uint64 `json:"upload"`
		Download uint64 `json:"download"`
		Start    string `json:"start"`
		Metadata struct {
			Network         string `json:"network"`
			Type            string `json:"type"`
			SourceIP        string `json:"sourceIP"`
			SourcePort      string `json:"sourcePort"`
			DestinationIP   string `json:"destinationIP"`
			DestinationPort string `json:"destinationPort"`
			Host            string `json:"host"`
			InboundName     string `json:"inboundName"`
		} `json:"metadata"`
	} `json:"connections"`
}

type connItem struct {
	ID         string `json:"id"`
	Inbound    string `json:"inbound"`
	Type       string `json:"type"`
	Network    string `json:"network"`
	SourceIP   string `json:"sourceIP"`
	SourcePort string `json:"sourcePort"`
	Target     string `json:"target"`
	Upload     uint64 `json:"upload"`
	Download   uint64 `json:"download"`
	Start      string `json:"start,omitempty"`
	Age        string `json:"age,omitempty"`
}

type flowGroup struct {
	Key        string     `json:"key"`
	Inbound    string     `json:"inbound"`
	Type       string     `json:"type"`
	Network    string     `json:"network"`
	SourceIP   string     `json:"sourceIP"`
	SourcePort string     `json:"sourcePort,omitempty"`
	Target     string     `json:"target"`
	Count      int        `json:"count"`
	Upload     uint64     `json:"upload"`
	Download   uint64     `json:"download"`
	OldestAge  string     `json:"oldestAge,omitempty"`
	SingleID   string     `json:"singleId,omitempty"`
	CloseHref  string     `json:"-"`
	Flows      []connItem `json:"flows"`
}

type clientSummary struct {
	IP       string `json:"ip"`
	Flows    int    `json:"flows"`
	HY2      int    `json:"hy2"`
	Trojan   int    `json:"trojan"`
	TCP      int    `json:"tcp"`
	UDP      int    `json:"udp"`
	Upload   uint64 `json:"upload"`
	Download uint64 `json:"download"`
}

type connectionsView struct {
	OK          bool            `json:"ok"`
	Engine      string          `json:"engine"`
	Supported   bool            `json:"supported"`
	Message     string          `json:"message,omitempty"`
	TotalFlows  int             `json:"totalFlows"`
	Clients     []clientSummary `json:"clients"`
	Groups      []flowGroup     `json:"groups"`
	Connections []connItem      `json:"connections"`
}

func newProxyClient(baseURL, secret string) *proxyClient {
	if baseURL == "" {
		port := common.EnvOr("PROXY_STATS_PORT", "19090")
		baseURL = "http://127.0.0.1:" + port
	}
	return &proxyClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		secret:  strings.TrimSpace(secret),
		http: &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				Proxy:             nil,
				DisableKeepAlives: true,
			},
		},
	}
}

func (d *dashboard) activeEngine() string {
	raw, err := os.ReadFile(filepath.Join(d.root, "15m.json"))
	if err != nil {
		return ""
	}
	var s struct {
		Engine string `json:"engine"`
	}
	if json.Unmarshal(raw, &s) == nil {
		return s.Engine
	}
	return ""
}

func (p *proxyClient) doClash(method, path string) (*http.Response, error) {
	if p == nil || p.secret == "" {
		return nil, errors.New("proxy control credential unavailable")
	}
	req, err := http.NewRequest(method, p.baseURL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.secret)
	return p.http.Do(req)
}

func parseStartAge(rawStart string, now time.Time) (time.Time, string) {
	rawStart = strings.TrimSpace(rawStart)
	if rawStart == "" {
		return time.Time{}, "—"
	}
	ts, err := time.Parse(time.RFC3339Nano, rawStart)
	if err != nil {
		ts, err = time.Parse(time.RFC3339, rawStart)
		if err != nil {
			return time.Time{}, "—"
		}
	}
	sec := int64(now.Sub(ts).Seconds())
	if sec < 0 {
		sec = 0
	}
	return ts, fmtDuration(uint64(sec))
}

func normalizeConnFields(inboundName, typ, netw, host, dstIP, dstPort, srcIP string) (inbound, network, target, ip string) {
	inbound = strings.TrimSpace(inboundName)
	if inbound == "" {
		t := strings.ToLower(typ)
		switch {
		case strings.Contains(t, "hysteria") || t == "hy2":
			inbound = "hy2"
		case strings.Contains(t, "trojan"):
			inbound = "trojan"
		default:
			inbound = strings.TrimSpace(typ)
		}
	}
	network = strings.ToUpper(strings.TrimSpace(netw))
	h := strings.TrimSpace(host)
	if h == "" {
		h = strings.TrimSpace(dstIP)
	}
	target = h
	if p := strings.TrimSpace(dstPort); p != "" {
		target = h + ":" + p
	}
	ip = strings.TrimSpace(srcIP)
	if ip == "" {
		ip = "unknown"
	}
	return inbound, network, target, ip
}

func (p *proxyClient) fetchClashRaw() (*clashConnectionsResp, error) {
	resp, err := p.doClash("GET", "/connections")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("proxy API returned HTTP %d", resp.StatusCode)
	}
	var raw clashConnectionsResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&raw); err != nil {
		return nil, err
	}
	return &raw, nil
}

func (p *proxyClient) listClash(engine string) (connectionsView, error) {
	raw, err := p.fetchClashRaw()
	if err != nil {
		return connectionsView{}, err
	}
	now := time.Now()
	items := make([]connItem, 0, len(raw.Connections))
	byIP := make(map[string]*clientSummary)

	type groupAccum struct {
		g      flowGroup
		oldest time.Time
	}
	byGroup := make(map[string]*groupAccum)

	for _, c := range raw.Connections {
		inbound, network, target, ip := normalizeConnFields(
			c.Metadata.InboundName,
			c.Metadata.Type,
			c.Metadata.Network,
			c.Metadata.Host,
			c.Metadata.DestinationIP,
			c.Metadata.DestinationPort,
			c.Metadata.SourceIP,
		)
		startTime, ageStr := parseStartAge(c.Start, now)
		item := connItem{
			ID:         c.ID,
			Inbound:    inbound,
			Type:       c.Metadata.Type,
			Network:    network,
			SourceIP:   c.Metadata.SourceIP,
			SourcePort: c.Metadata.SourcePort,
			Target:     target,
			Upload:     c.Upload,
			Download:   c.Download,
			Start:      c.Start,
			Age:        ageStr,
		}
		items = append(items, item)

		cs, ok := byIP[ip]
		if !ok {
			cs = &clientSummary{IP: ip}
			byIP[ip] = cs
		}
		cs.Flows++
		if strings.EqualFold(inbound, "hy2") || strings.Contains(strings.ToLower(c.Metadata.Type), "hysteria") {
			cs.HY2++
		} else if strings.EqualFold(inbound, "trojan") || strings.Contains(strings.ToLower(c.Metadata.Type), "trojan") {
			cs.Trojan++
		}
		if strings.EqualFold(c.Metadata.Network, "tcp") {
			cs.TCP++
		} else if strings.EqualFold(c.Metadata.Network, "udp") {
			cs.UDP++
		}
		cs.Upload += c.Upload
		cs.Download += c.Download

		gKey := inbound + "|" + network + "|" + ip + "|" + target
		ga, ok := byGroup[gKey]
		if !ok {
			ga = &groupAccum{
				g: flowGroup{
					Key:      gKey,
					Inbound:  inbound,
					Type:     c.Metadata.Type,
					Network:  network,
					SourceIP: ip,
					Target:   target,
				},
			}
			byGroup[gKey] = ga
		}
		ga.g.Count++
		ga.g.Upload += c.Upload
		ga.g.Download += c.Download
		ga.g.Flows = append(ga.g.Flows, item)
		if !startTime.IsZero() && (ga.oldest.IsZero() || startTime.Before(ga.oldest)) {
			ga.oldest = startTime
		}
	}

	clients := make([]clientSummary, 0, len(byIP))
	for _, cs := range byIP {
		clients = append(clients, *cs)
	}
	sort.Slice(clients, func(i, j int) bool {
		if clients[i].Flows != clients[j].Flows {
			return clients[i].Flows > clients[j].Flows
		}
		return clients[i].IP < clients[j].IP
	})

	groups := make([]flowGroup, 0, len(byGroup))
	for _, ga := range byGroup {
		sort.Slice(ga.g.Flows, func(i, j int) bool {
			ti := ga.g.Flows[i].Upload + ga.g.Flows[i].Download
			tj := ga.g.Flows[j].Upload + ga.g.Flows[j].Download
			if ti != tj {
				return ti > tj
			}
			return ga.g.Flows[i].ID < ga.g.Flows[j].ID
		})
		if !ga.oldest.IsZero() {
			sec := int64(now.Sub(ga.oldest).Seconds())
			if sec < 0 {
				sec = 0
			}
			ga.g.OldestAge = fmtDuration(uint64(sec))
		} else {
			ga.g.OldestAge = "—"
		}
		if ga.g.Count == 1 {
			ga.g.SingleID = ga.g.Flows[0].ID
			ga.g.SourcePort = ga.g.Flows[0].SourcePort
			ga.g.CloseHref = "/connections?confirm_id=" + url.QueryEscape(ga.g.SingleID)
		} else {
			q := url.Values{
				"confirm_group": {"1"},
				"inbound":       {ga.g.Inbound},
				"net":           {ga.g.Network},
				"ip":            {ga.g.SourceIP},
				"target":        {ga.g.Target},
			}
			ga.g.CloseHref = "/connections?" + q.Encode()
		}
		groups = append(groups, ga.g)
	}
	sort.Slice(groups, func(i, j int) bool {
		ti := groups[i].Upload + groups[i].Download
		tj := groups[j].Upload + groups[j].Download
		if ti != tj {
			return ti > tj
		}
		if groups[i].Count != groups[j].Count {
			return groups[i].Count > groups[j].Count
		}
		return groups[i].Target < groups[j].Target
	})
	if len(groups) > 150 {
		groups = groups[:150]
	}

	totalFlows := len(items)
	sort.Slice(items, func(i, j int) bool {
		return items[i].Upload+items[i].Download > items[j].Upload+items[j].Download
	})
	if len(items) > 200 {
		items = items[:200]
	}
	return connectionsView{
		OK:          true,
		Engine:      engine,
		Supported:   true,
		TotalFlows:  totalFlows,
		Clients:     clients,
		Groups:      groups,
		Connections: items,
	}, nil
}

func (p *proxyClient) closeClashID(id string) error {
	if !validConnIDRe.MatchString(id) {
		return errors.New("invalid connection id")
	}
	resp, err := p.doClash("DELETE", "/connections/"+url.PathEscape(id))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != 200 && resp.StatusCode != 204 {
		return fmt.Errorf("close connection returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (p *proxyClient) closeClashAll() (int, error) {
	raw, err := p.fetchClashRaw()
	total := 0
	if err == nil && raw != nil {
		total = len(raw.Connections)
	}
	resp, err := p.doClash("DELETE", "/connections")
	if err == nil {
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if resp.StatusCode == 200 || resp.StatusCode == 204 {
			return total, nil
		}
	}
	// Fallback: close each connection ID individually if bulk DELETE is unsupported
	if raw == nil || len(raw.Connections) == 0 {
		return 0, nil
	}
	closed := 0
	for _, c := range raw.Connections {
		if p.closeClashID(c.ID) == nil {
			closed++
		}
	}
	return closed, nil
}

func (p *proxyClient) closeClashByIP(ip string) (int, error) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return 0, errors.New("missing client ip")
	}
	raw, err := p.fetchClashRaw()
	if err != nil {
		return 0, err
	}
	closed := 0
	for _, c := range raw.Connections {
		src := strings.TrimSpace(c.Metadata.SourceIP)
		if src == "" {
			src = "unknown"
		}
		if src == ip {
			if p.closeClashID(c.ID) == nil {
				closed++
			}
		}
	}
	return closed, nil
}

func (p *proxyClient) closeClashGroup(inbound, network, ip, target string) (int, error) {
	inbound = strings.TrimSpace(inbound)
	network = strings.TrimSpace(network)
	ip = strings.TrimSpace(ip)
	target = strings.TrimSpace(target)
	if target == "" || ip == "" {
		return 0, errors.New("missing flow group criteria")
	}
	raw, err := p.fetchClashRaw()
	if err != nil {
		return 0, err
	}
	closed := 0
	for _, c := range raw.Connections {
		cInb, cNet, cTgt, cIP := normalizeConnFields(
			c.Metadata.InboundName,
			c.Metadata.Type,
			c.Metadata.Network,
			c.Metadata.Host,
			c.Metadata.DestinationIP,
			c.Metadata.DestinationPort,
			c.Metadata.SourceIP,
		)
		if (inbound == "" || strings.EqualFold(cInb, inbound)) &&
			(network == "" || strings.EqualFold(cNet, network)) &&
			cIP == ip && cTgt == target {
			if p.closeClashID(c.ID) == nil {
				closed++
			}
		}
	}
	return closed, nil
}

func (p *proxyClient) closeSingBoxAll() error {
	if p == nil || p.secret == "" {
		return errors.New("proxy control credential unavailable")
	}
	req, err := http.NewRequest("POST", p.baseURL+"/daemon.StartedService/CloseAllConnections", bytes.NewReader([]byte{0, 0, 0, 0, 0}))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/grpc-web+proto")
	req.Header.Set("X-Grpc-Web", "1")
	req.Header.Set("Authorization", "Bearer "+p.secret)
	resp, err := p.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != 200 {
		return fmt.Errorf("sing-box CloseAllConnections returned HTTP %d", resp.StatusCode)
	}
	return nil
}
