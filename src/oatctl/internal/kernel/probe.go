package kernel

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"oatproxy.local/oatctl/internal/common"
)

const apiBase = "http://127.0.0.1:19090"

func ReadSecret(home string) string {
	b, err := os.ReadFile(filepath.Join(home, "config", "proxy", "stats.secret"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func ValidateConfig(home, target string) error {
	cfgDir := filepath.Join(home, "config", "proxy")
	checkMihomo := func(allowMissing bool) error {
		mihomo := filepath.Join(home, "bin", "mihomo")
		if _, err := os.Stat(mihomo); err != nil {
			if allowMissing {
				return nil
			}
			return fmt.Errorf("mihomo binary missing at %s", mihomo)
		}
		cmd := exec.Command(mihomo, "-t", "-d", cfgDir, "-f", filepath.Join(cfgDir, "config.yaml"))
		cmd.Env = append(os.Environ(), "SAFE_PATHS="+cfgDir)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("config.yaml validation failed: %s", firstErrLine(out, err))
		}
		return nil
	}
	checkSingBox := func() error {
		sb := filepath.Join(home, "bin", "sing-box")
		if _, err := os.Stat(sb); err != nil {
			return fmt.Errorf("sing-box binary missing at %s", sb)
		}
		cmd := exec.Command(sb, "check", "-c", filepath.Join(cfgDir, "sing-box.json"))
		cmd.Dir = cfgDir
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("sing-box.json validation failed: %s", firstErrLine(out, err))
		}
		return nil
	}

	switch target {
	case "concord":
		return checkMihomo(true)
	case "mihomo":
		return checkMihomo(false)
	case "sing-box":
		return checkSingBox()
	case "all", "":
		if err := checkMihomo(false); err != nil {
			return err
		}
		return checkSingBox()
	default:
		return fmt.Errorf("unknown kernel: %s", target)
	}
}

func firstErrLine(out []byte, err error) string {
	s := strings.TrimSpace(string(out))
	if s == "" {
		return err.Error()
	}
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			return l
		}
	}
	return err.Error()
}

func ProbeAPI(baseURL, target, secret string, client *http.Client) bool {
	if client == nil {
		client = &http.Client{Timeout: 900 * time.Millisecond}
	}
	switch target {
	case "concord", "mihomo":
		req, err := http.NewRequest("GET", baseURL+"/version", nil)
		if err != nil {
			return false
		}
		if secret != "" {
			req.Header.Set("Authorization", "Bearer "+secret)
		}
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	case "sing-box":
		req, err := http.NewRequest("POST", baseURL+"/daemon.StartedService/SubscribeStatus", bytes.NewReader([]byte{0, 0, 0, 0, 0}))
		if err != nil {
			return false
		}
		req.Header.Set("Content-Type", "application/grpc-web+proto")
		req.Header.Set("X-Grpc-Web", "1")
		if secret != "" {
			req.Header.Set("Authorization", "Bearer "+secret)
		}
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return false
		}
		var b [1]byte
		n, _ := io.ReadFull(resp.Body, b[:])
		return n == 1 && b[0] == 0x00
	default:
		return false
	}
}

func ProbeHealth(home, target, proxyPort string) bool {
	if proxyPort == "" {
		proxyPort = common.DefaultProxyPort
	}
	tcpConn, err := net.DialTimeout("tcp", "127.0.0.1:"+proxyPort, 200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = tcpConn.Close()
	return ProbeAPI(apiBase, target, ReadSecret(home), nil)
}

func WaitHealthy(ctx context.Context, home, target, proxyPort string, done <-chan struct{}, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return false
		case <-done:
			return false
		default:
		}
		if ProbeHealth(home, target, proxyPort) {
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

func KernelVersion(home, name string) string {
	var bin string
	var args []string
	switch name {
	case "concord":
		bin = filepath.Join(home, "bin", "concord", "concord")
		args = []string{"--version"}
	case "mihomo":
		bin = filepath.Join(home, "bin", "mihomo")
		args = []string{"-v"}
	case "sing-box":
		bin = filepath.Join(home, "bin", "sing-box")
		args = []string{"version"}
	default:
		return "unknown"
	}
	if st, err := os.Stat(bin); err != nil || st.IsDir() {
		return "not installed"
	}
	out, err := exec.Command(bin, args...).Output()
	if err != nil {
		return "error"
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	if line == "" {
		return "unknown"
	}
	return line
}

// PortListenCount counts sockets bound to the given port on Linux by reading /proc/net/{tcp,udp}*
func PortListenCount(proto string, port int) int {
	var files []string
	wantState := ""
	switch proto {
	case "tcp":
		files = []string{"/proc/net/tcp", "/proc/net/tcp6"}
		wantState = "0A" // TCP_LISTEN
	case "udp":
		files = []string{"/proc/net/udp", "/proc/net/udp6"}
	default:
		return 0
	}
	wantHex := fmt.Sprintf("%04X", port)
	count := 0
	for _, f := range files {
		raw, err := os.Open(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(raw)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) < 4 {
				continue
			}
			if wantState != "" && fields[3] != wantState {
				continue
			}
			_, hexPort, ok := strings.Cut(fields[1], ":")
			if ok && strings.EqualFold(hexPort, wantHex) {
				count++
			}
		}
		_ = raw.Close()
	}
	return count
}

func ProcRSSBytes(pid int) int64 {
	if pid <= 0 {
		return 0
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
					return kb * 1024
				}
			}
		}
	}
	return 0
}
