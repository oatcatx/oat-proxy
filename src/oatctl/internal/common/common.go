package common

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	ProductName      = "OatProxy"
	UserAgent        = ProductName + "/1"
	DefaultProxyPort = "8443"
	DefaultSNI       = "oatproxy.internal"
)

var Kernels = []string{"concord", "mihomo", "sing-box"}

func EnvOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func NormalizeKernel(k string) (string, bool) {
	k = strings.ToLower(strings.TrimSpace(k))
	if !slices.Contains(Kernels, k) {
		return "", false
	}
	return k, true
}

func InContainer() bool {
	if strings.TrimSpace(os.Getenv("OAT_DOCKER")) != "" {
		return true
	}
	st, err := os.Stat("/run/systemd/system")
	return err != nil || !st.IsDir()
}

func ResolveHome() string {
	if h := strings.TrimSpace(os.Getenv("OAT_HOME")); h != "" {
		return filepath.Clean(h)
	}
	if exe, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			exe = real
		}
		dir := filepath.Dir(exe)
		if filepath.Base(dir) == "bin" {
			return filepath.Dir(dir)
		}
	}
	if InContainer() {
		return "/oat-proxy"
	}
	if wd, err := os.Getwd(); err == nil {
		return wd
	}
	return "/opt/oat-proxy"
}

func ReadEnvFile(path string) map[string]string {
	out := make(map[string]string)
	raw, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return out
}

func SetEnvKV(path, key, val string) error {
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	var lines []string
	if len(raw) > 0 {
		lines = strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	}
	found := false
	prefix := key + "="
	for i, line := range lines {
		if strings.HasPrefix(line, prefix) {
			lines[i] = prefix + val
			found = true
			break
		}
	}
	if !found {
		lines = append(lines, prefix+val)
	}
	return WriteFileAtomic(path, []byte(strings.Join(lines, "\n")+"\n"), 0644)
}

func ProxyPort(home string) string {
	env := ReadEnvFile(filepath.Join(home, "config", "web", "public.env"))
	if p := env["PROXY_PORT"]; p != "" {
		return p
	}
	return EnvOr("OAT_PROXY_PORT", DefaultProxyPort)
}

func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".oat-tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func CopyFileAtomic(src, dst string, mode os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return WriteFileAtomic(dst, data, mode)
}

func GoArch() (string, error) {
	switch runtime.GOARCH {
	case "amd64", "arm64":
		return runtime.GOARCH, nil
	default:
		return "", fmt.Errorf("unsupported CPU architecture: %s", runtime.GOARCH)
	}
}

func RustArch(goArch string) (string, error) {
	switch goArch {
	case "amd64":
		return "x86_64", nil
	case "arm64":
		return "aarch64", nil
	default:
		return "", fmt.Errorf("unsupported CPU architecture: %s", goArch)
	}
}

func DetectPublicIP(ctx context.Context) string {
	tr := &http.Transport{
		DialContext: func(c context.Context, _, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(c, "tcp4", addr)
		},
	}
	defer tr.CloseIdleConnections()

	fetch := func(method, url string, headers map[string]string, timeout time.Duration) string {
		c, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		req, err := http.NewRequestWithContext(c, method, url, nil)
		if err != nil {
			return ""
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		client := &http.Client{Transport: tr, Timeout: timeout}
		resp, err := client.Do(req)
		if err != nil {
			return ""
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return ""
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 128))
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}

	validIP := func(s string) string {
		if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil && ip.To4() != nil {
			return ip.To4().String()
		}
		return ""
	}

	// 1. GCP IMDS
	if ip := validIP(fetch("GET",
		"http://169.254.169.254/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip",
		map[string]string{"Metadata-Flavor": "Google"}, 1500*time.Millisecond)); ip != "" {
		return ip
	}
	// 2. AWS IMDSv2
	if tok := fetch("PUT",
		"http://169.254.169.254/latest/api/token",
		map[string]string{"X-aws-ec2-metadata-token-ttl-seconds": "30"}, 1500*time.Millisecond); tok != "" {
		if ip := validIP(fetch("GET",
			"http://169.254.169.254/latest/meta-data/public-ipv4",
			map[string]string{"X-aws-ec2-metadata-token": tok}, 1500*time.Millisecond)); ip != "" {
			return ip
		}
	}
	// 3. Public IP echo endpoints
	for _, u := range []string{"https://api.ipify.org", "https://ifconfig.me/ip"} {
		if ip := validIP(fetch("GET", u, map[string]string{"User-Agent": UserAgent}, 4*time.Second)); ip != "" {
			return ip
		}
	}
	// 4. Local outbound interface IPv4 (no external process needed)
	if conn, err := net.DialTimeout("udp4", "1.1.1.1:80", time.Second); err == nil {
		defer conn.Close()
		if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok && addr.IP.To4() != nil {
			return addr.IP.To4().String()
		}
	}
	return "127.0.0.1"
}

func ReexecWithSudo(subcmd string, args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	sudoPath, err := exec.LookPath("sudo")
	if err != nil {
		return fmt.Errorf("sudo is required")
	}
	argv := []string{
		"sudo",
		"--preserve-env=OAT_HOME,GITHUB_TOKEN,HTTPS_PROXY,HTTP_PROXY,ALL_PROXY,NO_PROXY",
		exe,
		subcmd,
	}
	argv = append(argv, args...)
	return syscall.Exec(sudoPath, argv, os.Environ())
}
