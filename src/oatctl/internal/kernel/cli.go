package kernel

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"oatproxy.local/oatctl/internal/common"
)

type RPCResp struct {
	OK      bool     `json:"ok"`
	Engine  string   `json:"engine,omitempty"`
	PID     int      `json:"pid,omitempty"`
	Kernels []string `json:"kernels,omitempty"`
	Error   string   `json:"error,omitempty"`
}

func defaultSock(sock string) string {
	if sock != "" {
		return sock
	}
	return common.EnvOr("OAT_KERNEL_SOCK", "/run/oat-kernel/switch.sock")
}

func SendRPC(sockPath, msg string) (RPCResp, []byte, error) {
	sock := defaultSock(sockPath)
	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		return RPCResp{}, nil, fmt.Errorf("connect %s: %w", sock, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(25 * time.Second))
	if _, err := io.WriteString(conn, msg+"\n"); err != nil {
		return RPCResp{}, nil, err
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 4096)).ReadString('\n')
	if err != nil && len(line) == 0 {
		return RPCResp{}, nil, err
	}
	raw := []byte(strings.TrimSpace(line))
	var resp RPCResp
	if err := json.Unmarshal(raw, &resp); err != nil {
		return RPCResp{}, raw, err
	}
	if !resp.OK {
		if resp.Error == "" {
			resp.Error = "RPC request failed"
		}
		return resp, raw, errors.New(resp.Error)
	}
	return resp, raw, nil
}

func ActiveCore(home, sockPath string) string {
	if common.InContainer() {
		if resp, _, err := SendRPC(sockPath, "status"); err == nil && resp.Engine != "" {
			return resp.Engine
		}
		rt := common.EnvOr("OAT_RUNTIME_DIR", "/run/oat-monitor")
		if raw, err := os.ReadFile(filepath.Join(rt, "active.json")); err == nil {
			var rec struct {
				Engine string `json:"engine"`
			}
			if json.Unmarshal(raw, &rec) == nil && rec.Engine != "" {
				return rec.Engine
			}
		}
		return "none"
	}
	for _, svc := range common.Kernels {
		if exec.Command("systemctl", "is-active", "--quiet", svc+".service").Run() == nil {
			return svc
		}
	}
	return "none"
}

func RestartActive(ctx context.Context, home, target, sockPath string) error {
	if common.InContainer() {
		_, _, err := SendRPC(sockPath, "reload")
		return err
	}
	if out, err := exec.Command("systemctl", "restart", target+".service").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl restart %s: %s", target, firstErrLine(out, err))
	}
	if !WaitHealthy(ctx, home, target, common.ProxyPort(home), nil, 7*time.Second) {
		return fmt.Errorf("%s did not become healthy within 7s", target)
	}
	return nil
}

func Switch(ctx context.Context, home, rawTarget, sockPath string) error {
	target, ok := common.NormalizeKernel(rawTarget)
	if !ok {
		return fmt.Errorf("unknown kernel %q (choose concord, mihomo, or sing-box)", rawTarget)
	}
	if common.InContainer() {
		fmt.Printf("Switching active kernel -> %s (via oat-supervisor) ...\n", target)
		if _, _, err := SendRPC(sockPath, target); err != nil {
			return err
		}
		return nil
	}

	prev := ActiveCore(home, sockPath)
	fmt.Printf("Validating config for %s ...\n", target)
	if err := ValidateConfig(home, target); err != nil {
		return err
	}
	fmt.Printf("Switching active kernel -> %s ...\n", target)
	var others []string
	for _, svc := range common.Kernels {
		if svc != target {
			others = append(others, svc+".service")
		}
	}
	if len(others) > 0 {
		args := append([]string{"disable", "--quiet", "--now"}, others...)
		_ = exec.Command("systemctl", args...).Run()
	}
	if out, err := exec.Command("systemctl", "enable", "--quiet", "--now", target+".service").CombinedOutput(); err != nil {
		return fmt.Errorf("enable %s: %s", target, firstErrLine(out, err))
	}

	port := common.ProxyPort(home)
	if !WaitHealthy(ctx, home, target, port, nil, 7*time.Second) {
		fmt.Fprintf(os.Stderr, "ERROR: %s did not become healthy on :%s/:19090 within 7s!\n", target, port)
		if prev != "none" && prev != target {
			fmt.Fprintf(os.Stderr, "Rolling back to %s ...\n", prev)
			_ = exec.Command("systemctl", "disable", "--quiet", "--now", target+".service").Run()
			_ = exec.Command("systemctl", "enable", "--quiet", "--now", prev+".service").Run()
			_ = WaitHealthy(ctx, home, prev, port, nil, 7*time.Second)
		}
		return fmt.Errorf("%s failed health check", target)
	}
	return nil
}

func systemdProp(unit, prop string) string {
	out, err := exec.Command("systemctl", "show", "-p", prop, "--value", unit).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func systemdState(unit string) string {
	out, _ := exec.Command("systemctl", "is-active", unit).Output()
	s := strings.TrimSpace(string(out))
	if s == "" {
		return "inactive"
	}
	return s
}

func systemdEnabled(unit string) string {
	out, _ := exec.Command("systemctl", "is-enabled", unit).Output()
	s := strings.TrimSpace(string(out))
	if s == "" {
		return "disabled"
	}
	return s
}

func ShowStatus(home, sockPath string) {
	cur := ActiveCore(home, sockPath)
	portStr := common.ProxyPort(home)
	portNum, _ := strconv.Atoi(portStr)
	if portNum <= 0 {
		portNum = 8443
	}

	fmt.Printf("Active kernel   : %s\n", cur)
	if common.InContainer() {
		for _, k := range common.Kernels {
			st := "inactive"
			if k == cur {
				st = "active"
			}
			fmt.Printf("  %-16s : %s · %s\n", k, st, KernelVersion(home, k))
		}
		rt := common.EnvOr("OAT_RUNTIME_DIR", "/run/oat-monitor")
		if raw, err := os.ReadFile(filepath.Join(rt, "active.json")); err == nil {
			var rec struct {
				PID int `json:"pid"`
			}
			if json.Unmarshal(raw, &rec) == nil && rec.PID > 0 {
				if rss := ProcRSSBytes(rec.PID); rss > 0 {
					fmt.Printf("  Memory / PID     : %.1f MiB · pid=%d\n", float64(rss)/1048576.0, rec.PID)
				}
			}
		}
		fmt.Println("  Runtime          : container (oatctl supervisor)")
	} else {
		for _, k := range common.Kernels {
			u := k + ".service"
			fmt.Printf("  %-16s : %s (boot: %s) · %s\n", u, systemdState(u), systemdEnabled(u), KernelVersion(home, k))
		}
		if cur != "none" {
			memStr := "n/a"
			if mem, err := strconv.ParseInt(systemdProp(cur+".service", "MemoryCurrent"), 10, 64); err == nil && mem > 0 && mem < (1<<60) {
				memStr = fmt.Sprintf("%.1f MiB", float64(mem)/1048576.0)
			}
			since := systemdProp(cur+".service", "ActiveEnterTimestamp")
			if since == "" {
				since = "n/a"
			}
			fmt.Printf("  Memory / Since   : %s · %s\n", memStr, since)
		}
		fmt.Printf("  Monitor / Web    : oat-monitor=%s · oat-web.socket=%s · oat-kernel.socket=%s\n",
			systemdState("oat-monitor.service"),
			systemdState("oat-web.socket"),
			systemdState("oat-kernel.socket"))
	}

	fmt.Printf("  Ports            : %d/tcp=%d %d/udp=%d 19090/tcp=%d\n",
		portNum, PortListenCount("tcp", portNum),
		portNum, PortListenCount("udp", portNum),
		PortListenCount("tcp", 19090))
	fmt.Printf("  %-16s : %s\n", common.ProductName+" Home", home)
	fmt.Printf("  Configs          : %s | %s\n",
		filepath.Join(home, "config", "proxy", "config.yaml"),
		filepath.Join(home, "config", "proxy", "sing-box.json"))
}

// RunSystemdRPC serves one socket-activated RPC request on stdin/stdout (oat-kernel@.service)
func RunSystemdRPC(home string) int {
	writeResp := func(r RPCResp) int {
		b, _ := json.Marshal(r)
		_, _ = os.Stdout.Write(append(b, '\n'))
		return 0
	}

	line, err := bufio.NewReader(io.LimitReader(os.Stdin, 256)).ReadString('\n')
	if err != nil && len(line) == 0 {
		return writeResp(RPCResp{OK: false, Error: "empty request"})
	}
	req := strings.TrimSpace(line)
	if req == "status" {
		return writeResp(RPCResp{OK: true, Engine: ActiveCore(home, ""), Kernels: common.Kernels})
	}
	target, ok := common.NormalizeKernel(req)
	if !ok {
		return writeResp(RPCResp{OK: false, Error: "invalid kernel"})
	}

	lockPath := "/run/oat-kernel/switch.lock"
	_ = os.MkdirAll(filepath.Dir(lockPath), 0755)
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return writeResp(RPCResp{OK: false, Error: "lock error"})
	}
	defer lockFile.Close()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return writeResp(RPCResp{OK: false, Error: "switch already in progress"})
	}
	defer syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)

	// Redirect stdout during Switch so only our JSON response goes over the socket
	savedOut := os.Stdout
	os.Stdout = os.Stderr
	err = Switch(context.Background(), home, target, "")
	os.Stdout = savedOut
	if err != nil {
		return writeResp(RPCResp{OK: false, Error: err.Error()})
	}
	return writeResp(RPCResp{OK: true, Engine: target})
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: oatkernel <command> [args]

Commands:
  status (default)                        Show active kernel, versions, memory, ports, and monitor/web status
  switch <concord|mihomo|sing-box>        Switch active proxy kernel and enable at boot
  update [concord|mihomo|sing-box|all]    Fetch latest kernel release(s) from GitHub with SHA-256 verification
      [--version <tag>] [--no-restart] [--gnu|--musl]
  reload                                  Validate config and restart the active proxy kernel
  test [concord|mihomo|sing-box|all]      Validate proxy config(s) without interrupting service
  active                                  Print active kernel name only (concord|mihomo|sing-box|none)
`)
}

func RunCLI(args []string) int {
	home := common.ResolveHome()
	cmd := "status"
	if len(args) > 0 {
		cmd = args[0]
	}

	if cmd == "--rpc" {
		return RunSystemdRPC(home)
	}
	if cmd == "-h" || cmd == "--help" || cmd == "help" {
		printUsage(os.Stdout)
		return 0
	}

	// Auto-escalate privileged operations on systemd Linux hosts
	if !common.InContainer() && os.Geteuid() != 0 {
		switch cmd {
		case "switch", "update", "reload", "test":
			if err := common.ReexecWithSudo("kernel", args); err != nil {
				fmt.Fprintf(os.Stderr, "oatkernel: %v\n", err)
				return 1
			}
		}
	}

	ctx := context.Background()
	switch cmd {
	case "status":
		ShowStatus(home, "")
		return 0
	case "active":
		fmt.Println(ActiveCore(home, ""))
		return 0
	case "switch":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "Usage: oatkernel switch <concord|mihomo|sing-box>")
			return 2
		}
		if err := Switch(ctx, home, args[1], ""); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			return 1
		}
		ShowStatus(home, "")
		return 0
	case "reload":
		cur := ActiveCore(home, "")
		if cur == "none" {
			fmt.Fprintln(os.Stderr, "No active proxy kernel.")
			return 1
		}
		if !common.InContainer() {
			if err := ValidateConfig(home, cur); err != nil {
				fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
				return 1
			}
		}
		if err := RestartActive(ctx, home, cur, ""); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			return 1
		}
		ShowStatus(home, "")
		return 0
	case "test":
		which := "all"
		if len(args) >= 2 && args[1] != "all" {
			norm, ok := common.NormalizeKernel(args[1])
			if !ok {
				fmt.Fprintln(os.Stderr, "Usage: oatkernel test [concord|mihomo|sing-box|all]")
				return 2
			}
			which = norm
		}
		if err := ValidateConfig(home, which); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			return 1
		}
		fmt.Printf("OK: validated config (%s).\n", which)
		return 0
	case "update":
		opts := UpdateOpts{Home: home, Target: "all", LibcMode: "auto"}
		for i := 1; i < len(args); i++ {
			switch args[i] {
			case "--version", "-v":
				if i+1 >= len(args) {
					fmt.Fprintln(os.Stderr, "Missing value for --version")
					return 2
				}
				i++
				opts.Tag = args[i]
			case "--no-restart":
				opts.NoRestart = true
			case "--gnu":
				opts.LibcMode = "gnu"
			case "--musl":
				opts.LibcMode = "musl"
			case "-h", "--help":
				printUsage(os.Stdout)
				return 0
			default:
				if strings.HasPrefix(args[i], "-") {
					fmt.Fprintf(os.Stderr, "Unknown option: %s\n", args[i])
					return 2
				}
				opts.Target = args[i]
			}
		}
		if err := Update(ctx, opts); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			return 1
		}
		return 0
	default:
		printUsage(os.Stderr)
		return 2
	}
}
