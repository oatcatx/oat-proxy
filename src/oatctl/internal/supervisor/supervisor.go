package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"oatproxy.local/oatctl/internal/common"
	"oatproxy.local/oatctl/internal/kernel"
	"oatproxy.local/oatctl/internal/setup"
)

type activeRecord struct {
	Engine    string `json:"engine"`
	PID       int    `json:"pid"`
	StartedAt int64  `json:"startedAt"`
}

type Supervisor struct {
	home       string
	runtimeDir string
	sockPath   string
	proxyPort  string
	webPort    string
	enableWeb  bool
	extraEnv   []string

	mu           sync.Mutex
	curKernel    string
	kernelCmd    *exec.Cmd
	kernelDone   chan struct{}
	switching    bool
	shuttingDown bool
	stopMonitors context.CancelFunc
	wg           sync.WaitGroup
}

func (s *Supervisor) writeActive(engine string, pid int) {
	rec := activeRecord{Engine: engine, PID: pid, StartedAt: time.Now().Unix()}
	b, _ := json.Marshal(rec)
	_ = common.WriteFileAtomic(filepath.Join(s.runtimeDir, "active.json"), b, 0644)
}

func (s *Supervisor) persistKernel(engine string) {
	_ = common.WriteFileAtomic(filepath.Join(s.home, "state", "active-kernel"), []byte(engine+"\n"), 0644)
}

func (s *Supervisor) stopKernelLocked() {
	if s.kernelCmd == nil || s.kernelCmd.Process == nil {
		return
	}
	proc := s.kernelCmd.Process
	done := s.kernelDone
	_ = proc.Signal(syscall.SIGTERM)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = proc.Kill()
		<-done
	}
	s.kernelCmd = nil
	s.kernelDone = nil
}

func (s *Supervisor) startKernelLocked(k string) (<-chan struct{}, error) {
	cfgDir := filepath.Join(s.home, "config", "proxy")
	workDir := filepath.Join(s.home, "state", k)
	if err := os.MkdirAll(workDir, 0700); err != nil {
		return nil, err
	}
	for _, f := range []string{"server.crt", "server.key"} {
		if err := common.CopyFileAtomic(filepath.Join(cfgDir, f), filepath.Join(workDir, f), 0600); err != nil {
			return nil, fmt.Errorf("sync %s: %w", f, err)
		}
	}

	var cmd *exec.Cmd
	switch k {
	case "concord":
		cmd = exec.Command(filepath.Join(s.home, "bin", "concord", "concord"),
			"run", "-d", workDir, "-c", filepath.Join(cfgDir, "config.yaml"))
		cmd.Env = append(os.Environ(), "TOKIO_WORKER_THREADS=2")
	case "mihomo":
		cmd = exec.Command(filepath.Join(s.home, "bin", "mihomo"),
			"-d", workDir, "-f", filepath.Join(cfgDir, "config.yaml"))
		cmd.Env = append(os.Environ(), "GOMEMLIMIT=108MiB", "GOMAXPROCS=2", "SAFE_PATHS="+cfgDir)
	case "sing-box":
		cmd = exec.Command(filepath.Join(s.home, "bin", "sing-box"),
			"run", "-c", filepath.Join(cfgDir, "sing-box.json"))
		cmd.Env = append(os.Environ(), "GOMEMLIMIT=108MiB", "GOMAXPROCS=2")
	default:
		return nil, fmt.Errorf("unknown kernel: %s", k)
	}
	cmd.Dir = workDir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	s.kernelCmd = cmd
	s.kernelDone = done
	s.curKernel = k
	s.writeActive(k, cmd.Process.Pid)
	log.Printf("[supervisor] started %s (pid=%d)", k, cmd.Process.Pid)

	go func(c *exec.Cmd, d chan struct{}, name string) {
		err := c.Wait()
		close(d)
		s.mu.Lock()
		isCurrent := s.kernelCmd == c
		shutting := s.shuttingDown
		switching := s.switching
		if isCurrent {
			s.kernelCmd = nil
			s.kernelDone = nil
		}
		s.mu.Unlock()
		if isCurrent && !shutting && !switching {
			log.Printf("[supervisor] %s exited unexpectedly (%v); restarting in 2s", name, err)
			time.Sleep(2 * time.Second)
			s.mu.Lock()
			if !s.shuttingDown && !s.switching && s.kernelCmd == nil {
				if _, e := s.startKernelLocked(name); e != nil {
					log.Printf("[supervisor] restart %s failed: %v", name, e)
				}
			}
			s.mu.Unlock()
		}
	}(cmd, done, k)

	return done, nil
}

func (s *Supervisor) switchKernel(target string) error {
	s.mu.Lock()
	if s.switching {
		s.mu.Unlock()
		return errors.New("switch already in progress")
	}
	s.switching = true
	prev := s.curKernel
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.switching = false
		s.mu.Unlock()
	}()

	if err := kernel.ValidateConfig(s.home, target); err != nil {
		return err
	}

	s.mu.Lock()
	s.stopKernelLocked()
	done, err := s.startKernelLocked(target)
	s.mu.Unlock()
	if err != nil {
		s.rollback(prev, target)
		return err
	}

	if !kernel.WaitHealthy(context.Background(), s.home, target, s.proxyPort, done, 7*time.Second) {
		log.Printf("[supervisor] %s failed health check; rolling back to %s", target, prev)
		s.rollback(prev, target)
		return fmt.Errorf("%s did not become healthy within 7s", target)
	}
	s.persistKernel(target)
	return nil
}

func (s *Supervisor) rollback(prev, failed string) {
	if prev == "" || prev == failed {
		return
	}
	s.mu.Lock()
	s.stopKernelLocked()
	done, err := s.startKernelLocked(prev)
	s.mu.Unlock()
	if err == nil {
		_ = kernel.WaitHealthy(context.Background(), s.home, prev, s.proxyPort, done, 7*time.Second)
	}
}

func (s *Supervisor) handleRPC(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(25 * time.Second))
	line, err := bufio.NewReader(io.LimitReader(conn, 256)).ReadString('\n')
	if err != nil && len(line) == 0 {
		return
	}
	req := strings.TrimSpace(line)

	write := func(r kernel.RPCResp) {
		b, _ := json.Marshal(r)
		_, _ = conn.Write(append(b, '\n'))
	}

	switch req {
	case "status":
		s.mu.Lock()
		eng := s.curKernel
		pid := 0
		if s.kernelCmd != nil && s.kernelCmd.Process != nil {
			pid = s.kernelCmd.Process.Pid
		}
		s.mu.Unlock()
		write(kernel.RPCResp{OK: true, Engine: eng, PID: pid, Kernels: common.Kernels})
	case "reload":
		s.mu.Lock()
		cur := s.curKernel
		s.mu.Unlock()
		if cur == "" {
			write(kernel.RPCResp{OK: false, Error: "no active kernel"})
			return
		}
		if err := s.switchKernel(cur); err != nil {
			write(kernel.RPCResp{OK: false, Error: err.Error()})
			return
		}
		write(kernel.RPCResp{OK: true, Engine: cur})
	default:
		target, ok := common.NormalizeKernel(req)
		if !ok {
			write(kernel.RPCResp{OK: false, Error: "invalid kernel"})
			return
		}
		if err := s.switchKernel(target); err != nil {
			write(kernel.RPCResp{OK: false, Error: err.Error()})
			return
		}
		write(kernel.RPCResp{OK: true, Engine: target})
	}
}

func (s *Supervisor) superviseLoop(ctx context.Context, name string, buildCmd func() *exec.Cmd) {
	defer s.wg.Done()
	for {
		if ctx.Err() != nil {
			return
		}
		cmd := buildCmd()
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			log.Printf("[supervisor] start %s failed: %v", name, err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
				continue
			}
		}
		log.Printf("[supervisor] started %s (pid=%d)", name, cmd.Process.Pid)

		waitDone := make(chan error, 1)
		go func() { waitDone <- cmd.Wait() }()

		select {
		case <-ctx.Done():
			_ = cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-waitDone:
			case <-time.After(4 * time.Second):
				_ = cmd.Process.Kill()
				<-waitDone
			}
			return
		case err := <-waitDone:
			if ctx.Err() != nil {
				return
			}
			log.Printf("[supervisor] %s exited (%v); restarting in 2s", name, err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
	}
}

func (s *Supervisor) bootstrap(ctx context.Context) error {
	for _, d := range []string{
		s.runtimeDir,
		filepath.Dir(s.sockPath),
		filepath.Join(s.home, "state", "concord"),
		filepath.Join(s.home, "state", "mihomo"),
		filepath.Join(s.home, "state", "sing-box"),
		filepath.Join(s.home, "state", "monitor", "journal"),
		filepath.Join(s.home, "state", "web"),
	} {
		if err := os.MkdirAll(d, 0755); err != nil {
			return err
		}
	}

	// Idempotent pure-Go config initialization (no openssl/sed/shell needed)
	if err := setup.Init(ctx, setup.InitOpts{
		Home:        s.home,
		PublicIP:    os.Getenv("OAT_PUBLIC_IP"),
		ProxyPort:   common.EnvOr("OAT_PROXY_PORT", common.DefaultProxyPort),
		WebPort:     common.EnvOr("OAT_WEB_PORT", "443"),
		WebTLSMode:  common.EnvOr("OAT_WEB_TLS_MODE", "auto"),
		SNI:         os.Getenv("OAT_SNI"),
		HY2Pass:     os.Getenv("OAT_HY2_PASSWORD"),
		TrojanPass:  os.Getenv("OAT_TROJAN_PASSWORD"),
		StatsSecret: os.Getenv("OAT_STATS_SECRET"),
		WebUser:     common.EnvOr("OAT_WEB_USER", "admin"),
		WebPass:     os.Getenv("OAT_WEB_PASSWORD"),
		Out:         os.Stdout,
	}); err != nil {
		return fmt.Errorf("init config: %w", err)
	}

	// Pull any missing proxy kernels from GitHub unless disabled
	if common.EnvOr("OAT_AUTO_PULL_KERNELS", "1") != "0" {
		checks := []struct{ name, path string }{
			{"concord", filepath.Join(s.home, "bin", "concord", "concord")},
			{"mihomo", filepath.Join(s.home, "bin", "mihomo")},
			{"sing-box", filepath.Join(s.home, "bin", "sing-box")},
		}
		for _, c := range checks {
			if _, err := os.Stat(c.path); err != nil {
				log.Printf("[supervisor] kernel %s missing; fetching latest from GitHub ...", c.name)
				if err := kernel.Update(ctx, kernel.UpdateOpts{
					Home:      s.home,
					Target:    c.name,
					NoRestart: true,
					Out:       os.Stdout,
				}); err != nil {
					log.Printf("[supervisor] warning: failed to fetch %s: %v", c.name, err)
				}
			}
		}
	}

	envMap := common.ReadEnvFile(filepath.Join(s.home, "config", "web", "public.env"))
	if p := envMap["PROXY_PORT"]; p != "" {
		s.proxyPort = p
	}
	if wp := envMap["WEB_PORT"]; wp != "" {
		s.webPort = wp
	}
	for k, v := range envMap {
		s.extraEnv = append(s.extraEnv, k+"="+v)
	}
	return nil
}

func (s *Supervisor) initialKernel() (string, error) {
	k := common.EnvOr("OAT_KERNEL", "")
	if k == "" {
		b, err := os.ReadFile(filepath.Join(s.home, "state", "active-kernel"))
		if os.IsNotExist(err) {
			return "concord", nil
		}
		if err != nil {
			return "", err
		}
		k = strings.TrimSpace(string(b))
	}
	name, ok := common.NormalizeKernel(k)
	if !ok {
		return "", fmt.Errorf("unknown kernel %q (choose concord, mihomo, or sing-box)", k)
	}
	return name, nil
}

func Run(args []string) int {
	sock := common.EnvOr("OAT_KERNEL_SOCK", "/run/oat-kernel/switch.sock")
	if len(args) >= 2 && args[0] == "--send" {
		_, raw, err := kernel.SendRPC(sock, args[1])
		if len(raw) > 0 {
			fmt.Println(string(raw))
		}
		if err != nil {
			if len(raw) == 0 {
				fmt.Fprintf(os.Stderr, "oat-supervisor: %v\n", err)
			}
			return 1
		}
		return 0
	}

	s := &Supervisor{
		home:       common.EnvOr("OAT_HOME", "/oat-proxy"),
		runtimeDir: common.EnvOr("OAT_RUNTIME_DIR", "/run/oat-monitor"),
		sockPath:   sock,
		proxyPort:  common.EnvOr("OAT_PROXY_PORT", common.DefaultProxyPort),
		webPort:    common.EnvOr("OAT_WEB_PORT", "443"),
		enableWeb:  common.EnvOr("OAT_ENABLE_WEB", "1") != "0",
	}

	initKern, err := s.initialKernel()
	if err != nil {
		log.Fatalf("[supervisor] initial kernel: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.stopMonitors = cancel

	if err := s.bootstrap(ctx); err != nil {
		log.Fatalf("[supervisor] bootstrap failed: %v", err)
	}

	_ = os.Remove(s.sockPath)
	ln, err := net.Listen("unix", s.sockPath)
	if err != nil {
		log.Fatalf("[supervisor] listen %s: %v", s.sockPath, err)
	}
	_ = os.Chmod(s.sockPath, 0660)
	defer func() {
		_ = ln.Close()
		_ = os.Remove(s.sockPath)
	}()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handleRPC(c)
		}
	}()

	if err := s.switchKernel(initKern); err != nil {
		log.Fatalf("[supervisor] failed to start initial kernel %s: %v", initKern, err)
	}

	oatctlBin, err := os.Executable()
	if err != nil {
		oatctlBin = filepath.Join(s.home, "bin", "oatctl")
	}

	// Start oat-monitor (oatop --collect)
	s.wg.Add(1)
	go s.superviseLoop(ctx, "oat-monitor", func() *exec.Cmd {
		cmd := exec.Command(filepath.Join(s.home, "bin", "oatop"), "--collect")
		cmd.Env = append(append(os.Environ(), s.extraEnv...),
			"OAT_DOCKER=1",
			"OAT_STATE_DIR="+filepath.Join(s.home, "state", "monitor"),
			"OAT_RUNTIME_DIR="+s.runtimeDir,
			"OAT_ACTIVE_FILE="+filepath.Join(s.runtimeDir, "active.json"),
			"OAT_STATS_SECRET_FILE="+filepath.Join(s.home, "config", "proxy", "stats.secret"),
		)
		return cmd
	})

	// Start oatctl web --serve if enabled
	if s.enableWeb {
		s.wg.Add(1)
		go s.superviseLoop(ctx, "oatweb", func() *exec.Cmd {
			cmd := exec.Command(oatctlBin, "web", "--serve")
			cmd.Env = append(append(os.Environ(), s.extraEnv...),
				"OAT_DOCKER=1",
				"GOMEMLIMIT=10MiB",
				"GOMAXPROCS=1",
				"OAT_WEB_LISTEN=0.0.0.0:"+s.webPort,
				"OAT_STATE_DIR="+filepath.Join(s.home, "state", "web"),
				"OAT_RUNTIME_DIR="+s.runtimeDir,
				"OAT_KERNEL_SOCK="+s.sockPath,
				"OAT_STATS_SECRET_FILE="+filepath.Join(s.home, "config", "proxy", "stats.secret"),
			)
			return cmd
		})
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	sig := <-sigCh
	log.Printf("[supervisor] received %v, shutting down cleanly ...", sig)

	s.mu.Lock()
	s.shuttingDown = true
	s.stopKernelLocked()
	s.mu.Unlock()
	cancel()
	s.wg.Wait()
	log.Printf("[supervisor] stopped.")
	return 0
}
