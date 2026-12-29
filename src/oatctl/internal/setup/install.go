package setup

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"oatproxy.local/oatctl/assets"
	"oatproxy.local/oatctl/internal/common"
	"oatproxy.local/oatctl/internal/firewall"
	"oatproxy.local/oatctl/internal/kernel"
	"oatproxy.local/oatctl/internal/web"
)

const netTunePath = "/etc/sysctl.d/99-oat-proxy.conf"

type InstallOpts struct {
	Home          string
	Restore       string
	Kernel        string
	NewIP         string
	AutoIP        bool
	ProxyPort     string
	WebPort       string
	TLSMode       string
	SNI           string
	HY2Pass       string
	TrojanPass    string
	WebUser       string
	WebPass       string
	ForceInit     bool
	UpdateKernels bool
	NetTune       bool
	Firewall      firewall.Options
	EnableWeb     bool
	SkipStart     bool
}

func ensureSystemUser(name string) error {
	if _, err := user.Lookup(name); err == nil {
		return nil
	}
	cmd := exec.Command("useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", "--user-group", name)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("useradd %s: %s", name, strings.TrimSpace(string(out)))
	}
	fmt.Printf("Created system user: %s\n", name)
	return nil
}

func ensureSystemGroup(name string) error {
	if _, err := user.LookupGroup(name); err == nil {
		return nil
	}
	cmd := exec.Command("groupadd", "--system", name)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("groupadd %s: %s", name, strings.TrimSpace(string(out)))
	}
	fmt.Printf("Created system group: %s\n", name)
	return nil
}

func lookupIDs(userName, groupName string) (int, int, error) {
	uid, gid := -1, -1
	if userName != "" {
		u, err := user.Lookup(userName)
		if err != nil {
			return -1, -1, err
		}
		v, err := strconv.Atoi(u.Uid)
		if err != nil {
			return -1, -1, err
		}
		uid = v
	}
	if groupName != "" {
		g, err := user.LookupGroup(groupName)
		if err != nil {
			return -1, -1, err
		}
		v, err := strconv.Atoi(g.Gid)
		if err != nil {
			return -1, -1, err
		}
		gid = v
	}
	return uid, gid, nil
}

func chownOne(path, userName, groupName string, mode os.FileMode) error {
	uid, gid, err := lookupIDs(userName, groupName)
	if err != nil {
		return err
	}
	if err := os.Chown(path, uid, gid); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

func chownTree(root, userName, groupName string) error {
	uid, gid, err := lookupIDs(userName, groupName)
	if err != nil {
		return err
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Chown(p, uid, gid)
	})
}

func ensureDir(path, userName, groupName string, mode os.FileMode) error {
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	return chownOne(path, userName, groupName, mode)
}

func runCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func applyNetworkTuning(ctx context.Context, path string) error {
	// Persist only after the kernel has accepted the settings
	// Do not reload unrelated files from /etc/sysctl.d during an install
	cmd := exec.CommandContext(ctx, "sysctl", "-p", "-")
	cmd.Stdin = bytes.NewReader(assets.NetTuneConf)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("network tuning failed, check support for fq and BBR. Some runtime settings may already have changed: %w", err)
	}
	if err := common.WriteFileAtomic(path, assets.NetTuneConf, 0644); err != nil {
		return err
	}
	return nil
}

func commandLinks(home string) map[string]string {
	return map[string]string{
		"/usr/local/bin/oatctl":    filepath.Join(home, "bin", "oatctl"),
		"/usr/local/bin/oatop":     filepath.Join(home, monitorPath),
		"/usr/local/bin/oatweb":    filepath.Join(home, "bin", "oatweb"),
		"/usr/local/bin/oatkernel": filepath.Join(home, "bin", "oatkernel"),
		"/usr/local/bin/concord":   filepath.Join(home, "bin", "concord", "concord"),
		"/usr/local/bin/mihomo":    filepath.Join(home, "bin", "mihomo"),
		"/usr/local/bin/sing-box":  filepath.Join(home, "bin", "sing-box"),
	}
}

func Install(ctx context.Context, o InstallOpts) error {
	home := o.Home
	if home == "" {
		home = common.ResolveHome()
	}
	home = filepath.Clean(home)
	oatopBin := filepath.Join(home, monitorPath)
	if dst, err := os.Readlink("/usr/local/bin/oatop"); !os.IsNotExist(err) && dst != oatopBin {
		return fmt.Errorf("refusing to replace unrelated /usr/local/bin/oatop")
	}
	if o.Firewall.Provider != "" {
		if o.SkipStart {
			return fmt.Errorf("--firewall cannot be combined with --skip-start, use oatctl firewall plan instead")
		}
		if !o.EnableWeb && o.Firewall.WebSource != "" {
			return fmt.Errorf("--web-source conflicts with --no-web")
		}
		if err := o.Firewall.ValidateSources(); err != nil {
			return err
		}
	} else if o.Firewall.Source != "" || o.Firewall.WebSource != "" || o.Firewall.Group != "" {
		return fmt.Errorf("firewall options require --firewall")
	}
	if o.Restore != "" {
		if o.ForceInit || o.ProxyPort != "" || o.SNI != "" || o.HY2Pass != "" || o.TrojanPass != "" || o.WebUser != "" || o.WebPass != "" {
			return fmt.Errorf("--restore cannot be combined with --init or first-install credentials, --sni or --proxy-port")
		}
		m, err := restoreArchive(home, o.Restore)
		if err != nil {
			return fmt.Errorf("restore: %w", err)
		}
		if m.Full && !m.native() {
			fmt.Printf("Ignoring %s/%s binaries on this host. Fetching native kernels.\n", m.OS, m.Arch)
		}
		if o.Kernel == "" && m.Kernel != "none" {
			o.Kernel = m.Kernel
		}
		old := common.ReadEnvFile(filepath.Join(home, "config/web/public.env"))["PUBLIC_IP"]
		if o.NewIP == "" && (old == "" || net.ParseIP(old) != nil) {
			o.AutoIP = true
		}
		fmt.Printf("Restored data from %s (%s/%s, version %s).\n", o.Restore, m.OS, m.Arch, m.Version)
	}

	// 1. Verify required core binaries (oatctl + oatop)
	oatctlBin := filepath.Join(home, "bin", "oatctl")
	if !fileNonEmpty(oatctlBin) {
		// Copy self if invoked from another location (e.g. temp bootstrap binary)
		if exe, err := os.Executable(); err == nil {
			if real, err := filepath.EvalSymlinks(exe); err == nil {
				exe = real
			}
			if err := common.CopyFileAtomic(exe, oatctlBin, 0755); err != nil {
				return fmt.Errorf("install oatctl binary: %w", err)
			}
		}
	}
	if !fileNonEmpty(oatopBin) {
		return fmt.Errorf("missing %s (run install.sh or build with 'make build')", oatopBin)
	}

	// Create relative symlinks in bin/ so oatweb / oatkernel / oat-supervisor work everywhere
	for _, alias := range []string{"oatweb", "oatkernel", "oat-supervisor"} {
		link := filepath.Join(home, "bin", alias)
		_ = os.Remove(link)
		if err := os.Symlink("oatctl", link); err != nil {
			return fmt.Errorf("symlink %s -> oatctl: %w", link, err)
		}
	}

	// 2. Initialize missing configs/certs/secrets on blank hosts (or when --init)
	needInit := o.ForceInit || checkConfig(home) != nil
	if needInit {
		if err := Init(ctx, InitOpts{
			Home:       home,
			PublicIP:   o.NewIP,
			ProxyPort:  o.ProxyPort,
			WebPort:    o.WebPort,
			WebTLSMode: o.TLSMode,
			SNI:        o.SNI,
			HY2Pass:    o.HY2Pass,
			TrojanPass: o.TrojanPass,
			WebUser:    o.WebUser,
			WebPass:    o.WebPass,
			Force:      o.ForceInit,
			Out:        os.Stdout,
		}); err != nil {
			return err
		}
	}

	// 3. Pull missing (or requested) proxy kernels from GitHub
	kernelBins := []struct{ name, path string }{
		{"concord", filepath.Join(home, "bin", "concord", "concord")},
		{"mihomo", filepath.Join(home, "bin", "mihomo")},
		{"sing-box", filepath.Join(home, "bin", "sing-box")},
	}
	if o.UpdateKernels {
		if err := kernel.Update(ctx, kernel.UpdateOpts{Home: home, Target: "all", NoRestart: true}); err != nil {
			return err
		}
	} else {
		for _, k := range kernelBins {
			if !fileNonEmpty(k.path) {
				fmt.Printf("Proxy kernel %s missing; fetching latest from GitHub ...\n", k.name)
				if err := kernel.Update(ctx, kernel.UpdateOpts{Home: home, Target: k.name, NoRestart: true}); err != nil {
					return err
				}
			}
		}
	}

	// 4. Create system users & control group
	for _, u := range []string{"oat-proxy", "oat-monitor", "oat-web"} {
		if err := ensureSystemUser(u); err != nil {
			return err
		}
	}
	if err := ensureSystemGroup("oat-ctl"); err != nil {
		return err
	}
	_ = exec.Command("usermod", "-aG", "oat-ctl", "oat-web").Run()
	if su := strings.TrimSpace(os.Getenv("SUDO_USER")); su != "" && su != "root" {
		if _, err := user.Lookup(su); err == nil {
			_ = exec.Command("usermod", "-aG", "oat-ctl", su).Run()
		}
	}

	// 5. Parent directory traversal (+x only; preserves private home dir listing)
	for parent := filepath.Dir(home); parent != "/" && parent != "."; parent = filepath.Dir(parent) {
		if st, err := os.Stat(parent); err == nil {
			_ = os.Chmod(parent, st.Mode().Perm()|0o001)
		}
	}
	for _, d := range []string{
		home,
		filepath.Join(home, "bin"),
		filepath.Join(home, "bin", "concord"),
		filepath.Join(home, "config"),
		filepath.Join(home, "state"),
	} {
		_ = os.MkdirAll(d, 0755)
		_ = os.Chmod(d, 0755)
	}
	if st, err := os.Stat(filepath.Join(home, "web")); err == nil && st.IsDir() {
		_ = os.Chmod(filepath.Join(home, "web"), 0755)
		if entries, err := os.ReadDir(filepath.Join(home, "web")); err == nil {
			for _, e := range entries {
				if !e.IsDir() {
					_ = os.Chmod(filepath.Join(home, "web", e.Name()), 0644)
				}
			}
		}
	}
	for _, b := range []string{
		oatctlBin,
		oatopBin,
		filepath.Join(home, "bin", "concord", "concord"),
		filepath.Join(home, "bin", "mihomo"),
		filepath.Join(home, "bin", "sing-box"),
	} {
		_ = os.Chmod(b, 0755)
	}
	if so := filepath.Join(home, "bin", "concord", "libconcord_tsnet.so"); fileNonEmpty(so) {
		_ = os.Chmod(so, 0644)
	}

	// 6. Update public.env if --auto-ip / --ip / --web-port / --tls specified
	envFile := filepath.Join(home, "config", "web", "public.env")
	newIP := strings.TrimSpace(o.NewIP)
	if o.AutoIP {
		newIP = common.DetectPublicIP(ctx)
		if newIP == "" {
			return fmt.Errorf("failed to auto-detect IPv4; pass --ip <HOST_OR_IP>")
		}
	}
	if newIP != "" {
		oldIP := common.ReadEnvFile(envFile)["PUBLIC_IP"]
		if err := common.SetEnvKV(envFile, "PUBLIC_IP", newIP); err != nil {
			return err
		}
		if oldIP != newIP && fileNonEmpty(filepath.Join(home, "state", "web", "https.pem")) {
			_ = os.Remove(filepath.Join(home, "state", "web", "https.pem"))
			_ = os.Remove(filepath.Join(home, "state", "web", "last-failure"))
			fmt.Printf("Updated PUBLIC_IP: %s -> %s (cleared old https.pem)\n", oldIP, newIP)
		} else {
			fmt.Printf("Set PUBLIC_IP=%s\n", newIP)
		}
	}
	if o.WebPort != "" {
		if err := common.SetEnvKV(envFile, "WEB_PORT", o.WebPort); err != nil {
			return err
		}
	}
	if o.TLSMode != "" {
		if err := common.SetEnvKV(envFile, "WEB_TLS_MODE", o.TLSMode); err != nil {
			return err
		}
		_ = os.Remove(filepath.Join(home, "state", "web", "https.pem"))
		_ = os.Remove(filepath.Join(home, "state", "web", "last-failure"))
	}

	envMap := common.ReadEnvFile(envFile)
	effWebPort := envMap["WEB_PORT"]
	if effWebPort == "" {
		effWebPort = "443"
	}
	effProxyPort := envMap["PROXY_PORT"]
	if effProxyPort == "" {
		effProxyPort = common.DefaultProxyPort
	}

	// 7. Config & state ownership and permissions
	if err := chownOne(filepath.Join(home, "config", "proxy"), "root", "oat-proxy", 0750); err != nil {
		return err
	}
	for _, f := range []string{"config.yaml", "sing-box.json", "server.crt", "server.key"} {
		if err := chownOne(filepath.Join(home, "config", "proxy", f), "root", "oat-proxy", 0640); err != nil {
			return err
		}
	}
	if err := chownOne(filepath.Join(home, "config", "proxy", "stats.secret"), "root", "root", 0600); err != nil {
		return err
	}
	if err := chownOne(filepath.Join(home, "config", "web"), "root", "root", 0755); err != nil {
		return err
	}
	if err := chownOne(envFile, "root", "root", 0644); err != nil {
		return err
	}

	for _, k := range common.Kernels {
		dir := filepath.Join(home, "state", k)
		if err := ensureDir(dir, "oat-proxy", "oat-proxy", 0700); err != nil {
			return err
		}
		if err := chownTree(dir, "oat-proxy", "oat-proxy"); err != nil {
			return err
		}
	}
	if err := ensureDir(filepath.Join(home, "state", "monitor", "journal"), "oat-monitor", "oat-monitor", 0700); err != nil {
		return err
	}
	if err := chownOne(filepath.Join(home, "state", "monitor"), "oat-monitor", "oat-monitor", 0700); err != nil {
		return err
	}
	if err := chownTree(filepath.Join(home, "state", "monitor"), "oat-monitor", "oat-monitor"); err != nil {
		return err
	}
	if err := ensureDir(filepath.Join(home, "state", "web"), "oat-web", "oat-web", 0700); err != nil {
		return err
	}
	if err := chownTree(filepath.Join(home, "state", "web"), "oat-web", "oat-web"); err != nil {
		return err
	}

	// 8. Optional network tuning (embedded BBR + 8 MiB UDP buffers)
	if o.NetTune {
		if err := applyNetworkTuning(ctx, netTunePath); err != nil {
			return err
		}
		fmt.Printf("Applied %s (BBR + 8 MiB UDP buffers).\n", netTunePath)
	}

	// 9. Render embedded systemd templates & verify
	repl := strings.NewReplacer("__OAT_HOME__", home, "__WEB_PORT__", effWebPort)
	entries, err := assets.Systemd.ReadDir("systemd")
	if err != nil {
		return err
	}
	var verifyUnits []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tmpl") {
			continue
		}
		raw, err := assets.Systemd.ReadFile("systemd/" + e.Name())
		if err != nil {
			return err
		}
		unitName := strings.TrimSuffix(e.Name(), ".tmpl")
		dest := filepath.Join("/etc/systemd/system", unitName)
		if err := common.WriteFileAtomic(dest, []byte(repl.Replace(string(raw))), 0644); err != nil {
			return err
		}
		if !strings.Contains(unitName, "@.") {
			verifyUnits = append(verifyUnits, dest)
		}
	}
	if len(verifyUnits) > 0 {
		args := append([]string{"verify"}, verifyUnits...)
		if err := runCmd("systemd-analyze", args...); err != nil {
			return fmt.Errorf("systemd-analyze verify failed: %w", err)
		}
	}

	// 10. Install /usr/local/bin symlinks
	_ = os.MkdirAll("/usr/local/bin", 0755)
	for dst, src := range commandLinks(home) {
		_ = os.Remove(dst)
		if err := os.Symlink(src, dst); err != nil {
			return fmt.Errorf("symlink %s -> %s: %w", dst, src, err)
		}
	}

	if err := runCmd("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := kernel.ValidateConfig(home, "all"); err != nil {
		return err
	}
	fmt.Println("OK: validated config (all).")

	if o.SkipStart {
		fmt.Printf("Installed %s from %s (--skip-start set).\n", common.ProductName, home)
		return nil
	}

	// 11. Activate services & proxy kernel
	targetKernel := o.Kernel
	if targetKernel == "" {
		cur := kernel.ActiveCore(home, "")
		if cur != "none" {
			targetKernel = cur
		} else {
			targetKernel = "concord"
		}
	}

	if err := runCmd("systemctl", "enable", "--quiet", "--now", "oat-kernel.socket"); err != nil {
		return err
	}
	if err := runCmd("systemctl", "enable", "--quiet", "--now", "oat-monitor.service"); err != nil {
		return err
	}
	if err := runCmd("systemctl", "restart", "oat-monitor.service"); err != nil {
		return err
	}
	if o.EnableWeb {
		if err := runCmd("systemctl", "enable", "--quiet", "--now", "oat-web.socket"); err != nil {
			return err
		}
		_ = exec.Command("systemctl", "try-restart", "oat-web.service").Run()
	}
	if err := kernel.Switch(ctx, home, targetKernel, ""); err != nil {
		return err
	}
	kernel.ShowStatus(home, "")

	fmt.Println()
	web.Run([]string{"status"})

	// 12. Host diagnostics and firewall configuration
	fmt.Println()
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		fmt.Println("NOTE: This host does not appear to use cgroup v2; per-service memory metrics may be unavailable.")
	}
	if o.Firewall.Provider != "" {
		o.Firewall.ProxyPort = effProxyPort
		o.Firewall.WebPort = effWebPort
		if err := firewall.Run(ctx, o.Firewall, "apply", os.Stdout); err != nil {
			return fmt.Errorf("services installed, firewall incomplete. Retry with oatctl firewall plan/apply after resolving permissions: %w", err)
		}
	} else {
		fmt.Println("Firewall unchanged. Preview with sudo oatctl firewall plan.")
	}
	fmt.Printf("Proxy needs TCP and UDP %s.\n", effProxyPort)
	if o.EnableWeb {
		fmt.Printf("Web HTTPS uses TCP %s. Public ACME validation needs inbound TCP 443.\n", effWebPort)
	}
	return nil
}

func RunInstallCLI(args []string) int {
	opts := InstallOpts{
		Home:      common.ResolveHome(),
		EnableWeb: true,
	}
	for i := 0; i < len(args); i++ {
		next := func(flag string) (string, bool) {
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "Missing value for %s\n", flag)
				return "", false
			}
			i++
			return args[i], true
		}
		switch args[i] {
		case "--dir":
			v, ok := next("--dir")
			if !ok {
				return 2
			}
			opts.Home = v
		case "--kernel":
			v, ok := next("--kernel")
			if !ok {
				return 2
			}
			opts.Kernel, ok = common.NormalizeKernel(v)
			if !ok {
				fmt.Fprintf(os.Stderr, "Invalid kernel: %s\n", v)
				return 2
			}
		case "--ip":
			v, ok := next("--ip")
			if !ok {
				return 2
			}
			opts.NewIP = v
		case "--restore":
			v, ok := next("--restore")
			if !ok || v == "" {
				return 2
			}
			opts.Restore = v
		case "--auto-ip":
			opts.AutoIP = true
		case "--proxy-port":
			v, ok := next("--proxy-port")
			if !ok {
				return 2
			}
			opts.ProxyPort = v
		case "--web-port":
			v, ok := next("--web-port")
			if !ok {
				return 2
			}
			opts.WebPort = v
		case "--tls":
			v, ok := next("--tls")
			if !ok {
				return 2
			}
			opts.TLSMode = v
		case "--sni":
			v, ok := next("--sni")
			if !ok {
				return 2
			}
			opts.SNI = v
		case "--hy2-pass":
			v, ok := next("--hy2-pass")
			if !ok {
				return 2
			}
			opts.HY2Pass = v
		case "--trojan-pass":
			v, ok := next("--trojan-pass")
			if !ok {
				return 2
			}
			opts.TrojanPass = v
		case "--web-user":
			v, ok := next("--web-user")
			if !ok {
				return 2
			}
			opts.WebUser = v
		case "--web-pass":
			v, ok := next("--web-pass")
			if !ok {
				return 2
			}
			opts.WebPass = v
		case "--init":
			opts.ForceInit = true
		case "--update-kernels":
			opts.UpdateKernels = true
		case "--firewall":
			opts.Firewall.Provider = "auto"
		case "--firewall=host":
			opts.Firewall.Provider = "host"
		case "--source", "--web-source", "--group":
			name := args[i]
			v, ok := next(name)
			if !ok || v == "" {
				return 2
			}
			switch name {
			case "--source":
				opts.Firewall.Source = v
			case "--web-source":
				opts.Firewall.WebSource = v
			case "--group":
				opts.Firewall.Group = v
			}
		case "--net-tune":
			opts.NetTune = true
		case "--no-web":
			opts.EnableWeb = false
		case "--skip-start":
			opts.SkipStart = true
		case "-h", "--help":
			fmt.Printf(`Usage: sudo oatctl install [options]

Install or update %[1]s services, permissions, configs, kernels, and symlinks.

Options:
  --dir <PATH>                        %[1]s home directory (default: auto-detected)
  --restore <ARCHIVE>                 Restore a trusted %[1]s backup into a fresh directory
  --kernel <concord|mihomo|sing-box>  Proxy kernel to activate (default: keep active or concord)
  --ip <HOST_OR_IP>                   Public IPv4, LAN IP, or domain for oatweb
  --auto-ip                           Auto-detect public IPv4 (GCE/AWS/ipify/LAN)
  --proxy-port <PORT>                 Proxy inbound port on initial setup (default: 8443)
  --web-port <PORT>                   HTTPS port for oatweb (default: keep configured or 443)
  --tls <auto|acme|self-signed>       TLS mode for oatweb (default: auto)
  --sni <DNS_NAME>                    Self-signed proxy cert SNI (default: %[2]s)
  --hy2-pass <PASS>                   Initial Hysteria 2 password (default: random)
  --trojan-pass <PASS>                Initial Trojan password (default: random)
  --web-user <USER>                   Initial Web admin username (default: admin)
  --web-pass <PASS>                   Initial Web admin password (default: random)
  --init                              Force regenerating configs, certs, and credentials
  --update-kernels                    Pull latest concord/mihomo/sing-box from GitHub
  --firewall[=host]                   Allow proxy ingress on active host and detected GCP/AWS (or host only)
  --source <IPv4/CIDR>                Proxy source with --firewall (default: 0.0.0.0/0)
  --web-source <IPv4/CIDR>            Opt into HTTPS ingress with --firewall (default: leave unchanged)
  --group <sg-ID>                     Select a dedicated AWS security group with --firewall
  --net-tune                          Apply fq, TCP BBR and socket buffer tuning
  --no-web                            Do not enable oat-web.socket
  --skip-start                        Install files, units & symlinks without starting services
`, common.ProductName, common.DefaultSNI)
			return 0
		default:
			fmt.Fprintf(os.Stderr, "Unknown option: %s\n", args[i])
			return 2
		}
	}

	if os.Geteuid() != 0 {
		if err := common.ReexecWithSudo("install", args); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			return 1
		}
	}

	if err := Install(context.Background(), opts); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		return 1
	}
	return 0
}
