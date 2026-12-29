package setup

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"oatproxy.local/oatctl/internal/common"
)

func RunUninstallCLI(args []string) int {
	home := common.ResolveHome()
	purge := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--purge":
			purge = true
		case "--dir":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "Missing value for --dir")
				return 2
			}
			i++
			home = args[i]
		case "-h", "--help":
			fmt.Printf(`Usage: sudo oatctl uninstall [--purge] [--dir <PATH>]

Stop and remove %s systemd units and /usr/local/bin symlinks.
By default, preserves %s (configs, certs, state).
Pass --purge to also remove %s and %s.
`, common.ProductName, home, home, netTunePath)
			return 0
		default:
			fmt.Fprintf(os.Stderr, "Unknown option: %s\n", args[i])
			return 2
		}
	}
	if os.Geteuid() != 0 {
		if err := common.ReexecWithSudo("uninstall", args); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			return 1
		}
	}

	units := []string{
		"concord.service", "mihomo.service", "sing-box.service",
		"oat-monitor.service", "oat-web.service", "oat-web.socket",
		"oat-kernel.socket",
	}
	for _, u := range units {
		_ = exec.Command("systemctl", "disable", "--quiet", "--now", u).Run()
	}
	for _, u := range append(units, "oat-kernel@.service") {
		_ = os.Remove(filepath.Join("/etc/systemd/system", u))
	}
	for link, target := range commandLinks(home) {
		if dst, err := os.Readlink(link); err == nil && dst == target {
			_ = os.Remove(link)
		}
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()

	if purge {
		_ = os.Remove(netTunePath)
		if home != "" && home != "/" && home != "/home" && home != "/root" && home != "/opt" {
			_ = os.RemoveAll(home)
		}
		fmt.Printf("Purged %s services, symlinks, network tuning file, and %s.\n", common.ProductName, home)
	} else {
		fmt.Printf("Removed %s systemd units and /usr/local/bin symlinks.\n", common.ProductName)
		fmt.Printf("Preserved %s (configs & state). Re-install anytime with: sudo %s/bin/oatctl install\n", home, home)
	}
	return 0
}
