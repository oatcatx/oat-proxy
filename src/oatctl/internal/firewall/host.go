package firewall

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

func (m manager) host(ctx context.Context, rules []rule) error {
	ufw, err := m.run(ctx, "ufw", "status")
	if err != nil && !errors.Is(err, exec.ErrNotFound) {
		return fmt.Errorf("query ufw as root: %w", err)
	}
	active := strings.Contains(string(ufw), "Status: active")
	state, err := m.run(ctx, "firewall-cmd", "--state")
	if err != nil && !errors.Is(err, exec.ErrNotFound) && !strings.Contains(err.Error(), "not running") {
		return fmt.Errorf("query firewalld: %w", err)
	}
	firewalld := strings.TrimSpace(string(state)) == "running"
	switch {
	case active && firewalld:
		return errors.New("both ufw and firewalld are active, resolve the host firewall selection manually")
	case active:
		fmt.Fprintf(m.out, "ufw:\n%s\n", ufw)
		for _, r := range rules {
			// UFW skips an identical rule
			// Constrain the destination family to IPv4
			if err := m.change(ctx, "ufw", "allow", "proto", r.proto, "from", r.source, "to", "0.0.0.0/0", "port", r.port, "comment", "oat-proxy-"+r.name); err != nil {
				return err
			}
		}
	case firewalld:
		out, err := m.run(ctx, "firewall-cmd", "--get-active-zones")
		if err != nil {
			return err
		}
		var zones []string
		for _, line := range strings.Split(string(out), "\n") {
			if line != "" && strings.TrimSpace(line) == line {
				zones = append(zones, strings.Fields(line)[0])
			}
		}
		if len(zones) != 1 {
			return fmt.Errorf("expected one active firewalld zone, found %d. Configure the ingress zone manually", len(zones))
		}
		for _, permanent := range []bool{false, true} {
			args := []string{"--zone=" + zones[0]}
			if permanent {
				args = append(args, "--permanent")
			}
			out, err := m.run(ctx, "firewall-cmd", append(args, "--list-rich-rules")...)
			if err != nil {
				return err
			}
			fmt.Fprintf(m.out, "firewalld %s:\n%s\n", strings.Join(args, " "), out)
			for _, r := range rules {
				rich := fmt.Sprintf(`rule family="ipv4" source address="%s" port port="%s" protocol="%s" accept`, r.source, r.port, r.proto)
				if strings.Contains("\n"+string(out)+"\n", "\n"+rich+"\n") {
					continue
				}
				if err := m.change(ctx, "firewall-cmd", append(args, "--add-rich-rule="+rich)...); err != nil {
					return err
				}
			}
		}
	default:
		fmt.Fprintln(m.out, "No active UFW or firewalld. No host rules changed. Check nftables or other firewalls manually.")
	}
	return nil
}
