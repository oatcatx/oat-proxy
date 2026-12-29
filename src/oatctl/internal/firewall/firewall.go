// Package firewall manages additive IPv4 ingress on an active host firewall and optionally on one GCE or EC2 instance
// Cloud CLIs own authentication
package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"oatproxy.local/oatctl/internal/common"
)

type Options struct {
	Provider, Instance, Project, Zone, Region, Group string
	ProxyPort, WebPort, Source, WebSource            string
}

type rule struct {
	name, proto, port, source string
}

func (o Options) ValidateSources() error {
	o.ProxyPort, o.WebPort = common.DefaultProxyPort, "443"
	_, err := o.rules()
	return err
}

func (o Options) rules() ([]rule, error) {
	if o.Source == "" {
		o.Source = "0.0.0.0/0"
	}
	rules := []rule{{"trojan", "tcp", o.ProxyPort, o.Source}, {"hy2", "udp", o.ProxyPort, o.Source}}
	if o.WebSource != "" {
		if o.WebPort == o.ProxyPort {
			return nil, errors.New("web and proxy TCP ports must differ")
		}
		rules = append(rules, rule{"web", "tcp", o.WebPort, o.WebSource})
	}
	for _, r := range rules {
		p, err := strconv.ParseUint(r.port, 10, 16)
		if err != nil || p == 0 || strconv.FormatUint(p, 10) != r.port || p == 19090 || p == 22 {
			return nil, fmt.Errorf("invalid or reserved %s port %q", r.name, r.port)
		}
		prefix, err := netip.ParsePrefix(r.source)
		if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() {
			return nil, fmt.Errorf("use an IPv4 network CIDR for %s, got %q", r.name, r.source)
		}
	}
	return rules, nil
}

type runner func(context.Context, string, ...string) ([]byte, error)

func command(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "AWS_PAGER=", "AWS_CLI_AUTO_PROMPT=off", "CLOUDSDK_CORE_DISABLE_PROMPTS=1")
	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			detail := strings.TrimSpace(string(exit.Stderr))
			if detail == "" {
				detail = strings.TrimSpace(string(out))
			}
			return nil, fmt.Errorf("%s %s: %w: %s", name, args[0], err, detail)
		}
	}
	return out, err
}

type manager struct {
	Options
	run    runner
	out    io.Writer
	action string
}

func (m manager) query(ctx context.Context, v any, program string, args ...string) error {
	out, err := m.run(ctx, program, args...)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(out, v); err != nil {
		return fmt.Errorf("decoding %s result: %w", program, err)
	}
	return nil
}

// All changes, including tag assignments, pass through this one gate
func (m manager) change(ctx context.Context, program string, args ...string) error {
	if m.action == "status" {
		return nil
	}
	fmt.Fprintf(m.out, "%s: %s %s\n", m.action, program, strings.Join(args, " "))
	if m.action != "apply" {
		return nil
	}
	_, err := m.run(ctx, program, args...)
	return err
}

var identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)

func Run(ctx context.Context, o Options, action string, out io.Writer) error {
	m := manager{Options: o, run: command, out: out, action: action}
	return m.execute(ctx)
}

func (m manager) execute(ctx context.Context) error {
	if m.action != "apply" && m.action != "status" && m.action != "plan" {
		return errors.New("choose firewall status, plan or apply")
	}
	rules, err := m.rules()
	if err != nil {
		return err
	}
	for _, r := range rules {
		fmt.Fprintf(m.out, "Requested: IPv4 %s/%s from %s (%s)\n", r.port, r.proto, r.source, r.name)
	}
	if m.WebSource == "" {
		fmt.Fprintln(m.out, "No Web rule requested. Existing access rules are unchanged.")
	}
	host := m.Provider == "auto" || m.Provider == "host"
	if m.Provider == "auto" {
		if err := m.detect(ctx); err != nil {
			return err
		}
	}
	for _, id := range []string{m.Instance, m.Project, m.Zone, m.Region, m.Group} {
		if id != "" && !identifier.MatchString(id) {
			return fmt.Errorf("invalid cloud identifier %q", id)
		}
	}
	if m.Provider != "aws" && (m.Group != "" || m.Region != "") {
		return errors.New("--group and --region require AWS")
	}
	if m.Provider != "gcp" && (m.Project != "" || m.Zone != "") {
		return errors.New("--project and --zone require GCP")
	}
	switch m.Provider {
	case "gcp":
		if m.Project == "" || m.Zone == "" || m.Instance == "" {
			return errors.New("GCP requires --project, --zone and --instance")
		}
		if err := m.gcp(ctx, rules); err != nil {
			return fmt.Errorf("GCP: %w\nUse gcloud auth login on your workstation or a VM service account with Compute API access. Ask the project admin for firewall read/create, networks.updatePolicy and instance read/setTags permissions. See README", err)
		}
	case "aws":
		if m.Region == "" || m.Instance == "" {
			return errors.New("AWS requires --region and --instance")
		}
		if err := m.aws(ctx, rules); err != nil {
			return fmt.Errorf("AWS: %w\nUse aws sso login on your workstation or an EC2 role. Ask the IAM admin for DescribeNetworkInterfaces, DescribeSecurityGroups and AuthorizeSecurityGroupIngress on the selected group. See README", err)
		}
	case "host":
		fmt.Fprintln(m.out, "Checking host rules only. Verify any provider firewall separately.")
	default:
		return fmt.Errorf("unknown firewall provider %q", m.Provider)
	}
	if host {
		return m.host(ctx, rules)
	}
	return nil
}

func CLI(args []string) int {
	fs := flag.NewFlagSet("firewall", flag.ContinueOnError)
	var o Options
	var home string
	fs.StringVar(&home, "dir", common.ResolveHome(), common.ProductName+" directory")
	fs.StringVar(&o.Provider, "provider", "auto", "auto (host and detected cloud), host, gcp or aws (cloud only)")
	fs.StringVar(&o.Instance, "instance", "", "GCE name or EC2 instance ID")
	fs.StringVar(&o.Project, "project", "", "GCP project")
	fs.StringVar(&o.Zone, "zone", "", "GCP zone")
	fs.StringVar(&o.Region, "region", "", "AWS region")
	fs.StringVar(&o.Group, "group", "", "AWS security group ID if multiple groups are attached")
	fs.StringVar(&o.Source, "source", "0.0.0.0/0", "IPv4 CIDR for proxy clients")
	fs.StringVar(&o.WebSource, "web-source", "", "add HTTPS rule for this IPv4 CIDR")
	fs.StringVar(&o.ProxyPort, "proxy-port", "", "proxy port, defaults to local configuration or "+common.DefaultProxyPort)
	fs.StringVar(&o.WebPort, "web-port", "", "HTTPS port, defaults to local configuration or 443")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: oatctl firewall status|plan|apply [options]\nThe apply action writes rules. Status and plan are read-only. Explicit gcp/aws targets use the local cloud CLI and skip the host firewall.")
		fs.PrintDefaults()
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fs.Usage()
		return 0
	}
	if err := fs.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	if o.Provider == "host" || o.Provider == "auto" {
		if o.Instance != "" || o.Region != "" || o.Project != "" || o.Zone != "" {
			fmt.Fprintln(os.Stderr, "Use --provider gcp or aws with an explicit target")
			return 2
		}
	}
	if o.ProxyPort == "" {
		o.ProxyPort = common.ProxyPort(home)
	}
	if o.WebPort == "" {
		o.WebPort = common.ReadEnvFile(filepath.Join(home, "config/web/public.env"))["WEB_PORT"]
		if o.WebPort == "" {
			o.WebPort = "443"
		}
	}
	if err := Run(context.Background(), o, args[0], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "Firewall:", err)
		return 1
	}
	return 0
}
