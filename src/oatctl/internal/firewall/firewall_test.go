package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func TestRules(t *testing.T) {
	opt := Options{ProxyPort: "12345", WebPort: "4443"}
	got, err := opt.rules()
	if err != nil || len(got) != 2 || got[1].proto != "udp" || got[0].source != "0.0.0.0/0" {
		t.Fatal(got, err)
	}
	opt.WebSource = "203.0.113.1/32"
	got, err = opt.rules()
	if err != nil || len(got) != 3 || got[2].port != "4443" || got[2].proto != "tcp" || got[2].source != opt.WebSource {
		t.Fatal(got, err)
	}
	for _, v := range []string{"0", "65536", "-1", "--help", "19090", "22", "4443"} {
		opt.ProxyPort = v
		if _, err := opt.rules(); err == nil {
			t.Errorf("accepted port %s", v)
		}
	}
	for _, v := range []string{"192.0.2.1/24", "::/0", "not-cidr", "203.0.113.1/33"} {
		opt.Source = v
		if opt.ValidateSources() == nil {
			t.Errorf("accepted source %s", v)
		}
	}
}

func TestGCP(t *testing.T) {
	const netURL = "https://www.googleapis.com/compute/v1/projects/my-project/global/networks/prod"
	var calls []string
	var out bytes.Buffer
	tagged := "[]"
	current := "[]"
	items := "[]"
	m := manager{Options: Options{Provider: "gcp", Instance: "demo", Project: "my-project", Zone: "z", ProxyPort: "19443", Source: "192.0.2.1/32"}, out: &out}
	m.run = func(ctx context.Context, cmd string, args ...string) ([]byte, error) {
		if cmd != "gcloud" || !slices.Contains(args, "--project=my-project") {
			t.Fatal(cmd, args)
		}
		switch args[1] + " " + args[2] {
		case "instances describe":
			return []byte(fmt.Sprintf(`{"id":"123","networkInterfaces":[{"network":%q}],"tags":{"items":%s}}`, netURL, items)), nil
		case "instances list":
			return []byte(tagged), nil
		case "firewall-rules list":
			return []byte(current), nil
		default:
			calls = append(calls, strings.Join(args, " "))
			return nil, nil
		}
	}
	for _, action := range []string{"status", "plan", "apply"} {
		m.action = action
		out.Reset()
		if err := m.execute(t.Context()); err != nil {
			t.Fatal(err)
		}
		if action != "apply" && len(calls) > 0 {
			t.Fatalf("read-only wrote %v", calls)
		}
		if action == "plan" && !strings.Contains(out.String(), "--target-tags=oat-proxy-123") {
			t.Fatal(out.String())
		}
	}
	if len(calls) != 3 || !strings.Contains(calls[0], "--allow=tcp:19443") || !strings.Contains(calls[1], "--allow=udp:19443") || !strings.Contains(calls[2], "add-tags") {
		t.Fatal(calls)
	}
	items = `["oat-proxy-123"]`
	tagged = `[{"id":"123"}]`
	current = fmt.Sprintf(`[
	{"name":"oat-proxy-123-hy2","description":"oat-proxy-123","direction":"INGRESS","targetTags":["oat-proxy-123"],"sourceRanges":["192.0.2.1/32"],"network":%q,"allowed":[{"IPProtocol":"udp","ports":["19443"]}]},
	{"name":"oat-proxy-123-trojan","description":"oat-proxy-123","direction":"INGRESS","targetTags":["oat-proxy-123"],"sourceRanges":["192.0.2.1/32"],"network":%q,"allowed":[{"IPProtocol":"tcp","ports":["19443"]}]}]`, netURL, netURL)
	if err := m.execute(t.Context()); err != nil || len(calls) != 3 {
		t.Fatal("repeat", err, calls)
	}
	current = strings.ReplaceAll(current, "19443", "8888")
	if err := m.execute(t.Context()); err == nil || len(calls) != 3 {
		t.Fatal("changed conflicting rules")
	}
	tagged = `[{"id":"other"}]`
	if err := m.execute(t.Context()); err == nil || !strings.Contains(err.Error(), "shared") || len(calls) != 3 {
		t.Fatal("shared tag", err)
	}
}

func TestAWS(t *testing.T) {
	const nic = `{"NetworkInterfaces":[{"NetworkInterfaceId":"eni-001","Attachment":{"InstanceId":"i-123","DeviceIndex":0},"Groups":[{"GroupId":"sg-1"}]}]}`
	uses := nic
	groups := `{"SecurityGroups":[{"GroupId":"sg-1","GroupName":"demo","IpPermissions":[{"IpProtocol":"tcp","FromPort":12345,"ToPort":12345,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]}]}`
	m := manager{Options: Options{Provider: "aws", Instance: "i-123", Region: "us-west-2", ProxyPort: "12345", WebPort: "9443", WebSource: "203.0.113.1/32"}, out: io.Discard}
	var changes int
	m.run = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if cmd != "aws" || !slices.Contains(args, m.Region) {
			t.Fatal(cmd, args)
		}
		switch args[1] {
		case "describe-network-interfaces":
			if slices.Contains(args, "Name=group-id,Values=sg-1") {
				return []byte(uses), nil
			}
			return []byte(nic), nil
		case "describe-security-groups":
			return []byte(groups), nil
		case "authorize-security-group-ingress":
			changes++
			var add []permission
			if err := json.Unmarshal([]byte(args[len(args)-1]), &add); err != nil || len(add) != 2 || add[0].IpProtocol != "udp" || add[1].IpRanges[0].CidrIp != m.WebSource || add[1].FromPort != 9443 {
				t.Fatal(add, err)
			}
			return nil, nil
		default:
			t.Fatalf("unexpected %v", args)
			return nil, nil
		}
	}
	for _, action := range []string{"plan", "apply"} {
		m.action = action
		if err := m.execute(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if changes != 1 {
		t.Fatal(changes)
	}
	groups = strings.ReplaceAll(groups, "demo", "default")
	if err := m.execute(t.Context()); err == nil || changes != 1 {
		t.Fatal("opened default group", err)
	}
	uses = `{"NetworkInterfaces":[{"NetworkInterfaceId":"eni-001"},{"NetworkInterfaceId":"eni-002"}]}`
	if err := m.execute(t.Context()); err == nil || !strings.Contains(err.Error(), "shared") || changes != 1 {
		t.Fatal("shared group", err)
	}
}

func TestHostFirewall(t *testing.T) {
	for _, fw := range []string{"ufw", "firewall-cmd", "neither"} {
		t.Run(fw, func(t *testing.T) {
			var writes []string
			m := manager{Options: Options{Provider: "host", ProxyPort: "19443", Source: "192.0.2.0/24"}, out: io.Discard}
			m.run = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
				if cmd != fw {
					return nil, exec.ErrNotFound
				}
				switch args[len(args)-1] {
				case "status":
					return []byte("Status: active"), nil
				case "--state":
					return []byte("running"), nil
				case "--get-active-zones":
					return []byte("public\n  interfaces: eth0\n"), nil
				case "--list-rich-rules":
					return nil, nil
				}
				writes = append(writes, strings.Join(args, " "))
				return nil, nil
			}
			for _, action := range []string{"status", "plan", "apply"} {
				m.action = action
				if err := m.execute(t.Context()); err != nil {
					t.Fatal(err)
				}
				if action != "apply" && len(writes) > 0 {
					t.Fatal(writes)
				}
			}
			if len(writes) != map[string]int{"ufw": 2, "firewall-cmd": 4, "neither": 0}[fw] {
				t.Fatal(writes)
			}
			for _, line := range writes {
				if !strings.Contains(line, "19443") || !strings.Contains(line, m.Source) {
					t.Fatal(line)
				}
			}
		})
	}
}

func TestNoPermission(t *testing.T) {
	m := manager{action: "apply", out: io.Discard, Options: Options{Provider: "aws", Instance: "i-123", Region: "us-west-2", ProxyPort: "9443"}}
	m.run = func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("AccessDenied") }
	if err := m.execute(t.Context()); err == nil || !strings.Contains(err.Error(), "aws sso login") || !strings.Contains(err.Error(), "AccessDenied") {
		t.Fatal(err)
	}
}
