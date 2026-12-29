package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
)

type interfaces struct {
	NetworkInterfaces []struct {
		NetworkInterfaceID string
		Attachment         struct {
			InstanceID  string
			DeviceIndex int
		}
		Groups []struct{ GroupID string }
	}
}

type ipRange struct{ CidrIp, Description string }
type permission struct {
	IpProtocol       string
	FromPort, ToPort int
	IpRanges         []ipRange
}

func (m manager) aws(ctx context.Context, rules []rule) error {
	query := func(v any, action string, args ...string) error {
		params := []string{"ec2", action, "--region", m.Region, "--output", "json"}
		return m.query(ctx, v, "aws", append(params, args...)...)
	}
	// Never rebind an ENI, touch the default group or change a shared group
	var attached interfaces
	if err := query(&attached, "describe-network-interfaces", "--filters", "Name=attachment.instance-id,Values="+m.Instance, "Name=attachment.device-index,Values=0"); err != nil {
		return err
	}
	if len(attached.NetworkInterfaces) != 1 {
		return fmt.Errorf("expected one primary network interface for %s", m.Instance)
	}
	nic := attached.NetworkInterfaces[0]
	if nic.Attachment.InstanceID != m.Instance || nic.Attachment.DeviceIndex != 0 || nic.NetworkInterfaceID == "" {
		return fmt.Errorf("unexpected network interface")
	}
	if m.Group == "" && len(nic.Groups) == 1 {
		m.Group = nic.Groups[0].GroupID
	}
	found := false
	for _, g := range nic.Groups {
		if g.GroupID == m.Group {
			found = true
		}
	}
	if !found || m.Group == "" {
		return fmt.Errorf("select an attached, dedicated security group with --group sg-...")
	}
	var uses interfaces
	if err := query(&uses, "describe-network-interfaces", "--filters", "Name=group-id,Values="+m.Group); err != nil {
		return err
	}
	if len(uses.NetworkInterfaces) != 1 || uses.NetworkInterfaces[0].NetworkInterfaceID != nic.NetworkInterfaceID {
		return fmt.Errorf("%s is shared or detached. Attach a dedicated security group and select it with --group", m.Group)
	}
	var groups struct {
		SecurityGroups []struct {
			GroupID, GroupName string
			IpPermissions      []permission
		}
	}
	if err := query(&groups, "describe-security-groups", "--group-ids", m.Group); err != nil {
		return err
	}
	if len(groups.SecurityGroups) != 1 || groups.SecurityGroups[0].GroupID != m.Group || groups.SecurityGroups[0].GroupName == "default" {
		return fmt.Errorf("refusing default or unknown group %s. Attach a dedicated security group and select it with --group", m.Group)
	}
	fmt.Fprintf(m.out, "AWS %s/%s, security group %s\n", m.Region, m.Instance, m.Group)
	var add []permission
	for _, r := range rules {
		port, _ := strconv.Atoi(r.port)
		have := false
		for _, p := range groups.SecurityGroups[0].IpPermissions {
			if p.IpProtocol == r.proto && p.FromPort == port && p.ToPort == port {
				for _, ip := range p.IpRanges {
					if ip.CidrIp == r.source {
						have = true
					}
				}
			}
		}
		fmt.Fprintf(m.out, "%s exact rule configured=%t\n", r.name, have)
		if !have {
			add = append(add, permission{r.proto, port, port, []ipRange{{r.source, "oat-proxy-" + r.name}}})
		}
	}
	if len(add) == 0 {
		return nil
	}
	b, err := json.Marshal(add)
	if err != nil {
		return err
	}
	return m.change(ctx, "aws", "ec2", "authorize-security-group-ingress", "--region", m.Region, "--group-id", m.Group, "--ip-permissions", string(b))
}
