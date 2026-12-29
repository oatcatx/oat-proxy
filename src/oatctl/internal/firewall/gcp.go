package firewall

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strings"
)

type gceVM struct {
	ID                string
	NetworkInterfaces []struct{ Network string }
	Tags              struct{ Items []string }
}
type gceRule struct {
	Name, Network, Description, Direction                       string
	Disabled                                                    bool
	SourceRanges, SourceTags, TargetTags, SourceServiceAccounts []string
	Allowed                                                     []struct {
		IPProtocol string
		Ports      []string
	}
}

func (f gceRule) matches(r rule, tag, network string) bool {
	return f.Network == network && f.Description == tag && f.Direction == "INGRESS" && !f.Disabled &&
		slices.Equal(f.TargetTags, []string{tag}) && slices.Equal(f.SourceRanges, []string{r.source}) &&
		len(f.SourceTags) == 0 && len(f.SourceServiceAccounts) == 0 &&
		len(f.Allowed) == 1 && f.Allowed[0].IPProtocol == r.proto && slices.Equal(f.Allowed[0].Ports, []string{r.port})
}

func (m manager) gcp(ctx context.Context, rules []rule) error {
	project := "--project=" + m.Project
	zone := "--zone=" + m.Zone
	var vm gceVM
	if err := m.query(ctx, &vm, "gcloud", "compute", "instances", "describe", m.Instance, zone, project, "--format=json"); err != nil {
		return err
	}
	if !identifier.MatchString(vm.ID) || len(vm.NetworkInterfaces) != 1 {
		return fmt.Errorf("expected a single NIC on %s", m.Instance)
	}
	network := vm.NetworkInterfaces[0].Network
	if !strings.HasSuffix(network, "/projects/"+m.Project+"/global/networks/"+path.Base(network)) {
		return fmt.Errorf("expected a network owned by project %s, handle shared VPC separately", m.Project)
	}
	tag := "oat-proxy-" + vm.ID
	fmt.Fprintf(m.out, "GCP %s/%s/%s on %s, target tag %s\n", m.Project, m.Zone, m.Instance, path.Base(network), tag)
	var tagged []gceVM
	if err := m.query(ctx, &tagged, "gcloud", "compute", "instances", "list", project, "--filter=tags.items="+tag, "--format=json(id)"); err != nil {
		return err
	}
	for _, other := range tagged {
		if other.ID != vm.ID {
			return fmt.Errorf("tag %s is shared, refusing to open other instances", tag)
		}
	}
	var current []gceRule
	if err := m.query(ctx, &current, "gcloud", "compute", "firewall-rules", "list", project, "--filter=targetTags="+tag+" OR name~^"+tag+"-", "--format=json"); err != nil {
		return err
	}
	have := map[string]bool{}
	for _, f := range current {
		if !slices.Contains(f.TargetTags, tag) && !strings.HasPrefix(f.Name, tag+"-") {
			continue
		}
		found := false
		for _, r := range rules {
			if f.Name == tag+"-"+r.name && f.matches(r, tag, network) {
				found = true
				have[r.name] = true
				break
			}
		}
		if !found {
			return fmt.Errorf("rule %s differs from the plan or uses the same tag. Review it before retrying", f.Name)
		}
	}
	for _, r := range rules {
		name := tag + "-" + r.name
		fmt.Fprintf(m.out, "%s configured=%t\n", name, have[r.name])
		if !have[r.name] {
			if err := m.change(ctx, "gcloud", "compute", "firewall-rules", "create", name, project, "--network="+path.Base(network), "--direction=INGRESS", "--description="+tag, "--allow="+r.proto+":"+r.port, "--source-ranges="+r.source, "--target-tags="+tag); err != nil {
				return err
			}
		}
	}
	attached := slices.Contains(vm.Tags.Items, tag)
	fmt.Fprintf(m.out, "Target tag attached=%t\n", attached)
	if !attached {
		return m.change(ctx, "gcloud", "compute", "instances", "add-tags", m.Instance, zone, project, "--tags="+tag)
	}
	return nil
}
