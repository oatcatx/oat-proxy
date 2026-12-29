package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strings"
	"time"
)

// Read only the target coordinates
// Cloud credentials stay with the official CLI
// Do not send metadata requests via a proxy or follow redirects
func (m *manager) detect(ctx context.Context) error {
	vendor, _ := os.ReadFile("/sys/class/dmi/id/sys_vendor")
	product, _ := os.ReadFile("/sys/class/dmi/id/product_name")
	dmi := strings.ToLower(string(vendor) + " " + string(product))
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 1500 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(method, uri, key, value string) (string, error) {
		req, err := http.NewRequestWithContext(ctx, method, "http://169.254.169.254/"+uri, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set(key, value)
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return "", fmt.Errorf("metadata returned %s", resp.Status)
		}
		if key == "Metadata-Flavor" && resp.Header.Get(key) != "Google" {
			return "", fmt.Errorf("invalid GCE metadata response")
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 16384))
		if err != nil {
			return "", err
		}
		if len(b) == 0 {
			return "", fmt.Errorf("empty metadata")
		}
		return strings.TrimSpace(string(b)), nil
	}
	gce := func(name string) (string, error) {
		return get("GET", "computeMetadata/v1/"+name, "Metadata-Flavor", "Google")
	}
	project, err := gce("project/project-id")
	if err == nil {
		m.Provider = "gcp"
		m.Project = project
		m.Instance, err = gce("instance/name")
		if err != nil {
			return err
		}
		zone, err := gce("instance/zone")
		if err != nil {
			return err
		}
		m.Zone = path.Base(zone)
		return nil
	}
	if strings.Contains(dmi, "google") {
		return fmt.Errorf("GCE metadata unavailable, specify --provider gcp and target flags on your workstation: %w", err)
	}
	token, err := get("PUT", "latest/api/token", "X-aws-ec2-metadata-token-ttl-seconds", "30")
	if err == nil {
		doc, err := get("GET", "latest/dynamic/instance-identity/document", "X-aws-ec2-metadata-token", token)
		if err != nil {
			return err
		}
		var id struct{ InstanceID, Region string }
		if err := json.Unmarshal([]byte(doc), &id); err != nil {
			return err
		}
		m.Provider, m.Instance, m.Region = "aws", id.InstanceID, id.Region
		return nil
	}
	if strings.Contains(dmi, "amazon ec2") {
		return fmt.Errorf("IMDSv2 unavailable, specify --provider aws and target flags on your workstation: %w", err)
	}
	m.Provider = "host"
	return nil
}
