package supervisor

import (
	"bufio"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"oatproxy.local/oatctl/internal/kernel"
)

func TestRPCStatusAndValidation(t *testing.T) {
	s := &Supervisor{curKernel: "concord"}

	roundTrip := func(req string) kernel.RPCResp {
		client, server := net.Pipe()
		defer client.Close()
		go s.handleRPC(server)
		_, _ = client.Write([]byte(req + "\n"))
		line, err := bufio.NewReader(client).ReadString('\n')
		if err != nil {
			t.Fatalf("read response for %q: %v", req, err)
		}
		var resp kernel.RPCResp
		if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &resp); err != nil {
			t.Fatalf("unmarshal %q: %v", line, err)
		}
		return resp
	}

	resp := roundTrip("status")
	if !resp.OK || resp.Engine != "concord" || len(resp.Kernels) != 3 {
		t.Fatalf("unexpected status resp: %+v", resp)
	}

	resp = roundTrip("invalid-kernel")
	if resp.OK || !strings.Contains(resp.Error, "invalid") {
		t.Fatalf("expected invalid kernel error, got %+v", resp)
	}
}

func TestInitialKernel(t *testing.T) {
	s := &Supervisor{home: t.TempDir()}
	t.Setenv("OAT_KERNEL", "")
	if k, err := s.initialKernel(); err != nil || k != "concord" {
		t.Fatal(k, err)
	}
	s.persistKernel("mihomo")
	if k, err := s.initialKernel(); err != nil || k != "mihomo" {
		t.Fatal(k, err)
	}
	t.Setenv("OAT_KERNEL", "sing-box")
	if k, err := s.initialKernel(); err != nil || k != "sing-box" {
		t.Fatal(k, err)
	}
	t.Setenv("OAT_KERNEL", "unknown")
	if _, err := s.initialKernel(); err == nil {
		t.Fatal("ignored invalid kernel setting")
	}
}
