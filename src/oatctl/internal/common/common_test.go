package common

import (
	"path/filepath"
	"testing"
)

func TestNormalizeKernel(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"concord", "concord", true},
		{"mihomo", "mihomo", true},
		{"sing-box", "sing-box", true},
		{" SING-BOX ", "sing-box", true},
		{"unknown", "", false},
	}
	for _, tc := range cases {
		got, ok := NormalizeKernel(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("NormalizeKernel(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestEnvFileReadAndSet(t *testing.T) {
	p := filepath.Join(t.TempDir(), "public.env")
	if err := WriteFileAtomic(p, []byte("# comment\nPUBLIC_IP=1.2.3.4\nWEB_PORT=443\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := SetEnvKV(p, "PUBLIC_IP", "5.6.7.8"); err != nil {
		t.Fatal(err)
	}
	if err := SetEnvKV(p, "WEB_TLS_MODE", "self-signed"); err != nil {
		t.Fatal(err)
	}
	env := ReadEnvFile(p)
	if env["PUBLIC_IP"] != "5.6.7.8" || env["WEB_PORT"] != "443" || env["WEB_TLS_MODE"] != "self-signed" {
		t.Fatalf("unexpected env map: %+v", env)
	}
}
