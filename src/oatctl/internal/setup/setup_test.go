package setup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInitGeneratesValidConfigsCertsAndIsIdempotent(t *testing.T) {
	home := t.TempDir()
	var buf bytes.Buffer
	err := Init(context.Background(), InitOpts{
		Home:       home,
		PublicIP:   "203.0.113.10",
		ProxyPort:  "8443",
		WebPort:    "443",
		WebTLSMode: "auto",
		SNI:        "proxy.example.internal",
		Out:        &buf,
	})
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	// Verify X.509 cert SAN and non-CA
	crtPEM, err := os.ReadFile(filepath.Join(home, "config", "proxy", "server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(crtPEM)
	if blk == nil {
		t.Fatal("invalid server.crt PEM")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.IsCA || len(cert.DNSNames) != 1 || cert.DNSNames[0] != "proxy.example.internal" {
		t.Fatalf("unexpected cert fields: isCA=%v dns=%v", cert.IsCA, cert.DNSNames)
	}

	// Verify sing-box.json is valid JSON and HY2 password has no colon
	sbRaw, err := os.ReadFile(filepath.Join(home, "config", "proxy", "sing-box.json"))
	if err != nil {
		t.Fatal(err)
	}
	var sb struct {
		Inbounds []struct {
			Type  string `json:"type"`
			Users []struct {
				Password string `json:"password"`
			} `json:"users"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(sbRaw, &sb); err != nil {
		t.Fatalf("invalid sing-box.json: %v", err)
	}
	if len(sb.Inbounds) != 2 || len(sb.Inbounds[0].Users) != 1 {
		t.Fatalf("unexpected sing-box inbounds: %+v", sb.Inbounds)
	}
	hy2Pass := sb.Inbounds[0].Users[0].Password
	if hy2Pass == "" || strings.Contains(hy2Pass, ":") || strings.Contains(hy2Pass, "__") {
		t.Fatalf("unexpected HY2 password: %q", hy2Pass)
	}

	// Verify users.json was seeded
	if _, err := os.Stat(filepath.Join(home, "state", "web", "users.json")); err != nil {
		t.Fatalf("users.json not created: %v", err)
	}

	// Second run must be idempotent (preserve secrets & print nothing)
	secret1, _ := os.ReadFile(filepath.Join(home, "config", "proxy", "stats.secret"))
	buf.Reset()
	if err := Init(context.Background(), InitOpts{Home: home, PublicIP: "203.0.113.10", Out: &buf}); err != nil {
		t.Fatal(err)
	}
	secret2, _ := os.ReadFile(filepath.Join(home, "config", "proxy", "stats.secret"))
	if !bytes.Equal(secret1, secret2) {
		t.Fatal("second Init overwrote stats.secret")
	}
	if buf.Len() != 0 {
		t.Fatalf("expected no output on idempotent second Init, got %q", buf.String())
	}
}

func listTarEntries(t *testing.T, path string) map[string]bool {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	got := make(map[string]bool)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got[hdr.Name] = true
	}
	return got
}

func backupFixture(t *testing.T) string {
	t.Helper()
	home := filepath.Join(t.TempDir(), "custom-install")
	if err := Init(context.Background(), InitOpts{Home: home, PublicIP: "192.0.2.42", ProxyPort: "10443", Out: io.Discard}); err != nil {
		t.Fatal(err)
	}
	for _, name := range append([]string{"state/monitor/history", "src/oatctl/main.go", "notes", "web/app.js", "bin/other"}, offlineFiles...) {
		writeTestFile(t, filepath.Join(home, name), name)
	}
	return home
}

func writeTestFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestPackAndRestore(t *testing.T) {
	home := backupFixture(t)
	for _, full := range []bool{false, true} {
		archive, _, err := Pack(PackOpts{Home: home, Version: "v2", Full: full})
		if err != nil {
			t.Fatal(err)
		}
		entries := listTarEntries(t, archive)
		for _, name := range []string{"state/web/users.json", "config/proxy/server.key", "state/monitor/history", "manifest.json"} {
			if !entries[archiveRoot+name] {
				t.Errorf("missing %s", name)
			}
		}
		for _, name := range offlineFiles {
			if entries[archiveRoot+name] != full {
				t.Errorf("full=%v invalid inclusion: %s", full, name)
			}
		}
		if entries["oat-proxy/bin/oatop"] != full {
			t.Fatal("incorrect monitor archive path")
		}
		for _, name := range []string{"notes", "src/oatctl/main.go", "web/app.js", "bin/other"} {
			if entries[archiveRoot+name] {
				t.Errorf("unexpected %s", name)
			}
		}
		dest := t.TempDir()
		if !full {
			writeTestFile(t, filepath.Join(dest, "bin/oatop"), "native")
		}
		m, err := restoreArchive(dest, archive)
		if err != nil {
			t.Fatal(err)
		}
		if m.Full != full || m.Version != "v2" {
			t.Fatal(m)
		}
		if full && !fileNonEmpty(filepath.Join(dest, "bin/oatctl")) {
			t.Fatal("missing offline launcher")
		}
		for _, name := range append([]string{"state/monitor/history"}, requiredConfig...) {
			a, _ := os.ReadFile(filepath.Join(home, name))
			b, err := os.ReadFile(filepath.Join(dest, name))
			if err != nil || !bytes.Equal(a, b) {
				t.Fatalf("restored %s differs", name)
			}
		}
		if _, err := restoreArchive(dest, archive); err == nil {
			t.Fatal("overwrote existing install")
		}
		if err := os.WriteFile(archive+".sha256", []byte("bad checksum"), 0600); err != nil {
			t.Fatal(err)
		}
		bad := t.TempDir()
		if _, err := restoreArchive(bad, archive); err == nil || !strings.Contains(err.Error(), "SHA-256") {
			t.Fatalf("checksum failure: %v", err)
		}
		if _, err := os.Stat(filepath.Join(bad, "config")); !os.IsNotExist(err) {
			t.Fatal("published corrupt archive")
		}
	}
}

func TestForeignFullRestore(t *testing.T) {
	home := backupFixture(t)
	archive := filepath.Join(t.TempDir(), "foreign.tar.gz")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeArchive(f, PackOpts{Home: home, Full: true}, manifest{Full: true, Format: archiveFormat, OS: "linux", Arch: "foreign", Created: time.Now(), Kernel: "mihomo"}); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	writeTestFile(t, filepath.Join(dest, "bin/oatop"), "native")
	m, err := restoreArchive(dest, archive)
	if err != nil || m.Kernel != "mihomo" {
		t.Fatal(m, err)
	}
	if fileNonEmpty(filepath.Join(dest, "bin/mihomo")) {
		t.Fatal("foreign executable installed")
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "bin/oatop")); string(b) != "native" {
		t.Fatal("replaced collector")
	}
}

func TestRejectUnsafeArchive(t *testing.T) {
	for _, hdr := range []tar.Header{
		{Name: "oat-proxy/state/../../escaped", Typeflag: tar.TypeReg},
		{Name: "oat-proxy/config/evil", Typeflag: tar.TypeSymlink, Linkname: "/etc"},
		{Name: "oat-proxy/config/key", Typeflag: tar.TypeLink, Linkname: "/etc/passwd"},
		{Name: "oat-proxy/bin/other", Typeflag: tar.TypeReg},
		{Name: "other/state/data", Typeflag: tar.TypeReg},
		{Name: "/etc/file", Typeflag: tar.TypeReg},
	} {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		if err := tw.WriteHeader(&hdr); err != nil {
			t.Fatal(err)
		}
		tw.Close()
		gz.Close()
		f := filepath.Join(t.TempDir(), "bad.tar.gz")
		writeTestFile(t, f, buf.String())
		dest := t.TempDir()
		if _, err := restoreArchive(dest, f); err == nil || strings.Contains(err.Error(), "manifest") {
			t.Errorf("unsafe header %s: %v", hdr.Name, err)
		}
		if e, _ := os.ReadDir(dest); len(e) != 0 {
			t.Errorf("unexpected files: %v", e)
		}
	}
}

func TestNetworkTuning(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	cmd := filepath.Join(dir, "sysctl")
	// Simulate the procps interface
	// The test never calls the real sysctl
	writeTestFile(t, cmd, "#!/bin/sh\n[ \"$1\" = -p ] && [ \"$2\" = - ] || exit 2\n/bin/cat > \"$0.input\"\nexit \"$SYSCTL_RESULT\"\n")
	if err := os.Chmod(cmd, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "settings.conf")
	writeTestFile(t, path, "old")
	t.Setenv("SYSCTL_RESULT", "1")
	if err := applyNetworkTuning(t.Context(), path); err == nil {
		t.Fatal("failed kernel update reported success")
	}
	if b, _ := os.ReadFile(path); string(b) != "old" {
		t.Fatal("overwrote persisted settings after failure")
	}
	t.Setenv("SYSCTL_RESULT", "0")
	if err := applyNetworkTuning(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	input, _ := os.ReadFile(cmd + ".input")
	if !bytes.Equal(b, input) || !strings.Contains(string(b), "tcp_congestion_control = bbr") {
		t.Fatal("persisted settings differ from runtime input")
	}
}

func TestBackupFailsClosed(t *testing.T) {
	home := backupFixture(t)
	if _, _, err := Pack(PackOpts{Home: home, OutPath: filepath.Join(home, "config", "recursive.tar.gz")}); err == nil {
		t.Fatal("wrote archive inside its own input")
	}
	archive := filepath.Join(t.TempDir(), "previous.tar.gz")
	writeTestFile(t, archive, "previous")
	if err := os.Symlink("monitor", filepath.Join(home, "state/link")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Pack(PackOpts{Home: home, OutPath: archive}); err == nil {
		t.Fatal("archived symlink")
	}
	if b, _ := os.ReadFile(archive); string(b) != "previous" {
		t.Fatal("failed pack lost previous backup")
	}
}

func TestInitAndPackRequireValidAccounts(t *testing.T) {
	home := backupFixture(t)
	users := filepath.Join(home, "state/web/users.json")
	secret := filepath.Join(home, "config/proxy/stats.secret")
	before, err := os.ReadFile(secret)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, users, "{}")
	if err := Init(t.Context(), InitOpts{Home: home, Force: true, PublicIP: "192.0.2.42", Out: io.Discard}); err == nil {
		t.Fatal("overwrote invalid accounts")
	}
	if got, err := os.ReadFile(secret); err != nil || !bytes.Equal(got, before) {
		t.Fatal("rotated credentials before validating accounts")
	}
	if _, _, err := Pack(PackOpts{Home: home}); err == nil {
		t.Fatal("accepted invalid accounts")
	}
	if err := os.Remove(users); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Pack(PackOpts{Home: home}); err == nil {
		t.Fatal("accepted missing accounts")
	}
	if err := Init(t.Context(), InitOpts{Home: home, Out: io.Discard}); err != nil {
		t.Fatal(err)
	}
	if err := checkConfig(home); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreRequiresCurrentFormat(t *testing.T) {
	home := backupFixture(t)
	m := manifest{Format: archiveFormat - 1, Created: time.Now(), OS: "linux", Arch: "amd64", Kernel: "none"}
	var buf bytes.Buffer
	if err := writeArchive(&buf, PackOpts{Home: home}, m); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "backup.tar.gz")
	writeTestFile(t, path, buf.String())
	if _, err := restoreArchive(t.TempDir(), path); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("unexpected manifest result: %v", err)
	}
}
