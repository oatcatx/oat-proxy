package kernel

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type roundTripHandler http.HandlerFunc

func (h roundTripHandler) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	h(w, r)
	return w.Result(), nil
}

func mockClient(fn http.HandlerFunc) *http.Client {
	return &http.Client{Transport: roundTripHandler(fn)}
}

func TestProbeAPIClashAndSingBox(t *testing.T) {
	cl := mockClient(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer s3cr3t" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/version":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"version":"1.0"}`))
		case "/daemon.StartedService/SubscribeStatus":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte{0x00, 0x00, 0x00, 0x00, 0x01, 0x08})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	if !ProbeAPI("http://proxy.invalid", "concord", "s3cr3t", cl) {
		t.Fatal("concord probe failed")
	}
	if !ProbeAPI("http://proxy.invalid", "mihomo", "s3cr3t", cl) {
		t.Fatal("mihomo probe failed")
	}
	if !ProbeAPI("http://proxy.invalid", "sing-box", "s3cr3t", cl) {
		t.Fatal("sing-box gRPC-Web probe failed")
	}
	if ProbeAPI("http://proxy.invalid", "concord", "wrong", cl) {
		t.Fatal("probe accepted wrong secret")
	}
}

func makeGzipBytes(t *testing.T, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeTarGzBytes(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, data := range files {
		hdr := &tar.Header{Name: name, Mode: 0755, Size: int64(len(data))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestUpdateMihomoAndDigestVerification(t *testing.T) {
	fakeMihomo := []byte("#!/bin/sh\necho 'Mihomo Meta v1.99.0 test'\n")
	gzPayload := makeGzipBytes(t, fakeMihomo)
	sum := sha256.Sum256(gzPayload)
	goodDigest := "sha256:" + hex.EncodeToString(sum[:])

	var badDigest bool
	cl := mockClient(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/" + RepoMihomo + "/releases/latest":
			d := goodDigest
			if badDigest {
				d = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
			}
			_ = json.NewEncoder(w).Encode(ghRelease{
				TagName: "v1.99.0",
				Assets: []ghAsset{{
					Name:               "mihomo-linux-amd64-compatible-v1.99.0.gz",
					BrowserDownloadURL: "http://gh.invalid/download/mihomo.gz",
					Digest:             d,
				}},
			})
		case "/download/mihomo.gz":
			_, _ = w.Write(gzPayload)
		default:
			w.WriteHeader(404)
		}
	})

	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "bin"), 0755); err != nil {
		t.Fatal(err)
	}

	// Bad checksum must fail and leave bin/mihomo untouched
	badDigest = true
	err := Update(context.Background(), UpdateOpts{
		Home:       home,
		Target:     "mihomo",
		Arch:       "amd64",
		NoRestart:  true,
		APIBaseURL: "http://gh.invalid",
		HTTPClient: cl,
		Out:        io.Discard,
	})
	if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(home, "bin", "mihomo")); statErr == nil {
		t.Fatal("tampered binary should not be installed")
	}

	// Good checksum installs cleanly
	badDigest = false
	var logBuf bytes.Buffer
	if err := Update(context.Background(), UpdateOpts{
		Home:       home,
		Target:     "mihomo",
		Arch:       "amd64",
		NoRestart:  true,
		APIBaseURL: "http://gh.invalid",
		HTTPClient: cl,
		Out:        &logBuf,
	}); err != nil {
		t.Fatalf("valid update failed: %v", err)
	}
	if got := KernelVersion(home, "mihomo"); !strings.Contains(got, "v1.99.0") {
		t.Fatalf("unexpected installed version: %q", got)
	}
}

func TestUpdateConcordTarGzWithSHA256SUMS(t *testing.T) {
	archive := makeTarGzBytes(t, map[string][]byte{
		"pkg/concord":             []byte("#!/bin/sh\necho 'concord 0.9.9'\n"),
		"pkg/libconcord_tsnet.so": []byte("dummy-so"),
	})
	sum := sha256.Sum256(archive)
	assetName := "concord-x86_64-unknown-linux-gnu.tar.gz"

	cl := mockClient(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/" + RepoConcord + "/releases/latest":
			_ = json.NewEncoder(w).Encode(ghRelease{
				TagName: "v0.9.9",
				Assets: []ghAsset{
					{Name: assetName, BrowserDownloadURL: "http://gh.invalid/dl/" + assetName},
					{Name: "SHA256SUMS", BrowserDownloadURL: "http://gh.invalid/dl/SHA256SUMS"},
				},
			})
		case "/dl/" + assetName:
			_, _ = w.Write(archive)
		case "/dl/SHA256SUMS":
			_, _ = w.Write([]byte(hex.EncodeToString(sum[:]) + "  " + assetName + "\n"))
		default:
			w.WriteHeader(404)
		}
	})

	home := t.TempDir()
	if err := Update(context.Background(), UpdateOpts{
		Home:       home,
		Target:     "concord",
		Arch:       "amd64",
		LibcMode:   "gnu",
		NoRestart:  true,
		APIBaseURL: "http://gh.invalid",
		HTTPClient: cl,
		Out:        io.Discard,
	}); err != nil {
		t.Fatalf("concord update failed: %v", err)
	}
	if got := KernelVersion(home, "concord"); !strings.Contains(got, "0.9.9") {
		t.Fatalf("unexpected concord version: %q", got)
	}
	if _, err := os.Stat(filepath.Join(home, "bin", "concord", "libconcord_tsnet.so")); err != nil {
		t.Fatalf("missing libconcord_tsnet.so: %v", err)
	}
}
