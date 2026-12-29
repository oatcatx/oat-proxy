package kernel

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"oatproxy.local/oatctl/internal/common"
)

const (
	RepoConcord = "concord-net/concord"
	RepoMihomo  = "MetaCubeX/mihomo"
	RepoSingBox = "SagerNet/sing-box"
)

type UpdateOpts struct {
	Home       string
	Target     string // concord | mihomo | sing-box | all
	Tag        string
	NoRestart  bool
	LibcMode   string // auto | gnu | musl
	Arch       string // amd64 | arm64 (default: runtime.GOARCH)
	SockPath   string
	APIBaseURL string // override for tests (default: https://api.github.com)
	HTTPClient *http.Client
	Out        io.Writer
}

type ghRelease struct {
	TagName string    `json:"tag_name"`
	Assets  []ghAsset `json:"assets"`
}

type ghAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Digest             string `json:"digest"`
}

func DetectLibc() string {
	out, err := exec.Command("ldd", "--version").CombinedOutput()
	if err == nil {
		lower := strings.ToLower(string(out))
		if strings.Contains(lower, "glibc") || strings.Contains(lower, "gnu libc") {
			return "gnu"
		}
	}
	if matches, _ := filepath.Glob("/lib/ld-musl-*.so.1"); len(matches) > 0 {
		return "musl"
	}
	return "gnu"
}

func (o *UpdateOpts) client() *http.Client {
	if o.HTTPClient != nil {
		return o.HTTPClient
	}
	return &http.Client{Timeout: 5 * time.Minute}
}

func (o *UpdateOpts) out() io.Writer {
	if o.Out != nil {
		return o.Out
	}
	return os.Stdout
}

func (o *UpdateOpts) apiBase() string {
	if o.APIBaseURL != "" {
		return strings.TrimRight(o.APIBaseURL, "/")
	}
	return "https://api.github.com"
}

func (o *UpdateOpts) fetchRelease(ctx context.Context, repo, tag string) (*ghRelease, error) {
	url := fmt.Sprintf("%s/repos/%s/releases/latest", o.apiBase(), repo)
	if tag != "" {
		url = fmt.Sprintf("%s/repos/%s/releases/tags/%s", o.apiBase(), repo, tag)
	}
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", common.UserAgent)
	if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := o.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API %s returned HTTP %d", url, resp.StatusCode)
	}
	var rel ghRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

func (o *UpdateOpts) downloadTo(ctx context.Context, url, dst string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", common.UserAgent)
	if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := o.client().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s returned HTTP %d", url, resp.StatusCode)
	}
	f, err := os.Create(dst)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), resp.Body)
	closeErr := f.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (o *UpdateOpts) lookupSHA256FromSums(ctx context.Context, rel *ghRelease, fileName string) string {
	for _, a := range rel.Assets {
		if a.Name != "SHA256SUMS" {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, "GET", a.BrowserDownloadURL, nil)
		if err != nil {
			return ""
		}
		req.Header.Set("User-Agent", common.UserAgent)
		resp, err := o.client().Do(req)
		if err != nil {
			return ""
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return ""
		}
		for _, line := range strings.Split(string(body), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				name := strings.TrimPrefix(fields[1], "*")
				if name == fileName {
					return fields[0]
				}
			}
		}
	}
	return ""
}

func verifyDigest(fileName, got, expected string, out io.Writer) error {
	expected = strings.TrimSpace(strings.TrimPrefix(expected, "sha256:"))
	if expected == "" || expected == "null" {
		return nil
	}
	if !strings.EqualFold(got, expected) {
		return fmt.Errorf("SHA-256 mismatch for %s: expected %s, got %s", fileName, expected, got)
	}
	fmt.Fprintf(out, "  SHA-256 verified: %s\n", got)
	return nil
}

func matchAsset(assets []ghAsset, patterns ...string) (ghAsset, bool) {
	for _, pat := range patterns {
		re := regexp.MustCompile(pat)
		for _, a := range assets {
			if re.MatchString(a.Name) {
				return a, true
			}
		}
	}
	return ghAsset{}, false
}

func extractTarGzFiles(archivePath, dstDir string, wanted map[string]bool) (map[string]string, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	found := make(map[string]string)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		base := filepath.Base(hdr.Name)
		if !wanted[base] {
			continue
		}
		outPath := filepath.Join(dstDir, base)
		out, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
		if err != nil {
			return nil, err
		}
		if _, err := io.Copy(out, io.LimitReader(tr, 256<<20)); err != nil {
			_ = out.Close()
			return nil, err
		}
		if err := out.Close(); err != nil {
			return nil, err
		}
		found[base] = outPath
	}
	return found, nil
}

func extractGzipFile(archivePath, dstPath string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, io.LimitReader(gz, 256<<20)); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func Update(ctx context.Context, o UpdateOpts) error {
	if o.Home == "" {
		o.Home = common.ResolveHome()
	}
	if o.Arch == "" {
		arch, err := common.GoArch()
		if err != nil {
			return err
		}
		o.Arch = arch
	}
	if o.Target == "" {
		o.Target = "all"
	}
	if o.Target == "all" {
		if o.Tag != "" {
			return errors.New("--version can only be used with a single kernel (concord, mihomo, or sing-box)")
		}
		var failed []string
		for _, k := range common.Kernels {
			sub := o
			sub.Target = k
			if err := updateOne(ctx, sub); err != nil {
				fmt.Fprintf(o.out(), "[%s] ERROR: %v\n", k, err)
				failed = append(failed, k)
			}
		}
		if len(failed) > 0 {
			return fmt.Errorf("failed to update: %s", strings.Join(failed, ", "))
		}
		return nil
	}
	norm, ok := common.NormalizeKernel(o.Target)
	if !ok {
		return fmt.Errorf("unknown kernel %q (choose concord, mihomo, sing-box, or all)", o.Target)
	}
	o.Target = norm
	return updateOne(ctx, o)
}

func updateOne(ctx context.Context, o UpdateOpts) error {
	switch o.Target {
	case "concord":
		return updateConcord(ctx, o)
	case "mihomo":
		return updateMihomo(ctx, o)
	case "sing-box":
		return updateSingBox(ctx, o)
	default:
		return fmt.Errorf("unknown kernel: %s", o.Target)
	}
}

func updateConcord(ctx context.Context, o UpdateOpts) error {
	rustArch, err := common.RustArch(o.Arch)
	if err != nil {
		return err
	}
	libc := o.LibcMode
	if libc == "" || libc == "auto" {
		libc = DetectLibc()
	}
	fallback := "gnu"
	if libc == "gnu" {
		fallback = "musl"
	}
	oldVer := KernelVersion(o.Home, "concord")
	fmt.Fprintf(o.out(), "[concord] Fetching release metadata from github.com/%s (linux-%s-%s) ...\n", RepoConcord, rustArch, libc)
	rel, err := o.fetchRelease(ctx, RepoConcord, o.Tag)
	if err != nil {
		return err
	}
	asset, ok := matchAsset(rel.Assets,
		fmt.Sprintf(`%s-unknown-linux-%s\.tar\.gz$`, rustArch, libc),
		fmt.Sprintf(`%s-unknown-linux-%s\.tar\.gz$`, rustArch, fallback),
	)
	if !ok {
		return fmt.Errorf("no matching Linux %s release asset found for concord (%s)", rustArch, rel.TagName)
	}

	tmp, err := os.MkdirTemp("", "oatkernel-concord-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	archive := filepath.Join(tmp, asset.Name)
	fmt.Fprintf(o.out(), "  Downloading %s (%s) ...\n", asset.Name, rel.TagName)
	gotHash, err := o.downloadTo(ctx, asset.BrowserDownloadURL, archive)
	if err != nil {
		return err
	}
	wantHash := asset.Digest
	if wantHash == "" {
		wantHash = o.lookupSHA256FromSums(ctx, rel, asset.Name)
	}
	if err := verifyDigest(asset.Name, gotHash, wantHash, o.out()); err != nil {
		return err
	}

	found, err := extractTarGzFiles(archive, tmp, map[string]bool{
		"concord":             true,
		"libconcord_tsnet.so": true,
	})
	if err != nil {
		return err
	}
	newBin, ok := found["concord"]
	if !ok {
		return errors.New("concord binary not found in archive")
	}
	verOut, err := exec.Command(newBin, "--version").Output()
	if err != nil {
		return fmt.Errorf("concord binary failed version check: %w", err)
	}
	newVer, _, _ := strings.Cut(strings.TrimSpace(string(verOut)), "\n")
	if newVer == "" {
		return errors.New("concord binary returned empty version")
	}
	fmt.Fprintf(o.out(), "  Verified binary: %s\n", newVer)

	wasActive := !o.NoRestart && ActiveCore(o.Home, o.SockPath) == "concord"
	concordDir := filepath.Join(o.Home, "bin", "concord")
	concordBin := filepath.Join(concordDir, "concord")
	concordSO := filepath.Join(concordDir, "libconcord_tsnet.so")
	if err := os.MkdirAll(concordDir, 0755); err != nil {
		return err
	}

	bakBin := filepath.Join(tmp, "concord.bak")
	bakSO := filepath.Join(tmp, "libconcord_tsnet.so.bak")
	hasBak := common.CopyFileAtomic(concordBin, bakBin, 0755) == nil
	hasBakSO := common.CopyFileAtomic(concordSO, bakSO, 0644) == nil

	if err := common.CopyFileAtomic(newBin, concordBin, 0755); err != nil {
		return err
	}
	if newSO, ok := found["libconcord_tsnet.so"]; ok {
		if err := common.CopyFileAtomic(newSO, concordSO, 0644); err != nil {
			return err
		}
	}

	if wasActive {
		fmt.Fprintln(o.out(), "  Restarting active concord ...")
		if err := RestartActive(ctx, o.Home, "concord", o.SockPath); err != nil {
			fmt.Fprintln(o.out(), "ERROR: Updated concord failed health check! Rolling back ...")
			if hasBak {
				_ = common.CopyFileAtomic(bakBin, concordBin, 0755)
				if hasBakSO {
					_ = common.CopyFileAtomic(bakSO, concordSO, 0644)
				}
				_ = RestartActive(ctx, o.Home, "concord", o.SockPath)
			}
			return err
		}
	}
	fmt.Fprintf(o.out(), "[concord] Updated: %s -> %s (%s)\n", oldVer, newVer, rel.TagName)
	return nil
}

func updateMihomo(ctx context.Context, o UpdateOpts) error {
	oldVer := KernelVersion(o.Home, "mihomo")
	fmt.Fprintf(o.out(), "[mihomo] Fetching release metadata from github.com/%s ...\n", RepoMihomo)
	rel, err := o.fetchRelease(ctx, RepoMihomo, o.Tag)
	if err != nil {
		return err
	}
	var patterns []string
	if o.Arch == "amd64" {
		patterns = []string{
			`^mihomo-linux-amd64-compatible-v.*\.gz$`,
			`^mihomo-linux-amd64-v1-v.*\.gz$`,
			`^mihomo-linux-amd64-v.*\.gz$`,
		}
	} else {
		patterns = []string{`^mihomo-linux-arm64-v.*\.gz$`}
	}
	asset, ok := matchAsset(rel.Assets, patterns...)
	if !ok {
		return fmt.Errorf("no matching Linux %s release asset found for mihomo (%s)", o.Arch, rel.TagName)
	}

	tmp, err := os.MkdirTemp("", "oatkernel-mihomo-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	archive := filepath.Join(tmp, asset.Name)
	fmt.Fprintf(o.out(), "  Downloading %s (%s) ...\n", asset.Name, rel.TagName)
	gotHash, err := o.downloadTo(ctx, asset.BrowserDownloadURL, archive)
	if err != nil {
		return err
	}
	if err := verifyDigest(asset.Name, gotHash, asset.Digest, o.out()); err != nil {
		return err
	}

	newBin := filepath.Join(tmp, "mihomo")
	if err := extractGzipFile(archive, newBin); err != nil {
		return err
	}
	verOut, err := exec.Command(newBin, "-v").Output()
	if err != nil {
		return fmt.Errorf("mihomo binary failed version check: %w", err)
	}
	newVer, _, _ := strings.Cut(strings.TrimSpace(string(verOut)), "\n")
	fmt.Fprintf(o.out(), "  Verified binary: %s\n", newVer)

	cfgDir := filepath.Join(o.Home, "config", "proxy")
	clashCfg := filepath.Join(cfgDir, "config.yaml")
	if _, err := os.Stat(clashCfg); err == nil {
		cmd := exec.Command(newBin, "-t", "-d", cfgDir, "-f", clashCfg)
		cmd.Env = append(os.Environ(), "SAFE_PATHS="+cfgDir)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("config check failed: %s", firstErrLine(out, err))
		}
		fmt.Fprintf(o.out(), "  Config compatibility check passed (%s)\n", clashCfg)
	}

	wasActive := !o.NoRestart && ActiveCore(o.Home, o.SockPath) == "mihomo"
	dstBin := filepath.Join(o.Home, "bin", "mihomo")
	bakBin := filepath.Join(tmp, "mihomo.bak")
	hasBak := common.CopyFileAtomic(dstBin, bakBin, 0755) == nil

	if err := common.CopyFileAtomic(newBin, dstBin, 0755); err != nil {
		return err
	}
	if wasActive {
		fmt.Fprintln(o.out(), "  Restarting active mihomo ...")
		if err := RestartActive(ctx, o.Home, "mihomo", o.SockPath); err != nil {
			fmt.Fprintln(o.out(), "ERROR: Updated mihomo failed health check! Rolling back ...")
			if hasBak {
				_ = common.CopyFileAtomic(bakBin, dstBin, 0755)
				_ = RestartActive(ctx, o.Home, "mihomo", o.SockPath)
			}
			return err
		}
	}
	fmt.Fprintf(o.out(), "[mihomo] Updated: %s -> %s\n", oldVer, newVer)
	return nil
}

func updateSingBox(ctx context.Context, o UpdateOpts) error {
	oldVer := KernelVersion(o.Home, "sing-box")
	fmt.Fprintf(o.out(), "[sing-box] Fetching release metadata from github.com/%s ...\n", RepoSingBox)
	rel, err := o.fetchRelease(ctx, RepoSingBox, o.Tag)
	if err != nil {
		return err
	}
	asset, ok := matchAsset(rel.Assets, fmt.Sprintf(`^sing-box-.*-linux-%s\.tar\.gz$`, o.Arch))
	if !ok {
		return fmt.Errorf("no matching Linux %s release asset found for sing-box (%s)", o.Arch, rel.TagName)
	}

	tmp, err := os.MkdirTemp("", "oatkernel-sing-box-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	archive := filepath.Join(tmp, asset.Name)
	fmt.Fprintf(o.out(), "  Downloading %s (%s) ...\n", asset.Name, rel.TagName)
	gotHash, err := o.downloadTo(ctx, asset.BrowserDownloadURL, archive)
	if err != nil {
		return err
	}
	if err := verifyDigest(asset.Name, gotHash, asset.Digest, o.out()); err != nil {
		return err
	}

	found, err := extractTarGzFiles(archive, tmp, map[string]bool{"sing-box": true})
	if err != nil {
		return err
	}
	newBin, ok := found["sing-box"]
	if !ok {
		return errors.New("sing-box binary not found in archive")
	}
	verOut, err := exec.Command(newBin, "version").Output()
	if err != nil {
		return fmt.Errorf("sing-box binary failed version check: %w", err)
	}
	newVer, _, _ := strings.Cut(strings.TrimSpace(string(verOut)), "\n")
	fmt.Fprintf(o.out(), "  Verified binary: %s\n", newVer)

	cfgDir := filepath.Join(o.Home, "config", "proxy")
	sbCfg := filepath.Join(cfgDir, "sing-box.json")
	if _, err := os.Stat(sbCfg); err == nil {
		cmd := exec.Command(newBin, "check", "-c", sbCfg)
		cmd.Dir = cfgDir
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("config check failed: %s", firstErrLine(out, err))
		}
		fmt.Fprintf(o.out(), "  Config compatibility check passed (%s)\n", sbCfg)
	}

	wasActive := !o.NoRestart && ActiveCore(o.Home, o.SockPath) == "sing-box"
	dstBin := filepath.Join(o.Home, "bin", "sing-box")
	bakBin := filepath.Join(tmp, "sing-box.bak")
	hasBak := common.CopyFileAtomic(dstBin, bakBin, 0755) == nil

	if err := common.CopyFileAtomic(newBin, dstBin, 0755); err != nil {
		return err
	}
	if wasActive {
		fmt.Fprintln(o.out(), "  Restarting active sing-box ...")
		if err := RestartActive(ctx, o.Home, "sing-box", o.SockPath); err != nil {
			fmt.Fprintln(o.out(), "ERROR: Updated sing-box failed health check! Rolling back ...")
			if hasBak {
				_ = common.CopyFileAtomic(bakBin, dstBin, 0755)
				_ = RestartActive(ctx, o.Home, "sing-box", o.SockPath)
			}
			return err
		}
	}
	fmt.Fprintf(o.out(), "[sing-box] Updated: %s -> %s\n", oldVer, newVer)
	return nil
}
