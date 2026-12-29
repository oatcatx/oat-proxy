package setup

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"oatproxy.local/oatctl/internal/common"
	"oatproxy.local/oatctl/internal/web"
)

var requiredConfig = []string{
	"config/proxy/config.yaml", "config/proxy/sing-box.json",
	"config/proxy/server.crt", "config/proxy/server.key", "config/proxy/stats.secret",
	"config/web/public.env", "state/web/users.json",
}

func checkConfig(home string) error {
	for _, name := range requiredConfig {
		st, err := os.Lstat(filepath.Join(home, name))
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() || st.Size() == 0 {
			return fmt.Errorf("invalid or empty %s", name)
		}
	}
	return web.ValidateUsersFile(filepath.Join(home, "state/web/users.json"))
}

func readBackup(archive, stage string) (manifest, error) {
	var m manifest
	f, err := os.Open(archive)
	if err != nil {
		return m, err
	}
	defer f.Close()
	hash := sha256.New()
	gz, err := gzip.NewReader(io.TeeReader(f, hash))
	if err != nil {
		return m, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	seen := map[string]bool{}
	var total int64
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return m, err
		}
		name, ok := strings.CutPrefix(strings.TrimSuffix(h.Name, "/"), archiveRoot)
		binary := slices.Contains(offlineFiles, name)
		data := name == "config" || name == "state" || strings.HasPrefix(name, "config/") || strings.HasPrefix(name, "state/")
		if !ok || !fs.ValidPath(name) || strings.Contains(name, "\\") || (!binary && !data && name != "manifest.json") || seen[name] {
			return m, fmt.Errorf("invalid or duplicate backup entry %q", h.Name)
		}
		seen[name] = true
		if len(seen) > maxArchiveEntries || h.Size < 0 || h.Size > maxArchiveBytes-total || (name == "manifest.json" && h.Size > 65536) {
			return m, fmt.Errorf("backup exceeds extraction limits")
		}
		total += h.Size
		// The stage is a new private directory
		// Never create links, devices or archive-supplied ownership and permission bits, even for full backups
		p := filepath.Join(stage, name)
		switch h.Typeflag {
		case tar.TypeDir:
			if !data {
				return m, fmt.Errorf("invalid directory %s", name)
			}
			if err := os.MkdirAll(p, 0700); err != nil {
				return m, err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
				return m, err
			}
			mode := os.FileMode(0600)
			if binary && !strings.HasSuffix(name, ".so") {
				mode = 0755
			}
			out, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if err != nil {
				return m, err
			}
			_, err = io.CopyN(out, tr, h.Size)
			if e := out.Close(); err == nil {
				err = e
			}
			if err != nil {
				return m, err
			}
		default:
			return m, fmt.Errorf("unsupported backup entry type for %q", name)
		}
	}
	// Read through the gzip trailer to verify its CRC and the complete sidecar digest
	if n, err := io.Copy(io.Discard, io.LimitReader(gz, 1)); err != nil || n != 0 {
		return m, fmt.Errorf("corrupt or trailing backup data")
	}
	if raw, err := os.ReadFile(archive + ".sha256"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) == 0 || !strings.EqualFold(fields[0], hex.EncodeToString(hash.Sum(nil))) {
			return m, fmt.Errorf("SHA-256 mismatch")
		}
	} else if !os.IsNotExist(err) {
		return m, err
	}
	raw, err := os.ReadFile(filepath.Join(stage, "manifest.json"))
	if err != nil {
		return m, fmt.Errorf("missing backup manifest: %w", err)
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, err
	}
	if m.Format != archiveFormat || m.OS == "" || m.Arch == "" || m.Created.IsZero() {
		return m, fmt.Errorf("unsupported or incomplete backup manifest")
	}
	if m.Kernel != "none" && !slices.Contains(common.Kernels, m.Kernel) {
		return m, fmt.Errorf("invalid active kernel %q", m.Kernel)
	}
	for _, name := range offlineFiles {
		if seen[name] && !m.Full {
			return m, fmt.Errorf("portable archive contains binaries")
		}
		if m.Full && !strings.HasSuffix(name, ".so") && !fileNonEmpty(filepath.Join(stage, name)) {
			return m, fmt.Errorf("missing offline file %s", name)
		}
	}
	if err := checkConfig(stage); err != nil {
		return m, err
	}
	return m, nil
}

func (m manifest) native() bool { return m.Full && m.OS == runtime.GOOS && m.Arch == runtime.GOARCH }

func publishEntry(stage, home, p string) error {
	target := filepath.Join(home, p)
	if p == "config" || p == "state" {
		// os.Remove refuses non-empty directories
		if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return os.Rename(filepath.Join(stage, p), target)
}

// Only publish after the entire archive has been checked
// A preinstalled native launcher and collector take precedence over bundled copies
func restoreArchive(home, archive string) (manifest, error) {
	var m manifest
	if err := os.MkdirAll(home, 0755); err != nil {
		return m, err
	}
	stage, err := os.MkdirTemp(home, ".restore-*")
	if err != nil {
		return m, err
	}
	defer os.RemoveAll(stage)
	m, err = readBackup(archive, stage)
	if err != nil {
		return m, err
	}

	if !m.native() && !fileNonEmpty(filepath.Join(home, monitorPath)) {
		return m, fmt.Errorf("need native %s/%s bin/oatop first (use install.sh --restore with native builds or --repo)", runtime.GOOS, runtime.GOARCH)
	}
	paths := []string{"config", "state"}
	if m.native() {
		for _, p := range offlineFiles {
			if (p == "bin/oatctl" || p == monitorPath) && fileNonEmpty(filepath.Join(home, p)) {
				continue
			}
			if fileNonEmpty(filepath.Join(stage, p)) {
				paths = append(paths, p)
			}
		}
	}
	for _, dir := range []string{"bin", "bin/concord"} {
		st, err := os.Lstat(filepath.Join(home, dir))
		if err == nil && !st.IsDir() {
			return m, fmt.Errorf("unsafe target directory %s", dir)
		}
		if err != nil && !os.IsNotExist(err) {
			return m, err
		}
	}
	for _, p := range paths {
		target := filepath.Join(home, p)
		if st, err := os.Lstat(target); err == nil {
			if st.IsDir() && (p == "config" || p == "state") {
				if entries, e := os.ReadDir(target); e == nil && len(entries) == 0 {
					continue
				}
			}
			return m, fmt.Errorf("refusing to overwrite %s, restore to a fresh --dir", target)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return m, err
		}
	}
	if err := os.MkdirAll(filepath.Join(home, "bin", "concord"), 0755); err != nil {
		return m, err
	}
	var moved []string
	for _, p := range paths {
		err := publishEntry(stage, home, p)
		if err != nil {
			for _, done := range moved {
				err = errors.Join(err, os.Rename(filepath.Join(home, done), filepath.Join(stage, done)))
			}
			return m, err
		}
		moved = append(moved, p)
	}
	return m, nil
}
