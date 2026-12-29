package setup

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"oatproxy.local/oatctl/internal/common"
	"oatproxy.local/oatctl/internal/kernel"
)

const archiveRoot = "oat-proxy/"
const monitorPath = "bin/oatop"
const archiveFormat = 2
const maxArchiveBytes int64 = 8 << 30
const maxArchiveEntries = 100000

type manifest struct {
	Format  int       `json:"format"`
	Version string    `json:"version"`
	Created time.Time `json:"created"`
	OS      string    `json:"os"`
	Arch    string    `json:"arch"`
	Kernel  string    `json:"kernel"`
	Full    bool      `json:"full"`
}

type PackOpts struct {
	Home, OutPath, Version string
	Full                   bool
}

// Only these regular files are needed for an offline installation
// The installer recreates aliases, service units and the embedded dashboard
var offlineFiles = []string{
	"bin/oatctl", monitorPath, "bin/mihomo", "bin/sing-box",
	"bin/concord/concord", "bin/concord/libconcord_tsnet.so",
}

func writeArchive(w io.Writer, o PackOpts, m manifest) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: archiveRoot + "manifest.json", Mode: 0600, Size: int64(len(raw)), ModTime: m.Created}); err != nil {
		return err
	}
	if _, err := tw.Write(raw); err != nil {
		return err
	}

	entries, remaining := 1, maxArchiveBytes-int64(len(raw))
	add := func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.HasPrefix(d.Name(), "._") || strings.HasPrefix(d.Name(), ".oat-tmp-") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(o.Home, p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return fmt.Errorf("unsupported backup entry %s (only files and directories are allowed)", rel)
		}
		if strings.Contains(rel, "\\") {
			return fmt.Errorf("unsupported backup filename %q", rel)
		}
		h, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		entries++
		if entries > maxArchiveEntries || h.Size > remaining {
			return fmt.Errorf("backup exceeds extraction limits")
		}
		remaining -= h.Size
		h.Name = archiveRoot + filepath.ToSlash(rel)
		h.Uid, h.Gid, h.Uname, h.Gname = 0, 0, "", ""
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		// Read the length recorded in the header even if a journal grows
		_, err = io.CopyN(tw, f, h.Size)
		return err
	}
	for _, dir := range []string{"config", "state"} {
		if err := filepath.WalkDir(filepath.Join(o.Home, dir), add); err != nil {
			return err
		}
	}
	if o.Full {
		for _, name := range offlineFiles {
			p := filepath.Join(o.Home, name)
			info, err := os.Lstat(p)
			if os.IsNotExist(err) && strings.HasSuffix(name, ".so") {
				continue
			}
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() || info.Size() == 0 {
				return fmt.Errorf("expected nonempty regular binary %s", name)
			}
			if err := add(p, fs.FileInfoToDirEntry(info), nil); err != nil {
				return err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func Pack(o PackOpts) (string, string, error) {
	home, err := filepath.Abs(o.Home)
	if err != nil {
		return "", "", err
	}
	o.Home = home
	if err := checkConfig(home); err != nil {
		return "", "", err
	}
	m := manifest{
		Format: archiveFormat, Version: o.Version, Created: time.Now().UTC(),
		OS: runtime.GOOS, Arch: runtime.GOARCH, Kernel: kernel.ActiveCore(home, ""), Full: o.Full,
	}
	if m.Version == "" {
		m.Version = "dev"
	}
	if o.OutPath == "" {
		suffix := ""
		if o.Full {
			suffix = "-full"
		}
		o.OutPath = filepath.Join(filepath.Dir(home), fmt.Sprintf("%s-bundle%s-%s.tar.gz", filepath.Base(home), suffix, m.Created.Format("20060102-150405")))
	}
	if strings.ContainsAny(o.OutPath, "\r\n\\") {
		return "", "", fmt.Errorf("invalid archive name")
	}
	dir := filepath.Dir(o.OutPath)
	destDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", "", err
	}
	destDir, err = filepath.Abs(destDir)
	if err != nil {
		return "", "", err
	}
	for _, d := range []string{"config", "state", "bin"} {
		if src, err := filepath.EvalSymlinks(filepath.Join(home, d)); err == nil {
			if rel, err := filepath.Rel(src, destDir); err == nil && filepath.IsLocal(rel) {
				return "", "", fmt.Errorf("write backups outside %s", src)
			}
		}
	}
	// Never truncate an old backup on an incomplete write or follow an output symlink
	f, err := os.CreateTemp(dir, ".oat-backup-*")
	if err != nil {
		return "", "", err
	}
	defer os.Remove(f.Name())
	hash := sha256.New()
	err = writeArchive(io.MultiWriter(f, hash), o, m)
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return "", "", err
	}
	sum := hex.EncodeToString(hash.Sum(nil))
	if err := os.Rename(f.Name(), o.OutPath); err != nil {
		return "", "", err
	}
	err = common.WriteFileAtomic(o.OutPath+".sha256", []byte(sum+"  "+filepath.Base(o.OutPath)+"\n"), 0600)
	return o.OutPath, sum, err
}

func RunPackCLI(args []string, version string) int {
	opts := PackOpts{Home: common.ResolveHome(), Version: version}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--full":
			opts.Full = true
		case "--dir":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "Missing --dir path")
				return 2
			}
			i++
			opts.Home = args[i]
		case "-h", "--help":
			fmt.Print(`Usage: sudo oatctl pack [--dir PATH] [--full] [output.tar.gz]

Default: portable config, state and manifest for any supported CPU.
--full: also include oatctl, oatop and proxy binaries for offline restore.
Keep the archive private. It contains credentials and TLS private keys.
`)
			return 0
		default:
			if strings.HasPrefix(args[i], "-") || opts.OutPath != "" {
				fmt.Fprintf(os.Stderr, "Unexpected argument: %s\n", args[i])
				return 2
			}
			opts.OutPath = args[i]
		}
	}
	if os.Geteuid() != 0 {
		if err := common.ReexecWithSudo("pack", args); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	out, sum, err := Pack(opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Backup failed:", err)
		return 1
	}
	uid, e1 := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, e2 := strconv.Atoi(os.Getenv("SUDO_GID"))
	if e1 == nil && e2 == nil {
		for _, p := range []string{out, out + ".sha256"} {
			if err := os.Lchown(p, uid, gid); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
		}
	}
	fmt.Printf("Created %s\nSHA-256: %s\nKeep this private. Copy both the archive and .sha256 file to the destination.\n", out, sum)
	fmt.Printf("On the target with native %s binaries: sudo oatctl install --restore %q\n", common.ProductName, filepath.Base(out))
	return 0
}
