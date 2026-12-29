package setup

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"oatproxy.local/oatctl/assets"
	"oatproxy.local/oatctl/internal/common"
	"oatproxy.local/oatctl/internal/web"
)

type InitOpts struct {
	Home        string
	PublicIP    string
	ProxyPort   string
	WebPort     string
	WebTLSMode  string
	SNI         string
	HY2Pass     string
	TrojanPass  string
	StatsSecret string
	WebUser     string
	WebPass     string
	Force       bool
	Out         io.Writer
}

func randURLSafe(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func randHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func fileNonEmpty(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir() && st.Size() > 0
}

func generateProxyCert(sni, crtPath, keyPath string) (string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: sni},
		DNSNames:              []string{sni},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := common.WriteFileAtomic(crtPath, certPEM, 0640); err != nil {
		return "", err
	}
	if err := common.WriteFileAtomic(keyPath, keyPEM, 0640); err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

func certPinFromPEM(crtPath string) string {
	raw, err := os.ReadFile(crtPath)
	if err != nil {
		return ""
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return ""
	}
	sum := sha256.Sum256(blk.Bytes)
	return hex.EncodeToString(sum[:])
}

func Init(ctx context.Context, o InitOpts) error {
	if o.Home == "" {
		o.Home = common.ResolveHome()
	}
	if o.ProxyPort == "" {
		o.ProxyPort = common.DefaultProxyPort
	}
	if o.WebPort == "" {
		o.WebPort = "443"
	}
	if o.WebTLSMode == "" {
		o.WebTLSMode = "auto"
	}
	if o.SNI == "" {
		o.SNI = common.DefaultSNI
	}
	if o.WebUser == "" {
		o.WebUser = "admin"
	}
	out := o.Out
	if out == nil {
		out = os.Stdout
	}

	proxyDir := filepath.Join(o.Home, "config", "proxy")
	webDir := filepath.Join(o.Home, "config", "web")
	stateWebDir := filepath.Join(o.Home, "state", "web")
	for _, d := range []string{proxyDir, webDir, stateWebDir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			return err
		}
	}

	usersPath := filepath.Join(stateWebDir, "users.json")
	usersErr := web.ValidateUsersFile(usersPath)
	if usersErr != nil && !os.IsNotExist(usersErr) {
		return fmt.Errorf("web accounts: %w", usersErr)
	}

	generatedAny := false
	var printedHY2, printedTrojan, printedWebPass string

	// 1. Proxy ECDSA self-signed certificate
	crtPath := filepath.Join(proxyDir, "server.crt")
	keyPath := filepath.Join(proxyDir, "server.key")
	if o.Force || !fileNonEmpty(crtPath) || !fileNonEmpty(keyPath) {
		if _, err := generateProxyCert(o.SNI, crtPath, keyPath); err != nil {
			return fmt.Errorf("generate proxy TLS cert: %w", err)
		}
		generatedAny = true
	}

	// 2. Loopback stats API secret
	secretPath := filepath.Join(proxyDir, "stats.secret")
	statsSecret := strings.TrimSpace(o.StatsSecret)
	if o.Force || !fileNonEmpty(secretPath) {
		if statsSecret == "" {
			var err error
			statsSecret, err = randHex(32)
			if err != nil {
				return err
			}
		}
		if err := common.WriteFileAtomic(secretPath, []byte(statsSecret+"\n"), 0600); err != nil {
			return err
		}
		generatedAny = true
	} else {
		raw, err := os.ReadFile(secretPath)
		if err != nil {
			return err
		}
		statsSecret = strings.TrimSpace(string(raw))
	}

	// 3. Proxy configs (config.yaml + sing-box.json)
	clashPath := filepath.Join(proxyDir, "config.yaml")
	sbPath := filepath.Join(proxyDir, "sing-box.json")
	if o.Force || !fileNonEmpty(clashPath) || !fileNonEmpty(sbPath) {
		hy2 := o.HY2Pass
		if hy2 == "" {
			var err error
			hy2, err = randURLSafe(32)
			if err != nil {
				return err
			}
		}
		trojan := o.TrojanPass
		if trojan == "" {
			var err error
			trojan, err = randURLSafe(32)
			if err != nil {
				return err
			}
		}
		printedHY2 = hy2
		printedTrojan = trojan

		repl := strings.NewReplacer(
			"__PROXY_PORT__", o.ProxyPort,
			"__HY2_PASSWORD__", hy2,
			"__TROJAN_PASSWORD__", trojan,
			"__STATS_SECRET__", statsSecret,
		)
		if o.Force || !fileNonEmpty(clashPath) {
			tmpl, err := assets.Templates.ReadFile("templates/config.yaml.tmpl")
			if err != nil {
				return err
			}
			if err := common.WriteFileAtomic(clashPath, []byte(repl.Replace(string(tmpl))), 0640); err != nil {
				return err
			}
		}
		if o.Force || !fileNonEmpty(sbPath) {
			tmpl, err := assets.Templates.ReadFile("templates/sing-box.json.tmpl")
			if err != nil {
				return err
			}
			if err := common.WriteFileAtomic(sbPath, []byte(repl.Replace(string(tmpl))), 0640); err != nil {
				return err
			}
		}
		generatedAny = true
	}

	// 4. Web public.env
	envPath := filepath.Join(webDir, "public.env")
	publicIP := strings.TrimSpace(o.PublicIP)
	if o.Force || !fileNonEmpty(envPath) {
		if publicIP == "" {
			publicIP = common.DetectPublicIP(ctx)
		}
		tmpl, err := assets.Templates.ReadFile("templates/public.env.tmpl")
		if err != nil {
			return err
		}
		repl := strings.NewReplacer(
			"__PUBLIC_IP__", publicIP,
			"__WEB_PORT__", o.WebPort,
			"__WEB_TLS_MODE__", o.WebTLSMode,
			"__PROXY_PORT__", o.ProxyPort,
		)
		if err := common.WriteFileAtomic(envPath, []byte(repl.Replace(string(tmpl))), 0644); err != nil {
			return err
		}
		generatedAny = true
	} else if publicIP == "" {
		publicIP = common.ReadEnvFile(envPath)["PUBLIC_IP"]
	}

	// 5. Seed the Web admin only on first use or an explicit reset
	if o.Force || os.IsNotExist(usersErr) {
		webPass := o.WebPass
		if webPass == "" {
			var err error
			webPass, err = randURLSafe(18)
			if err != nil {
				return err
			}
		}
		printedWebPass = webPass
		if err := web.EnsureAdminUser(usersPath, o.WebUser, webPass); err != nil {
			return fmt.Errorf("seed admin user: %w", err)
		}
		generatedAny = true
	}

	if generatedAny {
		pin := certPinFromPEM(crtPath)
		hostDisp := publicIP
		if hostDisp == "" {
			hostDisp = "<set PUBLIC_IP>"
		}
		fmt.Fprintln(out, "================================================================")
		fmt.Fprintf(out, "%s initial configuration generated in %s\n", common.ProductName, filepath.Join(o.Home, "config"))
		fmt.Fprintf(out, "  Server / Host   : %s\n", hostDisp)
		fmt.Fprintf(out, "  Proxy Port      : %s (UDP Hysteria 2 + TCP Trojan)\n", o.ProxyPort)
		fmt.Fprintf(out, "  TLS SNI         : %s\n", o.SNI)
		fmt.Fprintf(out, "  TLS SHA-256 Pin : %s\n", pin)
		if printedHY2 != "" {
			fmt.Fprintf(out, "  HY2 Password    : %s\n", printedHY2)
		}
		if printedTrojan != "" {
			fmt.Fprintf(out, "  Trojan Password : %s\n", printedTrojan)
		}
		if printedWebPass != "" {
			if o.WebPort == "443" {
				fmt.Fprintf(out, "  Web Dashboard   : https://%s/\n", hostDisp)
			} else {
				fmt.Fprintf(out, "  Web Dashboard   : https://%s:%s/\n", hostDisp, o.WebPort)
			}
			fmt.Fprintf(out, "  Web Login       : %s / %s\n", o.WebUser, printedWebPass)
		}
		fmt.Fprintln(out, "================================================================")
	}
	return nil
}

func RunInitCLI(args []string) int {
	opts := InitOpts{
		Home:       common.ResolveHome(),
		PublicIP:   os.Getenv("OAT_PUBLIC_IP"),
		ProxyPort:  common.EnvOr("OAT_PROXY_PORT", common.DefaultProxyPort),
		WebPort:    common.EnvOr("OAT_WEB_PORT", "443"),
		WebTLSMode: common.EnvOr("OAT_WEB_TLS_MODE", "auto"),
		SNI:        os.Getenv("OAT_SNI"),
		HY2Pass:    os.Getenv("OAT_HY2_PASSWORD"),
		TrojanPass: os.Getenv("OAT_TROJAN_PASSWORD"),
		WebUser:    common.EnvOr("OAT_WEB_USER", "admin"),
		WebPass:    os.Getenv("OAT_WEB_PASSWORD"),
	}
	for i := 0; i < len(args); i++ {
		next := func(flag string) (string, bool) {
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "Missing value for %s\n", flag)
				return "", false
			}
			i++
			return args[i], true
		}
		switch args[i] {
		case "--dir":
			v, ok := next("--dir")
			if !ok {
				return 2
			}
			opts.Home = v
		case "--ip":
			v, ok := next("--ip")
			if !ok {
				return 2
			}
			opts.PublicIP = v
		case "--proxy-port":
			v, ok := next("--proxy-port")
			if !ok {
				return 2
			}
			opts.ProxyPort = v
		case "--web-port":
			v, ok := next("--web-port")
			if !ok {
				return 2
			}
			opts.WebPort = v
		case "--tls":
			v, ok := next("--tls")
			if !ok {
				return 2
			}
			opts.WebTLSMode = v
		case "--sni":
			v, ok := next("--sni")
			if !ok {
				return 2
			}
			opts.SNI = v
		case "--hy2-pass":
			v, ok := next("--hy2-pass")
			if !ok {
				return 2
			}
			opts.HY2Pass = v
		case "--trojan-pass":
			v, ok := next("--trojan-pass")
			if !ok {
				return 2
			}
			opts.TrojanPass = v
		case "--web-user":
			v, ok := next("--web-user")
			if !ok {
				return 2
			}
			opts.WebUser = v
		case "--web-pass":
			v, ok := next("--web-pass")
			if !ok {
				return 2
			}
			opts.WebPass = v
		case "--force":
			opts.Force = true
		case "-h", "--help":
			fmt.Printf(`Usage: oatctl init [options]

Idempotently initialize missing proxy configs, self-signed TLS certs,
and API secrets in config/. Web accounts live in state/web/users.json.

Options:
  --dir <PATH>            Target %s directory
  --ip <HOST_OR_IP>       Public IPv4, LAN IP, or domain for oatweb
  --proxy-port <PORT>     Proxy inbound port for HY2 + Trojan (default: 8443)
  --web-port <PORT>       Web HTTPS port (default: 443)
  --tls <mode>            Web TLS mode: auto | acme | self-signed (default: auto)
  --sni <DNS_NAME>        Proxy self-signed certificate SNI (default: %[2]s)
  --hy2-pass <PASS>       Hysteria 2 password (default: random)
  --trojan-pass <PASS>    Trojan password (default: random)
  --web-user <USER>       Initial Web admin username (default: admin)
  --web-pass <PASS>       Initial Web admin password (default: random)
  --force                 Overwrite existing configs and regenerate secrets
`, common.ProductName, common.DefaultSNI)
			return 0
		default:
			fmt.Fprintf(os.Stderr, "Unknown option: %s\n", args[i])
			return 2
		}
	}
	if err := Init(context.Background(), opts); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		return 1
	}
	return 0
}
