package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"

	"oatproxy.local/oatctl/internal/common"
)

// TLS certificate manager supporting:
// - Public IPv4 on port 443: Let's Encrypt shortlived IP certificate via TLS-ALPN-01
// - Public domain on port 443: Let's Encrypt certificate via TLS-ALPN-01
// - Private/local VPS IP or non-443 port (or WEB_TLS_MODE=self-signed): persistent self-signed ECDSA cert
type issuer struct {
	addr, reverse, dir string
	isIP               bool
	mode               string // "acme" or "self-signed"
	active             atomic.Pointer[tls.Certificate]
	challenge          atomic.Pointer[tls.Certificate]
	renewing           atomic.Bool
	first              chan struct{}
}

func resolveTLSMode(addr, port, requested string) (mode string, isIP bool, reverse string, err error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", false, "", errors.New("missing PUBLIC_IP")
	}
	if addr == "*" {
		return "self-signed", false, "localhost", nil
	}
	req := strings.ToLower(strings.TrimSpace(requested))
	if req == "" {
		req = "auto"
	}
	ip := net.ParseIP(addr)
	if ip != nil {
		isIP = true
		if ip4 := ip.To4(); ip4 != nil {
			reverse = fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", ip4[3], ip4[2], ip4[1], ip4[0])
		}
		isPublicV4 := ip.To4() != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
		switch req {
		case "self-signed":
			return "self-signed", true, reverse, nil
		case "acme":
			if !isPublicV4 {
				return "", true, reverse, errors.New("ACME IP certificates require a public IPv4 address")
			}
			return "acme", true, reverse, nil
		case "auto":
			if isPublicV4 && (port == "" || port == "443") {
				return "acme", true, reverse, nil
			}
			return "self-signed", true, reverse, nil
		default:
			return "", true, reverse, fmt.Errorf("invalid WEB_TLS_MODE %q", requested)
		}
	}

	// Hostname / domain
	switch req {
	case "self-signed":
		return "self-signed", false, strings.ToLower(addr), nil
	case "acme":
		return "acme", false, strings.ToLower(addr), nil
	case "auto":
		if port == "" || port == "443" {
			return "acme", false, strings.ToLower(addr), nil
		}
		return "self-signed", false, strings.ToLower(addr), nil
	default:
		return "", false, "", fmt.Errorf("invalid WEB_TLS_MODE %q", requested)
	}
}

func newIssuer(addr, port, tlsMode, dir string) (*issuer, error) {
	mode, isIP, rev, err := resolveTLSMode(addr, port, tlsMode)
	if err != nil {
		return nil, err
	}
	c := &issuer{addr: addr, reverse: rev, dir: dir, isIP: isIP, mode: mode, first: make(chan struct{})}
	if data, err := os.ReadFile(filepath.Join(dir, "https.pem")); err == nil {
		if p, err := tls.X509KeyPair(data, data); err == nil && p.Leaf != nil && time.Now().Before(p.Leaf.NotAfter) {
			if addr == "*" || p.Leaf.VerifyHostname(addr) == nil {
				c.active.Store(&p)
			}
		}
	}
	return c, nil
}

func (m *issuer) config(h *tls.ClientHelloInfo) (*tls.Config, error) {
	if m.mode == "acme" && len(h.SupportedProtos) == 1 && h.SupportedProtos[0] == acme.ALPNProto {
		proof := m.challenge.Load()
		if proof == nil || !strings.EqualFold(strings.TrimSuffix(h.ServerName, "."), m.reverse) {
			return nil, errors.New("ACME challenge unavailable")
		}
		return &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{acme.ALPNProto}, Certificates: []tls.Certificate{*proof}}, nil
	}
	if m.addr != "*" && h.ServerName != "" && !strings.EqualFold(h.ServerName, m.addr) {
		return nil, errors.New("unknown host")
	}
	p := m.active.Load()
	if p == nil {
		select {
		case <-m.first:
		case <-h.Context().Done():
			return nil, h.Context().Err()
		case <-time.After(17 * time.Second):
			return nil, errors.New("certificate pending")
		}
		p = m.active.Load()
	}
	if p == nil || !time.Now().Before(p.Leaf.NotAfter) {
		return nil, errors.New("valid certificate unavailable")
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}, Certificates: []tls.Certificate{*p}}, nil
}

func storePrivate(dir, name string, b []byte) error {
	f, e := os.CreateTemp(dir, ".tls-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}

func privatePEM(k *ecdsa.PrivateKey) ([]byte, error) {
	der, e := x509.MarshalECPrivateKey(k)
	if e != nil {
		return nil, e
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

func (m *issuer) obtainSelfSigned() error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: m.addr},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if m.addr == "*" {
		tmpl.Subject = pkix.Name{CommonName: "oatproxy"}
		tmpl.DNSNames = []string{"localhost", "oatproxy.local"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	} else if m.isIP {
		tmpl.IPAddresses = []net.IP{net.ParseIP(m.addr)}
	} else {
		tmpl.DNSNames = []string{m.addr}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM, err := privatePEM(key)
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	if err := storePrivate(m.dir, "https.pem", append(certPEM, keyPEM...)); err != nil {
		return err
	}
	m.active.Store(&pair)
	log.Printf("self-signed certificate ready for %s, expires %s", m.addr, pair.Leaf.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

func (m *issuer) account() (*ecdsa.PrivateKey, error) {
	b, e := os.ReadFile(filepath.Join(m.dir, "account.pem"))
	if e == nil {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, errors.New("invalid ACME account file")
		}
		return x509.ParseECPrivateKey(block.Bytes)
	}
	if !os.IsNotExist(e) {
		return nil, e
	}
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return nil, e
	}
	b, e = privatePEM(k)
	if e != nil {
		return nil, e
	}
	return k, storePrivate(m.dir, "account.pem", b)
}

func (m *issuer) obtainACME(ctx context.Context) error {
	key, err := m.account()
	if err != nil {
		return err
	}
	cl := &acme.Client{Key: key, DirectoryURL: acme.LetsEncryptURL, UserAgent: common.UserAgent}
	if _, err = cl.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return fmt.Errorf("ACME registration: %w", err)
	}
	var order *acme.Order
	if m.isIP {
		order, err = cl.AuthorizeOrder(ctx, acme.IPIDs(m.addr), acme.WithOrderIssuanceProfile("shortlived"))
	} else {
		order, err = cl.AuthorizeOrder(ctx, acme.DomainIDs(m.addr))
	}
	if err != nil {
		return fmt.Errorf("certificate order: %w", err)
	}
	wantType := "dns"
	if m.isIP {
		wantType = "ip"
	}
	for _, u := range order.AuthzURLs {
		a, e := cl.GetAuthorization(ctx, u)
		if e != nil {
			return e
		}
		if a.Identifier.Type != wantType || !strings.EqualFold(a.Identifier.Value, m.addr) {
			return errors.New("unexpected authorization")
		}
		if a.Status == acme.StatusValid {
			continue
		}
		var proof *acme.Challenge
		for _, v := range a.Challenges {
			if v.Type == "tls-alpn-01" {
				proof = v
				break
			}
		}
		if proof == nil {
			return errors.New("TLS-ALPN-01 unavailable")
		}
		cert, e := cl.TLSALPN01ChallengeCert(proof.Token, m.addr)
		if e != nil {
			return e
		}
		m.challenge.Store(&cert)
		defer m.challenge.Store(nil)
		if _, e = cl.Accept(ctx, proof); e != nil {
			return e
		}
		if _, e = cl.WaitAuthorization(ctx, u); e != nil {
			return fmt.Errorf("TLS-ALPN-01: %w", e)
		}
	}
	order, err = cl.WaitOrder(ctx, order.URI)
	if err != nil {
		return err
	}
	key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csrTmpl := &x509.CertificateRequest{}
	if m.isIP {
		csrTmpl.IPAddresses = []net.IP{net.ParseIP(m.addr).To4()}
	} else {
		csrTmpl.DNSNames = []string{m.addr}
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, csrTmpl, key)
	if err != nil {
		return err
	}
	chain, _, err := cl.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return err
	}
	if len(chain) == 0 {
		return errors.New("empty certificate chain")
	}
	pool := x509.NewCertPool()
	var buf []byte
	for i, der := range chain {
		cert, e := x509.ParseCertificate(der)
		if e != nil {
			return e
		}
		if i > 0 {
			pool.AddCert(cert)
		}
		buf = append(buf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	pemKey, err := privatePEM(key)
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(buf, pemKey)
	if err != nil {
		return err
	}
	if _, err = pair.Leaf.Verify(x509.VerifyOptions{DNSName: m.addr, Intermediates: pool}); err != nil {
		return err
	}
	if err = storePrivate(m.dir, "https.pem", append(buf, pemKey...)); err != nil {
		return err
	}
	m.active.Store(&pair)
	log.Printf("ACME certificate ready, expires %s", pair.Leaf.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

func (m *issuer) refresh() {
	current := m.active.Load()
	threshold := 48 * time.Hour
	if m.mode == "self-signed" {
		threshold = 30 * 24 * time.Hour
	}
	if current != nil && time.Until(current.Leaf.NotAfter) > threshold {
		return
	}
	if m.mode == "self-signed" {
		if !m.renewing.CompareAndSwap(false, true) {
			return
		}
		defer m.renewing.Store(false)
		if err := m.obtainSelfSigned(); err != nil {
			log.Printf("self-signed certificate generation failed: %v", err)
		}
		return
	}
	marker := filepath.Join(m.dir, "last-failure")
	if s, e := os.Stat(marker); e == nil && time.Since(s.ModTime()) < 15*time.Minute {
		return
	}
	if !m.renewing.CompareAndSwap(false, true) {
		return
	}
	defer m.renewing.Store(false)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	if err := m.obtainACME(ctx); err != nil {
		log.Printf("certificate refresh failed: %v", err)
		_ = storePrivate(m.dir, "last-failure", []byte("retry after 15 minutes\n"))
	} else {
		_ = os.Remove(marker)
	}
}
