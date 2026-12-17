// Package tlsutil is the sole builder of *tls.Config in routesight
// (docs/security-spec.md §mTLS, §Cluster transport).
package tlsutil

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jacobcase/routesight/go/internal/platform"
)

const maxPEMBytes = 1 << 20 // 1 MiB

// ParseCertPoolPEM parses PEM bytes requiring >= 1 CERTIFICATE block and NO other block types.
// Returns the x509.CertPool, the parsed leaf/CA certs, and the earliest NotAfter.
func ParseCertPoolPEM(pemBytes []byte) (*x509.CertPool, []*x509.Certificate, time.Time, error) {
	pool := x509.NewCertPool()
	var certs []*x509.Certificate
	var earliest time.Time
	rest := pemBytes
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			if len(bytes.TrimSpace(rest)) > 0 {
				return nil, nil, time.Time{}, errors.New("trailing non-PEM bytes in certificate bundle")
			}
			break
		}
		if blk.Type != "CERTIFICATE" {
			return nil, nil, time.Time{}, fmt.Errorf("unexpected PEM block type %q (only CERTIFICATE allowed)", blk.Type)
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, nil, time.Time{}, fmt.Errorf("parse certificate: %w", err)
		}
		pool.AddCert(c)
		certs = append(certs, c)
		if earliest.IsZero() || c.NotAfter.Before(earliest) {
			earliest = c.NotAfter
		}
	}
	if len(certs) == 0 {
		return nil, nil, time.Time{}, errors.New("certificate bundle contains no CERTIFICATE blocks")
	}
	return pool, certs, earliest, nil
}

// CertFingerprint returns "sha256:<lowercase hex>" over the cert's DER bytes.
func CertFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// SPKIFingerprint returns "spki-sha256:<lowercase hex>" over the cert's DER SPKI bytes.
func SPKIFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "spki-sha256:" + hex.EncodeToString(sum[:])
}

// CertHasSAN reports whether cert carries expectedSAN (with prefix dns:, uri:, email:, or raw DNS/URI/email).
func CertHasSAN(cert *x509.Certificate, expectedSAN string) bool {
	if cert == nil || expectedSAN == "" {
		return false
	}
	switch {
	case strings.HasPrefix(expectedSAN, "dns:"):
		want := strings.ToLower(strings.TrimPrefix(expectedSAN, "dns:"))
		for _, d := range cert.DNSNames {
			if strings.ToLower(d) == want {
				return true
			}
		}
	case strings.HasPrefix(expectedSAN, "uri:"):
		want := strings.TrimPrefix(expectedSAN, "uri:")
		for _, u := range cert.URIs {
			if u.String() == want {
				return true
			}
		}
	case strings.HasPrefix(expectedSAN, "email:"):
		want := strings.TrimPrefix(expectedSAN, "email:")
		for _, e := range cert.EmailAddresses {
			if strings.EqualFold(e, want) {
				return true
			}
		}
	case strings.HasPrefix(expectedSAN, "ip:"):
		wantIP, err := netip.ParseAddr(strings.TrimPrefix(expectedSAN, "ip:"))
		if err != nil {
			return false
		}
		wantIP = wantIP.Unmap()
		for _, ip := range cert.IPAddresses {
			if a, ok := netip.AddrFromSlice(ip); ok && a.Unmap() == wantIP {
				return true
			}
		}
	default:
		if wantIP, err := netip.ParseAddr(expectedSAN); err == nil {
			wantIP = wantIP.Unmap()
			for _, ip := range cert.IPAddresses {
				if a, ok := netip.AddrFromSlice(ip); ok && a.Unmap() == wantIP {
					return true
				}
			}
		}
		for _, d := range cert.DNSNames {
			if strings.EqualFold(d, expectedSAN) {
				return true
			}
		}
		for _, u := range cert.URIs {
			if u.String() == expectedSAN {
				return true
			}
		}
		for _, e := range cert.EmailAddresses {
			if strings.EqualFold(e, expectedSAN) {
				return true
			}
		}
	}
	return false
}

// ReloadingCert loads and content-polls a leaf certificate + private key pair.
type ReloadingCert struct {
	certPath    string
	keyPath     string
	expectedSAN string
	logger      *slog.Logger

	reloadMu sync.Mutex
	mu       sync.RWMutex
	cert     *tls.Certificate
	leaf     *x509.Certificate
	lastHash [32]byte
	onReload func(leaf *x509.Certificate)
}

// NewReloadingCert validates and loads certPath + keyPath per security-spec key-file rules.
func NewReloadingCert(certPath, keyPath, expectedSAN string, logger *slog.Logger, onReload func(*x509.Certificate)) (*ReloadingCert, error) {
	rc := &ReloadingCert{
		certPath:    certPath,
		keyPath:     keyPath,
		expectedSAN: expectedSAN,
		logger:      logger,
		onReload:    onReload,
	}
	if err := rc.Reload(); err != nil {
		return nil, err
	}
	return rc, nil
}

// Reload re-reads certPath and keyPath, atomically swapping on valid content change.
func (rc *ReloadingCert) Reload() error {
	rc.reloadMu.Lock()
	defer rc.reloadMu.Unlock()
	certPEM, _, err := platform.ReadRegularFileLimited(rc.certPath, maxPEMBytes, false)
	if err != nil {
		return fmt.Errorf("read cert %s: %w", rc.certPath, err)
	}
	keyPEM, _, err := platform.ReadRegularFileLimited(rc.keyPath, maxPEMBytes, true)
	if err != nil {
		return fmt.Errorf("read key %s: %w", rc.keyPath, err)
	}
	h := sha256.New()
	_, _ = h.Write(certPEM)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(keyPEM)
	var sum [32]byte
	h.Sum(sum[:0])

	rc.mu.RLock()
	if rc.cert != nil && sum == rc.lastHash {
		rc.mu.RUnlock()
		return nil
	}
	rc.mu.RUnlock()

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("parse keypair: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse leaf cert: %w", err)
	}
	pair.Leaf = leaf
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return fmt.Errorf("certificate %s is outside validity window [%s, %s)", rc.certPath, leaf.NotBefore, leaf.NotAfter)
	}
	if rc.expectedSAN != "" && !CertHasSAN(leaf, rc.expectedSAN) {
		return fmt.Errorf("certificate %s lacks expected SAN %q", rc.certPath, rc.expectedSAN)
	}

	rc.mu.Lock()
	rc.cert = &pair
	rc.leaf = leaf
	rc.lastHash = sum
	rc.mu.Unlock()

	if rc.onReload != nil {
		rc.onReload(leaf)
	}
	return nil
}

// GetCertificate satisfies tls.Config.GetCertificate.
func (rc *ReloadingCert) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	rc.mu.RLock()
	defer rc.mu.RUnlock()
	if rc.cert == nil {
		return nil, errors.New("no certificate loaded")
	}
	return rc.cert, nil
}

// GetClientCertificate satisfies tls.Config.GetClientCertificate.
func (rc *ReloadingCert) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	rc.mu.RLock()
	defer rc.mu.RUnlock()
	if rc.cert == nil {
		return nil, errors.New("no client certificate loaded")
	}
	return rc.cert, nil
}

// Leaf returns the active leaf certificate.
func (rc *ReloadingCert) Leaf() *x509.Certificate {
	rc.mu.RLock()
	defer rc.mu.RUnlock()
	return rc.leaf
}

// StartPoll polls Reload every 30 s until ctx is canceled.
func (rc *ReloadingCert) StartPoll(ctx context.Context) {
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := rc.Reload(); err != nil && rc.logger != nil {
					rc.logger.Warn("cert/key reload failed; retaining previous pair", "cert", rc.certPath, "err", err)
				}
			}
		}
	}()
}

// ReloadingTrustBundle loads and hot-reloads a PEM trust bundle file every 30 s.
type ReloadingTrustBundle struct {
	path     string
	logger   *slog.Logger
	pool     atomic.Pointer[x509.CertPool]
	certs    atomic.Pointer[[]*x509.Certificate]
	earliest atomic.Int64
	lastHash [32]byte
	mu       sync.Mutex
	onReload func(earliestNotAfter time.Time)
}

// NewReloadingTrustBundle loads a pinned trust_bundle PEM file.
func NewReloadingTrustBundle(path string, logger *slog.Logger, onReload func(time.Time)) (*ReloadingTrustBundle, error) {
	rb := &ReloadingTrustBundle{path: path, logger: logger, onReload: onReload}
	if err := rb.Reload(); err != nil {
		return nil, err
	}
	return rb, nil
}

// Reload re-reads the trust bundle PEM file, atomically swapping on valid change.
func (rb *ReloadingTrustBundle) Reload() error {
	b, _, err := platform.ReadRegularFileLimited(rb.path, maxPEMBytes, false)
	if err != nil {
		return fmt.Errorf("read trust bundle %s: %w", rb.path, err)
	}
	sum := sha256.Sum256(b)
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.pool.Load() != nil && sum == rb.lastHash {
		return nil
	}
	pool, parsedCerts, earliest, err := ParseCertPoolPEM(b)
	if err != nil {
		return fmt.Errorf("parse trust bundle %s: %w", rb.path, err)
	}
	rb.pool.Store(pool)
	rb.certs.Store(&parsedCerts)
	rb.earliest.Store(earliest.Unix())
	rb.lastHash = sum
	if rb.onReload != nil {
		rb.onReload(earliest)
	}
	return nil
}

// Pool returns the current root pool.
func (rb *ReloadingTrustBundle) Pool() *x509.CertPool {
	return rb.pool.Load()
}

// Certs returns the parsed root certificates currently loaded in the trust bundle.
func (rb *ReloadingTrustBundle) Certs() []*x509.Certificate {
	p := rb.certs.Load()
	if p == nil {
		return nil
	}
	return *p
}

// StartPoll polls Reload every 30 s until ctx is canceled.
func (rb *ReloadingTrustBundle) StartPoll(ctx context.Context) {
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := rb.Reload(); err != nil && rb.logger != nil {
					rb.logger.Warn("trust bundle reload failed; retaining previous pool", "path", rb.path, "err", err)
				}
			}
		}
	}()
}

// InboundConfig builds a TLS 1.3 mTLS server *tls.Config with SessionTicketsDisabled: true
// and dynamic ClientCAs supplied via getClientCAs (swapped atomically on host-policy changes).
func Inbound(cert *ReloadingCert, getClientCAs func() *x509.CertPool) (*tls.Config, error) {
	if cert == nil || getClientCAs == nil {
		return nil, errors.New("inbound TLS requires server cert and client CA source")
	}
	base := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		InsecureSkipVerify:     false,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		GetCertificate:         cert.GetCertificate,
	}
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		cas := getClientCAs()
		if cas == nil {
			return nil, errors.New("no inbound trust anchors configured")
		}
		c := base.Clone()
		c.ClientCAs = cas
		return c, nil
	}
	return base, nil
}

// Outbound builds a TLS 1.3 client *tls.Config pinned strictly to rootCAs (never system trust).
func Outbound(rootCAs *x509.CertPool, clientCert *ReloadingCert, serverName string) (*tls.Config, error) {
	if rootCAs == nil {
		return nil, errors.New("outbound TLS requires pinned trust_bundle (system roots forbidden)")
	}
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: false,
		RootCAs:            rootCAs,
		ServerName:         serverName,
	}
	if clientCert != nil {
		cfg.GetClientCertificate = clientCert.GetClientCertificate
	}
	return cfg, nil
}

// Cluster builds a TLS 1.3 mTLS *tls.Config for the CP cluster port (both server & client),
// with SessionTicketsDisabled: true and VerifyConnection checking chain + membership identity pin.
func Cluster(clusterCert *ReloadingCert, bundle *ReloadingTrustBundle, verifyIdentity func(peerCert *x509.Certificate) error) (*tls.Config, error) {
	if clusterCert == nil || bundle == nil {
		return nil, errors.New("cluster TLS requires cluster cert and cluster trust bundle")
	}
	baseCfg := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		InsecureSkipVerify:     true, //nolint:gosec // G402: full chain verification runs unconditionally in VerifyConnection below (supports URI/SPIFFE SANs without hostname mismatch).
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              bundle.Pool(),
		GetCertificate:         clusterCert.GetCertificate,
		GetClientCertificate:   clusterCert.GetClientCertificate,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("cluster peer presented no certificate")
			}
			pool := bundle.Pool()
			if pool == nil {
				return errors.New("cluster trust bundle empty")
			}
			intermediates := x509.NewCertPool()
			for _, ic := range cs.PeerCertificates[1:] {
				intermediates.AddCert(ic)
			}
			leaf := cs.PeerCertificates[0]
			opts := x509.VerifyOptions{
				Roots:         pool,
				Intermediates: intermediates,
				CurrentTime:   time.Now(),
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			}
			if _, err := leaf.Verify(opts); err != nil {
				return fmt.Errorf("cluster peer cert verification failed: %w", err)
			}
			if verifyIdentity != nil {
				return verifyIdentity(leaf)
			}
			return nil
		},
	}
	baseCfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		pool := bundle.Pool()
		if pool == nil {
			return nil, errors.New("cluster trust bundle empty")
		}
		c := baseCfg.Clone()
		c.ClientCAs = pool
		return c, nil
	}
	return baseCfg, nil
}

// VerifyClusterIdentityHostname checks DNS/IP hostname match when identity is dns: or literal IP.
func VerifyClusterIdentityHostname(leaf *x509.Certificate, identity string) error {
	if !CertHasSAN(leaf, identity) {
		return fmt.Errorf("cluster cert does not carry expected identity %q", identity)
	}
	if strings.HasPrefix(identity, "dns:") {
		host := strings.TrimPrefix(identity, "dns:")
		return leaf.VerifyHostname(host)
	}
	if _, err := netip.ParseAddr(identity); err == nil {
		return leaf.VerifyHostname(identity)
	}
	return nil
}

// ProbeTLSConfig returns a TLS 1.3 client configuration for Probe 3 (TCP+TLS),
// cloning base when provided and applying serverName. Confines all tls.Config
// construction inside internal/tlsutil.
func ProbeTLSConfig(base *tls.Config, serverName string) *tls.Config {
	if base != nil {
		c := base.Clone()
		c.InsecureSkipVerify = false
		if c.MinVersion < tls.VersionTLS13 {
			c.MinVersion = tls.VersionTLS13
		}
		if serverName != "" {
			c.ServerName = serverName
		}
		return c
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: serverName,
	}
}

// InboundHTTPS builds a TLS 1.3 server *tls.Config for browser-facing HTTPS listeners
// (such as routesight-ui) using a hot-reloading certificate.
func InboundHTTPS(cert *ReloadingCert) (*tls.Config, error) {
	if cert == nil {
		return nil, errors.New("inbound HTTPS requires a server certificate")
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: false,
		GetCertificate:     cert.GetCertificate,
	}, nil
}

// OutboundHTTPS builds a TLS 1.3 client *tls.Config for HTTPS HTTP clients
// (observability backends, OIDC discovery, JWKS endpoints). When rootCAs is non-nil,
// verification pins strictly to rootCAs; when nil, Go's system WebPKI roots are used
// (required for public OIDC IdPs like Okta, Entra ID, Google, or Cloudflare Access).
func OutboundHTTPS(rootCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: false,
		RootCAs:            rootCAs,
	}
}

// HTTPClient builds a TLS 1.3 *http.Client honoring a reloading trust bundle
// (fail-closed with no system CA fallback when trust == nil) and disabling HTTP redirects.
func HTTPClient(trust *ReloadingTrustBundle, clientCert *ReloadingCert, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var pool *x509.CertPool
			if trust != nil {
				pool = trust.Pool()
			}
			if pool == nil {
				pool = x509.NewCertPool()
			}
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				host = addr
			}
			cfg := &tls.Config{
				MinVersion: tls.VersionTLS13,
				RootCAs:    pool,
				ServerName: host,
			}
			if clientCert != nil {
				cfg.GetClientCertificate = clientCert.GetClientCertificate
			}
			td := tls.Dialer{NetDialer: dialer, Config: cfg}
			return td.DialContext(ctx, network, addr)
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
