package tls

import (
	"bytes"
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/ocsp"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/crypto/x509roots/fallback/bundle"
)

var globalSessionCache = tls.NewLRUClientSessionCache(getTLSCacheSize())

var hookedTLSConfigs sync.Map

func isKTLSKeyCaptureHooked(cfg *tls.Config) bool {
	if cfg == nil {
		return false
	}
	_, ok := hookedTLSConfigs.Load(weak.Make(cfg))
	return ok
}

func installKTLSKeyCaptureHook(cfg *tls.Config) {
	if cfg == nil || runtime.GOOS != "linux" || KTLSDisabled() || !KTLSSupportedCached() {
		return
	}
	wp := weak.Make(cfg)
	if _, loaded := hookedTLSConfigs.LoadOrStore(wp, struct{}{}); loaded {
		return
	}
	runtime.AddCleanup(cfg, func(key weak.Pointer[tls.Config]) {
		hookedTLSConfigs.Delete(key)
	}, wp)

	orig := cfg.GetConfigForClient
	cfg.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		var override *tls.Config
		if orig != nil {
			var err error
			override, err = orig(chi)
			if err != nil {
				return nil, err
			}
		}
		if chi == nil {
			return override, nil
		}
		rc, ok := chi.Conn.(*RecordCapConn)
		if !ok || rc == nil || rc.capture == nil {
			return override, nil
		}
		base := override
		if base == nil {
			base = wp.Value()
			if base == nil {
				return nil, nil
			}
		}
		cloned := base.Clone()
		cloned.KeyLogWriter = rc.capture.WrapKeyLogWriter(cloned.KeyLogWriter)
		return cloned, nil
	}
}

// ocspTickerRegistry tracks active OCSP ticker goroutines for cancellation.
var ocspTickerRegistry struct {
	sync.Mutex
	stopFuncs []func()
}

// StopAllOcspTickers cancels all active OCSP ticker goroutines.
// Call this during config reload or shutdown to prevent goroutine leaks.
func StopAllOcspTickers() {
	ocspTickerRegistry.Lock()
	stopFuncs := ocspTickerRegistry.stopFuncs
	ocspTickerRegistry.stopFuncs = nil
	ocspTickerRegistry.Unlock()

	for _, stop := range stopFuncs {
		stop()
	}
}

func registerOcspTicker(stop func()) {
	if stop == nil {
		return
	}

	ocspTickerRegistry.Lock()
	defer ocspTickerRegistry.Unlock()
	ocspTickerRegistry.stopFuncs = append(ocspTickerRegistry.stopFuncs, stop)
}

func getTLSCacheSize() int {
	if s := os.Getenv("XRAY_TLS_CACHE_SIZE"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			return n
		}
	}
	return 512
}

// ParseCertificate converts a cert.Certificate to Certificate.
func ParseCertificate(c *cert.Certificate) *Certificate {
	if c != nil {
		certPEM, keyPEM := c.ToPEM()
		return &Certificate{
			Certificate: certPEM,
			Key:         keyPEM,
		}
	}
	return nil
}

func (c *Config) loadSelfCertPool() (*x509.CertPool, error) {
	root := x509.NewCertPool()
	for _, cert := range c.Certificate {
		if !root.AppendCertsFromPEM(cert.Certificate) {
			return nil, errors.New("failed to append cert")
		}
	}
	return root, nil
}

// BuildCertificates builds a list of TLS certificates from proto definition.
// Returns atomic pointers so hot-reload can swap certs without races.
func (c *Config) BuildCertificates() []*atomic.Pointer[tls.Certificate] {
	certs := make([]*atomic.Pointer[tls.Certificate], 0, len(c.Certificate))
	parseKeyPair := func(certPEM, keyPEMSrc []byte) *tls.Certificate {
		// Parse from a cloned key buffer so BuildCertificates never mutates
		// shared config state when the same *Config is reused.
		keyPEM := bytes.Clone(keyPEMSrc)
		defer clear(keyPEM)

		keyPair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			errors.LogWarningInner(context.Background(), err, "ignoring invalid X509 key pair")
			return nil
		}
		keyPair.Leaf, err = x509.ParseCertificate(keyPair.Certificate[0])
		if err != nil {
			errors.LogWarningInner(context.Background(), err, "ignoring invalid certificate")
			return nil
		}
		return &keyPair
	}
	for _, entry := range c.Certificate {
		if entry.Usage != Certificate_ENCIPHERMENT {
			continue
		}
		keyPair := parseKeyPair(entry.Certificate, entry.Key)
		if keyPair == nil {
			continue
		}
		ap := &atomic.Pointer[tls.Certificate]{}
		ap.Store(keyPair)
		certs = append(certs, ap)
		if !entry.OneTimeLoading {
			registerOcspTicker(setupOcspTicker(entry, func(ctx context.Context, certPEM, keyPEM []byte, isReloaded, isOcspstapling bool) {
				cert := ap.Load()
				if isReloaded {
					if newKeyPair := parseKeyPair(certPEM, keyPEM); newKeyPair != nil {
						cert = newKeyPair
					} else {
						return
					}
				}
				if isOcspstapling {
					if newOCSPData, err := ocsp.GetOCSPForCertContext(ctx, cert.Certificate); err != nil {
						errors.LogWarningInner(context.Background(), err, "ignoring invalid OCSP")
					} else if string(newOCSPData) != string(cert.OCSPStaple) {
						// Clone cert to avoid mutating the one visible to TLS handshakes
						updated := *cert
						updated.OCSPStaple = newOCSPData
						cert = &updated
					}
				}
				ap.Store(cert)
			}))
		}
	}
	return certs
}

// setupOcspTicker starts a goroutine that periodically reloads certificates and
// refreshes OCSP staples. It returns a stop function that cancels the goroutine.
// Callers must eventually call the returned function to prevent goroutine leaks.
func setupOcspTicker(entry *Certificate, callback func(ctx context.Context, certPEM, keyPEM []byte, isReloaded, isOcspstapling bool)) func() {
	if entry.OneTimeLoading || (entry.CertificatePath == "" && entry.KeyPath == "" && entry.OcspStapling == 0) {
		return func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		curCert := entry.Certificate
		curKey := entry.Key
		var isOcspstapling bool
		hotReloadCertInterval := uint64(3600)
		if entry.OcspStapling != 0 {
			hotReloadCertInterval = entry.OcspStapling
			isOcspstapling = true
		}
		t := time.NewTicker(time.Duration(hotReloadCertInterval) * time.Second)
		defer t.Stop()
		for {
			var isReloaded bool
			if entry.CertificatePath != "" && entry.KeyPath != "" {
				newCert, err := filesystem.ReadCert(entry.CertificatePath)
				if err != nil {
					errors.LogErrorInner(ctx, err, "failed to parse certificate")
				} else {
					newKey, err := filesystem.ReadCert(entry.KeyPath)
					if err != nil {
						errors.LogErrorInner(ctx, err, "failed to parse key")
					} else if !bytes.Equal(newCert, curCert) || !bytes.Equal(newKey, curKey) {
						curCert = newCert
						curKey = newKey
						isReloaded = true
					}
				}
			}
			callback(ctx, curCert, curKey, isReloaded, isOcspstapling)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return cancel
}

func isCertificateExpired(c *tls.Certificate) bool {
	if c.Leaf == nil && len(c.Certificate) > 0 {
		if pc, err := x509.ParseCertificate(c.Certificate[0]); err == nil {
			c.Leaf = pc
		}
	}

	// If leaf is not there, the certificate is probably not used yet. We trust user to provide a valid certificate.
	return c.Leaf != nil && c.Leaf.NotAfter.Before(time.Now().Add(time.Minute*2))
}

type caSnapshot struct {
	certPEM []byte
	keyPEM  []byte
}

type caHolder struct {
	snap       atomic.Pointer[caSnapshot]
	buildChain bool
}

func (c *Config) getCustomCA() []*caHolder {
	cas := make([]*caHolder, 0, len(c.Certificate))
	for _, certificate := range c.Certificate {
		if certificate.Usage == Certificate_AUTHORITY_ISSUE {
			holder := &caHolder{buildChain: certificate.BuildChain}
			holder.snap.Store(&caSnapshot{
				certPEM: certificate.Certificate,
				keyPEM:  certificate.Key,
			})
			cas = append(cas, holder)
			if !certificate.OneTimeLoading {
				registerOcspTicker(setupOcspTicker(certificate, func(_ context.Context, certPEM, keyPEM []byte, isReloaded, _ bool) {
					if isReloaded {
						holder.snap.Store(&caSnapshot{certPEM: certPEM, keyPEM: keyPEM})
					}
				}))
			}
		}
	}
	return cas
}

type issuedCertEntry struct {
	domain string
	cert   *tls.Certificate
}

func issueCertificateFromHolder(holder *caHolder, domain string) (*tls.Certificate, error) {
	snap := holder.snap.Load()
	parent, err := cert.ParseCertificate(snap.certPEM, snap.keyPEM)
	if err != nil {
		return nil, errors.New("failed to parse raw certificate").Base(err)
	}
	newCert, err := cert.Generate(parent, cert.CommonName(domain), cert.DNSNames(domain))
	if err != nil {
		return nil, errors.New("failed to generate new certificate for ", domain).Base(err)
	}
	newCertPEM, newKeyPEM := newCert.ToPEM()
	if holder.buildChain {
		newCertPEM = bytes.Join([][]byte{newCertPEM, snap.certPEM}, []byte("\n"))
	}
	tlsCert, err := tls.X509KeyPair(newCertPEM, newKeyPEM)
	return &tlsCert, err
}

func getGetCertificateFunc(_ *tls.Config, ca []*caHolder) func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	const maxIssuedCertCache = 1024
	var access sync.Mutex
	lruList := list.New()
	byDomain := make(map[string]*list.Element)

	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		domain := strings.ToLower(hello.ServerName)

		access.Lock()
		if elem, found := byDomain[domain]; found {
			entry := elem.Value.(*issuedCertEntry)
			if !isCertificateExpired(entry.cert) {
				lruList.MoveToFront(elem)
				access.Unlock()
				return entry.cert, nil
			}
			lruList.Remove(elem)
			delete(byDomain, domain)
			if entry.cert.Leaf != nil {
				expTime := entry.cert.Leaf.NotAfter.Format(time.RFC3339)
				errors.LogInfo(context.Background(), "old certificate for ", domain, " (expire on ", expTime, ") discarded")
			}
		}
		access.Unlock()

		var issuedCertificate *tls.Certificate
		for _, holder := range ca {
			newCert, err := issueCertificateFromHolder(holder, domain)
			if err != nil {
				errors.LogInfoInner(context.Background(), err, "failed to issue new certificate for ", domain)
				continue
			}
			parsed, err := x509.ParseCertificate(newCert.Certificate[0])
			if err == nil {
				newCert.Leaf = parsed
				expTime := parsed.NotAfter.Format(time.RFC3339)
				errors.LogInfo(context.Background(), "new certificate for ", domain, " (expire on ", expTime, ") issued")
			} else {
				errors.LogInfoInner(context.Background(), err, "failed to parse new certificate for ", domain)
			}
			issuedCertificate = newCert
			break
		}

		if issuedCertificate == nil {
			return nil, errors.New("failed to create a new certificate for ", domain)
		}

		access.Lock()
		if existing, ok := byDomain[domain]; ok {
			existingEntry := existing.Value.(*issuedCertEntry)
			if !isCertificateExpired(existingEntry.cert) {
				lruList.MoveToFront(existing)
				issuedCertificate = existingEntry.cert
				access.Unlock()
				return issuedCertificate, nil
			}
			lruList.Remove(existing)
			delete(byDomain, domain)
		}
		for lruList.Len() >= maxIssuedCertCache {
			oldest := lruList.Back()
			if oldest == nil {
				break
			}
			lruList.Remove(oldest)
			delete(byDomain, oldest.Value.(*issuedCertEntry).domain)
		}
		elem := lruList.PushFront(&issuedCertEntry{domain: domain, cert: issuedCertificate})
		byDomain[domain] = elem
		access.Unlock()

		return issuedCertificate, nil
	}
}

func getNewGetCertificateFunc(certs []*atomic.Pointer[tls.Certificate], rejectUnknownSNI bool) func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if len(certs) == 0 {
			return nil, errNoCertificates
		}
		sni := strings.ToLower(hello.ServerName)
		if !rejectUnknownSNI && (len(certs) == 1 || sni == "") {
			return certs[0].Load(), nil
		}
		gsni := "*"
		if index := strings.IndexByte(sni, '.'); index != -1 {
			gsni += sni[index:]
		}
		for _, certPtr := range certs {
			keyPair := certPtr.Load()
			if keyPair.Leaf.Subject.CommonName == sni || keyPair.Leaf.Subject.CommonName == gsni {
				return keyPair, nil
			}
			for _, name := range keyPair.Leaf.DNSNames {
				if name == sni || name == gsni {
					return keyPair, nil
				}
			}
		}
		if rejectUnknownSNI {
			return nil, errNoCertificates
		}
		return certs[0].Load(), nil
	}
}

func (c *Config) parseServerName() string {
	if IsFromMitm(c.ServerName) {
		return ""
	}
	return c.ServerName
}

func (r *RandCarrier) verifyPeerCert(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) (err error) {
	// extract x509 certificates from rawCerts (verifiedChains will be nil if InsecureSkipVerify is true)
	certs := make([]*x509.Certificate, len(rawCerts))
	for i, asn1Data := range rawCerts {
		certs[i], _ = x509.ParseCertificate(asn1Data)
	}
	if len(certs) == 0 {
		return errors.New("unexpected certs")
	}

	// directly return success if pinned cert is leaf
	// or replace RootCAs if pinned cert is CA (and can be used in VerifyPeerCertByName)
	CAs := r.RootCAs
	var verifyResult verifyResult
	var verifiedCert *x509.Certificate
	if r.PinnedPeerCertSha256 != nil {
		verifyResult, verifiedCert = verifyChain(certs, r.PinnedPeerCertSha256)
		switch verifyResult {
		case certNotFound:
			return errors.New("peer cert is unrecognized (against pinnedPeerCertSha256)")
		case foundLeaf:
			return nil
		case foundCA:
			CAs = x509.NewCertPool()
			CAs.AddCert(verifiedCert)
		default:
			return errors.New("unexpected pinnedPeerCertSha256 verify result: ", verifyResult)
		}
	}

	if r.VerifyPeerCertByName != nil { // RAW's Dial() may make it empty but not nil
		opts := x509.VerifyOptions{
			Roots:         CAs,
			CurrentTime:   time.Now(),
			Intermediates: x509.NewCertPool(),
		}
		for _, cert := range certs[1:] {
			opts.Intermediates.AddCert(cert)
		}
		for _, opts.DNSName = range r.VerifyPeerCertByName {
			if _, err := certs[0].Verify(opts); err == nil {
				return nil
			}
		}
		if verifyResult == foundCA {
			return errors.New("peer cert is invalid (against pinned CA and verifyPeerCertByName)")
		}
		return errors.New("peer cert is invalid (against root CAs and verifyPeerCertByName)")
	}

	if verifyResult == foundCA { // if found CA, we need to verify here
		if len(r.Config.ServerName) == 0 {
			return errors.New("Pinning CA needs a valid ServerName")
		}
		opts := x509.VerifyOptions{
			Roots:         CAs,
			CurrentTime:   time.Now(),
			Intermediates: x509.NewCertPool(),
			DNSName:       r.Config.ServerName,
		}
		for _, cert := range certs[1:] {
			opts.Intermediates.AddCert(cert)
		}
		if _, err := certs[0].Verify(opts); err == nil {
			return nil
		}
		return errors.New("peer cert is invalid (against pinned CA and serverName)")
	}

	return nil // r.PinnedPeerCertSha256==nil && r.verifyPeerCertByName==nil
}

type RandCarrier struct {
	Config               *tls.Config
	RootCAs              *x509.CertPool
	VerifyPeerCertByName []string
	PinnedPeerCertSha256 [][]byte
}

func (r *RandCarrier) Read(p []byte) (n int, err error) {
	return rand.Read(p)
}

// GetTLSConfig converts this Config into tls.Config.
func (c *Config) GetTLSConfig(opts ...Option) *tls.Config {
	root, err := c.getCertPool()
	if err != nil {
		errors.LogErrorInner(context.Background(), err, "failed to load system root certificate")
	}

	if c == nil {
		return &tls.Config{
			ClientSessionCache:     globalSessionCache,
			RootCAs:                root,
			SessionTicketsDisabled: true,
		}
	}

	randCarrier := &RandCarrier{
		RootCAs:              root,
		VerifyPeerCertByName: slices.Clone(c.VerifyPeerCertByName),
		PinnedPeerCertSha256: c.PinnedPeerCertSha256,
	}
	config := &tls.Config{
		Rand:                   randCarrier,
		ClientSessionCache:     globalSessionCache,
		RootCAs:                root,
		NextProtos:             slices.Clone(c.NextProtocol),
		SessionTicketsDisabled: !c.EnableSessionResumption,
		VerifyPeerCertificate:  randCarrier.verifyPeerCert,
	}
	randCarrier.Config = config
	if len(c.VerifyPeerCertByName) > 0 {
		config.InsecureSkipVerify = true
	} else {
		randCarrier.VerifyPeerCertByName = nil
	}
	if len(c.PinnedPeerCertSha256) > 0 {
		config.InsecureSkipVerify = true
	} else {
		randCarrier.PinnedPeerCertSha256 = nil
	}

	for _, opt := range opts {
		opt(config)
	}

	caCerts := c.getCustomCA()
	if len(caCerts) > 0 {
		config.GetCertificate = getGetCertificateFunc(config, caCerts)
	} else {
		config.GetCertificate = getNewGetCertificateFunc(c.BuildCertificates(), c.RejectUnknownSni)
	}

	if sn := c.parseServerName(); len(sn) > 0 {
		config.ServerName = sn
	}

	if len(c.CurvePreferences) > 0 {
		config.CurvePreferences = ParseCurveName(c.CurvePreferences)
	}

	if len(config.NextProtos) == 0 {
		config.NextProtos = []string{"h2", "http/1.1"}
	}

	switch c.MinVersion {
	case "1.0":
		errors.LogWarning(context.Background(), "TLS 1.0 is deprecated (RFC 8996) but kept for explicit backward compatibility")
		config.MinVersion = tls.VersionTLS10
	case "1.1":
		errors.LogWarning(context.Background(), "TLS 1.1 is deprecated (RFC 8996) but kept for explicit backward compatibility")
		config.MinVersion = tls.VersionTLS11
	case "1.2":
		config.MinVersion = tls.VersionTLS12
	case "1.3":
		config.MinVersion = tls.VersionTLS13
	default:
		config.MinVersion = tls.VersionTLS12
	}

	switch c.MaxVersion {
	case "1.0":
		errors.LogWarning(context.Background(), "TLS MaxVersion 1.0 is deprecated (RFC 8996) but kept for explicit backward compatibility")
		config.MaxVersion = tls.VersionTLS10
	case "1.1":
		errors.LogWarning(context.Background(), "TLS MaxVersion 1.1 is deprecated (RFC 8996) but kept for explicit backward compatibility")
		config.MaxVersion = tls.VersionTLS11
	case "1.2":
		config.MaxVersion = tls.VersionTLS12
	case "1.3":
		config.MaxVersion = tls.VersionTLS13
	}

	if len(c.CipherSuites) > 0 {
		id := make(map[string]uint16)
		for _, s := range tls.CipherSuites() {
			id[s.Name] = s.ID
		}
		for _, s := range tls.InsecureCipherSuites() {
			id[s.Name] = s.ID
		}
		for n := range strings.SplitSeq(c.CipherSuites, ":") {
			n = strings.TrimSpace(n)
			if v, ok := id[n]; ok {
				config.CipherSuites = append(config.CipherSuites, v)
			}
		}
	}

	if len(c.MasterKeyLog) > 0 && c.MasterKeyLog != "none" {
		config.KeyLogWriter = MasterKeyLogWriter(c.MasterKeyLog)
	}
	if len(c.EchConfigList) > 0 || len(c.EchServerKeys) > 0 {
		err := ApplyECH(c, config)
		if err != nil {
			errors.LogError(context.Background(), err)
		}
	}

	installKTLSKeyCaptureHook(config)

	return config
}

// Option for building TLS config.
type Option func(*tls.Config)

// WithDestination sets the server name in TLS config.
// Due to the incorrect structure of GetTLSConfig(), the config.ServerName will always be empty.
// So the real logic for SNI is:
// set it to dest -> overwrite it with servername(if it's len>0).
func WithDestination(dest net.Destination) Option {
	return func(config *tls.Config) {
		if config.ServerName == "" {
			config.ServerName = dest.Address.String()
		}
	}
}

func WithOverrideName(serverName string) Option {
	return func(config *tls.Config) {
		config.ServerName = serverName
	}
}

// WithNextProto sets the ALPN values in TLS config.
func WithNextProto(protocol ...string) Option {
	return func(config *tls.Config) {
		if len(config.NextProtos) == 0 {
			config.NextProtos = protocol
		}
	}
}

// ConfigFromStreamSettings fetches Config from stream settings. Nil if not found.
func ConfigFromStreamSettings(settings *internet.MemoryStreamConfig) *Config {
	if settings == nil {
		return nil
	}
	config, ok := settings.SecuritySettings.(*Config)
	if !ok {
		return nil
	}
	return config
}

func ParseCurveName(curveNames []string) []tls.CurveID {
	curveMap := map[string]tls.CurveID{
		"curvep256":          tls.CurveP256,
		"curvep384":          tls.CurveP384,
		"curvep521":          tls.CurveP521,
		"x25519":             tls.X25519,
		"x25519mlkem768":     tls.X25519MLKEM768,
		"secp256r1mlkem768":  tls.SecP256r1MLKEM768,
		"secp384r1mlkem1024": tls.SecP384r1MLKEM1024,
	}

	var curveIDs []tls.CurveID
	for _, name := range curveNames {
		if curveID, ok := curveMap[strings.ToLower(name)]; ok {
			curveIDs = append(curveIDs, curveID)
		} else {
			errors.LogWarning(context.Background(), "unsupported curve name: "+name)
		}
	}
	return curveIDs
}

func IsFromMitm(str string) bool {
	return strings.ToLower(str) == "frommitm"
}

type verifyResult int

const (
	certNotFound verifyResult = iota
	foundLeaf
	foundCA
)

func verifyChain(certs []*x509.Certificate, pinnedPeerCertSha256 [][]byte) (verifyResult, *x509.Certificate) {
	leafHash := GenerateCertHash(certs[0])
	for _, c := range pinnedPeerCertSha256 {
		if hmac.Equal(leafHash, c) {
			return foundLeaf, nil
		}
	}
	certs = certs[1:] // skip leaf
	for _, cert := range certs {
		certHash := GenerateCertHash(cert)
		for _, c := range pinnedPeerCertSha256 {
			if hmac.Equal(certHash, c) {
				if cert.IsCA {
					return foundCA, cert
				}
			}
		}
	}
	return certNotFound, nil
}

var bundleCertPool = sync.OnceValue(func() *x509.CertPool {
	pool := x509.NewCertPool()
	for r := range bundle.Roots() {
		cert, err := x509.ParseCertificate(r.Certificate)
		if err != nil {
			continue
		}
		if r.Constraint != nil {
			pool.AddCertWithConstraint(cert, r.Constraint)
		} else {
			pool.AddCert(cert)
		}
	}
	return pool
})

var systemCertPool = sync.OnceValue(func() *x509.CertPool {
	pool, err := x509.SystemCertPool()
	if err != nil {
		// use bundle cert pool as fallback
		pool = bundleCertPool()
	}
	return pool
})

// pool should not be modified directly, use CertPool.Clone() if needed.
func loadCA(useSystem bool) *x509.CertPool {
	var pool *x509.CertPool
	if useSystem {
		pool = systemCertPool()
	} else {
		pool = bundleCertPool()
	}
	return pool
}
