package tls

import (
	"crypto/x509"
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/common/protocol/tls/cert"
)

func TestStopAllOcspTickersStopsRegisteredTickers(t *testing.T) {
	StopAllOcspTickers()
	t.Cleanup(StopAllOcspTickers)

	var stops atomic.Int32
	registerOcspTicker(nil)
	registerOcspTicker(func() { stops.Add(1) })
	registerOcspTicker(func() { stops.Add(1) })

	StopAllOcspTickers()
	if got := stops.Load(); got != 2 {
		t.Fatalf("stop count = %d, want 2", got)
	}

	// Second stop should be a no-op once registry is drained.
	StopAllOcspTickers()
	if got := stops.Load(); got != 2 {
		t.Fatalf("stop count after second stop = %d, want 2", got)
	}
}

func TestOneTimeLoadingSkipsOcspTickerRegistration(t *testing.T) {
	StopAllOcspTickers()
	t.Cleanup(StopAllOcspTickers)

	ca, _ := cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign))
	leaf, _ := cert.MustGenerate(ca, cert.CommonName("example.com"), cert.DNSNames("example.com"))

	caCert := ParseCertificate(ca)
	caCert.Usage = Certificate_AUTHORITY_ISSUE
	caCert.OneTimeLoading = true

	leafCert := ParseCertificate(leaf)
	leafCert.Usage = Certificate_ENCIPHERMENT
	leafCert.OneTimeLoading = true

	cfg := &Config{Certificate: []*Certificate{caCert, leafCert}}
	if cas := cfg.getCustomCA(); len(cas) != 1 {
		t.Fatalf("getCustomCA len = %d, want 1", len(cas))
	}
	if certs := cfg.BuildCertificates(); len(certs) != 1 {
		t.Fatalf("BuildCertificates len = %d, want 1", len(certs))
	}

	ocspTickerRegistry.Lock()
	registered := len(ocspTickerRegistry.stopFuncs)
	ocspTickerRegistry.Unlock()
	if registered != 0 {
		t.Fatalf("OneTimeLoading=true registered %d ticker(s), want 0", registered)
	}

	caCert.OneTimeLoading = false
	leafCert.OneTimeLoading = false
	_ = cfg.getCustomCA()
	_ = cfg.BuildCertificates()

	ocspTickerRegistry.Lock()
	registered = len(ocspTickerRegistry.stopFuncs)
	ocspTickerRegistry.Unlock()
	if registered != 2 {
		t.Fatalf("OneTimeLoading=false registered %d ticker(s), want 2", registered)
	}
}
