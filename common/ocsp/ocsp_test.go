package ocsp

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

func createOCSPTestChain(t *testing.T, ocspURL string) (leafDER, issuerDER []byte, leafCert, issuerCert *x509.Certificate, issuerKey *rsa.PrivateKey) {
	t.Helper()
	var err error
	issuerKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuerTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	issuerDER, err = x509.CreateCertificate(rand.Reader, issuerTmpl, issuerTmpl, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	issuerCert, err = x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "leaf.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsage(crypto.SHA256)},
		OCSPServer:   []string{ocspURL},
	}
	_ = leafTmpl.ExtKeyUsage
	leafTmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	leafDER, err = x509.CreateCertificate(rand.Reader, leafTmpl, issuerCert, &leafKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err = x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return leafDER, issuerDER, leafCert, issuerCert, issuerKey
}

func TestGetOCSPForCertContextValidation(t *testing.T) {
	var handler http.HandlerFunc
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler(w, r)
	}))
	defer srv.Close()

	leafDER, issuerDER, leafCert, issuerCert, issuerKey := createOCSPTestChain(t, srv.URL)
	chain := [][]byte{leafDER, issuerDER}

	makeResp := func(status int, nextUpdate time.Time) []byte {
		t.Helper()
		respBytes, err := ocsp.CreateResponse(issuerCert, issuerCert, ocsp.Response{
			Status:       status,
			SerialNumber: leafCert.SerialNumber,
			ThisUpdate:   time.Now().Add(-time.Minute),
			NextUpdate:   nextUpdate,
			RevokedAt:    time.Now().Add(-time.Minute),
		}, issuerKey)
		if err != nil {
			t.Fatal(err)
		}
		return respBytes
	}

	t.Run("non_200_status_rejected", func(t *testing.T) {
		handler = func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
		}
		_, err := GetOCSPForCertContext(context.Background(), chain)
		if err == nil || !strings.Contains(err.Error(), "502") {
			t.Fatalf("expected 502 error, got %v", err)
		}
	})

	t.Run("malformed_der_rejected", func(t *testing.T) {
		handler = func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("not-der"))
		}
		if _, err := GetOCSPForCertContext(context.Background(), chain); err == nil {
			t.Fatal("expected error on malformed OCSP DER")
		}
	})

	t.Run("revoked_status_rejected", func(t *testing.T) {
		raw := makeResp(ocsp.Revoked, time.Now().Add(time.Hour))
		handler = func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(raw)
		}
		_, err := GetOCSPForCertContext(context.Background(), chain)
		if err == nil || !strings.Contains(err.Error(), "status not good") {
			t.Fatalf("expected status not good error, got %v", err)
		}
	})

	t.Run("expired_next_update_rejected", func(t *testing.T) {
		raw := makeResp(ocsp.Good, time.Now().Add(-time.Minute))
		handler = func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(raw)
		}
		_, err := GetOCSPForCertContext(context.Background(), chain)
		if err == nil || !strings.Contains(err.Error(), "expired") {
			t.Fatalf("expected expired error, got %v", err)
		}
	})

	t.Run("valid_good_response_accepted", func(t *testing.T) {
		raw := makeResp(ocsp.Good, time.Now().Add(time.Hour))
		handler = func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(raw)
		}
		got, err := GetOCSPForCertContext(context.Background(), chain)
		if err != nil {
			t.Fatalf("expected valid OCSP response, got %v", err)
		}
		if len(got) != len(raw) {
			t.Fatalf("got %d bytes, want %d", len(got), len(raw))
		}
	})
}
