package ocsp

import (
	"bytes"
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"golang.org/x/crypto/ocsp"
)

// ocspHTTPClient is a shared HTTP client with timeouts for OCSP requests,
// preventing indefinite hangs when OCSP/issuer servers are unresponsive.
var ocspHTTPClient = &http.Client{
	Timeout: 30 * time.Second,
}

func GetOCSPForFile(path string) ([]byte, error) {
	return filesystem.ReadFile(path)
}

func CheckOCSPFileIsNotExist(path string) bool {
	_, err := os.Stat(path)
	if err != nil {
		return os.IsNotExist(err)
	}
	return false
}

func GetOCSPStapling(cert [][]byte, path string) ([]byte, error) {
	ocspData, err := GetOCSPForFile(path)
	if err != nil {
		ocspData, err = GetOCSPForCert(cert)
		if err != nil {
			return nil, err
		}
		if !CheckOCSPFileIsNotExist(path) {
			err = os.Remove(path)
			if err != nil {
				return nil, err
			}
		}
		newFile, err := os.Create(path)
		if err != nil {
			return nil, err
		}
		_, writeErr := newFile.Write(ocspData)
		newFile.Close()
		if writeErr != nil {
			return nil, writeErr
		}
	}
	return ocspData, nil
}

func GetOCSPForCert(cert [][]byte) ([]byte, error) {
	return GetOCSPForCertContext(context.Background(), cert)
}

func GetOCSPForCertContext(ctx context.Context, cert [][]byte) ([]byte, error) {
	if len(cert) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	issuedCert, err := x509.ParseCertificate(cert[0])
	if err != nil {
		return nil, errors.New("failed to parse leaf certificate").Base(err)
	}
	if len(issuedCert.OCSPServer) == 0 {
		return nil, errors.New("no OCSP server specified in cert")
	}

	var issuerCert *x509.Certificate
	if len(cert) > 1 {
		issuerCert, err = x509.ParseCertificate(cert[1])
		if err != nil {
			return nil, errors.New("failed to parse issuer certificate").Base(err)
		}
	} else {
		if len(issuedCert.IssuingCertificateURL) == 0 {
			return nil, errors.New("no issuing certificate URL")
		}
		req, errC := http.NewRequestWithContext(ctx, http.MethodGet, issuedCert.IssuingCertificateURL[0], nil)
		if errC != nil {
			return nil, errors.New("failed to create issuer cert request").Base(errC)
		}
		resp, errC := ocspHTTPClient.Do(req)
		if errC != nil {
			return nil, errors.New("failed to fetch issuer certificate").Base(errC)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, errors.New("issuer certificate server returned status ", resp.StatusCode)
		}

		issuerBytes, errC := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1MB cap
		if errC != nil {
			return nil, errors.New(errC)
		}

		issuerCert, errC = x509.ParseCertificate(issuerBytes)
		if errC != nil {
			return nil, errors.New(errC)
		}
	}

	ocspReq, err := ocsp.CreateRequest(issuedCert, issuerCert, nil)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, issuedCert.OCSPServer[0], bytes.NewReader(ocspReq))
	if err != nil {
		return nil, errors.New(err)
	}
	httpReq.Header.Set("Content-Type", "application/ocsp-request")
	resp, err := ocspHTTPClient.Do(httpReq)
	if err != nil {
		return nil, errors.New(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("ocsp server returned status ", resp.StatusCode)
	}
	ocspResBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1MB cap
	if err != nil {
		return nil, errors.New(err)
	}

	parsed, err := ocsp.ParseResponseForCert(ocspResBytes, issuedCert, issuerCert)
	if err != nil {
		return nil, errors.New("invalid OCSP response").Base(err)
	}
	if parsed.Status != ocsp.Good {
		return nil, errors.New("OCSP certificate status not good: ", parsed.Status)
	}
	if !parsed.NextUpdate.IsZero() && parsed.NextUpdate.Before(time.Now()) {
		return nil, errors.New("OCSP response already expired")
	}
	return ocspResBytes, nil
}
