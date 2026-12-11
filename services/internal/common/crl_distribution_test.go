//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The revocation check of TLS peers by the CRL of their distribution point (crl_distribution.go): an HTTPS server
// whose certificate names a distribution point served by a test HTTP server, reached through TLSProfile.
//
// Specifications: TS 33.310 V19.5.0 (Rel-19) clauses 6.1a, 6.3.1, 7.1 and 7.6; RFC 5280 sections 4.2.1.13 and 5.

package common

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type crlTestPKI struct {
	ca       *x509.Certificate
	caKey    *ecdsa.PrivateKey
	server   tls.Certificate
	serial   *big.Int
	pool     *x509.CertPool
	mutex    sync.Mutex
	status   int
	body     []byte
	requests atomic.Int32
}

// ------------------------------------------------------------------------------
// Helper: a CA, and a server certificate for 127.0.0.1 naming the distribution point uri.
func newCRLTestPKI(t *testing.T, uri string) *crlTestPKI {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{Organization: []string{"OpenMCS test"}, CommonName: "CRL test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	serverKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, CRLDistributionPoints: []string{uri},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &crlTestPKI{
		ca: ca, caKey: caKey, serial: leaf.SerialNumber, pool: pool, status: http.StatusNotFound,
		server: tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: serverKey},
	}
}

// ------------------------------------------------------------------------------
// Helper: a CRL of the test CA, listing revoked serials, valid from thisUpdate to nextUpdate.
func (pki *crlTestPKI) crl(t *testing.T, thisUpdate, nextUpdate time.Time, revoked ...*big.Int) []byte {
	t.Helper()
	entries := []x509.RevocationListEntry{}
	for _, serial := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: thisUpdate})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(time.Now().UnixNano()), ThisUpdate: thisUpdate, NextUpdate: nextUpdate,
		RevokedCertificateEntries: entries,
	}, pki.ca, pki.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func (pki *crlTestPKI) answer(status int, body []byte) {
	pki.mutex.Lock()
	defer pki.mutex.Unlock()
	pki.status, pki.body = status, body
}

func (pki *crlTestPKI) ServeHTTP(writer http.ResponseWriter, _ *http.Request) {
	pki.requests.Add(1)
	pki.mutex.Lock()
	defer pki.mutex.Unlock()
	writer.WriteHeader(pki.status)
	_, _ = writer.Write(pki.body)
}

// ------------------------------------------------------------------------------
// Helper: the distribution point and an HTTPS server whose certificate names it; get reaches the server through
// TLSProfile. The cache is replaced for the test and restored after it.
func startCRLTest(t *testing.T) (*crlTestPKI, func() error) {
	t.Helper()
	point := httptest.NewUnstartedServer(nil)
	pki := newCRLTestPKI(t, "http://"+point.Listener.Addr().String()+"/ca.crl")
	point.Config.Handler = pki
	point.Start()
	t.Cleanup(point.Close)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = TLSProfile(&tls.Config{Certificates: []tls.Certificate{pki.server}})
	server.StartTLS()
	t.Cleanup(server.Close)
	t.Cleanup(func() { crlRetrieval = newCRLCache(DefaultCRLRetrievalLimits) })
	get := func() error {
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			TLSClientConfig: TLSProfile(&tls.Config{RootCAs: pki.pool}), DisableKeepAlives: true,
		}}
		response, err := client.Get(server.URL)
		if err == nil {
			_ = response.Body.Close()
		}
		return err
	}
	return pki, get
}

// ------------------------------------------------------------------------------
func TestCRLDistributionPoint(t *testing.T) {
	pki, get := startCRLTest(t)
	limits := DefaultCRLRetrievalLimits
	limits.RetryAfter = 0
	reset := func(status int, body []byte) {
		crlRetrieval = newCRLCache(limits)
		pki.answer(status, body)
	}
	now := time.Now()
	valid := pki.crl(t, now.Add(-time.Minute), now.Add(time.Hour))
	revoked := pki.crl(t, now.Add(-time.Minute), now.Add(time.Hour), pki.serial)

	// Clauses 6.3.1 and 7.1: the distribution point's CRL does not list the server: accepted; clause 7.6: cached.
	reset(http.StatusOK, valid)
	if err := get(); err != nil {
		t.Fatalf("valid CRL refused: %v", err)
	}
	if err := get(); err != nil || pki.requests.Load() != 1 {
		t.Fatalf("cached CRL not used: %v, %d requests", err, pki.requests.Load())
	}
	// Listed (PEM accepted): refused.
	reset(http.StatusOK, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: revoked}))
	if err := get(); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked certificate accepted: %v", err)
	}
	// Clause 7.6: no valid CRL: a failed fetch, an expired CRL, a CRL beyond the size limit.
	for name, body := range map[string][]byte{
		"404":     nil,
		"expired": pki.crl(t, now.Add(-2*time.Hour), now.Add(-time.Hour)),
		"garbage": []byte("not a CRL"),
	} {
		status := http.StatusOK
		if body == nil {
			status = http.StatusNotFound
		}
		reset(status, body)
		if err := get(); err == nil {
			t.Fatalf("%s: accepted without a valid CRL", name)
		}
	}
	limits.MaxCRLBytes = 64
	reset(http.StatusOK, valid)
	if err := get(); err == nil {
		t.Fatal("CRL beyond the size limit accepted")
	}
}

// ------------------------------------------------------------------------------
func TestCRLRefresh(t *testing.T) {
	pki, get := startCRLTest(t)
	limits := DefaultCRLRetrievalLimits
	limits.RetryAfter = 0
	reset := func(status int, body []byte) {
		crlRetrieval = newCRLCache(limits)
		pki.answer(status, body)
	}
	now := time.Now()
	valid := pki.crl(t, now.Add(-time.Minute), now.Add(time.Hour))
	revoked := pki.crl(t, now.Add(-time.Minute), now.Add(time.Hour), pki.serial)

	// Refresh: past the refresh time the CRL is fetched again; a failed refresh keeps the valid cached CRL.
	limits.RefreshAfter = 0
	reset(http.StatusOK, valid)
	if err := get(); err != nil {
		t.Fatalf("valid CRL refused: %v", err)
	}
	pki.answer(http.StatusOK, revoked)
	if err := get(); err == nil {
		t.Fatal("certificate revoked since the cached CRL accepted")
	}
	pki.answer(http.StatusOK, valid)
	if err := get(); err != nil {
		t.Fatalf("refreshed CRL refused: %v", err)
	}
	pki.answer(http.StatusServiceUnavailable, nil)
	if err := get(); err != nil {
		t.Fatalf("failed refresh dropped the valid cached CRL: %v", err)
	}
}

// ------------------------------------------------------------------------------
// Clause 6.1a: the profile of a fetched CRL.
func TestCheckCRLProfile(t *testing.T) {
	pki := newCRLTestPKI(t, "http://127.0.0.1:1/ca.crl")
	now := time.Now()
	parsed, err := x509.ParseRevocationList(pki.crl(t, now, now.Add(time.Hour)))
	if err != nil || checkCRLProfile(parsed) != nil {
		t.Fatalf("valid CRL refused: %v %v", err, checkCRLProfile(parsed))
	}
	withoutNext := *parsed
	withoutNext.NextUpdate = time.Time{}
	if checkCRLProfile(&withoutNext) == nil {
		t.Fatal("CRL without nextUpdate accepted")
	}
	sha1 := *parsed
	sha1.SignatureAlgorithm = x509.ECDSAWithSHA1
	if checkCRLProfile(&sha1) == nil {
		t.Fatal("SHA-1 CRL accepted")
	}
}
