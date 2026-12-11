//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The revocation check of the services' TLS peers by the CRLs of the distribution points their certificates name
// (as src/security/crl.cpp for the C++ programs): TS 33.310 clause 6.3.1 ("Validity of certificates received from the
// TLS entity shall be verified by CRLs ... based on the CRL Distribution Point ... extensions in the certificates"),
// clause 7.1 (HTTP, without relying on a secure connection) and clause 7.6 (a cached CRL while valid; no valid CRL is
// an error); the CRL profile of clause 6.1a. LDAP distribution points are not fetched.
//
// Specifications: TS 33.310 V19.5.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19); RFC 5280 sections 4.2.1.13, 5 and 6.3.

package common

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// CRLRetrievalLimits: OpenMCS's choices (TS 33.310 gives none), the same as the C++ programs' (mcx/crl.hpp).
type CRLRetrievalLimits struct {
	FetchTimeout time.Duration // the whole fetch
	MaxCRLBytes  int64         // the largest CRL accepted (clause 7.6: "not expected to grow too large")
	CacheEntries int           // distribution points whose CRL is kept, the least recently used evicted
	RefreshAfter time.Duration // a cached CRL is fetched again after this, even before its nextUpdate
	RetryAfter   time.Duration // no fetch from a distribution point for this long after a failed one
}

// DefaultCRLRetrievalLimits: 5 s, 1 MiB, 32 distribution points, refreshed hourly, retried after 30 s.
var DefaultCRLRetrievalLimits = CRLRetrievalLimits{
	FetchTimeout: 5 * time.Second, MaxCRLBytes: 1 << 20, CacheEntries: 32, RefreshAfter: time.Hour,
	RetryAfter: 30 * time.Second,
}

type cachedCRL struct {
	crl      *x509.RevocationList // nil until a fetch succeeds
	fetched  time.Time
	retryAt  time.Time
	lastUsed time.Time
}

type crlCache struct {
	mutex   sync.Mutex
	limits  CRLRetrievalLimits
	entries map[string]*cachedCRL
	client  *http.Client
}

var crlRetrieval = newCRLCache(DefaultCRLRetrievalLimits)

func newCRLCache(limits CRLRetrievalLimits) *crlCache {
	return &crlCache{
		limits: limits, entries: map[string]*cachedCRL{},
		// Clause 7.1: plain HTTP; no redirect, no proxy from the environment.
		client: &http.Client{
			Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// ------------------------------------------------------------------------------
// Helper: one retrieval event on the log, in the services' JSON form.
func logCRLEvent(event, uri, detail string) {
	raw, _ := json.Marshal(map[string]any{"event": event, "uri": uri, "detail": detail})
	log.Print(string(raw))
}

// ------------------------------------------------------------------------------
// Helper: TS 33.310 clause 6.1a and clause 7.6: a version 2 CRL ("Version 2 CRL according to RFC5280"), not signed
// with MD2, MD5 or SHA-1 (crypto/x509 refuses MD2 and MD5 signatures itself), not a delta CRL; RFC 5280 section
// 5.1.2.5: with a nextUpdate.
func checkCRLProfile(crl *x509.RevocationList) error {
	var tbs, first asn1.RawValue
	if _, err := asn1.Unmarshal(crl.RawTBSRevocationList, &tbs); err != nil {
		return err
	}
	if _, err := asn1.Unmarshal(tbs.Bytes, &first); err != nil {
		return err
	}
	var version int
	if first.Class != asn1.ClassUniversal || first.Tag != asn1.TagInteger {
		return errors.New("CRL not version 2 (TS 33.310 clause 6.1a)")
	}
	if _, err := asn1.Unmarshal(first.FullBytes, &version); err != nil || version != 1 {
		return errors.New("CRL not version 2 (TS 33.310 clause 6.1a)")
	}
	switch crl.SignatureAlgorithm {
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1, x509.MD5WithRSA, x509.MD2WithRSA:
		return errors.New("CRL signature algorithm refused (TS 33.310 clause 6.1a)")
	}
	for _, extension := range crl.Extensions {
		if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 27}) {
			return errors.New("delta CRL refused (TS 33.310 clause 7.6)")
		}
	}
	if crl.NextUpdate.IsZero() {
		return errors.New("CRL without nextUpdate (RFC 5280 section 5.1.2.5)")
	}
	return nil
}

// ------------------------------------------------------------------------------
// TS 33.310 clause 7.1: fetches the CRL of a distribution point over HTTP: a plain GET within the timeout and the size
// limit; DER (RFC 5280 section 4.2.1.13) or PEM; in the profile of clause 6.1a.
func (cache *crlCache) fetch(uri string, limits CRLRetrievalLimits) (*x509.RevocationList, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limits.FetchTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, err
	}
	response, err := cache.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP status %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limits.MaxCRLBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limits.MaxCRLBytes {
		return nil, fmt.Errorf("CRL larger than %d bytes", limits.MaxCRLBytes)
	}
	if bytes.HasPrefix(body, []byte("-----BEGIN")) {
		block, _ := pem.Decode(body)
		if block == nil || block.Type != "X509 CRL" {
			return nil, errors.New("no CRL in the response")
		}
		body = block.Bytes
	}
	crl, err := x509.ParseRevocationList(body)
	if err != nil {
		return nil, err
	}
	return crl, checkCRLProfile(crl)
}

// ------------------------------------------------------------------------------
// TS 33.310 clause 7.6: the CRL of a distribution point: the cached one while valid and within the refresh time, else
// a new one; a failed fetch keeps a valid cached one in use; nil when there is none.
func (cache *crlCache) get(uri string, now time.Time) *x509.RevocationList {
	cache.mutex.Lock()
	limits := cache.limits
	if entry := cache.entries[uri]; entry != nil {
		entry.lastUsed = now
		valid := entry.crl != nil && now.Before(entry.crl.NextUpdate)
		if valid && now.Sub(entry.fetched) < limits.RefreshAfter {
			cache.mutex.Unlock()
			return entry.crl
		}
		if now.Before(entry.retryAt) {
			cache.mutex.Unlock()
			if valid {
				return entry.crl
			}
			return nil
		}
	}
	cache.mutex.Unlock()

	fetched, err := cache.fetch(uri, limits)

	cache.mutex.Lock()
	defer cache.mutex.Unlock()
	entry := cache.entries[uri]
	if entry == nil {
		entry = &cachedCRL{}
		cache.entries[uri] = entry
	}
	entry.lastUsed = now
	if err == nil {
		entry.crl, entry.fetched, entry.retryAt = fetched, now, time.Time{}
		if !now.Before(fetched.NextUpdate) {
			entry.retryAt = now.Add(limits.RetryAfter) // past its nextUpdate: no better than none
		}
		logCRLEvent("crl_fetched", uri, fmt.Sprintf("%d revoked", len(fetched.RevokedCertificateEntries)))
	} else {
		entry.retryAt = now.Add(limits.RetryAfter)
		logCRLEvent("crl_fetch_failed", uri, err.Error())
	}
	for len(cache.entries) > max(limits.CacheEntries, 1) {
		oldest := ""
		for candidate, value := range cache.entries {
			if candidate != uri && (oldest == "" || value.lastUsed.Before(cache.entries[oldest].lastUsed)) {
				oldest = candidate
			}
		}
		if oldest == "" {
			break
		}
		delete(cache.entries, oldest)
	}
	if entry.crl != nil && now.Before(entry.crl.NextUpdate) {
		return entry.crl
	}
	return nil
}

// ------------------------------------------------------------------------------
// RFC 5280 section 6.3.3: the revocation status of a certificate by the CRL of its http distribution points, signed
// by its issuer and current; an error when the certificate is listed or no valid CRL is had (TS 33.310 clause 7.6).
func (cache *crlCache) check(certificate, issuer *x509.Certificate, now time.Time) error {
	reason := "no http CRL distribution point"
	for _, uri := range certificate.CRLDistributionPoints {
		if !strings.HasPrefix(uri, "http://") {
			continue
		}
		crl := cache.get(uri, now)
		if crl == nil {
			reason = "no valid CRL from " + uri
			continue
		}
		if !bytes.Equal(crl.RawIssuer, certificate.RawIssuer) || crl.CheckSignatureFrom(issuer) != nil ||
			now.Before(crl.ThisUpdate) {
			reason = "the CRL of " + uri + " is not a current CRL of the certificate's issuer"
			continue
		}
		for _, entry := range crl.RevokedCertificateEntries {
			if entry.SerialNumber.Cmp(certificate.SerialNumber) == 0 {
				return fmt.Errorf("certificate %s revoked (CRL of %s)", certificate.SerialNumber, uri)
			}
		}
		return nil
	}
	return fmt.Errorf("certificate %s: %s (TS 33.310 clause 7.6)", certificate.SerialNumber, reason)
}

// ------------------------------------------------------------------------------
// TS 33.310 clause 6.3.1: tls.Config.VerifyConnection of the services: every certificate of the verified chain that
// names CRL distribution points is checked against their CRL; certificates naming none are not checked. A
// connection whose peer was not verified (a server that asks for no client certificate) has nothing to check.
func verifyRevocation(state tls.ConnectionState) error {
	if len(state.VerifiedChains) == 0 {
		return nil
	}
	chain, now := state.VerifiedChains[0], time.Now()
	for index := 0; index+1 < len(chain); index++ {
		if len(chain[index].CRLDistributionPoints) == 0 {
			continue
		}
		if err := crlRetrieval.check(chain[index], chain[index+1], now); err != nil {
			return err
		}
	}
	return nil
}
