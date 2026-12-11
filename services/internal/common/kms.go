//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// KMS: the key management server of TS 33.180 clause 5.3, answering the KMS requests of annex D.2 (Initialize,
// KeyProvision and CertCache, over direct TLS) of the key management clients in the MC UEs, the MC servers and the
// GMS, each with its access token (clause 5.3.3), with the KMS responses of annex D.3, computed by the native
// ECCSI/SAKKE key tool.
//
// Specifications: TS 33.180 V19.4.0 (Rel-19), TS 24.282 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), RFC 6507,
// RFC 6508, RFC 5905.
package common

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// TS 33.180 clause 5.3.1.2: the key period of the identity keys, 30 days (in seconds), unless
	// security.kms_key_period_seconds sets another; OpenMCS: no shorter period than a minute.
	kmsKeyPeriodSeconds    = 30 * 24 * 60 * 60
	minKMSKeyPeriodSeconds = 60
	// RFC 5905 section 6: the seconds from the NTP epoch (1900) to the Unix epoch (1970).
	ntpUnixOffset = 2208988800
	// The largest request body read: anything at all is refused (no TrK/InK, annex D.2.2), one byte more than
	// 64 KiB tells a large body from a small one.
	kmsMaxRequestBody = 64<<10 + 1
	// OpenMCS: key tool runs at a time (each one a process); further requests wait for a slot.
	maxConcurrentKeyTool = 4
)

// KeyTool is the native, standard ECCSI/SAKKE backend. Inputs and outputs can
// contain private key material: never include either in logs or HTTP errors.
type KeyTool func(map[string]any) (json.RawMessage, error)

// ------------------------------------------------------------------------------
// Helper: an option that replaces the ECCSI/SAKKE key tool.
func WithKeyTool(fn KeyTool) Option { return func(svc *service) { svc.keyTool = fn } }

// ------------------------------------------------------------------------------
// Helper: runs mcx-keytool, the native ECCSI (RFC 6507) and SAKKE (RFC 6508) backend, with one JSON request on its
// standard input, and returns its JSON answer.
func nativeKeyTool(input map[string]any) (json.RawMessage, error) {
	raw, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "mcx-keytool")
	cmd.Stdin = bytes.NewReader(raw)
	var output, failure bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &failure
	if err = cmd.Run(); err != nil {
		// The IS proxy's reason names no key material (see mcx-keytool).
		if reason := strings.TrimSpace(failure.String()); strings.HasPrefix(reason, "is-proxy: ") && len(reason) < 200 {
			return nil, errors.New(reason)
		}
		return nil, errors.New("native key operation unavailable")
	}
	if output.Len() > 1<<20 || !json.Valid(output.Bytes()) {
		return nil, errors.New("invalid native key response")
	}
	return json.RawMessage(output.Bytes()), nil
}

// ------------------------------------------------------------------------------
// Helper: runs the key tool for a request, at most maxConcurrentKeyTool at a time; the requests do not wait for
// one another otherwise (the key tool keeps no state between runs).
func (svc *service) runKeyTool(input map[string]any) (json.RawMessage, error) {
	svc.keyToolSlots <- struct{}{}
	defer func() { <-svc.keyToolSlots }()
	return svc.keyTool(input)
}

// ------------------------------------------------------------------------------
// TS 33.180 clause 5.3.1.2: the key period of the identity keys, in seconds: security.kms_key_period_seconds, else
// 30 days.
func (svc *service) keyPeriodSeconds() uint64 {
	if period := svc.cfg.Security.KMSKeyPeriodSeconds; period != 0 {
		return period
	}
	return kmsKeyPeriodSeconds
}

// ------------------------------------------------------------------------------
// TS 33.180 clause 5.3.1.2: loads the Home KMS's authority (its secrets and the public parameters of its KMS
// certificate, annex D.3.2) from the data directory, or has the key tool generate it (key period keyPeriodSeconds) and
// persists it privately; without the key tool the KMS stays unavailable.
func (svc *service) initializeKMS() error {
	path := filepath.Join(svc.dataDir, "kms-authority.json")
	raw, err := os.ReadFile(path)
	if err == nil {
		if !json.Valid(raw) {
			return errors.New("invalid persisted KMS authority")
		}
		info, statErr := os.Stat(path)
		if statErr != nil || info.Mode().Perm()&0077 != 0 {
			return errors.New("KMS authority permissions must be private")
		}
		svc.kmsAuthority = raw
		return nil
	}
	if !os.IsNotExist(err) {
		return errors.New("cannot read KMS authority")
	}
	raw, err = svc.keyTool(map[string]any{"op": "authority-generate", "kms_uri": svc.cfg.Endpoints.KMS, "key_period": svc.keyPeriodSeconds(), "key_offset": 0})
	if err != nil {
		svc.kmsError = err
		return nil
	}
	if !json.Valid(raw) {
		return errors.New("invalid generated KMS authority")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("cannot create KMS authority")
	}
	_, err = file.Write(raw)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return errors.New("cannot persist KMS authority")
	}
	svc.kmsAuthority = raw
	return nil
}

// ------------------------------------------------------------------------------
// RFC 5905 section 6: the full NTP seconds of the 32-bit seconds field of an NTP timestamp (TS 33.180 annex D.2.4:
// "a NTP-UTC 64-bit timestamp as defined in IETF RFC 5905"), which carries the era offset only: "the seconds field
// is divided into a 32-bit Era Number field and a 32-bit Era Offset field"; eras "can be derived from external
// means", here the local clock: the era that puts the timestamp nearest to now, "correct values are obtained even if
// the client and server are in adjacent eras" (within 68 years).
func ntpFromWire(seconds uint32, now uint64) uint64 {
	era := now >> 32
	best := era<<32 | uint64(seconds)
	distance := func(value uint64) uint64 {
		if value > now {
			return value - now
		}
		return now - value
	}
	if value := (era-1)<<32 | uint64(seconds); era > 0 && distance(value) < distance(best) {
		best = value
	}
	if value := (era+1)<<32 | uint64(seconds); era < 1<<32-1 && distance(value) < distance(best) {
		best = value
	}
	return best
}

// ------------------------------------------------------------------------------
// TS 33.180 annex D.2: the KMS request URIs (init, keyprov and certcache).
func (svc *service) routesKMS(mux *http.ServeMux) {
	mux.HandleFunc("GET /readyz", func(writer http.ResponseWriter, _ *http.Request) {
		if svc.kmsError != nil || len(svc.kmsAuthority) == 0 {
			writeJSON(writer, http.StatusServiceUnavailable, map[string]string{"status": "unavailable", "reason": "native KMS backend unavailable"})
			return
		}
		writeJSON(writer, http.StatusOK, map[string]string{"status": "ready"})
	})
	mux.HandleFunc("POST /keymanagement/identity/v1/{operation}", svc.kmsProvision)
	// TS 33.180 annex D.2.5: a client naming the version of the cache it holds gets the current one.
	mux.HandleFunc("POST /keymanagement/identity/v1/certcache/{version}", svc.kmsProvision)
	mux.HandleFunc("POST /keymanagement/identity/v1/keyprov/{identity}", svc.kmsProvision)
	mux.HandleFunc("POST /keymanagement/identity/v1/keyprov/{identity}/{timestamp}", svc.kmsProvision)
}

// ------------------------------------------------------------------------------
// TS 33.180 annex D.2.3, D.2.4 and D.2.5: answers a KMS Initialize, KeyProvision or CertCache request with its KMS
// response XML (annex D.3): for a signed-in user with the key management scope (annex B.4.2.2), its MCPTT, MCData
// or MCVideo ID; for the key management client of an MC server or the GMS (key_clients.go), the identity its access
// token names, a KeyProvision request naming no other. A KeyProvision request may name the key period by its NTP
// timestamp (RFC 5905).
func (svc *service) kmsProvision(writer http.ResponseWriter, request *http.Request) {
	user := ""
	operation := request.PathValue("operation")
	if request.PathValue("version") != "" {
		operation = "certcache"
	}
	if operation == "" {
		operation = "keyprov"
	}
	if operation != "init" && operation != "keyprov" && operation != "certcache" {
		writeJSON(writer, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	if identity, server := svc.keyClientIdentity(request); server {
		if id := request.PathValue("identity"); id != "" && id != identity {
			writeJSON(writer, http.StatusForbidden, map[string]string{"error": "forbidden_identity"})
			return
		}
		user = identity
	} else {
		// authenticateBearer: a key management scope of any MC service (TS 33.180 clause 5.1.3.1: "This key
		// management authorisation may be repeated for each KM service the user is authorised to use").
		claims, ok := svc.authenticateBearer(writer, request)
		if !ok {
			return
		}
		id := request.PathValue("identity")
		// Key material for the MCPTT ID (a KeyProvision request naming no other identity) under the MCPTT KMS scope
		// only (TS 33.180 annex B.4.2.2); KMS Initialize and CertCache under any key management scope.
		if operation == "keyprov" && (id == "" || id == claims.MCPTTID) && !containsWord(claims.Scope, scopePTTKeys) {
			insufficientScope(writer, scopePTTKeys)
			return
		}
		current, exists := svc.siteUser("mcptt_id", claims.MCPTTID)
		// An OpenMCS token names the user's MC client as well (TokenClaims.OpenMCS).
		if !exists || (claims.OpenMCS() && current.ClientID != claims.MCClientID) {
			writeJSON(writer, http.StatusForbidden, map[string]string{"error": "forbidden_identity"})
			return
		}
		user = claims.MCPTTID
		if id != "" && id != user {
			// TS 33.180 clause 5.3 and TS 24.282 clause 6.6: key material for the user's MCData ID,
			// which signs and receives MCData PCKs, under the MCData KMS scope; and
			// (TS 24.281 clause 4.7) for its MCVideo ID under the MCVideo KMS scope.
			data := claims.MCDataID != "" && id == claims.MCDataID && current.MCDataID == claims.MCDataID &&
				containsWord(claims.Scope, scopeDataKeys)
			video := claims.MCVideoID != "" && id == claims.MCVideoID && current.MCVideoID == claims.MCVideoID &&
				containsWord(claims.Scope, scopeVideoKeys)
			if !data && !video {
				writeJSON(writer, http.StatusForbidden, map[string]string{"error": "forbidden_identity"})
				return
			}
			user = id
		}
	}
	// TS 33.180 clause 5.3.2 and annex D.2.2: a user with a TrK or InK (security.transport_keys) may send a signed
	// KMS request; the key tool verifies it (signature under that user's integrity key, KmsUri, Time within
	// security.kms_request_window_seconds, ClientReqUrl). Any other user's request has no body (TLS profile).
	body, err := io.ReadAll(io.LimitReader(request.Body, kmsMaxRequestBody))
	transportKeys, protectedUser := svc.cfg.Security.TransportKeys[user]
	if err != nil || len(body) >= kmsMaxRequestBody || (len(body) > 0 && !protectedUser) {
		writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "unsupported_request_body"})
		return
	}
	now := uint64(svc.now().Unix() + ntpUnixOffset)
	requestURI := svc.cfg.Endpoints.KMS + request.URL.RequestURI()
	var transport map[string]any
	if protectedUser {
		transport = map[string]any{"transport_keys": map[string]json.RawMessage{user: transportKeys}}
	}
	if len(body) > 0 {
		if svc.kmsError != nil || len(svc.kmsAuthority) == 0 {
			writeJSON(writer, http.StatusServiceUnavailable, map[string]string{"error": "kms_unavailable"})
			return
		}
		check := map[string]any{"op": "kms-verify-request", "authority": svc.kmsAuthority, "user_uri": user,
			"request_uri": requestURI, "ntp_seconds": now, "request_xml": string(body), "security": transport,
			"window_seconds": svc.cfg.Security.KMSRequestWindowSeconds}
		if _, verifyErr := svc.runKeyTool(check); verifyErr != nil {
			svc.logEvent("kms_signed_request_refused", map[string]any{"user": user, "operation": operation})
			writeJSON(writer, http.StatusForbidden, map[string]string{"error": "invalid_signed_request"})
			return
		}
		svc.logEvent("kms_signed_request", map[string]any{"user": user, "operation": operation})
	}
	if requested := request.PathValue("timestamp"); requested != "" {
		value, parseErr := strconv.ParseUint(requested, 16, 64)
		if parseErr != nil || len(requested) != 16 {
			writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "invalid_timestamp"})
			return
		}
		// A client cannot request future identity keys or arbitrary historical periods.
		selected := ntpFromWire(uint32(value>>32), now)
		if selected > now || now-selected > svc.keyPeriodSeconds() {
			writeJSON(writer, http.StatusForbidden, map[string]string{"error": "unavailable_key_period"})
			return
		}
		now = selected
	}
	if svc.kmsError != nil || len(svc.kmsAuthority) == 0 {
		writeJSON(writer, http.StatusServiceUnavailable, map[string]string{"error": "kms_unavailable"})
		return
	}
	input := map[string]any{"op": "kms-" + operation, "authority": svc.kmsAuthority, "user_uri": user, "ntp_seconds": now, "request_uri": requestURI}
	if transport != nil {
		input["security"] = transport
	}
	// TS 33.180 annex D.2.5: the External KMS certificates loaded onto this KMS (security.external_kms_certificates).
	if operation == "certcache" && len(svc.cfg.Security.ExternalKMSCertificates) > 0 {
		input["external_certificates"] = svc.cfg.Security.ExternalKMSCertificates
	}
	raw, err := svc.runKeyTool(input)
	var result struct {
		XML string `json:"xml"`
	}
	if err != nil || json.Unmarshal(raw, &result) != nil || result.XML == "" {
		writeJSON(writer, http.StatusServiceUnavailable, map[string]string{"error": "key_provision_failed"})
		return
	}
	if transport != nil {
		// TS 33.180 annexes D.3.1 and D.3.3.2: the response signed and its key set wrapped with the user's keys.
		svc.logEvent("kms_protected_response", map[string]any{"user": user, "operation": operation})
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/xml")
	writer.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(writer, result.XML)
}
