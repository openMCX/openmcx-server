//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Certificate revocation by CRLs on an OpenSSL TLS context: the CRLs of a configured file and the CRLs retrieved over
// HTTP from the CRL distribution point a received certificate names, cached until their nextUpdate.
//
// Specifications: TS 33.310 V19.5.0 (Rel-19) clauses 6.1.1, 6.1.3a, 6.1a, 6.3.1, 7.1 and 7.6, TS 33.180 V19.4.0
// (Rel-19) clause 6.1.1; RFC 5280 sections 4.2.1.13, 5 and 6.3.
#pragma once
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace mcx {

// The limits of CRL retrieval (OpenMCS's choices; TS 33.310 gives none), process-wide.
struct CrlRetrievalLimits {
  // The whole fetch: connection, request and the CRL received.
  std::chrono::milliseconds fetch_timeout{5000};
  // The largest CRL accepted (clause 7.6: "the full CRL is not expected to grow too large").
  std::size_t max_crl_bytes = std::size_t{1} << 20; // 1 MiB
  // The number of distribution points whose CRL is kept; the least recently used goes first.
  std::size_t cache_entries = 32;
  // A cached CRL is fetched again after this time even before its nextUpdate, so that a certificate revoked since
  // is refused within it; the cached CRL stays in use, while within its nextUpdate, when that fetch fails.
  std::chrono::seconds refresh_after{3600};
  // After a failed fetch, the distribution point is not asked again for this long.
  std::chrono::seconds retry_after{30};
};

// TS 33.310 clause 6.1a: a CRL in the profile, a version 2 CRL whose signature hash is not MD2, MD5 or SHA-1; clause
// 7.6: a full CRL, not a delta CRL. Throws std::runtime_error naming what (the CRL's source) otherwise.
void check_crl_profile(const X509_CRL *crl, const std::string &what);

// TS 33.310 clause 6.1a: the CRLs of a PEM file, each in the profile of clause 6.1a and a full CRL (clause 7.6;
// check_crl_profile). A file that cannot be read, holds no CRL or a CRL outside the profile throws.
std::vector<std::shared_ptr<X509_CRL>> load_crl_file(const std::string &path);

// TS 33.310 clauses 6.3.1, 7.1 and 7.6: has the TLS context check the revocation status of every certificate of the
// peer's chain (RFC 5280 section 6.3) when its handshake verifies it. A certificate that names http CRL distribution
// points (RFC 5280 section 4.2.1.13) is checked against the CRL of its issuer: one in the context's store (a
// configured CRL file) while that is current, else the one retrieved from its distribution point (cached; fetched
// over plain HTTP, clause 7.1). No valid CRL, or the certificate listed, fails the handshake (clause 7.6). A
// certificate without a distribution point needs a CRL in the store when every_certificate is set (a configured CRL
// file), and is otherwise not checked. The context's verify callback is kept and called after this check.
void enable_crl_checking(SSL_CTX *ctx, bool every_certificate);

// TS 33.180 clause 6.1.1 with TS 33.310 clauses 6.1.1 and 6.1a: as above, every certificate needing a CRL, with the
// CRLs of crl_file (a PEM file, load_crl_file) read again at each verification, so that a CRL replaced in it applies
// to the next handshake; a current CRL of the issuer there spares the fetch from the distribution point. For a
// long-lived context (the SIP TLS transports); a file that cannot be read at a handshake leaves no CRL of it (the
// handshake fails) and is reported as "crl_file_failed". crl_file empty: enable_crl_checking(ctx, false).
void enable_crl_checking(SSL_CTX *ctx, const std::string &crl_file);

// The process-wide limits (set before the first handshake) and the cache (cleared: every CRL is fetched again).
void set_crl_retrieval_limits(const CrlRetrievalLimits &limits);
void clear_crl_cache();

// Where the retrievals are reported: kind "crl_fetched" (detail: the number of certificates the CRL lists) or
// "crl_fetch_failed" (detail: why), with the distribution point's URI, or "crl_file_failed" (detail: why), with the
// CRL file's path. None by default.
using CrlEventSink = std::function<void(std::string_view kind, const std::string &uri, const std::string &detail)>;
void set_crl_event_sink(CrlEventSink sink);

} // namespace mcx
