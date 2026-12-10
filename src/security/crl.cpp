//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// Certificate revocation by CRLs on an OpenSSL TLS context (mcx/crl.hpp): the CRLs of a configured file and those
// retrieved over HTTP from the CRL distribution points the received certificates name, cached until their nextUpdate.
//
// Specifications: TS 33.310 V19.5.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19); RFC 5280.
#include "mcx/crl.hpp"

#include <curl/curl.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <ctime>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

namespace mcx {
namespace {
using SteadyClock = std::chrono::steady_clock;
using Crl = std::shared_ptr<X509_CRL>;

//------------------------------------------------------------------------------
// The cache of retrieved CRLs, by distribution point URI.
struct CachedCrl {
  Crl crl;                          // empty until a fetch succeeds
  std::time_t next_update = 0;      // the CRL's nextUpdate
  SteadyClock::time_point fetched;  // when the CRL was fetched
  SteadyClock::time_point retry_at; // no fetch before this, after a failed one
  SteadyClock::time_point used;     // for the least recently used eviction
};

struct CrlCache {
  std::mutex mutex;
  CrlRetrievalLimits limits;
  std::map<std::string, CachedCrl> entries;
  CrlEventSink sink;
};

CrlCache &cache() {
  static CrlCache instance;
  return instance;
}

//------------------------------------------------------------------------------
// Helper: reports one retrieval event to the process's sink, if any.
void report(std::string_view kind, const std::string &uri, const std::string &detail) {
  CrlEventSink sink;
  {
    std::lock_guard lock(cache().mutex);
    sink = cache().sink;
  }
  if (sink) sink(kind, uri, detail);
}

//------------------------------------------------------------------------------
// Helper: ASN1_TIME as time_t; 0 when absent.
std::time_t to_time(const ASN1_TIME *time) {
  if (!time) return 0;
  std::tm parts{};
  if (ASN1_TIME_to_tm(time, &parts) != 1) return 0;
  return timegm(&parts);
}

//------------------------------------------------------------------------------
// Helper: RFC 5280 section 4.2.1.13: the URIs of the full names of a certificate's CRL distribution points; nullopt
// when the certificate has no CRL distribution points extension.
std::optional<std::vector<std::string>> distribution_points(X509 *certificate) {
  int critical = 0;
  auto *points = static_cast<STACK_OF(DIST_POINT) *>(
      X509_get_ext_d2i(certificate, NID_crl_distribution_points, &critical, nullptr));
  if (!points) {
    ERR_clear_error();
    // -1: no such extension; an extension that does not decode counts as one naming no usable point.
    if (critical == -1) return std::nullopt;
    return std::vector<std::string>{};
  }
  std::vector<std::string> uris;
  for (int index = 0; index < sk_DIST_POINT_num(points); ++index) {
    const DIST_POINT *point = sk_DIST_POINT_value(points, index);
    if (!point->distpoint || point->distpoint->type != 0) continue; // a name relative to the CRL issuer: none here
    const GENERAL_NAMES *names = point->distpoint->name.fullname;
    for (int name_index = 0; name_index < sk_GENERAL_NAME_num(names); ++name_index) {
      const GENERAL_NAME *name = sk_GENERAL_NAME_value(names, name_index);
      if (name->type != GEN_URI) continue;
      const ASN1_IA5STRING *uri = name->d.uniformResourceIdentifier;
      uris.emplace_back(reinterpret_cast<const char *>(ASN1_STRING_get0_data(uri)),
                        static_cast<std::size_t>(ASN1_STRING_length(uri)));
    }
  }
  sk_DIST_POINT_pop_free(points, DIST_POINT_free);
  return uris;
}

//------------------------------------------------------------------------------
// Helper: libcurl write callback bounded by the largest CRL accepted; more aborts the transfer.
struct Download {
  std::string body;
  std::size_t limit = 0;
};

std::size_t receive_crl(char *data, std::size_t size, std::size_t count, void *context) {
  auto *download = static_cast<Download *>(context);
  const std::size_t bytes = size * count;
  if (download->body.size() + bytes > download->limit) return 0;
  download->body.append(data, bytes);
  return bytes;
}

//------------------------------------------------------------------------------
// TS 33.310 clause 7.1: fetches the CRL of a distribution point over HTTP ("TLS entities shall use LDAP or HTTP to
// access the CRL repositories"; "the public CRL ... shall be accessible without relying on a secure connection"): a
// plain GET, no redirect, within the fetch timeout and the size limit. RFC 5280 section 4.2.1.13: the HTTP URI names a
// DER CRL; a PEM one is accepted as well. The CRL is checked against the profile of clause 6.1a and needs a nextUpdate
// (RFC 5280 section 5.1.2.5: "Conforming CRL issuers MUST include the nextUpdate time in all CRLs"), which bounds its
// time in the cache. Throws on any failure.
Crl fetch_crl(const std::string &uri, const CrlRetrievalLimits &limits) {
  static const int initialized = curl_global_init(CURL_GLOBAL_DEFAULT);
  if (initialized != CURLE_OK) throw std::runtime_error("curl init failed");
  std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(), curl_easy_cleanup);
  if (!handle) throw std::runtime_error("curl allocation");
  auto *easy = handle.get();
  Download download{.body = {}, .limit = limits.max_crl_bytes};
  const long timeout_ms = static_cast<long>(limits.fetch_timeout.count());
  curl_easy_setopt(easy, CURLOPT_URL, uri.c_str());
  curl_easy_setopt(easy, CURLOPT_PROTOCOLS_STR, "http");
  curl_easy_setopt(easy, CURLOPT_FOLLOWLOCATION, 0L);
  curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, timeout_ms);
  curl_easy_setopt(easy, CURLOPT_CONNECTTIMEOUT_MS, timeout_ms);
  curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(easy, CURLOPT_MAXFILESIZE_LARGE, static_cast<curl_off_t>(limits.max_crl_bytes));
  curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, receive_crl);
  curl_easy_setopt(easy, CURLOPT_WRITEDATA, &download);
  const CURLcode result = curl_easy_perform(easy);
  if (result != CURLE_OK) throw std::runtime_error(curl_easy_strerror(result));
  long status = 0;
  curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &status);
  if (status != 200) throw std::runtime_error("HTTP status " + std::to_string(status));

  X509_CRL *parsed = nullptr;
  if (download.body.starts_with("-----BEGIN")) {
    std::unique_ptr<BIO, decltype(&BIO_free)> text(
        BIO_new_mem_buf(download.body.data(), static_cast<int>(download.body.size())), BIO_free);
    if (text) parsed = PEM_read_bio_X509_CRL(text.get(), nullptr, nullptr, nullptr);
  } else {
    const auto *der = reinterpret_cast<const unsigned char *>(download.body.data());
    parsed = d2i_X509_CRL(nullptr, &der, static_cast<long>(download.body.size()));
  }
  ERR_clear_error();
  if (!parsed) throw std::runtime_error("no CRL in the response");
  Crl crl(parsed, X509_CRL_free);
  check_crl_profile(crl.get(), uri);
  if (!X509_CRL_get0_nextUpdate(crl.get()))
    throw std::runtime_error("CRL without nextUpdate (RFC 5280 section 5.1.2.5)");
  return crl;
}

//------------------------------------------------------------------------------
// TS 33.310 clause 7.6: the CRL of a distribution point: the cached one while it is valid ("not obliged to query for
// a CRL via the CRL Distribution Point if a cached one is still available and valid") and fetched within the refresh
// time; else a new one is fetched ("If no valid cached CRL is available, the NE, SEG or TLS entity shall fetch a new
// CRL"). A failed fetch leaves a still valid cached CRL in use; without one there is none (the caller fails the
// handshake). The cache holds at most limits.cache_entries distribution points, the least recently used evicted.
Crl crl_of(const std::string &uri) {
  auto &state = cache();
  const auto now = SteadyClock::now();
  const std::time_t wall = std::time(nullptr);
  CrlRetrievalLimits limits;
  {
    std::lock_guard lock(state.mutex);
    limits = state.limits;
    if (auto found = state.entries.find(uri); found != state.entries.end()) {
      auto &entry = found->second;
      const bool valid = entry.crl && wall < entry.next_update;
      entry.used = now;
      if (valid && now - entry.fetched < limits.refresh_after) return entry.crl;
      if (now < entry.retry_at) return valid ? entry.crl : nullptr;
    }
  }
  Crl fetched;
  std::string failure;
  try {
    fetched = fetch_crl(uri, limits);
  } catch (const std::exception &error) {
    failure = error.what();
  }
  Crl result;
  {
    std::lock_guard lock(state.mutex);
    auto &entry = state.entries[uri];
    entry.used = now;
    if (fetched) {
      entry.crl = fetched;
      entry.next_update = to_time(X509_CRL_get0_nextUpdate(fetched.get()));
      entry.fetched = now;
      // A CRL past its nextUpdate is no better than none: not fetched again before the retry time either.
      entry.retry_at = wall < entry.next_update ? SteadyClock::time_point{} : now + limits.retry_after;
    } else {
      entry.retry_at = now + limits.retry_after;
    }
    if (entry.crl && wall < entry.next_update) result = entry.crl;
    while (state.entries.size() > std::max<std::size_t>(limits.cache_entries, 1)) {
      auto oldest = state.entries.end();
      for (auto candidate = state.entries.begin(); candidate != state.entries.end(); ++candidate)
        if (candidate->first != uri && (oldest == state.entries.end() || candidate->second.used < oldest->second.used))
          oldest = candidate;
      if (oldest == state.entries.end()) break;
      state.entries.erase(oldest);
    }
  }
  if (fetched)
    report("crl_fetched", uri, std::to_string(sk_X509_REVOKED_num(X509_CRL_get_REVOKED(fetched.get()))) + " revoked");
  else
    report("crl_fetch_failed", uri, failure + (result ? " (the cached CRL stays in use)" : ""));
  return result;
}

//------------------------------------------------------------------------------
// Helper: a CRL whose thisUpdate has passed and whose nextUpdate has not (RFC 5280 section 6.3.3 (a)(1)).
bool is_current(const X509_CRL *crl) {
  const ASN1_TIME *next = X509_CRL_get0_nextUpdate(crl);
  return X509_cmp_current_time(X509_CRL_get0_lastUpdate(crl)) < 0 && next && X509_cmp_current_time(next) > 0;
}

//------------------------------------------------------------------------------
// The settings of one TLS context, in its ex_data: the verify callback it had, whether every certificate needs a
// CRL and the CRL file read at each verification (empty: none).
struct ContextSettings {
  SSL_verify_cb previous = nullptr;
  bool every_certificate = false;
  std::string crl_file;
};

void free_settings(void *, void *settings, CRYPTO_EX_DATA *, int, long, void *) {
  delete static_cast<ContextSettings *>(settings);
}

int settings_index() {
  static const int index = SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, free_settings);
  return index;
}

//------------------------------------------------------------------------------
// Helper: the settings of the context whose handshake a verification belongs to; null outside a handshake.
const ContextSettings *settings_of(const X509_STORE_CTX *context) {
  auto *ssl = static_cast<SSL *>(X509_STORE_CTX_get_ex_data(context, SSL_get_ex_data_X509_STORE_CTX_idx()));
  return ssl ? static_cast<const ContextSettings *>(SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), settings_index()))
             : nullptr;
}

//------------------------------------------------------------------------------
// The CRL file of a trust store, in its ex_data: reSIProcate shares one store among its contexts, some of which it
// may make after enable_crl_checking (they then find the file through the store).
void free_store_file(void *, void *file, CRYPTO_EX_DATA *, int, long, void *) {
  delete static_cast<std::string *>(file);
}

int store_file_index() {
  static const int index = X509_STORE_get_ex_new_index(0, nullptr, nullptr, nullptr, free_store_file);
  return index;
}

//------------------------------------------------------------------------------
// Helper: the CRL file a verification reads: its context's, else its store's; empty without one.
std::string crl_file_of(const X509_STORE_CTX *context) {
  if (const auto *settings = settings_of(context); settings && !settings->crl_file.empty()) return settings->crl_file;
  X509_STORE *store = X509_STORE_CTX_get0_store(context);
  const auto *file =
      store ? static_cast<const std::string *>(X509_STORE_get_ex_data(store, store_file_index())) : nullptr;
  return file ? *file : std::string();
}

//------------------------------------------------------------------------------
// RFC 5280 section 6.3.3 (OpenSSL's CRL lookup of a certificate being checked): the CRLs of the store (a configured
// file) for the issuer, and those of the context's CRL file, read now (TS 33.180 clause 6.1.1); when none of them is current and the certificate names http distribution points, the CRL
// retrieved from the first that gives one (TS 33.310 clause 6.3.1: "based on the CRL Distribution Point ...
// extensions in the certificates"). LDAP and other schemes are not fetched.
STACK_OF(X509_CRL) * lookup_crls(const X509_STORE_CTX *context, const X509_NAME *issuer) {
  STACK_OF(X509_CRL) *crls = X509_STORE_CTX_get1_crls(context, issuer);
  ERR_clear_error();
  if (const auto file = crl_file_of(context); !file.empty()) {
    try {
      for (const auto &crl : load_crl_file(file)) {
        if (X509_NAME_cmp(X509_CRL_get_issuer(crl.get()), issuer) != 0) continue;
        if (!crls) crls = sk_X509_CRL_new_null();
        if (crls && X509_CRL_up_ref(crl.get()) == 1 && sk_X509_CRL_push(crls, crl.get()) <= 0) X509_CRL_free(crl.get());
      }
    } catch (const std::exception &error) {
      ERR_clear_error();
      report("crl_file_failed", file, error.what());
    }
  }
  X509 *certificate = X509_STORE_CTX_get_current_cert(context);
  if (!certificate || X509_NAME_cmp(issuer, X509_get_issuer_name(certificate)) != 0) return crls;
  for (int index = 0; crls && index < sk_X509_CRL_num(crls); ++index)
    if (is_current(sk_X509_CRL_value(crls, index))) return crls;
  const auto uris = distribution_points(certificate);
  if (!uris) return crls;
  for (const auto &uri : *uris) {
    if (!uri.starts_with("http://")) continue;
    const Crl crl = crl_of(uri);
    if (!crl || X509_NAME_cmp(X509_CRL_get_issuer(crl.get()), issuer) != 0) continue;
    if (!crls) crls = sk_X509_CRL_new_null();
    if (crls && X509_CRL_up_ref(crl.get()) == 1 && sk_X509_CRL_push(crls, crl.get()) <= 0) X509_CRL_free(crl.get());
    break;
  }
  return crls;
}

//------------------------------------------------------------------------------
// The verify callback of a context with CRL checking: a certificate that names no distribution point and has no CRL
// in the store passes unchecked unless every certificate needs one; everything else goes to the context's own
// callback (reSIProcate's logs the error) or keeps OpenSSL's result.
int verify_with_crls(int ok, X509_STORE_CTX *context) {
  const auto *settings = settings_of(context);
  if (!ok && settings && !settings->every_certificate &&
      X509_STORE_CTX_get_error(context) == X509_V_ERR_UNABLE_TO_GET_CRL) {
    X509 *certificate = X509_STORE_CTX_get_current_cert(context);
    if (certificate && !distribution_points(certificate)) {
      X509_STORE_CTX_set_error(context, X509_V_OK);
      return 1;
    }
  }
  return settings && settings->previous ? settings->previous(ok, context) : ok;
}

} // namespace

//------------------------------------------------------------------------------
// TS 33.310 clause 6.1a and clause 7.6: see mcx/crl.hpp.
void check_crl_profile(const X509_CRL *crl, const std::string &what) {
  int digest = NID_undef, key = NID_undef;
  if (X509_CRL_get_version(crl) != X509_CRL_VERSION_2)
    throw std::runtime_error("CRL not version 2 (TS 33.310 clause 6.1a): " + what);
  if (OBJ_find_sigid_algs(X509_CRL_get_signature_nid(crl), &digest, &key) != 1 || digest == NID_md2 ||
      digest == NID_md5 || digest == NID_sha1)
    throw std::runtime_error("CRL signature algorithm refused (TS 33.310 clause 6.1a): " + what);
  if (X509_CRL_get_ext_by_NID(crl, NID_delta_crl, -1) >= 0)
    throw std::runtime_error("delta CRL refused (TS 33.310 clause 7.6): " + what);
}

//------------------------------------------------------------------------------
// TS 33.310 clause 6.1a: see mcx/crl.hpp.
std::vector<std::shared_ptr<X509_CRL>> load_crl_file(const std::string &path) {
  std::unique_ptr<BIO, decltype(&BIO_free)> file(BIO_new_file(path.c_str(), "r"), BIO_free);
  if (!file) throw std::runtime_error("CRL file unreadable: " + path);
  std::vector<std::shared_ptr<X509_CRL>> crls;
  while (X509_CRL *crl = PEM_read_bio_X509_CRL(file.get(), nullptr, nullptr, nullptr)) {
    crls.emplace_back(crl, X509_CRL_free);
    check_crl_profile(crl, path);
  }
  ERR_clear_error();
  if (crls.empty()) throw std::runtime_error("CRL file holds no CRL: " + path);
  return crls;
}

//------------------------------------------------------------------------------
// TS 33.310 clauses 6.3.1, 7.1 and 7.6: see mcx/crl.hpp. RFC 5280 section 6.3 on the whole chain
// (X509_V_FLAG_CRL_CHECK_ALL), on the store and on the context's parameters, with the CRL lookup above.
void enable_crl_checking(SSL_CTX *ctx, bool every_certificate) {
  X509_STORE *store = ctx ? SSL_CTX_get_cert_store(ctx) : nullptr;
  if (!store || settings_index() < 0) throw std::runtime_error("CRL checking: no TLS context");
  auto *settings = static_cast<ContextSettings *>(SSL_CTX_get_ex_data(ctx, settings_index()));
  if (!settings) {
    auto created = std::make_unique<ContextSettings>();
    created->previous = SSL_CTX_get_verify_callback(ctx);
    if (SSL_CTX_set_ex_data(ctx, settings_index(), created.get()) != 1)
      throw std::runtime_error("CRL checking: TLS context data");
    settings = created.release();
  }
  settings->every_certificate = every_certificate;
  constexpr unsigned long flags = X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL;
  X509_STORE_set_lookup_crls(store, lookup_crls);
  if (X509_STORE_set_flags(store, flags) != 1 || X509_VERIFY_PARAM_set_flags(SSL_CTX_get0_param(ctx), flags) != 1)
    throw std::runtime_error("CRL checking: verification flags");
  SSL_CTX_set_verify(ctx, SSL_CTX_get_verify_mode(ctx), verify_with_crls);
}

//------------------------------------------------------------------------------
// TS 33.180 clause 6.1.1, TS 33.310 clauses 6.1.1 and 6.1a: see mcx/crl.hpp. The file is read once here, so that one
// that cannot be used fails at once, then at each verification (lookup_crls). It is kept on the context and on its
// trust store, for the contexts that share the store.
void enable_crl_checking(SSL_CTX *ctx, const std::string &crl_file) {
  if (!crl_file.empty()) (void)load_crl_file(crl_file);
  enable_crl_checking(ctx, !crl_file.empty());
  static_cast<ContextSettings *>(SSL_CTX_get_ex_data(ctx, settings_index()))->crl_file = crl_file;
  if (crl_file.empty()) return;
  X509_STORE *store = SSL_CTX_get_cert_store(ctx);
  delete static_cast<std::string *>(X509_STORE_get_ex_data(store, store_file_index()));
  auto file = std::make_unique<std::string>(crl_file);
  if (X509_STORE_set_ex_data(store, store_file_index(), file.get()) != 1)
    throw std::runtime_error("CRL checking: trust store data");
  (void)file.release();
}

//------------------------------------------------------------------------------
// The process-wide limits, the cache and the event sink.
void set_crl_retrieval_limits(const CrlRetrievalLimits &limits) {
  std::lock_guard lock(cache().mutex);
  cache().limits = limits;
}

void clear_crl_cache() {
  std::lock_guard lock(cache().mutex);
  cache().entries.clear();
}

void set_crl_event_sink(CrlEventSink sink) {
  std::lock_guard lock(cache().mutex);
  cache().sink = std::move(sink);
}

} // namespace mcx
