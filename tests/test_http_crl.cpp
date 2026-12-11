//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// CRL revocation verification of the HTTPS client, against an openssl s_server whose certificate a test CA issued
// with a CRL distribution point served by a small HTTP server of the test. Distribution point (no CRL file): the
// retrieved CRL not listing the server passes and is cached until refreshed; one listing it, an expired one, one
// without nextUpdate, one too large, a failed fetch and a CRL outside the profile fail; a failed refresh keeps a valid
// cached CRL. CRL file (the distribution point failing): a valid CRL that does not list the server passes; a CRL
// listing it, an expired CRL, only another CA's CRL, and CRLs outside the TS 33.310 clause 6.1a profile (version 1,
// SHA-1, delta) fail; a current CRL in the file spares the fetch. The CRL file of a long-lived TLS context (the SIP
// TLS of the clients, enable_crl_checking with a file): read again at each handshake, a CRL replaced in it applies to
// the next one; a file that cannot be used fails at once, one that goes away later fails the handshake.
//
// Specifications: TS 33.180 V19.4.0 (Rel-19) clause 6.1.1; TS 33.310 V19.5.0 (Rel-19) clauses 6.1.1, 6.1a, 6.3.1, 7.1,
// 7.6; RFC 5280 sections 4.2.1.13, 5 and 6.3.
#include "mcx/crl.hpp"
#include "mcx/http.hpp"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <vector>

namespace {

// An OpenSSL object owned with its free function.
template <typename Object, void (*Free)(Object *)> using OpenSsl = std::unique_ptr<Object, decltype(Free)>;

//------------------------------------------------------------------------------
// Helper: the call throws.
void expect_rejected(const char *what, const std::function<void()> &call) {
  try {
    call();
  } catch (const std::exception &) {
    return;
  }
  throw std::runtime_error(std::string("accepted: ") + what);
}

//------------------------------------------------------------------------------
// Helper: a certificate or key read from a PEM file.
OpenSsl<X509, X509_free> read_certificate(const std::string &path) {
  std::FILE *file = std::fopen(path.c_str(), "r");
  if (!file) throw std::runtime_error("test certificate " + path);
  OpenSsl<X509, X509_free> certificate(PEM_read_X509(file, nullptr, nullptr, nullptr), X509_free);
  std::fclose(file);
  if (!certificate) throw std::runtime_error("test certificate " + path);
  return certificate;
}

OpenSsl<EVP_PKEY, EVP_PKEY_free> read_key(const std::string &path) {
  std::FILE *file = std::fopen(path.c_str(), "r");
  if (!file) throw std::runtime_error("test key " + path);
  OpenSsl<EVP_PKEY, EVP_PKEY_free> key(PEM_read_PrivateKey(file, nullptr, nullptr, nullptr), EVP_PKEY_free);
  std::fclose(file);
  if (!key) throw std::runtime_error("test key " + path);
  return key;
}

//------------------------------------------------------------------------------
// The CRL variants of the tests.
struct CrlSpec {
  long this_update_s = -60; // relative to now
  long next_update_s = 3600;
  const ASN1_INTEGER *revoked = nullptr;
  long version = X509_CRL_VERSION_2;
  const EVP_MD *(*digest)() = EVP_sha256;
  bool delta = false;
  bool without_next_update = false;
};

//------------------------------------------------------------------------------
// Helper: RFC 5280 section 5: a CRL of the issuer, in PEM.
std::string make_crl(X509 *issuer, EVP_PKEY *key, const CrlSpec &spec) {
  OpenSsl<X509_CRL, X509_CRL_free> crl(X509_CRL_new(), X509_CRL_free);
  OpenSsl<ASN1_TIME, ASN1_TIME_free> this_update(X509_time_adj_ex(nullptr, 0, spec.this_update_s, nullptr),
                                                 ASN1_TIME_free);
  OpenSsl<ASN1_TIME, ASN1_TIME_free> next_update(X509_time_adj_ex(nullptr, 0, spec.next_update_s, nullptr),
                                                 ASN1_TIME_free);
  bool ok = crl && this_update && next_update && X509_CRL_set_version(crl.get(), spec.version) == 1 &&
            X509_CRL_set_issuer_name(crl.get(), X509_get_subject_name(issuer)) == 1 &&
            X509_CRL_set1_lastUpdate(crl.get(), this_update.get()) == 1 &&
            (spec.without_next_update || X509_CRL_set1_nextUpdate(crl.get(), next_update.get()) == 1);
  if (ok && spec.revoked) {
    X509_REVOKED *entry = X509_REVOKED_new();
    // X509_REVOKED_set_serialNumber copies the serial; its parameter is not const.
    ok = entry && X509_REVOKED_set_serialNumber(entry, const_cast<ASN1_INTEGER *>(spec.revoked)) == 1 &&
         X509_REVOKED_set_revocationDate(entry, this_update.get()) == 1 && X509_CRL_add0_revoked(crl.get(), entry) == 1;
    if (!ok) X509_REVOKED_free(entry);
  }
  if (ok && spec.version == X509_CRL_VERSION_2) {
    OpenSsl<ASN1_INTEGER, ASN1_INTEGER_free> number(ASN1_INTEGER_new(), ASN1_INTEGER_free);
    ok = number && ASN1_INTEGER_set(number.get(), 2) == 1 &&
         X509_CRL_add1_ext_i2d(crl.get(), NID_crl_number, number.get(), 0, 0) == 1;
    if (ok && spec.delta) {
      ASN1_INTEGER_set(number.get(), 1);
      ok = X509_CRL_add1_ext_i2d(crl.get(), NID_delta_crl, number.get(), 1, 0) == 1;
    }
  }
  ok = ok && X509_CRL_sort(crl.get()) == 1 && X509_CRL_sign(crl.get(), key, spec.digest()) > 0;
  std::unique_ptr<BIO, decltype(&BIO_free)> out(BIO_new(BIO_s_mem()), BIO_free);
  ok = ok && out && PEM_write_bio_X509_CRL(out.get(), crl.get()) == 1;
  if (!ok) throw std::runtime_error("test CRL");
  char *data = nullptr;
  const long length = BIO_get_mem_data(out.get(), &data);
  return std::string(data, static_cast<std::size_t>(length));
}

//------------------------------------------------------------------------------
// Helper: a PEM CRL in DER (RFC 5280 section 4.2.1.13: what an HTTP distribution point serves).
std::string to_der(const std::string &pem) {
  std::unique_ptr<BIO, decltype(&BIO_free)> in(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
  OpenSsl<X509_CRL, X509_CRL_free> crl(PEM_read_bio_X509_CRL(in.get(), nullptr, nullptr, nullptr), X509_CRL_free);
  unsigned char *der = nullptr;
  const int length = crl ? i2d_X509_CRL(crl.get(), &der) : -1;
  if (length <= 0) throw std::runtime_error("test CRL in DER");
  std::string out(reinterpret_cast<char *>(der), static_cast<std::size_t>(length));
  OPENSSL_free(der);
  return out;
}

//------------------------------------------------------------------------------
// The CRL distribution point of the tests: a loopback HTTP server answering every request with the status and body
// set last, counting the requests.
class CrlServer {
public:
  explicit CrlServer(int port) {
    listener_ = socket(AF_INET, SOCK_STREAM, 0);
    const int reuse = 1;
    setsockopt(listener_, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(static_cast<std::uint16_t>(port));
    if (listener_ < 0 || bind(listener_, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 ||
        listen(listener_, 8) != 0)
      throw std::runtime_error("test CRL server");
    thread_ = std::thread([this] { serve(); });
  }

  ~CrlServer() {
    running_ = false;
    thread_.join();
    close(listener_);
  }

  CrlServer(const CrlServer &) = delete;
  CrlServer &operator=(const CrlServer &) = delete;

  void answer(int status, std::string body) {
    std::lock_guard lock(mutex_);
    status_ = status;
    body_ = std::move(body);
  }

  int requests() const { return requests_; }

private:
  void serve() {
    while (running_) {
      pollfd waiting{.fd = listener_, .events = POLLIN, .revents = 0};
      if (poll(&waiting, 1, 100) <= 0) continue;
      const int connection = accept(listener_, nullptr, nullptr);
      if (connection < 0) continue;
      std::string request;
      char buffer[1024];
      while (request.find("\r\n\r\n") == std::string::npos) {
        const auto received = recv(connection, buffer, sizeof(buffer), 0);
        if (received <= 0) break;
        request.append(buffer, static_cast<std::size_t>(received));
      }
      ++requests_;
      std::string response;
      {
        std::lock_guard lock(mutex_);
        response = "HTTP/1.1 " + std::to_string(status_) + " Test\r\nContent-Length: " + std::to_string(body_.size()) +
                   "\r\nConnection: close\r\n\r\n" + body_;
      }
      for (std::size_t sent = 0; sent < response.size();) {
        const auto written = send(connection, response.data() + sent, response.size() - sent, MSG_NOSIGNAL);
        if (written <= 0) break;
        sent += static_cast<std::size_t>(written);
      }
      close(connection);
    }
  }

  int listener_ = -1;
  std::atomic<bool> running_{true};
  std::atomic<int> requests_{0};
  std::mutex mutex_;
  int status_ = 404;
  std::string body_;
  std::thread thread_;
};

//------------------------------------------------------------------------------
// Helper: writes a file.
void write(const std::string &path, const std::string &text) {
  std::FILE *file = std::fopen(path.c_str(), "w");
  if (!file || std::fwrite(text.data(), 1, text.size(), file) != text.size()) throw std::runtime_error("test file");
  std::fclose(file);
}

//------------------------------------------------------------------------------
// Helper: a free loopback TCP port.
int free_port() {
  const int probe = socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t length = sizeof(address);
  if (probe < 0 || bind(probe, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 ||
      getsockname(probe, reinterpret_cast<sockaddr *>(&address), &length) != 0)
    throw std::runtime_error("test port");
  close(probe);
  return ntohs(address.sin_port);
}

//------------------------------------------------------------------------------
// Helper: one TLS handshake of a client context with the test server: true when it completes (the server's chain
// verified, revocation included).
bool handshake(SSL_CTX *ctx, int port) {
  const int fd = socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_port = htons(static_cast<std::uint16_t>(port));
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (fd < 0 || connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) {
    if (fd >= 0) close(fd);
    throw std::runtime_error("test server connection");
  }
  OpenSsl<SSL, SSL_free> ssl(SSL_new(ctx), SSL_free);
  SSL_set_fd(ssl.get(), fd);
  const bool completed = SSL_connect(ssl.get()) == 1 && SSL_get_verify_result(ssl.get()) == X509_V_OK;
  if (completed) SSL_shutdown(ssl.get());
  ERR_clear_error();
  ssl.reset();
  close(fd);
  return completed;
}

} // namespace

//------------------------------------------------------------------------------
int main() {
  const std::string dir = "/tmp/mcx-test-http-crl-" + std::to_string(getpid());
  const int crl_port = free_port();
  // TS 33.310 clauses 6.1.4a and 6.1.3a: a CA (critical basic constraints CA, path length 0; critical keyCertSign and
  // cRLSign) and the server's certificate (critical digitalSignature, serverAuth, CRL distribution point); another CA.
  const std::string ca = " -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -addext"
                         " basicConstraints=critical,CA:TRUE,pathlen:0 -addext keyUsage=critical,keyCertSign,cRLSign";
  const std::string make =
      "mkdir -p " + dir + " && cd " + dir + " && openssl req -x509" + ca +
      " -subj '/O=OpenMCS test/CN=CRL test CA' -keyout ca.key -out ca.crt >/dev/null 2>&1 && openssl req -x509" + ca +
      " -subj '/O=OpenMCS test/CN=other CA' -keyout other.key -out other.crt >/dev/null 2>&1"
      " && openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj '/O=OpenMCS test/CN=crl.test'"
      " -keyout key.pem -out server.csr >/dev/null 2>&1 && printf '%s\\n' 'subjectAltName=DNS:crl.test'"
      " 'keyUsage=critical,digitalSignature' 'extendedKeyUsage=serverAuth'"
      " 'crlDistributionPoints=URI:http://127.0.0.1:" +
      std::to_string(crl_port) +
      "/ca.crl' > server.ext && openssl x509 -req -in server.csr -CA ca.crt"
      " -CAkey ca.key -CAcreateserial -days 1 -extfile server.ext -out cert.pem >/dev/null 2>&1";
  if (std::system(make.c_str()) != 0) throw std::runtime_error("test certificates");
  const int port = free_port();
  const std::string serve = "cd " + dir +
                            " && exec openssl s_server -quiet -www -accept 127.0.0.1:" + std::to_string(port) +
                            " -cert cert.pem -key key.pem >/dev/null 2>&1 & echo $! > " + dir + "/server.pid";
  if (std::system(serve.c_str()) != 0) throw std::runtime_error("test server");
  std::this_thread::sleep_for(std::chrono::milliseconds(700));
  const auto stop = [&] {
    if (std::system(("kill $(cat " + dir + "/server.pid) 2>/dev/null; rm -rf " + dir).c_str()) != 0)
      std::cerr << "cleanup\n";
  };

  try {
    auto ca_cert = read_certificate(dir + "/ca.crt");
    auto ca_key = read_key(dir + "/ca.key");
    auto other_cert = read_certificate(dir + "/other.crt");
    auto other_key = read_key(dir + "/other.key");
    auto server = read_certificate(dir + "/cert.pem");
    const ASN1_INTEGER *serial = X509_get0_serialNumber(server.get());

    const std::string url = "https://crl.test:8443/", crl_file = dir + "/crl.pem";
    const mcx::HttpAddressMap map{{"crl.test:8443", "127.0.0.1:" + std::to_string(port)}};
    const auto get = [&](const std::string &crls) {
      return mcx::HttpClient(dir + "/ca.crt", {}, map, mcx::HttpTrust::configured, crls).request("GET", url).status;
    };
    const auto valid = make_crl(ca_cert.get(), ca_key.get(), {});
    const auto revoked = make_crl(ca_cert.get(), ca_key.get(), {.revoked = serial});
    CrlServer point(crl_port);
    mcx::CrlRetrievalLimits limits;
    limits.retry_after = std::chrono::seconds(0);
    mcx::set_crl_retrieval_limits(limits);
    const auto fresh = [&](int status, const std::string &body) {
      mcx::clear_crl_cache();
      point.answer(status, body);
    };

    // TS 33.310 clauses 6.3.1 and 7.1: no CRL file; the certificate's distribution point gives a CRL (DER, RFC 5280
    // section 4.2.1.13) that does not list it: it passes; clause 7.6: the cached CRL serves the next handshake.
    fresh(200, to_der(valid));
    if (get({}) != 200) throw std::runtime_error("a valid CRL from the distribution point was refused");
    if (get({}) != 200 || point.requests() != 1) throw std::runtime_error("the cached CRL was fetched again");
    // The CRL listing the server (PEM accepted too): refused.
    fresh(200, revoked);
    expect_rejected("a server certificate the distribution point's CRL revokes", [&] { get({}); });
    // Clause 7.6: "If no valid CRL can be fetched ... treat this as an error": a failed fetch, an expired CRL, one
    // without nextUpdate (RFC 5280 section 5.1.2.5), one beyond the size limit, one outside the profile (clause 6.1a),
    // another CA's.
    fresh(404, {});
    expect_rejected("a distribution point answering 404", [&] { get({}); });
    fresh(200, "not a CRL");
    expect_rejected("a distribution point answering no CRL", [&] { get({}); });
    fresh(200, to_der(make_crl(ca_cert.get(), ca_key.get(), {.this_update_s = -7200, .next_update_s = -3600})));
    expect_rejected("an expired CRL from the distribution point", [&] { get({}); });
    fresh(200, to_der(make_crl(ca_cert.get(), ca_key.get(), {.without_next_update = true})));
    expect_rejected("a CRL without nextUpdate", [&] { get({}); });
    fresh(200, to_der(make_crl(ca_cert.get(), ca_key.get(), {.version = X509_CRL_VERSION_1})));
    expect_rejected("a version 1 CRL from the distribution point", [&] { get({}); });
    fresh(200, to_der(make_crl(other_cert.get(), other_key.get(), {})));
    expect_rejected("another CA's CRL from the distribution point", [&] { get({}); });
    limits.max_crl_bytes = 64;
    mcx::set_crl_retrieval_limits(limits);
    fresh(200, to_der(valid));
    expect_rejected("a CRL beyond the size limit", [&] { get({}); });
    limits.max_crl_bytes = mcx::CrlRetrievalLimits{}.max_crl_bytes;
    mcx::set_crl_retrieval_limits(limits);
    // Refresh: past the refresh time the CRL is fetched again (the server revoked since: refused); a failed refresh
    // keeps the cached CRL, still within its nextUpdate, in use.
    fresh(200, to_der(valid));
    if (get({}) != 200) throw std::runtime_error("the valid CRL was refused before the refresh");
    limits.refresh_after = std::chrono::seconds(0);
    mcx::set_crl_retrieval_limits(limits);
    point.answer(200, to_der(revoked));
    expect_rejected("a server certificate revoked since the cached CRL", [&] { get({}); });
    point.answer(200, to_der(valid));
    if (get({}) != 200) throw std::runtime_error("the refreshed valid CRL was refused");
    const int before = point.requests();
    point.answer(503, {});
    if (get({}) != 200 || point.requests() != before + 1)
      throw std::runtime_error("a failed refresh did not keep the cached CRL");
    limits.refresh_after = mcx::CrlRetrievalLimits{}.refresh_after;
    mcx::set_crl_retrieval_limits(limits);

    // The CRL file, the distribution point failing: a current CRL of the issuer in the file spares the fetch.
    fresh(404, {});

    // RFC 5280 section 6.3.3: a current CRL of the issuer that does not list the certificate: unrevoked. The file
    // may hold several CRLs (here another CA's too).
    write(crl_file, make_crl(other_cert.get(), other_key.get(), {}) + valid);
    if (get(crl_file) != 200) throw std::runtime_error("a valid CRL not listing the server was refused");

    // TS 33.310 clause 5.2.12: the revoked certificate is listed in the CRL; the file is read again per request.
    write(crl_file, revoked);
    expect_rejected("a revoked server certificate", [&] { get(crl_file); });

    // TS 33.310 clause 7.6: "If no valid CRL can be fetched, the NE, SEG or TLS entity shall treat this as an error";
    // RFC 5280 section 6.3.3 (a)(1): a CRL past its next update is not current.
    write(crl_file, make_crl(ca_cert.get(), ca_key.get(), {.this_update_s = -7200, .next_update_s = -3600}));
    expect_rejected("an expired CRL", [&] { get(crl_file); });
    write(crl_file, make_crl(other_cert.get(), other_key.get(), {}));
    expect_rejected("no CRL of the server's CA", [&] { get(crl_file); });

    // TS 33.310 clause 6.1a: version 2 only, no SHA-1; clause 7.6: no delta CRL.
    write(crl_file, make_crl(ca_cert.get(), ca_key.get(), {.version = X509_CRL_VERSION_1}) + valid);
    expect_rejected("a version 1 CRL", [&] { get(crl_file); });
    // A platform whose crypto policy refuses SHA-1 signatures (CentOS Stream 10, RHEL 9 and later by default) cannot
    // sign the test CRL, and verifies no SHA-1 signature either.
    std::string sha1_crl;
    try {
      sha1_crl = make_crl(ca_cert.get(), ca_key.get(), {.digest = EVP_sha1});
    } catch (const std::runtime_error &) {
      ERR_clear_error();
      std::cout << "skipped: a CRL signed with SHA-1, the platform's crypto policy refuses SHA-1 signatures\n";
    }
    if (!sha1_crl.empty()) {
      write(crl_file, sha1_crl + valid);
      expect_rejected("a CRL signed with SHA-1", [&] { get(crl_file); });
    }
    write(crl_file, make_crl(ca_cert.get(), ca_key.get(), {.delta = true}) + valid);
    expect_rejected("a delta CRL", [&] { get(crl_file); });
    write(crl_file, "");
    expect_rejected("a CRL file without a CRL", [&] { get(crl_file); });
    expect_rejected("a missing CRL file", [&] { get(dir + "/none.pem"); });

    write(crl_file, valid);
    if (get(crl_file) != 200) throw std::runtime_error("the valid CRL was refused after the refusals");

    // The CRL file of a long-lived context (the SIP TLS transports of the clients, TS 33.180 clause 6.1.1): one
    // context, the distribution point failing (404), the file replaced between handshakes.
    std::vector<std::string> file_failures;
    mcx::set_crl_event_sink([&](std::string_view kind, const std::string &, const std::string &detail) {
      if (kind == "crl_file_failed") file_failures.push_back(detail);
    });
    OpenSsl<SSL_CTX, SSL_CTX_free> context(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    if (!context || SSL_CTX_load_verify_locations(context.get(), (dir + "/ca.crt").c_str(), nullptr) != 1)
      throw std::runtime_error("test TLS context");
    SSL_CTX_set_verify(context.get(), SSL_VERIFY_PEER, nullptr);
    expect_rejected("an unreadable CRL file for a TLS context",
                    [&] { mcx::enable_crl_checking(context.get(), dir + "/none.pem"); });
    write(crl_file, valid);
    mcx::enable_crl_checking(context.get(), crl_file);
    fresh(404, {});
    const int fetches = point.requests();
    if (!handshake(context.get(), port)) throw std::runtime_error("TLS context: a valid CRL file was refused");
    if (point.requests() != fetches) throw std::runtime_error("TLS context: a current CRL in the file did not spare the fetch");
    // TS 33.310 clause 5.2.12: the server revoked in the file: the next handshake of the same context fails.
    write(crl_file, revoked);
    if (handshake(context.get(), port)) throw std::runtime_error("TLS context: the revoked server was accepted");
    // Clause 7.6: an expired CRL in the file and none from the distribution point: no valid CRL, an error.
    write(crl_file, make_crl(ca_cert.get(), ca_key.get(), {.this_update_s = -7200, .next_update_s = -3600}));
    if (handshake(context.get(), port)) throw std::runtime_error("TLS context: an expired CRL file was accepted");
    // The expired CRL in the file, the distribution point giving a valid CRL: the server's certificate is covered by
    // the fetch, but the CA's own, which names no distribution point, still needs a current CRL of the file.
    fresh(200, to_der(valid));
    if (handshake(context.get(), port) || point.requests() == fetches)
      throw std::runtime_error("TLS context: the CA certificate passed without a current CRL in the file");
    // The file gone, the distribution point failing too: reported, and no valid CRL fails the handshake.
    fresh(404, {});
    std::remove(crl_file.c_str());
    if (handshake(context.get(), port)) throw std::runtime_error("TLS context: a missing CRL file was accepted");
    if (file_failures.empty() || file_failures.front().find("unreadable") == std::string::npos)
      throw std::runtime_error("TLS context: the missing CRL file was not reported");
    write(crl_file, valid);
    if (!handshake(context.get(), port)) throw std::runtime_error("TLS context: the restored CRL file was refused");
    // A context made later on the same trust store (as reSIProcate does) finds the file through the store.
    OpenSsl<SSL_CTX, SSL_CTX_free> sharing(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    X509_STORE *shared = SSL_CTX_get_cert_store(context.get());
    if (!sharing || X509_STORE_up_ref(shared) != 1) throw std::runtime_error("test TLS context");
    SSL_CTX_set_cert_store(sharing.get(), shared);
    SSL_CTX_set_verify(sharing.get(), SSL_VERIFY_PEER, nullptr);
    fresh(404, {});
    if (!handshake(sharing.get(), port)) throw std::runtime_error("TLS context sharing the store: the CRL file unused");
    write(crl_file, revoked);
    if (handshake(sharing.get(), port)) throw std::runtime_error("TLS context sharing the store: revoked accepted");
    mcx::set_crl_event_sink({});
  } catch (...) {
    stop();
    throw;
  }
  stop();
  std::cout << "HTTPS CRL revocation tests passed\n";
  return 0;
}
