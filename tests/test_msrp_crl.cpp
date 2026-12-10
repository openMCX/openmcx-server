//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// CRL revocation verification of MSRP over TLS ("msrps", RFC 4975 section 14), on both sides of the connection: two
// MSRP endpoints whose certificates a test CA issued, with a CRL distribution point served by a small HTTP server of
// the test. Distribution point: a CRL listing neither certificate lets an MSRP message cross (the CRL fetched and
// reported); the listener's certificate listed is refused by the connector, the connector's by the listener, and no
// CRL to be had (the distribution point failing) fails the handshake. CRL file (certificates without a distribution
// point): a CRL listing the listener is refused by a connector holding it, one that lists neither passes without any
// fetch, and a file that cannot be used is refused at once.
//
// Specifications: TS 33.310 V19.5.0 (Rel-19) clauses 6.1.1, 6.3.1, 7.1 and 7.6; TS 33.180 V19.4.0 (Rel-19) clause
// 6.1.1; RFC 4975 section 14; RFC 5280 sections 4.2.1.13, 5 and 6.3.

#include "mcx/crl.hpp"
#include "mcx/msrp.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <filesystem>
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
int failures = 0;

//------------------------------------------------------------------------------
// Counts a failure, printing what, when condition is false.
void check(bool condition, const std::string &what) {
  if (!condition) {
    std::cerr << "FAILED: " << what << '\n';
    ++failures;
  }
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
      if (::poll(&waiting, 1, 100) <= 0) continue;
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
// A throwaway PKI: a CA (TS 33.310 clause 6.1.4a: critical CA basic constraints, keyCertSign and cRLSign) and the
// entity certificates it issues, with one DNS subject alternative name and, when given, an http CRL distribution
// point (clause 6.1.3a), written as PEM files to a temporary directory; and the CA's CRLs (clause 6.1a: version 2,
// SHA-256, with a nextUpdate).
struct Pki {
  std::string dir;
  EVP_PKEY *ca_key = nullptr;
  X509 *ca = nullptr;
  long serial = 100;

  static void add(X509 *cert, X509 *issuer, int nid, const std::string &value) {
    X509V3_CTX ctx;
    X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value.c_str());
    if (!ext || X509_add_ext(cert, ext, -1) != 1) throw std::runtime_error("test certificate extension");
    X509_EXTENSION_free(ext);
  }

  X509 *issue(EVP_PKEY *key, const std::string &name, X509 *issuer, EVP_PKEY *issuer_key,
              const std::string &distribution_point) {
    X509 *cert = X509_new();
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), ++serial);
    X509_gmtime_adj(X509_getm_notBefore(cert), -60);
    X509_gmtime_adj(X509_getm_notAfter(cert), 86400);
    X509_set_pubkey(cert, key);
    X509_NAME_add_entry_by_txt(X509_get_subject_name(cert), "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char *>(name.c_str()), -1, -1, 0);
    X509_set_issuer_name(cert, issuer ? X509_get_subject_name(issuer) : X509_get_subject_name(cert));
    if (issuer) {
      add(cert, issuer, NID_basic_constraints, "CA:FALSE");
      add(cert, issuer, NID_subject_alt_name, "DNS:" + name);
      if (!distribution_point.empty()) add(cert, issuer, NID_crl_distribution_points, "URI:" + distribution_point);
    } else {
      add(cert, cert, NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
      add(cert, cert, NID_key_usage, "critical,keyCertSign,cRLSign");
    }
    if (X509_sign(cert, issuer_key ? issuer_key : key, EVP_sha256()) <= 0) throw std::runtime_error("test signature");
    return cert;
  }

  void write(const std::string &name, const std::string &text) {
    std::FILE *file = std::fopen((dir + "/" + name).c_str(), "w");
    if (!file || std::fwrite(text.data(), 1, text.size(), file) != text.size())
      throw std::runtime_error("test file " + name);
    std::fclose(file);
  }

  template <typename Print> void write_pem(const std::string &name, const Print &print) {
    std::FILE *file = std::fopen((dir + "/" + name).c_str(), "w");
    if (!file || print(file) != 1) throw std::runtime_error("test PEM file " + name);
    std::fclose(file);
  }

  Pki() {
    char path[] = "/tmp/msrp-crl-XXXXXX";
    if (mkdtemp(path) == nullptr) throw std::runtime_error("cannot create the test PKI directory");
    dir = path;
    ca_key = EVP_EC_gen("P-256");
    ca = issue(ca_key, "MSRP CRL test CA", nullptr, nullptr, {});
    write_pem("ca.crt", [&](std::FILE *out) { return PEM_write_X509(out, ca); });
  }

  ~Pki() {
    X509_free(ca);
    EVP_PKEY_free(ca_key);
    std::error_code ignored;
    std::filesystem::remove_all(dir, ignored);
  }

  Pki(const Pki &) = delete;
  Pki &operator=(const Pki &) = delete;

  // An entity's TLS configuration, expecting the peer name expected; its certificate's serial in serial_out.
  mcx::msrp::TlsConfig entity(const std::string &name, const std::string &expected, const std::string &distribution,
                              long &serial_out) {
    EVP_PKEY *key = EVP_EC_gen("P-256");
    X509 *cert = issue(key, name, ca, ca_key, distribution);
    serial_out = serial;
    write_pem(name + ".crt", [&](std::FILE *out) { return PEM_write_X509(out, cert); });
    write_pem(name + ".key",
              [&](std::FILE *out) { return PEM_write_PrivateKey(out, key, nullptr, nullptr, 0, nullptr, nullptr); });
    X509_free(cert);
    EVP_PKEY_free(key);
    return {dir + "/ca.crt", dir + "/" + name + ".crt", dir + "/" + name + ".key", expected, {}};
  }

  // RFC 5280 section 5: a CRL of the CA listing the serials, valid for an hour, in PEM.
  std::string crl(const std::vector<long> &revoked) const {
    std::unique_ptr<X509_CRL, decltype(&X509_CRL_free)> list(X509_CRL_new(), X509_CRL_free);
    std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> now(X509_time_adj_ex(nullptr, 0, -60, nullptr),
                                                              ASN1_TIME_free);
    std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> next(X509_time_adj_ex(nullptr, 0, 3600, nullptr),
                                                               ASN1_TIME_free);
    bool ok = list && now && next && X509_CRL_set_version(list.get(), X509_CRL_VERSION_2) == 1 &&
              X509_CRL_set_issuer_name(list.get(), X509_get_subject_name(ca)) == 1 &&
              X509_CRL_set1_lastUpdate(list.get(), now.get()) == 1 &&
              X509_CRL_set1_nextUpdate(list.get(), next.get()) == 1;
    for (const long number : revoked) {
      X509_REVOKED *entry = X509_REVOKED_new();
      ASN1_INTEGER *value = ASN1_INTEGER_new();
      ok = ok && entry && value && ASN1_INTEGER_set(value, number) == 1 &&
           X509_REVOKED_set_serialNumber(entry, value) == 1 &&
           X509_REVOKED_set_revocationDate(entry, now.get()) == 1 && X509_CRL_add0_revoked(list.get(), entry) == 1;
      ASN1_INTEGER_free(value);
      if (!ok && entry) X509_REVOKED_free(entry);
    }
    std::unique_ptr<ASN1_INTEGER, decltype(&ASN1_INTEGER_free)> number(ASN1_INTEGER_new(), ASN1_INTEGER_free);
    ok = ok && number && ASN1_INTEGER_set(number.get(), 1) == 1 &&
         X509_CRL_add1_ext_i2d(list.get(), NID_crl_number, number.get(), 0, 0) == 1 &&
         X509_CRL_sort(list.get()) == 1 && X509_CRL_sign(list.get(), ca_key, EVP_sha256()) > 0;
    std::unique_ptr<BIO, decltype(&BIO_free)> out(BIO_new(BIO_s_mem()), BIO_free);
    ok = ok && out && PEM_write_bio_X509_CRL(out.get(), list.get()) == 1;
    if (!ok) throw std::runtime_error("test CRL");
    char *data = nullptr;
    const long length = BIO_get_mem_data(out.get(), &data);
    return std::string(data, static_cast<std::size_t>(length));
  }
};

//------------------------------------------------------------------------------
// The outcome of one MSRP over TLS exchange: what the listener received and what each side reported as failed.
struct Outcome {
  std::vector<mcx::msrp::Message> received;
  std::string listener_failure, connector_failure;
};

//------------------------------------------------------------------------------
// Helper: the connector sends one message to the listener over TLS; both endpoints are polled until it arrives or a
// side fails.
Outcome exchange(const mcx::msrp::TlsConfig &listener_tls, const mcx::msrp::TlsConfig &connector_tls) {
  using namespace mcx::msrp;
  Outcome outcome;
  Endpoint passive, active;
  const auto local = passive.listen("127.0.0.1",
                                    {[&](const Message &message) { outcome.received.push_back(message); },
                                     [&](std::string_view reason) { outcome.listener_failure = reason; }},
                                    &listener_tls);
  active.connect(local, Uri{"127.0.0.1", random_ident(), "tcp", 0, false},
                 {{}, [&](std::string_view reason) { outcome.connector_failure = reason; }}, &connector_tls);
  active.send("application/vnd.3gpp.mcdata-payload", "revocation");
  // Once one side has failed, the other is polled a while longer to see the connection end.
  int after_failure = 0;
  for (int attempt = 0; attempt < 4000 && outcome.received.empty() && after_failure < 300; ++attempt) {
    active.poll();
    passive.poll();
    usleep(1000);
    if (!outcome.listener_failure.empty() || !outcome.connector_failure.empty()) ++after_failure;
    if (!outcome.listener_failure.empty() && !outcome.connector_failure.empty()) break;
  }
  return outcome;
}

} // namespace

//------------------------------------------------------------------------------
int main() {
  try {
    std::vector<std::string> events;
    mcx::set_crl_event_sink([&](std::string_view kind, const std::string &uri, const std::string &detail) {
      events.push_back(std::string(kind) + " " + uri + " " + detail);
    });
    const auto fetched = [&] {
      for (const auto &event : events)
        if (event.starts_with("crl_fetched ")) return true;
      return false;
    };
    // A short fetch limit: a failing distribution point fails the handshake quickly.
    mcx::CrlRetrievalLimits limits;
    limits.fetch_timeout = std::chrono::milliseconds(2000);
    mcx::set_crl_retrieval_limits(limits);

    const int port = free_port();
    const std::string point = "http://127.0.0.1:" + std::to_string(port) + "/ca.crl";
    CrlServer server(port);
    Pki pki;
    long listener_serial = 0, connector_serial = 0, other_serial = 0;
    const auto listener = pki.entity("mcdata-server.a.test", {}, point, listener_serial);
    const auto connector = pki.entity("mcdata-server.b.test", "mcdata-server.a.test", point, connector_serial);
    (void)pki.entity("spare.test", {}, point, other_serial);

    // TS 33.310 clauses 6.3.1 and 7.1: a CRL from the distribution point that lists neither certificate: the message
    // crosses, the CRL fetched over HTTP and reported.
    {
      mcx::clear_crl_cache();
      server.answer(200, pki.crl({other_serial}));
      const auto outcome = exchange(listener, connector);
      check(outcome.received.size() == 1 && outcome.received.front().body == "revocation",
            "unrevoked certificates: the message crosses (" + outcome.connector_failure + "|" +
                outcome.listener_failure + ")");
      check(server.requests() >= 1 && fetched(), "the CRL was fetched from the distribution point and reported");
    }

    // TS 33.310 clause 7.6: the listener's certificate listed: the connector refuses the handshake as revoked.
    {
      mcx::clear_crl_cache();
      server.answer(200, pki.crl({listener_serial}));
      const auto outcome = exchange(listener, connector);
      check(outcome.received.empty(), "a revoked listener receives nothing");
      check(outcome.connector_failure.find("MSRP TLS handshake failed") != std::string::npos &&
                outcome.connector_failure.find("certificate revoked") != std::string::npos,
            "the connector refuses the revoked listener: " + outcome.connector_failure);
    }

    // The connector's certificate listed: the listener refuses it as revoked.
    {
      mcx::clear_crl_cache();
      server.answer(200, pki.crl({connector_serial}));
      const auto outcome = exchange(listener, connector);
      check(outcome.received.empty(), "nothing from a revoked connector is delivered");
      check(outcome.listener_failure.find("MSRP TLS handshake failed") != std::string::npos &&
                outcome.listener_failure.find("certificate revoked") != std::string::npos,
            "the listener refuses the revoked connector: " + outcome.listener_failure);
      check(outcome.connector_failure.find("MSRP TLS handshake failed") != std::string::npos ||
                outcome.connector_failure.find("closed") != std::string::npos ||
                outcome.connector_failure.find("lost") != std::string::npos,
            "the revoked connector learns its connection failed: " + outcome.connector_failure);
    }

    // TS 33.310 clause 7.6 ("treat this as an error"): no CRL to be had from the distribution point.
    {
      mcx::clear_crl_cache();
      server.answer(404, "");
      events.clear();
      const auto outcome = exchange(listener, connector);
      check(outcome.received.empty() &&
                outcome.connector_failure.find("unable to get certificate CRL") != std::string::npos,
            "no CRL to be had fails the handshake: " + outcome.connector_failure);
      bool reported = false;
      for (const auto &event : events) reported = reported || event.starts_with("crl_fetch_failed " + point);
      check(reported, "the failed fetch is reported");
    }

    // TS 33.180 clause 6.1.1 with TS 33.310 clause 6.1.1: the CRL file (certificates without a distribution point;
    // the CA's own certificate is checked against it too).
    {
      mcx::clear_crl_cache();
      server.answer(404, "");
      long plain_listener_serial = 0, plain_connector_serial = 0;
      const auto plain_listener = pki.entity("mcdata-server.c.test", {}, {}, plain_listener_serial);
      auto plain_connector = pki.entity("mcdata-server.d.test", "mcdata-server.c.test", {}, plain_connector_serial);
      const int requests = server.requests();

      pki.write("revoked.crl", pki.crl({plain_listener_serial}));
      plain_connector.crl_file = pki.dir + "/revoked.crl";
      auto outcome = exchange(plain_listener, plain_connector);
      check(outcome.received.empty() && outcome.connector_failure.find("certificate revoked") != std::string::npos,
            "a listener listed in the CRL file is refused: " + outcome.connector_failure);

      pki.write("current.crl", pki.crl({other_serial}));
      plain_connector.crl_file = pki.dir + "/current.crl";
      outcome = exchange(plain_listener, plain_connector);
      check(outcome.received.size() == 1, "a CRL file listing neither lets the message cross: " +
                                              outcome.connector_failure + "|" + outcome.listener_failure);
      check(server.requests() == requests, "the CRL file needs no fetch");

      // A CRL file that cannot be used is refused at once, on either side.
      plain_connector.crl_file = pki.dir + "/missing.crl";
      bool refused = false;
      try {
        mcx::msrp::Endpoint active;
        active.connect(mcx::msrp::parse_uri("msrps://127.0.0.1:1/abc;tcp"),
                       mcx::msrp::Uri{"127.0.0.1", "x", "tcp", 0, false}, {}, &plain_connector);
      } catch (const std::exception &) {
        refused = true;
      }
      check(refused, "a missing CRL file is refused at connect()");
    }
    mcx::set_crl_event_sink({});
  } catch (const std::exception &error) {
    std::cerr << "FAILED: " << error.what() << '\n';
    return 1;
  }
  if (failures) return 1;
  std::cout << "MSRP TLS CRL tests passed\n";
  return 0;
}
