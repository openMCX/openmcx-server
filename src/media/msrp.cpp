//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// MSRP endpoint for the MCData media plane: message framing and chunking, MSRP URIs, multipart bodies, and
// one TCP or TLS connection bound with an empty SEND.
//
// Specifications: TS 24.582 V19.0.0 (Rel-19), RFC 4975, RFC 6135, RFC 2046.

#include "mcx/msrp.hpp"

#include "mcx/tls_profile.hpp"

#include <fcntl.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <pthread.h>
#include <unistd.h>

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <memory>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <set>
#include <stdexcept>
#include <sys/socket.h>

namespace mcx::msrp {
namespace {

//------------------------------------------------------------------------------
// Helper: refuses a malformed MSRP message or URI.
[[noreturn]] void invalid(const char *reason) { throw std::runtime_error(std::string("MSRP: ") + reason); }

constexpr std::size_t max_message = 8 * 1024 * 1024; // refuse anything larger than a lab file
constexpr std::size_t chunk_size = 2048;             // RFC 4975 section 5.1 leaves this to the sender

//------------------------------------------------------------------------------
// Helper: the media plane connects by address, as the SDP carries one; a host name in a
// lab configuration is resolved once here so that msrp.cpp keeps no runtime
// dependency (mcx::resolve_ipv4 lives in the runtime library).
std::string resolve(const std::string &host) {
  in_addr parsed{};
  if (inet_pton(AF_INET, host.c_str(), &parsed) == 1) return host;
  addrinfo hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo *found = nullptr;
  if (getaddrinfo(host.c_str(), nullptr, &hints, &found) != 0 || !found)
    throw std::runtime_error("MSRP: cannot resolve " + host);
  char text[INET_ADDRSTRLEN]{};
  const auto *address = reinterpret_cast<sockaddr_in *>(found->ai_addr);
  inet_ntop(AF_INET, &address->sin_addr, text, sizeof(text));
  freeaddrinfo(found);
  return text;
}

//------------------------------------------------------------------------------
// Helper: the text without leading blanks and trailing blanks and CR.
std::string_view trim(std::string_view text) {
  while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
  while (!text.empty() && (text.back() == '\r' || text.back() == ' ' || text.back() == '\t')) text.remove_suffix(1);
  return text;
}

//------------------------------------------------------------------------------
// Helper: the non-empty lines of a header block.
std::vector<std::string_view> lines(std::string_view text) {
  std::vector<std::string_view> out;
  while (!text.empty()) {
    const auto end = text.find('\n');
    auto line = text.substr(0, end);
    if (!trim(line).empty()) out.push_back(line);
    if (end == std::string_view::npos) break;
    text.remove_prefix(end + 1);
  }
  return out;
}

//------------------------------------------------------------------------------
// Helper: case-insensitive ASCII comparison, for header field names.
bool ascii_equal(std::string_view left, std::string_view right) {
  if (left.size() != right.size()) return false;
  for (std::size_t index = 0; index < left.size(); ++index)
    if (std::tolower(static_cast<unsigned char>(left[index])) != std::tolower(static_cast<unsigned char>(right[index])))
      return false;
  return true;
}

//------------------------------------------------------------------------------
// RFC 4975 section 9: a To-Path or From-Path header field value, MSRP URIs separated by spaces.
std::vector<Uri> parse_path(std::string_view value) {
  std::vector<Uri> out;
  while (!value.empty()) {
    const auto space = value.find(' ');
    out.push_back(parse_uri(trim(value.substr(0, space))));
    if (space == std::string_view::npos) break;
    value.remove_prefix(space + 1);
  }
  if (out.empty()) invalid("empty path header field");
  return out;
}

//------------------------------------------------------------------------------
// RFC 4975 section 9: writes a To-Path or From-Path header field value.
std::string path_text(const std::vector<Uri> &path) {
  std::string out;
  for (const auto &uri : path) {
    if (!out.empty()) out += ' ';
    out += uri.text();
  }
  return out;
}

//------------------------------------------------------------------------------
// RFC 4975 section 9: a decimal number of a Byte-Range (or a port or status code); "*" (unknown) is empty.
// Values beyond the accepted message size are refused.
std::optional<std::uint64_t> number(std::string_view text) {
  if (text == "*") return std::nullopt;
  std::uint64_t value = 0;
  if (text.empty()) invalid("empty Byte-Range field");
  for (const char digit : text) {
    if (!std::isdigit(static_cast<unsigned char>(digit))) invalid("invalid Byte-Range field");
    value = value * 10 + static_cast<std::uint64_t>(digit - '0');
    if (value > max_message) invalid("Byte-Range beyond the accepted size");
  }
  return value;
}

} // namespace

//------------------------------------------------------------------------------
// RFC 4975 section 6: writes the MSRP URI "msrp[s]://host[:port]/session;transport".
std::string Uri::text() const {
  std::string out = (secure ? "msrps://" : "msrp://") + host;
  if (port) out += ":" + std::to_string(port);
  if (!session.empty()) out += "/" + session;
  return out + ";" + transport;
}

//------------------------------------------------------------------------------
// RFC 4975 section 6: parses an msrp or msrps URI (host, optional port and session, transport).
Uri parse_uri(std::string_view text) {
  Uri uri;
  if (text.starts_with("msrps://")) {
    uri.secure = true;
    text.remove_prefix(8);
  } else if (text.starts_with("msrp://")) {
    text.remove_prefix(7);
  } else {
    invalid("unsupported MSRP URI scheme");
  }
  const auto semicolon = text.rfind(';');
  if (semicolon == std::string_view::npos) invalid("MSRP URI without a transport");
  uri.transport = std::string(text.substr(semicolon + 1));
  if (uri.transport.empty()) invalid("MSRP URI without a transport");
  text = text.substr(0, semicolon);
  const auto slash = text.find('/');
  if (slash != std::string_view::npos) {
    uri.session = std::string(text.substr(slash + 1));
    text = text.substr(0, slash);
  }
  const auto colon = text.rfind(':');
  if (colon != std::string_view::npos) {
    const auto port = number(text.substr(colon + 1));
    if (!port || *port > 65535) invalid("invalid MSRP URI port");
    uri.port = static_cast<std::uint16_t>(*port);
    text = text.substr(0, colon);
  }
  uri.host = std::string(text);
  if (uri.host.empty()) invalid("MSRP URI without a host");

  return uri;
}

//------------------------------------------------------------------------------
// TS 24.582 clause 6.4.1: the bodies of a multipart/mixed body (RFC 2046 section 5.1.1) by content type, or
// the single body under its own content type.
std::map<std::string, std::string> Message::parts() const {
  std::map<std::string, std::string> out;
  const auto at = content_type.find("boundary=");
  if (content_type.rfind("multipart/", 0) != 0 || at == std::string::npos) {
    if (!content_type.empty()) out[content_type] = body;
    return out;
  }
  auto boundary = content_type.substr(at + 9);
  if (!boundary.empty() && boundary.front() == '"') boundary = boundary.substr(1, boundary.find('"', 1) - 1);
  const std::string marker = "--" + boundary;
  std::size_t position = body.find(marker);
  while (position != std::string::npos) {
    position += marker.size();
    if (body.compare(position, 2, "--") == 0) break;
    const auto head = body.find("\r\n\r\n", position);
    if (head == std::string::npos) break;
    const auto next = body.find(marker, head);
    if (next == std::string::npos) break;
    std::string type;
    for (const auto line : lines(std::string_view(body).substr(position, head - position))) {
      const auto colon = line.find(':');
      if (colon != std::string_view::npos && ascii_equal(trim(line.substr(0, colon)), "content-type"))
        type = std::string(trim(line.substr(colon + 1)));
    }
    // The CRLF before the next boundary belongs to the framing, not the body.
    const auto end = next >= 2 ? next - 2 : next;
    if (!type.empty()) out[type] = body.substr(head + 4, end - head - 4);
    position = next;
  }

  return out;
}

//------------------------------------------------------------------------------
// RFC 4975 section 9: encodes a request or response: start line, To-Path, From-Path, the optional header fields,
// the body and the end-line with its continuation flag ('$' complete, '+' more chunks, '#' aborted).
std::string encode(const Message &message) {
  if (message.transaction.empty()) invalid("a message needs a transaction identifier");
  std::string out = "MSRP " + message.transaction + ' ';
  out += message.method.empty()
             ? std::to_string(message.status) + (message.comment.empty() ? "" : " " + message.comment)
             : message.method;
  out += "\r\nTo-Path: " + path_text(message.to_path) + "\r\nFrom-Path: " + path_text(message.from_path) + "\r\n";
  if (!message.message_id.empty()) out += "Message-ID: " + message.message_id + "\r\n";
  if (message.range_start)
    out += "Byte-Range: " + std::to_string(*message.range_start) + "-" +
           (message.range_end ? std::to_string(*message.range_end) : "*") + "/" +
           (message.total ? std::to_string(*message.total) : "*") + "\r\n";
  if (!message.success_report.empty()) out += "Success-Report: " + message.success_report + "\r\n";
  if (!message.failure_report.empty()) out += "Failure-Report: " + message.failure_report + "\r\n";
  if (!message.report_status.empty()) out += "Status: " + message.report_status + "\r\n";
  if (!message.body.empty()) {
    if (message.content_type.empty()) invalid("a body needs a content type");
    out += "Content-Type: " + message.content_type + "\r\n\r\n" + message.body + "\r\n";
  }
  out += "-------" + message.transaction + (message.aborted ? '#' : message.complete ? '$' : '+');
  return out + "\r\n";
}

//------------------------------------------------------------------------------
// RFC 4975 section 9: decodes one complete message at the front of the buffer and returns the bytes it used, or
// 0 when the end-line has not arrived yet; only SEND and REPORT requests and responses are accepted.
std::size_t decode(std::string_view buffer, Message &out) {
  const auto start = buffer.find("\r\n");
  if (start == std::string_view::npos) return 0;
  auto first = buffer.substr(0, start);
  if (!first.starts_with("MSRP ")) invalid("not an MSRP message");
  first.remove_prefix(5);
  const auto space = first.find(' ');
  if (space == std::string_view::npos) invalid("malformed start line");
  Message message;
  message.transaction = std::string(first.substr(0, space));
  if (message.transaction.empty() || message.transaction.size() > 32) invalid("invalid transaction identifier");
  auto rest = first.substr(space + 1);
  if (!rest.empty() && std::isdigit(static_cast<unsigned char>(rest.front()))) {
    const auto comment = rest.find(' ');
    const auto code = number(rest.substr(0, comment));
    if (!code || *code < 100 || *code > 699) invalid("invalid status code");
    message.status = static_cast<unsigned>(*code);
    if (comment != std::string_view::npos) message.comment = std::string(rest.substr(comment + 1));
  } else {
    message.method = std::string(rest);
    if (message.method != "SEND" && message.method != "REPORT") invalid("unsupported MSRP method");
  }

  // The end-line closes the message; its position also bounds the body.
  const std::string end_line = "\r\n-------" + message.transaction;
  const auto end = buffer.find(end_line, start);
  if (end == std::string_view::npos) {
    if (buffer.size() > max_message) invalid("message exceeds the accepted size");
    return 0;
  }
  const auto flag = end + end_line.size();
  if (buffer.size() < flag + 1) return 0;
  const char continuation = buffer[flag];
  if (continuation != '$' && continuation != '+' && continuation != '#') invalid("invalid continuation flag");
  message.complete = continuation == '$';
  message.aborted = continuation == '#';
  auto head = buffer.substr(start + 2, end - start - 2);
  const auto blank = head.find("\r\n\r\n");
  std::string_view headers = blank == std::string_view::npos ? head : head.substr(0, blank + 2);
  if (blank != std::string_view::npos) message.body = std::string(head.substr(blank + 4));
  for (const auto line : lines(headers)) {
    const auto colon = line.find(':');
    if (colon == std::string_view::npos) continue;
    const auto name = trim(line.substr(0, colon));
    const auto value = trim(line.substr(colon + 1));
    if (ascii_equal(name, "to-path"))
      message.to_path = parse_path(value);
    else if (ascii_equal(name, "from-path"))
      message.from_path = parse_path(value);
    else if (ascii_equal(name, "message-id"))
      message.message_id = std::string(value);
    else if (ascii_equal(name, "content-type"))
      message.content_type = std::string(value);
    else if (ascii_equal(name, "success-report"))
      message.success_report = std::string(value);
    else if (ascii_equal(name, "failure-report"))
      message.failure_report = std::string(value);
    else if (ascii_equal(name, "byte-range")) {
      const auto hyphen = value.find('-'), slash = value.find('/');
      if (hyphen == std::string_view::npos || slash == std::string_view::npos || slash < hyphen)
        invalid("malformed Byte-Range");
      message.range_start = number(value.substr(0, hyphen));
      message.range_end = number(value.substr(hyphen + 1, slash - hyphen - 1));
      message.total = number(value.substr(slash + 1));
    }
  }
  if (message.to_path.empty() || message.from_path.empty()) invalid("a message needs To-Path and From-Path");
  out = std::move(message);

  // The end-line is followed by CRLF when more data may follow on the connection.
  auto used = flag + 1;
  if (buffer.size() >= used + 2 && buffer.compare(used, 2, "\r\n") == 0) used += 2;
  return used;
}

//------------------------------------------------------------------------------
// RFC 4975 section 9: a random ident of 12 lower-case letters and digits (transaction, message and session identifiers).
std::string random_ident() {
  unsigned char bytes[12];
  if (RAND_bytes(bytes, sizeof(bytes)) != 1) throw std::runtime_error("MSRP identifier generation failed");
  static constexpr char alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789";
  std::string out;
  for (const auto byte : bytes) out += alphabet[byte % (sizeof(alphabet) - 1)];
  return out;
}

namespace {
//------------------------------------------------------------------------------
// Helper: whether a URI host is an IPv4 or IPv6 literal (RFC 4975 section 9 "host", RFC 3986 section 3.2.2).
bool ip_literal(const std::string &host) {
  unsigned char address[16];
  return inet_pton(AF_INET, host.c_str(), address) == 1 || inet_pton(AF_INET6, host.c_str(), address) == 1;
}

//------------------------------------------------------------------------------
// Helper: RFC 8122 section 5: the fingerprint of a certificate with the named hash function ("sha-256"), upper-case
// hex octets separated by colons, after the function's name; empty for an unknown function.
std::string fingerprint_of(X509 *cert, const std::string &function) {
  std::string name;
  for (const auto c : function)
    if (c != '-') name += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  const EVP_MD *digest = EVP_get_digestbyname(name.c_str());
  unsigned char bytes[EVP_MAX_MD_SIZE];
  unsigned int length = 0;
  if (!digest || X509_digest(cert, digest, bytes, &length) != 1) return {};
  static constexpr char hex[] = "0123456789ABCDEF";
  std::string out;
  for (std::string::size_type c = 0; c < function.size(); ++c)
    out += static_cast<char>(std::tolower(static_cast<unsigned char>(function[c])));
  out += ' ';
  for (unsigned int at = 0; at < length; ++at) {
    if (at) out += ':';
    out += hex[bytes[at] >> 4];
    out += hex[bytes[at] & 0x0f];
  }
  return out;
}
} // namespace

//------------------------------------------------------------------------------
// RFC 8122 section 5: the SHA-256 fingerprint of this endpoint's own certificate, for its SDP.
std::string certificate_fingerprint(const std::string &cert_file) {
  FILE *file = std::fopen(cert_file.c_str(), "r");
  if (!file) throw std::runtime_error("cannot read the certificate " + cert_file);
  X509 *cert = PEM_read_X509(file, nullptr, nullptr, nullptr);
  std::fclose(file);
  if (!cert) throw std::runtime_error("no certificate in " + cert_file);
  auto out = fingerprint_of(cert, "sha-256");
  X509_free(cert);
  return out;
}

//------------------------------------------------------------------------------
// RFC 8122 section 5: hash function names and hex octets compare case-insensitively.
bool same_fingerprint(std::string_view first, std::string_view second) {
  const auto split = [](std::string_view value) {
    while (!value.empty() && value.front() == ' ') value.remove_prefix(1);
    while (!value.empty() && (value.back() == ' ' || value.back() == '\r')) value.remove_suffix(1);
    return value;
  };
  first = split(first);
  second = split(second);
  const auto space = first.find(' ');
  if (space == std::string_view::npos || first.size() != second.size() || second.find(' ') != space) return false;
  if (first.size() <= space + 1) return false;
  for (std::size_t at = 0; at < first.size(); ++at)
    if (std::tolower(static_cast<unsigned char>(first[at])) != std::tolower(static_cast<unsigned char>(second[at])))
      return false;
  return true;
}

namespace {
//------------------------------------------------------------------------------
// Helper: runs an OpenSSL call that may write on the socket with SIGPIPE blocked in this thread, and discards the
// SIGPIPE it raised. OpenSSL writes with write(), not send(MSG_NOSIGNAL): a peer that has closed its end would
// otherwise stop the process instead of failing the call with EPIPE. The signal disposition of the process is left
// alone.
template <typename Call> auto without_sigpipe(Call &&call) {
  sigset_t pipe_signal{};
  sigemptyset(&pipe_signal);
  sigaddset(&pipe_signal, SIGPIPE);
  sigset_t pending{};
  sigpending(&pending);
  const bool already_pending = sigismember(&pending, SIGPIPE) == 1;
  sigset_t previous{};
  pthread_sigmask(SIG_BLOCK, &pipe_signal, &previous);
  const auto result = call();
  const int saved_errno = errno;
  if (!already_pending) {
    sigpending(&pending);
    if (sigismember(&pending, SIGPIPE) == 1) {
      const timespec no_wait{};
      (void)sigtimedwait(&pipe_signal, nullptr, &no_wait);
    }
  }
  pthread_sigmask(SIG_SETMASK, &previous, nullptr);
  errno = saved_errno;
  return result;
}
} // namespace

//------------------------------------------------------------------------------
// The state of one MSRP endpoint: listener, connection, TLS session (RFC 4975 section 14), buffers, and the
// reassembly of chunked messages (RFC 4975 section 5.1).
struct Endpoint::State {
  int listener = -1, connection = -1;
  // TLS (RFC 4975 section 14): the context, the connection's session, and whether
  // its handshake has completed. Nothing is written or read before it has.
  SSL_CTX *tls = nullptr;
  SSL *session = nullptr;
  bool handshaken = false;
  std::string expected_name, expected_fingerprint;

  void configure(const TlsConfig &config) {
    tls = SSL_CTX_new(TLS_method());
    // TS 33.210 clause 6.2 (mcx/tls_profile.hpp): TLS 1.2 only with ECDHE and AEAD, no ffdhe group.
    if (!tls || SSL_CTX_set_min_proto_version(tls, TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_cipher_list(tls, tls_profile::tls12_ciphers) != 1 ||
        SSL_CTX_set1_groups_list(tls, tls_profile::groups) != 1 ||
        SSL_CTX_use_certificate_chain_file(tls, config.cert_file.c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(tls, config.key_file.c_str(), SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(tls) != 1 || SSL_CTX_load_verify_locations(tls, config.ca_file.c_str(), nullptr) != 1)
      throw std::runtime_error("MSRP TLS configuration failed");
    SSL_CTX_set_verify(tls, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    expected_name = config.expected_name;
    expected_fingerprint = config.expected_fingerprint;
  }

  void start_tls(bool server) {
    session = SSL_new(tls);
    if (!session || SSL_set_fd(session, connection) != 1) throw std::runtime_error("MSRP TLS session failed");
    if (server)
      SSL_set_accept_state(session);
    else {
      // RFC 4975 section 14.4: a peer named by the fingerprint of its SDP is checked by that fingerprint (handshake),
      // the chain still against the trusted CA; otherwise by the host of its MSRP URI (section 5.4).
      if (expected_fingerprint.empty()) {
        if (expected_name.empty()) throw std::runtime_error("MSRP TLS needs the peer's expected name");
        auto *param = SSL_get0_param(session);
        if (ip_literal(expected_name)) {
          // RFC 6066 section 3: no literal IP address in the server name indication; the iPAddress subjectAltName.
          if (X509_VERIFY_PARAM_set1_ip_asc(param, expected_name.c_str()) != 1)
            throw std::runtime_error("MSRP TLS address check failed");
        } else {
          SSL_set_tlsext_host_name(session, expected_name.c_str());
          if (SSL_set1_host(session, expected_name.c_str()) != 1)
            throw std::runtime_error("MSRP TLS host check failed");
        }
      } else if (!expected_name.empty() && !ip_literal(expected_name)) {
        SSL_set_tlsext_host_name(session, expected_name.c_str());
      }
      SSL_set_connect_state(session);
    }
  }

  // RFC 4975 section 14.4 with RFC 8122 section 5: the peer's certificate has the fingerprint its SDP gave.
  bool fingerprint_matches() const {
    if (expected_fingerprint.empty()) return true;
    X509 *peer_cert = SSL_get0_peer_certificate(session);
    if (!peer_cert) return false;
    const auto space = expected_fingerprint.find(' ');
    if (space == std::string::npos) return false;
    return same_fingerprint(expected_fingerprint, fingerprint_of(peer_cert, expected_fingerprint.substr(0, space)));
  }

  // Drives the handshake; true once it has completed.
  bool handshake() {
    if (!session || handshaken) return true;
    const auto result = without_sigpipe([&] { return SSL_do_handshake(session); });
    if (result == 1) {
      if (!fingerprint_matches()) {
        // RFC 4975 section 14.4: "the endpoint MUST tear down the media session immediately".
        fail("MSRP TLS peer certificate does not match the SDP fingerprint");
        return false;
      }
      handshaken = true;
      return true;
    }
    const auto error = SSL_get_error(session, result);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) return false;
    char reason[256] = {};
    ERR_error_string_n(ERR_get_error(), reason, sizeof(reason));
    fail(std::string("MSRP TLS handshake failed: ") + reason);
    return false;
  }

  Uri local, peer;
  Callbacks callbacks;
  std::string incoming, outgoing;
  // Reassembly of a chunked message (RFC 4975 section 5.1), by Message-ID.
  std::map<std::string, Message> partial;
  std::map<std::string, std::string> outstanding; // SENDs of ours that are not answered yet: transaction -> Message-ID
  std::string binding;                            // the transaction of our binding SEND while it is unanswered
  // TS 24.582 clauses 6.1.1.2.1 p4 2. and 7.1.2.1 (RFC 4975 section 5.1): the further chunks of a message wait for the
  // 200 (OK) response to the chunk before; one SEND chunk of ours is in flight at a time.
  std::deque<Message> waiting;

  ~State() {
    shutdown();
    if (tls) SSL_CTX_free(tls);
  }

  // Helper: RFC 8446 section 6.1 (RFC 5246 section 7.2.1): a TLS connection this side closes ends with its
  // close_notify alert, once, without waiting for the peer's (the connection is closed right after).
  void close_notify() {
    if (handshaken && connection >= 0) without_sigpipe([&] { return SSL_shutdown(session); });
    ERR_clear_error();
  }

  void shutdown() {
    if (session) {
      close_notify();
      SSL_free(session);
      session = nullptr;
    }
    handshaken = false;
    if (connection >= 0) ::close(connection);
    if (listener >= 0) ::close(listener);
    connection = listener = -1;
  }

  // TS 24.582 clause 12 (keep_listening): a persistent listener outlives its connections.
  bool persistent = false;
  // expect_peer(): the peer's MSRP URI of the SDP; whether the current connection's first request matched it; the
  // connections refused for not matching.
  std::optional<Uri> expected;
  bool bound = false;
  std::size_t refused = 0;

  // Helper: the connection alone ends; the listener waits for the next one, whose binding SEND names the peer again
  // (RFC 6135). What was buffered for the ended connection goes with it.
  void drop_connection() {
    if (session) {
      close_notify();
      SSL_free(session);
      session = nullptr;
    }
    handshaken = false;
    if (connection >= 0) ::close(connection);
    connection = -1;
    peer = Uri{};
    incoming.clear();
    outgoing.clear();
    partial.clear();
    outstanding.clear();
    binding.clear();
    waiting.clear();
    bound = false;
  }

  void fail(const std::string &reason) {
    if (persistent && listener >= 0)
      drop_connection();
    else
      shutdown();
    if (callbacks.failure) callbacks.failure(reason);
  }

  void queue(const Message &message) { outgoing += encode(message); }

  // Helper: the next waiting SEND chunk goes out once no chunk of ours is unanswered (TS 24.582 clause 6.1.1.2.1 p4 2.:
  // "shall wait for a 200 (OK) response to each MSRP SEND request sent").
  void advance() {
    if (!outstanding.empty() || waiting.empty()) return;
    const auto next = std::move(waiting.front());
    waiting.pop_front();
    outstanding.emplace(next.transaction, next.message_id);
    queue(next);
  }

  void flush() {
    if (session && !handshake()) return;
    while (connection >= 0 && !outgoing.empty()) {
      if (session) {
        const auto sent =
            without_sigpipe([&] { return SSL_write(session, outgoing.data(), static_cast<int>(outgoing.size())); });
        if (sent > 0) {
          outgoing.erase(0, static_cast<std::size_t>(sent));
          continue;
        }
        const auto error = SSL_get_error(session, sent);
        if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) return;
        fail("MSRP TLS connection lost while sending");
        return;
      }
      const auto sent = ::send(connection, outgoing.data(), outgoing.size(), MSG_NOSIGNAL);
      if (sent > 0) {
        outgoing.erase(0, static_cast<std::size_t>(sent));
        continue;
      }
      if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
      fail("MSRP connection lost while sending");
      return;
    }
  }

  // RFC 4975 section 7.1.2: the response to one SEND chunk, unless its sender declined reports (Failure-Report "no").
  void respond(const Message &chunk, unsigned status, const std::string &comment) {
    if (chunk.failure_report == "no") return;
    Message response;
    response.transaction = chunk.transaction;
    response.status = status;
    response.comment = comment;
    response.to_path = chunk.from_path;
    response.from_path = std::vector<Uri>{local};
    queue(response);
  }

  // RFC 4975 sections 7.1.2 and 7.3: one SEND chunk: an intermediate (or aborted) chunk is held and answered 200;
  // the last one completes the message, which the application accepts (callbacks.accept, TS 24.582 clause 6.3.1.3
  // step 3) before its chunk is answered, then receives.
  void deliver(const Message &chunk) {
    if (chunk.aborted) {
      partial.erase(chunk.message_id);
      respond(chunk, 200, "OK");
      return;
    }
    if (!chunk.complete) {
      auto &held = partial[chunk.message_id];
      if (held.body.empty()) {
        held = chunk;
      } else {
        held.body += chunk.body;
      }
      respond(chunk, 200, "OK");
      return;
    }
    Message message = chunk;
    const auto held = partial.find(chunk.message_id);
    if (held != partial.end()) {
      held->second.body += chunk.body;
      held->second.complete = true;
      message = held->second;
      partial.erase(held);
    }
    const auto [status, comment] =
        callbacks.accept ? callbacks.accept(message) : std::pair<unsigned, std::string>{200, "OK"};
    respond(chunk, status, comment);
    if (status != 200) return;
    // RFC 4975 section 7.1.2: a sender that asked for a success report ("Success-Report: yes") gets a REPORT for the
    // whole message once it is received (Status 000 200, the octets received in Byte-Range; TS 24.582 clause
    // 6.1.1.3.1 step 1).
    if (message.success_report == "yes") {
      Message report;
      report.transaction = random_ident();
      report.method = "REPORT";
      report.to_path = message.from_path;
      report.from_path = std::vector<Uri>{local};
      report.message_id = message.message_id;
      report.range_start = 1;
      report.range_end = message.body.size();
      report.total = message.body.size();
      report.report_status = "000 200 OK";
      queue(report);
    }
    if (callbacks.message) callbacks.message(message);
  }

  void read() {
    char buffer[8192];
    if (session && !handshake()) return;
    // The end of the connection is reported after what arrived before it is handled (a response, such as the 481 of a
    // refused binding, followed by the close).
    std::string ended;
    while (connection >= 0 && session) {
      // A read may write too (TLS 1.3 key update, alerts).
      const auto received = without_sigpipe([&] { return SSL_read(session, buffer, sizeof(buffer)); });
      if (received > 0) {
        incoming.append(buffer, static_cast<std::size_t>(received));
        if (incoming.size() > max_message) {
          fail("MSRP message exceeds the accepted size");
          return;
        }
        continue;
      }
      const auto error = SSL_get_error(session, received);
      if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) break;
      // A peer that closes its connection (RFC 4975 section 8; TS 24.582 clause 8: after the session's release)
      // with close_notify, or with a bare TCP FIN (an "unexpected EOF" to OpenSSL 3; RFC 8446 section 6.1 lets a
      // party close without it once it has nothing more to send), closes it as over TCP; any other error loses it.
      const auto reason = ERR_peek_error();
      const bool closed = error == SSL_ERROR_ZERO_RETURN || (error == SSL_ERROR_SYSCALL && reason == 0) ||
                          (error == SSL_ERROR_SSL && ERR_GET_REASON(reason) == SSL_R_UNEXPECTED_EOF_WHILE_READING);
      ERR_clear_error();
      ended = closed ? "MSRP connection closed by the peer" : "MSRP TLS connection lost while reading";
      break;
    }
    while (connection >= 0 && !session) {
      const auto received = ::recv(connection, buffer, sizeof(buffer), 0);
      if (received == 0) {
        ended = "MSRP connection closed by the peer";
        break;
      }
      if (received < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        ended = "MSRP connection lost while reading";
        break;
      }
      incoming.append(buffer, static_cast<std::size_t>(received));
      if (incoming.size() > max_message) {
        fail("MSRP message exceeds the accepted size");
        return;
      }
    }
    const auto before = connection;
    consume();
    if (!ended.empty() && connection >= 0 && connection == before) fail(ended);
  }

  // RFC 4975 section 9: the complete messages received, handled in order.
  void consume() {
    while (!incoming.empty()) {
      Message message;
      std::size_t used = 0;
      try {
        used = decode(incoming, message);
      } catch (const std::exception &error) {
        fail(error.what());
        return;
      }
      if (!used) return;
      incoming.erase(0, used);
      if (message.method.empty()) {
        // A response to one of our SENDs; the last one completes the transfer.
        const auto answered = outstanding.find(message.transaction);
        if (answered == outstanding.end()) continue;
        if (answered->first == binding) {
          // TS 24.582 clauses 6.1.1.2.1 p2, 7.1.2.1 p2: the content goes "on receiving MSRP 200 (OK) response to the
          // first MSRP SEND request" (the binding one); a refused binding fails the connection
          outstanding.erase(answered);
          binding.clear();
          if (message.status != 200) {
            fail("MSRP binding SEND refused: " + std::to_string(message.status));
            return;
          }
          advance();
          flush();
          continue;
        }
        if (message.status != 200 && callbacks.refused) {
          // RFC 4975 section 7.1.1 with TS 24.582 clauses 6.1.1.2.1 p5, 6.1.2.5.1 p3, 7.1.2.1 p4: a non-200 response
          // fails the message: its other chunks are no longer waited for and its further chunks are not sent
          // (6.1.1.2.1 p5 1., 6.1.2.5.1 p3 1.: "shall abort transmission of these further MSRP chunks"), and the
          // transfer is not complete
          const auto id = answered->second;
          std::erase_if(outstanding, [&id](const auto &entry) { return entry.second == id; });
          std::erase_if(waiting, [&id](const Message &chunk) { return chunk.message_id == id; });
          callbacks.refused(message.status, message.comment);
          advance();
          flush();
          continue;
        }
        outstanding.erase(answered);
        if (!waiting.empty()) {
          advance(); // TS 24.582 clause 6.1.1.2.1 p4 1.-2.: the next chunk after the 200 to the one before
          flush();
        } else if (outstanding.empty() && callbacks.sent) {
          callbacks.sent();
        }
        continue;
      }
      // RFC 4975 sections 5.4 and 7.3, RFC 6135 section 4 (expect_peer): the first request on an accepted connection
      // binds it when it is a SEND for this session from the peer of the SDP; otherwise 481 and the connection closed.
      if (expected && !bound) {
        const bool matches = message.method == "SEND" && !message.to_path.empty() && !message.from_path.empty() &&
                             message.to_path.front().session == local.session &&
                             message.from_path.front().session == expected->session;
        if (!matches) {
          if (message.method == "SEND") respond(message, 481, "Session Does Not Exist");
          flush();
          ++refused;
          drop_connection();
          return;
        }
        bound = true;
      }
      // A listening endpoint learns the peer from the path of the first request,
      // which for an active peer is the empty SEND that binds the connection.
      if (peer.host.empty() && !message.from_path.empty()) peer = message.from_path.front();
      // RFC 4975 section 7.1.2: a REPORT is never answered; it reports on a SEND of ours and is no message for the
      // application.
      if (message.method == "REPORT") continue;
      // RFC 6135: the empty SEND that binds the connection carries nothing to deliver; it is answered (RFC 4975
      // section 7.1.2) like any other SEND.
      if (message.body.empty()) {
        respond(message, 200, "OK");
        continue;
      }
      deliver(message);
    }
  }
};

//------------------------------------------------------------------------------
// Helper: a new endpoint, neither listening nor connected.
Endpoint::Endpoint() : state_(std::make_unique<State>()) {}

//------------------------------------------------------------------------------
// Helper: closes the connection and listener and frees the TLS context (State).
Endpoint::~Endpoint() = default;

//------------------------------------------------------------------------------
// RFC 6135: the passive endpoint listens on an ephemeral TCP port and returns its MSRP URI (msrps with TLS) for
// the SDP; the peer connects and binds the connection.
Uri Endpoint::listen(const std::string &advertise, Callbacks callbacks, const TlsConfig *tls) {
  state_->callbacks = std::move(callbacks);
  if (tls) state_->configure(*tls);
  state_->listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (state_->listener < 0) throw std::runtime_error("MSRP socket failure");
  sockaddr_in local{};
  local.sin_family = AF_INET;
  local.sin_addr.s_addr = htonl(INADDR_ANY);
  if (::bind(state_->listener, reinterpret_cast<sockaddr *>(&local), sizeof(local)) < 0 ||
      ::listen(state_->listener, 1) < 0)
    throw std::runtime_error("MSRP listen failed: " + std::string(std::strerror(errno)));
  socklen_t length = sizeof(local);
  if (getsockname(state_->listener, reinterpret_cast<sockaddr *>(&local), &length) < 0)
    throw std::runtime_error("MSRP port lookup failed");
  state_->local = Uri{advertise, random_ident(), "tcp", ntohs(local.sin_port), tls != nullptr};
  return state_->local;
}

//------------------------------------------------------------------------------
// RFC 6135: the active endpoint connects to the peer's MSRP URI (with TLS for msrps, RFC 4975 section 14) and
// binds the connection with an empty SEND.
void Endpoint::connect(const Uri &peer, const Uri &local, Callbacks callbacks, const TlsConfig *tls) {
  state_->callbacks = std::move(callbacks);
  if (peer.secure && !tls) throw std::runtime_error("an msrps peer needs TLS");
  if (peer.secure && !state_->tls) state_->configure(*tls);
  if (peer.secure) {
    // An endpoint that listened with TLS (its own certificate) connects instead: this peer's identity.
    state_->expected_name = tls->expected_name;
    state_->expected_fingerprint = tls->expected_fingerprint;
  }
  state_->peer = peer;
  state_->local = local;
  if (state_->listener >= 0) {
    ::close(state_->listener); // the active endpoint does not accept
    state_->listener = -1;
  }
  state_->connection = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (state_->connection < 0) throw std::runtime_error("MSRP socket failure");
  int flag = 1;
  setsockopt(state_->connection, IPPROTO_TCP, TCP_NODELAY, &flag, sizeof(flag));
  sockaddr_in remote{};
  remote.sin_family = AF_INET;
  remote.sin_port = htons(peer.port);
  const auto host = resolve(peer.host);
  if (inet_pton(AF_INET, host.c_str(), &remote.sin_addr) != 1) throw std::runtime_error("MSRP peer address");
  if (::connect(state_->connection, reinterpret_cast<sockaddr *>(&remote), sizeof(remote)) < 0 && errno != EINPROGRESS)
    throw std::runtime_error("MSRP connect: " + std::string(std::strerror(errno)));
  if (peer.secure) {
    state_->local.secure = true;
    state_->start_tls(false);
  }

  // RFC 6135: the active endpoint binds the connection with an empty SEND. It asks for the transaction response (no
  // "Failure-Report: no"), which the content waits for: TS 24.582 clauses 6.1.1.2.1 p2 and 7.1.2.1 p2 send the SDS /
  // the file "on receiving MSRP 200 (OK) response to the first MSRP SEND request" (TS 37.579-1 table 5.3C.2.3-1
  // steps 7-8); State::advance holds the SENDs queued meanwhile.
  Message bind;
  bind.transaction = random_ident();
  bind.method = "SEND";
  bind.message_id = random_ident();
  bind.to_path = std::vector<Uri>{peer};
  bind.from_path = std::vector<Uri>{state_->local};
  state_->outstanding.emplace(bind.transaction, bind.message_id);
  state_->binding = bind.transaction;
  state_->queue(bind);
}

//------------------------------------------------------------------------------
// RFC 4975 sections 7.1.1 and 5.1: sends a body as one message in SEND chunks of 2048 bytes with Byte-Range; an
// empty body is one empty chunk. TS 24.582 clauses 6.1.1.2.1 p4 and 7.1.2.1: each further chunk is sent once the
// chunk before it is answered 200 (OK) (State::advance).
void Endpoint::send(const std::string &content_type, const std::string &body, const SendForm &form) {
  if (state_->peer.host.empty()) throw std::runtime_error("MSRP peer is not known yet");
  const auto id = random_ident();
  const auto total = body.size();
  for (std::size_t at = 0; at < total || at == 0; at += chunk_size) {
    Message message;
    message.transaction = random_ident();
    message.method = "SEND";
    message.message_id = id;
    message.to_path = std::vector<Uri>{state_->peer};
    message.from_path = std::vector<Uri>{state_->local};
    message.content_type = content_type;
    message.body = body.substr(at, chunk_size);
    message.range_start = at + 1;
    message.range_end = at + message.body.size();
    message.total = total;
    message.complete = at + chunk_size >= total;
    if (form.success_report) message.success_report = "yes"; // RFC 4975 section 7.1.2
    state_->waiting.push_back(std::move(message));
    if (total == 0) break;
  }
  state_->advance();
  state_->flush();
}

//------------------------------------------------------------------------------
// TS 24.582 clause 6.4.1: several MCData bodies travel in one multipart/mixed body.
void Endpoint::send_parts(const std::vector<std::pair<std::string, std::string>> &parts, const SendForm &form) {
  if (parts.size() == 1) return send(parts.front().first, parts.front().second, form);
  const auto boundary = "msrp-" + random_ident();
  std::string body;
  auto ordered = parts;
  if (form.reverse_parts) std::reverse(ordered.begin(), ordered.end());
  for (const auto &[type, content] : ordered)
    body += "--" + boundary + "\r\nContent-Type: " + type + "\r\n\r\n" + content + "\r\n";
  body += "--" + boundary + "--\r\n";
  send("multipart/mixed; boundary=" + (form.quoted_boundary ? "\"" + boundary + "\"" : boundary), body, form);
}

//------------------------------------------------------------------------------
// Helper: accepts a waiting connection (starting TLS as server), then sends what is queued and reads and answers
// what has arrived; call it from the event loop.
void Endpoint::poll() {
  auto &state = *state_;
  if (state.listener >= 0 && state.connection < 0) {
    const auto accepted = accept4(state.listener, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (accepted >= 0) {
      state.connection = accepted;
      int flag = 1;
      setsockopt(state.connection, IPPROTO_TCP, TCP_NODELAY, &flag, sizeof(flag));
      if (state.tls) {
        try {
          state.start_tls(true);
        } catch (const std::exception &error) {
          state.fail(error.what());
          return;
        }
      }
    } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
      state.fail("MSRP accept failed");
      return;
    }
  }
  if (state.connection < 0) return;
  state.flush();
  state.read();
}

//------------------------------------------------------------------------------
// Helper: closes the connection and the listener.
void Endpoint::close() { state_->shutdown(); }

//------------------------------------------------------------------------------
// TS 24.582 clause 12: the listener of a pre-established session's MSRP media stays for the session's lifetime; each
// MCData communication over the session connects to it anew (TS 37.579-1 table 5.3C.12.3-1 step 8).
void Endpoint::keep_listening() { state_->persistent = true; }

//------------------------------------------------------------------------------
// Helper: the callbacks of the communication now using the endpoint.
void Endpoint::set_callbacks(Callbacks callbacks) { state_->callbacks = std::move(callbacks); }

//------------------------------------------------------------------------------
// RFC 4975 sections 5.4 and 7.3, RFC 6135 section 4: the peer (from the SDP) whose first SEND binds an accepted
// connection (State::read checks it).
void Endpoint::expect_peer(const Uri &peer, const std::string &fingerprint) {
  state_->expected = peer;
  if (!fingerprint.empty()) state_->expected_fingerprint = fingerprint;
}

//------------------------------------------------------------------------------
// Helper: the accepted connections refused because their first request did not match (expect_peer).
std::size_t Endpoint::refused_connections() const { return state_->refused; }

//------------------------------------------------------------------------------
// TS 24.582 clause 12.1: the connection ends; a listener stays for the next one.
void Endpoint::disconnect() {
  if (state_->listener >= 0)
    state_->drop_connection();
  else
    state_->shutdown();
}

//------------------------------------------------------------------------------
// Helper: whether a message can be sent: the connection is up (and its TLS handshake complete) and the peer is known.
// A passive endpoint learns its peer from the binding SEND (RFC 6135), which can arrive after the connection is
// accepted.
bool Endpoint::connected() const {
  return state_->connection >= 0 && (!state_->session || state_->handshaken) && !state_->peer.host.empty();
}

//------------------------------------------------------------------------------
// Helper: whether the connection runs over TLS with a completed handshake.
bool Endpoint::secure() const { return state_->session && state_->handshaken; }

//------------------------------------------------------------------------------
// Helper: the local port of this endpoint.
std::uint16_t Endpoint::port() const { return state_->local.port; }

//------------------------------------------------------------------------------
// Helper: the local MSRP URI of this endpoint.
const Uri &Endpoint::local() const { return state_->local; }

} // namespace mcx::msrp
