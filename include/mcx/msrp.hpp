//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// MSRP (RFC 4975) as the MCData media plane uses it (TS 24.582): SEND requests carrying the MCData bodies of TS 24.282
// clause 15, their responses, chunking and the connection binding of RFC 6135. Only the subset TS 24.582 needs is
// here: SEND and REPORT, no relays (RFC 4976) and no CEMA (RFC 6714). The MCData client and the controlling function
// are the MSRP endpoints (TS 24.582 clause 5.1.1), so a relay is never in the path in this deployment.
//
// Specifications: TS 24.582 V19.0.0 (Rel-19), TS 24.282 V19.7.0 (Rel-19), RFC 4975, RFC 6135, RFC 2046.
#pragma once
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mcx::msrp {

//------------------------------------------------------------------------------
// RFC 4975 section 6: an MSRP URI, "msrp://host:port/session;tcp" (the grammar of RFC 4975 section 9).
struct Uri {
  std::string host, session, transport = "tcp";
  std::uint16_t port = 0;
  bool secure = false; // "msrps"
  // RFC 4975 section 6: writes the MSRP URI.
  std::string text() const;
};

//------------------------------------------------------------------------------
// RFC 4975 section 6: parses an msrp or msrps URI.
Uri parse_uri(std::string_view text);

//------------------------------------------------------------------------------
// RFC 4975 section 9: one MSRP request or response. Bodies are kept as they arrive: the MCData bodies are binary
// (TS 24.282 clause 15), so nothing is interpreted here.
struct Message {
  std::string transaction, method; // method is empty in a response
  unsigned status = 0;             // nonzero in a response
  std::string comment;
  std::vector<Uri> to_path, from_path;
  std::string message_id, content_type, body;
  std::optional<std::uint64_t> range_start, range_end, total;
  bool complete = true; // the "$" continuation flag; "+" when more chunks follow
  bool aborted = false; // the "#" continuation flag
  std::string success_report, failure_report;
  // RFC 4975 section 9: the Status header field of a REPORT ("000 200 OK").
  std::string report_status;
  // TS 24.582 clause 6.4.1: bodies of a multipart/mixed body, decoded on request.
  std::map<std::string, std::string> parts() const;
};

//------------------------------------------------------------------------------
// RFC 4975 section 9: encodes a request or response.
std::string encode(const Message &message);

//------------------------------------------------------------------------------
// RFC 4975 section 9: decodes one message from the head of the buffer. Returns how many octets it used, or 0 when the
// buffer does not yet hold a complete message. Throws on a malformed frame, which the caller answers with 400 and a
// closed connection.
std::size_t decode(std::string_view buffer, Message &out);

//------------------------------------------------------------------------------
// RFC 4975 section 9: a random ident (transaction identifiers, message identifiers, sessions).
std::string random_ident();

//------------------------------------------------------------------------------
// RFC 4975 section 14: MSRP over TLS ("msrps"): certificates from a trusted CA on both sides. The listening side
// requires a certificate from the connector. The connecting side checks the listener's identity: with
// expected_fingerprint (the "a=fingerprint" of the peer's SDP, RFC 8122 section 5: "<hash function> <hex:hex...>"), the
// certificate the peer presents must have that fingerprint and its subjectAltName is not checked (RFC 4975 section
// 14.4); without it, the certificate must name expected_name, the host of the peer's MSRP URI (RFC 4975 section 5.4):
// a DNS name in a dNSName, an IPv4 or IPv6 literal in an iPAddress subjectAltName. A listening side given
// expected_fingerprint checks the connector's certificate against it too.
struct TlsConfig {
  std::string ca_file, cert_file, key_file, expected_name;
  std::string expected_fingerprint;
};

//------------------------------------------------------------------------------
// RFC 8122 section 5: the fingerprint of a PEM certificate file, "sha-256 AB:CD:...", for this endpoint's own SDP.
std::string certificate_fingerprint(const std::string &cert_file);

//------------------------------------------------------------------------------
// RFC 8122 section 5: whether two fingerprint attribute values name the same certificate: the hash function's name
// case-insensitively, the hex octets case-insensitively. Malformed values never match.
bool same_fingerprint(std::string_view first, std::string_view second);

//------------------------------------------------------------------------------
// Other conformant forms of a SEND than the default: RFC 4975 section 7.1.2 "Success-Report: yes"; TS 24.582 clause
// 6.4.1 (RFC 2046 section 5.1.1) the bodies of a multipart/mixed body in reverse order and its boundary parameter as
// a quoted string.
struct SendForm {
  bool success_report = false;
  bool reverse_parts = false;
  bool quoted_boundary = false;
};

//------------------------------------------------------------------------------
// RFC 6135 and TS 24.582 clause 6.1.1.2.1: one MSRP connection over TCP. The endpoint either listens (the "passive"
// side of the SDP setup attribute) or connects (the "active" side), and drives its socket from the application's own
// poll loop.
class Endpoint {
public:
  struct Callbacks {
    std::function<void(const Message &)> message;  // a complete SEND, reassembled
    std::function<void(std::string_view)> failure; // the connection failed or was refused
    // Every SEND this endpoint issued has been answered; TS 24.582 clause 6.1.1.2.1 then releases the SIP session of a
    // standalone transfer.
    std::function<void()> sent;
    // RFC 4975 section 7.3 with TS 24.582 clause 6.3.1.3 step 3: the status and comment of the response to the last
    // chunk of a complete SEND (an intermediate chunk is answered 200), decided before the message is delivered: a
    // status other than 200 refuses it (no success report, no message callback). Unset: 200 OK.
    std::function<std::pair<unsigned, std::string>(const Message &)> accept;
    // RFC 4975 section 7.1.1 with TS 24.582 clauses 6.1.1.2.1 5., 6.1.2.5.1 3. and 7.1.2.1 4.: a non-200 response to a
    // SEND this endpoint issued (its status and comment): the message failed and `sent` does not follow for it. Unset:
    // every response counts as an answer for `sent`.
    std::function<void(unsigned, std::string_view)> refused;
  };

  Endpoint();
  ~Endpoint();
  Endpoint(const Endpoint &) = delete;
  Endpoint &operator=(const Endpoint &) = delete;

  // RFC 6135: listens on any free port of the given address and returns the local MSRP URI.
  Uri listen(const std::string &advertise, Callbacks callbacks, const TlsConfig *tls = nullptr);
  // RFC 6135: connects to the peer named in the SDP answer, from an already listening or a fresh endpoint, and binds
  // the connection with an empty SEND. A peer with an "msrps" URI is connected over TLS, which needs tls.
  void connect(const Uri &peer, const Uri &local, Callbacks callbacks, const TlsConfig *tls = nullptr);
  // RFC 4975 sections 7.1.1 and 5.1: sends one message to the peer, chunked when it is larger than the chunk size.
  void send(const std::string &content_type, const std::string &body, const SendForm &form = {});
  // TS 24.582 clauses 6.1.1.2.4 and 6.4.1: sends the two MCData bodies as one multipart/mixed body.
  void send_parts(const std::vector<std::pair<std::string, std::string>> &parts, const SendForm &form = {});
  void poll(); // accepts, reads and writes without blocking
  void close();
  // TS 24.582 clause 12: a listening endpoint that keeps listening when its connection ends (the peer closed it or it
  // failed), for the next connection, whose binding SEND names the peer again: the MSRP media of a pre-established
  // session, connected to anew by each MCData communication over it. close() still ends both.
  void keep_listening();
  // Replaces the callbacks given to listen() or connect(): the communication now using the endpoint.
  void set_callbacks(Callbacks callbacks);
  // RFC 4975 sections 5.4 and 7.3 with RFC 6135 section 4 (TS 24.582 clauses 6.1.1.2.1 2.b, 6.1.1.3.1 2., 6.1.2.2.1
  // 2.b, 7.1.2.1 2)b)): a listening endpoint whose peer is known from the SDP (its "a=path") takes a connection only
  // when the first request on it is a SEND whose To-Path names this endpoint's session and whose From-Path names the
  // peer's session (session matching by session-id); another first request is answered 481 (unless Failure-Report
  // "no") and its connection closed, the listener waiting for the next one (refused_connections() counts them).
  // Without it, the peer is learnt from the first request's From-Path. fingerprint: the "a=fingerprint" of the peer's
  // SDP (RFC 4975 section 14.4, RFC 8122 section 5), which the certificate of an msrps connector must then have.
  void expect_peer(const Uri &peer, const std::string &fingerprint = {});
  std::size_t refused_connections() const;
  // The connection alone ends; the listener, if there is one, waits for the next connection (TS 24.582 clause 12.1:
  // the communication over a pre-established session ends, the session stays).
  void disconnect();
  bool connected() const; // ready to send: connected, TLS handshake done, peer known
  bool secure() const;    // the connection runs over TLS and its handshake completed
  std::uint16_t port() const;
  const Uri &local() const;

private:
  struct State;
  std::unique_ptr<State> state_;
};

} // namespace mcx::msrp
