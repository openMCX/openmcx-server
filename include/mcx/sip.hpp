//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The SIP user agent of the MC services: its configuration, the messages it hands to the application, the
// signalling protection hooks of its bodies, and the SipEngine that registers, sends requests, answers and keeps
// dialogs over the SIP core (TS 24.229) or directly to a peer server.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), TS 24.282 V19.7.0 (Rel-19),
// TS 33.180 V19.4.0 (Rel-19), TS 24.229, RFC 3261, RFC 4028.

#pragma once

#include "mcx/protocol.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace mcx {

//------------------------------------------------------------------------------
// Helper: the TLS transport of the SIP endpoint, its certificates and their verification.
struct SipTlsConfig {
  bool enabled = true;
  bool verify_server = true;
  std::string ca_file;
  std::string cert_file;
  std::string key_file;
  // TS 33.180 clause 6.1.1 with TS 33.310 clauses 6.1.1 and 6.1a: a PEM file of CRLs that check every certificate of
  // the peer's chain, read again at each handshake (mcx/crl.hpp); empty: only the CRLs of the distribution points the
  // certificates name.
  std::string crl_file;
};

//------------------------------------------------------------------------------
// RFC 3261 section 7.3.1: a header field, name and value.
struct SipHeader {
  std::string name;
  std::string value;
};

//------------------------------------------------------------------------------
// RFC 3261 section 12 with RFC 4538 section 2 and RFC 3891 section 6.1: the identifiers of a dialog, its Call-ID and
// the two tags as one side sees them (local: this side's tag). A Target-Dialog names the dialog from its sender's
// side; a Replaces names its To and From tags as its recipient sees them.
struct DialogIdentifiers {
  std::string call_id, local_tag, remote_tag;

  bool operator==(const DialogIdentifiers &) const = default;
};

//------------------------------------------------------------------------------
// TS 33.203 and TS 24.229 clause 5.1.1.2.2: IMS AKA as the security mechanism of a UE (3GPP access, TS 33.180 clause
// 6.2.1): the ISIM's private user identity and keys, and the P-CSCF the UE is preconfigured with (TS 24.229 clause
// 5.1.1.2.1: the unprotected REGISTER goes to its unprotected port). The SIP signalling then runs over TCP, or UDP,
// inside IPsec ESP security associations (TS 33.203 clause 7) instead of TLS and digest; listen_port is the protected
// server port port_us, which stays fixed (TS 33.203 clause 7.1 NOTE 10).
struct SipImsAkaConfig {
  bool enabled = false;
  std::string impi;                 // the private user identity, the username of the Authorization header field
  // The ISIM's public user identity (EF_IMPU, TS 31.103 clause 4.2.4): From and To of every REGISTER (TS 24.229
  // clause 5.1.1.2.1 "a) ... the public user identity to be registered"; clause 5.1.1.1A: with an ISIM, the
  // identities come from it). Empty: the client's identity. It may be a barred identity used only for registration
  // (TS 23.228 clause 5.2.1 item 7); the network returns the identities to use in P-Associated-URI.
  std::string impu;
  std::string k, opc, amf = "8000"; // hexadecimal: K and OPc (32 digits), AMF (4 digits) of the ISIM
  std::string sqn_file;             // where the ISIM keeps its sequence numbers (TS 33.102 annex C.2)
  std::string pcscf_address;        // numeric IPv4 or IPv6 address
  std::uint16_t pcscf_port = 5060;
  // The UE's own port of the unprotected REGISTER (its Via sent-by and Contact).
  std::uint16_t unprotected_port = 5060;
  // "milenage" (TS 35.206), or "test": the test algorithm of TS 34.108 clause 8.1.2 (no OPc), with a RES of
  // res_length bytes, for a test system's challenges.
  std::string algorithm = "milenage";
  unsigned res_length = 16;
  // TS 24.229 clause 4.2A and RFC 3261 clause 18: SIP over UDP (TS 33.203 clause 7.1, UDP case: requests and
  // responses from port_uc to port_ps, everything received on port_us), requests of 1300 bytes or more over TCP from
  // port_uc; false: SIP over TCP.
  bool udp = false;
};

//------------------------------------------------------------------------------
// TS 33.203 clause 7.1 rule 5: the SA_table of the UE's security associations in use, for the status of a client.
struct SipSecurityStatus {
  std::string mechanism; // "ipsec-3gpp"
  std::string alg, ealg;
  std::uint16_t port_uc = 0, port_us = 0, port_pc = 0, port_ps = 0;
  std::uint32_t spi_uc = 0, spi_us = 0, spi_pc = 0, spi_ps = 0;
  // TS 24.229 clause 5.1.1.2.1: the P-Associated-URI and Service-Route of the last 200 (OK) to a REGISTER.
  std::vector<std::string> associated_uris, service_routes;
  std::string algorithm; // the HTTP Digest AKA algorithm of the last authentication
};

//------------------------------------------------------------------------------
// Helper: the configuration of a SIP endpoint, its registration, session timer and MC service.
struct SipConfig {
  std::string listen_address;
  std::string advertise_address;
  std::uint16_t listen_port = 5061;
  std::string core_uri;
  std::string identity;
  std::string username;
  std::string password;
  SipTlsConfig tls;
  // IMS AKA instead of digest (with TLS disabled); username and password stay empty.
  SipImsAkaConfig aka;
  unsigned session_expires = 1800;
  // The MC service this endpoint declares in its Contact and, unless the
  // caller names another, in the P-Preferred-Service of an INVITE.
  const ServiceProfile *service = &mcptt_service;
  // A server asserts that service instead (P-Asserted-Service): TS 24.379 clause 6.3.3.1.2 step 3 and
  // TS 24.281 clause 6.3.3.1.2 step 3 for the controlling function's INVITE.
  bool asserts_service = false;
  // Further MC services of a UE sharing this registration (TS 24.281 clause 7.2.1AA):
  // their feature tags and ICSIs are added to the Contact.
  std::vector<const ServiceProfile *> other_services;
  // An incoming INVITE whose Session-Expires names no refresher is answered
  // with refresher=uas, so that this endpoint refreshes the session: the
  // MCPTT client's answer (TS 24.379 clause 6.2.3.1.1 step 5). Otherwise the UAC
  // refreshes (RFC 4028 section 9).
  bool uas_refresher = false;
  // The media feature tags of the REGISTER Contact, each with its leading ';'
  // (TS 24.379 clause 7.2.1AA, TS 24.282 clause 7.2.1AA). Empty: the MCPTT ones.
  std::string registration_features;
  // A UE's media feature tags of RFC 3840 for its supported streaming media types, each with its leading ';' (e.g.
  // ";audio;video"): TS 24.229 clause 5.1.1.2.1 c) "The UE shall include the media feature tags defined in RFC 3840
  // [62] and RFC 5688 [120] for all supported streaming media types" in the REGISTER Contact, clause 5.1.3.1 in the
  // initial INVITE and clause 5.1.4.1 in the responses to an INVITE other than 100 (Trying). Empty for servers.
  std::string media_feature_tags;
  // A UE's Accept header field value for its initial INVITE requests: TS 24.229 clause 5.1.3.1 "Upon generating an
  // initial INVITE request, the UE shall include the Accept header field with "application/sdp", the MIME type
  // associated with the 3GPP IM CN subsystem XML body (see subclause 7.6.1) and any other MIME type the UE is willing
  // and capable to accept". A request that names its own Accept keeps it. Empty for servers: no Accept.
  std::string invite_accept;
  // A UE's P-Access-Network-Info header field value (RFC 7315 section 5.4, TS 24.229 clause 7.2A.4), given by its
  // configuration for a test system (TS 24.229 clause 5.1.2A.1.1: "If available to the UE ... the UE shall insert" it;
  // the access technology specific annexes define when it is available, and none does for plain IP or a VPN). When
  // set, it goes in every request but CANCEL and ACK (ACK optional) and in every response but those to CANCEL,
  // REGISTER included (TS 24.229 clause 5.1.1.2.1 h) asks for it there only with a security association or TLS
  // session; the ETSI test suite for TS 37.579 expects it in the initial REGISTER too: its reading). Empty: never sent.
  std::string access_network_info;
  // RFC 5626 (SIP Outbound), for a client: its instance identifier (a URN, the MC client ID). When set, the REGISTER
  // Contact carries +sip.instance and reg-id=1 and every Contact URI ;ob, so that the SIP core reaches this endpoint
  // over the connection it registered on, never by connecting to its Contact (a client behind NAT, or on the
  // server's own computer). Empty (servers): plain Contacts.
  std::string outbound_instance;
  // A server's own header fields of its answers to an initial INVITE, other than 100 (Trying): its
  // P-Asserted-Identity and the option tags of its Supported header field (TS 24.379 clauses 6.3.2.1.5 and
  // 6.3.3.2.3, TS 24.281 clauses 6.3.2.1.4 and 6.3.3.2.3, TS 24.282 clause 6.3.7.1.23). Empty for a client.
  std::vector<SipHeader> invite_provisional_headers;
  std::vector<SipHeader> invite_success_headers;
  // A server's own header fields of its initial INVITE requests: its P-Asserted-Identity, unless the request names
  // one, and the "tdialog" and "norefersub" option tags of its Supported header field (TS 24.379 clauses 6.3.2.2.3,
  // 6.3.2.2.5.2 and 6.3.2.2.6.2; TS 24.281 clauses 6.3.2.2.3, 6.3.2.2.5.2 and 6.3.2.2.6.2). Empty for a client.
  std::vector<SipHeader> invite_request_headers;
  // A server's own header fields of its 200 (OK) to a re-INVITE: its P-Asserted-Identity and the "norefersub" and
  // "tdialog" option tags (TS 24.379 clauses 10.1.1.3.1.3, 10.1.1.4.7, 11.1.1.3.1.3; TS 24.281 clauses 9.2.1.3.1.3,
  // 9.2.1.4.7, 10.2.2.3.1.3). Empty for a client.
  std::vector<SipHeader> reinvite_success_headers;
  // RFC 3261 section 8.2.2.3: option tags of a Require header field that this endpoint's application handles beyond
  // the engine's own (an INVITE requiring any other is refused with 420), such as "replaces" for a client that takes
  // an INVITE with Replaces on its pre-established session (TS 24.379 clause 6.3.2.2.5.3 step 1 a, RFC 3891
  // section 6.1). They are not advertised in Supported header fields.
  std::vector<std::string> accepted_extensions;
};

//------------------------------------------------------------------------------
// RFC 3261 section 7.3.1: the value of the first header field with the name (case-insensitive), or empty.
[[nodiscard]] std::string_view get_header(const std::vector<SipHeader> &headers, std::string_view name) noexcept;

//------------------------------------------------------------------------------
// RFC 5373 section 2: the answer-mode-value of an Answer-Mode or Priv-Answer-Mode header field value, without its
// parameters ("Auto;require" is "Auto"); empty when the header field is absent. Values other than "Auto" and "Manual"
// are to be ignored ("implementations MUST ignore unknown values").
[[nodiscard]] inline std::string answer_mode_value(std::string_view field) {
  field = field.substr(0, field.find(';'));
  const auto first = field.find_first_not_of(" \t");
  if (first == std::string_view::npos) return {};
  return std::string(field.substr(first, field.find_last_not_of(" \t") - first + 1));
}

//------------------------------------------------------------------------------
// RFC 3261 section 7.1: a received request as the application sees it, with its bodies and SDP offer.
struct SipMessage {
  std::string method;
  std::string request_uri;
  std::string from_uri;
  std::string to_uri;
  std::string call_id;
  std::string dialog_id;
  std::string source_address;
  std::string content_type;
  std::string body;
  std::vector<SipHeader> headers;
  std::vector<BodyPart> parts;
  std::optional<MediaDescription> remote_media;
  // Handle for a deferred response (SipResponse::deferred, SipEngine::respond).
  std::string transaction_id;
  // Set when the incoming body filter refused the body (for example XML content
  // that cannot be decrypted); the parts are then left as received.
  std::string protection_error;
};

//------------------------------------------------------------------------------
// RFC 3261 section 7.2: the application's response to a request, or a received response.
struct SipResponse {
  int status_code = 500;
  std::string reason;
  std::string dialog_id;
  std::string content_type;
  std::string body;
  std::vector<SipHeader> headers;
  std::vector<BodyPart> parts;
  std::optional<MediaDescription> local_media;
  // An answer whose media is not MCPTT audio, such as the MSRP stream of the
  // MCData media plane: the SDP is supplied ready-made.
  std::optional<std::string> local_sdp;
  // Optional public session URI, without angle brackets or header parameters.
  std::string contact_uri;
  bool focus = false;
  // The media feature tags of the Contact, each with its leading ';', in place of the configured services' tags, such
  // as an MCData subservice's (TS 24.282 clause 6.3.7.1.23 step 6): with contact_uri, of that URI; without it, of this
  // endpoint's own Contact URI (TS 24.282 clause 9.2.3.2.4 steps 7-8).
  std::string contact_tags;
  // For an incoming INVITE from a peer server reached without the SIP core: the
  // Route header value used for every request in the new dialog.
  std::string peer_route;
  // A non-INVITE request (including an initial SUBSCRIBE) or re-INVITE answered
  // later with SipEngine::respond, for example after relaying it to another
  // server. A re-INVITE gets 100 at once.
  // On a provisional answer to an initial INVITE, local_media may be absent: the
  // SDP answer is then given with the final SipEngine::answer.
  bool deferred = false;
  // A provisional answer (other than 100) to an initial INVITE carries the parts as its body (without SDP); by
  // default a provisional answer has no body, and the parts wait for the final answer.
  bool provisional_parts = false;
  // As SipMessage::protection_error, for a received response.
  std::string protection_error;
  // Body parts of a 2xx INVITE answer that depend on the dialog, built once its
  // local (To) and remote (From) tags exist; appended to parts.
  std::function<std::vector<BodyPart>(std::string_view local_tag, std::string_view remote_tag)> dialog_parts;
};

//------------------------------------------------------------------------------
// TS 24.379 clause 6.6, TS 24.282 clause 6.5, TS 33.180 clause 9.3: application signalling protection:
// the bodies of every message are passed through filters on the way out, once the
// destination is resolved, and on the way in, before the application sees them.
struct SipTransmission {
  bool response = false;
  std::string address;     // the resolved destination, or the source of a received message
  std::string method;      // the request's, or the CSeq method of a response
  std::string request_uri; // of a request
  std::string from_uri, to_uri;
  std::vector<SipHeader> headers;
  std::string call_id; // the dialog the message belongs to (the engine's dialog ID)
};

//------------------------------------------------------------------------------
// Helper: a body filter of SipTransmission, returning the bodies to send or to deliver.
using SipBodyFilter = std::function<std::vector<BodyPart>(const SipTransmission &, std::vector<BodyPart>)>;

//------------------------------------------------------------------------------
// RFC 3261 section 12: the state of an INVITE dialog, early, confirmed or ended.
enum class SipCallState {
  early,
  confirmed,
  disconnected,
};

//------------------------------------------------------------------------------
// Helper: the handler of the final response to a request.
using SipResponseHandler = std::function<void(const SipResponse &)>;

//------------------------------------------------------------------------------
// Helper: the application's handlers of incoming requests, dialog state, SDP, responses, errors and ACKs.
struct SipCallbacks {
  std::function<SipResponse(const SipMessage &)> on_request;
  std::function<void(std::string_view, SipCallState, int)> on_call_state;
  std::function<void(std::string_view, const MediaDescription &)> on_media;
  std::function<void(const SipResponse &)> on_response;
  std::function<void(std::string_view)> on_error;
  std::function<void(std::string_view)> on_ack;
  // RFC 6665 section 4.2.2: a NOTIFY of this side (the notifier) failed in a way that removes the subscription (see
  // notify_failure_ends_subscription); its dialog is gone, and a later notify() on it throws. The application drops
  // what it holds for the subscription. Given the dialog and the status (408 for a transaction timeout). A NOTIFY
  // with Subscription-State "terminated" ends the dialog too, without this call.
  std::function<void(std::string_view, int)> on_subscription_ended;
};

//------------------------------------------------------------------------------
// RFC 6665 section 4.2.2: whether the final response to a NOTIFY removes the subscription: "If the NOTIFY request
// fails due to expiration of SIP Timer F (transaction timeout), the notifier SHOULD remove the subscription" (the
// stack's own 408, and a received 408, which RFC 5057 section 5.1 treats as a timeout), and "If the NOTIFY
// transaction fails due to the receipt of a 404, 405, 410, 416, 480-485, 489, 501, or 604 response to the NOTIFY
// request, the notifier MUST remove the corresponding subscription". 481 is the subscriber's answer to a NOTIFY of a
// subscription it does not know (RFC 6665 section 4.1.3), for example after it restarted. Other failures (RFC 5057
// section 5.1 "Transaction Only") and 2xx leave it.
[[nodiscard]] bool notify_failure_ends_subscription(int status) noexcept;

//------------------------------------------------------------------------------
// RFC 3261, RFC 4028, TS 24.229: the SIP user agent of an MC client or server, client and server transactions,
// dialogs and session timers.
class SipEngine {
public:
  explicit SipEngine(SipConfig config, SipCallbacks callbacks = {});
  ~SipEngine() noexcept;

  SipEngine(const SipEngine &) = delete;
  SipEngine &operator=(const SipEngine &) = delete;
  SipEngine(SipEngine &&) = delete;
  SipEngine &operator=(SipEngine &&) = delete;

  void start();
  void stop() noexcept;
  [[nodiscard]] bool running() const noexcept;
  void poll(std::chrono::milliseconds timeout);
  // One wait as poll(timeout) that also ends as soon as one of the application's sockets (media, floor control) is
  // readable, so that its packets are handled at once rather than after the SIP wait (prototype/resiprocate/PLAN.md
  // phase 4). The sockets are given anew with each call; none is read.
  void poll(std::chrono::milliseconds timeout, std::span<const int> wake_sockets);
  // Retained non-INVITE dialogs, for operational resource diagnostics.
  [[nodiscard]] std::size_t subscription_count() const noexcept;

  // An incoming filter may throw; the message then carries protection_error.
  void set_body_filters(SipBodyFilter outgoing, SipBodyFilter incoming);
  void register_account(unsigned expires, SipResponseHandler handler = {});
  // A re-REGISTER with a body. Later refreshes carry none. The Contact already has the
  // service's media feature tag and g.3gpp.icsi-ref.
  void register_account(unsigned expires, std::string_view content_type, std::string_view body,
                        SipResponseHandler handler);
  // RFC 3261 section 10.2.2: removes this engine's registration (its Contact with Expires 0) and stops refreshing it;
  // register_account registers again.
  void unregister_account(SipResponseHandler handler = {});
  // TS 24.229 clause 5.1.1.7: the network ended this registration (a reg event NOTIFY); the security associations
  // towards the P-CSCF go and the registration is no longer refreshed; the next register_account is an initial
  // registration (a new Call-ID; for IMS AKA unprotected, clause 5.1.1.2).
  void registration_ended();
  // Requests, INVITEs and SUBSCRIBEs go through the SIP core unless their
  // headers include an explicit Route, which then selects the next hop; for an
  // INVITE or SUBSCRIBE it is also the dialog's fixed route set.
  // A "To" header field among the headers is the To URI (RFC 3261 section 8.1.1.2), otherwise the Request-URI is.
  void request(std::string_view method, std::string_view request_uri, std::string_view content_type = {},
               std::string_view body = {}, const std::vector<SipHeader> &headers = {}, SipResponseHandler handler = {});
  // RFC 3515 section 2.4.1 with RFC 4488: a REFER outside a dialog, its parts as one body or, when there are several
  // or one has a Content-ID (the target of a cid URL, RFC 2392), as multipart/mixed (TS 24.379 clauses 6.2.4.2 and
  // 10.1.2.2.2.1, TS 37.579-1 table 5.5.2.12-1). The headers give its Refer-To, Refer-Sub and Target-Dialog
  // (include/mcx/refer.hpp); no implicit subscription is kept here: the handler gets the final response.
  void refer(std::string_view request_uri, const std::vector<BodyPart> &parts, const std::vector<SipHeader> &headers,
             SipResponseHandler handler = {});
  void publish(std::string_view request_uri, std::string_view content_type, std::string_view body,
               const std::vector<SipHeader> &headers = {}, SipResponseHandler handler = {});
  void request_in_dialog(std::string_view dialog_id, std::string_view method, std::string_view type,
                         std::string_view body, const std::vector<SipHeader> &headers = {},
                         SipResponseHandler handler = {});

  [[nodiscard]] std::string subscribe(std::string_view request_uri, std::string_view event, unsigned expires,
                                      const std::vector<SipHeader> &headers = {}, SipResponseHandler handler = {},
                                      std::string_view content_type = {}, std::string_view body = {});
  void notify(std::string_view dialog_id, std::string_view event, std::string_view subscription_state,
              std::string_view content_type, std::string_view body, const std::vector<SipHeader> &headers = {},
              SipResponseHandler handler = {});

  [[nodiscard]] std::string invite(std::string_view request_uri, const MediaDescription &local_media,
                                   const std::vector<BodyPart> &application_parts, SipResponseHandler handler = {},
                                   const std::vector<SipHeader> &headers = {});
  // An INVITE whose offer is supplied as SDP text (the MCData media plane).
  [[nodiscard]] std::string invite_sdp(std::string_view request_uri, std::string_view sdp,
                                       const std::vector<BodyPart> &application_parts, SipResponseHandler handler = {},
                                       const std::vector<SipHeader> &headers = {});
  // Complete an incoming INVITE initially answered with a provisional response.
  // A stale answer after cancellation is harmless.
  void answer(std::string_view dialog_id, const SipResponse &response);
  void reinvite(std::string_view dialog_id, const MediaDescription &media, const std::vector<BodyPart> &parts,
                SipResponseHandler handler = {}, const std::vector<SipHeader> &headers = {});
  // RFC 3311 section 5.1: an UPDATE with an SDP offer in a confirmed dialog (TS 24.379 clauses 8.3.1.1 and 8.3.2.2);
  // the handler gets its final response. A received UPDATE with an offer reaches on_request (method "UPDATE", with
  // remote_media) like a re-INVITE; a 2xx response's local_media is the SDP answer, anything else gives 488 (Not
  // Acceptable Here) (TS 24.379 clause 8.3.1.2). The negotiated media then reach on_media.
  void update(std::string_view dialog_id, const MediaDescription &media, SipResponseHandler handler = {},
              const std::vector<SipHeader> &headers = {});
  // A re-INVITE whose offer is supplied as SDP text (the MCData media plane).
  void reinvite_sdp(std::string_view dialog_id, std::string_view sdp, const std::vector<BodyPart> &parts,
                    SipResponseHandler handler = {}, const std::vector<SipHeader> &headers = {});
  // RFC 3261 sections 14.1 and 13.2.1: a re-INVITE without an offer (the body only the parts, if any): the peer
  // offers in its 2xx, and the ACK carries answer_sdp as the answer (RFC 3264 section 4); a 2xx without an offer is
  // acknowledged without a body. TS 24.282 clause 9.2.5.1.2: the re-INVITEs in an MCData pre-established session.
  void reinvite_without_offer(std::string_view dialog_id, std::string_view answer_sdp,
                              const std::vector<BodyPart> &parts, SipResponseHandler handler = {},
                              const std::vector<SipHeader> &headers = {});
  // Send the final response to a request whose handler returned deferred.
  // A response after the dialog has ended is dropped.
  void respond(std::string_view transaction_id, const SipResponse &response);
  // This endpoint's own contact URI, without angle brackets or feature tags, as
  // the transport in use describes it. A Contact override must build on it, since
  // it becomes the remote target of the dialog for in-dialog requests.
  [[nodiscard]] std::string contact_target() const;
  // RFC 3261 section 12: the Call-ID and tags of an INVITE dialog of this engine, for a Target-Dialog (RFC 4538) or
  // Replaces (RFC 3891) header field naming it, or to match a received one; none before the dialog has both tags.
  [[nodiscard]] std::optional<DialogIdentifiers> dialog_identifiers(std::string_view dialog_id) const;
  // TS 33.203 clause 7.1: the security associations of an IMS AKA registration, or none (digest, not registered).
  [[nodiscard]] std::optional<SipSecurityStatus> security_status() const;

  // End an established call or cancel a pending call. Repeated ends are harmless.
  // A single application part becomes the BYE body; a CANCEL carries none.
  void bye(std::string_view dialog_id, SipResponseHandler handler = {}, const std::vector<SipHeader> &headers = {},
           const std::vector<BodyPart> &parts = {});

private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

} // namespace mcx
