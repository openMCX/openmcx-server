//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MCData server of OpenMCS: the controlling and participating MCData functions (TS 24.282) for
// short data service, file distribution, IP connectivity, message store and emergency alerts, their
// media plane (TS 24.582) and their security (TS 33.180).
//
// MCData server (TS 23.282 clause 6.4.3.1.2): combined participating and controlling
// MCData functions with the SDS distribution function (TS 24.282), or one of them apart from the other
// (mcdata.role, split.cpp: TS 23.282 clause 6.4.3.1.2 with the participating and controlling procedures of TS 24.282).
// Milestone 1 scope: service authorisation (TS 24.282 clause 7.3.3), affiliation (clause 8.3),
// standalone SDS over the signalling control plane (clause 9.2.2) and SDS
// disposition notifications (clause 12.2).
//
// The class is declared here; its member functions are defined in the files of this directory,
// one per topic.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.582 V19.0.0 (Rel-19), TS 23.282 V19.10.0 (Rel-19),
// TS 23.280 V19.10.1 (Rel-19), TS 24.481 V19.3.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19),
// TS 24.379 V19.7.0 (Rel-19), RFC 4975.
#pragma once

#include "mcx/http.hpp"
#include "mcx/ipconn.hpp"
#include "mcx/key_client.hpp"
#include "mcx/location.hpp"
#include "mcx/mcdata.hpp"
#include "mcx/msrp.hpp"
#include "mcx/private_call.hpp"
#include "mcx/refer.hpp"
#include "mcx/runtime.hpp"
#include "mcx/warning.hpp"
#include "mcx/xml_security.hpp"

// Shared with the MCPTT and MCVideo servers: Expires and percent-encoding parsing, and the service parts.
#include "../server/request_values.hpp"
#include "adhoc_security.hpp"
#include "lab_hooks.hpp"
#include "mcx/group_dynamic_data.hpp"
#include "media_rules.hpp"
#include "parts/affiliation_subscriptions.hpp"
#include "parts/alias_registry.hpp"
#include "parts/common_services.hpp"
#include "parts/counters.hpp"
#include "parts/location_service.hpp"
#include "parts/message_parts.hpp"
#include "parts/peer_protection.hpp"
#include "parts/peer_registration.hpp"
#include "parts/peers.hpp"
#include "parts/program.hpp"
#include "parts/served_users.hpp"
#include "parts/service_config_client.hpp"
#include "parts/settings_subscriptions.hpp"
#include "parts/task_queue.hpp"
#include "server_features.hpp"

#include <algorithm>
#include <csignal>
#include <ctime>
#include <deque>
#include <iostream>
#include <optional>
#include <set>
#include <sstream>

namespace mcx {
//------------------------------------------------------------------------------
// TS 33.180 annex E.6.10: "The 'Expiry time' element shall define the time in UTC at which the associated key shall
// no longer be used". A client's CSK that is past its Expiry time (or revoked, annex E.6.9) and would be needed to
// protect or open a message: the message is not sent to that client, or is refused; never sent or taken in the clear.
struct CskExpired : std::runtime_error {
  using std::runtime_error::runtime_error;
};

class DataServer {
  // The binding of MCData ID, MCData client ID and public user identity (TS 24.282 clause 7.3.3 step 5a), with the
  // affiliated MCData groups (TS 24.282 clause 8.3), the affiliation status subscription (clause 8.3.2.4) and the CSK
  // of signalling protection (TS 24.282 clause 7.2.2 step 3, TS 33.180 clause 9.5): the shared served user
  // (parts/served_users.hpp).
  using User = ServedUser;

  //------------------------------------------------------------------------------
  // A relayed SDS message awaiting disposition notifications (TS 24.282 clause 9.2.2.4.2 step 4).
  // How long a dispatched SDS waits for its disposition notifications, mcdata.disposition_wait_ms (a local choice;
  // TS 24.282 sets none). A notification arriving later cannot be correlated (clause 12.2.3 step 5, warning 216).
  std::uint64_t disposition_wait_ms() const { return cfg_.at("mcdata").value("disposition_wait_ms", 86400000u); }

  struct Dispatched {
    std::string originator, group;
    std::set<std::string> recipients;
    std::uint64_t deadline = 0;
    mcdata::DispositionRequest disposition = mcdata::DispositionRequest::None;
    // Aggregation of group disposition notifications (TS 24.282 clause 12.2.3 step 15c, TDC1).
    std::vector<BodyPart> collected;
    std::set<std::string> finished; // recipients whose last expected notification arrived
    std::uint64_t tdc1 = 0;         // TDC1 running when nonzero
    bool aggregate_sent = false;
  };

  Json cfg_, status_;
  HttpClient http_;
  // TS 33.180 annex B.11.2: the access tokens of the users, checked against IdMS's keys.
  AccessTokens tokens_;
  // ---- Signalling and XML protection (protection.cpp): TS 33.180 clause 9.5, TS 24.282 clause 6.6.3 ----
  // MCData signalling protection: with a client that uploaded a CSK, every
  // application/vnd.3gpp.mcdata-signalling body is an MCData Protected Payload message
  // under that CSK, hop by hop. This function opens what
  // arrives and seals what it sends for each client. The DATA PAYLOAD is left alone:
  // it is protected end to end, if at all.
  std::unique_ptr<KeyClient> keys_;
  unsigned signalling_opened_ = 0, signalling_sealed_ = 0, signalling_refused_ = 0;

  // TS 24.282 clause 4.4 (as TS 24.379 clause 4.4.1): a Warning header field value from this server, with its host
  // name (the SIP advertised host) as warn-agent.
  [[nodiscard]] std::string warning_value(std::string_view text) const {
    return mcx::warning_value(cfg_.at("sip").at("advertise").get<std::string>(), text);
  }

  bool protect_signalling() const { return keys_ && cfg_.at("mcdata").value("protect_signalling", false); }

  keying::KeyParameterWireProfile payload_profile() const;

  const keying::KeyMessage *signalling_key(const std::string &sip) const;

  // TS 24.282 clause 6.5.2 with TS 33.180 clause 9.3: the sensitive XML content of TS 24.282 clause 4.6 is
  // encrypted with the client's CSK as the XPK, keyed to the client's MCData ID.
  unsigned xml_encrypted_ = 0, xml_decrypted_ = 0, xml_refused_ = 0;

  // TS 24.282 clauses 6.5.2.3.2 and 6.5.3.3.2: the signalling protection of the MCData service configuration document
  // ("set to "true" or no [...] element is present"); nothing until it has been read (service_config_client_).
  std::optional<ServiceProtection> signalling_protection_;

  // The requirements alone (TS 24.282 clause 6.5.2.3.2): without the client's CSK a message they apply to is not sent
  // (sign_outgoing), never in the clear. False until the service configuration document has been read.
  bool protects_xml() const { return signalling_protection_ && signalling_protection_->confidentiality; }

  static xmlsec::Key xml_key_of(const keying::KeyMessage &csk, const std::string &id);

  std::optional<xmlsec::Key> xml_key(const std::string &sip) const;

  static const xmlsec::Profile &xml_profile();

  static bool xml_part(std::string_view type);

  std::vector<BodyPart> encrypt_xml(const std::optional<xmlsec::Key> &key, std::vector<BodyPart> parts);

  // from: the client the parts come from, whose replaced CSK still opens content that names it (receiving_csk).
  std::vector<BodyPart> decrypt_xml(const std::optional<xmlsec::Key> &key, std::vector<BodyPart> parts,
                                    const User *from = nullptr);

  // TS 24.282 clause 6.5.3 with TS 33.180 clause 9.3.5: integrity protection of the XML MIME bodies with clients, each
  // body signed under the client's CSK in an application/vnd.3gpp.mcptt-signed+xml body (TS 24.379 annex F.6).
  static constexpr const char *signed_mime = "application/vnd.3gpp.mcptt-signed+xml";
  unsigned xml_signed_ = 0, xml_verified_ = 0;

  // TS 24.282 clause 6.5.3.3.2: integrity protection from the service configuration document, as protects_xml().
  bool integrity_protection() const { return signalling_protection_ && signalling_protection_->integrity; }

  std::vector<BodyPart> sign_outgoing(const SipTransmission &transmission, std::vector<BodyPart> parts);
  bool gms_subscription(const SipTransmission &transmission) const;

  std::vector<BodyPart> verify_incoming(const SipTransmission &transmission, std::vector<BodyPart> parts);

  // TS 24.282 clause 4.6 and TS 33.180 clauses 5.5 and 9.3.3: the protection under the SPK towards the other MCData
  // servers of this MC system (peers_, below) as <protection-between-mcdata-servers> enables it (protection.cpp).
  PeerProtectionCounts peer_protection_counts_;
  unsigned peer_refused_ = 0;

  PeerProtectionRules peer_protection_rules() const;

  // TS 24.282 clauses 6.5.2.3.2 and 6.5.3.3.2: <allow-signalling-protection>, "true" when absent; nothing until the
  // service configuration document has been read.
  std::optional<bool> between_servers_protection() const {
    return signalling_protection_ ? std::optional(signalling_protection_->between_servers) : std::nullopt;
  }

  std::optional<SipResponse> verify_signatures(std::vector<BodyPart> &parts, const std::optional<xmlsec::Key> &key,
                                               const std::string &user);

  std::vector<std::pair<std::string, std::string>> seal_msrp(const std::string &owner,
                                                             std::vector<std::pair<std::string, std::string>> bodies);

  std::vector<BodyPart> seal_for_id(const std::string &id, std::vector<BodyPart> parts);

  std::vector<BodyPart> seal_for(const std::string &sip, std::vector<BodyPart> parts);

  std::vector<BodyPart> open_from(const User &user, std::vector<BodyPart> parts);

  static void require_key_in_use(const keying::KeyMessage &csk);

  void require_xpk_in_use(const xmlsec::Key &key) const;

  void require_csk_in_use(const std::string &sip, const std::vector<BodyPart> &parts) const;

  void csk_expired_not_sent(const std::string &user, const char *what, const std::exception &error);

  Control control_;
  SipEngine sip_;
  std::string core_address_, service_uri_;
  // TS 24.282 clause 6.3.7.1.23 step 5: the URI the MCData session identities are built on: the service URI (a sip:
  // URI over TLS too, as IMS uses no SIPS, TS 24.229).
  std::string session_service_;

  //------------------------------------------------------------------------------
  // TS 24.282 clause 6.3.7.1.23 steps 5 and 6: an MCData session identity at this controlling function (a fresh one
  // without an id), the Contact media feature tags of an MCData subservice ("sds", "fd" or "ipconn"), a focus
  // Contact for a request, and the Contact of a response.
  std::string session_identity(const std::string &id) const;
  static std::string subservice_tags(const char *subservice);

  std::string focus_contact(const std::string &identity, const char *subservice) const {
    return "<" + identity + ">" + subservice_tags(subservice) + ";isfocus";
  }

  static void session_contact(SipResponse &response, const std::string &identity, const char *subservice);
  std::map<std::string, User> users_;            // by public user identity
  std::map<std::string, Dispatched> dispatched_; // by Message ID text

  //------------------------------------------------------------------------------
  // Ad hoc groups created for ad hoc group SDS (TS 24.282 clause 9.2.2.4.2 step 6A), by the
  // server-generated ad hoc group identity: the initiator and the participants. security_group: the preconfigured
  // group whose security related information (its GMK) protects the group's payloads end to end (clauses 24.1,
  // 24.4.2.2 step 14 and 24.4.7.2 step 6 ii), TS 33.180 clause 8.4); empty for a group in the clear.
  struct AdhocGroup {
    std::set<std::string> members;
    std::uint64_t deadline = 0;
    std::string security_group;
  };

  std::map<std::string, AdhocGroup> adhoc_groups_;
  // TS 24.282 clause 24.3.4.2.1 (adhoc_session.cpp): the ad hoc group of each ad hoc group communication set up within
  // a pre-established session, by its session key, for a rejoin naming its MCData session identity.
  std::map<std::string, std::string> adhoc_session_groups_;
  // Functional alias activations (TS 24.282 clause 22.2.2.3.2), as both the server serving the
  // user and the server owning the alias: alias -> MCData IDs in activation order.
  AliasRegistry functional_aliases_;
  // TS 24.282 clause 22.2.2.2.4: the functional alias status subscriptions (dialog -> MCData ID), and the aliases
  // each user was last offered for take-over (TS 24.282 clause 3.1).
  std::map<std::string, std::string> alias_subscriptions_;
  std::map<std::string, std::set<std::string>> alias_takeover_possible_;
  // Separate participating and controlling functions. At the server serving the users (TS 24.282 clause 22.2.2.2.2):
  // each served MCData ID's functional alias information entries (alias -> entry), and the subscriptions to a served
  // user's status for one alias at the server owning it (clause 22.2.2.2.7), by dialog.
  std::map<std::string, std::map<std::string, ServedAliasEntry>> served_aliases_;

  struct AliasUpstream {
    std::string user, alias;
  };

  std::map<std::string, AliasUpstream> alias_upstream_;

  // At the server owning the aliases (TS 24.282 clause 22.2.2.3.4): the serving servers' subscriptions to one user's
  // status for one alias, by dialog; `ended`: its final NOTIFY is due.
  struct PeerAliasSubscription {
    std::string alias, user;
    bool ended = false;
  };

  std::map<std::string, PeerAliasSubscription> peer_alias_subscriptions_;

  //------------------------------------------------------------------------------
  // Outstanding MCData emergency alerts (TS 24.282 clause 16.2.3.1 step 4b iii A): group -> originator ->
  // the alert as notified (mcdata-info fields and the copied location body).
  struct EmergencyAlert {
    std::string organization, functional_alias, location;
  };

  std::map<std::string, std::map<std::string, EmergencyAlert>> emergency_alerts_;

  //------------------------------------------------------------------------------
  // SDS messages delivered to each recipient, kept by the participating function
  // serving the recipient so that an UNDELIVERED notification can store the message
  // for re-delivery (TS 24.282 clause 12.2.2.1 steps 5 and 6). Key: recipient MCData ID and Message ID.
  struct Held {
    mcdata::Info info;
    std::vector<BodyPart> binary;
    std::uint64_t retain_until = 0, redeliver_at = 0; // redeliver_at: TDP1 running when nonzero
    unsigned attempts = 0;
  };

  std::map<std::pair<std::string, std::string>, Held> held_;
  std::deque<std::pair<std::string, std::string>> held_order_;

  //------------------------------------------------------------------------------
  // File distribution over HTTP (TS 24.282 clause 10.2.4): one entry per FD request, by Message ID.
  // TDC2 (file availability timer, TS 24.282 clause 12.4.1.1) runs per entry; the recipients that
  // have not reported a completed download are notified when it expires.
  struct FileTransfer {
    std::string originator, group, file_url, conversation;
    std::set<std::string> recipients, downloaded, rejected;
    std::uint64_t expires = 0;
    std::optional<std::uint8_t> application_id;
    // Aggregation of the group's FD notifications (TS 24.282 clause 12.2.3 step 15c, TDC1).
    std::vector<BodyPart> collected;
    std::set<std::string> finished; // recipients that reported a final disposition
    std::uint64_t tdc1 = 0;
    bool aggregate_sent = false;
    // Release with prior indication (TS 24.282 clause 13.2.4.5): TDC3 runs after the intent is sent.
    std::uint64_t tdc3 = 0;
    bool intent_sent = false, extended = false;
    // TS 24.282 clause 13.2.6.3: the authorised user that announced the release, if it was not the server.
    std::string release_initiator;
    // A transfer over the media plane (TS 24.282 clause 10.2.5): there is no stored file, so no file
    // availability timer; the entry only correlates the disposition notifications.
    bool media_plane = false;
    // The FD SIGNALLING PAYLOAD as delivered to the recipients (TS 24.282 clause 11.3.3.2: the Deferred FD signalling
    // payload of a recipient's deferred list).
    std::string signalling;
  };

  std::map<std::string, FileTransfer> transfers_;

  //------------------------------------------------------------------------------
  // MCData media plane (TS 24.282 clause 9.2.3 with TS 24.582). The server is the MSRP endpoint on
  // both legs and always listens, so each client connects to it. One session per
  // SIP dialog; the originating session keeps the leg toward the recipient.
  struct MediaSession {
    // Shared with a pre-established session whose MSRP media the leg uses (PreSession, TS 24.582 clause 12).
    std::shared_ptr<msrp::Endpoint> endpoint;
    std::string dialog, originator, target, group, message_id;
    std::string owner; // the MCData ID of the client on this leg
    // The originating leg: the <request-type> of its INVITE and, for a file, the file-selector of its SDP offer and
    // its FD SIGNALLING PAYLOAD, for the copies kept in the message store (TS 24.282 clause 21.3.1).
    std::string request_type, file_selector, file_signalling;
    std::string sdp;                     // this leg's own media, repeated in a re-INVITE or its answer
    bool originating = false;            // the leg from the sender
    std::vector<std::string> recipients; // the affiliated members of a group request
    std::uint64_t max_bytes = 0;         // a standalone SDS's size limit, checked on arrival (media_accept)
    // The originator's <user-requested-priority>.
    std::optional<unsigned> requested_priority;
    // An SDS session (TS 24.282 clause 9.2.4) stays open: every leg of one session shares this key,
    // and each MSRP SEND is relayed to the other legs (TS 24.582 clause 6.3.2.3).
    std::string key;
    bool session = false;
    // File distribution over the media plane (TS 24.282 clause 10.2.5): the legs of one transfer
    // share a key like a session's, but they end when the file has been relayed.
    bool file = false;
    std::uint64_t declared_bytes = 0; // the size selector of the SDP offer
    bool emergency = false;           // the in-progress emergency condition of the communication
    bool imminent = false;            // the in-progress imminent peril condition of a group session
    // An ad hoc group communication (TS 24.282 clause 24): the group is a server-generated
    // ad hoc group, and the recipients reached through a functional alias are
    // told the alias they were called by (TS 24.282 clause 24.4.2.2 step 15b iv).
    bool adhoc = false;
    std::map<std::string, std::string> aliases;
    // TS 24.282 clause 13: the originating leg of a session or transfer measures the
    // communication against the transmission time and data limits.
    std::uint64_t started = 0, relayed_bytes = 0;
    std::vector<std::pair<std::string, std::string>> pending; // bodies to send once bound
    std::string pending_file;                                 // a file to send once bound
    // A file sent on this leg that its recipient has not answered yet: closing
    // the connection before the answer can lose the file in flight.
    bool file_unanswered = false;
    // The originating leg of a one-to-one FD whose INVITE waits for the invited client's final response (TS 24.282
    // clause 10.2.5.4.4): the invited leg ending does not release the communication (release_waits_for_answer).
    bool awaiting_answer = false;
    std::uint64_t deadline = 0;
  };

  //------------------------------------------------------------------------------
  // IP connectivity (TS 24.282 clause 20 with TS 24.582 clause 13). The participating and
  // controlling functions are collocated and in the path of the tunnel (TS 24.582 clauses 13.2 and 13.3):
  // one UDP socket faces each client, and the GRE-in-UDP datagrams are relayed
  // between them unchanged.
  struct IpconSession {
    std::string originator, target, called_alias;
    std::string origin_dialog, target_dialog;
    std::string identity; // the MCData session identity (TS 24.282 clause 6.3.7.1.23 step 5)
    std::unique_ptr<UdpSocket> origin_socket, target_socket;
    ipconn::TunnelMedia origin_peer, target_peer; // each client's end of the tunnel
    std::string origin_sdp, target_sdp;           // this server's end on each leg
    bool established = false;
    std::uint64_t established_at = 0; // for the transmission time limit (TS 24.282 clause 13.2.3.2)
    std::uint64_t deadline = 0;       // the setup timeout, then the idle timeout
    std::uint64_t to_target = 0, to_origin = 0, bytes = 0, dropped = 0;
  };

  std::map<std::string, std::shared_ptr<IpconSession>> ipcons_; // by the dialog of either leg

  //------------------------------------------------------------------------------
  // TS 24.282 clause 10.2.5.2.1: the file attributes of the SDP offer and the FD SIGNALLING PAYLOAD,
  // repeated to each recipient of the transfer.
  struct FileOffer {
    std::string selector, date, description, signalling;
  };

  std::map<std::string, std::shared_ptr<MediaSession>> media_;

  //------------------------------------------------------------------------------
  // Pre-established sessions (TS 24.282 clause 18.3, pre_established.cpp): the participating function's end of a
  // client's session (its dialog, the URI identifying it, the MSRP media of TS 24.582 clause 12, listening for the
  // whole session) and the SDS communication over it (clause 9.2.5): its leg in media_ has the session's dialog and
  // shares the session's MSRP endpoint, which each communication connects to anew.
  struct PreSession {
    std::string dialog, owner, sip; // the session's dialog, the MCData ID and public user identity of its user
    std::string uri;                // TS 24.282 clause 18.3.2.2 step 8: the URI identifying the session
    std::shared_ptr<msrp::Endpoint> endpoint;
    MsrpMedia local; // this function's media of the session (clause 18.3.1.2: "passive", "sendrecv")
    std::string sdp; // its SDP: the answer, and the offer of this function's re-INVITEs
    bool confirmed = false;
    // The communication over the session: "" (none), "originating" (the client's REFER, clauses 9.2.5.2.2.1 and
    // 9.2.5.3.2.1), "terminating" (offered by this function, clauses 9.2.5.2.2.2 and 9.2.5.3.2.2).
    std::string communication;
    std::string identity; // its MCData session identity, the Contact of the re-INVITEs naming it
    // RFC 3261 section 14.1: one offer at a time; the re-INVITEs that follow wait.
    bool offer_pending = false;
    std::deque<std::function<void()>> waiting;
    // The Call-ID of the client's REGISTER the session was established under (registration_call_ids_; empty when no
    // third-party REGISTER was received): another registration of the user is not the session's (pre_sessions_end).
    std::string registration;
    // Lab only (lab_hooks.hpp msrp-active-pre): the session was answered "a=setup:active": this function connects to
    // the client's MSRP URI of the session (client, its offer) for each communication over it (pre_session_attach).
    bool active = false;
    MsrpMedia client;
    // Separate participating and controlling functions (pre_session_split.cpp, TS 24.282 clause 9.2.5.2.2.1 steps 11
    // to 14): the dialog of the INVITE that carries the communication to the controlling function; this function's
    // MSRP end towards it (TS 24.582 clause 12: the client's MSRP media stay with the session); the controlling
    // function's messages waiting for the client's connection; whether every SEND passed on has been answered, and
    // a leave of the client waiting for that (until relay_leave_deadline); a 2xx with warning 149 waiting for its SIP
    // INFO (clause 9.2.5.2.2.1, 2xx step 3), with the MCData-Info and header fields of the 2xx.
    std::string relay_dialog;
    std::shared_ptr<msrp::Endpoint> relay_endpoint;
    std::deque<std::pair<std::string, std::string>> relay_to_client;
    bool relay_drained = true, relay_leaving = false, relay_info_pending = false;
    std::uint64_t relay_leave_deadline = 0;
    mcdata::Info relay_info;
    std::vector<SipHeader> relay_headers;
    std::optional<mcdata::Info> relay_correction; // a SIP INFO that came before its 2xx was handled
  };

  std::map<std::string, std::shared_ptr<PreSession>> pre_sessions_; // by dialog
  std::map<std::string, std::string> pre_relays_;                    // the session's dialog by relay_dialog

  // ---- Pre-established sessions with separate participating and controlling functions (pre_session_split.cpp) ----
  void pre_session_relay(const std::shared_ptr<PreSession> &pre, SipMessage invite, const std::string &request_type);
  void pre_relay_answered(const std::string &dialog, const SipResponse &response);
  void pre_relay_established(const std::shared_ptr<PreSession> &pre);
  void pre_relay_corrected(const std::shared_ptr<PreSession> &pre, const mcdata::Info &info);
  std::optional<SipResponse> pre_relay_in_dialog(const SipMessage &request);
  std::optional<SipResponse> pre_relay_client_reinvite(const SipMessage &request,
                                                       const std::shared_ptr<PreSession> &pre);
  void pre_relay_ended(const std::string &relay_dialog);
  void pre_relay_release(PreSession &pre);
  void pre_relay_tick();
  // TS 24.282 clause 9.2.5.1.2: the re-INVITE states sent without an SDP offer.
  static bool pre_state_without_offer(const std::string &state);

  std::string pre_resource_sharing() const;
  bool pre_session_refused(const SipMessage &request, const User &user, SipResponse &response);
  SipResponse pre_session_invite(const SipMessage &request, const User &user, const BodyPart &sdp);
  std::optional<SipResponse> pre_session_in_dialog(const SipMessage &request);
  SipResponse pre_session_refer(const SipMessage &request);
  std::shared_ptr<PreSession> pre_session_of_refer(const SipMessage &request) const;
  void pre_session_originate(const std::string &dialog, ReferEntry entry, std::vector<BodyPart> location);
  std::optional<SipResponse> pre_session_priority_refused(const User &user, const mcdata::Info &info,
                                                          const std::string &target);
  // A re-INVITE of the controlling function on a leg, in its own dialog or within the pre-established session the
  // leg uses (TS 24.282 clause 6.3.7.1.17).
  void reinvite_leg(const std::string &dialog, const std::string &sdp, std::vector<BodyPart> parts,
                    std::vector<SipHeader> headers);
  void pre_session_leave(const std::string &dialog);
  // TS 24.282 clauses 24.3.2.2.1 and 24.3.4.2.1 (adhoc_session.cpp): the REFER that starts (or rejoins) an ad hoc group
  // data communication within the session; clause 24.3.3.2.1: its release or leave by a REFER "BYE".
  SipResponse pre_session_adhoc(const SipMessage &request, const User &user, const std::shared_ptr<PreSession> &pre,
                                const PreEstablishedReferRequest &refer, mcdata::Info info, SipResponse ok);
  void pre_session_adhoc_leave(const std::string &dialog, const std::string &reason);
  void pre_session_reinvite(const std::shared_ptr<PreSession> &pre, const std::string &state, mcdata::Info info,
                            const std::string &contact, std::vector<SipHeader> headers = {}, std::string sdp = {},
                            SipResponseHandler handler = {});
  void pre_session_reinvite_parts(const std::shared_ptr<PreSession> &pre, std::vector<BodyPart> parts,
                                  const std::string &contact, std::vector<SipHeader> headers, std::string sdp,
                                  SipResponseHandler handler, std::string state = {});
  void pre_session_reinvite_done(const std::string &dialog);
  std::shared_ptr<PreSession> pre_session_free(const std::string &user_id) const;
  MsrpMedia pre_session_media(const PreSession &pre) const;
  void pre_session_idle(PreSession &pre);
  // TS 24.582 clause 12: a communication's leg takes the session's MSRP media: the session's listener, or (active) a
  // new connection to the client.
  void pre_session_attach(PreSession &pre, const std::shared_ptr<MediaSession> &leg);
  void end_media_leg(const std::string &dialog, const std::vector<SipHeader> &headers = {});
  void pre_session_state(const std::string &dialog, SipCallState state);
  // RFC 6665 section 4.2.2: a NOTIFY of this server failed (481, a timeout, ...: notify_failure_ends_subscription);
  // the subscription held under the dialog goes.
  void subscription_ended(const std::string &dialog, int status);
  void pre_session_end(const std::string &dialog, const std::string &reason);
  void pre_sessions_end(const std::string &owner, const std::string &reason,
                        const std::optional<std::string> &keep_registration = std::nullopt);
  void pre_session_tick();
  void pre_session_command(const std::string &command);
  Json pre_session_status() const;

  // The I_MESSAGE of a one-to-one media plane offer, by (originator, recipient),
  // until this function offers the communication to the recipient.
  std::map<std::pair<std::string, std::string>, std::string> media_key_mgmt_;

  //------------------------------------------------------------------------------
  // TS 24.282 clause 6.3.7.1: the in-progress emergency and imminent peril states of a group, which
  // the clients mirror as their MDEG and MDIG states (TS 24.282 clause 6.2.8.1).
  struct GroupPriority {
    bool emergency = false, imminent = false;
    std::string originator;
  };

  std::map<std::string, GroupPriority> group_priority_;
  TaskQueue pending_;
  std::uint64_t last_save_ = 0;
  Counters counters_{"sds_one_to_one",
                     "sds_group",
                     "sds_delivered",
                     "notifications",
                     "rejected",
                     "undelivered",
                     "sds_redelivered",
                     "redelivery_abandoned",
                     "aggregates",
                     "fd_requests",
                     "fd_delivered",
                     "fd_downloads",
                     "fd_expired",
                     "fd_terminated",
                     "fd_stopped",
                     "fd_extended",
                     "media_sds",
                     "media_adhoc",
                     "ipconn_sessions",
                     "ipconn_packets",
                     "releases_policy",
                     "releases_server",
                     "releases_authorised",
                     "release_intents",
                     "extensions_accepted",
                     "extensions_rejected",
                     "ipconn_bytes",
                     "ipconn_dropped",
                     "media_delivered",
                     "media_emergency",
                     "media_emergency_cancelled",
                     "media_files",
                     "media_file_bytes",
                     "media_files_delivered",
                     "media_state_notifications",
                     "media_alerts",
                     "media_group_emergency",
                     "media_group_emergency_cancelled",
                     "media_imminent_peril",
                     "media_imminent_peril_cancelled",
                     "media_priority_corrections"};

  Json redelivery() const { return cfg_.at("mcdata").value("redelivery", Json::object()); }

  Json file_distribution() const { return cfg_.at("mcdata").value("fd", Json::object()); }

  // TS 24.282 clauses 6.3.7.1.4 and 10.2.4.4.2 with TS 24.484 clause 10.4: the values of the MCData service
  // configuration document (service_config_values), as the server subscribes to it and retrieves it (TS 24.484
  // clauses 6.3.13.2.3 and 6.3.3.2.3, parts/service_config_client.hpp); the last known values stay while the CMS
  // cannot be reached.
  Json service_config_ = Json::object();
  ServiceConfigClient service_config_client_{
      sip_, http_, cfg_, mcdata_service,
      ServiceConfigClient::Callbacks{[this](std::function<void()> task) { pending_.push_back(std::move(task)); },
                                     [](const std::string &kind, const Json &detail) { event(kind, detail); },
                                     [this](Json values, const ServiceProtection &protection) {
                                       service_config_ = std::move(values);
                                       signalling_protection_ = protection;
                                     }}};

  void count(const char *name) { counters_.add(name); }

  // ---- Group documents (group_documents.cpp): TS 24.282 clause 6.3.3 ----
  Json internal(const std::string &role, const std::string &path) {
    return common_document(http_, cfg_.at("common"), role, path);
  }

  std::optional<Json> group_document(const std::string &group);
  std::optional<Json> fetch_group_document(const std::string &group);

  // ---- Group document subscription as an MCS server (group_documents.cpp): TS 24.481 clause 6.3.13.2.2 ----
  //------------------------------------------------------------------------------
  // One subscription per group read, each a SUBSCRIBE to the PSI of the GMS's
  // subscription proxy function; a refresh is a new subscription (TS 24.481 clause 6.3.13.2.2).
  struct GroupSubscription {
    std::string dialog;
    bool active = false;
    std::uint64_t refresh = 0;
  };

  std::map<std::string, GroupSubscription> group_subscriptions_;
  std::map<std::string, Json> group_cache_;
  std::map<std::string, unsigned> group_docs_{
      {"reads", 0}, {"hits", 0}, {"notifies", 0}, {"changes", 0}, {"subscriptions", 0}};

  void subscribe_group_document(const std::string &group);

  std::optional<SipResponse> group_documents_notified(const SipMessage &notify);

  // ---- Functional aliases (functional_alias.cpp): TS 24.282 clause 22.2.2 ----
  Json profile(const std::string &mcdata_id);

  std::optional<Json> alias_definition(const std::string &alias);

  // Whether the user has activated the alias: at the server owning it, its activation; at a participating server,
  // the served user's entry the owning server confirmed (TS 24.282 clause 22.2.2.2.7 step 1).
  [[nodiscard]] bool alias_active(const std::string &alias, const std::string &id) const;

  // TS 24.282 clause 22.2.2.2.8: the MCData IDs that have activated an alias, other than the sender; at a
  // participating server, those of its own users (the server owning the alias resolves the communications to it).
  [[nodiscard]] std::vector<std::string> alias_users(const std::string &alias, const std::string &sender) const;

  // TS 24.282 clause 22.2.2.3.6: the functional aliases of a user who logs off or whose authorisation expires are
  // deactivated.
  void deactivate_aliases(const std::string &id);

  SipResponse functional_alias_publish(const SipMessage &received, User &user, const BodyPart &pidf);

  SipResponse alias_status_subscribe(const SipMessage &request, User &subscriber);

  void notify_alias_status(const std::string &id, const std::string &publish_id);

  void notify_alias_dialog(const std::string &dialog, const std::string &publish_id, bool ended);

  //------------------------------------------------------------------------------
  // TS 24.282 clause 22.4.2.3.2 step 6: each user's bindings of its functional aliases with MCData groups, by group
  // (the alias bound to it).
  std::map<std::string, std::map<std::string, std::string>> alias_bindings_;

  SipResponse alias_binding(const SipMessage &request, const User &user, const mcdata::Info &info);

  // Separate participating and controlling functions (TS 24.282 clauses 22.2.2.2.6, 22.2.2.2.7 and 22.2.2.3.3 to
  // 22.2.2.3.5): the server serving the user passes each status change on to the server owning the alias (the
  // controlling function, mcdata.controller) and follows its outcome; the owning server decides and notifies.
  [[nodiscard]] bool aliases_owned_elsewhere() const { return participating_only(); }

  SipResponse served_alias_publish(const FunctionalAliasRequest &request, const User &user, bool deactivate);
  void send_alias_onward(const std::string &id, const std::string &alias, bool activation);
  void onward_alias_answered(const std::string &id, const std::string &alias, bool activation, const std::string &pid,
                             int code);
  bool alias_takeover_offered(const std::string &id, const std::string &alias);
  void subscribe_alias_owner(const std::string &id, const std::string &alias);
  void unsubscribe_alias_owner(const std::string &id, const std::string &alias);
  SipResponse owner_alias_notify(const SipMessage &request);
  void deactivate_served_aliases(const std::string &id);
  SipResponse owned_alias_publish(const SipMessage &request, const std::string &peer);
  SipResponse owned_alias_subscribe(const SipMessage &request, const std::string &peer);
  void notify_peer_alias(const std::string &dialog, const std::string &publish_id = {});
  void notify_alias_owners(const std::set<std::string> &users, const std::set<std::string> &aliases,
                           const std::string &publisher, const std::string &publish_id);

  // ---- Users (data_server.hpp) ----
  // The service authorised user with the MCData ID (while its authorisation lasts), or nullptr.
  User *by_id(const std::string &id) { return served_by_id(users_, id, true); }

  static std::string service_of(const SipMessage &request);

  static std::vector<SipHeader> copied(const SipMessage &request, std::initializer_list<const char *> names);

  // ---- Delivery (delivery.cpp): TS 24.282 clauses 9.2.2.4.1.1 and 12.2.2.1 ----

  static unsigned limit(const Json &object, const char *key) { return object.is_object() ? object.value(key, 0u) : 0u; }

  static std::size_t payload_size(const mcdata::DataPayload &payload);

  static const BodyPart *part(const SipMessage &request, const char *type);

  static bool accepts(const SipMessage &request, std::string_view icsi);

  SipResponse reject(int status, const std::string &warning, const std::string &user, const char *what);

  void deliver(const User &target, mcdata::Info info, const std::vector<BodyPart> &binary, const std::string &what,
               const std::string &reason = {}, SipResponseHandler answered = {});

  void hold(const std::string &recipient, const mcdata::Info &info, const std::vector<BodyPart> &binary);

  void undelivered(const std::string &recipient, const std::string &message);

  void redeliver(const std::pair<std::string, std::string> &key, Held &held);

  // ---- Service authorisation and affiliation (authorisation.cpp): TS 24.282 clauses 7.3 and 8.3.2 ----
  SipResponse authorise(const SipMessage &request, bool from_register = false);
  SipResponse third_party_register(const SipMessage &request);
  // TS 24.229 clause 5.4.1.7: per public user identity, the Call-ID of the client's REGISTER behind its registration
  // (the message/sip body of the last third-party REGISTER); a deregistration ends the binding only if it names it.
  std::map<std::string, std::string> registration_call_ids_;

  // TS 24.282 clause 7.3.4: a SIP PUBLISH for the MCData service settings only.
  SipResponse settings_publish(const SipMessage &request, const std::string &asserted);

  // ---- Subscription to and notification of the service settings (settings_subscription.cpp): TS 24.282 clause
  // 7.3.6 ----
  SettingsSubscriptions settings_subscriptions_;
  std::uint64_t settings_next_check_ = 0;
  // TS 24.282 clause 7.3.6.1: a SUBSCRIBE for poc-settings, initial or in the dialog of a subscription.
  SipResponse settings_subscribe(const SipMessage &request, const User &user);
  // TS 24.282 clause 7.3.6.2: the body of a subscription, and its NOTIFY (with `state` "terminated;..." its end).
  [[nodiscard]] std::string settings_body(const SettingsSubscriptions::Subscription &subscription) const;
  void notify_settings(const std::string &dialog, const std::string &body, const std::string &state);
  // TS 24.282 clause 7.3.6.2: a NOTIFY to each subscription whose settings changed (clause 7.3.4).
  void settings_changed();
  // RFC 6665 section 4.2.2: the subscriptions to a user's settings end (its service authorisation ended).
  void end_settings_subscriptions(const std::string &user, const char *reason);
  // RFC 6665 section 4.2.2: expired subscriptions end; changes are notified.
  void settings_subscription_tick(std::uint64_t now);

  // authorise: a SIP PUBLISH with Expires 0 logs the user off.
  SipResponse log_off(const SipMessage &request, const std::string &asserted);

  // TS 24.282 clause 7.3.5 steps 3 and 4, clause 7.3.3 step 8: the end of a user's service settings and the removal
  // of its binding.
  void remove_binding(std::map<std::string, User>::iterator found, const char *reason);

  // authorise: the CSK upload and the decryption of the MCData info body, or the refusal.
  std::optional<SipResponse> authorise_csk(const SipMessage &request, const std::string &asserted,
                                           std::string &info_body, std::optional<keying::KeyMessage> &csk,
                                           std::string &uploader);

  SipResponse affiliate(const SipMessage &request, User &user);

  void notify_affiliation(const User &user, const std::string &publication = {}, bool terminated = false);

  void schedule_notify(const User &served, const std::string &publication = {});

  SipResponse affiliation_subscribe(const SipMessage &request, User &subscriber);

  // ---- The affiliation of other users (affiliation_others.cpp): TS 24.282 clauses 8.3.2.3 to 8.3.2.5, 8.3.2.8 to
  // 8.3.2.10 ----
  // TS 24.282 clauses 8.3.2.4 and 8.3.2.5 with RFC 6665 section 4.2: the subscriptions of authorised users to the
  // affiliation status of another user served here, by dialog (the user's own client keeps its own subscription,
  // ServedUser::subscription); each lasts at most affiliation_subscription_max_s.
  AffiliationSubscriptions other_affiliation_subscriptions_;
  std::uint64_t affiliation_next_check_ = 0;
  // Those of them another MCData server made for a user it serves (clause 8.3.2.4 at the terminating participating
  // function, the originating MCData ID in <mcdata-calling-user-id>): their NOTIFY requests go to that server,
  // protected as any body to it, not to a client under its CSK.
  std::set<std::string> peer_affiliation_dialogs_;

  // TS 24.282 clause 8.3.2.10: a subscription to the affiliation status of a user served elsewhere, forwarded: the
  // dialog it came in (from the subscriber's client, `client` its public user identity, or from another server) and
  // the dialog with the server it went to, by either; the NOTIFY requests received before the SUBSCRIBE is answered.
  struct SubscriptionRelay {
    struct Held {
      std::string state, transaction;
      std::vector<BodyPart> parts;
    };

    std::string downstream_dialog, upstream_dialog, peer, originator, target, client;
    bool accepted = false;
    std::vector<Held> pending;
  };

  std::map<std::string, std::shared_ptr<SubscriptionRelay>> subscription_relays_;

  // TS 24.484 tables 10.3.2.7-5 and 10.3.2.7-6: the user's MCData rights ({} without a profile).
  Json mcdata_rights(const std::string &id);
  // TS 24.282 clauses 8.3.2.9 and 8.3.2.10 (their NOTE 4): where a request about the target's affiliation goes.
  AffiliationRoute affiliation_route_of(const std::string &target, const std::string &from_peer);
  // TS 24.282 clause 8.3.2.4 for another MCData ID than the subscriber's (`from_peer`: forwarded by that server), and
  // clause 8.3.2.10.
  SipResponse other_affiliation_subscribe(const SipMessage &request, const std::string &subscriber,
                                          const std::string &served, const std::string &from_peer);
  SipResponse peer_affiliation_subscribe(const SipMessage &request, const std::string &peer);
  // RFC 6665 section 4.2.1.2: a SUBSCRIBE in the dialog of such a subscription; false for any other dialog.
  bool other_affiliation_resubscribe(const SipMessage &request, SipResponse &response);
  // Clause 8.3.2.10: the SUBSCRIBE forwarded, and the requests in the two dialogs of a forwarded subscription.
  SipResponse relay_affiliation_subscribe(const SipMessage &request, const std::string &originator,
                                          const std::string &target, const std::string &peer, std::uint64_t expires,
                                          const std::string &client);
  SipResponse relayed_affiliation_notify(const SipMessage &request, const std::shared_ptr<SubscriptionRelay> &relay);
  SipResponse relayed_affiliation_resubscribe(const SipMessage &request,
                                              const std::shared_ptr<SubscriptionRelay> &relay);
  void forward_affiliation_notify(const std::shared_ptr<SubscriptionRelay> &relay,
                                  const SubscriptionRelay::Held &held);
  void end_subscription_relay(const std::shared_ptr<SubscriptionRelay> &relay, bool unsubscribe);
  // TS 24.282 clause 8.3.2.5: one NOTIFY of the served user's affiliation status, protected for `recipient` (the
  // public user identity of the subscriber's client; empty for a subscription another server holds).
  void send_affiliation_notify(const std::string &dialog, const User &served, const std::string &recipient,
                               const std::string &publication, const std::string &state);
  // The same on the dialog of a subscription to another user's status, to the subscriber's client or server.
  void notify_other_affiliation(const std::string &dialog, const User &served, const std::string &subscriber,
                                const std::string &publication, const std::string &state);
  // RFC 6665 section 4.2.2: the subscriptions a user holds to others' status end with its binding.
  void end_other_affiliation_subscriptions(const User &user);
  // RFC 6665 section 4.2.2: the subscriptions whose duration is over end.
  void affiliation_subscription_tick(std::uint64_t now);
  // TS 24.282 clause 8.3.2.3 steps 1 to 4: the served user a PUBLISH of the originating MCData ID changes (`own`:
  // the sender itself, for its own; or an authorised originator's target), or the refusal.
  std::optional<SipResponse> affiliation_target(const mcdata::Info &info, const std::string &originator, User *own,
                                                User *&served);
  // Clause 8.3.2.3 steps 4 to 19 for the served user, and clause 8.3.2.9: the PUBLISH forwarded, or received from
  // another server.
  SipResponse change_affiliations(const SipMessage &request, const mcdata::Info &info, const std::string &originator,
                                  User *own);
  SipResponse forward_affiliation_publish(const SipMessage &request, const std::string &originator, mcdata::Info info,
                                          const std::string &peer);
  SipResponse peer_affiliation_publish(const SipMessage &request, const std::string &peer);
  [[nodiscard]] static bool per_group_affiliation(const SipMessage &request, const std::string &user);
  // TS 24.282 clause 8.3.2.8 (annex D.3): an affiliation status change request in negotiated mode, of a served user
  // or (`from_peer`) forwarded by another server.
  [[nodiscard]] static bool is_affiliation_command(const SipMessage &request);
  SipResponse negotiated_affiliation(const SipMessage &request, const std::string &from_peer = {});

  void implicit_affiliations(User &user);

  bool affiliated(const std::string &id, const std::string &group);

  const User *affiliated_member(const Json &member, const std::string &group, const std::string &except);

  // Whether the user profile of the MCData ID grants a right (TS 24.484; the CMS's user record, see
  // server_features.hpp); false when there is no profile.
  bool profile_grants(const std::string &id, bool (*right)(const Json &));

  // ---- Group dynamic data (group_dynamic_data.cpp): TS 24.282 clauses 8.3.3.9 and 8.3.3.10 ----
  GroupDynamicDataSubscriptions gdd_subscriptions_;
  std::uint64_t gdd_next_check_ = 0;
  bool is_gdd_subscribe(const SipMessage &request);
  SipResponse gdd_subscribe(const SipMessage &request, const User &user);
  SipResponse gdd_resubscribe(const SipMessage &request);
  GroupDynamicDataDocument gdd_document(const std::string &group);
  std::string gdd_body(const GroupDynamicDataSubscriptions::Subscription &subscription);
  void notify_gdd(const std::string &dialog, const std::string &subscriber, const std::string &body,
                  const std::string &state);
  void gdd_tick(std::uint64_t now);

  // ---- The list of deferred data group communications (deferred_list.cpp): TS 24.282 clause 11.3.3 ----
  std::map<std::string, std::vector<features::Deferral>> deferred_; // by the MCData ID that deferred
  void record_deferral(const std::string &user, const std::string &message_id, const FileTransfer &transfer,
                       mcdata::FdNotificationType type);
  SipResponse deferred_list(const User &user);

  // ---- Ad hoc group emergency alert (adhoc_alert.cpp): TS 24.282 clauses 16.2A.3.1 to 16.2A.3.5 ----
  struct AdhocAlert {
    std::string originator, criteria, organization, text, location;
    std::set<std::string> initiators; // the users with an outstanding alert on the group (16.2A.3.1 3) b) iii))
    std::set<std::string> members;    // the users meeting the criteria (16.2A.3.3 3))
  };

  std::map<std::string, AdhocAlert> adhoc_alerts_; // by ad hoc group identity
  SipResponse adhoc_alert(const SipMessage &request, const User &user, mcdata::Info info);
  SipResponse adhoc_alert_cancel(const User &user, const mcdata::Info &info);
  SipResponse adhoc_alert_modify(const User &user, const mcdata::Info &info, const Json &policy,
                                 const std::string &location);
  void adhoc_alert_notify(const std::string &group, const std::string &initiator,
                          const std::pair<std::vector<std::string>, std::vector<std::string>> &changes);
  std::string new_adhoc_group() const;

  // ---- Regroup using a preconfigured group (regroup.cpp): TS 24.282 clauses 23.2 and 23.3 ----
  struct RegroupState {
    std::string preconfigured, creator;
    std::vector<std::string> groups;           // the constituent groups of a group regroup
    std::set<std::string> members, affiliated; // its members; those told of it (affiliated with it)
  };

  std::map<std::string, RegroupState> regroups_; // by temporary group identity
  SipResponse regroup_message(const SipMessage &request, const User &user, const BodyPart &body);
  SipResponse regroup_remove(const SipMessage &request, const User &user, const std::string &tgi);
  void regroup_notify(const SipMessage &request, const std::set<std::string> &ids, const std::string &action,
                      const std::string &document);
  std::optional<Json> regroup_document(const std::string &tgi, const RegroupState &state);

  // ---- Conference event package (conference_event.cpp): TS 24.282 clauses 25.3 and 25.4 ----
  struct ConferenceSubscription {
    std::string key, group, user;
    std::uint32_t version = 0;
    std::vector<std::string> last; // the participants of the last NOTIFY
  };

  std::map<std::string, ConferenceSubscription> conference_subscriptions_; // by dialog
  std::vector<std::string> conference_participants(const std::string &key) const;
  SipResponse conference_subscribe(const SipMessage &request, const User &user);
  void notify_conference(const std::string &dialog, const std::string &state);
  void conference_tick();

  // ---- Regroup using a preconfigured group (regroup.cpp): TS 24.282 clause 23 ----
  // The temporary group identity a constituent group is regrouped into (the <additionalData> "groupRegroupAlias" of
  // its group dynamic data, clause 8.4.1), by constituent group ID.
  std::map<std::string, std::string> regrouped_by_;

  // ---- Standalone SDS over the signalling control plane (sds.cpp): TS 24.282 clause 9.2.2 ----
  SipResponse sds(const SipMessage &sip_request, const User &sender, mcdata::Info info, const BodyPart &signalling,
                  const BodyPart &data);

  // sds: the signalling control plane size limit, or the refusal.
  std::optional<SipResponse> sds_cplane_limit(const Json &service, const User &sender, const std::string &request,
                                              std::size_t size);

  // sds: the target of a one-to-one SDS and its authorisation, a functional alias redirection, or the refusal.
  std::optional<SipResponse> sds_one_to_one(const SipMessage &sip_request, const User &sender, const mcdata::Info &info,
                                            const std::string &request, const Json &policy, std::size_t size,
                                            std::vector<const User *> &targets);

  // sds: the group checks and affiliated recipients of a group SDS, or the refusal.
  std::optional<SipResponse> sds_group(const User &sender, mcdata::Info &info, const std::string &request,
                                       std::size_t size, std::vector<const User *> &targets);

  // protected_payload: whether the DATA PAYLOAD the request carries is a Protected Payload message (none carried: a
  // request over the media plane, an ad hoc group determination).
  std::optional<SipResponse> adhoc_recipients(const SipMessage &sip_request, const User &sender, mcdata::Info &info,
                                              const Json &policy, std::vector<const User *> &targets,
                                              std::map<std::string, std::string> &called,
                                              std::optional<bool> protected_payload = std::nullopt);

  // adhoc_recipients: the end-to-end security of the ad hoc group (its preconfigured group, in security_group; empty:
  // in the clear) and the participants that hold its GMK, or the refusal. group: the existing ad hoc group, or empty.
  std::optional<SipResponse> adhoc_security(const User &sender, const mcdata::Info &info, const std::string &group,
                                            std::optional<bool> protected_payload,
                                            std::vector<std::string> &participants, std::string &security_group);

  // TS 24.282 clause 24.4.7.2: a "SIP MESSAGE request for ad hoc group determination".
  SipResponse adhoc_determination(const SipMessage &sip_request, const User &sender, mcdata::Info info);

  // adhoc_recipients: the members an ad hoc group participant criteria list designates, or the refusal.
  std::optional<SipResponse> adhoc_criteria_members(const User &sender, const mcdata::Info &info,
                                                    std::vector<std::string> &requested);

  // adhoc_recipients: the participants delivered to and those excluded by their profile.
  void adhoc_participation_filter(const std::vector<std::string> &participants, std::vector<const User *> &targets,
                                  std::vector<std::string> &excluded);

  SipResponse notification(const SipMessage &request, const User &notifier, mcdata::Info info,
                           const BodyPart &signalling);

  Json aggregation() const { return cfg_.at("mcdata").value("aggregation", Json::object()); }

  void send_aggregate(const std::string &message, Dispatched &sent);

  // ---- File distribution over HTTP (file_distribution.cpp): TS 24.282 clause 10.2.4 ----
  bool file_available(const std::string &url);

  void delete_file(const std::string &url);

  std::uint64_t file_availability(const mcdata::FdSignalling &fd);

  SipResponse media_storage_discovery(const User &user, const mcdata::Info &info);

  SipResponse fd(const SipMessage &received, const User &sender, mcdata::Info info, const BodyPart &signalling);

  // fd: the recipient of a one-to-one FD request and its authorisation, a functional alias redirection, or the
  // refusal.
  std::optional<SipResponse> fd_one_to_one(const SipMessage &received, const User &sender, const mcdata::Info &info,
                                           const Json &policy, std::uint64_t size, std::vector<const User *> &targets,
                                           std::string &called_alias);

  // fd: the group checks and affiliated recipients of a group FD request, or the refusal.
  std::optional<SipResponse> fd_group(const User &sender, mcdata::Info &info, std::uint64_t size,
                                      std::vector<const User *> &targets);

  SipResponse fd_notification(const SipMessage &request, const User &sender, mcdata::Info info,
                              const BodyPart &signalling);

  void send_file_aggregate(const std::string &message, FileTransfer &transfer);

  void file_expired(const std::string &message_id, FileTransfer &transfer,
                    mcdata::FdNetworkNotificationType reason = mcdata::FdNetworkNotificationType::Expired);

  SipResponse fd_termination(const User &sender, const BodyPart &signalling, const std::string &reason = {});

  // fd_termination: an authorised user's answer to the originator's request for extension.
  SipResponse fd_extension_response(const User &sender, const mcdata::FdHttpTermination &request,
                                    const std::string &message_id, FileTransfer &transfer);

  // fd_termination: the originator's request for extension, granted or forwarded to the authorised user.
  SipResponse fd_extension_request(const User &sender, const mcdata::FdHttpTermination &request,
                                   const std::string &message_id, FileTransfer &transfer);

  void send_termination(const std::string &id, const mcdata::FdHttpTermination &message,
                        const std::string &reason = {});

  bool stop_transmission(const std::string &message_id, const std::string &reason);

  void release_intent(const std::string &message_id, FileTransfer &transfer,
                      const std::string &reason = "file availability is about to expire");

  // ---- Emergency alerts (emergency_alert.cpp): TS 24.282 clause 16.2 ----
  void alert_message(const User &target, mcdata::Info info, const std::string &location);

  void late_in_progress_state(const User &user, const std::string &group);

  void late_alerts(const User &user, const std::string &group);

  SipResponse emergency_alert(const SipMessage &request, User &user, mcdata::Info info);

  // emergency_alert: the cancellation of an emergency alert: state, notices to the members and the receipt.
  void emergency_alert_cancelled(const User &user, const mcdata::Info &info, const std::string &group,
                                 const Json &settings);

  void schedule_receipt(const User &user, mcdata::Info receipt);

  // ---- Incoming SIP MESSAGE requests (message.cpp) ----
  SipResponse message(const SipMessage &sip_request);
  SipResponse message_from(const SipMessage &sip_request, User &user);

  // message: an FD request, notification or termination over HTTP.
  SipResponse message_fd(const SipMessage &sip_request, const User &user, const mcdata::Info &info,
                         const BodyPart &signalling, mcdata::MessageType type);

  // ---- Media plane sessions (media_session.cpp): TS 24.282 clauses 9.2.3 and 10.2.5, TS 24.582 ----
  std::shared_ptr<MediaSession> media_session(const std::string &dialog);

  msrp::Endpoint::Callbacks media_callbacks(const std::shared_ptr<MediaSession> &session);

  std::string media_address() const;

  // client: the client's offer this is the answer to; an msrps offer is answered over TLS, this server's certificate
  // fingerprint in the answer and the client's checked by the listener (RFC 4975 section 14.4).
  MsrpMedia media_offer(const std::shared_ptr<MediaSession> &session, const MsrpMedia *client = nullptr);
  // RFC 4975 section 14 with TS 24.582 clauses 6.1.1.2.1 and 12: this server's TLS for an msrps client (the
  // configuration's CA, certificate and key), the client checked by its SDP fingerprint or else the host of its MSRP
  // URI; empty when this server has no certificate (tls.cert_file, tls.key_file).
  std::optional<msrp::TlsConfig> msrp_tls(const MsrpMedia &client) const;
  void media_connect_if_passive(const std::shared_ptr<MediaSession> &leg, const SipResponse &answer);

  SipResponse media_reinvite(const SipMessage &request, const std::shared_ptr<MediaSession> &leg);
  // TS 24.282 clause 24.4.5.1.1 with the collocated participating function's clause 24.3.5.1.1 (adhoc_session.cpp):
  // a participants or criteria modification of an ad hoc group session.
  SipResponse media_adhoc_modify(const SipMessage &request, const std::shared_ptr<MediaSession> &leg,
                                 const mcdata::Info &info);

  SipResponse media_group_reinvite(const SipMessage &request, const std::shared_ptr<MediaSession> &leg,
                                   const mcdata::Info &info);

  SipResponse media_invite(const SipMessage &request);
  SipResponse media_invite_from(const SipMessage &request, User &user);

  // The state of an initial media-plane INVITE (media_invite) as its steps determine it.
  struct MediaInvite {
    bool adhoc = false, adhoc_session = false, session = false, file_request = false, group_request = false;
    const char *what = "media-sds";
    std::string target, group;
    std::vector<std::string> recipients;
    std::uint64_t group_limit = 0;
    // TS 24.282 clause 24.4.2.2 step 14: the preconfigured group of an end-to-end protected ad hoc group communication.
    std::string security_group;
    std::map<std::string, std::string> called_aliases;
    FileOffer file_offer;
    mcdata::FdSignalling file_signalling;
    std::uint64_t file_bytes = 0;
    bool corrected = false, alert = false, alert_refused = false;
    std::string alert_location;
    // TS 24.282 clauses 9.2.3.4.3 step c and 9.2.4.4.3 step d: the <user-requested-priority> of the request.
    std::optional<unsigned> requested_priority;
  };

  // media_invite: the kind of communication requested, or its refusal.
  std::optional<SipResponse> media_invite_kind(const User &user, const mcdata::Info &info, const BodyPart &sdp,
                                               MediaInvite &invite);

  // media_invite: the participants of an ad hoc group communication, or the refusal.
  std::optional<SipResponse> media_invite_adhoc_targets(const SipMessage &request, const User &user, mcdata::Info &info,
                                                        const Json &policy, MediaInvite &invite);

  // media_invite: the group checks and the affiliated recipients of a group communication, or the refusal.
  std::optional<SipResponse> media_invite_group_targets(const User &user, const mcdata::Info &info,
                                                        MediaInvite &invite);

  // media_invite: the recipient of a one-to-one communication and its authorisation, or the refusal.
  std::optional<SipResponse> media_invite_private_target(const User &user, const mcdata::Info &info, const Json &policy,
                                                         const BodyPart *resources, MediaInvite &invite);

  // media_invite: the client's SDP offer and its PCK, or a 488 refusal.
  std::optional<SipResponse> media_invite_sdp_offer(const User &user, const BodyPart &sdp, const MediaInvite &invite,
                                                    MsrpMedia &offer);

  // media_invite: the FD signalling payload and file size checks of an FD request, or the refusal.
  std::optional<SipResponse> media_invite_file(const SipMessage &request, const User &user, const Json &policy,
                                               const MsrpMedia &offer, MediaInvite &invite);

  // media_invite: an emergency or imminent peril request, its authorisation and group state, or the refusal.
  std::optional<SipResponse> media_invite_priority(const SipMessage &request, User &user, const mcdata::Info &info,
                                                   const Json &policy, MediaInvite &invite);

  // media_invite: the originating leg and this server's SDP answer, kept in media_.
  std::shared_ptr<MediaSession> media_invite_leg(const SipMessage &request, const User &user, const MediaInvite &invite,
                                                 const std::string &level, const MsrpMedia &offer, MsrpMedia &answer);

  // media_invite: the queued invitation of every recipient of a session or file transfer.
  void media_invite_recipients(const User &user, const MediaInvite &invite, const MediaSession &leg,
                               const std::string &level);
  void media_invite_file_recipient(const User &user, const MediaInvite &invite, const MediaSession &leg,
                                   const std::string &level, const std::string &origin,
                                   const SipResponse &final_answer);
  void media_file_answered(const std::string &origin, const SipResponse &prepared, const SipResponse &response);

  // media_invite: the 200 (OK) response, a SIP INFO correction and the in-progress state notifications.
  void media_invite_answer(const SipMessage &request, const User &user, const mcdata::Info &info,
                           const MediaInvite &invite, const MediaSession &leg, const std::string &level,
                           SipResponse &response);

  // media_invite: the file transfer record that disposition notifications are correlated with.
  void media_invite_transfer(const User &user, const MediaInvite &invite);

  // ---- IP connectivity (ipconn.cpp): TS 24.282 clause 20, TS 24.582 clause 13 ----
  SipResponse ipcon_invite(const SipMessage &request, const User &user, const mcdata::Info &info, const BodyPart &sdp,
                           const BodyPart *resources);

  // ipcon_invite: the IP connectivity feature tag and ICSI are in Accept-Contact.
  static bool ipcon_accept_contact(const SipMessage &request);

  // ipcon_invite and media_invite_private_target: a 300 (Multiple Choices) redirection for a functional alias target,
  // or its refusal (counted under what).
  std::optional<SipResponse> alias_redirect(const User &user, const mcdata::Info &info, const std::string &target,
                                            const char *what);

  Json ipconn_config() const { return cfg_.at("mcdata").value("ipconn", Json::object()); }

  std::string tunnel_address() const;

  void ipcon_invite_target(const std::shared_ptr<IpconSession> &tunnel, const mcdata::Info &info,
                           const std::string &sip, const std::string &originator_sip);

  void ipcon_target_answered(const std::shared_ptr<IpconSession> &tunnel, const SipResponse &response);
  //------------------------------------------------------------------------------
  // TS 24.582 clauses 13.2 and 13.3: the relay. A datagram is accepted only from the
  // address and source port the client named in its SDP, is checked to be
  // GRE-in-UDP carrying IP, and goes to the other client unchanged.
  void ipcon_tick() try {
    const auto now = monotonic_ms();
    std::set<std::shared_ptr<IpconSession>> seen;
    std::vector<std::shared_ptr<IpconSession>> expired;
    for (auto &[dialog, tunnel] : ipcons_) {
      if (!seen.insert(tunnel).second) continue;
      if (tunnel->established) {
        ipcon_relay(*tunnel, *tunnel->origin_socket, tunnel->origin_peer, *tunnel->target_socket, tunnel->target_peer,
                    tunnel->to_target);
        ipcon_relay(*tunnel, *tunnel->target_socket, tunnel->target_peer, *tunnel->origin_socket, tunnel->origin_peer,
                    tunnel->to_origin);
      }
      if (tunnel->deadline <= now) expired.push_back(tunnel);
    }
    for (const auto &tunnel : expired) {
      event("mcdata_ipconn_released", {{"user_id", tunnel->originator},
                                       {"target", tunnel->target},
                                       {"reason", tunnel->established ? "idle" : "setup timeout"}});
      ipcons_.erase(tunnel->origin_dialog);
      ipcons_.erase(tunnel->target_dialog);
      if (!tunnel->established) {
        SipResponse timeout;
        timeout.status_code = 408;
        sip_.answer(tunnel->origin_dialog, timeout);
      } else {
        sip_.bye(tunnel->origin_dialog);
      }
      if (!tunnel->target_dialog.empty()) sip_.bye(tunnel->target_dialog);
    }
  } catch (const std::exception &error) {
    event("mcdata_ipconn_failed", {{"reason", error.what()}});
  }

  void ipcon_relay(IpconSession &tunnel, UdpSocket &from, const ipconn::TunnelMedia &sender, UdpSocket &to,
                   const ipconn::TunnelMedia &receiver, std::uint64_t &relayed);

  void ipcon_released(const std::string &dialog);

  // ---- Media plane delivery and priority conditions (media_delivery.cpp): TS 24.582 clauses 6.3 and 7.3 ----
  void media_file_received(const std::shared_ptr<MediaSession> &session, const msrp::Message &message);

  void media_received(const std::shared_ptr<MediaSession> &session, const msrp::Message &message);

  // The MSRP status of a SEND before it is answered: the size limits of a standalone SDS (TS 24.582 clause 6.3.1.3).
  std::pair<unsigned, std::string> media_accept(const MediaSession &session, const msrp::Message &message);

  // The record of a standalone SDS relayed over the media plane, for its disposition notifications (clause 12.2.3).
  void media_sds_dispatched(const MediaSession &session, const std::string &signalling);

  std::vector<SipHeader> media_priority_headers(const char *level = "emergency") const;

  const char *group_level(const std::string &group) const;

  static bool valid_priority_combination(const mcdata::Info &info);

  bool priority_authorised(const std::string &user, const std::string &group, bool emergency, bool enable);

  SipResponse reject_priority(const std::string &user, bool emergency,
                              const std::string &request_type = "group-sds-session");

  void send_priority_info(const std::string &dialog, const std::string &user, const std::string &group,
                          std::optional<bool> imminent = false, std::optional<bool> emergency = true,
                          std::optional<bool> alert = std::nullopt);

  void notify_in_progress_state(const std::string &group, const std::string &originator,
                                const std::vector<std::string> &participants, bool emergency, bool imminent,
                                const std::string &location = {}, std::optional<bool> alert = std::nullopt);

  bool group_alert(const SipMessage &request, User &user, const std::string &group, std::string &location);
  bool alert_authorised(const std::string &user, const std::string &group);

  // TS 24.282 clauses 6.3.7.1.1 and 6.3.7.1.8: the re-INVITE to the other legs, with the indications of relay
  // (group_emergency_relay) and, for a passed-on emergency alert, <mc-org>, <originated-by> and the location body.
  void media_group_notify(const std::shared_ptr<MediaSession> &leg, bool emergency, bool imminent,
                          const GroupEmergencyRelay &relay = {}, const std::string &organization = {},
                          const std::string &originated_by = {}, const std::string &location = {});

  std::string media_deliver(const std::string &originator, const std::string &target, const std::string &group,
                            const std::string &message_id,
                            const std::vector<std::pair<std::string, std::string>> &bodies, const std::string &key = {},
                            const std::string &level = "normal", const FileOffer *file = nullptr,
                            const std::string &alert_location = {}, bool alert = false,
                            const std::string &called_alias = {}, bool session = false,
                            SipResponseHandler answered = {}, std::optional<unsigned> used_priority = std::nullopt);

  // ---- Release of communications over the media plane (release.cpp): TS 24.282 clause 13.2 ----
  //------------------------------------------------------------------------------
  // TS 24.282 clause 13 over the media plane: a release announced to the originator (clause 13.2.4)
  // by the server or by an authorised user (clause 13.2.6.2), waiting for TDC3 or for an
  // extension request.
  struct ReleaseProcess {
    std::string initiator; // the authorised user, or empty for the server
    std::string reason;
    std::uint64_t tdc3 = 0;
    bool extension_requested = false;
    std::string remaining;     // the remaining amount of data the originator reported
    std::uint64_t tdc3_ms = 0; // lab only (lab_hooks.hpp tdc3): this process's TDC3; 0: mcdata.release.tdc3_ms
  };

  std::map<std::string, ReleaseProcess> releases_; // by session key
  std::map<std::string, std::string> bye_reasons_; // the Reason of a received BYE, by dialog

  Json release_config() const { return cfg_.at("mcdata").value("release", Json::object()); }

  static std::string reason_header(const std::string &text);

  static std::string reason_text(const std::string &header);

  std::shared_ptr<MediaSession> originating_leg(const std::string &key);

  std::shared_ptr<MediaSession> leg_of(const std::string &key, const std::string &owner);

  void release_communication(const std::string &key, const std::string &reason, const char *counter);

  void release_tunnel(std::shared_ptr<IpconSession> tunnel, const std::string &reason, const char *counter);

  void send_com_release(const std::string &dialog, const std::vector<BodyPart> &parts, const std::string &reason = {},
                        std::function<void(const SipResponse &)> answered = {});

  bool release_intent_media(const std::string &key, const std::string &initiator, const std::string &reason,
                            bool query);

  void extension_response(const std::string &key, bool accepted);

  SipResponse com_release_info(const SipMessage &sip_request);

  // com_release_info: the release of an IP connectivity session by an authorised user, or the refusal.
  std::optional<SipResponse> com_release_tunnel(const SipMessage &sip_request,
                                                const std::shared_ptr<IpconSession> &tunnel, const BodyPart *signalling,
                                                const std::string &reason);

  // com_release_info: the originator's remaining amount of data, or the refusal.
  std::optional<SipResponse> com_release_remaining(const MediaSession &leg, const std::string &key,
                                                   const BodyPart &payload);

  // com_release_info: the originator's request for extension of an announced release, or the refusal.
  std::optional<SipResponse> com_release_extension_request(const MediaSession &leg, const std::string &key,
                                                           const BodyPart &signalling);

  void release_tick(std::uint64_t now);

  void media_released(const std::string &dialog);
  //------------------------------------------------------------------------------
  // The media plane tick: the release timers (TDC3), the bodies and files waiting for a leg's
  // connection, and the release of expired legs.
  void media_tick() try {
    const auto now = monotonic_ms();
    release_tick(now);
    for (auto it = media_.begin(); it != media_.end();) {
      auto &session = it->second;
      if (session->endpoint) session->endpoint->poll();
      if (!session->pending.empty() && session->endpoint && session->endpoint->connected()) {
        session->deadline = now + cfg_.at("mcdata").value("media", Json::object()).value("session_ms", 60000u);
        try {
          session->endpoint->send_parts(seal_msrp(session->owner, session->pending), lab_send_form(session->owner));
          count("media_delivered");
          event("mcdata_media_sds_delivered", {{"user_id", session->target}, {"message_id", session->message_id}});
        } catch (const CskExpired &error) {
          csk_expired_not_sent(session->owner, "media", error); // TS 33.180 annex E.6.10: not sent
        }
        session->pending.clear();
      }
      if (!session->pending_file.empty() && session->endpoint && session->endpoint->connected()) {
        // TS 24.582 clause 7.2.3: the file follows the binding of the recipient's connection.
        session->deadline = now + cfg_.at("mcdata").value("media", Json::object()).value("session_ms", 60000u);
        session->endpoint->send(std::string(mcdata::file_mime), session->pending_file);
        session->file_unanswered = true;
        event("mcdata_media_file_delivered", {{"user_id", session->target}, {"bytes", session->pending_file.size()}});
        session->pending_file.clear();
      }
      if (session->deadline && session->deadline <= now) {
        const auto dialog = session->dialog;
        event("mcdata_media_session_released", {{"dialog", dialog}, {"message_id", session->message_id}});
        it = media_.erase(it);
        if (!dialog.empty()) end_media_leg(dialog); // a leg over a pre-established session keeps the session
        continue;
      }
      ++it;
    }
  } catch (const std::exception &error) {
    // The media plane must never take the server down.
    event("mcdata_media_failed", {{"reason", error.what()}});
  }

  // ---- The MCData message store (message_store.cpp): TS 24.282 clause 21 ----
  // TS 24.282 clause 21.2.5A: the participating function deposits the communications so chosen in the
  // user's storage area over MCData-8, as an object of the user's Inbox.
  //------------------------------------------------------------------------------
  // TS 24.282 clause 21.3.3: each user's choice of communications to store, within what the user
  // profile allows (<allow-store-comms-in-msgstore>, <allow-store-private-comms-in-msgstore>,
  // and <allow-store-group-comm-in-msgstore> per group: "store_comms",
  // "store_private_comms" and "store_group_comms" of the profile's "mcdata" object).
  struct StoragePrefs {
    bool all_private = false, all_group = false;
    std::set<std::string> private_on, private_off, group_on, group_off;
  };

  std::map<std::string, StoragePrefs> storage_;
  Counters msgstore_counters_{"controls", "refused", "deposited", "deposit_failures"};

  void msgstore_count(const char *key) { msgstore_counters_.add(key); }

  Json msgstore_settings() const { return cfg_.at("mcdata").value("msgstore", Json::object()); }

  Json storage_rights(const std::string &id);

  bool group_storage_allowed(const Json &rights, const std::string &group);

  bool stores(const std::string &user, const std::string &other, const std::string &group);

  SipResponse msgstore_refusal(int status, const std::string &warning, const std::string &user);

  SipResponse msgstore_control(const SipMessage &request, const User &user, const mcdata::Info &info);

  static std::string iso_now();

  //------------------------------------------------------------------------------
  // One communication of a user, deposited in its storage area (TS 24.282 clause 21.2.5A.1): the SDS
  // messages as its payload parts, or a file by the URL of the content server, which
  // the message store fetches (retrieveFile absent).
  struct Deposit {
    std::string user, direction, request_type, from, message_id, conversation_id, group, file_url, text;
    std::vector<std::string> to;
    std::vector<BodyPart> parts; // a part with a Content-Disposition is a file, deposited with its name
  };

  // The file of a communication over the media plane (TS 24.282 clause 10.2.5): it has no URL, so its content is
  // deposited as a payload part, with its name and media type (the file-selector of the SDP offer).
  struct StoredFile {
    std::string name, type, content;
  };

  void deposit(Deposit entry);

  // Which copies store_communication deposits: both (a combined server), the originator's only (its participating
  // function) or the recipients' only (theirs).
  enum class Copies { both, outgoing, incoming };

  void store_communication(const std::string &originator, const std::vector<std::string> &targets,
                           const mcdata::Info &info, const std::vector<BodyPart> &binary, const std::string &message_id,
                           const std::string &conversation_id, const std::string &file_url,
                           Copies copies = Copies::both, const StoredFile *file = nullptr, bool media_plane = false);

  // The copies of the communications over the media plane (TS 24.282 clauses 9.2.3, 9.2.4 and 10.2.5).
  void store_media_sds(const MediaSession &session, const std::map<std::string, std::string> &bodies);
  void store_media_file(const MediaSession &session, const std::string &content);
  void hand_over_copy(const std::string &user, const std::string &peer, bool outgoing, const std::string &originator,
                      const std::string &partner, const mcdata::Info &info, const std::vector<BodyPart> &parts);
  SipResponse peer_store_copy(const SipMessage &request, const std::string &peer, const BodyPart &marker);

  // ---- Separate participating and controlling MCData functions (split.cpp) ----
  // TS 23.282 clause 6.4.3.1.2 with TS 24.282 clauses 8.3.2.6, 8.3.3.3, 9.2.2.3, 9.2.2.4, 9.2.3.3 and 10.2.4.3: the
  // role of this server (mcdata.role: "both", "participating" or "controlling"), the controlling server its users'
  // communications go to (mcdata.controller) and the other MCData servers of the system (mcdata.servers: host,
  // service_uri and the SPK provisioned for the pair, as the MCPTT server's peers; requests between them go
  // directly, trusted by source address).
  std::string role_ = "both", controller_;
  PeerMap peers_;

  [[nodiscard]] bool participating_only() const { return role_ == "participating"; }

  [[nodiscard]] std::string peer_of(const SipMessage &request) const;
  std::vector<SipHeader> towards_peer(const std::string &peer, std::vector<SipHeader> headers) const;
  [[nodiscard]] std::string request_target(const User &user) const;
  std::vector<SipHeader> request_headers(const User &user, std::vector<SipHeader> headers) const;
  User &peer_served(const std::string &id, const std::string &peer, const std::string &client = {});
  [[nodiscard]] PeerUser peer_user(const User &user) const;
  void publish_affiliations();
  void withdraw_affiliations(const User &user);
  SipResponse peer_request(const SipMessage &request, const std::string &peer);
  SipResponse peer_originating(const SipMessage &request, const std::string &peer);
  SipResponse peer_terminating(const SipMessage &request, const std::string &peer);
  std::vector<BodyPart> relayed_parts(const SipMessage &request, const User &user) const;
  std::optional<SipResponse> relay_message(const SipMessage &request, const User &user, const mcdata::Info &info,
                                           mcdata::MessageType type);
  static SipResponse relayed_answer(const SipResponse &response);
  void store_relayed(const SipMessage &request, const User &user, const mcdata::Info &info);

  // TS 24.282 clauses 9.2.3.3, 9.2.4.3, 10.2.5.3 and 20.3: a media plane communication through the participating
  // function: the SIP dialog with the client and the one with the controlling function, the requests of one passed to
  // the other; the MSRP media go between the client and the controlling function (clause 9.2.3.3.1: the participating
  // function replaces the media address only "if required").
  struct DialogRelay {
    std::string client_dialog, peer_dialog, peer, user;
    std::string sent_dialog; // the dialog of the INVITE this server sent, until relay_answer has its final response
    bool answered = false, ended = false;
  };

  std::map<std::string, std::shared_ptr<DialogRelay>> dialog_relays_; // by the dialog of either side

  SipResponse relay_invite(const SipMessage &request, const User &user, const mcdata::Info &info);
  SipResponse relay_invite_to_client(const SipMessage &request, const std::string &peer, const User &target);
  void relay_answer(const std::shared_ptr<DialogRelay> &relay, const SipResponse &response, bool toward_peer);
  std::optional<SipResponse> relay_in_dialog(const SipMessage &request);
  void relay_ended(const std::string &dialog);

  // ---- The shared service parts (src/server/parts): location (TS 24.282 clause 17.2, with clauses 6.3.7.1.6 and
  // 6.3.7.1.7) ----
  //------------------------------------------------------------------------------
  // The host of this server's service parts (service_parts.cpp, location.cpp): the users,
  // mcdata-info and protection the shared procedures need, called per request.
  class PartsGlue final : public LocationHost, public PeerRegistrationHost {
  public:
    explicit PartsGlue(DataServer &server) : server_(server) {}

    // ServiceHost (service_parts.cpp).
    std::vector<BodyPart> seal_for_client(const std::string &sip, std::vector<BodyPart> parts) override;
    [[nodiscard]] std::string service_uri() const override;
    Json common_document(const std::string &role, const std::string &path) override;
    void send_message(const std::string &uri, const std::string &type, const std::string &body,
                      const std::vector<SipHeader> &headers, SipResponseHandler handler) override;
    void publish(const std::string &uri, const std::string &type, const std::string &body,
                 const std::vector<SipHeader> &headers, SipResponseHandler handler) override;
    void respond(const std::string &transaction, const SipResponse &response) override;
    void schedule(std::function<void()> task) override;
    // The peers (split.cpp): their bodies are protected in the SIP engine's body filter (sign_outgoing).
    std::vector<BodyPart> seal_for_peer(const std::string &peer, std::vector<BodyPart> parts) override;
    [[nodiscard]] bool peer_known(const std::string &peer) const override;
    [[nodiscard]] std::string peer_uri(const std::string &peer) const override;
    [[nodiscard]] std::vector<SipHeader> route_to(const std::string &peer,
                                                  std::vector<SipHeader> headers) const override;
    // PeerRegistrationHost (split.cpp).
    [[nodiscard]] const PeerMap &peer_table() const override;
    std::string registration_group_controller(const std::string &group) override;
    [[nodiscard]] std::uint64_t registration_refresh_ms() const override;
    void each_registration_user(const std::function<void(const PeerUser &)> &visit) override;
    void registration_refused(const std::string &id, const std::string &group, bool deaffiliation) override;
    [[nodiscard]] bool registration_accepted() const override;
    std::optional<PeerUser> registration_user_by_id(const std::string &id) override;
    bool registration_group_allowed(const std::string &group, const std::string &id, const std::string &peer) override;
    bool deaffiliation_refused(const std::string &id, const std::string &group) override;
    void peer_affiliation(const std::string &id, const std::string &client, const std::string &peer,
                          const std::string &group, bool affiliated) override;
    // LocationHost (location.cpp).
    [[nodiscard]] Json location_settings() const override;

    [[nodiscard]] std::string location_warning(std::string_view text) const override {
      return server_.warning_value(text);
    }

    Json location_profile(const std::string &id) override;
    std::optional<LocationUser> location_user_by_id(const std::string &id) override;
    std::optional<LocationUser> location_user_by_sip(const std::string &sip) override;
    void each_location_user(const std::function<void(const std::string &id, const std::string &peer)> &visit) override;
    bool location_group_member(const std::string &group, const std::string &id) override;
    std::vector<std::string> location_alias_users(const std::string &alias) override;
    LocationInfo location_info(const SipMessage &message, const BodyPart &info_part) override;
    std::vector<BodyPart> location_info_parts(const LocationInfo &info) override;

  private:
    DataServer &server_;
  };

  PartsGlue parts_glue_{*this};
  LocationService location_{parts_glue_, mcdata_service, mcdata_location_traits};
  PeerRegistration peer_registration_{parts_glue_, mcdata_service};

  // ---- SIP dispatch (sip_dispatch.cpp) ----
  SipResponse incoming(const SipMessage &request);
  std::optional<SipResponse> open_signalling(const std::string &sip, SipMessage &message);

  SipResponse dispatch(const SipMessage &request);

  // ---- Run loop (data_server.cpp) ----
  void tick();

  // ---- Location from the SEAL location management server over SIP (seal_location.cpp): TS 24.545 ----
  // This server is a VAL server of TS 24.545 (V19.4.0) that supports SIP: it subscribes to users' location with SIP
  // MESSAGE requests to the public service identity of the SLM-S (clause 6.2.6.1.1), and receives the answers, the
  // notifications (clause 6.2.7.1) and the end of the subscription the same way.
  std::string seal_subscription_;
  Json seal_status_ = {
      {"subscription", ""}, {"notifications", 0}, {"positions", Json::object()}, {"history", Json::object()}};

  std::string seal_psi() const;

  void seal_send(const std::string &document);

  void seal_command(const std::string &command);

  std::optional<SipResponse> seal_message(const SipMessage &request, const std::string &sender);

  // ---- Lab-only reactions (lab_hooks.cpp, lab_hooks.hpp): off unless mcdata.lab_hooks and a "lab" command ----
  LabHooks lab_;
  // The control FIFO's "lab <verb> [arguments]": arms a reaction or does an action (LabHooks::command).
  void lab_command(const std::string &text);
  // refuse-priority: the 403 (or the status armed) of a priority request, its MCData-Info naming the refused
  // indication (TS 24.282 clause 6.3.7.2.7) or carrying the <emergency-ind> armed; none when nothing is armed.
  std::optional<SipResponse> lab_priority_refusal(const std::string &user, bool emergency,
                                                  const std::string &request_type);
  // refuse-adhoc: the refusal of an ad hoc group communication request, when armed.
  std::optional<SipResponse> lab_adhoc_refusal(const std::string &user);
  // msrp-send: the form of the next SDS SEND to the user, when armed (default form otherwise).
  msrp::SendForm lab_send_form(const std::string &owner);
  // group-cancel: the receipted cancellation of a group's in-progress emergency state outside a communication
  // (TS 24.282 clause 6.2.7.5 at the client; no server procedure in TS 24.282); none when not armed.
  std::optional<SipResponse> lab_group_cancel(const User &user, const mcdata::Info &info);
  // The actions: release-bye, group-state, cancel-leg, file-unavailable, csk-download.
  void lab_release_bye(const std::string &id, const std::string &reason);
  void lab_group_state(const std::vector<std::string> &args);
  void lab_cancel_leg(const std::string &user_id);
  void lab_file_unavailable(const std::string &which, bool deleted);
  void send_csk_download(const std::string &user_id);
  // The last FD over HTTP the server distributed (file-unavailable latest).
  std::string last_transfer_;

  // tick: TDC1, TDC2 and TDC3 of the file transfers, with the release intent before TDC2 expires.
  void file_transfer_timers(std::uint64_t now, unsigned indication);

  // tick: the status file, written at most every 200 ms.
  void save_status();

  // save_status: the media sessions, group priority states, file transfers and held messages.
  void status_communications();

  // save_status: the functional aliases, emergency alerts, IP connectivity sessions, releases and ad hoc groups.
  void status_procedures();

public:
  DataServer(Json cfg, bool disable_tls);

  void run();
};
} // namespace mcx
