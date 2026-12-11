//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Calls over a pre-established session at a participating MCPTT function whose calls are controlled by a separate
// controlling function (TS 24.379 clause 6.3.2, mcptt.role "participating"). The session stays with this function
// (pre_session.cpp); the call over it is a relay (split_relay.cpp) whose client side is the session instead of a SIP
// dialog:
//   - originating: the INVITE built from the client's REFER (TS 24.379 clauses 10.1.1.3.1.2, 10.1.2.3.2, 11.1.1.3.1.2,
//     17.3.2.2.1, with clause 6.3.2.1.4 and the session's SDP, clause 6.3.2.1.1.2) goes to the controlling function as
//     relay_outgoing sends any served user's call; the relay takes the session's speech and control sockets, so the
//     media and floor control pass between the client's session and the controlling function; the controlling
//     function's final response becomes the Connect or Disconnect of TS 24.380 clauses 9.3.2.4.10 and 9.3.2.4.11;
//   - terminating: the controlling function's INVITE for a served user with a free session goes over it (TS 24.379
//     clauses 6.3.2.2.5.3 and 6.3.2.2.6.3: the Connect with the 200 (OK) "Unconfirmed", or a re-INVITE in the session
//     whose 200 (OK) is passed on with the Connect; a priority call or a Priv-Answer-Mode an on-demand INVITE with
//     Replaces naming the session);
//   - in the call: the controlling function's BYE is the Disconnect of TS 24.380 clause 9.3.2.4.5, the client's REFER
//     "BYE" (clause 9.3.2.4.4) or the end of the session the BYE to the controlling function; the controlling
//     function's re-INVITE, INFO and MESSAGE go in the session's dialog (TS 24.379 clauses 6.3.3.1.6, 10.1.1.3.6,
//     11.1.6.3.2.3), the client's call re-INVITE in the session's dialog to the controlling function (clauses
//     10.1.1.3.1.3, 11.1.1.3.1.3).
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19), RFC 3891, RFC 8445.

#include "server.hpp"

#include "mcx/refer.hpp"
#include "pre_session_rules.hpp"

#include <arpa/inet.h>

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.2.1.1.2: the relay of the call over the session takes the session's media: the client side is
// the session's negotiated media (its ICE stays the session's: RFC 8839 attributes do not go to the controlling
// function), and the relay's sockets are the session's speech and control sockets, so that the client keeps sending
// where the session's answer told it and the controlling function is offered those ports (mirror). The relay's own
// sockets are closed: its port numbers become the session's (media_offset counts them with the session).
void McServer::pre_session_relay_bind(const std::shared_ptr<PreSession> &session, const std::shared_ptr<Relay> &relay) {
  relay->pre_session = session->dialog;
  relay->local.address = relay->local.floor_address = session->local.address;
  relay->local.audio_port = session->local.audio_port;
  relay->local.rtcp_port = session->local.rtcp_port;
  relay->local.floor_port = session->local.floor_port;
  relay->audio = std::move(session->audio);
  relay->floor = std::move(session->floor);
  session->call_leg = relay->client_dialog;
}

//------------------------------------------------------------------------------
// Helper: the relay of the call over the session, or null.
std::shared_ptr<McServer::Relay> McServer::pre_session_relay(const PreSession &session) const {
  if (session.call_leg.empty()) return nullptr;
  const auto found = relays_.find(session.call_leg);
  if (found == relays_.end() || found->second->pre_session != session.dialog) return nullptr;
  return found->second;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 9.3.2.4.10 (the controlling function's 200 (OK): Connect to the originating client with the session
// identity this function presents for the call, the session type, the warn-text of a Warning 399, the answer state of
// the P-Answer-State and the called party) and clause 9.3.2.4.11 (a failure: Disconnect naming the session, the call
// ends). The REFER waiting for the answer (an ad hoc group call, clause 17.3.2.2.1; a transfer announcement, clause
// 11.1.8.2.3 step 2 b)) gets its final response, and the re-INVITE of a priority call follows (clauses 6.3.2.1.8.5 and
// 6.3.2.1.8.10), as over a session on a combined server (pre_session_answer).
void McServer::pre_session_relay_answered(const std::shared_ptr<Relay> &relay, const SipResponse &response,
                                          const SipResponse &answer) {
  const auto found = pre_sessions_.find(relay->pre_session);
  if (found == pre_sessions_.end() || found->second->call_leg != relay->client_dialog || answer.status_code < 200)
    return;
  const auto session = found->second;
  if (answer.status_code >= 300) {
    pre_session_refer_answered(*session, answer);
    const auto cause =
        answer.status_code == 486 ? std::optional{PreEstablishedReasonCause::Busy} : std::nullopt;
    pre_session_send(*session, session->control->disconnect(monotonic_ms(), cause, session->uri));
    pre_session_unbind(session);
    event("pre_session_call_refused", {{"user_id", session->user}, {"status", answer.status_code}, {"relayed", true}});
    return;
  }
  std::string session_type, called_party;
  for (const auto &part : answer.parts)
    if (part.content_type == svc_.info_mime) try {
        const auto info = parse_service_info_(part.body);
        session_type = info.session_type;
        called_party = info.called_party;
      } catch (const std::exception &) {
        // Protected or malformed service information: the Connect goes without these fields.
      }
  std::string warning;
  if (const auto value = std::string(get_header(answer.headers, "Warning")); value.starts_with("399")) {
    const auto open = value.find('"'), close = value.rfind('"');
    if (open != std::string::npos && close > open) warning = value.substr(open + 1, close - open - 1);
  }
  if (session_type == svc_.ambient) session_type = "private"; // TS 24.380 clause 8.3.3.3
  // The session identity the client uses for the call: the alias of the controlling function's session URI (a focus,
  // split_relay.cpp), else the URI of its Contact.
  auto contact = answer.contact_uri;
  if (contact.empty()) contact = header_uri(get_header(response.headers, "Contact"));
  auto connect = make_originating_connect(contact, session_type, warning,
                                          get_header(response.headers, "P-Answer-State"), called_party);
  // TS 24.380 clause 8.3.4.4: a call without floor control uses the session's speech stream only.
  if (relay->client_remote && relay->client_remote->control == MediaControl::none)
    connect.media_streams = PreEstablishedMediaStreams{1, 0};
  if (!session->adhoc_call) {
    pre_session_priority_reinvite(*session, answer);
    pre_session_refer_answered(*session, answer);
  }
  pre_session_send(*session, session->control->connect(connect, monotonic_ms()));
  if (session->adhoc_call) {
    pre_session_refer_answered(*session, answer);
    pre_session_priority_reinvite(*session, answer);
  }
  event("pre_session_call_connected", {{"user_id", session->user}, {"session_identity", contact}, {"relayed", true}});
}

//------------------------------------------------------------------------------
// TS 24.380 clause 9.3.2.4.5: the call over the session is released towards the client (the controlling function's
// BYE, or the relay ending): Disconnect asking for an acknowledgement (T56), the session's sockets back. The client
// side has no SIP dialog, so nothing else is sent; a side already released is done.
bool McServer::pre_session_relay_bye(std::string_view dialog) {
  const auto relay = relays_.find(std::string(dialog));
  if (relay == relays_.end() || relay->second->pre_session.empty() || relay->second->client_dialog != dialog)
    return false;
  ended_here_.erase(std::string(dialog));
  const auto found = pre_sessions_.find(relay->second->pre_session);
  if (found == pre_sessions_.end() || found->second->call_leg != relay->second->client_dialog) return true;
  const auto session = found->second;
  if (session->control->state() == PreEstablishedServerState::InUse)
    pre_session_send(*session, session->control->disconnect(monotonic_ms()));
  pre_session_unbind(session);
  event("pre_session_call_released", {{"user_id", session->user}, {"relayed", true}});
  return true;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.3.2.2.5.3 and 6.3.2.2.6.3 for the controlling function's "SIP INVITE request for terminating
// participating MCPTT function" when the invited client has a pre-established session without a call (clause
// 6.3.2.2.6.1 1 a); its media sections are the call's, this function offering them, b and c):
//   - step 1 (an emergency or imminent peril call, or a Priv-Answer-Mode): the on-demand INVITE with a Replaces
//     naming the session (RFC 3891); returns false, headers carrying it;
//   - automatic commencement (clause 6.3.2.2.5.3 steps 2 to 7): the 200 (OK) at once, with the SDP answer based on
//     the session's (pre_session_relay_answer), P-Answer-State "Unconfirmed"; then the Connect of TS 24.380 clause
//     9.3.2.3.3 (session type, calling group and user, the PCK I_MESSAGE of a private call with end-to-end security);
//   - manual commencement (clause 6.3.2.2.6.3 steps 2 to 6): a re-INVITE in the session's dialog with the call's
//     MCPTT-Info and the session's SDP (the offer's floor priority and the caller's I_MESSAGE); its 200 (OK) gives
//     the 200 (OK) to the controlling function and the Connect without the I_MESSAGE (TS 24.380 clause 9.3.2.3.5), a
//     refusal is passed on.
// The Acknowledge of the Connect is read from the relay's control socket (pre_session_relay_control); a refused or
// unanswered Connect ends the relay (pre_session_events: BYE to the controlling function). MCVideo has no sessions.
bool McServer::pre_session_relay_incoming(const std::shared_ptr<Relay> &relay, const User &user, const McpttInfo &info,
                                          std::vector<SipHeader> &headers, const std::vector<BodyPart> &parts,
                                          const std::string &contact) {
  if (svc_.service != Service::mcptt || !relay->peer_remote) return false;
  // An ad hoc group call goes on demand, as on a combined server (adhoc.cpp): the Connect has no session type for it
  // (TS 24.380 clause 8.3.3.3), so a client offered one over its session could not rejoin it as an ad hoc group call
  // (TS 24.379 clause 17.3.4.2.1).
  if (info.session_type == "adhoc") return false;
  std::shared_ptr<PreSession> session;
  for (const auto &[dialog, candidate] : pre_sessions_)
    if (candidate->user == user.id && candidate->confirmed && candidate->call_leg.empty() && candidate->remote &&
        candidate->audio && candidate->floor && candidate->control->state() == PreEstablishedServerState::NotInUse) {
      session = candidate;
      break;
    }
  if (!session) return false;
  const auto has = [&headers](std::string_view name, std::string_view value = {}) {
    return std::any_of(headers.begin(), headers.end(), [&](const SipHeader &header) {
      return header.name == name && (value.empty() || header.value == value);
    });
  };
  const auto kind = pre_session_offer_kind(info.emergency == true || info.imminent_peril == true,
                                           has("Priv-Answer-Mode"), has("Answer-Mode", "Manual"));
  if (kind == PreSessionOffer::replaces) {
    const auto ids = sip_.dialog_identifiers(session->dialog);
    if (!ids) return false;
    headers.push_back({"Replaces", replaces_value(replaces_for(*ids))});
    event("pre_session_replaced_invite", {{"user_id", user.id}, {"session_uri", session->uri}, {"relayed", true}});
    return false;
  }
  // A call without floor control (TS 24.379 clause 11.1.2) uses the session's speech stream only.
  const auto &offer = *relay->peer_remote;
  const bool no_floor = offer.control == MediaControl::none;
  relay->client_dialog = "pre-call-" + random_id();
  pre_session_relay_bind(session, relay);
  auto client = *session->remote;
  client.ice.reset();
  if (no_floor) client.control = MediaControl::none;
  set_relay_remote(*relay, true, client);
  add_relay(relay);
  session->control->refer_received(); // 'G: Pre-established session in use' (TS 24.380 clause 9.3.2.3.3 step 5)
  const auto streams =
      no_floor ? std::optional{PreEstablishedMediaStreams{1, 0}} : std::optional<PreEstablishedMediaStreams>{};
  const bool private_call = info.session_type == "private" || info.session_type == svc_.ambient;
  std::vector<std::uint8_t> pck;
  if (private_call && !offer.key_mgmt.empty()) try {
      pck = pck_i_message_of(offer.key_mgmt);
    } catch (const std::exception &) {
      // Not base64: the Connect goes without the field and the client cannot open the call's media.
    }
  // The session identity of the call: the alias this function presents for the controlling function's session URI.
  const auto identity = relay->alias.empty() ? contact : relay->alias;
  auto connect = make_terminating_connect(identity, info.session_type, private_call ? "" : info.calling_group,
                                          info.calling_user, false, pck, streams);
  SipResponse ok;
  ok.status_code = 200;
  ok.local_media = pre_session_relay_answer(offer, *session->remote, relay->local);
  if (no_floor) ok.local_media->floor_ssrc = 0;
  ok.headers.push_back({"P-Asserted-Identity", "<" + own_service_uri() + ">"});
  event("call_fanout", {{"user_id", user.id},
                        {"session_uri", identity},
                        {"pre_established", true},
                        {"relayed", true},
                        {"commencement", kind == PreSessionOffer::manual ? "manual" : "automatic"}});
  if (kind == PreSessionOffer::automatic) {
    // Steps 2 to 7: the 200 (OK) once the INVITE's dialog exists here (after this returns), then the Connect.
    ok.headers.push_back({"P-Answer-State", "Unconfirmed"});
    connect.answer_state = PreEstablishedAnswerState::Unconfirmed;
    schedule([this, dialog = session->dialog, id = relay->client_dialog, ok, connect] {
      const auto found = pre_sessions_.find(dialog);
      if (found == pre_sessions_.end() || found->second->call_leg != id) return;
      const auto relay = pre_session_relay(*found->second);
      if (!relay || relay->ended) return;
      try {
        sip_.answer(relay->peer_dialog, ok);
      } catch (const std::exception &error) {
        event("relay_answer_failed", {{"user_id", relay->user}, {"reason", error.what()}});
      }
      pre_session_send(*found->second, found->second->control->connect(connect, monotonic_ms()));
    });
    return true;
  }
  connect.pck_i_message.clear();
  auto reoffer = session->local;
  reoffer.floor_priority = offer.floor_priority;
  if (private_call) reoffer.key_mgmt = offer.key_mgmt;
  std::vector<BodyPart> info_parts;
  for (const auto &part : parts)
    if (part.content_type == svc_.info_mime) info_parts.push_back(part);
  const auto failed = [this, weak = std::weak_ptr<Relay>(relay)](int status) {
    const auto alive = weak.lock();
    if (!alive || alive->ended) return;
    SipResponse refusal;
    refusal.status_code = status;
    try {
      sip_.answer(alive->peer_dialog, refusal);
    } catch (const std::exception &error) {
      event("relay_answer_failed", {{"user_id", alive->user}, {"reason", error.what()}});
    }
    end_relay(alive);
  };
  try {
    sip_.reinvite(session->dialog, reoffer, info_parts,
                  [this, dialog = session->dialog, id = relay->client_dialog, connect, ok,
                   failed](const SipResponse &answer) {
                    // Clause 6.3.2.2.6.3: a 180 (Ringing) or 183 (Session Progress) of the client is passed on.
                    if (answer.status_code == 180 || answer.status_code == 183)
                      schedule([this, dialog, id, status = answer.status_code] {
                        const auto found = pre_sessions_.find(dialog);
                        const auto relay =
                            found == pre_sessions_.end() ? nullptr : pre_session_relay(*found->second);
                        if (!relay || found->second->call_leg != id) return;
                        SipResponse progress;
                        progress.status_code = status;
                        try {
                          sip_.answer(relay->peer_dialog, progress);
                        } catch (const std::exception &error) {
                          event("relay_answer_failed", {{"user_id", relay->user}, {"reason", error.what()}});
                        }
                      });
                    if (answer.status_code < 200) return;
                    schedule([this, dialog, id, connect, ok, failed, status = answer.status_code] {
                      const auto found = pre_sessions_.find(dialog);
                      if (found == pre_sessions_.end() || found->second->call_leg != id) return;
                      const auto relay = pre_session_relay(*found->second);
                      if (!relay) return;
                      if (status / 100 == 2) {
                        sip_.answer(relay->peer_dialog, ok);
                        pre_session_send(*found->second, found->second->control->connect(connect, monotonic_ms()));
                        return;
                      }
                      // TS 24.379 clause 10.1.1.2.1.2: the user declined (480, warning 110) or the client refused.
                      found->second->control->client_released();
                      pre_session_unbind(found->second);
                      failed(status);
                      // RFC 3261 section 14.1: a 408 or 481 to a re-INVITE ends the dialog: the session goes.
                      if (status == 408 || status == 481) pre_session_end(found->second, "re-INVITE unanswered");
                    });
                  });
  } catch (const std::exception &error) {
    event("pre_session_reinvite_failed", {{"user_id", user.id}, {"reason", error.what()}});
    session->control->client_released();
    pre_session_unbind(session);
    schedule([failed] { failed(500); });
  }
  return true;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.3.3.1.6 and 10.1.1.3.6 (a priority state change of the call), 11.1.6.3.2.3 (the release
// information of an ambient listening call) and 6.3.2.1.9: an in-dialog request of the controlling function for the
// client of a relay over its session goes in the session's dialog, the only one with the client. A re-INVITE gets the
// session's SDP with the MC service information (as pre_session_invite_member's notification on a combined server);
// its answer goes back with the SDP answer of the call (pre_session_relay_answer). A re-INVITE without MC service
// information (a session refresh) is answered here. The BYE is relay_request's (bye(): the Disconnect).
SipResponse McServer::pre_session_relay_request(const SipMessage &message, const std::shared_ptr<Relay> &relay) {
  SipResponse response;
  response.status_code = 200;
  const auto found = pre_sessions_.find(relay->pre_session);
  if (found == pre_sessions_.end() || found->second->call_leg != relay->client_dialog) {
    response.status_code = 481;
    return response;
  }
  const auto session = found->second;
  const auto parts = application_parts(parts_of(message));
  if (message.method == "INFO" || message.method == "MESSAGE") {
    const auto [type, body] = message_body(parts, "mcx-" + random_id());
    try {
      sip_.request_in_dialog(session->dialog, message.method, type, body, relayed_headers(message.headers),
                             [this, id = message.transaction_id](const SipResponse &answer) {
                               if (answer.status_code < 200) return;
                               SipResponse reply;
                               reply.status_code = answer.status_code;
                               reply.reason = answer.reason;
                               schedule([this, id, reply] { sip_.respond(id, reply); });
                             });
      response.deferred = true;
    } catch (const std::exception &) {
      response.status_code = 481;
    }
    return response;
  }
  if (message.method != "INVITE") {
    response.status_code = 405;
    return response;
  }
  if (!message.remote_media) {
    response.status_code = 488;
    return response;
  }
  set_relay_remote(*relay, false, *message.remote_media);
  const auto answer_media = pre_session_relay_answer(*message.remote_media, *session->remote, relay->local);
  if (parts.empty()) {
    response.local_media = answer_media;
    return response;
  }
  auto offer = session->local;
  offer.floor_priority = message.remote_media->floor_priority;
  try {
    sip_.reinvite(session->dialog, offer, parts,
                  [this, id = message.transaction_id, answer_media, user = session->user](const SipResponse &answer) {
                    if (answer.status_code < 200) return;
                    event("pre_session_priority_reinvite",
                          {{"user_id", user}, {"status", answer.status_code}, {"relayed", true}});
                    SipResponse reply;
                    reply.status_code = answer.status_code;
                    reply.reason = answer.reason;
                    if (answer.status_code / 100 == 2) reply.local_media = answer_media;
                    schedule([this, id, reply] { sip_.respond(id, reply); });
                  },
                  relayed_headers(message.headers));
    response.deferred = true;
  } catch (const std::exception &) {
    response.status_code = 491;
  }
  return response;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 10.1.1.3.1.3 and 11.1.1.3.1.3 ("cover both on-demand session and pre-established sessions") with
// clause 6.3.2.1.9: the client's re-INVITE for the call relayed over its session (the cancel or upgrade of an
// emergency or imminent peril call) goes to the controlling function in the call's dialog with the session's SDP
// (step 6) and its MC service information; the answer comes back in the session's dialog with an SDP answer based on
// the session's (clause 6.3.2.1.5.2: the floor priority and the acceptance of an implicit floor request of the
// controlling function's answer, pre_session_call_answer), P-Asserted-Identity this function's PSI.
void McServer::pre_session_relay_reinvite(const SipMessage &message, const std::shared_ptr<PreSession> &session,
                                          const std::shared_ptr<Relay> &relay, SipResponse &response) {
  auto media = pre_session_call_offer(*session->remote, message.remote_media, false);
  if (relay->client_remote && relay->client_remote->control == MediaControl::none) media.control = MediaControl::none;
  auto headers = relayed_headers(message.headers);
  headers.push_back({"P-Asserted-Identity", "<" + own_service_uri() + ">"});
  event("pre_session_call_reinvite", {{"user_id", session->user}, {"session_uri", session->uri}, {"relayed", true}});
  try {
    sip_.reinvite(
        relay->peer_dialog, mirror(media, relay->local),
        with_calling_user(application_parts(parts_of(message)), session->user),
        [this, weak = std::weak_ptr<Relay>(relay), id = message.transaction_id, dialog = session->dialog](
            const SipResponse &answer) {
          if (answer.status_code < 200) return;
          schedule([this, weak, id, dialog, answer] {
            SipResponse reply;
            reply.status_code = answer.status_code;
            reply.reason = answer.reason;
            reply.headers = relayed_headers(answer.headers);
            const auto found = pre_sessions_.find(dialog);
            const auto relay = weak.lock();
            std::optional<MediaDescription> media;
            try {
              media = sdp_of(answer.parts);
            } catch (const std::exception &) {
              // A malformed answer is treated as none.
            }
            if (answer.status_code / 100 == 2 && found != pre_sessions_.end() && relay) {
              if (media) set_relay_remote(*relay, false, *media);
              reply.local_media = pre_session_call_answer(found->second->local, media);
              reply.contact_uri = found->second->uri;
              reply.headers.push_back({"P-Asserted-Identity", "<" + pre_established_uri() + ">"});
              reply.parts = application_parts(answer.parts);
            } else if (answer.status_code / 100 == 2) {
              reply = SipResponse{};
              reply.status_code = 481;
            }
            event("pre_session_call_reinvite_answered",
                  {{"user_id", relay ? relay->user : std::string{}}, {"status", reply.status_code}, {"relayed", true}});
            sip_.respond(id, reply);
          });
        },
        headers);
    response.deferred = true;
  } catch (const std::exception &) {
    response.status_code = 491;
  }
}

//------------------------------------------------------------------------------
// TS 24.380 clause 4.1.2.1: the media plane control channel of the session carries the call control messages too: a
// datagram from the client on the relay's control socket that is one goes to the session's state machine
// (pre_session_control: an Acknowledge of the Connect or Disconnect), not to the controlling function. [clear]: the
// relay has opened the datagram already (a call whose floor control it re-keys, relay_packets); otherwise a datagram
// under the user's CSK (TS 24.380 clause 13.3.2 step 6; the SRTCP payload, its name included, is encrypted) is opened
// here, the relay passing such datagrams on unchanged. Floor control messages are passed on (false).
bool McServer::pre_session_relay_control(const Relay &relay, std::span<const std::uint8_t> bytes, bool clear) {
  const auto found = pre_sessions_.find(relay.pre_session);
  if (found == pre_sessions_.end()) return false;
  std::vector<std::uint8_t> message(bytes.begin(), bytes.end());
  if (!clear && !is_pre_established_message(message)) {
    const auto *user = by_id(found->second->user);
    auto *keys = user ? floor_keys(*user) : nullptr;
    if (!keys || !keys->floor_ready()) return false;
    try {
      message = keys->unprotect_floor(message);
    } catch (const std::exception &) {
      return false; // clear floor control, or not under the CSK: passed on
    }
  }
  if (!is_pre_established_message(message)) return false;
  const auto session = found->second; // pre_session_control may release the call over the session
  try {
    pre_session_control(session, message);
  } catch (const std::exception &error) {
    event("pre_session_control_rejected", {{"reason", error.what()}});
  }
  return true;
}

//------------------------------------------------------------------------------
// RFC 8445 section 7.3 with RFC 7983 section 7: STUN on a relay's socket during a call over the session (the session's
// connectivity checks and keep-alives go on) goes to the session's ICE agent.
bool McServer::pre_session_relay_stun(const Relay &relay, RelayStream stream, const Datagram &datagram) {
  if (relay.pre_session.empty() || stream == RelayStream::video || !is_stun_packet(datagram.bytes)) return false;
  const auto found = pre_sessions_.find(relay.pre_session);
  if (found != pre_sessions_.end() && found->second->ice) {
    std::array<char, INET_ADDRSTRLEN> host{};
    inet_ntop(AF_INET, &datagram.source.sin_addr, host.data(), host.size());
    found->second->ice->receive(stream == RelayStream::floor ? IceStream::Control : IceStream::Audio, 1,
                                datagram.bytes, host.data(), ntohs(datagram.source.sin_port));
  }
  return true;
}

} // namespace mcx
