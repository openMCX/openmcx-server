//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Relays of calls, messages, subscriptions and media between the participating and controlling functions of a system (TS 24.379 clause 6.3.2).
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19), TS 24.581 V19.2.0 (Rel-19),
// TS 24.281 V19.6.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19), RFC 6184.

#include "server.hpp"
#include "talking_location.hpp"

namespace mcx {

namespace {
// The floor control SSRC of a side's media description, once known.
std::optional<std::uint32_t> floor_ssrc_of(const std::optional<MediaDescription> &media) {
  return media ? std::optional(media->floor_ssrc) : std::nullopt;
}
} // namespace

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.2.6 (the terminating participating function's SIP MESSAGE for the call forwarding of a private
// call) with clause 11.1.9.4 (the controlling function passes it on), combined: the caller, the forwarded-calling
// client, is asked to call the forwarding target, which its follow-up call names with call-forwarding-ind (checked
// against the mapping kept here). The request carries 1) c) i) A) <request-type>, C) <forwarding-target-orig-id>
// (the <call-forwarding-target>), D) <forwarded-by-mcptt-id> (the called user), E) <forwarded-by-functional-alias>
// (the functional alias the called user was called at, if any) and the <forwarding-reason> of the calling step; with
// clause 11.1.9.4 8) a) the <forwarding-target-id>. A target that is a functional alias (<forward-to-functional-alias>,
// 1) c) i) B): <call-to-functional-alias-ind> "true") is resolved by 8) b) to a user that has activated it, other
// than the caller and the called user (the local selection of 8) b) iii)), <call-to-functional-alias-ind> becomes
// "false" (v)) and <forwarding-target-is-functional-alias> "true" (vi)); otherwise that element is "false" (8) c)).
// An alias nobody else has activated ends the forwarding there (8) b) i): the MESSAGE is refused with 403 and warning
// 145, to which the terminating participating function does nothing): the caller has had its 480.
void McServer::forward_private_call(const std::string &caller, const std::string &by, const CallForwarding &forwarding,
                                    const std::string &reason, const std::string &by_alias) {
  std::string target = forwarding.target;
  if (forwarding.to_functional_alias) {
    auto users = functional_alias_users(forwarding.target);
    std::erase(users, caller);
    std::erase(users, by);
    if (users.empty()) {
      event("private_call_forwarding_failed", {{"user_id", caller},
                                               {"by", by},
                                               {"alias", forwarding.target},
                                               {"warning", warn(Warning::called_party_unknown)}});
      return;
    }
    target = users.front();
  }
  forwarding_mappings_[caller] = {target, monotonic_ms() + 60000};
  McpttInfo forward;
  forward.calling_user = by;
  forward.call_to_functional_alias = false;
  forward.service = {{"request-type", "forward-private-call-request"},
                     {"forwarding-reason", reason},
                     {"forwarded-by-mcptt-id", by},
                     {"forwarding-target-id", target},
                     {"forwarding-target-orig-id", forwarding.target},
                     {"forwarding-target-is-functional-alias", forwarding.to_functional_alias ? "true" : "false"}};
  if (!by_alias.empty()) forward.service["forwarded-by-functional-alias"] = by_alias;
  schedule([this, forward, caller] {
    if (const auto *user = by_id(caller)) relay_service_message(*user, forward);
  });
  event("private_call_forwarded", {{"user_id", caller},
                                   {"by", by},
                                   {"to", target},
                                   {"orig", forwarding.target},
                                   {"reason", reason},
                                   {"by_alias", by_alias}});
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.2.5: on expiry of TNP1 the invitation to the called user is cancelled (step 2)) and the
// caller's INVITE is answered 480 with warning 175 (step 3)), and the caller is asked to call the forwarding target
// (steps 4) and 5)); a call whose <forwarding-other-list> has an <entry> is answered 403 with warning 174 instead
// (step 1)). Step 1) skips the CANCEL of step 2); the invitation is cancelled all the same, since the call it belongs
// to has ended.
void McServer::expire_no_answer(const std::shared_ptr<Session> &session) {
  session->no_answer_deadline = 0;
  const auto target = session->private_request.target;
  const bool exceeded = forwardings_exceeded("no-answer", session->passed_info, 0);
  for (const auto &leg : session_legs(*session)) {
    if (leg->awaiting_answer) {
      leg->awaiting_answer = false;
      SipResponse failure;
      failure.status_code = exceeded ? 403 : 480;
      failure.headers = {
          {"Warning", warning_value(warn(exceeded ? Warning::forwardings_exceeded : Warning::call_forwarded))}};
      sip_.answer(leg->dialog, failure);
    } else
      bye(leg->dialog);
  }
  event("no_answer_timer_expired", {{"session_uri", session->uri}, {"user_id", target}, {"exceeded", exceeded}});
  if (exceeded) {
    event("private_call_forwardings_exceeded",
          {{"user_id", session->initiator}, {"by", target}, {"condition", "no-answer"}});
    return;
  }
  if (session->no_answer_forwarding)
    forward_private_call(session->initiator, target, *session->no_answer_forwarding, "no-answer",
                         session->called_alias);
}

//------------------------------------------------------------------------------
// TS 24.379 clause 11.1.1.3.1.1 steps 11c and 11d: the originating participating function checks a
// follow-up transfer or forwarding call against the cached mapping; a controlling function on a
// peer then trusts the indication.
std::string McServer::check_service_mapping(const std::string &id, const SipMessage &message, const McpttInfo &info) {
  const BodyPart *resources = nullptr;
  for (const auto &part : message.parts)
    if (part.content_type == resource_lists_mime) resources = &part;
  for (auto [name, cache, warning] :
       {std::tuple{"call-transfer-ind", &transfer_mappings_, Warning::transfer_not_authorised},
        std::tuple{"call-forwarding-ind", &forwarding_mappings_, Warning::forwarding_not_authorised}}) {
    if (!info.service.contains(name) || info.service.at(name) != "true") continue;
    std::string target;
    try {
      if (resources) target = parse_private_call_target(resources->body);
    } catch (const std::exception &) {
      // No valid target: no mapping matches below.
    }
    const auto found = cache->find(id);
    if (found == cache->end() || found->second.target != target || found->second.deadline < monotonic_ms())
      return warn(warning);
    cache->erase(found);
  }
  return {};
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.2.1.3 step 9 with the call types' location steps (talking_location.hpp): the bodies of a
// served user's call request as they go to the controlling function: its location passed on, withheld when
// <allow-location-info-when-talking> is not "true", or the location this function holds added for an implicit floor
// request (clause 6.4) that carries none. The element is read from the user profile; one that cannot be read
// authorises nothing (TS 24.484 clause 8.3.2.7: only "true" authorises).
std::vector<BodyPart> McServer::talking_location_parts(std::vector<BodyPart> parts, const User &user,
                                                       const McpttInfo &info, bool implicit) {
  // TS 24.379 only: the MCVideo relay passes its bodies on as before.
  if (svc_.service != Service::mcptt) return parts;
  const auto found = std::find_if(parts.begin(), parts.end(),
                                  [this](const BodyPart &part) { return part.content_type == svc_.location_mime; });
  bool allowed = false;
  try {
    allowed = user_profile(user.id).value("location_when_talking", false);
  } catch (const std::exception &) {
  }
  bool kept = false;
  if (found != parts.end()) {
    // The emergency alert's location (clause 6.2.9.1) and a clause 13.3.4.2 report (with TriggerIds): passed on as
    // before, the text does not say the element covers them.
    kept = info.alert == true || info.adhoc_alert == true;
    try {
      // Read in the clear where XML protection encrypted it (the user's key, as for a REFER entry); passed on as it is.
      const auto clear = pre_session_open_parts(user, {*found});
      const auto content = location::parse(clear.front().body, nullptr, true);
      if (const auto *report = std::get_if<location::Report>(&content)) kept = kept || !report->triggers.empty();
    } catch (const std::exception &) {
    }
  }
  const auto own = found == parts.end() ? location_.last_location_xml(user.id) : std::nullopt;
  const auto decision =
      talking_location(talking_location_gated(info.session_type, svc_.ambient),
                       talking_location_own(info.session_type, svc_.ambient), implicit, allowed, found != parts.end(),
                       kept, own.has_value());
  static constexpr const char *names[] = {"passed", "withheld", "added", "none"};
  event("talking_location", {{"user_id", user.id},
                             {"session_type", info.session_type},
                             {"implicit", implicit},
                             {"allowed", allowed},
                             {"outcome", names[static_cast<int>(decision)]}});
  if (decision == TalkingLocation::withhold) parts.erase(found);
  if (decision == TalkingLocation::add_own) parts.push_back({svc_.location_mime, *own});
  return parts;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 10.1.1.3.1 and 11.1.1.3.1.1: the originating participating function passes a
// served user's call request to the controlling function, as clause 6.3.2.1.3 asks: this function's PSI asserted
// (step 4), the user in <mcptt-calling-user-id> (clause 10.1.1.3.1.1 step 5).
SipResponse McServer::relay_outgoing(const SipMessage &message, User &user, const std::string &peer,
                                     const std::string &target) {
  SipResponse response;
  if (!message.remote_media) {
    response.status_code = 488;
    return response;
  }
  // TS 24.379 clause 11.1.2.3.1: an offer without floor control is passed on; the controlling
  // function accepts it only for a private call.
  try {
    validate_remote(user.id, *message.remote_media, true, false);
  } catch (const std::exception &error) {
    event("sdp_rejected", {{"reason", error.what()}});
    response.status_code = 488;
    return response;
  }
  const auto outgoing = message_info(message, svc_);

  // A call request initiated by a listened-to user releases its ambient call
  // relayed here (T12), unless this request is that ambient call.
  if (outgoing.session_type != svc_.ambient) release_relayed_ambient(user.id, ambient_reason("initiated-by"));
  auto relay = make_relay(user.id, peer);
  relay->client_dialog = message.dialog_id;
  set_relay_remote(*relay, true, *message.remote_media);
  // The client's SSRC, which this server sends floor control to the client with under its CSK
  // (relay_floor_ssrc_refused): an offer with one refused is answered 488 (RFC 3261 section 13.3.1.3).
  if (relay_floor_ssrc_refused(*relay, true, *message.remote_media, std::nullopt, std::nullopt)) {
    response.status_code = 488;
    return response;
  }
  relay->ambient_party = outgoing.session_type == svc_.ambient && outgoing.ambient_listening_type == "local-init";
  relay->implicit_group = begin_implicit_affiliation(user, outgoing, false);
  const auto headers = relayed_to(peer, relayed_headers(message.headers));
  auto parts = with_calling_user(
      talking_location_parts(application_parts(message.parts), user, outgoing, message.remote_media->implicit_request),
      user.id);
  // TS 24.379 clause 10.1.1.3.1.1: a call on a temporary group or group regroup names the constituent group the
  // client places it from in <associated-group-id>; the request goes through that group's non-controlling function,
  // which puts it in <mcptt-calling-group-id> for the controlling function (clause 6.3.4.1.4 step 4 c)). When that
  // function is the temporary group's controlling function too, or the request is not one this server sends through
  // it (constituent_function), this function sends it to the controlling function itself, with that element set as
  // the other function would.
  if (regroups_.contains(outgoing.request_uri) && !outgoing.associated_group.empty() &&
      outgoing.calling_group.empty() && constituent_function(outgoing) != peer)
    for (auto &part : parts)
      if (part.content_type == svc_.info_mime) {
        auto info = parse_service_info_(part.body);
        info.calling_group = info.associated_group;
        part.body = service_info_xml_(info);
      }
  // The INVITE of a call over a pre-established session (pre_session_dispatch): the relay takes the session's media.
  const auto session = pre_session_relaying_;
  if (session) pre_session_relay_bind(session, relay);
  try {
    relay->peer_dialog = sip_.invite(
        target, mirror(*message.remote_media, relay->local), parts,
        [this, weak = std::weak_ptr<Relay>(relay)](const SipResponse &answer) {
          schedule([this, weak, answer] {
            if (auto relay = weak.lock()) relay_answer(relay, answer, false);
          });
        },
        headers);
  } catch (...) {
    if (session) { // the session's sockets back before the relay goes
      session->audio = std::move(relay->audio);
      session->floor = std::move(relay->floor);
      session->call_leg.clear();
    }
    throw;
  }
  add_relay(relay);
  event("call_relayed", {{"user_id", user.id}, {"server", peer}, {"target", target}, {"direction", "originating"}});
  response.status_code = 100;
  response.reason = "Trying";
  response.deferred = true;
  return response;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 10.1.1.3.2 and 11.1.1.3.2: the terminating participating function passes the
// controlling function's call to the served user.
SipResponse McServer::relay_incoming(const SipMessage &message, const std::string &peer, const User &user) {
  SipResponse response;
  if (!message.remote_media) {
    response.status_code = 488;
    return response;
  }
  if (user.expires <= std::time(nullptr)) {
    response.status_code = 480;
    return response;
  }
  const auto info = message_info(message, svc_);
  if (info.session_type == "private" || info.session_type == "first-to-answer") {
    // TS 24.379 clause 11.1.1.3.2 steps 8 and 9: the called user's own authorisation.
    Json policy;
    try {
      policy = user_profile(user.id).value("private_call", Json::object());
    } catch (const std::exception &) {
      response.status_code = 404;
      return response;
    }
    if (const auto decision = authorize_private_callee(policy, info.calling_user, svc_); !decision) {
      response.status_code = decision.status;
      response.headers = {{"Warning", warning_value(decision.warning)}};
      return response;
    }
  }
  auto relay = make_relay(user.id, peer);
  relay->peer_dialog = message.dialog_id;
  set_relay_remote(*relay, false, *message.remote_media);
  // The peer's SSRC, which this server sends floor control to the peer with under the SPK
  // (relay_floor_ssrc_refused): an offer with one refused is answered 488 (RFC 3261 section 13.3.1.3).
  if (relay_floor_ssrc_refused(*relay, false, *message.remote_media, std::nullopt, std::nullopt)) {
    response.status_code = 488;
    return response;
  }
  relay->ambient_party = info.session_type == svc_.ambient && info.ambient_listening_type == "remote-init";
  auto headers = with_cached_answer_mode(relayed_headers(message.headers), user);
  if (const auto contact = get_header(message.headers, "Contact"); contact.find("isfocus") != std::string_view::npos) {
    relay->alias = session_alias(peer, header_uri(contact));
    headers.push_back({"Contact", focus_contact_header(relay->alias)});
  }
  auto invite = [this, weak = std::weak_ptr<Relay>(relay), sip = user.sip, id = user.id,
                 parts = application_parts(message.parts), headers, info,
                 contact = header_uri(get_header(message.headers, "Contact"))]() mutable {
    const auto relay = weak.lock();
    if (!relay || relay->ended) return;
    // TS 24.379 clauses 6.3.2.2.5.3 and 6.3.2.2.6.3: over the user's free pre-established session.
    if (const auto *served = by_id(id); served && pre_session_relay_incoming(relay, *served, info, headers, parts, contact))
      return;
    relay->client_dialog = sip_.invite(
        sip, mirror(*relay->peer_remote, relay->local), parts,
        [this, weak](const SipResponse &answer) {
          schedule([this, weak, answer] {
            if (auto relay = weak.lock()) relay_answer(relay, answer, true);
          });
        },
        headers);
    add_relay(relay);
  };
  relays_[relay->peer_dialog] = relay;

  // T12: a call request for a listened-to user, controlled elsewhere, releases its
  // ambient call relayed here first; the invitation waits for that release to reach
  // the client, which would otherwise refuse it as busy.
  if (info.session_type == svc_.ambient || !release_relayed_ambient(user.id, ambient_reason("for"), invite)) invite();
  event("call_relayed", {{"user_id", user.id}, {"server", peer}, {"direction", "terminating"}});
  response.status_code = 100;
  response.reason = "Trying";
  response.deferred = true;
  response.peer_route = "<" + peers_.at(peer).route + ";lr>";
  return response;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.2.1.5: pass a response to the INVITE sent on one side of a relay to the INVITE
// received on the other side.
void McServer::relay_answer(const std::shared_ptr<Relay> &relay, const SipResponse &response, bool toward_peer) {
  if (relay->ended || response.status_code <= 100) return;
  const auto downstream = toward_peer ? relay->peer_dialog : relay->client_dialog;
  SipResponse answer;
  answer.status_code = response.status_code;
  answer.reason = response.reason;
  answer.headers = relayed_headers(response.headers);
  if (response.status_code >= 300) {
    answer.content_type = response.content_type;
    answer.body = response.body;
    // A redirect (a call to a functional alias, 300) keeps its Contact.
    if (response.status_code < 400)
      if (const auto contact = get_header(response.headers, "Contact"); !contact.empty())
        answer.headers.push_back({"Contact", std::string(contact)});
  } else if (response.status_code >= 200) {
    std::optional<MediaDescription> media;
    try {
      media = sdp_of(response.parts);
    } catch (const std::exception &) {
      // A malformed SDP answer is treated as none, refused below.
    }
    // The answer's SSRC, which this server sends floor control with on the answering side's key, apart from the
    // offer's (relay_floor_ssrc_refused): an answer cannot be refused, so the relay ends both dialogs as for an
    // answer without SDP.
    const auto &answering = toward_peer ? relay->client_remote : relay->peer_remote;
    const auto &offering = toward_peer ? relay->peer_remote : relay->client_remote;
    const bool ssrc_refused = media && relay_floor_ssrc_refused(*relay, toward_peer, *media, floor_ssrc_of(answering),
                                                                floor_ssrc_of(offering));
    if (!media || ssrc_refused) {
      event("relay_answer_rejected",
            {{"user_id", relay->user}, {"reason", ssrc_refused ? "floor SSRC refused" : "answer without SDP"}});
      answer = {};
      answer.status_code = 500;
    } else {
      set_relay_remote(*relay, toward_peer, *media);
      answer.local_media = mirror(*media, relay->local);
      answer.parts = application_parts(response.parts);
      const auto contact = get_header(response.headers, "Contact");
      if (!toward_peer && contact.find("isfocus") != std::string_view::npos) {
        relay->alias = session_alias(relay->peer, header_uri(contact));
        answer.contact_uri = relay->alias;
        answer.focus = true;
      }
    }
  }
  try {
    // The client side of a call over a pre-established session is told by Connect or Disconnect.
    if (!toward_peer && !relay->pre_session.empty())
      pre_session_relay_answered(relay, response, answer);
    else
      sip_.answer(downstream, answer);
  } catch (const std::exception &error) {
    event("relay_answer_failed", {{"user_id", relay->user}, {"reason", error.what()}});
  }
  if (answer.status_code >= 200 && !relay->implicit_group.empty())
    end_implicit_affiliation(relay->user, std::exchange(relay->implicit_group, {}), answer.status_code < 300);
  if (answer.status_code >= 300) end_relay(relay);
}

//------------------------------------------------------------------------------
// Helper: a relay ends: both dialogs are released with a SIP BYE (carrying the received BYE body)
// and its ports are freed.
void McServer::end_relay(const std::shared_ptr<Relay> &relay) {
  if (relay->ended) return;
  relay->ended = true;
  std::vector<BodyPart> parts;
  if (!relay->bye_parts.empty()) parts.push_back(relay->bye_parts.front());
  for (const auto &dialog : {relay->client_dialog, relay->peer_dialog}) {
    relays_.erase(dialog);
    if (dialog.empty() || (relay->client_released && dialog == relay->client_dialog)) continue;
    try {
      bye(dialog, {}, dialog == relay->peer_dialog ? relay->bye_headers : std::vector<SipHeader>{}, parts);
    } catch (const std::exception &error) {
      event("relay_release_failed", {{"reason", error.what()}});
    }
  }
  // Free the ports now: a pending task may still hold the relay, and the next
  // call (for example after a functional alias redirect) may reuse them.
  relay->audio.reset();
  relay->floor.reset();
  relay->video.reset();
  event("relay_ended", {{"user_id", relay->user}, {"server", relay->peer}});
  // T12: a call request waiting for this ambient call's release (release_relayed_ambient) goes on, also when
  // the relay ends another way, e.g. the controlling function's BYE crossing that release.
  for (auto &next : std::exchange(relay->after_release, {})) schedule(std::move(next));
}

//------------------------------------------------------------------------------
// Helper: every relay of the user ends.
void McServer::end_user_relays(const std::string &id) {
  std::vector<std::shared_ptr<Relay>> found;
  for (const auto &[dialog, relay] : relays_)
    if (relay->user == id) found.push_back(relay);
  for (const auto &relay : found) end_relay(relay);
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.3.2.1.6 and 6.3.2.1.9: an in-dialog request (BYE, re-INVITE, INFO, MESSAGE) on one
// side of a relay, passed to the other side.
SipResponse McServer::relay_request(const SipMessage &message, const std::shared_ptr<Relay> &relay, bool from_peer) {
  SipResponse response;
  response.status_code = 200;
  if ((from_peer ? relay->peer_dialog : relay->client_dialog) != message.dialog_id) {
    response.status_code = 403;
    return response;
  }
  // The controlling function's requests for a client whose call is over its pre-established session go in the
  // session's dialog (pre_session_split.cpp); its BYE is the Disconnect (bye()).
  if (from_peer && !relay->pre_session.empty() && message.method != "BYE")
    return pre_session_relay_request(message, relay);
  const auto other = from_peer ? relay->client_dialog : relay->peer_dialog;
  auto headers = relayed_headers(message.headers);
  // Clause 6.3.2.1.3 step 4 for the requests of the dialog: this participating function's PSI.
  if (!from_peer) headers.push_back({"P-Asserted-Identity", "<" + own_service_uri() + ">"});
  if (message.method == "BYE") {
    // Observed before the dialog ends; the BYE body (a <release-reason>) is passed on.
    relay->bye_parts = application_parts(message.parts);
    // The BYE goes on to the other side before this one is answered, so that it
    // reaches the client ahead of any request the answer prompts: after a server
    // release of an ambient call, the controlling function's invitation of the
    // released user (TS 24.281 clause 15.4.3). end_relay's own BYE is then a no-op.
    std::vector<BodyPart> onward;
    if (!relay->bye_parts.empty()) onward.push_back(relay->bye_parts.front());
    try {
      bye(other, {}, {}, onward);
    } catch (const std::exception &error) {
      event("relay_release_failed", {{"reason", error.what()}});
    }
    return response;
  }
  if (message.method == "INFO" || message.method == "MESSAGE") {
    try {
      sip_.request_in_dialog(other, message.method, message.content_type, message.body, headers,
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
  return relay_reinvite(message, relay, from_peer, other, headers);
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.3.2.1.6 and 6.3.2.1.9: a re-INVITE on one side of a relay. A session refresh is answered on
// its own side; one that changes the call goes on to the other side, whose answer comes back
// (relayed_reinvite_answer).
SipResponse McServer::relay_reinvite(const SipMessage &message, const std::shared_ptr<Relay> &relay, bool from_peer,
                                     const std::string &other, const std::vector<SipHeader> &headers) {
  SipResponse response;
  response.status_code = 200;
  if (!message.remote_media) {
    response.status_code = 488;
    return response;
  }
  if (!from_peer) {
    try {
      validate_remote(relay->user, *message.remote_media, true, false);
    } catch (const std::exception &) {
      response.status_code = 488;
      return response;
    }
  }
  const auto &offer = *message.remote_media;
  const auto &own = from_peer ? relay->peer_remote : relay->client_remote;
  const auto &opposite = from_peer ? relay->client_remote : relay->peer_remote;
  // The offer's floor control SSRC, which this server sends with on this side's key (relay_floor_ssrc_refused): one
  // refused is answered 488 before the relay changes, so that the session goes on as it was (RFC 3261 section 14.2);
  // the stream going on with its SSRC is kept.
  if (relay_floor_ssrc_refused(*relay, !from_peer, offer, floor_ssrc_of(own), floor_ssrc_of(opposite))) {
    event("reinvite_refused", {{"user_id", relay->user}, {"reason", "floor SSRC refused"}});
    response.status_code = 488;
    return response;
  }
  const auto parts = application_parts(message.parts);
  if (parts.empty() && opposite && own && own->floor_ssrc == offer.floor_ssrc) {
    // A session refresh stays on its own side of the relay. One that changes the floor control SSRC goes on to the
    // other side like any change: the SSRC is passed on (mirror) and is the one the other side sends floor control
    // with (TS 24.380 clause 4.3.3.1), which an answer given here would leave unchanged.
    set_relay_remote(*relay, !from_peer, offer);
    response.local_media = mirror(*opposite, relay->local);
    return response;
  }
  try {
    sip_.reinvite(
        other, mirror(offer, relay->local), parts,
        [this, weak = std::weak_ptr<Relay>(relay), id = message.transaction_id, from_peer,
         offer](const SipResponse &answer) {
          schedule([this, weak, id, from_peer, offer, answer] {
            sip_.respond(id, relayed_reinvite_answer(answer, weak.lock(), from_peer, offer));
          });
        },
        headers);
    response.deferred = true;
  } catch (const std::exception &) {
    response.status_code = 491;
  }
  return response;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.3.2.1.6 and 6.3.2.1.9: the other side's answer to a relayed re-INVITE, as the answer to the
// side that sent it: a refusal is passed on and the relay stays as it was (RFC 3261 section 14.2); an accepting
// answer with its SDP mirrored to the relay's ports, the relay taking the offer and the answer.
SipResponse McServer::relayed_reinvite_answer(const SipResponse &answer, const std::shared_ptr<Relay> &relay,
                                              bool from_peer, const MediaDescription &offer) {
  SipResponse reply;
  reply.status_code = answer.status_code;
  reply.reason = answer.reason;
  reply.headers = relayed_headers(answer.headers);
  if (answer.status_code >= 300) {
    reply.content_type = answer.content_type;
    reply.body = answer.body;
    return reply;
  }
  std::optional<MediaDescription> media;
  try {
    if (relay) media = sdp_of(answer.parts);
  } catch (const std::exception &) {
    // A malformed SDP answer is treated as none (500 below).
  }
  if (!media) {
    // The relay ended while the re-INVITE was out (481, RFC 3261 section 12.2.2), or the other side accepted it
    // without an SDP answer to pass on (500).
    SipResponse refusal;
    refusal.status_code = relay ? 500 : 481;
    return refusal;
  }
  auto &answering = from_peer ? relay->client_remote : relay->peer_remote;
  // The answer's floor control SSRC, which this server sends with on the answering side's key, apart from the
  // offer's (relay_floor_ssrc_refused). An answer cannot be refused: the relay ends both dialogs, the answering side's
  // with ACK and BYE (RFC 3261 section 13.2.2.4), after the 500 to the offering side.
  if (relay_floor_ssrc_refused(*relay, from_peer, *media, floor_ssrc_of(answering), offer.floor_ssrc)) {
    event("relay_answer_rejected", {{"user_id", relay->user}, {"reason", "floor SSRC refused"}});
    schedule([this, relay] { end_relay(relay); });
    SipResponse refusal;
    refusal.status_code = 500;
    return refusal;
  }
  set_relay_remote(*relay, !from_peer, offer);
  set_relay_remote(*relay, from_peer, *media);
  reply.local_media = mirror(*media, relay->local);
  reply.parts = application_parts(answer.parts);
  return reply;
}

//------------------------------------------------------------------------------
// Helper: an out-of-dialog MESSAGE passed to target, without location requests (TS 24.379 clause 13.2.5);
// the final response is relayed back.
SipResponse McServer::relay_message(const SipMessage &message, const std::string &target,
                                    std::vector<SipHeader> headers, std::function<void(int)> done) {
  for (const auto &header : relayed_headers(message.headers)) headers.push_back(header);
  const auto [type, body] = without_location_requests(message.content_type, message.body);
  sip_.request("MESSAGE", target, type, body, headers,
               [this, id = message.transaction_id, done](const SipResponse &answer) {
                 if (answer.status_code < 200) return;
                 if (done) schedule([done, status = answer.status_code] { done(status); });
                 SipResponse reply;
                 reply.status_code = answer.status_code;
                 reply.reason = answer.reason;
                 reply.headers = relayed_headers(answer.headers);
                 reply.content_type = answer.content_type;
                 reply.body = answer.body;
                 schedule([this, id, reply] { sip_.respond(id, reply); });
               });
  SipResponse response;
  response.deferred = true;
  return response;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.3.3: the participating function passes a conference event subscription on to
// a peer's session (the user in <mcptt-calling-user-id>, step 5, and this function's PSI asserted) and answers it as
// the controlling function answers it (TS 24.379 clause 10.1.3.4);
// its NOTIFYs return with the session URI replaced by the local alias.
SipResponse McServer::relay_subscription(const SipMessage &message, const User &user, const std::string &alias,
                                         const SessionAlias &target) {
  SipResponse response;
  // RFC 6665 section 4.1.2.1: without Expires the subscription lasts the default; a malformed one is a bad request.
  const auto expires = refreshed_expires(message);
  if (!expires) {
    response.status_code = 400;
    return response;
  }
  auto relay = std::make_shared<ConferenceRelay>();
  relay->peer = target.peer;
  relay->client_dialog = message.dialog_id;
  relay->alias = alias;
  auto headers = relayed_to(target.peer, relayed_headers(message.headers));
  headers.push_back({"Accept", std::string(get_header(message.headers, "Accept"))});
  const auto upstream = relayed_for(message, user.id); // step 5
  relay->upstream_dialog = sip_.subscribe(
      target.remote, "conference", static_cast<unsigned>(*expires), headers,
      [this, weak = std::weak_ptr<ConferenceRelay>(relay), id = message.transaction_id](const SipResponse &answer) {
        if (answer.status_code < 200) return;
        schedule([this, weak, id, answer] {
          SipResponse reply;
          reply.status_code = answer.status_code;
          reply.reason = answer.reason;
          reply.headers = relayed_headers(answer.headers);
          const auto relay = weak.lock();
          if (answer.status_code < 300) {
            reply.headers.push_back({"Expires", std::string(get_header(answer.headers, "Expires"))});
            // TS 24.379 clause 10.1.3.3 item 2: the session identity the client knows, the local alias.
            if (relay) reply.contact_uri = relay->alias;
          }
          sip_.respond(id, reply);
          if (!relay) return;
          if (answer.status_code >= 300) {
            event("conference_relay_rejected", {{"status", answer.status_code}});
            conference_relays_.erase(relay->client_dialog);
            conference_relays_.erase(relay->upstream_dialog);
            return;
          }
          relay->accepted = true;
          for (const auto &[state, parts] : std::exchange(relay->pending, {})) {
            forward_conference(*relay, state, parts);
            if (state.starts_with("terminated")) {
              conference_relays_.erase(relay->client_dialog);
              conference_relays_.erase(relay->upstream_dialog);
            }
          }
        });
      },
      upstream.content_type, upstream.body);
  conference_relays_[relay->client_dialog] = relay;
  conference_relays_[relay->upstream_dialog] = relay;
  response.deferred = true;
  return response;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.3.3: a conference event NOTIFY passed to the client, with the session URI
// replaced by the local alias.
void McServer::forward_conference(ConferenceRelay &relay, const std::string &state, std::vector<BodyPart> parts) {
  for (auto &part : parts)
    if (part.content_type == "application/conference-info+xml") {
      auto conference = parse_conference_info(part.body);
      if (!conference.session_uri.empty()) conference.session_uri = relay.alias;
      conference.mcvideo = svc_.service == Service::mcvideo;
      part.body = conference_info_xml(conference);
    }
  const auto boundary = "mcx-" + random_id();
  try {
    const auto [type, body] = message_body(parts, boundary);
    sip_.notify(relay.client_dialog, "conference", state, type, body);
  } catch (const std::exception &error) {
    event("conference_relay_failed", {{"reason", error.what()}});
  }
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.3.3: an in-dialog request of a relayed conference event subscription; the peer's
// NOTIFY is passed on (held until the subscription is accepted), the client's refresh answered here.
SipResponse McServer::relay_conference(const SipMessage &message, const std::shared_ptr<ConferenceRelay> &relay,
                                       bool from_peer) {
  SipResponse response;
  response.status_code = 200;
  if (!from_peer || message.method != "NOTIFY" || message.dialog_id != relay->upstream_dialog) {
    // The client's refresh or removal is answered here (RFC 6665 section 4.2.1.1: with the duration it lasts).
    if (message.method == "SUBSCRIBE") {
      const auto expires = refreshed_expires(message);
      if (!expires) {
        response.status_code = 400;
        return response;
      }
      response.headers = {{"Expires", std::to_string(*expires)}};
    }
    return response;
  }
  const auto state = std::string(get_header(message.headers, "Subscription-State"));
  if (!relay->accepted) {
    relay->pending.emplace_back(state, message.parts);
    return response;
  }
  forward_conference(*relay, state, message.parts);
  if (state.starts_with("terminated")) {
    conference_relays_.erase(relay->client_dialog);
    conference_relays_.erase(relay->upstream_dialog);
  }
  return response;
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 4.3.3.1 and 14.2.7: the SSRC [ssrc] of a floor control packet from one side of a relay
// ([from_client]: the client). With multiplexing (the other side's SDP has "mc_floor_ssrc") the side sends with the
// SSRC the other side allocated, which the SDP checks covered (relay_floor_ssrc_refused): passed. Without, the side
// sends with its own SSRC: the one learned from its first packet (any other is refused), or, before that, one to
// learn, refused when it is the SSRC of the opposite direction or, where floor control is protected, one already
// used under either key the packet passes ([source_key], under which it arrives, and [target_key], under which this
// server sends it on: TS 33.180 clauses 9.4.2 and 9.4.5) for another stream, or one of another call or relay under
// way (floor_ssrcs_in_use): a new stream on it would repeat SRTCP IVs (RFC 7714 sections 8.4 and 9.4).
McServer::RelayFloorSsrc McServer::relay_floor_ssrc(const Relay &relay, bool from_client, std::uint32_t ssrc,
                                                    const ProtectedCall *source_key, const ProtectedCall *target_key) {
  const auto &receiving = from_client ? relay.peer_remote : relay.client_remote;
  const auto &sending = from_client ? relay.client_remote : relay.peer_remote;
  if (!receiving || receiving->control != MediaControl::floor || receiving->floor_ssrc) return RelayFloorSsrc::pass;
  const auto seen = from_client ? relay.client_seen_ssrc : relay.peer_seen_ssrc;
  if (seen) return ssrc == seen ? RelayFloorSsrc::pass : RelayFloorSsrc::refused;
  // The opposite direction sends with the SSRC this side allocated, or without multiplexing with its own, once seen.
  const auto seen_opposite = from_client ? relay.peer_seen_ssrc : relay.client_seen_ssrc;
  const auto opposite_ssrc = sending && sending->floor_ssrc ? sending->floor_ssrc : seen_opposite;
  const auto opposite = opposite_ssrc ? std::optional(opposite_ssrc) : std::nullopt;
  const auto refused_under = [&](const ProtectedCall *keys) {
    return floor_ssrc_refused(ssrc, opposite, std::nullopt, keys, floor_ssrcs_in_use(keys, nullptr, &relay));
  };
  if (!ssrc || refused_under(target_key) || (source_key && refused_under(source_key))) {
    event("relay_floor_ssrc_refused", {{"user_id", relay.user},
                                       {"ssrc", ssrc},
                                       {"from", from_client ? "client" : "peer"},
                                       {"multiplexing", false},
                                       {"opposite", opposite == ssrc}});
    return RelayFloorSsrc::refused;
  }
  return RelayFloorSsrc::learn;
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.4.2 and 6.4.3 (TS 24.581 clauses 6.4.2 and 6.4.3): the participating function
// passes floor (transmission) control messages and RTP media between the client and the peer.
void McServer::relay_packets(Relay &relay, RelayStream stream) {
  const bool floor = stream == RelayStream::floor;
  auto &socket = floor ? relay.floor : stream == RelayStream::video ? relay.video : relay.audio;
  if (!socket) return;

  // A video burst is one picture in several packets (RFC 6184), as at a leg.
  const int burst = stream == RelayStream::video ? 128 : 32;
  for (int index = 0; index < burst; ++index) {
    // A call over a pre-established session gives the session's sockets back as it ends, which a call control
    // message read here can do (pre_session_relay_control).
    if (!socket) break;
    auto datagram = socket->receive();
    if (!datagram) break;
    if (pre_session_relay_stun(relay, stream, *datagram)) continue;
    if (!relay.client_remote || !relay.peer_remote || relay.ended) continue;
    const auto &client = *relay.client_remote, &remote = *relay.peer_remote;
    if (stream == RelayStream::video && (!client.video || !remote.video)) {
      status_["relay_dropped"] = status_.value("relay_dropped", 0u) + 1;
      continue;
    }
    const auto port = [stream](const MediaDescription &media) -> std::uint16_t {
      return stream == RelayStream::floor   ? media.floor_port
             : stream == RelayStream::video ? media.video->port
                                            : media.audio_port;
    };
    const auto &client_address = floor ? client.floor_address : client.address,
               &remote_address = floor ? remote.floor_address : remote.address;
    // TS 33.180 clauses 9.4.2 and 9.4.5: in a protected call the floor control between the
    // client and this server is under the client's CSK, and between this server and
    // the peer under their SPK. Speech and video are protected end to end and pass unchanged.
    ProtectedCall *csk = nullptr, *spk = nullptr;
    if (floor && client.protected_media) {
      const auto *user = by_id(relay.user);
      const auto peer = peers_.find(relay.peer);
      csk = user ? user->protection.get() : nullptr;
      spk = peer != peers_.end() ? peer->second.spk.get() : nullptr;
      if (!csk || !spk) {
        status_["relay_dropped"] = status_.value("relay_dropped", 0u) + 1;
        continue;
      }
    }
    // TS 24.380 clauses 4.3.3.1 and 14.2.7: without multiplexing a side sends floor control with its own SSRC, which
    // the relay checks before the packet gets an SRTCP context, and learns once the packet passed (relay_floor_ssrc).
    std::uint32_t learning = 0;
    const auto learn_refused = [&](bool from_client) {
      if (!floor || datagram->bytes.size() < 8) return false;
      const auto ssrc = wire_ssrc(datagram->bytes, true);
      const auto outcome = relay_floor_ssrc(relay, from_client, ssrc, from_client ? csk : spk, from_client ? spk : csk);
      if (outcome == RelayFloorSsrc::learn) learning = ssrc;
      return outcome == RelayFloorSsrc::refused;
    };
    try {
      if (UdpSocket::matches(datagram->source, client_address, port(client))) {
        // Over a pre-established session the client's call control messages stay here (TS 24.380 clause 4.1.2.1).
        if (floor && !relay.pre_session.empty() && !csk && pre_session_relay_control(relay, datagram->bytes, false))
          continue;
        if (learn_refused(true)) throw std::runtime_error("floor SSRC refused");
        auto plain = csk ? csk->unprotect_floor(datagram->bytes) : datagram->bytes;
        if (floor && !relay.pre_session.empty() && csk && pre_session_relay_control(relay, plain, true)) continue;
        if (floor && refuse_remote_request(relay, *socket, plain, csk)) continue;
        // TS 24.380 clause 14.2.7: over a session the client sends with the SSRC of the session's answer; the
        // controlling function expects the one of its SDP.
        const bool resigned = floor && !relay.pre_session.empty() && set_floor_ssrc(plain, remote.floor_ssrc);
        socket->send(csk ? spk->protect_floor(plain) : resigned ? plain : datagram->bytes, remote_address,
                     port(remote));
        if (learning) relay.client_seen_ssrc = learning;
      } else if (UdpSocket::matches(datagram->source, remote_address, port(remote))) {
        if (learn_refused(false)) throw std::runtime_error("floor SSRC refused");
        socket->send(csk ? csk->protect_floor(spk->unprotect_floor(datagram->bytes)) : datagram->bytes, client_address,
                     port(client));
        if (learning) relay.peer_seen_ssrc = learning;
      } else {
        status_["relay_dropped"] = status_.value("relay_dropped", 0u) + 1;
        continue;
      }
    } catch (const std::exception &error) {
      status_["relay_refused"] = status_.value("relay_refused", 0u) + 1;
      event("relay_floor_refused", {{"user_id", relay.user}, {"reason", error.what()}});
      continue;
    }
    if (csk) status_["relay_rekeyed"] = status_.value("relay_rekeyed", 0u) + 1;
    status_["relay_forwarded"] = status_.value("relay_forwarded", 0u) + 1;
    if (stream == RelayStream::video) status_["relay_video_forwarded"] = status_.value("relay_video_forwarded", 0u) + 1;
  }
}

} // namespace mcx
