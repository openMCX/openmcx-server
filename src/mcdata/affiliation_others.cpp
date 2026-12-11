//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The affiliation of an MCData user as other users see and change it (member functions of DataServer): the
// subscriptions of authorised users to another user's affiliation status (TS 24.282 clauses 8.3.2.4 and 8.3.2.5), the
// change of another user's affiliations in mandatory mode (clause 8.3.2.3 steps 1 to 4) and the affiliation status
// change request in negotiated mode passed on to the target's client (clause 8.3.2.8). The decisions are those of the
// MCPTT and MCVideo servers (parts/affiliation_subscriptions.hpp); the authorisations are the MCData user profile's
// <allow-request-affiliated-groups> and <allow-request-to-affiliate-other-users> (TS 24.484 tables 10.3.2.7-5 and
// 10.3.2.7-6).
//
// A target served by another MCData server (TS 23.282 clause 6.4.3.1.2): the PUBLISH and the SUBSCRIBE are forwarded
// towards the terminating participating function serving it (clauses 8.3.2.9 and 8.3.2.10), with this function's PSI
// asserted, the target in <mcdata-request-uri> and the originating MCData ID in <mcdata-calling-user-id>; their
// responses, and for a subscription the NOTIFY requests and the responses to them, are forwarded back. The MESSAGE of
// negotiated mode, for which TS 24.282 has no originating procedure, goes the same way. Which server serves the
// target is out of the scope of TS 24.282 (NOTE 4 of both clauses): a participating-only server sends to its
// controlling server, which knows each user's participating server from its affiliations and requests and sends on
// to it (affiliation_route, as the MCPTT servers); the terminating participating function decides the authorisation
// (clauses 8.3.2.3 step 4, 8.3.2.4 step 4 and 8.3.2.8 step 3). A target no server is known to serve is answered 404
// (Not Found).
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 23.282 V19.10.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19), RFC 6665,
// RFC 3903.

#include "data_server.hpp"

namespace mcx {

namespace {
//------------------------------------------------------------------------------
// Helper: the Expires header field of a request, if present.
std::optional<std::string_view> expires_of(const SipMessage &request) {
  const auto value = get_header(request.headers, "Expires");
  return value.empty() ? std::nullopt : std::optional<std::string_view>(value);
}

//------------------------------------------------------------------------------
// Helper: a final response as it is forwarded back: its status, its Warning header fields and those named.
SipResponse forwarded_answer(const SipResponse &answer, std::initializer_list<const char *> names) {
  SipResponse reply;
  reply.status_code = answer.status_code;
  reply.reason = answer.reason;
  for (const auto &header : answer.headers)
    if (header.name == "Warning") reply.headers.push_back(header);
  for (const auto *name : names)
    if (const auto value = get_header(answer.headers, name); !value.empty())
      reply.headers.push_back({name, std::string(value)});
  return reply;
}
} // namespace

//------------------------------------------------------------------------------
// TS 24.282 clauses 8.3.2.9 and 8.3.2.10 (NOTE 4 of both leaves open how the server of the target is found): served
// here while its service authorisation lasts; else the participating server the controlling function knows it by
// (its affiliations and requests, split.cpp), or the controlling server of a participating-only server; never back to
// the server the request came from.
AffiliationRoute DataServer::affiliation_route_of(const std::string &target, const std::string &from_peer) {
  const auto *known = by_id(target);
  auto route = affiliation_route(known && known->peer.empty(), known ? known->peer : std::string{},
                                 participating_only() ? controller_ : std::string{}, from_peer);
  if (route.kind == AffiliationRoute::Kind::to_peer && !peers_.contains(route.peer))
    route = {AffiliationRoute::Kind::unknown, {}};
  return route;
}

//------------------------------------------------------------------------------
// TS 24.484 clause 10.3.2.7: the rights of the MCData user profile, in the servers' JSON form (the "mcdata" object of
// the user's record): "request_affiliated_groups" (<allow-request-affiliated-groups>, table 10.3.2.7-5) and
// "affiliate_others" (<allow-request-to-affiliate-other-users>, table 10.3.2.7-6). No profile: no right.
Json DataServer::mcdata_rights(const std::string &id) {
  try {
    return profile(id).value("mcdata", Json::object());
  } catch (const std::exception &) {
    return Json::object();
  }
}

//------------------------------------------------------------------------------
// Helper: TS 24.484 rights of the user record (server_features.hpp); false without a profile.
bool DataServer::profile_grants(const std::string &id, bool (*right)(const Json &)) {
  try {
    return right(profile(id));
  } catch (const std::exception &) {
    return false; // no user profile: no right
  }
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.4 (steps 1 to 5) for a served MCData ID other than the subscriber's (the originating MCData
// ID: a served user's, step 2, or the <mcdata-calling-user-id> of a SUBSCRIBE another server forwarded, step 3): the
// subscriber authorised (step 4, else 403: may_determine_affiliation), then 200 (OK) with the granted Expires (at most
// affiliation_subscription_max_s, a local choice) and the NOTIFY of the current state (clause 8.3.2.5) on this dialog.
// Expires 0 out of any dialog fetches the current state (clause 8.2.3 step 5): one final NOTIFY, and nothing is kept.
// A target served elsewhere: clause 8.3.2.10 (relay_affiliation_subscribe); one no server is known to serve: 404.
SipResponse DataServer::other_affiliation_subscribe(const SipMessage &request, const std::string &subscriber,
                                                    const std::string &served, const std::string &from_peer) {
  const auto expires = affiliation_subscription_expires(expires_of(request));
  if (!expires) return reject(400, "", subscriber, "affiliation-subscription");
  const auto refused = [&](int status) {
    Json fields{{"user_id", subscriber}, {"target", served}, {"status", status}};
    if (!from_peer.empty()) fields["server"] = from_peer;
    event("mcdata_affiliation_subscription_rejected", fields);
    return reject(status, "", subscriber, "affiliation-subscription");
  };
  const auto route = affiliation_route_of(served, from_peer);
  if (route.kind == AffiliationRoute::Kind::to_peer) {
    const auto *client = from_peer.empty() ? by_id(subscriber) : nullptr;
    return relay_affiliation_subscribe(request, subscriber, served, route.peer, *expires,
                                       client ? client->sip : std::string{});
  }
  if (route.kind == AffiliationRoute::Kind::unknown) return refused(404);
  const bool authorised = may_determine_affiliation(mcdata_rights(subscriber));
  if (const auto status = affiliation_subscribe_status(served, subscriber, authorised); status != 200)
    return refused(status);
  SipResponse response;
  response.status_code = 200;
  response.headers = {{"Expires", std::to_string(*expires)}};
  const auto dialog = request.dialog_id;
  if (!from_peer.empty()) peer_affiliation_dialogs_.insert(dialog);
  if (*expires == 0) {
    event("mcdata_affiliation_fetched", {{"user_id", subscriber}, {"target", served}});
    pending_.push_back([this, served, subscriber, dialog] {
      if (const auto *user = by_id(served))
        notify_other_affiliation(dialog, *user, subscriber, {}, "terminated;reason=timeout");
      peer_affiliation_dialogs_.erase(dialog);
    });
    return response;
  }
  other_affiliation_subscriptions_.add(dialog, served, subscriber,
                                       std::time(nullptr) + static_cast<std::int64_t>(*expires));
  Json fields{{"user_id", subscriber}, {"target", served}, {"expires", *expires}};
  if (!from_peer.empty()) fields["server"] = from_peer;
  event("mcdata_affiliation_subscription_accepted", fields);
  pending_.push_back([this, served, subscriber, dialog, seconds = *expires] {
    if (const auto *user = by_id(served))
      notify_other_affiliation(dialog, *user, subscriber, {}, "active;expires=" + std::to_string(seconds));
  });
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.4 at the terminating participating function (steps 1 and 3: the served MCData ID in
// <mcdata-request-uri>, the originating one in <mcdata-calling-user-id>), or clause 8.3.2.10 again at a server
// between the two: a SUBSCRIBE for the affiliation status of a user that another MCData server forwarded, or a
// SUBSCRIBE in the dialog of such a subscription.
SipResponse DataServer::peer_affiliation_subscribe(const SipMessage &request, const std::string &peer) {
  SipResponse response;
  if (other_affiliation_resubscribe(request, response)) return response;
  const auto *info_part = part(request, mcdata::info_mime);
  if (!info_part) return reject(403, "", {}, "affiliation-subscription");
  const auto info = mcdata::parse_info(info_part->body);
  if (info.request_uri.empty() || info.calling_user.empty())
    return reject(403, "", info.calling_user, "affiliation-subscription");
  return other_affiliation_subscribe(request, info.calling_user, info.request_uri, peer);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.10 step 3: the SUBSCRIBE generated from the received one: the Request-URI the PSI of the
// server towards the target (3a), this function's PSI asserted (3b), the mcdata-info with the target and the
// originating MCData ID (3c), and the other signalling elements (3d: the other bodies, Expires, Accept, the ICSI).
// Last paragraph: the final response goes back; so do, for the duration of the subscription, the NOTIFY requests and
// the responses to them (relayed_affiliation_notify), and the subscriber's SUBSCRIBE requests in its dialog go on
// (relayed_affiliation_resubscribe). `client`: the public user identity of the subscriber's client, when this is the
// originating participating function.
SipResponse DataServer::relay_affiliation_subscribe(const SipMessage &request, const std::string &originator,
                                                    const std::string &target, const std::string &peer,
                                                    std::uint64_t expires, const std::string &client) {
  mcdata::Info info;
  info.request_uri = target;
  info.calling_user = originator;
  std::vector<BodyPart> parts{{std::string(mcdata::info_mime), mcdata::info_xml(info)}};
  for (const auto &body : parts_of(request))
    if (body.content_type != mcdata::info_mime && body.content_type != signed_mime) parts.push_back(body);
  const auto [type, body] = message_body(parts, "mcdata-" + random_id());
  const auto accept = get_header(request.headers, "Accept");
  auto relay = std::make_shared<SubscriptionRelay>();
  relay->downstream_dialog = request.dialog_id;
  relay->peer = peer;
  relay->originator = originator;
  relay->target = target;
  relay->client = client;
  relay->upstream_dialog = sip_.subscribe(
      peers_.at(peer).service_uri, "presence", static_cast<unsigned>(expires),
      towards_peer(peer, {{"P-Asserted-Service", mcdata::icsi},
                          {"Accept", accept.empty() ? std::string("application/pidf+xml") : std::string(accept)}}),
      [this, weak = std::weak_ptr<SubscriptionRelay>(relay), id = request.transaction_id](const SipResponse &answer) {
        if (answer.status_code < 200) return;
        pending_.push_back([this, weak, id, answer] {
          sip_.respond(id, forwarded_answer(answer, {"Expires", "Min-Expires"}));
          const auto held = weak.lock();
          if (!held) return;
          event("mcdata_affiliation_subscription_relay_answered", {{"user_id", held->originator},
                                                                   {"target", held->target},
                                                                   {"server", held->peer},
                                                                   {"status", answer.status_code}});
          if (answer.status_code >= 300) return end_subscription_relay(held, false);
          held->accepted = true;
          for (const auto &notification : std::exchange(held->pending, {}))
            forward_affiliation_notify(held, notification);
        });
      },
      type, body);
  subscription_relays_[relay->downstream_dialog] = relay;
  subscription_relays_[relay->upstream_dialog] = relay;
  event("mcdata_affiliation_subscription_relayed", {{"user_id", originator}, {"target", target}, {"server", peer}});
  SipResponse response;
  response.deferred = true;
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.10, last paragraph: a NOTIFY of the server the subscription was forwarded to goes on to the
// subscriber (held until the subscriber's SUBSCRIBE is answered); the response to it goes back.
SipResponse DataServer::relayed_affiliation_notify(const SipMessage &request,
                                                   const std::shared_ptr<SubscriptionRelay> &relay) {
  SubscriptionRelay::Held held;
  held.state = std::string(get_header(request.headers, "Subscription-State"));
  held.transaction = request.transaction_id;
  for (const auto &body : parts_of(request))
    if (body.content_type != signed_mime && !body.body.empty()) held.parts.push_back(body);
  if (relay->accepted)
    pending_.push_back([this, relay, held] { forward_affiliation_notify(relay, held); });
  else
    relay->pending.push_back(std::move(held));
  SipResponse response;
  response.deferred = true;
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.10, last paragraph: one NOTIFY on to the subscriber: to its client with the XML encrypted
// under the client's CSK (clause 6.5.2, as send_affiliation_notify; never in the clear when that CSK may no longer be
// used), to another server protected as any body to it. The subscriber's response goes back to the notifier; a
// NOTIFY that cannot be sent on is answered 481, which ends the subscription at the notifier (RFC 6665 section
// 4.2.2). A "terminated" one ends the forwarding.
void DataServer::forward_affiliation_notify(const std::shared_ptr<SubscriptionRelay> &relay,
                                            const SubscriptionRelay::Held &held) {
  const bool last = held.state.starts_with("terminated");
  try {
    auto parts = held.parts;
    if (!relay->client.empty() && !parts.empty()) {
      require_csk_in_use(relay->client, parts);
      parts = encrypt_xml(xml_key(relay->client), std::move(parts));
    }
    const auto [type, body] =
        parts.empty() ? std::pair<std::string, std::string>{} : message_body(parts, "mcdata-" + random_id());
    sip_.notify(relay->downstream_dialog, "presence", held.state, type, body, {},
                [this, id = held.transaction](const SipResponse &answer) {
                  if (answer.status_code < 200) return;
                  SipResponse reply;
                  reply.status_code = answer.status_code;
                  reply.reason = answer.reason;
                  pending_.push_back([this, id, reply] { sip_.respond(id, reply); });
                });
  } catch (const std::exception &error) {
    event("mcdata_affiliation_notify_not_relayed",
          {{"user_id", relay->originator}, {"target", relay->target}, {"reason", error.what()}});
    SipResponse reply;
    reply.status_code = 481;
    sip_.respond(held.transaction, reply);
    return end_subscription_relay(relay, false);
  }
  event("mcdata_affiliation_notify_relayed",
        {{"user_id", relay->originator}, {"target", relay->target}, {"server", relay->peer}, {"state", held.state}});
  if (last) end_subscription_relay(relay, false);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.10 with RFC 6665 section 4.2.1.2: the subscriber's SUBSCRIBE in the dialog of a forwarded
// subscription (a refresh, or Expires 0 to end it) goes on in the dialog with the server it was forwarded to, and its
// response comes back; the NOTIFY that follows is forwarded as any other.
SipResponse DataServer::relayed_affiliation_resubscribe(const SipMessage &request,
                                                        const std::shared_ptr<SubscriptionRelay> &relay) {
  std::vector<SipHeader> headers{
      {"Event", "presence"}, {"Accept", "application/pidf+xml"}, {"P-Asserted-Service", mcdata::icsi}};
  if (const auto expires = get_header(request.headers, "Expires"); !expires.empty())
    headers.push_back({"Expires", std::string(expires)});
  sip_.request_in_dialog(relay->upstream_dialog, "SUBSCRIBE", "", "", headers,
                         [this, id = request.transaction_id](const SipResponse &answer) {
                           if (answer.status_code < 200) return;
                           pending_.push_back([this, id, reply = forwarded_answer(answer, {"Expires", "Min-Expires"})] {
                             sip_.respond(id, reply);
                           });
                         });
  event("mcdata_affiliation_resubscription_relayed",
        {{"user_id", relay->originator}, {"target", relay->target}, {"server", relay->peer}});
  SipResponse response;
  response.deferred = true;
  return response;
}

//------------------------------------------------------------------------------
// Helper: a forwarded subscription is forgotten under both its dialogs; `unsubscribe`: the subscriber is gone (its
// binding ended, a NOTIFY to it failed), so the subscription is ended at the server it was forwarded to (Expires 0).
void DataServer::end_subscription_relay(const std::shared_ptr<SubscriptionRelay> &relay, bool unsubscribe) {
  subscription_relays_.erase(relay->downstream_dialog);
  subscription_relays_.erase(relay->upstream_dialog);
  if (!unsubscribe) return;
  try {
    sip_.request_in_dialog(relay->upstream_dialog, "SUBSCRIBE", "", "",
                           {{"Event", "presence"},
                            {"Expires", "0"},
                            {"Accept", "application/pidf+xml"},
                            {"P-Asserted-Service", mcdata::icsi}});
  } catch (const std::exception &error) {
    event("mcdata_affiliation_subscription_relay_end_failed",
          {{"user_id", relay->originator}, {"target", relay->target}, {"reason", error.what()}});
  }
}

//------------------------------------------------------------------------------
// RFC 6665 section 4.2.1.2: a SUBSCRIBE in the dialog of a subscription to another user's status refreshes it (the
// Expires asked for, at most the longest), or with Expires 0 ends it; either way a NOTIFY with the current state
// follows.
bool DataServer::other_affiliation_resubscribe(const SipMessage &request, SipResponse &response) {
  // TS 24.282 clause 8.3.2.10: in the dialog of a subscription forwarded to another server.
  if (const auto relay = subscription_relays_.find(request.dialog_id);
      relay != subscription_relays_.end() && relay->second->downstream_dialog == request.dialog_id) {
    response = relayed_affiliation_resubscribe(request, relay->second);
    return true;
  }
  const auto *held = other_affiliation_subscriptions_.find(request.dialog_id);
  if (!held) return false;
  const auto expires = affiliation_subscription_expires(expires_of(request));
  if (!expires) {
    response.status_code = 400;
    return true;
  }
  const auto served = held->served, subscriber = held->subscriber, dialog = request.dialog_id;
  response.status_code = 200;
  response.headers = {{"Expires", std::to_string(*expires)}};
  if (*expires == 0)
    other_affiliation_subscriptions_.erase(dialog);
  else
    other_affiliation_subscriptions_.add(dialog, served, subscriber,
                                         std::time(nullptr) + static_cast<std::int64_t>(*expires));
  event(*expires ? "mcdata_affiliation_resubscribed" : "mcdata_affiliation_unsubscribed",
        {{"user_id", subscriber}, {"target", served}});
  pending_.push_back([this, served, subscriber, dialog, seconds = *expires] {
    if (const auto *user = by_id(served))
      notify_other_affiliation(dialog, *user, subscriber, {},
                               seconds ? "active;expires=" + std::to_string(seconds) : "terminated;reason=timeout");
    if (!seconds) peer_affiliation_dialogs_.erase(dialog);
  });
  return true;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.5: the NOTIFY of the served user's affiliation status (clause 8.4.1, with the handled p-id of
// step 3d when a PUBLISH caused it), its XML encrypted for the subscriber's client (TS 24.282 clause 6.5.2, TS 33.180
// clause 9.3). TS 33.180 annex E.6.10: with that client's CSK past its Expiry time it is not sent (never in the clear).
// Without a recipient the subscription is another MCData server's (clause 8.3.2.10): the body is protected as any
// body to that server (the SIP engine's body filter).
void DataServer::send_affiliation_notify(const std::string &dialog, const User &served, const std::string &recipient,
                                         const std::string &publication, const std::string &state) {
  const auto affiliation = affiliation_status(mcdata_service, served, publication);
  const std::vector<BodyPart> clear{{"application/pidf+xml", affiliation_xml(affiliation, true)}};
  if (!recipient.empty()) try {
      require_csk_in_use(recipient, clear);
    } catch (const CskExpired &error) {
      return csk_expired_not_sent(served.id, "affiliation notification", error);
    }
  sip_.notify(dialog, "presence", state, "application/pidf+xml",
              recipient.empty() ? clear.front().body : encrypt_xml(xml_key(recipient), clear).front().body);
  Json fields{{"user_id", served.id},
              {"groups", served.groups},
              {"p_id", publication},
              {"terminated", state.starts_with("terminated")}};
  if (recipient != served.sip) {
    fields["subscriber"] = recipient.empty() ? "another MCData server" : recipient;
    fields["state"] = state;
  }
  event("mcdata_affiliation_notified", fields);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.5 on the dialog of a subscription to another user's status: to the client of a subscriber
// served here, or to the server that forwarded the subscription (peer_affiliation_dialogs_). A subscriber that is
// neither (its binding is gone) gets nothing: the status is never sent in the clear on a client's dialog.
void DataServer::notify_other_affiliation(const std::string &dialog, const User &served, const std::string &subscriber,
                                          const std::string &publication, const std::string &state) {
  try {
    if (peer_affiliation_dialogs_.contains(dialog)) return send_affiliation_notify(dialog, served, {}, publication, state);
    if (const auto *recipient = by_id(subscriber); recipient && recipient->peer.empty())
      send_affiliation_notify(dialog, served, recipient->sip, publication, state);
  } catch (const std::exception &error) {
    event("mcdata_affiliation_notify_not_sent",
          {{"user_id", served.id}, {"subscriber", subscriber}, {"state", state}, {"reason", error.what()}});
  }
}

//------------------------------------------------------------------------------
// TS 23.280 clause 10.8 with RFC 6665 section 4.2.2: when a user's binding goes, the subscriptions it holds to other
// users' status end with "rejected" (its authorisation is gone), notified while its client's keys are still known.
void DataServer::end_other_affiliation_subscriptions(const User &user) {
  for (const auto &dialog : other_affiliation_subscriptions_.of_subscriber(user.id)) {
    // A subscription another server holds for a user of this name ends at that server's request.
    if (peer_affiliation_dialogs_.contains(dialog)) continue;
    const auto *held = other_affiliation_subscriptions_.find(dialog);
    if (const auto *served = held ? by_id(held->served) : nullptr)
      send_affiliation_notify(dialog, *served, user.sip, {}, "terminated;reason=rejected");
    other_affiliation_subscriptions_.erase(dialog);
  }
  // TS 24.282 clause 8.3.2.10: those forwarded to another server for this user's client end there (Expires 0).
  std::vector<std::shared_ptr<SubscriptionRelay>> forwarded;
  for (const auto &[dialog, relay] : subscription_relays_)
    if (dialog == relay->downstream_dialog && !relay->client.empty() && relay->originator == user.id)
      forwarded.push_back(relay);
  for (const auto &relay : forwarded) end_subscription_relay(relay, true);
}

//------------------------------------------------------------------------------
// RFC 6665 section 4.2.2: once a second, the subscriptions to other users' status whose duration is over end with a
// final NOTIFY, reason "timeout".
void DataServer::affiliation_subscription_tick(std::uint64_t now) {
  if (other_affiliation_subscriptions_.size() == 0 || now < affiliation_next_check_) return;
  affiliation_next_check_ = now + 1000;
  for (const auto &dialog : other_affiliation_subscriptions_.expired(std::time(nullptr))) {
    const auto *held = other_affiliation_subscriptions_.find(dialog);
    if (const auto *served = held ? by_id(held->served) : nullptr)
      notify_other_affiliation(dialog, *served, held->subscriber, {}, "terminated;reason=timeout");
    other_affiliation_subscriptions_.erase(dialog);
    peer_affiliation_dialogs_.erase(dialog);
  }
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.3 steps 1 to 4: the served MCData ID is the <mcdata-request-uri> (step 1), the originating
// one the sender's (step 2, the asserted identity's: `own` is that served user) or the <mcdata-calling-user-id> of a
// PUBLISH another server forwarded (step 3). Another user's affiliations change only for an originating user with
// <allow-request-to-affiliate-other-users> (step 4: "authorized to modify affiliation status of the served MCData ID"
// names no element; the element of negotiated mode is taken, as by the MCPTT server), else 403; a target not served
// here is answered 404 (one served elsewhere was forwarded before, clause 8.3.2.9).
std::optional<SipResponse> DataServer::affiliation_target(const mcdata::Info &info, const std::string &originator,
                                                          User *own, User *&served) {
  served = own;
  if (own && info.request_uri == originator) return std::nullopt;
  const auto refused = [&](int status) {
    event("mcdata_affiliation_change_rejected",
          {{"user_id", originator}, {"target", info.request_uri}, {"status", status}});
    return reject(status, "", originator, "affiliation");
  };
  // A user is served by one server: another server's PUBLISH is never the target's own.
  if (info.request_uri.empty() || info.request_uri == originator) return refused(403);
  served = by_id(info.request_uri);
  if (!served || !served->peer.empty()) return refused(404);
  const bool authorised = may_request_affiliation(mcdata_rights(originator));
  if (const auto status = affiliation_publish_status(info.request_uri, originator, authorised); status != 200)
    return refused(status);
  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.9 step 3: the PUBLISH generated from the received one: the Request-URI the PSI of the server
// towards the target (3a), this function's PSI asserted (3b), the mcdata-info with the target and the originating
// MCData ID (3c), and the other signalling elements (3d: the PIDF, Event, Expires, SIP-If-Match, the ICSI). Last
// paragraph: the final response is forwarded back.
SipResponse DataServer::forward_affiliation_publish(const SipMessage &request, const std::string &originator,
                                                    mcdata::Info info, const std::string &peer) {
  const auto target = info.request_uri;
  info.calling_user = originator;
  info.client_id.clear();
  info.access_token.clear();
  std::vector<BodyPart> parts{{std::string(mcdata::info_mime), mcdata::info_xml(info)}};
  for (const auto &body : parts_of(request))
    if (body.content_type != mcdata::info_mime && body.content_type != signed_mime) parts.push_back(body);
  const auto [type, body] = message_body(parts, "mcdata-" + random_id());
  std::vector<SipHeader> headers{{"Event", "presence"}, {"P-Asserted-Service", mcdata::icsi}};
  for (const auto *name : {"Expires", "SIP-If-Match"})
    if (const auto value = get_header(request.headers, name); !value.empty())
      headers.push_back({name, std::string(value)});
  event("mcdata_affiliation_change_relayed", {{"user_id", originator}, {"target", target}, {"server", peer}});
  sip_.request("PUBLISH", peers_.at(peer).service_uri, type, body, towards_peer(peer, std::move(headers)),
               [this, id = request.transaction_id, originator, target, peer](const SipResponse &answer) {
                 if (answer.status_code < 200) return;
                 event("mcdata_affiliation_change_relay_answered",
                       {{"user_id", originator}, {"target", target}, {"server", peer}, {"status", answer.status_code}});
                 pending_.push_back(
                     [this, id, reply = forwarded_answer(answer, {"Expires", "Min-Expires", "SIP-ETag"})] {
                       sip_.respond(id, reply);
                     });
               });
  SipResponse response;
  response.deferred = true;
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.3 at the terminating participating function (steps 1 and 3: the served MCData ID in
// <mcdata-request-uri>, the originating one in <mcdata-calling-user-id>), or clause 8.3.2.9 again at a server between
// the two: a PUBLISH changing a user's affiliations that another MCData server forwarded.
SipResponse DataServer::peer_affiliation_publish(const SipMessage &request, const std::string &peer) {
  const auto *info_part = part(request, mcdata::info_mime);
  if (!info_part) return reject(403, "", {}, "affiliation");
  const auto info = mcdata::parse_info(info_part->body);
  if (info.request_uri.empty() || info.calling_user.empty()) return reject(403, "", info.calling_user, "affiliation");
  const auto route = affiliation_route_of(info.request_uri, peer);
  if (route.kind == AffiliationRoute::Kind::to_peer)
    return forward_affiliation_publish(request, info.calling_user, info, route.peer);
  if (route.kind == AffiliationRoute::Kind::unknown) {
    event("mcdata_affiliation_change_rejected",
          {{"user_id", info.calling_user}, {"target", info.request_uri}, {"status", 404}, {"server", peer}});
    return reject(404, "", info.calling_user, "affiliation");
  }
  return change_affiliations(request, info, info.calling_user, nullptr);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.4.1: whether the PIDF of a PUBLISH from another server indicates per-group affiliation
// information (clause 8.3.2.6: of the user in <mcdata-calling-user-id>, for the server owning the group) rather than
// per-user (clauses 8.3.2.3 and 8.3.2.9): its <affiliation> elements name clients, not groups, or, with none (a
// de-affiliation), its <tuple> is the user's rather than a client's. A PUBLISH without a PIDF de-affiliates another
// user from every group (clause 8.2.2 NOTE 1).
bool DataServer::per_group_affiliation(const SipMessage &request, const std::string &user) {
  for (const auto &body : request.parts)
    if (body.content_type == "application/pidf+xml") try {
        const auto document = parse_group_affiliation(body.body);
        return !document.clients.empty() || document.user_id == user;
      } catch (const std::exception &) {
        return false;
      }
  return false;
}

//------------------------------------------------------------------------------
// TS 24.282 annex D.3: a request carrying an application/vnd.3gpp.mcdata-affiliation-command+xml body.
bool DataServer::is_affiliation_command(const SipMessage &request) {
  const auto mime = affiliation_command_mime(mcdata_service);
  const auto parts = parts_of(request);
  return std::any_of(parts.begin(), parts.end(), [&](const BodyPart &body) { return body.content_type == mime; });
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.8: an affiliation status change request in negotiated mode (clause 8.2.4) for the target in
// <mcdata-request-uri>, from a served user or (`from_peer`) forwarded by another MCData server with the originating
// MCData ID in <mcdata-calling-user-id> (steps 1 and 2). TS 24.282 has no procedure of the originating participating
// function for this MESSAGE: as clause 8.3.2.9 for the PUBLISH, the originating MCData ID is the sender's and goes on
// in <mcdata-calling-user-id>, and for a target served elsewhere the MESSAGE goes on towards its server with this
// function's PSI asserted, its final response coming back. The target served here: step 3: the originating user must
// have <allow-request-to-affiliate-other-users> (else 403); steps 4 and 5: the MESSAGE goes on to the public user
// identity bound to the target, with an Accept-Contact requiring the MCData ICSI; its service information names the
// target and the originating user, the affiliation command is unchanged, and the client's final response comes back.
// A target no server is known to serve: 404.
SipResponse DataServer::negotiated_affiliation(const SipMessage &request, const std::string &from_peer) {
  std::string originator;
  if (from_peer.empty()) {
    const auto asserted = asserted_identity(request);
    const auto found = users_.find(asserted);
    if (asserted.empty() || asserted != request.from_uri || found == users_.end() ||
        found->second.expires <= std::time(nullptr))
      return reject(404, "141 user unknown to the participating function", asserted, "affiliation-request");
    originator = found->second.id;
  }
  const auto *info_part = part(request, mcdata::info_mime);
  if (!info_part) return reject(403, "", originator, "affiliation-request");
  auto info = mcdata::parse_info(info_part->body);
  if (!from_peer.empty()) originator = info.calling_user;
  const auto target = info.request_uri;
  const auto refused = [&](int status) {
    Json fields{{"user_id", originator}, {"target", target}, {"status", status}};
    if (!from_peer.empty()) fields["server"] = from_peer;
    event("mcdata_negotiated_affiliation_rejected", fields);
    return reject(status, "", originator, "affiliation-request");
  };
  if (target.empty() || originator.empty()) return refused(403);
  const auto route = affiliation_route_of(target, from_peer);
  if (route.kind == AffiliationRoute::Kind::unknown) return refused(404);

  info.calling_user = originator;
  info.client_id.clear();
  info.access_token.clear();
  std::vector<BodyPart> parts{{mcdata::info_mime, mcdata::info_xml(info)}};
  for (const auto &body : parts_of(request))
    if (body.content_type != mcdata::info_mime && body.content_type != signed_mime) parts.push_back(body);
  if (route.kind == AffiliationRoute::Kind::to_peer) {
    const auto [type, body] = message_body(parts, "mcdata-" + random_id());
    event("mcdata_negotiated_affiliation_relayed",
          {{"user_id", originator}, {"target", target}, {"server", route.peer}});
    sip_.request("MESSAGE", peers_.at(route.peer).service_uri, type, body,
                 towards_peer(route.peer, {{"P-Asserted-Service", mcdata::icsi}}),
                 [this, transaction = request.transaction_id, originator, target,
                  peer = route.peer](const SipResponse &answer) {
                   if (answer.status_code < 200) return;
                   event("mcdata_negotiated_affiliation_relay_answered",
                         {{"user_id", originator}, {"target", target}, {"server", peer}, {"status", answer.status_code}});
                   pending_.push_back(
                       [this, transaction, reply = forwarded_answer(answer, {})] { sip_.respond(transaction, reply); });
                 });
    SipResponse response;
    response.deferred = true;
    return response;
  }
  const auto *served = by_id(target);
  if (!served) return refused(404);
  if (!may_request_affiliation(mcdata_rights(originator))) return refused(403); // step 3
  try {
    parts = seal_for(served->sip, std::move(parts));
  } catch (const CskExpired &error) {
    csk_expired_not_sent(target, "affiliation request", error);
    return refused(480);
  }
  const auto [type, body] = message_body(parts, "mcdata-" + random_id());
  const std::vector<SipHeader> headers{
      {"Accept-Contact", "*;+g.3gpp.icsi-ref=\"" + url_encode(mcdata::icsi) + "\";require;explicit"}, // step 5
      {"P-Asserted-Service", mcdata::icsi}};
  event("mcdata_negotiated_affiliation_forwarded", {{"user_id", originator}, {"target", target}});
  sip_.request("MESSAGE", served->sip, type, body, headers,
               [this, transaction = request.transaction_id, originator, target](const SipResponse &answer) {
                 if (answer.status_code < 200) return;
                 SipResponse reply;
                 reply.status_code = answer.status_code;
                 reply.reason = answer.reason;
                 event("mcdata_negotiated_affiliation_answered",
                       {{"user_id", originator}, {"target", target}, {"status", answer.status_code}});
                 pending_.push_back([this, transaction, reply] { sip_.respond(transaction, reply); });
               });
  SipResponse response;
  response.deferred = true;
  return response;
}

} // namespace mcx
