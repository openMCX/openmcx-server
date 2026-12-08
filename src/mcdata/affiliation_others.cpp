//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The affiliation of an MCData user as other users see and change it (member functions of DataServer): the
// subscriptions of authorised users to another user's affiliation status (TS 24.282 clauses 8.3.2.4 and 8.3.2.5), the
// change of another user's affiliations in mandatory mode (clause 8.3.2.3 steps 1 to 4) and the affiliation status
// change request in negotiated mode passed on to the target's client (clause 8.3.2.8). The decisions are those of the
// MCPTT and MCVideo servers (parts/affiliation_subscriptions.hpp); the authorisations are the MCData user profile's
// <allow-request-affiliated-groups> and <allow-request-to-affiliate-other-users> (TS 24.484 tables 10.3.2.7-5 and
// 10.3.2.7-6). The MCData server serves every MCData user of the system, as originating and terminating participating
// function at once: the forwarding towards another MCData server of clauses 8.3.2.9 and 8.3.2.10 has no other server
// to go to, so a target that is not served here (not service authorised) is answered 404 (Not Found), as the MCPTT
// server answers a target no server serves.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19), RFC 6665, RFC 3903.

#include "data_server.hpp"

namespace mcx {

namespace {
//------------------------------------------------------------------------------
// Helper: the Expires header field of a request, if present.
std::optional<std::string_view> expires_of(const SipMessage &request) {
  const auto value = get_header(request.headers, "Expires");
  return value.empty() ? std::nullopt : std::optional<std::string_view>(value);
}
} // namespace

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
// TS 24.282 clause 8.3.2.4 (steps 1 to 5) for a served MCData ID other than the subscriber's: the target served here
// (else 404: clause 8.3.2.10 has no other server to forward to), the subscriber authorised (step 4, else 403:
// may_determine_affiliation), then 200 (OK) with the granted Expires (at most affiliation_subscription_max_s, a local
// choice) and the NOTIFY of the current state (clause 8.3.2.5) on this dialog. Expires 0 out of any dialog fetches the
// current state (clause 8.2.3 step 5): one final NOTIFY, and nothing is kept.
SipResponse DataServer::other_affiliation_subscribe(const SipMessage &request, const User &subscriber,
                                                    const std::string &served) {
  const auto expires = affiliation_subscription_expires(expires_of(request));
  if (!expires) return reject(400, "", subscriber.id, "affiliation-subscription");
  const auto refused = [&](int status) {
    event("mcdata_affiliation_subscription_rejected",
          {{"user_id", subscriber.id}, {"target", served}, {"status", status}});
    return reject(status, "", subscriber.id, "affiliation-subscription");
  };
  if (!by_id(served)) return refused(404);
  const bool authorised = may_determine_affiliation(mcdata_rights(subscriber.id));
  if (const auto status = affiliation_subscribe_status(served, subscriber.id, authorised); status != 200)
    return refused(status);
  SipResponse response;
  response.status_code = 200;
  response.headers = {{"Expires", std::to_string(*expires)}};
  const auto dialog = request.dialog_id;
  if (*expires == 0) {
    event("mcdata_affiliation_fetched", {{"user_id", subscriber.id}, {"target", served}});
    pending_.push_back([this, served, subscriber = subscriber.id, dialog] {
      const auto *user = by_id(served);
      const auto *recipient = by_id(subscriber);
      if (user && recipient) send_affiliation_notify(dialog, *user, recipient->sip, {}, "terminated;reason=timeout");
    });
    return response;
  }
  other_affiliation_subscriptions_.add(dialog, served, subscriber.id,
                                       std::time(nullptr) + static_cast<std::int64_t>(*expires));
  event("mcdata_affiliation_subscription_accepted",
        {{"user_id", subscriber.id}, {"target", served}, {"expires", *expires}});
  pending_.push_back([this, served, subscriber = subscriber.id, dialog, seconds = *expires] {
    const auto *user = by_id(served);
    const auto *recipient = by_id(subscriber);
    if (user && recipient)
      send_affiliation_notify(dialog, *user, recipient->sip, {}, "active;expires=" + std::to_string(seconds));
  });
  return response;
}

//------------------------------------------------------------------------------
// RFC 6665 section 4.2.1.2: a SUBSCRIBE in the dialog of a subscription to another user's status refreshes it (the
// Expires asked for, at most the longest), or with Expires 0 ends it; either way a NOTIFY with the current state
// follows.
bool DataServer::other_affiliation_resubscribe(const SipMessage &request, SipResponse &response) {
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
    const auto *user = by_id(served);
    const auto *recipient = by_id(subscriber);
    if (user && recipient)
      send_affiliation_notify(dialog, *user, recipient->sip, {},
                              seconds ? "active;expires=" + std::to_string(seconds) : "terminated;reason=timeout");
  });
  return true;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.5: the NOTIFY of the served user's affiliation status (clause 8.4.1, with the handled p-id of
// step 3d when a PUBLISH caused it), its XML encrypted for the subscriber's client (TS 24.282 clause 6.5.2, TS 33.180
// clause 9.3). TS 33.180 annex E.6.10: with that client's CSK past its Expiry time it is not sent (never in the clear).
void DataServer::send_affiliation_notify(const std::string &dialog, const User &served, const std::string &recipient,
                                         const std::string &publication, const std::string &state) {
  const auto affiliation = affiliation_status(mcdata_service, served, publication);
  const std::vector<BodyPart> clear{{"application/pidf+xml", affiliation_xml(affiliation, true)}};
  try {
    require_csk_in_use(recipient, clear);
  } catch (const CskExpired &error) {
    return csk_expired_not_sent(served.id, "affiliation notification", error);
  }
  sip_.notify(dialog, "presence", state, "application/pidf+xml", encrypt_xml(xml_key(recipient), clear).front().body);
  Json fields{{"user_id", served.id},
              {"groups", served.groups},
              {"p_id", publication},
              {"terminated", state.starts_with("terminated")}};
  if (recipient != served.sip) {
    fields["subscriber"] = recipient;
    fields["state"] = state;
  }
  event("mcdata_affiliation_notified", fields);
}

//------------------------------------------------------------------------------
// TS 23.280 clause 10.8 with RFC 6665 section 4.2.2: when a user's binding goes, the subscriptions it holds to other
// users' status end with "rejected" (its authorisation is gone), notified while its client's keys are still known.
void DataServer::end_other_affiliation_subscriptions(const User &user) {
  for (const auto &dialog : other_affiliation_subscriptions_.of_subscriber(user.id)) {
    const auto *held = other_affiliation_subscriptions_.find(dialog);
    if (const auto *served = held ? by_id(held->served) : nullptr)
      send_affiliation_notify(dialog, *served, user.sip, {}, "terminated;reason=rejected");
    other_affiliation_subscriptions_.erase(dialog);
  }
}

//------------------------------------------------------------------------------
// RFC 6665 section 4.2.2: once a second, the subscriptions to other users' status whose duration is over end with a
// final NOTIFY, reason "timeout".
void DataServer::affiliation_subscription_tick(std::uint64_t now) {
  if (other_affiliation_subscriptions_.size() == 0 || now < affiliation_next_check_) return;
  affiliation_next_check_ = now + 1000;
  for (const auto &dialog : other_affiliation_subscriptions_.expired(std::time(nullptr))) {
    const auto *held = other_affiliation_subscriptions_.find(dialog);
    const auto *served = held ? by_id(held->served) : nullptr;
    const auto *subscriber = held ? by_id(held->subscriber) : nullptr;
    if (served && subscriber)
      send_affiliation_notify(dialog, *served, subscriber->sip, {}, "terminated;reason=timeout");
    other_affiliation_subscriptions_.erase(dialog);
  }
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.3 steps 1 to 4: the served MCData ID is the <mcdata-request-uri> (step 1), the originating
// one the sender's (step 2, the asserted identity's). Another user's affiliations change only for a sender with
// <allow-request-to-affiliate-other-users> (step 4: "authorized to modify affiliation status of the served MCData ID"
// names no element; the element of negotiated mode is taken, as by the MCPTT server), else 403; a target not served
// here is answered 404 (clause 8.3.2.9 has no other MCData server to forward to).
std::optional<SipResponse> DataServer::affiliation_target(const mcdata::Info &info, User &sender, User *&served) {
  served = &sender;
  if (info.request_uri == sender.id) return std::nullopt;
  const auto refused = [&](int status) {
    event("mcdata_affiliation_change_rejected",
          {{"user_id", sender.id}, {"target", info.request_uri}, {"status", status}});
    return reject(status, "", sender.id, "affiliation");
  };
  if (info.request_uri.empty()) return refused(403);
  served = by_id(info.request_uri);
  if (!served) return refused(404);
  const bool authorised = may_request_affiliation(mcdata_rights(sender.id));
  if (const auto status = affiliation_publish_status(info.request_uri, sender.id, authorised); status != 200)
    return refused(status);
  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.282 annex D.3: a request carrying an application/vnd.3gpp.mcdata-affiliation-command+xml body.
bool DataServer::is_affiliation_command(const SipMessage &request) {
  const auto mime = affiliation_command_mime(mcdata_service);
  const auto parts = parts_of(request);
  return std::any_of(parts.begin(), parts.end(), [&](const BodyPart &body) { return body.content_type == mime; });
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.8: an affiliation status change request in negotiated mode (clause 8.2.4) from a served user
// for the target in <mcdata-request-uri>. This server is the originating and the terminating participating function at
// once (TS 24.282 has no procedure of the originating function for this MESSAGE: as clause 8.3.2.9 for the PUBLISH,
// the originating MCData ID is the sender's and goes on in <mcdata-calling-user-id>, steps 1 and 2). Step 3: the sender
// must have <allow-request-to-affiliate-other-users> (else 403). Steps 4 and 5: the MESSAGE goes on to the public user
// identity bound to the target, with an Accept-Contact requiring the MCData ICSI; its service information names the
// target and the originating user, the affiliation command is unchanged, and the client's final response comes back.
// A target not served here: 404.
SipResponse DataServer::negotiated_affiliation(const SipMessage &request) {
  const auto asserted = asserted_identity(request);
  const auto found = users_.find(asserted);
  if (asserted.empty() || asserted != request.from_uri || found == users_.end() ||
      found->second.expires <= std::time(nullptr))
    return reject(404, "141 user unknown to the participating function", asserted, "affiliation-request");
  const auto &sender = found->second;
  const auto *info_part = part(request, mcdata::info_mime);
  if (!info_part) return reject(403, "", sender.id, "affiliation-request");
  auto info = mcdata::parse_info(info_part->body);
  const auto target = info.request_uri;
  const auto refused = [&](int status) {
    event("mcdata_negotiated_affiliation_rejected", {{"user_id", sender.id}, {"target", target}, {"status", status}});
    return reject(status, "", sender.id, "affiliation-request");
  };
  if (target.empty()) return refused(403);
  const auto *served = by_id(target);
  if (!served) return refused(404);
  if (!may_request_affiliation(mcdata_rights(sender.id))) return refused(403); // step 3

  info.calling_user = sender.id;
  info.client_id.clear();
  info.access_token.clear();
  std::vector<BodyPart> parts{{mcdata::info_mime, mcdata::info_xml(info)}};
  for (const auto &body : parts_of(request))
    if (body.content_type != mcdata::info_mime) parts.push_back(body);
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
  event("mcdata_negotiated_affiliation_forwarded", {{"user_id", sender.id}, {"target", target}});
  sip_.request("MESSAGE", served->sip, type, body, headers,
               [this, transaction = request.transaction_id, originator = sender.id, target](const SipResponse &answer) {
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
