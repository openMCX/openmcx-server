//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The affiliation of an MCData user as other users see and change it, at the combined originating and terminating
// participating MCData function (member functions of DataServer, declared in data_server.hpp): the subscription of an
// authorised user to another user's affiliation status (TS 24.282 clause 8.3.2.4 step 4) and its notifications
// (clause 8.3.2.5), and the affiliation status change request in negotiated mode passed on to the target user's client
// (clause 8.3.2.8). The change of another user's affiliation in mandatory mode (clause 8.3.2.3 step 4) is in
// authorisation.cpp (affiliate).
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19), RFC 6665.

#include "data_server.hpp"

namespace mcx {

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
// TS 24.282 clause 8.3.2.4 for another user's affiliation status: step 1, the served MCData ID of <mcdata-request-uri>;
// step 2, the originating MCData ID of the asserted identity (the subscriber); step 4, 403 unless the originating user
// is authorised (features::may_watch_affiliation); a user not served here is 404 (clause 8.3.2.10 has no other server
// to go to); step 5, 200 (OK). For the duration of the subscription the subscriber is notified of the changes
// (clause 8.3.2.5, notify_watchers), first at once (RFC 6665 section 4.2.1.2). Expires 0 fetches the current state with
// one final NOTIFY (clause 8.2.3 step 5). The subscription lasts until ended, as the user's own (Expires 4294967295).
SipResponse DataServer::affiliation_watch(const SipMessage &request, const User &subscriber,
                                          const std::string &served) {
  const auto *target = by_id(served);
  const auto status = features::affiliation_watch_status(
      served, subscriber.id, target != nullptr, profile_grants(subscriber.id, features::may_watch_affiliation));
  if (status != 200) return reject(status, "", subscriber.id, "affiliation-subscription-other");
  SipResponse response;
  response.status_code = 200;
  const auto dialog = request.dialog_id;
  const bool fetch = get_header(request.headers, "Expires") == "0";
  response.headers = {{"Expires", fetch ? "0" : "4294967295"}};
  if (!fetch) affiliation_watches_[dialog] = {served, subscriber.id};
  event(fetch ? "mcdata_affiliation_other_fetched" : "mcdata_affiliation_other_subscribed",
        {{"user_id", subscriber.id}, {"target", served}});
  pending_.push_back([this, dialog, served, id = subscriber.id, fetch] {
    const auto *user = by_id(served);
    const auto *watcher = by_id(id);
    if (user && watcher) notify_watch(dialog, *user, *watcher, {}, fetch ? "terminated;reason=timeout" : "active");
  });
  return response;
}

//------------------------------------------------------------------------------
// RFC 6665 section 4.2.1.2 (TS 24.282 clause 8.2.3, re-subscription and de-subscription): a SUBSCRIBE in the dialog of
// a subscription to another user's affiliation status refreshes it or, with Expires 0, ends it; a NOTIFY with the
// current state follows either way, the last one terminated.
SipResponse DataServer::affiliation_rewatch(const SipMessage &request) {
  const auto found = affiliation_watches_.find(request.dialog_id);
  const auto watch = found->second;
  const bool end = get_header(request.headers, "Expires") == "0";
  if (end) affiliation_watches_.erase(found);
  SipResponse response;
  response.status_code = 200;
  response.headers = {{"Expires", end ? "0" : "4294967295"}};
  event(end ? "mcdata_affiliation_other_unsubscribed" : "mcdata_affiliation_other_refreshed",
        {{"user_id", watch.subscriber}, {"target", watch.served}});
  pending_.push_back([this, dialog = request.dialog_id, watch, end] {
    const auto *user = by_id(watch.served);
    const auto *watcher = by_id(watch.subscriber);
    if (user && watcher) notify_watch(dialog, *user, *watcher, {}, end ? "terminated;reason=timeout" : "active");
  });
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.5: the NOTIFY of the served user's affiliation status (clause 8.4.1, with the p-id of the
// PUBLISH that caused it, step 3d) on one subscription of another user, its XML protected for the subscriber's client
// (clause 6.5.2.3); never sent in the clear (TS 33.180 annex E.6.10).
void DataServer::notify_watch(const std::string &dialog, const User &served, const User &subscriber,
                              const std::string &publication, const std::string &state) {
  const auto affiliation = affiliation_status(mcdata_service, served, publication);
  const std::vector<BodyPart> clear{{"application/pidf+xml", affiliation_xml(affiliation, true)}};
  try {
    require_csk_in_use(subscriber.sip, clear);
  } catch (const CskExpired &error) {
    return csk_expired_not_sent(subscriber.id, "affiliation notification", error);
  }
  sip_.notify(dialog, "presence", state, "application/pidf+xml",
              encrypt_xml(xml_key(subscriber.sip), clear).front().body);
  event("mcdata_affiliation_other_notified",
        {{"user_id", subscriber.id}, {"target", served.id}, {"groups", served.groups}, {"state", state}});
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.5 for the subscriptions of other users to the served user's status (notify_affiliation sends
// the user's own); `terminated`: the served user's binding goes (RFC 6665 section 4.2.2, "noresource").
void DataServer::notify_watchers(const User &served, const std::string &publication, bool terminated) {
  std::vector<std::string> ended;
  for (const auto &[dialog, watch] : affiliation_watches_) {
    if (watch.served != served.id) continue;
    if (const auto *watcher = by_id(watch.subscriber))
      notify_watch(dialog, served, *watcher, publication, terminated ? "terminated;reason=noresource" : "active");
    if (terminated) ended.push_back(dialog);
  }
  for (const auto &dialog : ended) affiliation_watches_.erase(dialog);
}

//------------------------------------------------------------------------------
// TS 23.280 clause 10.8 with RFC 6665 section 4.2.2: the subscriptions the user held to other users' status end with
// its binding (no NOTIFY can be protected for it any more).
void DataServer::end_watches(const User &user) {
  std::erase_if(affiliation_watches_, [&](const auto &entry) { return entry.second.subscriber == user.id; });
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.8 at the combined originating and terminating participating function: an affiliation status
// change request in negotiated mode (clause 8.2.4: <mcdata-request-uri> the target, an
// application/vnd.3gpp.mcdata-affiliation-command+xml body). Steps 1 and 2: the served (target) MCData ID and the
// originating MCData ID (the asserted identity's user, which this function puts in <mcdata-calling-user-id> as the
// originating participating function would, clause 8.3.2.9 step 3c by analogy). Step 3: 403 for an originating user
// without the right. Steps 4 and 5: the request goes to the public user identity bound to the target with an
// Accept-Contact requiring the MCData ICSI; the target client's final answer is the answer (clause 8.2.5 step 1).
SipResponse DataServer::negotiated_affiliation(const SipMessage &request, const User &originator, mcdata::Info info) {
  const auto target_id = info.request_uri;
  const auto *target = target_id.empty() ? nullptr : by_id(target_id);
  const auto status = features::negotiated_affiliation_status(
      target_id, originator.id, target != nullptr, profile_grants(originator.id, features::may_affiliate_others));
  if (status) return reject(status, "", originator.id, "negotiated-affiliation");
  info.request_uri = target->id;
  info.calling_user = originator.id;
  info.client_id.clear();
  info.access_token.clear();
  std::vector<BodyPart> parts{{mcdata::info_mime, mcdata::info_xml(info)}};
  for (const auto &body : request.parts)
    if (body.content_type != mcdata::info_mime) parts.push_back(body);
  try {
    parts = seal_for(target->sip, std::move(parts));
  } catch (const CskExpired &error) {
    csk_expired_not_sent(target->id, "negotiated affiliation request", error);
    return reject(480, "", originator.id, "negotiated-affiliation");
  }
  const auto boundary = "mcdata-" + random_id();
  event("mcdata_negotiated_affiliation_forwarded", {{"user_id", originator.id}, {"target", target->id}});
  sip_.request("MESSAGE", target->sip, "multipart/mixed; boundary=" + boundary, multipart_body(parts, boundary),
               {{"Accept-Contact", "*;+g.3gpp.icsi-ref=\"" + url_encode(mcdata::icsi) + "\";require;explicit"},
                {"P-Asserted-Service", std::string(mcdata::icsi)}},
               [this, transaction = request.transaction_id, id = originator.id](const SipResponse &answer) {
                 if (answer.status_code < 200) return;
                 SipResponse reply;
                 reply.status_code = answer.status_code;
                 reply.reason = answer.reason;
                 event("mcdata_negotiated_affiliation_answered", {{"user_id", id}, {"status", answer.status_code}});
                 pending_.push_back([this, transaction, reply] { sip_.respond(transaction, reply); });
               });
  SipResponse response;
  response.deferred = true;
  return response;
}

} // namespace mcx
