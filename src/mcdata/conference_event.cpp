//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The subscription to the conference event package of an MCData group session at the combined participating and
// controlling MCData function (member functions of DataServer, declared in data_server.hpp): TS 24.282 clauses 25.3
// (the participating function's resolution of the MCData session identity; no forwarding inside this server), 25.4.1
// (the subscription), 25.4.2 (the notifications, with the NOTIFY of clause 6.3.2.3) and 25.4.3 (its end), with the
// conference-info document of RFC 4575.
//
// Where the specification leaves a point open, this coding takes:
//   - clause 25.4.1 step 1 (<on-network-allow-conference-state> of the group document, TS 24.481): the group
//     document's "mcdata" object "conference_state_members" (a list of MCData IDs) when present; absent, every
//     participant may subscribe;
//   - the NOTIFYs of clause 25.4.2 go on every change of the participants of the session (a participant that joins or
//     leaves, triggers 2 and 3) and when the session ends ("terminated;reason=noresource").
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19), RFC 4575, RFC 6665.

#include "data_server.hpp"

namespace mcx {

namespace {
//------------------------------------------------------------------------------
// Helper: the session key of an MCData session identity (DataServer::session_identity: ";mcdata-session=<key>").
std::string session_key_of(std::string_view uri) {
  constexpr std::string_view tag = ";mcdata-session=";
  const auto at = uri.find(tag);
  if (at == std::string_view::npos) return {};
  auto key = uri.substr(at + tag.size());
  key = key.substr(0, key.find_first_of(";?>"));
  return std::string(key);
}
} // namespace

//------------------------------------------------------------------------------
// Helper: the MCData IDs of the participants of the session `key` that are connected (each leg's owner).
std::vector<std::string> DataServer::conference_participants(const std::string &key) const {
  std::set<std::string> ids;
  for (const auto &[dialog, leg] : media_)
    if (leg && leg->key == key && !leg->owner.empty()) ids.insert(leg->owner);
  return {ids.begin(), ids.end()};
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 25.3 and 25.4.1 with RFC 6665: a SUBSCRIBE for the conference event package. In the dialog of a
// subscription (RFC 6665 section 4.2.1.2, clause 25.4.3): a refresh, or with Expires 0 its end, a NOTIFY following
// either way (the last one terminated). Otherwise: clause 25.3 steps 1 and 2, the Request-URI resolved to an MCData
// session identity of this function, else 404 with warning 137; clause 25.4.1 condition 1 a) i), the subscriber a
// participant of the session (403 otherwise) and <mcdata-request-uri> its group; condition 3, Accept with
// application/conference-info+xml (406 otherwise); step 1, the group's conference state rule (403 with warning 138);
// steps 2 to 4, 200 (OK), the subscription cached and the notification of clause 25.4.2. Expires 0 out of a dialog is
// a fetch (clause 25.2 6)): one NOTIFY, terminated.
SipResponse DataServer::conference_subscribe(const SipMessage &request, const User &user) {
  SipResponse response;
  const auto expires_text = std::string(get_header(request.headers, "Expires"));
  std::uint64_t expires = 4294967295ull;
  if (!expires_text.empty()) try {
      expires = std::stoull(expires_text);
    } catch (const std::exception &) {
      return reject(400, "", user.id, "conference-subscription");
    }
  if (const auto found = conference_subscriptions_.find(request.dialog_id); found != conference_subscriptions_.end()) {
    if (found->second.user != user.id) return reject(403, "", user.id, "conference-subscription");
    response.status_code = 200;
    response.headers = {{"Expires", std::to_string(expires)}};
    event(expires == 0 ? "mcdata_conference_unsubscribed" : "mcdata_conference_refreshed", {{"user_id", user.id}});
    pending_.push_back([this, dialog = request.dialog_id, end = expires == 0] {
      notify_conference(dialog, end ? "terminated;reason=timeout" : "");
    });
    return response;
  }
  const auto key = session_key_of(request.request_uri);
  const auto participants = key.empty() ? std::vector<std::string>{} : conference_participants(key);
  if (participants.empty())
    return reject(404, "137 the indicated group communication does not exist", user.id, "conference-subscription");
  std::string group;
  for (const auto &[dialog, leg] : media_)
    if (leg && leg->key == key && leg->owner == user.id) group = leg->group;
  mcdata::Info info;
  if (const auto *info_part = part(request, mcdata::info_mime)) info = mcdata::parse_info(info_part->body);
  if (group.empty() || (!info.request_uri.empty() && info.request_uri != group))
    return reject(403, "", user.id, "conference-subscription");
  if (get_header(request.headers, "Accept").find("application/conference-info+xml") == std::string_view::npos)
    return reject(406, "", user.id, "conference-subscription");
  if (const auto document = group_document(group); document && document->contains("mcdata")) {
    const auto allowed = document->at("mcdata").value("conference_state_members", Json());
    if (allowed.is_array() && !listed(allowed, user.id))
      return reject(403, "138 subscription of conference events not allowed", user.id, "conference-subscription");
  }
  response.status_code = 200;
  response.headers = {{"Expires", std::to_string(expires)}};
  conference_subscriptions_[request.dialog_id] = {key, group, user.id, 0, {}};
  event(expires == 0 ? "mcdata_conference_fetched" : "mcdata_conference_subscribed",
        {{"user_id", user.id}, {"group_id", group}});
  pending_.push_back([this, dialog = request.dialog_id, fetch = expires == 0] {
    notify_conference(dialog, fetch ? "terminated;reason=timeout" : "");
  });
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 25.4.2 with clause 6.3.2.3: the NOTIFY of one subscription: P-Asserted-Identity the controlling
// function's PSI (1)), Event conference (2)), Expires 3600 (3)), P-Preferred-Service the MCData ICSI (4)), an MCData
// info body with <mcdata-calling-group-id> the group and <mcdata-request-uri> the subscriber (5)), and the
// conference-info document: entity the group ID, one <user> per participant with its MCData ID and one <endpoint>
// with its status. `state` empty: "active"; a terminated state ends the subscription.
void DataServer::notify_conference(const std::string &dialog, const std::string &state) {
  const auto found = conference_subscriptions_.find(dialog);
  if (found == conference_subscriptions_.end()) return;
  auto &subscription = found->second;
  const bool terminated = !state.empty();
  const auto participants = conference_participants(subscription.key);
  ConferenceInfo conference;
  conference.session_uri = session_identity(subscription.key);
  conference.group_id = subscription.group;
  conference.version = ++subscription.version;
  for (const auto &id : participants)
    if (const auto *member = by_id(id)) conference.users.push_back({id, member->sip, "connected", {}});
  subscription.last = participants;
  const auto subscriber = subscription.user;
  if (terminated) conference_subscriptions_.erase(found);
  const auto *user = by_id(subscriber);
  if (!user) return;
  mcdata::Info info;
  info.calling_group = conference.group_id;
  info.request_uri = subscriber;
  std::vector<BodyPart> parts{{mcdata::info_mime, mcdata::info_xml(info)}};
  try {
    parts = seal_for(user->sip, std::move(parts));
  } catch (const CskExpired &error) {
    return csk_expired_not_sent(subscriber, "conference notification", error);
  }
  parts.push_back({"application/conference-info+xml", conference_info_xml(conference)});
  const auto boundary = "mcdata-" + random_id();
  sip_.notify(dialog, "conference", terminated ? state : "active;expires=3600", "multipart/mixed; boundary=" + boundary,
              multipart_body(parts, boundary),
              {{"P-Asserted-Identity", "<" + service_uri_ + ">"},
               {"Expires", "3600"},
               {"P-Preferred-Service", std::string(mcdata::icsi)}},
              [this, subscriber](const SipResponse &answer) {
                if (answer.status_code >= 300)
                  event("mcdata_conference_notify_refused", {{"user_id", subscriber}, {"status", answer.status_code}});
              });
  event("mcdata_conference_notified",
        {{"user_id", subscriber}, {"participants", participants}, {"state", terminated ? state : "active"}});
}

//------------------------------------------------------------------------------
// TS 24.282 clause 25.4.2 triggers 2 and 3: a NOTIFY to each subscription whose session's participants changed; the
// subscriptions of a session that has ended (no leg left) end ("noresource").
void DataServer::conference_tick() {
  std::vector<std::pair<std::string, std::string>> due;
  for (const auto &[dialog, subscription] : conference_subscriptions_) {
    const auto now = conference_participants(subscription.key);
    if (now.empty())
      due.emplace_back(dialog, "terminated;reason=noresource");
    else if (now != subscription.last)
      due.emplace_back(dialog, "");
  }
  for (const auto &[dialog, state] : due) notify_conference(dialog, state);
}

} // namespace mcx
