//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The subscription to group dynamic data at the combined participating MCData function and MCData server owning the
// group (member functions of DataServer, declared in data_server.hpp): TS 24.282 clauses 8.3.3.9 (the subscription;
// the forwarding of clause 8.3.3.8 is internal to this server) and 8.3.3.10 (its notifications), with the PIDF of
// clause 8.4.1 and the bookkeeping of include/mcx/group_dynamic_data.hpp shared with the MCPTT and MCVideo servers.
//
// TS 24.282 clause 8.4.2 defines no per-group dynamic data filter (suite gap D-GDD-FILTER-UNDEFINED): the filter of
// the MCVideo and MCPTT servers (TS 24.281 clause 8.3.2.2) in the MCData presence namespace is read; a simple-filter
// body it does not read selects all the dynamic data (RFC 4661 section 3.2).
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), RFC 3856, RFC 4661, RFC 6665.

#include "data_server.hpp"

#include <ctime>

namespace mcx {

namespace {
//------------------------------------------------------------------------------
// TS 24.282 clause 8.4.1 (the "expires" attribute of <affiliation>, xs:dateTime) for a POSIX time.
std::string date_time(std::int64_t at) {
  const auto time = static_cast<std::time_t>(at);
  std::tm calendar{};
  gmtime_r(&time, &calendar);
  char text[32];
  std::strftime(text, sizeof text, "%Y-%m-%dT%H:%M:%SZ", &calendar);
  return text;
}

//------------------------------------------------------------------------------
// Helper: the Expires header field, if present.
std::optional<std::string_view> expires_header(const SipMessage &message) {
  for (const auto &header : message.headers)
    if (header.name.size() == 7 && strcasecmp(header.name.c_str(), "Expires") == 0)
      return std::string_view(header.value);
  return std::nullopt;
}

//------------------------------------------------------------------------------
// Helper: the application/simple-filter+xml body, or nullptr.
const BodyPart *simple_filter(const SipMessage &message) {
  for (const auto &body : message.parts)
    if (body.content_type == "application/simple-filter+xml") return &body;
  return nullptr;
}

constexpr const char *gdd_active = "active;expires=4294967295";
} // namespace

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.3.9 conditions 2 and 5: a presence SUBSCRIBE whose <mcdata-request-uri> is an MCData group
// and that carries an application/simple-filter+xml body (clause 8.2.7 steps 2 and 7); or one in the dialog of a
// subscription held here.
bool DataServer::is_gdd_subscribe(const SipMessage &request) {
  if (gdd_subscriptions_.contains(request.dialog_id)) return true;
  if (!simple_filter(request)) return false;
  const auto *info_part = part(request, mcdata::info_mime);
  if (!info_part) return false;
  const auto group = mcdata::parse_info(info_part->body).request_uri;
  return !group.empty() && !by_id(group) && group_document(group).has_value();
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.3.9: step 1, the served MCData group ID of <mcdata-request-uri>; step 2, the handled MCData ID
// (the subscriber, from the asserted identity at this combined function, as the participating function puts it in
// <mcdata-calling-user-id>, clause 8.3.3.8); step 3, 423 with Min-Expires 4294967295 for an Expires absent or below
// it; step 4, 403 for a group the group management server does not know; step 5, 403 for a handled MCData ID that is
// not a member of the group (the local authorisation); step 6, 200 (OK), then the NOTIFY of clause 8.3.3.10 with the
// current data (RFC 6665 section 4.2.1.2). With Expires 0 (clause 8.2.7 step 5, a fetch) that NOTIFY ends it.
SipResponse DataServer::gdd_subscribe(const SipMessage &request, const User &user) {
  if (gdd_subscriptions_.contains(request.dialog_id)) return gdd_resubscribe(request);
  const auto group = mcdata::parse_info(part(request, mcdata::info_mime)->body).request_uri;
  GroupDynamicDataFilter filter;
  try {
    if (auto read = parse_group_dynamic_data_filter(simple_filter(request)->body)) filter = std::move(*read);
  } catch (const std::exception &error) {
    return reject(400, "", user.id, "group-dynamic-data");
  }
  if (!filter.group.empty() && filter.group != group) return reject(403, "", user.id, "group-dynamic-data");
  const auto expires = classify_gdd_expires(expires_header(request));
  bool exists = false, authorised = false;
  if (const auto document = group_document(group)) {
    exists = true;
    authorised =
        document->contains("mcdata") && listed(document->at("mcdata").value("members", Json::array()), user.id);
  }
  SipResponse response;
  response.status_code = gdd_subscribe_status(expires, exists, authorised);
  if (response.status_code == 423) response.headers = {{"Min-Expires", std::string(gdd_max_expires)}};
  if (response.status_code != 200) {
    event("mcdata_gdd_rejected", {{"user_id", user.id}, {"group_id", group}, {"status", response.status_code}});
    return response;
  }
  const bool fetch = expires == GddExpires::fetch;
  response.headers = {{"Expires", fetch ? "0" : std::string(gdd_max_expires)}};
  GroupDynamicDataSubscriptions::Subscription subscription{group, user.id, {}, filter, {}};
  event(fetch ? "mcdata_gdd_fetched" : "mcdata_gdd_subscribed", {{"user_id", user.id}, {"group_id", group}});
  if (fetch) {
    pending_.push_back([this, dialog = request.dialog_id, subscription] {
      notify_gdd(dialog, subscription.user, gdd_body(subscription), "terminated;reason=timeout");
    });
    return response;
  }
  gdd_subscriptions_.add(request.dialog_id, std::move(subscription));
  pending_.push_back([this, dialog = request.dialog_id] {
    const auto *held = gdd_subscriptions_.find(dialog);
    if (!held) return;
    const auto subscriber = held->user;
    notify_gdd(dialog, subscriber,
               gdd_subscriptions_.current(dialog, [this](const auto &entry) { return gdd_body(entry); }), gdd_active);
  });
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.2.7 (re-subscribe or de-subscribe in the dialog) with RFC 6665 section 4.2.1.2: Expires
// 4294967295 refreshes the subscription, 0 ends it; either way a NOTIFY with the current data follows, the last one
// terminated. The Expires rule is that of clause 8.3.3.9 step 3.
SipResponse DataServer::gdd_resubscribe(const SipMessage &request) {
  SipResponse response;
  const auto expires = classify_gdd_expires(expires_header(request));
  if (expires == GddExpires::malformed) {
    response.status_code = 400;
    return response;
  }
  if (expires == GddExpires::too_brief) {
    response.status_code = 423;
    response.headers = {{"Min-Expires", std::string(gdd_max_expires)}};
    return response;
  }
  const bool end = expires == GddExpires::fetch;
  response.status_code = 200;
  response.headers = {{"Expires", end ? "0" : std::string(gdd_max_expires)}};
  const auto *held = gdd_subscriptions_.find(request.dialog_id);
  event(end ? "mcdata_gdd_unsubscribed" : "mcdata_gdd_refreshed", {{"user_id", held->user}, {"group_id", held->group}});
  pending_.push_back([this, dialog = request.dialog_id, end] {
    const auto *entry = gdd_subscriptions_.find(dialog);
    if (!entry) return;
    const auto subscriber = entry->user;
    const auto body = gdd_subscriptions_.current(dialog, [this](const auto &kept) { return gdd_body(kept); });
    if (end) gdd_subscriptions_.erase(dialog);
    notify_gdd(dialog, subscriber, body, end ? "terminated;reason=timeout" : gdd_active);
  });
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.4.1 (per-group dynamic data) with clause 8.3.3.10 step 2: the group's in-progress emergency or
// imminent peril state with the user that set it (clause 6.3.7.1.2), whether a group communication (an SDS session on
// the group) is ongoing, and one <tuple> per affiliated member with one <affiliation> per client, its "expires" the
// end of the client's service authorisation (step 2 a), and its activated functional aliases.
GroupDynamicDataDocument DataServer::gdd_document(const std::string &group) {
  GroupDynamicDataDocument document;
  document.group = group;
  if (const auto found = group_priority_.find(group); found != group_priority_.end()) {
    if (found->second.emergency || found->second.imminent) {
      document.group_status = found->second.emergency ? "emergency" : "in-peril";
      document.modified_by = found->second.originator;
    }
  }
  document.call_ongoing = std::any_of(media_.begin(), media_.end(), [&](const auto &entry) {
    return entry.second && entry.second->session && entry.second->group == group;
  });
  if (const auto regroup = regrouped_by_.find(group); regroup != regrouped_by_.end())
    document.regroup_alias = regroup->second;
  const auto now = std::time(nullptr);
  std::map<std::string, GroupDynamicDataMember> members;
  for (const auto &[sip, user] : users_) {
    if (user.expires <= now || !user.groups.contains(group)) continue;
    auto &member = members[user.id];
    member.id = user.id;
    member.clients.push_back({user.client, date_time(user.expires)});
  }
  for (const auto &[alias, ids] : functional_aliases_.activations())
    for (const auto &id : ids)
      if (const auto member = members.find(id); member != members.end())
        member->second.functional_aliases.push_back(alias);
  for (auto &[id, member] : members) document.members.push_back(std::move(member));
  return document;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.3.10 step 2: the body of a subscription, restricted by its filter, in the MCData presence
// namespace.
std::string DataServer::gdd_body(const GroupDynamicDataSubscriptions::Subscription &subscription) {
  return group_dynamic_data_xml(gdd_document(subscription.group), &subscription.filter, Service::mcdata);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.3.10 step 3: the NOTIFY with the application/pidf+xml body, its XML protected for the
// subscriber's client (clause 6.5.2.3), never in the clear (TS 33.180 annex E.6.10). RFC 6665 section 4.2.2: a failure
// response to it ends the subscription.
void DataServer::notify_gdd(const std::string &dialog, const std::string &subscriber, const std::string &body,
                            const std::string &state) {
  const auto *user = by_id(subscriber);
  const std::vector<BodyPart> clear{{"application/pidf+xml", body}};
  std::string sent = body;
  if (user) {
    try {
      require_csk_in_use(user->sip, clear);
      sent = encrypt_xml(xml_key(user->sip), clear).front().body;
    } catch (const CskExpired &error) {
      return csk_expired_not_sent(subscriber, "group dynamic data", error);
    }
  }
  sip_.notify(dialog, "presence", state, "application/pidf+xml", sent, {}, [this, dialog](const SipResponse &answer) {
    if (answer.status_code < 300) return;
    pending_.push_back([this, dialog, status = answer.status_code] {
      if (gdd_subscriptions_.erase(dialog)) event("mcdata_gdd_ended", {{"dialog", dialog}, {"status", status}});
    });
  });
  event("mcdata_gdd_notified", {{"user_id", subscriber}, {"state", state}});
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.3.10: every 100 ms, a NOTIFY to each subscription whose group's dynamic data (as its filter
// selects it) changed since the last one. A subscriber no longer authorised for the service is gone: its subscription
// ends (RFC 6665 section 4.2.2, "noresource").
void DataServer::gdd_tick(std::uint64_t now) {
  if (gdd_subscriptions_.size() == 0 || now < gdd_next_check_) return;
  gdd_next_check_ = now + 100;
  std::vector<std::string> gone;
  for (const auto &[dialog, subscription] : gdd_subscriptions_.all())
    if (!by_id(subscription.user)) gone.push_back(dialog);
  for (const auto &dialog : gone) {
    const auto subscriber = gdd_subscriptions_.find(dialog)->user;
    const auto body = gdd_subscriptions_.current(dialog, [this](const auto &held) { return gdd_body(held); });
    gdd_subscriptions_.erase(dialog);
    notify_gdd(dialog, subscriber, body, "terminated;reason=noresource");
  }
  std::vector<std::pair<std::string, std::string>> changed;
  for (auto &[dialog, body] : gdd_subscriptions_.changed([this](const auto &held) { return gdd_body(held); }))
    changed.emplace_back(dialog, std::move(body));
  for (const auto &[dialog, body] : changed)
    notify_gdd(dialog, gdd_subscriptions_.find(dialog)->user, body, gdd_active);
}

} // namespace mcx
