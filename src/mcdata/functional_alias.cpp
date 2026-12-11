//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Functional aliases: activation, deactivation and resolution at the combined serving and owning MCData server
// (TS 24.282 clause 22.2.2), and the MCData user profile and functional alias definitions read from the CMS
// (member functions of DataServer, declared in data_server.hpp).
//
// On separate participating and controlling MCData functions (TS 23.282 clause 6.4.3.1.2) the participating server
// serves the user and the controlling server owns the aliases: the serving server keeps the user's functional alias
// information entries (clause 22.2.2.2.2), passes each status change on with a SIP PUBLISH (clause 22.2.2.2.6) and
// follows its outcome with a subscription (clause 22.2.2.2.7); the owning server decides (clause 22.2.2.3.3), takes
// the subscription (clause 22.2.2.3.4) and notifies (clause 22.2.2.3.5), as the MCPTT servers do
// (src/server/functional_alias_split.cpp). Between the servers the per-functional alias document names the user in
// the tuple id, as clauses 22.2.2.2.7 step 1 b), 22.2.2.3.3 step 9 and the filter of clause 22.3.2 read it; a
// received document is accepted with the user in the "user" attribute of its one entry as well.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19), RFC 3903, RFC 4661, RFC 6665.

#include "data_server.hpp"

#include <ctime>

namespace mcx {

namespace {
//------------------------------------------------------------------------------
// TS 24.282 clause 22.3.1.2: the "expires" attribute (xs:dateTime) of an activation lasting `seconds` from now.
std::string activation_expiry(std::uint64_t seconds) {
  const auto at = static_cast<std::time_t>(std::time(nullptr) + static_cast<std::int64_t>(seconds));
  std::tm calendar{};
  gmtime_r(&at, &calendar);
  char text[32];
  std::strftime(text, sizeof text, "%Y-%m-%dT%H:%M:%SZ", &calendar);
  return text;
}

//------------------------------------------------------------------------------
// Helper: the user a per-functional alias document is about: the tuple id, or the "user" of its one entry.
std::string document_user(const FunctionalAliasStatus &status, const std::string &alias) {
  if (!status.tuple_id.empty() && status.tuple_id != alias) return status.tuple_id;
  return status.entries.size() == 1 ? status.entries.front().user : std::string{};
}
} // namespace

//------------------------------------------------------------------------------
// Helper: the MCData user profile (TS 24.484) subset served by the CMS (see MCDataPolicy in the CMS).
Json DataServer::profile(const std::string &mcdata_id) {
  const auto user = internal("cms", "/internal/user?mcdata_id=" + url_encode(mcdata_id));
  if (user.value("mcdata_id", "") != mcdata_id) throw std::runtime_error("MCData user profile unavailable");
  return user;
}

//------------------------------------------------------------------------------
// Helper: the functional alias definition from the CMS; nullopt when the alias does not exist.
std::optional<Json> DataServer::alias_definition(const std::string &alias) {
  const auto &common = cfg_.at("common");
  const auto reply =
      http_.request("GET", common.at("cms").get<std::string>() + "/internal/functional-alias?id=" + url_encode(alias),
                    {}, {}, common.at("client_id"), common.at("secret"));
  if (reply.status == 404) return std::nullopt;
  if (reply.status != 200) throw std::runtime_error("functional alias definition unavailable");
  return reply.json();
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.2.3 at the combined serving and owning server: the participating checks answer the PUBLISH
// with a refusal (step 4: 403, step 5: 423); past them it is answered 200 (step 8), and each alias is decided as the
// owning server does (clause 22.2.2.3.3 steps 4 to 6). A nonzero Expires sets the user's active aliases to the listed
// ones that pass (step 12: the others are deactivated), Expires 0 deactivates them all (step 13). The user learns the
// outcome from the NOTIFY of its status subscription with the handled p-id-fa (steps 16 and 17, clause 22.2.2.2.5):
// an activated alias is listed "activated", one at its limit the user may take over "take-over-possible" (TS 24.282
// clause 3.1), a refused one is left out.
SipResponse DataServer::functional_alias_publish(const SipMessage &received, User &user, const BodyPart &pidf) {
  SipResponse response;
  const auto *info_part = part(received, mcdata::info_mime);
  if (!info_part || mcdata::parse_info(info_part->body).request_uri != user.id)
    return reject(403, "", user.id, "functional-alias");
  const auto request = parse_functional_alias(pidf.body);
  if (!request.mcdata || request.user_id != user.id || request.client_id != user.client)
    return reject(403, "", user.id, "functional-alias");
  const auto expires = std::string(get_header(received.headers, "Expires"));
  if (expires != "0" && expires != "4294967295") {
    response.status_code = 423; // TS 24.282 clause 22.2.2.2.3 step 5
    response.headers = {{"Min-Expires", "4294967295"}};
    return response;
  }
  // A participating function does not own the aliases: steps 10 to 17 with the server owning them (clause 22.2.2.2.6).
  if (aliases_owned_elsewhere()) return served_alias_publish(request, user, expires == "0");
  const auto may_take_over = [&] {
    try {
      return profile(user.id).value("mcdata", Json::object()).value("functional_alias_takeover", false);
    } catch (const std::exception &) {
      return false;
    }
  };
  auto change = functional_aliases_.change();
  // Steps 12 b and 13: the aliases the user holds and this PUBLISH does not keep are deactivated; one listed again
  // stays as it is, in its place among the alias's activations (step 12 a).
  std::set<std::string> before;
  for (auto &[alias, users] : change.next)
    if (std::find(users.begin(), users.end(), user.id) != users.end()) before.insert(alias);
  for (const auto &alias : before)
    if (expires == "0" || std::find(request.aliases.begin(), request.aliases.end(), alias) == request.aliases.end())
      std::erase(change.next[alias], user.id);

  // TS 24.282 clause 22.2.2.3.3 steps 5 and 6: take-over needs <allow-takeover> and the user's
  // <allow-takeover-functional-alias-other-user>, read from the user's profile once the limit is reached.
  const AliasAdmissionRules rules{Service::mcdata, request.take_over, true, true, may_take_over};
  std::map<std::string, std::string> outcomes;
  if (expires != "0")
    for (const auto &alias : request.aliases) {
      const auto definition = alias_definition(alias);
      // TS 24.282 clause 22.2.2.3.3 step 4 (unknown alias) and steps 4a to 6 (admission).
      const auto admission =
          definition ? AliasRegistry::admit(change, alias, user.id, *definition, rules) : AliasAdmission::NotListed;
      if (admission == AliasAdmission::Admitted) {
        outcomes[alias] = "activated";
        continue;
      }
      const bool possible = admission == AliasAdmission::LimitReached && !request.take_over &&
                            definition->value("allow_takeover", false) && may_take_over();
      outcomes[alias] = possible ? "take-over-possible" : "refused";
    }
  for (const auto &alias : before)
    if (!outcomes.contains(alias)) outcomes[alias] = "deactivated";
  const auto taken = functional_aliases_.commit(std::move(change));
  std::set<std::string> changed{user.id}, taken_aliases;
  for (const auto &[alias, previous] : taken) {
    changed.insert(previous);
    taken_aliases.insert(alias);
    event("mcdata_functional_alias_taken_over", {{"alias", alias}, {"from", previous}, {"by", user.id}});
  }
  auto &possible = alias_takeover_possible_[user.id];
  possible.clear();
  for (const auto &[alias, outcome] : outcomes)
    if (outcome == "take-over-possible") possible.insert(alias);
  if (possible.empty()) alias_takeover_possible_.erase(user.id);
  std::vector<std::string> active;
  for (const auto &[alias, outcome] : outcomes)
    if (outcome == "activated") active.push_back(alias);
  event("mcdata_functional_alias_status",
        {{"user_id", user.id}, {"active", active}, {"take_over", request.take_over}, {"outcomes", outcomes}});
  pending_.push_back([this, changed, taken_aliases, publisher = user.id, pid = request.publish_id] {
    for (const auto &id : changed) notify_alias_status(id, id == publisher ? pid : std::string{});
    // A user served by a peer lost an alias to this one: its serving server is told (clause 22.2.2.3.5).
    notify_alias_owners(changed, taken_aliases, {}, {});
  });
  response.status_code = 200; // step 8
  response.headers = {{"Expires", expires}, {"SIP-ETag", random_id()}};

  return response;
}

//------------------------------------------------------------------------------
// Whether the user has activated the alias (see data_server.hpp).
bool DataServer::alias_active(const std::string &alias, const std::string &id) const {
  if (!aliases_owned_elsewhere()) return functional_aliases_.active(alias, id);
  const auto users = served_aliases_.find(id);
  if (users == served_aliases_.end()) return false;
  const auto found = users->second.find(alias);
  return found != users->second.end() && found->second.status == "activated";
}

//------------------------------------------------------------------------------
// The MCData IDs that have activated the alias, other than the sender (see data_server.hpp).
std::vector<std::string> DataServer::alias_users(const std::string &alias, const std::string &sender) const {
  if (!aliases_owned_elsewhere()) return functional_aliases_.users(alias, sender);
  std::vector<std::string> users;
  for (const auto &[id, entries] : served_aliases_)
    if (const auto found = entries.find(alias);
        id != sender && found != entries.end() && found->second.status == "activated")
      users.push_back(id);
  return users;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.2.4: a subscription to the served MCData ID's functional alias status (<request-type>
// "functional-alias-status-determination"): only the user's own (step 4), 200 (step 5) and the NOTIFY of the status;
// Expires 0 fetches it once or ends the subscription in its dialog.
SipResponse DataServer::alias_status_subscribe(const SipMessage &request, User &subscriber) {
  SipResponse response;
  const bool in_dialog = alias_subscriptions_.contains(request.dialog_id);
  if (!in_dialog) {
    const auto *info_part = part(request, mcdata::info_mime);
    if (!info_part || mcdata::parse_info(info_part->body).request_uri != subscriber.id)
      return reject(403, "", subscriber.id, "functional-alias-subscription");
  } else if (alias_subscriptions_.at(request.dialog_id) != subscriber.id) {
    return reject(403, "", subscriber.id, "functional-alias-subscription");
  }
  const bool ended = get_header(request.headers, "Expires") == "0";
  response.status_code = 200;
  response.headers = {{"Expires", ended ? "0" : "4294967295"}};
  alias_subscriptions_[request.dialog_id] = subscriber.id;
  event(ended ? "mcdata_functional_alias_unsubscribed" : "mcdata_functional_alias_subscribed",
        {{"user_id", subscriber.id}});
  pending_.push_back([this, dialog = request.dialog_id, ended] { notify_alias_dialog(dialog, {}, ended); });
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.2.5: the NOTIFY of a user's functional alias status to each of its subscriptions; the
// handled p-id-fa when a status change of the user caused it.
void DataServer::notify_alias_status(const std::string &id, const std::string &publish_id) {
  std::vector<std::string> dialogs;
  for (const auto &[dialog, subscriber] : alias_subscriptions_)
    if (subscriber == id) dialogs.push_back(dialog);
  for (const auto &dialog : dialogs) notify_alias_dialog(dialog, publish_id, false);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.2.5 with the syntax of clause 22.3.1.2: the per-user status on one subscription: the
// activated aliases and those the user may take over; XML-protected like the affiliation status (TS 24.282 clause
// 4.11). A final NOTIFY ends the subscription.
void DataServer::notify_alias_dialog(const std::string &dialog, const std::string &publish_id, bool ended) {
  const auto found = alias_subscriptions_.find(dialog);
  if (found == alias_subscriptions_.end()) return;
  const auto id = found->second;
  const auto *user = by_id(id);
  FunctionalAliasStatus status;
  status.mcdata = true;
  status.entity = id;
  status.tuple_id = user && !user->client.empty() ? user->client : id;
  status.publish_id = publish_id;
  std::set<std::string> listed;
  if (aliases_owned_elsewhere()) {
    // Clause 22.2.2.2.5 step 2: the served user's entries with their status ("activating", "activated" or
    // "deactivating"; a deactivated entry is removed, step 2 b).
    if (const auto served = served_aliases_.find(id); served != served_aliases_.end())
      for (const auto &[alias, entry] : served->second) {
        status.entries.push_back({alias, {}, entry.status, {}});
        listed.insert(alias);
      }
  } else {
    for (const auto &[alias, users] : functional_aliases_.activations())
      if (std::find(users.begin(), users.end(), id) != users.end()) {
        status.entries.push_back({alias, {}, "activated", {}});
        listed.insert(alias);
      }
  }
  if (const auto possible = alias_takeover_possible_.find(id); possible != alias_takeover_possible_.end())
    for (const auto &alias : possible->second)
      if (!listed.contains(alias)) status.entries.push_back({alias, {}, "take-over-possible", {}});
  const auto body = functional_alias_status_xml(status);
  if (user) {
    try {
      require_csk_in_use(user->sip, {{"application/pidf+xml", body}});
    } catch (const CskExpired &error) {
      // TS 33.180 annex E.6.10: the subscriber's CSK may no longer be used: this NOTIFY is not sent.
      return csk_expired_not_sent(id, "functional alias notification", error);
    }
  }
  sip_.notify(dialog, "presence", ended ? "terminated;reason=timeout" : "active", "application/pidf+xml",
              user ? encrypt_xml(xml_key(user->sip), {{"application/pidf+xml", body}}).front().body : body);
  event("mcdata_functional_alias_notified",
        {{"user_id", id}, {"entries", status.entries.size()}, {"p_id_fa", publish_id}, {"terminated", ended}});
  if (ended) alias_subscriptions_.erase(dialog);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.3.6: the functional aliases of a user who logs off or whose authorisation expires are
// deactivated, and its status subscriptions end with it; on a participating server, at the server owning them
// (clause 22.2.2.2.6).
void DataServer::deactivate_aliases(const std::string &id) {
  deactivate_served_aliases(id);
  functional_aliases_.deactivate(id);
  alias_takeover_possible_.erase(id);
  std::erase_if(alias_subscriptions_, [&](const auto &entry) { return entry.second == id; });
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.4.2.2.2 (participating MCData function) and clause 22.4.2.3.2 (controlling MCData function, the
// same server): a "SIP MESSAGE request for binding of a functional alias with the MCData group(s) for the MCData user".
// Step 4a (22.4.2.2.2): without <allow-functional-alias-binding-with-group> in the user profile ("functional_alias_binding"
// of its "mcdata" object) 403, warning 176; steps 4b, 4c (and 22.4.2.3.2 steps 3, 4): without a resource-lists body,
// <binding-ind> and <binding-fa-uri> (<unbinding-fa-uri>) 403, warning 177; 22.4.2.3.2 step 2: the MCData ICSI in an
// Accept-Contact, else 403; step 5: a group bound to another alias of the same user 403, warning 178; step 6: the
// binding stored (removed); step 7: 200 (OK).
SipResponse DataServer::alias_binding(const SipMessage &request, const User &user, const mcdata::Info &info) {
  static const std::string unauthorised = "176 user not authorized to request for binding/unbinding of a functional "
                                          "alias with the MCData group(s) for the MCData user";
  static const std::string no_target = "177 unable to determine target functional alias or group for "
                                       "creating/removing a binding information for the MCData user";
  static const std::string exists = "178 MCData group binding already exists with other functional alias";
  bool allowed = false;
  try {
    allowed = profile(user.id).value("mcdata", Json::object()).value("functional_alias_binding", false);
  } catch (const std::exception &) {
    allowed = false;
  }
  if (!allowed) return reject(403, unauthorised, user.id, "fa-group-binding");
  const auto *lists = part(request, resource_lists_mime);
  const bool binding = info.binding == true;
  const auto &alias = binding ? info.binding_fa_uri : info.unbinding_fa_uri;
  if (!lists || !info.binding || alias.empty()) return reject(403, no_target, user.id, "fa-group-binding");
  std::vector<std::string> groups;
  try {
    groups = parse_resource_list_targets(lists->body);
  } catch (const std::exception &) {
    groups.clear();
  }
  if (groups.empty()) return reject(403, no_target, user.id, "fa-group-binding");
  if (!accepts(request, mcdata::icsi)) return reject(403, "", user.id, "fa-group-binding");
  auto &bound = alias_bindings_[user.id];
  if (binding) {
    for (const auto &group : groups)
      if (const auto found = bound.find(group); found != bound.end() && found->second != alias)
        return reject(403, exists, user.id, "fa-group-binding");
    for (const auto &group : groups) bound[group] = alias;
  } else {
    for (const auto &group : groups)
      if (const auto found = bound.find(group); found != bound.end() && found->second == alias) bound.erase(found);
  }
  event("mcdata_functional_alias_binding",
        {{"user_id", user.id}, {"alias", alias}, {"binding", binding}, {"groups", groups}});
  SipResponse response;
  response.status_code = 200;
  response.headers = {{"P-Asserted-Identity", "<" + service_uri_ + ">"}};
  return response;
}

// TS 24.282 clause 22.2.2.2.3 steps 10 to 17 at a participating server, which does not own the aliases (the checks of
// steps 1 to 5 are functional_alias_publish's): the 200 (step 8), the served user's functional alias information
// entries (steps 10 to 14, served_alias_candidates), the status change of each changed alias passed on to the owning
// server (step 15, clause 22.2.2.2.6) and the NOTIFY with the handled p-id-fa (steps 16 and 17, clause 22.2.2.2.5),
// which lists the entries as they are now ("activating", "deactivating"); the outcome follows in the NOTIFY sent
// when the owning server has answered (onward_alias_answered, owner_alias_notify).
SipResponse DataServer::served_alias_publish(const FunctionalAliasRequest &request, const User &user,
                                             bool deactivate) {
  auto &entries = served_aliases_[user.id];
  const auto onward = served_alias_candidates(entries, request.aliases, deactivate, request.publish_id,
                                              request.take_over);
  if (entries.empty()) served_aliases_.erase(user.id);
  // The aliases offered for take-over are offered again by the owning server's answers to this PUBLISH.
  alias_takeover_possible_.erase(user.id);
  pending_.push_back([this, id = user.id, onward, pid = request.publish_id] {
    for (const auto &[alias, activation] : onward) send_alias_onward(id, alias, activation);
    notify_alias_status(id, pid);
  });
  event(deactivate ? "mcdata_functional_alias_deactivation_passed_on" : "mcdata_functional_alias_activation_passed_on",
        {{"user_id", user.id}, {"aliases", request.aliases}, {"take_over", request.take_over}});
  SipResponse response;
  response.status_code = 200; // step 8
  response.headers = {{"Expires", deactivate ? "0" : "4294967295"}, {"SIP-ETag", random_id()}};
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.2.6: the PUBLISH with the served user's (de)activation of one alias to the server owning
// it: the Request-URI its PSI (step 1), the alias in <mcdata-request-uri> and the user in <mcdata-calling-user-id>
// (step 2), the MCData ICSI (step 3), Expires 4294967295 or 0 (steps 4 and 5), this server's PSI asserted (step 6), a
// new current p-id-fa (step 7) and the per-functional alias document of the served user (step 10), with <take-over>
// for a take-over request (NOTE 8). A final refusal or a timeout (timer F) removes the user's entry for the alias (last
// paragraph); an accepted activation is then followed by the owning server's status (clause 22.2.2.2.7), an accepted
// deactivation ends it.
void DataServer::send_alias_onward(const std::string &id, const std::string &alias, bool activation) {
  const auto users = served_aliases_.find(id);
  if (!aliases_owned_elsewhere() || users == served_aliases_.end() || !users->second.contains(alias)) return;
  auto &entry = users->second.at(alias);
  entry.onward_id = random_id(); // step 7
  mcdata::Info info;
  info.request_uri = alias;
  info.calling_user = id;
  FunctionalAliasStatus status;
  status.mcdata = true;
  status.entity = alias;
  status.tuple_id = id;
  status.per_alias = true;
  status.publish_id = entry.onward_id;
  if (activation) {
    status.entries.push_back({{}, id, "activating", {}});
    status.take_over = entry.take_over; // NOTE 8
  }
  const auto [type, body] = message_body({{std::string(mcdata::info_mime), mcdata::info_xml(info)},
                                          {"application/pidf+xml", functional_alias_status_xml(status)}},
                                         "mcdata-" + random_id());
  sip_.publish(peers_.at(controller_).service_uri, type, body,
               towards_peer(controller_, {{"Event", "presence"},
                                          {"P-Asserted-Service", mcdata::icsi},
                                          {"Expires", activation ? "4294967295" : "0"}}),
               [this, id, alias, activation, pid = entry.onward_id](const SipResponse &answer) {
                 if (answer.status_code < 200) return;
                 pending_.push_back([this, id, alias, activation, pid, code = answer.status_code] {
                   onward_alias_answered(id, alias, activation, pid, code);
                 });
               });
  event("mcdata_functional_alias_onward_publish", {{"user_id", id},
                                                   {"alias", alias},
                                                   {"server", controller_},
                                                   {"activation", activation},
                                                   {"take_over", entry.take_over}});
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.2.6 (the outcome of the PUBLISH) and clause 22.2.2.2.7 (the subscription that follows an
// accepted activation). The owning server offers no take-over between servers, so an activation refused while the
// alias allows a take-over the user has the right to is offered here as "take-over-possible" (clause 3.1).
void DataServer::onward_alias_answered(const std::string &id, const std::string &alias, bool activation,
                                       const std::string &pid, int code) {
  const auto users = served_aliases_.find(id);
  if (users == served_aliases_.end()) return;
  const auto found = users->second.find(alias);
  if (found == users->second.end() || found->second.onward_id != pid) return; // a later change superseded it
  const auto handled = found->second.publish_id; // the client's PUBLISH this outcome answers
  if (code >= 300) {
    // Clause 22.2.2.2.6, last paragraph: the entry is removed.
    const bool offered = activation && !found->second.take_over && alias_takeover_offered(id, alias);
    users->second.erase(found);
    if (offered) alias_takeover_possible_[id].insert(alias);
    unsubscribe_alias_owner(id, alias);
    event("mcdata_functional_alias_onward_refused",
          {{"user_id", id}, {"alias", alias}, {"status", code}, {"take_over_possible", offered}});
  } else if (!activation) {
    users->second.erase(found);
    unsubscribe_alias_owner(id, alias);
    event("mcdata_functional_alias_onward_deactivated", {{"user_id", id}, {"alias", alias}});
  } else {
    subscribe_alias_owner(id, alias);
    return; // clause 22.2.2.2.7: the owning server's NOTIFY tells whether the activation took effect
  }
  if (users->second.empty()) served_aliases_.erase(users);
  notify_alias_status(id, handled);
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 3.1 and 22.2.2.3.3 step 6: whether a refused activation may be offered for take-over: the alias
// allows it (<allow-takeover>) and the user has <allow-takeover-functional-alias-other-user>.
bool DataServer::alias_takeover_offered(const std::string &id, const std::string &alias) {
  try {
    const auto definition = alias_definition(alias);
    return definition && definition->value("allow_takeover", false) &&
           profile(id).value("mcdata", Json::object()).value("functional_alias_takeover", false);
  } catch (const std::exception &) {
    return false;
  }
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.2.7: the subscription to the served user's status for one alias at the owning server: its
// PSI (step 1), the alias and the user in the mcdata-info (step 2), the MCData ICSI (step 3), Expires 4294967295
// (step 4), Accept (step 6), Event "presence" (step 7) and the filter naming the user (step 8, clause 22.3.2).
void DataServer::subscribe_alias_owner(const std::string &id, const std::string &alias) {
  for (const auto &[dialog, followed] : alias_upstream_)
    if (followed.user == id && followed.alias == alias) {
      // The subscription of an earlier activation still stands: its current state is asked for again.
      sip_.request_in_dialog(dialog, "SUBSCRIBE", "", "",
                             {{"Event", "presence"},
                              {"Expires", "4294967295"},
                              {"Accept", "application/pidf+xml"},
                              {"P-Asserted-Service", mcdata::icsi}});
      return;
    }
  mcdata::Info info;
  info.request_uri = alias;
  info.calling_user = id;
  const auto [type, body] =
      message_body({{std::string(mcdata::info_mime), mcdata::info_xml(info)},
                    {std::string(simple_filter_mime), functional_alias_filter_xml(id, true)}},
                   "mcdata-" + random_id());
  const auto dialog = sip_.subscribe(
      peers_.at(controller_).service_uri, "presence", 4294967295u,
      towards_peer(controller_, {{"P-Asserted-Service", mcdata::icsi}, {"Accept", "application/pidf+xml"}}),
      [this, id, alias](const SipResponse &response) {
        if (response.status_code < 300) return;
        pending_.push_back([this, id, alias, status = response.status_code] {
          std::erase_if(alias_upstream_,
                        [&](const auto &entry) { return entry.second.user == id && entry.second.alias == alias; });
          // Without the owning server's status the activation is not known to have taken effect.
          std::string handled;
          if (auto users = served_aliases_.find(id); users != served_aliases_.end()) {
            if (const auto found = users->second.find(alias); found != users->second.end()) {
              if (found->second.status == "activating") handled = found->second.publish_id;
              users->second.erase(found);
            }
            if (users->second.empty()) served_aliases_.erase(users);
          }
          event("mcdata_functional_alias_owner_subscription_refused",
                {{"user_id", id}, {"alias", alias}, {"status", status}});
          notify_alias_status(id, handled);
        });
      },
      type, body);
  alias_upstream_[dialog] = {id, alias};
  event("mcdata_functional_alias_owner_subscribed", {{"user_id", id}, {"alias", alias}, {"server", controller_}});
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.2.7: de-subscribe, an in-dialog SUBSCRIBE with Expires 0.
void DataServer::unsubscribe_alias_owner(const std::string &id, const std::string &alias) {
  for (auto it = alias_upstream_.begin(); it != alias_upstream_.end(); ++it)
    if (it->second.user == id && it->second.alias == alias) {
      try {
        sip_.request_in_dialog(it->first, "SUBSCRIBE", "", "",
                               {{"Event", "presence"},
                                {"Expires", "0"},
                                {"Accept", "application/pidf+xml"},
                                {"P-Asserted-Service", mcdata::icsi}});
      } catch (const std::exception &error) {
        event("mcdata_functional_alias_owner_unsubscribe_failed", {{"user_id", id}, {"reason", error.what()}});
      }
      alias_upstream_.erase(it);
      return;
    }
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.2.7: the owning server's NOTIFY with the per-functional alias status of the served user.
// Listed: an activating entry becomes "activated" (step 1). Not listed: an activated or deactivating entry becomes
// "deactivated" (step 2), and so does an activating one when the NOTIFY carries its p-id-fa (step 3); a deactivated
// entry is removed and the user's status sent to its subscriptions (clause 22.2.2.2.5), with the p-id-fa of the
// client's PUBLISH whose outcome it is (served_alias_owner_status).
SipResponse DataServer::owner_alias_notify(const SipMessage &request) {
  SipResponse response;
  response.status_code = 200;
  const auto upstream = alias_upstream_.find(request.dialog_id);
  if (upstream == alias_upstream_.end()) {
    response.status_code = 481;
    return response;
  }
  const auto [id, alias] = upstream->second;
  if (get_header(request.headers, "Subscription-State").starts_with("terminated")) alias_upstream_.erase(upstream);
  FunctionalAliasStatus status;
  bool parsed = false;
  for (const auto &body :
       request.parts.empty() ? std::vector<BodyPart>{{request.content_type, request.body}} : request.parts) {
    if (body.content_type != "application/pidf+xml") continue;
    try {
      status = parse_functional_alias_status(body.body);
      parsed = true;
    } catch (const std::exception &) {
      response.status_code = 400;
      return response;
    }
  }
  if (!parsed) return response;
  const bool listed =
      std::any_of(status.entries.begin(), status.entries.end(), [&](const auto &entry) { return entry.user == id; }) ||
      (document_user(status, alias) == id && !status.entries.empty());
  const auto users = served_aliases_.find(id);
  if (users == served_aliases_.end()) return response;
  const auto found = users->second.find(alias);
  if (found == users->second.end()) return response;
  auto &entry = found->second;
  const auto outcome =
      served_alias_owner_status(entry.status, listed, status.publish_id, entry.onward_id, entry.publish_id);
  if (!outcome.changed) return response;
  if (outcome.removed) {
    users->second.erase(found);
    if (users->second.empty()) served_aliases_.erase(users);
    pending_.push_back([this, user = id, name = alias] { unsubscribe_alias_owner(user, name); });
  } else {
    entry.status = "activated";
  }
  event("mcdata_functional_alias_owner_status",
        {{"user_id", id}, {"alias", alias}, {"active", listed}, {"p_id_fa", outcome.handled}});
  pending_.push_back([this, user = id, handled = outcome.handled] { notify_alias_status(user, handled); });
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.2.6 for a served user whose service authorisation ends: each alias the user holds or is
// activating is deactivated at the owning server.
void DataServer::deactivate_served_aliases(const std::string &id) {
  const auto users = served_aliases_.find(id);
  if (users == served_aliases_.end()) return;
  std::vector<std::string> aliases;
  for (auto &[alias, entry] : users->second) {
    entry.status = "deactivating";
    entry.publish_id.clear(); // no PUBLISH of the user's
    aliases.push_back(alias);
  }
  for (const auto &alias : aliases) send_alias_onward(id, alias, false);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.3.3 at the server owning the aliases: the PUBLISH of a serving server for one alias (step
// 1) and one user (step 2): 423 below 4294967295 (step 3), 403 for an unknown alias (step 4), a user outside its
// <mcdata-user-list> (step 4a), the maximum reached (step 5) or a take-over that is not possible (step 6); else 200
// (step 7), the user's activation or deactivation (steps 10 to 12; a document about another alias or user changes
// nothing, steps 8 and 9), and the NOTIFY of the status with the handled p-id-fa (steps 13 and 14) to the serving
// servers following the users it changed. The serving server is kept as the one serving the user (how the
// controlling function finds a user's participating function is out of the scope of TS 24.282, clause 9.2.2.4.1.1
// NOTE 4).
SipResponse DataServer::owned_alias_publish(const SipMessage &request, const std::string &peer) {
  const auto refused = [&](int status, const std::string &reason, const std::string &id = {}) {
    event("mcdata_functional_alias_rejected", {{"server", peer}, {"status", status}, {"reason", reason}});
    return reject(status, "", id, "functional-alias");
  };
  if (participating_only()) return refused(403, "not the server owning the aliases");
  const auto *info_part = part(request, mcdata::info_mime);
  if (!info_part) return refused(403, "MCData information missing");
  const auto info = mcdata::parse_info(info_part->body);
  const auto &alias = info.request_uri; // step 1
  const auto &id = info.calling_user;   // step 2
  if (alias.empty() || id.empty()) return refused(403, "alias or user missing");
  if (const auto *user = by_id(id); user && user->peer.empty())
    return refused(403, "a user served here does not come from a peer", id);
  FunctionalAliasStatus status;
  try {
    for (const auto &body : request.parts)
      if (body.content_type == "application/pidf+xml") status = parse_functional_alias_status(body.body);
  } catch (const std::exception &error) {
    return refused(400, error.what(), id);
  }
  if (!status.mcdata) return refused(400, "functional alias of another service", id);
  const auto expires = std::string(get_header(request.headers, "Expires"));
  const bool deactivate = expires == "0";
  if (!deactivate && expires != "4294967295") { // step 3
    SipResponse brief;
    brief.status_code = 423;
    brief.headers = {{"Min-Expires", "4294967295"}};
    return brief;
  }
  std::optional<Json> definition;
  try {
    definition = alias_definition(alias);
  } catch (const std::exception &) {
    definition.reset();
  }
  if (!definition) return refused(403, "unknown functional alias " + alias, id); // step 4
  // Steps 8 and 9: a document about another alias or user changes nothing.
  const bool applies = status.entity == alias && document_user(status, alias) == id;
  auto change = functional_aliases_.change();
  if (applies && deactivate) {
    std::erase(change.next[alias], id); // step 11
  } else if (applies) {
    const auto may_take_over = [&] {
      try {
        return profile(id).value("mcdata", Json::object()).value("functional_alias_takeover", false);
      } catch (const std::exception &) {
        return false;
      }
    };
    const AliasAdmissionRules rules{Service::mcdata, status.take_over, true, true, may_take_over};
    switch (AliasRegistry::admit(change, alias, id, *definition, rules)) {
    case AliasAdmission::Admitted: break;
    case AliasAdmission::NotListed: return refused(403, "user may not activate " + alias, id); // step 4a
    case AliasAdmission::NoneAllowed:
    case AliasAdmission::LimitReached:
      return refused(403,
                     status.take_over ? "take-over not possible for " + alias         // step 6
                                      : "maximum activations reached for " + alias,   // step 5
                     id);
    }
  }
  const auto taken = functional_aliases_.commit(std::move(change));
  std::set<std::string> changed{id};
  for (const auto &[taken_alias, previous] : taken) {
    changed.insert(previous);
    event("mcdata_functional_alias_taken_over", {{"alias", taken_alias}, {"from", previous}, {"by", id}});
  }
  // The participating function serving the user, for the requests the alias brings it (clause 9.2.2.4.1.1 step 6).
  if (applies && !deactivate) peer_served(id, peer);
  event(deactivate ? "mcdata_functional_alias_deactivated" : "mcdata_functional_alias_activated",
        {{"user_id", id},
         {"aliases", std::vector<std::string>{alias}},
         {"take_over", status.take_over},
         {"server", peer}});
  pending_.push_back([this, changed, alias, publisher = id, pid = status.publish_id] {
    // A user served here (a combined server with peers) that lost the alias, and the serving servers.
    for (const auto &user : changed)
      if (user != publisher) notify_alias_status(user, {});
    notify_alias_owners(changed, {alias}, publisher, pid);
  });
  SipResponse response;
  response.status_code = 200; // step 7
  response.headers = {{"Expires", deactivate ? "0" : "4294967295"}, {"SIP-ETag", random_id()}};
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.3.4: a serving server's subscription to one user's status for one alias: the alias and the
// user in the mcdata-info and the same user in the filter (the conditions), 423 below 4294967295 (step 3), 403 for an
// unknown alias (step 4) or a user its <mcdata-user-list> does not name (step 5, the local policy), else 200 (step
// 6) and the NOTIFY of the status (clause 22.2.2.3.5). An in-dialog SUBSCRIBE refreshes it, or ends it with Expires
// 0; either way a NOTIFY of the current status follows.
SipResponse DataServer::owned_alias_subscribe(const SipMessage &request, const std::string &peer) {
  SipResponse response;
  const auto refused = [&](int status, const std::string &reason) {
    event("mcdata_functional_alias_subscription_rejected", {{"server", peer}, {"status", status}, {"reason", reason}});
    response.status_code = status;
    return response;
  };
  const auto expires = std::string(get_header(request.headers, "Expires"));
  if (const auto existing = peer_alias_subscriptions_.find(request.dialog_id);
      existing != peer_alias_subscriptions_.end()) {
    response.status_code = 200;
    response.headers = {{"Expires", expires == "0" ? "0" : "4294967295"}};
    if (expires == "0") existing->second.ended = true;
    pending_.push_back([this, dialog = request.dialog_id] { notify_peer_alias(dialog); });
    return response;
  }
  if (participating_only()) return refused(403, "not the server owning the aliases");
  const auto *info_part = part(request, mcdata::info_mime);
  if (!info_part) return refused(403, "MCData information missing");
  const auto info = mcdata::parse_info(info_part->body);
  std::string filtered;
  for (const auto &body : request.parts)
    if (body.content_type == simple_filter_mime) try {
        filtered = parse_functional_alias_filter(body.body);
      } catch (const std::exception &) {
        return refused(400, "invalid filter");
      }
  if (info.request_uri.empty() || info.calling_user.empty() || filtered != info.calling_user)
    return refused(403, "alias, user or filter missing");
  if (expires != "0" && expires != "4294967295") { // step 3
    response.headers = {{"Min-Expires", "4294967295"}};
    return refused(423, "Expires below 4294967295");
  }
  std::optional<Json> definition;
  try {
    definition = alias_definition(info.request_uri);
  } catch (const std::exception &) {
    definition.reset();
  }
  if (!definition) return refused(403, "unknown functional alias " + info.request_uri); // step 4
  const auto users = definition->value(alias_user_list(Service::mcdata), std::vector<std::string>{});
  if (std::find(users.begin(), users.end(), info.calling_user) == users.end())
    return refused(403, "not authorised for " + info.request_uri); // step 5
  peer_alias_subscriptions_[request.dialog_id] = {info.request_uri, info.calling_user, expires == "0"};
  response.status_code = 200; // step 6
  response.headers = {{"Expires", expires}};
  event("mcdata_functional_alias_peer_subscribed",
        {{"server", peer}, {"alias", info.request_uri}, {"user_id", info.calling_user}});
  pending_.push_back([this, dialog = request.dialog_id] { notify_peer_alias(dialog); });
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.3.5: the NOTIFY of one user's status for one alias to its serving server: the user's tuple
// with the "expires" of its activation (step 3 a) while it is active, none otherwise; the handled p-id-fa (step 3 b).
// The body is protected as any body to that peer (the SIP engine's body filter).
void DataServer::notify_peer_alias(const std::string &dialog, const std::string &publish_id) {
  const auto found = peer_alias_subscriptions_.find(dialog);
  if (found == peer_alias_subscriptions_.end()) return;
  const auto subscription = found->second;
  FunctionalAliasStatus status;
  status.mcdata = true;
  status.entity = subscription.alias;
  status.per_alias = true;
  status.publish_id = publish_id;
  const bool active = functional_aliases_.active(subscription.alias, subscription.user);
  if (active) {
    status.tuple_id = subscription.user;
    status.entries.push_back({{}, subscription.user, {}, activation_expiry(max_expires_s)});
  }
  if (subscription.ended) peer_alias_subscriptions_.erase(found);
  try {
    sip_.notify(dialog, "presence", subscription.ended ? "terminated;reason=timeout" : "active",
                "application/pidf+xml", functional_alias_status_xml(status));
  } catch (const std::exception &error) {
    event("mcdata_functional_alias_peer_notify_failed", {{"user_id", subscription.user}, {"reason", error.what()}});
    return;
  }
  event("mcdata_functional_alias_peer_notified", {{"user_id", subscription.user},
                                                  {"alias", subscription.alias},
                                                  {"active", active},
                                                  {"p_id_fa", publish_id},
                                                  {"terminated", subscription.ended}});
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.3.5: the serving servers following one of the users for one of the aliases are notified, the
// publisher's with the handled p-id-fa.
void DataServer::notify_alias_owners(const std::set<std::string> &users, const std::set<std::string> &aliases,
                                     const std::string &publisher, const std::string &publish_id) {
  std::vector<std::pair<std::string, std::string>> due;
  for (const auto &[dialog, subscription] : peer_alias_subscriptions_)
    if (aliases.contains(subscription.alias) && users.contains(subscription.user))
      due.emplace_back(dialog, subscription.user == publisher ? publish_id : std::string{});
  for (const auto &[dialog, pid] : due) notify_peer_alias(dialog, pid);
}

} // namespace mcx

