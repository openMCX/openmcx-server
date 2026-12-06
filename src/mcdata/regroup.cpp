//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The regroup using a preconfigured group at the combined participating, controlling and non-controlling MCData function
// (member functions of DataServer, declared in data_server.hpp): TS 24.282 clause 23.2 (group regroup: 23.2.2.2 and
// 23.2.2.3 participating, 23.2.3.1 and 23.2.3.2 controlling, 23.2.4.1 and 23.2.4.2 non-controlling, 23.2.2.4 and
// 23.2.2.5 the notifications of the clients) and clause 23.3 (user regroup: 23.3.2.2, 23.3.2.3, 23.3.3.1, 23.3.3.2,
// 23.3.2.4, 23.3.2.5), with the regroup document of annex D.6.
//
// Where the specification leaves a point open, this coding takes:
//   - the requests between the functions (to the controlling function, the non-controlling functions and the
//     terminating participating functions) are internal to this server; the answer of a non-controlling function that
//     refuses (23.2.4.1 step 2: a constituent group already regrouped, 403 "148") makes the controlling function's
//     answer 480 (23.2.3.1 step 7); a constituent group the GMS does not know, or a preconfigured group it does not
//     know (23.2.3.1 step 2, 23.3.3.1 step 2), is one it cannot handle: 480;
//   - the proposed regroup identity is in use (23.2.3.1 step 3, 23.3.3.1 step 3) when it is an ongoing regroup's or a
//     group of the GMS;
//   - the regroup is a group of the MCData server while it lasts: its group document is the preconfigured group's
//     (23.1: the regroup takes its configuration from it) with the regroup's members (the users belonging to a
//     constituent group, or the users of <users-for-regroup>), and the members told of it are affiliated with it
//     (23.2.2.4 3) h)) until its removal (23.2.2.5 3) h)); a constituent group is "regrouped" (23.2.4.1 3) d)) meanwhile;
//   - the notifications of the clients carry the MCData info body of the request (23.2.2.4 3) d)) without its access
//     token, which is for the participating function only.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19).

#include "data_server.hpp"

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.282 clauses 23.2.2.2, 23.2.2.3, 23.3.2.2 and 23.3.2.3: a SIP MESSAGE with an
// application/vnd.3gpp.mcdata-regroup+xml body from a served user: the creation of a group regroup (<groups-for-regroup>)
// or of a user regroup (<users-for-regroup>), or the removal of a regroup.
SipResponse DataServer::regroup_message(const SipMessage &request, const User &user, const BodyPart &body) {
  Regroup regroup;
  try {
    regroup = parse_regroup(body.body, mcdata_service);
  } catch (const std::exception &error) {
    event("mcdata_regroup_unreadable", {{"user_id", user.id}, {"reason", error.what()}});
    return reject(400, "", user.id, "regroup");
  }
  const bool authorised = profile_grants(user.id, features::may_regroup);
  if (regroup.action == "remove") {
    // TS 24.282 clause 23.2.2.3 step 3 (23.3.2.3): <allow-regroup>; clause 23.2.3.2 step 2: an unknown regroup.
    if (!authorised) return reject(403, "161 user not authorised to request removal of a regroup", user.id, "regroup");
    if (!regroups_.contains(regroup.regroup_uri))
      return reject(403, "163 the group identity indicated in the request does not exist", user.id, "regroup");
    return regroup_remove(request, user, regroup.regroup_uri);
  }
  if (regroup.action != "create") return reject(400, "", user.id, "regroup");
  const bool by_users = !regroup.users.empty();
  // TS 24.282 clause 23.2.2.2 step 3 / 23.3.2.2 step 3: <allow-regroup>.
  if (!authorised)
    return reject(403,
                  by_users ? "160 user not authorised to request creation of a regroup"
                           : "160 user not authorised to request creation of a group regroup",
                  user.id, "regroup");
  if (regroup.regroup_uri.empty() || regroup.preconfigured_group.empty() || (by_users == !regroup.groups.empty()))
    return reject(400, "", user.id, "regroup");
  // TS 24.282 clauses 23.2.3.1 step 2 / 23.3.3.1 step 2: the preconfigured group must be one this server handles.
  if (!fetch_group_document(regroup.preconfigured_group)) return reject(480, "", user.id, "regroup");
  // Step 3: the proposed regroup identity in use (answered by regroup_create_status below).
  const bool in_use = regroups_.contains(regroup.regroup_uri) || fetch_group_document(regroup.regroup_uri);
  bool refused = false;
  RegroupState state;
  state.preconfigured = regroup.preconfigured_group;
  state.creator = user.id;
  state.groups = regroup.groups;
  if (by_users) {
    // TS 24.282 clause 23.3.3.1 steps 4 to 6 with clause 23.3.2.4: the users of <users-for-regroup> served here; none
    // served, no 200 (OK) from any terminating participating function: 480 (step 7).
    for (const auto &id : regroup.users)
      if (by_id(id)) state.members.insert(id);
    state.affiliated = state.members;
  } else {
    // TS 24.282 clause 23.2.4.1 step 2 (a constituent group already regrouped: 403 "148", so 480 at the controlling
    // function, 23.2.3.1 step 7) and steps 5 and 6: the users belonging to and affiliated with a constituent group.
    for (const auto &group : regroup.groups) {
      const auto document = fetch_group_document(group);
      if (!document || regrouped_by_.contains(group)) {
        event("mcdata_regroup_constituent_refused",
              {{"user_id", user.id}, {"group_id", group}, {"reason", document ? "148 group is regrouped" : "unknown"}});
        refused = true;
        break;
      }
      for (const auto &member : document->value("mcdata", Json::object()).value("members", Json::array()))
        if (member.is_string()) {
          state.members.insert(member.get<std::string>());
          if (affiliated(member, group)) state.affiliated.insert(member.get<std::string>());
        }
    }
  }
  switch (features::regroup_create_status(in_use, refused, by_users, state.members.size())) {
  case 403: return reject(403, "165 group ID for regroup already in use", user.id, "regroup");
  case 480: return reject(480, "", user.id, "regroup");
  default: break;
  }
  // TS 24.282 clauses 23.2.2.4 3) e) / 23.3.2.4 3) e): the regroup document told to the users is the request's
  // without <users-for-regroup> (group regroup) or <groups-for-regroup> (user regroup), which a request names only one
  // of: the request's document as it is.
  std::string document;
  try {
    document = regroup_xml(regroup, mcdata_service);
  } catch (const std::exception &error) {
    event("mcdata_regroup_unreadable", {{"user_id", user.id}, {"reason", error.what()}});
    return reject(400, "", user.id, "regroup");
  }
  for (const auto &group : regroup.groups) regrouped_by_[group] = regroup.regroup_uri; // 23.2.4.1 3) d)
  regroups_[regroup.regroup_uri] = state;
  event("mcdata_regroup_created", {{"user_id", user.id},
                                   {"regroup", regroup.regroup_uri},
                                   {"preconfigured_group", state.preconfigured},
                                   {"groups", state.groups},
                                   {"members", state.members},
                                   {"affiliated", state.affiliated}});
  // TS 24.282 clauses 23.2.2.4 / 23.3.2.4: each user is told.
  regroup_notify(request, state.affiliated, "create", document);
  SipResponse response;
  response.status_code = 200; // TS 24.282 clause 23.2.3.1 step 6 a), 23.3.3.1 step 6 a)
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 23.2.3.2 steps 3 to 5 (23.3.3.2) with clauses 23.2.4.2 and 23.2.2.5 (23.3.2.5): 200 (OK); each
// user affiliated with the regroup told of its removal (the regroup document without <users-for-regroup> and
// <groups-for-regroup>) and deaffiliated from it; the constituent groups no longer regrouped.
SipResponse DataServer::regroup_remove(const SipMessage &request, const User &user, const std::string &tgi) {
  const auto found = regroups_.find(tgi);
  const auto state = found->second;
  regroups_.erase(found);
  for (const auto &group : state.groups)
    if (const auto by = regrouped_by_.find(group); by != regrouped_by_.end() && by->second == tgi)
      regrouped_by_.erase(by);
  Regroup notice;
  notice.action = "remove";
  notice.regroup_uri = tgi;
  regroup_notify(request, state.affiliated, "remove", regroup_xml(notice, mcdata_service));
  event("mcdata_regroup_removed", {{"user_id", user.id}, {"regroup", tgi}, {"told", state.affiliated}});
  SipResponse response;
  response.status_code = 200;
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 23.2.2.4 step 3 and 23.2.2.5 step 3 (23.3.2.4, 23.3.2.5): a SIP MESSAGE to each user: the
// Accept-Contact and Reject-Contact header fields of the request (b)), Request-URI the user's public user identity
// (c)), the MCData info body of the request (d)), the regroup document (e)), P-Asserted-Identity the participating
// function's PSI (f), which the SIP core asserts on the server's requests as on its others) and P-Asserted-Service the
// MCData ICSI (the service of the request, TS 24.229); the MCData info body protected for the recipient's client
// (clause 6.5.2.3), never in the clear.
void DataServer::regroup_notify(const SipMessage &request, const std::set<std::string> &ids, const std::string &action,
                                const std::string &document) {
  mcdata::Info info;
  if (const auto *body = part(request, mcdata::info_mime)) info = mcdata::parse_info(body->body);
  info.access_token.clear();
  std::vector<SipHeader> headers;
  for (const auto &header : request.headers) {
    std::string name = header.name;
    for (auto &character : name) character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
    if (name == "accept-contact" || name == "a" || name == "reject-contact" || name == "j")
      headers.push_back({header.name, header.value});
  }
  headers.push_back({"P-Asserted-Service", std::string(mcdata::icsi)});
  for (const auto &id : ids) {
    const auto *target = by_id(id);
    if (!target) continue;
    std::vector<BodyPart> parts{{mcdata::info_mime, mcdata::info_xml(info)}};
    try {
      parts = seal_for(target->sip, std::move(parts));
    } catch (const CskExpired &error) {
      csk_expired_not_sent(target->id, "regroup notification", error);
      continue;
    }
    parts.push_back({regroup_mime_of(mcdata_service), document});
    const auto boundary = "mcdata-" + random_id();
    sip_.request("MESSAGE", target->sip, "multipart/mixed; boundary=" + boundary, multipart_body(parts, boundary),
                 headers, [this, id, action](const SipResponse &answer) {
                   if (answer.status_code >= 200)
                     event("mcdata_regroup_notify_result",
                           {{"user_id", id}, {"action", action}, {"status", answer.status_code}});
                 });
  }
}

//------------------------------------------------------------------------------
// The group document of an ongoing regroup (see the header comment): the preconfigured group's, its identity the
// regroup's and its members the regroup's.
std::optional<Json> DataServer::regroup_document(const std::string &tgi, const RegroupState &state) {
  auto document = fetch_group_document(state.preconfigured);
  if (!document) return std::nullopt;
  (*document)["id"] = tgi;
  document->erase("regrouped");
  if (!document->contains("mcdata") || !(*document)["mcdata"].is_object()) (*document)["mcdata"] = Json::object();
  (*document)["mcdata"]["members"] = Json(std::vector<std::string>(state.members.begin(), state.members.end()));
  return document;
}

} // namespace mcx
