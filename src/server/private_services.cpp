//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// Private call and group services relayed by SIP MESSAGE: private call call-back, remotely initiated private and
// group calls, private call transfer and forwarding, remote change of the selected group and the emergency remote
// floor request trigger (member functions of McServer).
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), TS 24.229.

#include "server.hpp"

#include "mcx/remote_floor.hpp"

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.5.4 steps 4 to 9 (and the corresponding steps of the other services relayed by SIP
// MESSAGE): send the SIP MESSAGE request with the service information to the target user, with Accept-Contact
// header fields for the media feature tag and the ICSI and the P-Asserted-Service header field; unless
// `keep_request_uri`, the <mcptt-request-uri> is set to the target's ID.
//
// With `answer_transaction` (a client's request answered later, SipResponse::deferred), the target's final response
// is the answer: TS 24.379 clauses 10.1.4.3.1, 10.1.4.3.2, 10.1.4.4, 10.1.5.3.1, 10.1.5.3.2, 10.1.5.4, 11.1.5.3.1,
// 11.1.5.3.2, 11.1.5.4, 11.1.7.3.1, 11.1.7.3.2, 11.1.7.4, 11.1.8.3.1, 11.1.8.4, 11.1.9.3.1 and 11.1.9.4 (TS 24.281
// clauses 9.2.4.3.1, 9.2.4.3.2 and 9.2.4.4): "Upon receipt of a SIP 2xx response" a 200 (OK) goes to the client;
// "Upon receipt of a SIP 4xx, 5xx or 6xx response" that error response does. Those are the rules of the remote floor
// trigger as well (remote_floor_reply).
void McServer::relay_service_message(const User &target, McpttInfo info, bool keep_request_uri,
                                     const std::string &answer_transaction) {
  if (!keep_request_uri) info.request_uri = target.id;
  SipResponseHandler handler;
  if (!answer_transaction.empty())
    handler = [this, answer_transaction, target_id = target.id](const SipResponse &answer) {
      if (answer.status_code < 200) return;
      schedule([this, answer_transaction, target_id, answer] {
        sip_.respond(answer_transaction, remote_floor_reply(answer));
        event("private_service_answered", {{"target", target_id}, {"status", answer.status_code}});
      });
    };
  sip_.request("MESSAGE", keep_request_uri ? target.sip : user_request_uri(target), svc_.info_mime,
               service_info_xml_(info),
               user_route(target, {{"P-Asserted-Service", svc_.icsi},
                                   {"Accept-Contact", feature_accept()},
                                   {"Accept-Contact", icsi_accept()}}),
               std::move(handler));
}

//------------------------------------------------------------------------------
// Helper: reject a service request relayed by SIP MESSAGE: set the status and the Warning, report the rejection
// and return the response.
SipResponse McServer::private_service_rejected(SipResponse &response, const User &user, int status,
                                               const std::string &warning) {
  response.status_code = status;
  if (!warning.empty()) response.headers = {{"Warning", warning_value(warning)}};
  event("private_service_rejected", {{"user_id", user.id}, {"status", status}, {"warning", warning}});
  return response;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.5.4 (combined participating and controlling function): relay a remotely initiated group
// call request (to the remote user) or response (to the requesting user) after its authorisation.
SipResponse McServer::relay_remote_group_call(const User &user, McpttInfo &info, const std::string &target,
                                              const User &recipient, const std::string &service_type,
                                              const std::string &transaction) {
  SipResponse response;
  const auto reject = [&](int status, const std::string &warning) {
    return private_service_rejected(response, user, status, warning);
  };
  const bool request = service_type == "remotely-initiated-group-call-request";

  // <mcptt-request-uri> names the targeted group (request) or the group that
  // was called (response, TS 24.379 clause 10.1.5.2.2 step 1e).
  const auto group = info.request_uri;
  if (group.empty()) return reject(403, warn(Warning::called_party_unknown));
  if (request && !private_policy_flag(requester_rules(user, "group_call"), "remote_init"))
    return reject(403, warn(Warning::remote_group_call_not_authorised));

  // TS 24.379 clause 10.1.5.4 step 2A: no remotely initiated call on a preconfigured-use-only group.
  bool preconfigured = false;
  try {
    preconfigured = internal("gms", "/internal/group?id=" + url_encode(group)).value("preconfigured_use_only", false);
  } catch (const std::exception &) {} // an unknown group fails the affiliation check below
  if (preconfigured) return reject(403, warn(Warning::preconfigured_use_only));

  // TS 24.379 clause 10.1.5.4 step 3: the remote user must be affiliated to the group.
  if (request && !affiliated(target, group)) return reject(403, warn(Warning::not_affiliated));
  // TS 24.379 clause 10.1.5.4 step 7: the group moves to <mcptt-calling-group-id>; relay_service_message
  // sets <mcptt-request-uri> to the listed user.
  info.calling_user = user.id;
  info.calling_group = group;
  info.called_party.clear();
  info.client_id.clear();
  if (request) remember_ric_priority(target, group, info);
  relay_service_message(recipient, info, false, transaction);
  if (request)
    event("group_remote_init_relayed", {{"user_id", user.id}, {"remote", target}, {"group", group}});
  else
    event("group_remote_init_response_relayed", {{"user_id", user.id}, {"requester", target}, {"group", group}});
  response.deferred = true;
  return response;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.4.4 and TS 24.281 clause 9.2.4.4 (combined participating and controlling function):
// relay a remote change of the selected group request (to the targeted user) or response (to the requester)
// after its authorisation.
SipResponse McServer::relay_group_selection_change(const User &user, McpttInfo &info, const std::string &target,
                                                   const User &recipient, const std::string &service_type,
                                                   const std::string &transaction) {
  SipResponse response;
  const auto reject = [&](int status, const std::string &warning) {
    return private_service_rejected(response, user, status, warning);
  };
  const bool request = service_type == "group-selection-change-request";
  const auto group = info.request_uri;
  if (group.empty()) return reject(403, warn(Warning::called_party_unknown));
  if (request) {
    // TS 24.281 clause 9.2.4.3.1 step 3a (TS 24.379 clause 10.1.4.3.1 step 3a): the targeted user must be in
    // <RemoteGroupSelectionURIList>. The step names <mcvideo-request-uri>, which holds the group; the client
    // procedure (TS 24.281 clause 9.2.4.2.1 step 1) checks the targeted user, as done here.
    const auto allowed = user_profile(user.id).value("remote_group_selection", std::vector<std::string>{});
    if (std::find(allowed.begin(), allowed.end(), target) == allowed.end())
      return reject(403, warn(Warning::group_selection_not_authorised));
  }
  // TS 24.281 clause 9.2.4.4 step 2A (TS 24.379 clause 10.1.4.4 step 2A): not a preconfigured-use-only group.
  Json profile;
  try {
    profile = group_profile(group);
  } catch (const std::exception &) {
    // No group document: no restriction to apply here.
  }
  if (profile.value("preconfigured_use_only", false)) return reject(403, warn(Warning::preconfigured_use_only));
  info.service.erase("affiliation-required");
  if (request && !affiliated(target, group)) {
    // TS 24.281 clause 9.2.4.4 step 3a: a user not affiliated but eligible is asked to affiliate (step 8a);
    // one who is not a member is refused with 120.
    if (!profile.is_object() || !profile.contains("members") || !member(profile, target))
      return reject(403, warn(Warning::not_affiliated));
    info.service["affiliation-required"] = "true";
  }
  // TS 24.281 clause 9.2.4.4 step 7: the group moves to <calling-group-id>, the targeted user to <request-uri>.
  info.calling_user = user.id;
  info.calling_group = group;
  info.client_id.clear();
  relay_service_message(recipient, info, false, transaction);
  event(request ? "group_selection_change_relayed" : "group_selection_change_response_relayed",
        {{"user_id", user.id},
         {"target", target},
         {"group", group},
         {"affiliation_required", info.service.contains("affiliation-required")},
         {"outcome", info.service.contains("selected-group-change-outcome")
                         ? info.service.at("selected-group-change-outcome")
                         : ""}});
  response.deferred = true;
  return response;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 11.1.5.4, 11.1.7.4, 11.1.8.4 and 11.1.9.4: authorise a private call call-back, remotely
// initiated private call, transfer or forwarding request of the given type with the requester's <private-call>
// ruleset, and store the transfer or forwarding mapping its private call will need. Returns the rejection, or
// nothing.
std::optional<SipResponse> McServer::authorize_private_service(const User &user, McpttInfo &info,
                                                               const std::string &target, const Json &policy,
                                                               const std::string &type, SipResponse &response) {
  const auto reject = [&](int status, const std::string &warning) {
    return private_service_rejected(response, user, status, warning);
  };
  const auto in_private_call_with = [&](const std::string &peer, bool established) {
    for (const auto &[key, session] : sessions_)
      if (session->private_call &&
          std::find(session->members.begin(), session->members.end(), user.id) != session->members.end() &&
          std::find(session->members.begin(), session->members.end(), peer) != session->members.end() &&
          session->established == established)
        return true;
    return false;
  };
  const auto deadline = monotonic_ms() + 60000;
  if (type == "private-call-call-back-request" && !private_policy_flag(policy, "callback"))
    return reject(403, warn(Warning::call_back_not_authorised));
  if (type == "private-call-call-back-cancel-request" && !private_policy_flag(policy, "callback_cancel"))
    return reject(403, warn(Warning::call_back_cancel_not_authorised));
  if (type == "remotely-initiated-private-call-request") {
    if (!private_policy_flag(policy, "remote_init"))
      return reject(403, warn(Warning::remote_private_call_not_authorised));
    if (info.called_party.empty()) return reject(403, warn(Warning::called_party_unknown));
    remember_ric_priority(target, info.called_party, info);
  }
  if (type == "transfer-private-call-request") {
    // The requester transfers the user it is in an established private call with.
    if (!private_policy_flag(policy, "transfer") || !in_private_call_with(target, true) || info.called_party.empty())
      return reject(403, warn(Warning::transfer_not_authorised));
    auto destination = info.called_party;
    if (info.call_to_functional_alias == true) {
      auto users = functional_alias_users(destination);
      std::erase(users, target);
      if (users.empty()) return reject(403, warn(Warning::called_party_unknown));
      info.called_functional_alias = destination;
      info.called_party = destination = users.front();
    }
    transfer_mappings_[target] = {destination, deadline};
  }
  if (type == "forward-private-call-request") {
    // Manual forwarding of a ringing incoming private call (TS 24.379 clause 11.1.9.2.1).
    const auto orig =
        info.service.contains("forwarding-target-orig-id") ? info.service.at("forwarding-target-orig-id") : "";
    if (!private_policy_flag(policy, "forward_manual") || !in_private_call_with(target, false) || orig.empty())
      return reject(403, warn(Warning::forwarding_not_authorised));
    std::string destination = orig;
    if (info.call_to_functional_alias == true) {
      auto users = functional_alias_users(orig);
      std::erase(users, target);
      if (users.empty()) return reject(403, warn(Warning::called_party_unknown));
      destination = users.front();
    }
    info.service["forwarded-by-mcptt-id"] = user.id;
    info.service["forwarding-target-id"] = destination;
    // TS 24.379 clause 11.1.9.4 8) b) v), vi) and c): whether the target was resolved from a functional alias.
    info.service["forwarding-target-is-functional-alias"] = info.call_to_functional_alias == true ? "true" : "false";
    if (info.call_to_functional_alias) info.call_to_functional_alias = false;
    forwarding_mappings_[target] = {destination, deadline};
  }
  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 11.1.5.3, 11.1.5.4, 11.1.7.3, 11.1.7.4, 11.1.8.3, 11.1.8.4, 11.1.9.3 and 11.1.9.4 (combined
// participating and controlling function): private call call-back, remotely initiated private call, transfer and
// forwarding requests and responses; with clauses 10.1.5.3 and 10.1.5.4 remotely initiated group calls and with
// clauses 10.1.4.3 and 10.1.4.4 (TS 24.281 clause 9.2.4) remote changes of the selected group: authorise the
// originator, then relay to the single listed user.
SipResponse McServer::private_service_message(const SipMessage &message, const User &user, McpttInfo info) {
  SipResponse response;
  const auto reject = [&](int status, const std::string &warning) {
    return private_service_rejected(response, user, status, warning);
  };
  const auto service_type = info.service.contains("request-type")    ? info.service.at("request-type")
                            : info.service.contains("response-type") ? info.service.at("response-type")
                                                                     : std::string{};

  // A service MESSAGE names its service in <request-type> or <response-type>.
  if (service_type.empty() || info.client_id != user.client || !accepts_mcptt(message) ||
      message.request_uri != cfg_.at(svc_.name).at("service_uri").get<std::string>())
    return reject(403, "");
  std::string target;
  for (const auto &part : message.parts)
    if (part.content_type == resource_lists_mime) {
      try {
        target = parse_private_call_target(part.body);
      } catch (const std::exception &) {
        return reject(403, warn(Warning::called_party_unknown));
      }
    }
  if (target.empty() || target == user.id) return reject(403, warn(Warning::called_party_unknown));
  const auto *recipient = by_id(target);
  if (!recipient || recipient->expires <= std::time(nullptr)) return reject(480, "");

  // Remotely initiated group call (TS 24.379 clause 10.1.5): the resource list names
  // the remote user (request) or the requesting user (response); the group is
  // in mcptt-request-uri. Combined participating and controlling function.
  if (service_type == "remotely-initiated-group-call-request" ||
      service_type == "remotely-initiated-group-call-response")
    return relay_remote_group_call(user, info, target, *recipient, service_type, message.transaction_id);

  // Remote change of the selected group (TS 24.379 clause 10.1.4, TS 24.281 clause 9.2.4): the group
  // is in <request-uri>, the targeted user (request) or the requester (response) in
  // the resource list. Combined participating and controlling function.
  if (service_type == "group-selection-change-request" || service_type == "group-selection-change-response")
    return relay_group_selection_change(user, info, target, *recipient, service_type, message.transaction_id);
  const auto policy = requester_rules(user, "private_call");
  const auto type = info.service.contains("request-type") ? info.service.at("request-type") : std::string{};
  if (auto refused = authorize_private_service(user, info, target, policy, type, response)) return *refused;
  info.calling_user = user.id;
  info.client_id.clear();
  relay_service_message(*recipient, info, false, message.transaction_id);
  event("private_service_relayed", {{"user_id", user.id}, {"target", target}, {"type", service_type}});
  response.deferred = true;
  return response;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 18.1.2.2 step 7 and annex G: the server's view of a client's MCPTT emergency state: its user has an
// outstanding emergency group call or emergency alert on a group (clauses 10.1.1.4.x, 12.1.3.1), or an emergency
// private call of its own (clause 11.1.1.4.3), not cancelled since.
bool McServer::in_emergency_state(const std::string &id) const {
  for (const auto &[group, state] : priorities_)
    if ((state.emergency && state.emergency_users.contains(id)) || state.alerts.contains(id)) return true;
  for (const auto &[key, session] : sessions_)
    if (session && session->private_call && session->priority.emergency && session->priority.emergency_users.contains(id))
      return true;
  return false;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 18.1.2.2 steps 5 and 6: whether the trigger targets an ongoing emergency call: the group's call
// with its in-progress emergency state set, or an emergency private call between the target and the requester.
bool McServer::remote_floor_call_ongoing(const std::string &group, const std::string &target,
                                         const std::string &requester) {
  if (!group.empty()) {
    const auto state = priorities_.find(group);
    const auto session = sessions_.find(group);
    return state != priorities_.end() && state->second.emergency && session != sessions_.end() && session->second &&
           !session_legs(*session->second).empty();
  }
  for (const auto &[key, session] : sessions_)
    if (session && session->private_call && session->ambient.empty() && session->priority.emergency &&
        has_leg(*session, target) && has_leg(*session, requester))
      return true;
  return false;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 18.1.2.1 (originating participating function), 18.1.3 (controlling function) and 18.1.2.2
// (terminating participating function), combined: an emergency remote floor request trigger from a served user goes,
// after the checks of each, to the client of the user listed in its resource list (clause 6.3.2.2.11), and that
// client's final response goes back to the requester (answered later: `response.deferred`).
SipResponse McServer::remote_floor_trigger(const SipMessage &message, const User &user, const McpttInfo &info) {
  SipResponse response;
  const auto reject = [&](int status, const std::string &warning) {
    response.status_code = status;
    if (!warning.empty()) response.headers = {{"Warning", warning_value(warning)}};
    event("remote_floor_trigger_rejected", {{"user_id", user.id}, {"status", status}, {"warning", warning}});
    return response;
  };
  // TS 24.379 clause 18.1.1.1 2) b) and f): the MCPTT ICSI, to this participating function's PSI; TS 24.379 clause
  // 18.1.2.1 step 4: <allow-trigger-remote-floor-request> of the requester's user profile (TS 24.484 clause 8.3.2.7).
  // A trigger from a peer function was checked by the requester's participating function.
  if (user.peer.empty()) {
    if (!accepts_mcptt(message) || message.request_uri != cfg_.at(svc_.name).at("service_uri").get<std::string>())
      return reject(403, "");
    if (!user_profile(user.id).value("trigger_remote_floor_request", false))
      return reject(403, warn(Warning::remote_floor_not_authorised));
  }
  // TS 24.379 clause 18.1.1.1 2) e) and clause 18.1.3 step 6) b): the targeted user, the single entry of the list.
  std::string target;
  for (const auto &part : message.parts)
    if (part.content_type == resource_lists_mime) {
      try {
        if (!target.empty()) throw std::runtime_error("several resource lists");
        target = parse_private_call_target(part.body);
      } catch (const std::exception &) {
        return reject(403, warn(Warning::called_party_unknown));
      }
    }
  if (target.empty()) return reject(403, warn(Warning::called_party_unknown));
  // TS 24.379 clause 18.1.2.2 steps 2 and 3: the binding of the targeted MCPTT ID.
  const auto *recipient = by_id(target);
  if (!recipient || recipient->expires <= std::time(nullptr)) return reject(404, "");
  // TS 24.379 clause 18.1.2.2 steps 4 to 7.
  const auto &group = info.request_uri;
  if (const auto refusal = remote_floor_refusal(!group.empty(), remote_floor_call_ongoing(group, target, user.id),
                                                in_emergency_state(target)))
    return reject(403, warn(*refusal));

  // TS 24.379 clause 18.1.2.2 steps 9 to 12 (clause 6.3.2.2.11): the SIP MESSAGE to the target's client, and its
  // final response back to the requester (clauses 18.1.2.2, 18.1.3 and 18.1.2.1 on the response).
  const auto out = remote_floor_trigger_out(info, user.id, target);
  sip_.request("MESSAGE", user_request_uri(*recipient), svc_.info_mime, service_info_xml_(out),
               user_route(*recipient, {{"P-Asserted-Service", svc_.icsi},
                                       {"Accept-Contact", feature_accept()},
                                       {"Accept-Contact", icsi_accept()}}),
               [this, transaction = message.transaction_id, id = user.id, target](const SipResponse &answer) {
                 if (answer.status_code < 200) return;
                 schedule([this, transaction, id, target, answer] {
                   sip_.respond(transaction, remote_floor_reply(answer));
                   event("remote_floor_trigger_answered",
                         {{"user_id", id}, {"target", target}, {"status", answer.status_code}});
                 });
               });
  event("remote_floor_trigger_relayed", {{"user_id", user.id}, {"target", target}, {"group", group}});
  response.deferred = true;
  return response;
}

} // namespace mcx
