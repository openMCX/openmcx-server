//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Ad hoc group calls and ad hoc group emergency alerts: setup, rejoin, participant list or criteria and their
// modification (members of McServer).
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19).

#include "server.hpp"

namespace mcx {

//------------------------------------------------------------------------------
// Helper: the session policy of an ad hoc group call: at least two participants, floor control protected under
// each user's CSK when the server's keying configuration protects floor control (TS 33.180 clause 9.4.2,
// adhoc_floor_protected), no required members. An MCPTT ad hoc group call is released when the initiator leaves
// unless configured otherwise (local policy of TS 24.379 clause 6.3.8.1 item 3); TS 24.281 clause 6.3.8.1 item 3
// limits that to a pre-arranged MCVideo group call, so an MCVideo ad hoc group call goes on without its initiator.
Json McServer::adhoc_call_policy() const {
  auto policy = cfg_.at(svc_.name).value("adhoc_call", Json::object());
  policy["minimum_participants"] = 2;
  policy["protect_floor"] = adhoc_floor_protected(cfg_.value("security", Json()), keys_ != nullptr);
  if (svc_.service == Service::mcvideo)
    policy["end_when_initiator_leaves"] = false;
  else if (!policy.contains("end_when_initiator_leaves"))
    policy["end_when_initiator_leaves"] = true;
  policy.erase("required_members");
  return policy;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.3.2.1.2 step 7 ii: the terminating participating function commences an MCPTT ad hoc group call
// automatically "based on local policy", whatever the member's Answer-Mode Indication: the configuration's
// mcptt.adhoc_call.auto_commencement (default false: steps 7 i and 8 alone). TS 24.281 has no such step for MCVideo.
bool McServer::adhoc_auto_commencement(const Session &session) const {
  return session.adhoc && svc_.service == Service::mcptt && session.policy.value("auto_commencement", false);
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.4.2.2 step 10: a new ad hoc group identity, in the domain of the service URI.
std::string McServer::adhoc_group_identity() const {
  const auto service = cfg_.at(svc_.name).at("service_uri").get<std::string>();
  const auto at = service.find('@');
  return "sip:adhoc-" + random_id() + "@" +
         (at == std::string::npos ? std::string("localhost") : service.substr(at + 1));
}

//------------------------------------------------------------------------------
// Helper: the leg for an INVITE received from a client (originator or rejoining member); null (answered 488)
// when the INVITE has no SDP offer or the client's floor SSRC is the server's.
std::shared_ptr<McServer::Leg> McServer::incoming_leg(const SipMessage &message, const User &user,
                                                      const std::shared_ptr<Session> &session) {
  if (!message.remote_media) return nullptr;
  auto leg = make_leg(user.id, session, message.remote_media->floor_ssrc);
  if (peer_floor_ssrc_refused(*leg, message.remote_media->floor_ssrc)) return nullptr;
  leg->dialog = message.dialog_id;
  leg->incoming_offer = true;
  set_leg_remote(*leg, *message.remote_media);
  leg->local.payload_type = message.remote_media->payload_type;
  leg->local.octet_aligned = message.remote_media->octet_aligned;
  leg->local.queueing = leg->local.queueing && message.remote_media->queueing;
  leg->local.floor_priority.reset(); // no group priority hierarchy for an ad hoc group
  return leg;
}

//------------------------------------------------------------------------------
// Helper: reject the INVITE of an ad hoc group call: set the status and the Warning, report the rejection and
// return the response.
SipResponse McServer::adhoc_rejected(SipResponse &response, const User &user, int status, const std::string &warning) {
  response.status_code = status;
  if (!warning.empty()) response.headers = {{"Warning", warning_value(warning)}};
  event("adhoc_call_rejected", {{"user_id", user.id}, {"status", status}, {"warning", warning}});
  return response;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.4.4.1.1: an invited member rejoins an ongoing ad hoc group call by its session identity.
SipResponse McServer::adhoc_rejoin(const SipMessage &message, const User &user, const McpttInfo &info,
                                   SipResponse &response, McpttInfo &answer) {
  const auto reject = [&](int status, const std::string &warning = {}) {
    return adhoc_rejected(response, user, status, warning);
  };
  std::shared_ptr<Session> session;
  for (const auto &[key, candidate] : sessions_)
    if (candidate->adhoc && candidate->uri == message.request_uri) session = candidate;
  if (!session || (!info.request_uri.empty() && info.request_uri != session->group)) return reject(404);

  // Invited members are implicitly affiliated to the ad hoc group (TS 24.379 clause 17.4.2.2 step 16).
  if (std::find(session->members.begin(), session->members.end(), user.id) == session->members.end())
    return reject(403, warn(Warning::adhoc_participation_not_allowed));
  if (has_leg(*session, user.id)) return reject(486);
  if (auto refused = adhoc_joined_security(message, user, *session, response)) return *refused;
  auto leg = incoming_leg(message, user, session);
  if (!leg) return reject(488);
  response.status_code = 200;
  response.local_media = answer_media(*leg);
  response.contact_uri = session->uri;
  response.focus = true;
  answer.calling_group = session->group;
  answer.calling_user = session->initiator;
  answer.preconfigured_group_id = session->security_group;
  response.parts = service_parts(answer);
  add_leg(leg);
  event("adhoc_call_rejoined", {{"user_id", user.id}, {"group_id", session->group}, {"session_uri", session->uri}});
  // Step 12A, after the 200 (OK) of step 12: back in the ad hoc group emergency alert the call followed.
  if (adhoc_alerts_.contains(session->group))
    schedule([this, group = session->group, id = user.id] { adhoc_alert_joined(group, id); });
  return response;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.4.2.2 steps 7A and 7B: a call on the ad hoc group of an emergency alert needs that alert,
// and joins the ongoing session of the group when there is one (clause 17.4.7.1.1). Returns the rejection or
// the answer of the join, or nothing for a new session.
std::optional<SipResponse> McServer::adhoc_alert_group_join(const SipMessage &message, const User &user,
                                                            const McpttInfo &info, SipResponse &response,
                                                            McpttInfo &answer) {
  const auto reject = [&](int status, const std::string &warning = {}) {
    return adhoc_rejected(response, user, status, warning);
  };
  const auto alert = adhoc_alerts_.find(info.request_uri);
  if (alert == adhoc_alerts_.end()) return reject(403, warn(Warning::adhoc_participants_unknown));
  if (const auto ongoing = sessions_.find(info.request_uri); ongoing != sessions_.end()) {
    // TS 24.379 clause 17.4.2.2 step 7B: join the ongoing session of that ad hoc group (clause 17.4.7.1.1).
    const auto session = ongoing->second;
    if (std::find(session->members.begin(), session->members.end(), user.id) == session->members.end())
      return reject(403, warn(Warning::adhoc_participation_not_allowed));
    if (has_leg(*session, user.id)) return reject(486);
    if (auto refused = adhoc_joined_security(message, user, *session, response)) return *refused;
    auto leg = incoming_leg(message, user, session);
    if (!leg) return reject(488);
    response.status_code = 200;
    response.local_media = answer_media(*leg);
    response.contact_uri = session->uri;
    response.focus = true;
    answer.calling_group = session->group;
    answer.calling_user = session->initiator;
    answer.preconfigured_group_id = session->security_group;
    response.parts = service_parts(answer);
    // TS 24.379 clause 17.4.7.1.1 step 5 (TS 24.281 clause 22.4.7.1.1 step 5): the 200 (OK) to a join carries the
    // warning 123 (session already exists).
    response.headers.push_back({"Warning", warning_value(warn(Warning::session_exists))});
    add_leg(leg);
    // TS 24.379 clause 17.4.7.1.1 step 4A, before the 200 (OK) of step 5: into the alert the call followed.
    adhoc_alert_joined(alert->first, user.id);
    return response;
  }
  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.4.2.2 steps 7A and 12: the invitees of a new ad hoc group call: the recipients and the
// initiator of the emergency alert (step 12d), or the users of the application/resource-lists+xml body.
// Returns the rejection, or nothing.
std::optional<SipResponse> McServer::adhoc_listed_invitees(const SipMessage &message, const User &user,
                                                           const McpttInfo &info, bool alert_group,
                                                           SipResponse &response, std::vector<std::string> &invitees) {
  const auto reject = [&](int status, const std::string &warning = {}) {
    return adhoc_rejected(response, user, status, warning);
  };
  if (alert_group) {
    const auto &alert = adhoc_alerts_.at(info.request_uri);
    invitees.assign(alert.recipients.begin(), alert.recipients.end());
    if (alert.initiator != user.id) invitees.push_back(alert.initiator);
    std::erase(invitees, user.id);
  }
  for (const auto &part : message.parts)
    if (part.content_type == resource_lists_mime && !alert_group) {
      if (!invitees.empty()) return reject(403, warn(Warning::adhoc_participants_unknown));
      try {
        invitees = parse_resource_list_targets(part.body);
      } catch (const std::exception &) {
        return reject(403, warn(Warning::adhoc_participants_unknown));
      }
    }
  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.4.2.2 steps 3B to 3D: authorise an emergency or imminent peril ad hoc group call and
// its Resource-Priority, giving the priority of the call. Returns the rejection, or nothing.
std::optional<SipResponse> McServer::adhoc_priority(const SipMessage &message, const User &user, const McpttInfo &info,
                                                    const Json &adhoc_policy, SipResponse &response,
                                                    PriorityState &priority) {
  const auto reject = [&](int status, const std::string &warning = {}) {
    return adhoc_rejected(response, user, status, warning);
  };
  // TS 24.379 clause 17.4.2.2 steps 3B to 3D: priority authorisation and Resource-Priority.
  const auto flag = [&](const char *key) {
    return adhoc_policy.is_object() && adhoc_policy.contains(key) && adhoc_policy.at(key).is_boolean() &&
           adhoc_policy.at(key).get<bool>();
  };
  if ((info.adhoc_emergency == true && !flag("emergency")) || (info.imminent_peril == true && !flag("imminent"))) {
    McpttInfo current;
    if (info.adhoc_emergency)
      current.adhoc_emergency = false;
    else
      current.imminent_peril = false;
    response.content_type = svc_.info_mime;
    response.body = service_info_xml_(current);
    return reject(
        403, info.adhoc_emergency
                 ? warn(Warning::function_not_allowed, "user authorisation: emergency adhoc group call not authorized")
                 : warn(Warning::function_not_allowed,
                        "user authorisation: imminent peril adhoc group call not authorized"));
  }
  priority.emergency = info.adhoc_emergency == true;
  priority.imminent = info.imminent_peril == true;
  if (priority.emergency) priority.emergency_users.insert(user.id);
  if (priority.imminent) priority.imminent_users.insert(user.id);
  {
    const auto requested = std::string(get_header(message.headers, "Resource-Priority"));
    const auto values = service_resource_priority();
    if (!requested.empty() && ((requested == values.value("emergency", std::string{}) && !priority.emergency) ||
                               (requested == values.value("imminent", std::string{}) && !priority.imminent)))
      return reject(403, warn(Warning::function_not_allowed, "Resource-Priority not authorized by call state"));
    try {
      (void)priority_headers(cfg_.at(svc_.name), priority);
    } catch (const std::exception &) {
      return reject(403, "priority Resource-Priority values are not provisioned");
    }
  }
  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.4.2.2 steps 12b and 12c: the users invited to an ad hoc group call: the listed users with
// each functional alias replaced by the users that activated it (via_alias), or the users that meet the
// participant criteria, within the maximum number of participants. Returns the rejection, or nothing.
std::optional<SipResponse> McServer::adhoc_resolve_invitees(const User &user, const McpttInfo &info, bool has_criteria,
                                                            const Json &service_policy, SipResponse &response,
                                                            std::vector<std::string> &invitees,
                                                            std::map<std::string, std::string> &via_alias) {
  const auto reject = [&](int status, const std::string &warning = {}) {
    return adhoc_rejected(response, user, status, warning);
  };
  if (!has_criteria) {
    std::vector<std::string> expanded;
    for (const auto &entry : invitees) {
      if (!is_functional_alias(entry)) {
        if (std::find(expanded.begin(), expanded.end(), entry) == expanded.end()) expanded.push_back(entry);
        continue;
      }
      auto users = functional_alias_users(entry);
      std::erase(users, user.id);
      if (users.empty()) return reject(403, warn(Warning::called_party_unknown));
      for (const auto &id : users)
        if (std::find(expanded.begin(), expanded.end(), id) == expanded.end()) {
          expanded.push_back(id);
          via_alias[id] = entry;
        }
    }
    if (expanded.size() > service_policy.value("max_participants", 0u))
      return reject(403, warn(Warning::adhoc_too_many_participants));
    invitees = std::move(expanded);
  }
  if (has_criteria) {
    // TS 24.379 clause 17.4.2.2 step 12c: determine the users that meet the criteria.
    try {
      invitees = resolve_participant_criteria(info.participant_criteria, user.id);
    } catch (const std::exception &) {
      return reject(403, warn(Warning::adhoc_participants_unknown));
    }
    if (invitees.empty()) return reject(403, warn(Warning::adhoc_participants_unknown));
    if (invitees.size() > service_policy.value("max_participants", 0u))
      return reject(403, warn(Warning::adhoc_too_many_participants));
  }
  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.4.2.2 steps 10 to 16: the session of a new ad hoc group call with its group identity,
// priority, criteria, participants and media control.
std::shared_ptr<McServer::Session> McServer::make_adhoc_session(const User &user, const McpttInfo &info,
                                                                bool alert_group, bool has_criteria,
                                                                const PriorityState &priority,
                                                                const std::vector<std::string> &invitees,
                                                                const std::map<std::string, std::string> &via_alias) {
  auto session = std::make_shared<Session>();
  session->adhoc = true;
  session->priority = priority;
  session->criteria = alert_group ? std::string{} : info.participant_criteria;
  if (has_criteria) session->criteria_matches = {invitees.begin(), invitees.end()};
  session->participant_aliases = via_alias; // reused for the called alias per invitee
  session->used_priority = info.user_requested_priority; // TS 24.379 clause 17.4.2.2 step 14C, not modified
  session->broadcast = info.broadcast.value_or(false);
  if (!info.functional_alias.empty() && functional_alias_active(info.functional_alias, user.id))
    session->initiator_alias = info.functional_alias;
  // TNG2 (in-progress emergency group call timer) releases the ad hoc session (TS 24.379 clause 17.4.2.2 step 14A).
  if (priority.emergency)
    session->priority.emergency_deadline = monotonic_ms() + session_policy_timeout("emergency_timeout_ms", 300000u);
  // The ad hoc group of an emergency alert keeps its identity (TS 24.379 clause 17.4.2.2 step 10).
  session->group = alert_group ? info.request_uri : adhoc_group_identity();
  session->uri = session_service_ + ";mcptt-session=" + random_id();
  session->initiator = user.id;
  session->policy = adhoc_call_policy();
  session->created = session->last_media = session->normal_since = monotonic_ms();
  session->members = {user.id};
  session->members.insert(session->members.end(), invitees.begin(), invitees.end());
  session->arbitrator = make_media_control(session->members, floor_options());
  return session;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.4.2.1.1: invite each listed user of a new ad hoc group call, then complete the setup.
void McServer::schedule_adhoc_invitations(const std::shared_ptr<Session> &session,
                                          const std::vector<std::string> &invitees) {
  auto invite = [this, session, invitees] {
    session->invitation_deferred = false;
    for (const auto &id : invitees) {
      try {
        invite_adhoc_member(session, id);
      } catch (const std::exception &error) {
        event("adhoc_invite_failed", {{"reason", error.what()}, {"user_id", id}});
      }
    }
    complete_setup(session);
  };
  // TS 24.379 clause 11.1.6.4.3: an ambient listening call of the initiator or an invitee being released ends first,
  // with the BYE to its listening user, so that this user is free to be invited.
  if (const auto ambient = releasing_ambient(session->members)) {
    session->invitation_deferred = true;
    ambient->after_release.push_back(std::move(invite));
  } else
    schedule(std::move(invite));
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 17.3.2.1.1 and 17.4.2.2: combined participating and controlling function for an ad hoc
// group call initiated with a participant list, and for rejoining one by its session identity
// (clause 17.4.4.1.1).
SipResponse McServer::adhoc_invite(const SipMessage &message, const User &user, const McpttInfo &info) {
  SipResponse response;
  const auto reject = [&](int status, const std::string &warning = {}) {
    return adhoc_rejected(response, user, status, warning);
  };
  if (const auto existing = legs_.find(message.dialog_id); existing != legs_.end())
    return adhoc_modify(message, user, info, existing->second);
  if (info.client_id != user.client || (!info.calling_user.empty() && info.calling_user != user.id) ||
      !accepts_mcptt(message))
    return reject(403);

  // A broadcast ad hoc call reuses the broadcast floor and release rules, and
  // may be an emergency or imminent-peril call like a broadcast group call.
  // TS 24.379 clause 6.3.3.1.25: an ad hoc call signals emergency with <adhoc-emergency-ind>;
  // it never combines with imminent peril, and a setup request cannot cancel.
  if (info.emergency || info.alert || info.adhoc_alert || (info.adhoc_emergency && info.imminent_peril) ||
      info.adhoc_emergency == false || info.imminent_peril == false)
    return reject(403, warn(Warning::invalid_mime_combination));
  if (!message.remote_media) return reject(488);

  try {
    validate_remote(user.id, *message.remote_media);
  } catch (const std::exception &error) {
    event("sdp_rejected", {{"reason", error.what()}});
    return reject(488);
  }
  McpttInfo answer;
  answer.session_type = "adhoc";
  answer.request_uri = user.id;
  if (message.request_uri.starts_with(session_service_ + ";mcptt-session="))
    return adhoc_rejoin(message, user, info, response, answer);
  if (message.request_uri != cfg_.at(svc_.name).at("service_uri").get<std::string>()) return reject(404);

  // TS 24.379 clause 17.4.2.2 steps 7A, 7B and 12d: a call on the ad hoc group of an emergency alert.
  const bool alert_group = info.adhoc_emergency_alert_group == true;
  if (alert_group)
    if (auto joined = adhoc_alert_group_join(message, user, info, response, answer)) return *joined;
  std::vector<std::string> invitees;
  if (auto refused = adhoc_listed_invitees(message, user, info, alert_group, response, invitees)) return *refused;
  const auto adhoc_policy = user_profile(user.id).value("adhoc_call", Json::object());
  PriorityState priority;
  if (auto refused = adhoc_priority(message, user, info, adhoc_policy, response, priority)) return *refused;
  const bool has_criteria = !info.participant_criteria.empty() && !alert_group;
  const auto service_policy = cfg_.at(svc_.name).value("adhoc_call", Json::object());
  const auto decision = authorize_adhoc_call(service_policy, adhoc_policy, user.id, invitees, has_criteria, svc_);
  if (!decision) return reject(decision.status, decision.warning);

  // TS 24.379 clause 17.4.2.2 step 12b: list entries that are functional aliases stand for the
  // users that activated them (145 when none has).
  std::map<std::string, std::string> via_alias;
  if (auto refused = adhoc_resolve_invitees(user, info, has_criteria, service_policy, response, invitees, via_alias))
    return *refused;

  auto session = make_adhoc_session(user, info, alert_group, has_criteria, priority, invitees, via_alias);
  if (auto refused = adhoc_end_to_end_security(message, user, info, invitees, *session, response)) return *refused;
  // TS 33.180 clause 9.4.2: protected floor control needs the caller's CSK (as for a prearranged group call).
  if (session->policy.value("protect_floor", false) && (!floor_keys(user) || !floor_keys(user)->floor_ready()))
    return reject(488);
  auto leg = incoming_leg(message, user, session);
  if (!leg) return reject(488);
  leg->origin = true;
  // TS 24.379 clause 17.2.2.1.1 step 14 with TS 24.380 clause 14.3.5: the initiator's implicit floor request (not
  // for a join of an ongoing ad hoc group call, adhoc_alert_group_join and adhoc_rejoin).
  accept_implicit_floor_request(*leg, *message.remote_media, true);
  response.status_code = 200;
  response.local_media = initial_answer_media(*leg);
  response.contact_uri = session->uri;
  response.focus = true;
  answer.calling_group = session->group;
  answer.calling_user = user.id;
  if (priority.emergency) answer.adhoc_emergency = true;
  if (priority.imminent) answer.imminent_peril = true;
  answer.participant_criteria = session->criteria;
  // TS 24.379 clause 17.4.2.2 (on the invitee's 200 (OK) or 183, step 4 b) / 5 b); TS 24.281 clause 22.4.2.2): with
  // end-to-end security, the preconfigured group identity of step 11.
  answer.preconfigured_group_id = session->security_group;
  // TS 24.379 clause 17.4.2.2 (on the invitee's 200 (OK), step 4 d)): the <used-priority> of step 14C when the INVITE
  // had a <user-requested-priority>.
  answer.used_priority = session->used_priority;
  if (session->broadcast) answer.broadcast = true;
  response.parts = service_parts(answer);
  response.headers = priority_headers(cfg_.at(svc_.name), priority);
  leg->answer = response;
  leg->awaiting_answer = true;

  // TS 24.379 clause 17.4.2.2: the controlling function answers the caller with the 200 (OK) that an invited member's
  // 200 (OK) or 183 (Session Progress) brings, and sends no other provisional response.
  response.status_code = 100;
  response.reason = "Trying";
  sessions_[session->group] = session;
  add_leg(leg);
  schedule_adhoc_invitations(session, invitees);
  event("adhoc_call_created",
        {{"user_id", user.id}, {"group_id", session->group}, {"session_uri", session->uri}, {"invitees", invitees}});
  return response;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.4.2.1.1: invite one listed user. Users without a live service
// authorization cannot be reached and are skipped.
void McServer::invite_adhoc_member(const std::shared_ptr<Session> &session, const std::string &id) {
  if (!current_session(session)) return;
  const auto *user = by_id(id);
  if (user && user->expires <= std::time(nullptr)) user = nullptr;
  if (!user || has_leg(*session, id)) return;

  // TS 24.379 clause 17.4.2.2.1 step 6 (the terminating participating function): an invitee whose user profile has no
  // <allow-adhoc-group-call-participation> is not invited (403, warning 188).
  if (!user_profile(id).value("adhoc_call", Json::object()).value("participation", false)) {
    event("adhoc_invitee_rejected", {{"user_id", id},
                                     {"group_id", session->group},
                                     {"status", 403},
                                     {"warning", warn(Warning::adhoc_participation_not_allowed)}});
    return;
  }
  // TS 33.180 clauses 5.7 and 7.3: a user that is not a member of the preconfigured group of an end-to-end protected
  // ad hoc group call holds no GMK to key it with, and is not invited.
  if (!session->security_group.empty() && !adhoc_security_member(session->security_document, id)) {
    event("adhoc_invitee_rejected",
          {{"user_id", id},
           {"group_id", session->group},
           {"status", 488},
           {"warning", warn(Warning::function_not_allowed,
                            "end-to-end security for a user outside the preconfigured group " + session->security_group)}});
    return;
  }
  release_listened_to(id, ambient_reason("for"));
  auto leg = make_leg(id, session);
  leg->local.floor_priority.reset();
  McpttInfo info;
  info.session_type = "adhoc";
  info.request_uri = id;
  info.calling_group = session->group;
  info.calling_user = session->initiator;

  // TS 24.379 clause 17.4.2.1.1 steps 4c, 4e, 6 and 7.
  info.participant_criteria = session->criteria;
  // Step 4 d): "if end-to-end security is requested for the call, the <anyExt> element with the
  // <preconfigured-group-id> element set to the preconfigured group identity as determined in the clause 17.4.2.2"
  // (TS 24.281 clause 22.4.2.1.1 step 4 c)); step 5: the offer follows the caller's, protected media included.
  info.preconfigured_group_id = session->security_group;
  info.functional_alias = session->initiator_alias;
  // Step 4 f): the <user-requested-priority> of the initiator's INVITE as <used-priority> (step 14C).
  info.used_priority = session->used_priority;
  if (session->participant_aliases.contains(id)) info.called_functional_alias = session->participant_aliases.at(id);
  if (session->broadcast) info.broadcast = true;
  if (session->priority.emergency)
    info.adhoc_emergency = true;
  else if (session->priority.imminent)
    info.imminent_peril = true;
  auto headers = priority_headers(cfg_.at(svc_.name), session->priority);
  // TS 24.379 clause 17.3.2.1.2 steps 7 and 8: the member's own Answer-Mode Indication, or automatic commencement by
  // local policy (step 7 ii, adhoc_auto_commencement).
  const auto mode = adhoc_answer_mode(*user, std::time(nullptr), session->policy.value("answer_mode", "Auto"),
                                      adhoc_auto_commencement(*session));
  if (!mode.empty()) headers.push_back({"Answer-Mode", mode});
  headers.push_back({"Contact", focus_contact(*session)});
  // TS 24.281 clause 6.3.2.2.6.1 1) (the terminating participating function, this server's role too): over the
  // invitee's free pre-established session as a re-INVITE (adhoc_pre_session_reinvite, pre_session_adhoc_reinvite).
  if (pre_session_no_media_control() &&
      adhoc_pre_session_reinvite(cfg_.at(svc_.name).value("pre_session_adhoc_reinvite", false),
                                 session->priority.emergency, session->priority.imminent) &&
      pre_session_adhoc_reinvite(session, leg, *user, info)) {
    event("adhoc_call_invite", {{"user_id", id}, {"group_id", session->group}, {"pre_established", true}});
    return;
  }
  leg->dialog = sip_.invite(user_request_uri(*user), offer_media(*leg), service_parts(info), {}, user_route(*user, headers));
  add_leg(leg);
  event("adhoc_call_invite", {{"user_id", id}, {"group_id", session->group}, {"answer_mode", mode}});
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.4.6.1: the users meeting the criteria, as the controlling function's local policy
// determines them: the members of, or the users affiliated to, the named groups; never the initiator.
std::vector<std::string> McServer::resolve_participant_criteria(const std::string &text, const std::string &initiator) {
  std::vector<std::string> ids;
  const auto add = [&](const std::string &id) {
    if (id != initiator && std::find(ids.begin(), ids.end(), id) == ids.end()) ids.push_back(id);
  };
  for (const auto &criterion : parse_participant_criteria(text)) {
    if (criterion.kind == "member") {
      for (const auto &id : group_profile(criterion.group).at("members").get<std::vector<std::string>>()) add(id);
    } else {
      for (const auto &[sip, user] : users_)
        if (affiliated(user.id, criterion.group)) add(user.id);
    }
  }
  return ids;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 17.4.5.1.1 and 17.4.6.1: add a participant to the ad hoc group session and invite it.
void McServer::add_adhoc_participant(const std::shared_ptr<Session> &session, const std::string &id) {
  if (std::find(session->members.begin(), session->members.end(), id) == session->members.end()) {
    session->members.push_back(id);
    notices(*session, session->arbitrator->add(id));
  }
  invite_adhoc_member(session, id);
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.4.3.1.2.1: the controlling function removes a participant from the call.
void McServer::remove_adhoc_participant(const std::shared_ptr<Session> &session, const std::string &id) {
  if (id == session->initiator) return;
  std::erase(session->members, id);
  notices(*session, session->arbitrator->remove(id, monotonic_ms()));
  for (const auto &leg : session_legs(*session))
    if (leg->user == id) {
      leg->active = false;
      bye(leg->dialog);
    }
  event("adhoc_participant_removed", {{"user_id", id}, {"group_id", session->group}});
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 17.4.6.1 and 17.4.5.2.1 steps 4 and 5: invite users newly meeting the criteria, unless removed
// by a modification or already in the group (one who left stays in it, clause 17.2.4); remove those that no longer
// do, unless invited by a modification (clause 17.2.6).
void McServer::apply_participant_criteria(const std::shared_ptr<Session> &session) {
  const auto resolved = resolve_participant_criteria(session->criteria, session->initiator);
  const std::set<std::string> now(resolved.begin(), resolved.end());
  const auto limit = cfg_.at(svc_.name).value("adhoc_call", Json::object()).value("max_participants", 0u);
  const auto member = [&](const std::string &id) {
    return std::find(session->members.begin(), session->members.end(), id) != session->members.end();
  };
  for (const auto &id : resolved)
    if (!session->criteria_matches.contains(id) && !session->manual_removals.contains(id) && !member(id) &&
        session->members.size() - 1 < limit)
      add_adhoc_participant(session, id);
  for (const auto &id : std::vector<std::string>(session->members.begin(), session->members.end()))
    if (id != session->initiator && !now.contains(id) && !session->manual_invites.contains(id))
      remove_adhoc_participant(session, id);
  session->criteria_matches = now;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.4.5.1.1: modify the participant list or criteria in the established call.
SipResponse McServer::adhoc_modify(const SipMessage &message, const User &user, const McpttInfo &info,
                                   const std::shared_ptr<Leg> &leg) {
  SipResponse response;
  const auto session = leg->session;
  const auto reject = [&](int status, const std::string &warning = {}) {
    response.status_code = status;
    if (!warning.empty()) response.headers = {{"Warning", warning_value(warning)}};
    event("adhoc_modify_rejected", {{"user_id", user.id}, {"status", status}, {"warning", warning}});
    return response;
  };
  if (!session->adhoc || leg->user != user.id || !leg->active || !session->established)
    return reject(488, warn(Warning::function_not_allowed, "adhoc group call re-INVITE"));
  if (!leg->remote || !message.remote_media) return reject(488);
  const auto &old = *leg->remote;
  if (old.address != message.remote_media->address || old.audio_port != message.remote_media->audio_port ||
      old.floor_port != message.remote_media->floor_port || old.floor_ssrc != message.remote_media->floor_ssrc ||
      old.payload_type != message.remote_media->payload_type ||
      message.remote_media->protected_media != leg->local.protected_media)
    return reject(488);
  const auto policy = user_profile(user.id).value("adhoc_call", Json::object());
  if (!policy.is_object() || !policy.value("modify", false))
    return reject(403, warn(Warning::adhoc_modify_not_authorised));

  std::vector<std::string> entries;
  for (const auto &part : message.parts)
    if (part.content_type == resource_lists_mime) {
      try {
        entries = parse_resource_list_targets(part.body);
      } catch (const std::exception &) {
        return reject(403, warn(Warning::adhoc_participants_unknown));
      }
    }
  // TS 24.379 clause 17.4.5.1.1 step 4: the list (a) and the criteria (b) are handled independently. A client sends
  // the session's information as established (clause 17.2.6.1.1 step 1), so the criteria it already has come with a
  // list change and are no change; a request with neither is refused.
  bool criteria = !info.participant_criteria.empty();
  if (criteria && !entries.empty() && info.participant_criteria == session->criteria) criteria = false;
  if ((entries.empty() && !criteria) || (criteria && session->criteria.empty()))
    return reject(403, warn(Warning::adhoc_participants_unknown));

  if (criteria) {
    try {
      (void)parse_participant_criteria(info.participant_criteria);
    } catch (const std::exception &) {
      return reject(403, warn(Warning::adhoc_participants_unknown));
    }
  }

  const auto limit = cfg_.at(svc_.name).value("adhoc_call", Json::object()).value("max_participants", 0u);
  if (!entries.empty()) {
    ParticipantChanges changes;
    try {
      changes = split_participant_changes(entries);
    } catch (const std::exception &) {
      return reject(403, warn(Warning::adhoc_participants_unknown));
    }
    // TS 24.379 clause 17.4.5.1.1 step 3a: a functional alias stands for the users that activated it, invited (each
    // told the called alias) or removed; 403 with warning 145 only when no user at all is left to invite or remove.
    bool aliases = false;
    const auto resolve = [&](const std::vector<std::string> &listed, bool inviting) {
      std::vector<std::string> out;
      for (const auto &entry : listed) {
        auto users = is_functional_alias(entry) ? functional_alias_users(entry) : std::vector<std::string>{entry};
        if (is_functional_alias(entry)) {
          aliases = true;
          std::erase(users, user.id);
        }
        for (const auto &id : users)
          if (std::find(out.begin(), out.end(), id) == out.end()) {
            out.push_back(id);
            if (inviting && is_functional_alias(entry)) session->participant_aliases[id] = entry;
          }
      }
      return out;
    };
    changes.invite = resolve(changes.invite, true);
    changes.remove = resolve(changes.remove, false);
    if (aliases && changes.invite.empty() && changes.remove.empty())
      return reject(403, warn(Warning::called_party_unknown));
    std::size_t count = session->members.size() - 1;
    for (const auto &id : changes.invite)
      if (std::find(session->members.begin(), session->members.end(), id) == session->members.end()) ++count;
    for (const auto &id : changes.remove)
      if (std::find(session->members.begin(), session->members.end(), id) != session->members.end()) --count;
    if (count > limit) return reject(403, warn(Warning::adhoc_too_many_participants));
    for (const auto &id : changes.remove) {
      remove_adhoc_participant(session, id);
      session->manual_invites.erase(id);
      session->manual_removals.insert(id);
    }
    for (const auto &id : changes.invite)
      if (id != session->initiator) {
        add_adhoc_participant(session, id);
        session->manual_removals.erase(id);
        session->manual_invites.insert(id);
      }
  }
  if (criteria) {
    session->criteria = info.participant_criteria;
    apply_participant_criteria(session);
  }
  response.status_code = 200;
  response.local_media = answer_media(*leg);
  McpttInfo current;
  current.session_type = "adhoc";
  current.request_uri = user.id;
  current.calling_group = session->group;
  current.calling_user = session->initiator;
  current.participant_criteria = session->criteria;
  response.parts = service_parts(current);
  event("adhoc_participants_modified",
        {{"user_id", user.id}, {"group_id", session->group}, {"members", session->members}});
  return response;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 12.1A.3.3 steps 1 and 2: the SIP MESSAGE to one user with the ad hoc group emergency alert
// (<adhoc-alert-ind> "true") or its withdrawal ("false").
// A cancellation (canceller set) is the notification of clause 12.1A.3.2 step 4 d) (adhoc_alert_cancel_info): the
// canceller as <mcptt-calling-user-id> and the request's <originated-by>.
void McServer::send_adhoc_alert(const AdhocAlert &alert, const std::string &group, const std::string &target,
                                bool active, const std::string &canceller, const std::string &originated_by) {
  auto *user = by_id(target);
  if (!user || user->expires <= std::time(nullptr)) return;
  McpttInfo info;
  if (!active && !canceller.empty()) {
    info = adhoc_alert_cancel_info(group, target, canceller, originated_by, alert.criteria);
  } else {
    info.request_uri = target;
    info.calling_user = alert.initiator;
    info.calling_group = group;
    info.adhoc_alert = active;
    info.participant_criteria = alert.criteria;
  }
  // TS 24.379 clause 12.1A.3.3 1) d): to a user meeting the criteria, the <used-priority> (the original request's
  // <user-requested-priority>).
  if (active) info.used_priority = alert.used_priority;
  // TS 24.379 clause 6.3.3.1.23 steps 3 and 4: the <mc-org> of the alert's originator, the
  // <MissionCriticalOrganization> of its user profile.
  if (active) info.organization = user_organization(alert.initiator);
  auto parts = service_parts(info);
  if (active && alert.location) parts.push_back({svc_.location_mime, service_location_xml(*alert.location, svc_)});
  const auto [type, body] = message_body(parts, "mcx-" + random_id());
  // TS 24.379 clause 12.1A.3.3, "Upon receipt of SIP 2xx responses to the outgoing SIP MESSAGE requests": the 2xx to
  // an alert (not to a withdrawal or cancellation) is the user's acknowledgement.
  SipResponseHandler handler;
  if (active)
    handler = [this, group, target](const SipResponse &answer) {
      if (answer.status_code >= 200 && answer.status_code < 300)
        schedule([this, group, target] { adhoc_alert_acknowledged(group, target); });
    };
  sip_.request("MESSAGE", user_request_uri(*user), type, body,
               user_route(*user, {{"P-Asserted-Service", svc_.icsi},
                                  {"Accept-Contact", feature_accept()},
                                  {"Accept-Contact", icsi_accept()}}),
               std::move(handler));
}

//------------------------------------------------------------------------------
// TS 24.379 clause 12.1A.3.3 (TS 24.281 clause 12.1A.3.3), "Upon receipt of SIP 2xx responses to the outgoing SIP
// MESSAGE requests": step 1, the user is no longer among those that did not respond with a 2xx; step 2, the users of
// the alert authorised by clause 6.3.3.1.13.10 (<allow-to-recv-adhoc-group-emergency-alert-participants-info> of
// their profile); step 3, each one newly authorised is sent the SIP MESSAGE of clause 6.3.3.1.24 with the participant
// lists (once: later acknowledgements send no update). A user not registered here is not sent it and is asked again at
// the next 2xx.
void McServer::adhoc_alert_acknowledged(const std::string &group, const std::string &id) {
  const auto found = adhoc_alerts_.find(group);
  if (found == adhoc_alerts_.end() || !found->second.recipients.contains(id)) return;
  auto &alert = found->second;
  alert.acknowledged.insert(id);
  const auto authorized = [this](const std::string &user_id) {
    const auto *user = by_id(user_id);
    if (!user || user->expires <= std::time(nullptr)) return false;
    try {
      const auto policy = user_profile(user_id).value("adhoc_call", Json::object());
      return policy.is_object() && policy.value("alert_participants", false);
    } catch (const std::exception &) {
      return false;
    }
  };
  for (const auto &target :
       adhoc_alert_newly_authorized(alert.initiator, alert.recipients, alert.informed, authorized)) {
    const auto *user = by_id(target);
    const auto info =
        adhoc_alert_participants_info(group, target, alert.criteria, alert.recipients, alert.acknowledged);
    // Clause 6.3.3.1.24 steps 2, 3 and 6: Accept-Contact with g.3gpp.mcptt and with g.3gpp.icsi-ref, each "require"
    // and "explicit"; P-Asserted-Identity the controlling function's PSI. Step 4: the user's participating function is
    // this server (or reached through the user's peer route).
    sip_.request("MESSAGE", user_request_uri(*user), svc_.info_mime, service_info_xml_(info),
                 user_route(*user, {{"P-Asserted-Service", svc_.icsi},
                                    {"P-Asserted-Identity", "<" + own_service_uri() + ">"},
                                    {"Accept-Contact", feature_accept()},
                                    {"Accept-Contact", icsi_accept()}}));
    event("adhoc_alert_participants_sent", {{"user_id", target},
                                            {"group_id", group},
                                            {"participants", *info.adhoc_alert_participants},
                                            {"not_acknowledged", *info.adhoc_alert_not_acknowledged}});
  }
}

//------------------------------------------------------------------------------
// TS 24.379 clause 12.1A.3.3 (TS 24.281 clause 12.1A.3.3): "When the controlling MCPTT function is notified that a
// new MCPTT client is meeting the criteria, or that an MCPTT client does not meet the criteria any more": the alert
// to a user newly meeting the criteria (step 1) and its withdrawal from one that no longer does (step 2), the cache
// kept (step 3). Only a change of a user's result since the last check is such a notification: a check that finds
// the same users is no event, so the members who left or joined the alert's call (adhoc_alert_left,
// adhoc_alert_joined) stay as those procedures left them.
void McServer::update_adhoc_alert(const std::string &group) {
  auto &alert = adhoc_alerts_.at(group);
  std::set<std::string> now;
  try {
    const auto resolved = resolve_participant_criteria(alert.criteria, alert.initiator);
    now = {resolved.begin(), resolved.end()};
  } catch (const std::exception &error) {
    event("adhoc_alert_criteria_failed", {{"group_id", group}, {"reason", error.what()}});
    return;
  }
  const auto changes = rematch_adhoc_alert(alert.recipients, alert.matching, std::move(now));
  for (const auto &id : changes.alerted) send_adhoc_alert(alert, group, id, true);
  for (const auto &id : changes.withdrawn) {
    alert.acknowledged.erase(id);
    send_adhoc_alert(alert, group, id, false);
  }
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.4.3.2 step 2A (TS 24.281 clause 22.4.3.2 step 2A): a member leaves the ad hoc group call set
// up after the ad hoc group emergency alert: "remove the user from the adhoc group emergency alert by sending a SIP
// MESSAGE request for emergency alert cancellation" per clause 12.1A.3.3, the member considered "to not meet the
// criteria anymore". The alert itself stays outstanding; the step names no exception for its initiator.
void McServer::adhoc_alert_left(const std::string &group, const std::string &id) {
  const auto found = adhoc_alerts_.find(group);
  if (found == adhoc_alerts_.end()) return;
  found->second.recipients.erase(id);
  found->second.acknowledged.erase(id);
  send_adhoc_alert(found->second, group, id, false);
  event("adhoc_alert_member_left", {{"user_id", id}, {"group_id", group}});
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 17.4.7.1.1 step 4A and 17.4.4.1.1 step 12A (TS 24.281 clauses 22.4.7.1.1 step 4A and
// 22.4.4.1.1 step 12A): a member joins or rejoins the alert's ad hoc group call: "add the user to the adhoc group
// emergency alert by sending a SIP MESSAGE request for emergency alert initiation" per clause 12.1A.3.3, the member
// considered "to meet the criteria"; sent on every successful join or rejoin, also to a cached recipient.
void McServer::adhoc_alert_joined(const std::string &group, const std::string &id) {
  const auto found = adhoc_alerts_.find(group);
  if (found == adhoc_alerts_.end()) return;
  found->second.recipients.insert(id);
  send_adhoc_alert(found->second, group, id, true);
  event("adhoc_alert_member_joined", {{"user_id", id}, {"group_id", group}});
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 12.1A.3.1 and 12.1A.3.2: ad hoc group emergency alert and its cancellation; a participant
// criteria modification of an outstanding alert (<req-type>, clause 12.1A.1.5 step 4 c) ii)) is handled by
// adhoc_alert_modify (clause 12.1A.3.7).
SipResponse McServer::adhoc_alert_message(const SipMessage &message, const User &user, const McpttInfo &info) {
  if (adhoc_alert_request(*info.adhoc_alert, info.service) == AdhocAlertRequest::modification)
    return adhoc_alert_modify(message, user, info);
  SipResponse response;
  const auto reject = [&](int status, const std::string &warning) {
    response.status_code = status;
    if (!warning.empty()) response.headers = {{"Warning", warning_value(warning)}};
    McpttInfo current;
    current.adhoc_alert = !*info.adhoc_alert;
    response.content_type = svc_.info_mime;
    response.body = service_info_xml_(current);
    event("adhoc_alert_rejected", {{"user_id", user.id}, {"status", status}, {"warning", warning}});
    return response;
  };
  if (info.client_id != user.client || !accepts_mcptt(message) ||
      message.request_uri != cfg_.at(svc_.name).at("service_uri").get<std::string>())
    return reject(403, "");
  const auto policy = user_profile(user.id).value("adhoc_call", Json::object());
  if (*info.adhoc_alert) {
    if (!policy.is_object() || !policy.value("alert", false))
      return reject(
          403, warn(Warning::function_not_allowed, "user authorisation: adhoc group emergency alert not authorized"));
    if (info.participant_criteria.empty()) return reject(403, warn(Warning::adhoc_participants_unknown));
    try {
      (void)parse_participant_criteria(info.participant_criteria);
    } catch (const std::exception &) {
      return reject(403, warn(Warning::adhoc_participants_unknown));
    }
    const auto group = adhoc_group_identity();
    // TS 24.379 clauses 12.1A.3.1 3) e) iii) D) and 12.1A.3.3 1) d): the request's <user-requested-priority>.
    AdhocAlert alert{user.id,
                     user.client,
                     info.participant_criteria,
                     {},
                     {},
                     message_location(message),
                     monotonic_ms(),
                     info.user_requested_priority,
                     {},
                     {}};
    adhoc_alerts_[group] = alert;
    update_adhoc_alert(group);
    if (adhoc_alerts_.at(group).recipients.empty()) {
      adhoc_alerts_.erase(group);
      return reject(403, warn(Warning::adhoc_participants_unknown));
    }
    response.status_code = 200;
    McpttInfo answer;
    answer.calling_group = group;
    answer.participant_criteria = info.participant_criteria;
    response.content_type = svc_.info_mime;
    response.body = service_info_xml_(answer);
    // TS 24.379 clause 12.1A.3.1 step 3e: confirm receipt to the originator.
    schedule([this, group, id = user.id, client = user.client] {
      if (adhoc_alerts_.contains(group))
        send_adhoc_alert_receipt(group, id, client, true, adhoc_alerts_.at(group).criteria);
    });
    event("adhoc_alert_started",
          {{"user_id", user.id}, {"group_id", group}, {"recipients", adhoc_alerts_.at(group).recipients}});
    return response;
  }
  // Step 3 with clause 6.3.3.1.13.9: the calling user's <allow-cancel-adhoc-group-emergency-alert> alone decides, for
  // its own alert or (with <originated-by>) another user's; unauthorised: 403 with <adhoc-alert-ind> "true".
  if (!policy.is_object() || !policy.value("alert_cancel", false))
    return reject(403, warn(Warning::function_not_allowed,
                            "user authorisation: adhoc group emergency alert cancellation not authorized"));
  // Step 4: the alert named by its ad hoc group identity, the outstanding alert of the user <originated-by> names or
  // of the sender (steps 4 b) and 4 c)); the clause names no response for an unknown one: 404.
  auto found = adhoc_alerts_.find(info.request_uri);
  const auto notified = found == adhoc_alerts_.end() ? std::nullopt
                                                     : adhoc_alert_cancel_notified(found->second.initiator,
                                                                                   found->second.recipients, user.id,
                                                                                   info.originated_by);
  if (!notified) return reject(404, "");
  // Step 4 d): every member of the ad hoc group (the canceller too when a member), with the canceller as
  // <mcptt-calling-user-id> and the request's <originated-by>.
  for (const auto &id : *notified)
    send_adhoc_alert(found->second, found->first, id, false, user.id, info.originated_by);
  event("adhoc_alert_cancelled", {{"user_id", user.id},
                                  {"group_id", found->first},
                                  {"originated_by", info.originated_by},
                                  {"notified", *notified}});

  // TS 24.379 clause 12.1A.3.2 step 4 g) (TS 24.281 clause 12.1A.3.2 step 4 g)): after the 200 (OK), confirm
  // receipt of the cancellation to the originator, with the client ID of the request.
  schedule([this, group = found->first, id = user.id, client = info.client_id] {
    send_adhoc_alert_receipt(group, id, client, false, {});
  });
  adhoc_alerts_.erase(found);
  response.status_code = 200;
  return response;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 12.1A.3.7 (TS 24.281 clause 12.1A.3.5): "SIP MESSAGE request to modify participant criteria for ad
// hoc group emergency alert to controlling MCPTT function", the request of clause 12.1A.1.5 (<adhoc-alert-ind> "true",
// <req-type> "ad-hoc-emergency-alert-participant-criteria-modification", <mcptt-request-uri> the ad hoc group
// identity, the new <call-participants-criterias>). The outstanding alert keeps its ad hoc group identity; its
// participants are determined anew and those newly meeting the criteria alerted, those no longer meeting them
// withdrawn (steps 3a and 5); 200 (OK) (steps 3b, 3c); the alert stays cached (step 3d); the originator is sent the
// participant criteria modification response (steps 3e and 4).
SipResponse McServer::adhoc_alert_modify(const SipMessage &message, const User &user, const McpttInfo &info) {
  SipResponse response;
  // A refusal leaves the alert as it was, so it carries no <adhoc-alert-ind> (clause 12.1A.3.7 names no body).
  const auto reject = [&](int status, const std::string &warning) {
    response.status_code = status;
    if (!warning.empty()) response.headers = {{"Warning", warning_value(warning)}};
    event("adhoc_alert_modify_rejected", {{"user_id", user.id}, {"status", status}, {"warning", warning}});
    return response;
  };
  // Step 2: 403 without the service's g.3gpp.icsi-ref in Accept-Contact. The client ID is the one the receipt carries
  // (step 3e i)); the Request-URI is the controlling function's PSI (clause 12.1A.2.7 step 7), as for an alert.
  if (info.client_id != user.client || !accepts_mcptt(message) ||
      message.request_uri != cfg_.at(svc_.name).at("service_uri").get<std::string>())
    return reject(403, "");
  // Clause 12.1A.2.7 step 5: "check whether the user is authorized to modify participant criteria". TS 24.484 has no
  // element of its own for an alert's criteria (<allow-to-modify-adhoc-group-call-participants-info> is the call's),
  // so the authorisation to initiate the alert (<allow-activate-adhoc-group-emergency-alert>) is the one applied.
  const auto policy = user_profile(user.id).value("adhoc_call", Json::object());
  if (!policy.is_object() || !policy.value("alert", false))
    return reject(403, warn(Warning::function_not_allowed,
                            "user authorisation: adhoc group emergency alert participant criteria modification not "
                            "authorized"));
  // The request names the alert by its ad hoc group identity (clause 12.1A.1.5 step 4 a)); only its initiator's
  // outstanding alert can be modified (step 3d: the cache of "the MCPTT user has initiated"). Clause 12.1A.3.7 names no
  // response for an unknown one: 404, as for the cancellation of an unknown alert (adhoc_alert_message).
  auto found = adhoc_alerts_.find(info.request_uri);
  if (found == adhoc_alerts_.end() || found->second.initiator != user.id) return reject(404, "");
  // Step 3: the criteria, local policy (NOTE 2, clause 17.4.6.1); unusable ones refused as for the initiation.
  if (info.participant_criteria.empty()) return reject(403, warn(Warning::adhoc_participants_unknown));
  try {
    (void)parse_participant_criteria(info.participant_criteria);
  } catch (const std::exception &) {
    return reject(403, warn(Warning::adhoc_participants_unknown));
  }
  const auto group = found->first;
  auto &alert = found->second;
  alert.criteria = info.participant_criteria;
  alert.client = info.client_id;
  // Clause 12.1A.1.5 step 5: a location in the request is the one the alert now carries.
  if (auto location = message_location(message)) alert.location = std::move(location);
  // Steps 3a and 5: clauses 12.1A.3.4 and 12.1A.3.3 with the new criteria.
  update_adhoc_alert(group);
  alert.last_check = monotonic_ms();
  // Steps 3b and 3c: 200 (OK); the step lists no clarification, so it has no body.
  response.status_code = 200;
  // Steps 3e and 4: after the 200 (OK), the participant criteria modification response to the originator, through its
  // participating function (clause 12.1A.2.8), as the alert's receipt.
  schedule([this, group, id = user.id, client = info.client_id] {
    if (adhoc_alerts_.contains(group))
      send_adhoc_alert_receipt(group, id, client, true, adhoc_alerts_.at(group).criteria, true);
  });
  event("adhoc_alert_modified",
        {{"user_id", user.id}, {"group_id", group}, {"criteria", alert.criteria}, {"recipients", alert.recipients}});
  return response;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 12.1A.3.1 step 3e, 12.1A.3.2 step 4 g) and 12.1A.3.7 step 3e with clause 6.3.3.1.20: the SIP
// MESSAGE to the originator confirming receipt of the ad hoc group emergency alert (<adhoc-alert-ind> "true"), of its
// cancellation ("false") or of a participant criteria modification (<resp-type>), with <adhoc-alert-ind-rcvd> "true"
// and the ad hoc group identity (adhoc_alert_receipt_info).
void McServer::send_adhoc_alert_receipt(const std::string &group, const std::string &id, const std::string &client,
                                        bool active, const std::string &criteria, bool modification) {
  auto *target = by_id(id);
  if (!target) return;
  auto receipt = adhoc_alert_receipt_info(group, id, client, active, criteria, modification);
  // TS 24.379 clause 12.1A.3.1 3) e) iii) D): the receipt of an initiation carries the <used-priority>.
  if (active && !modification)
    if (const auto alert = adhoc_alerts_.find(group); alert != adhoc_alerts_.end())
      receipt.used_priority = alert->second.used_priority;
  // Clause 6.3.3.1.20 steps 2 and 3: Accept-Contact with g.3gpp.mcptt and with g.3gpp.icsi-ref, each "require" and
  // "explicit".
  sip_.request("MESSAGE", user_request_uri(*target), svc_.info_mime, service_info_xml_(receipt),
               user_route(*target, {{"P-Asserted-Service", svc_.icsi},
                                    {"Accept-Contact", feature_accept()},
                                    {"Accept-Contact", icsi_accept()}}));
}

//------------------------------------------------------------------------------
// Helper (local policy): withdrawal of the initiator's ad hoc authority or of the service releases the call.
void McServer::revalidate_adhoc(const std::shared_ptr<Session> &session) {
  try {
    // Only the initiator's authority and the service are rechecked; the
    // participant set may change by modification or criteria.
    std::vector<std::string> none;
    const auto decision = authorize_adhoc_call(cfg_.at(svc_.name).value("adhoc_call", Json::object()),
                                               user_profile(session->initiator).value("adhoc_call", Json::object()),
                                               session->initiator, none, true, svc_);
    if (!decision) throw std::runtime_error(decision.warning);
    // An end-to-end protected call needs its preconfigured group, with protected media and the initiator a member.
    if (!session->security_group.empty()) {
      auto document = group_profile(session->security_group);
      if (!document.value("protect_media", true) || !adhoc_security_member(document, session->initiator))
        throw std::runtime_error("preconfigured group of the end-to-end security no longer usable");
      session->security_document = std::move(document);
    }
    if (!session->criteria.empty()) apply_participant_criteria(session);
  } catch (const std::exception &error) {
    event("adhoc_call_revoked", {{"reason", error.what()}, {"session_uri", session->uri}});
    for (const auto &leg : session_legs(*session)) {
      leg->active = false;
      bye(leg->dialog);
    }
  }
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.4.2.2 steps 2 and 11 (TS 24.281 clause 22.4.2.2): an end-to-end protected ad hoc group call. The
// request is consistent (<end-to-end-security> "true" with protected media, adhoc_security_mismatch), the media
// profile is the one a group call's protected media take (payload type 96, bandwidth-efficient, as a prearranged
// group's), and the preconfigured group whose security related information keys the call is determined
// (select_adhoc_security_group) and kept in the session. Refusals are 488 with warning 100.
std::optional<SipResponse> McServer::adhoc_end_to_end_security(const SipMessage &message, const User &user,
                                                               const McpttInfo &info,
                                                               const std::vector<std::string> &invitees,
                                                               Session &session, SipResponse &response) {
  const auto &media = *message.remote_media;
  const auto refuse = [&](const std::string &detail) {
    return adhoc_rejected(response, user, 488, warn(Warning::function_not_allowed, detail));
  };
  if (const auto mismatch = adhoc_security_mismatch(media.protected_media, info.end_to_end_security); !mismatch.empty())
    return refuse(mismatch);
  if (!media.protected_media) return std::nullopt;
  if (!keys_) return refuse("end-to-end security for adhoc group call without key management");
  if (svc_.service == Service::mcptt && (media.payload_type != 96 || media.octet_aligned))
    return adhoc_rejected(response, user, 488);
  auto chosen = select_adhoc_security_group(cfg_.at(svc_.name).value("adhoc_call", Json::object()), user.id, invitees,
                                            [this](const std::string &id) { return group_profile(id); });
  if (chosen.group.empty())
    return refuse("end-to-end security for adhoc group call without a preconfigured group");
  session.security_group = std::move(chosen.group);
  session.security_document = std::move(chosen.document);
  event("adhoc_security_group", {{"user_id", user.id}, {"group_id", session.group}, {"key_group", session.security_group}});
  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 17.4.4.1.1 and 17.4.7.1.1: a user rejoining or joining an ongoing ad hoc group call offers the
// session's media protection, and for an end-to-end protected one is a member of its preconfigured group (TS 33.180
// clause 5.7). Refusals are 488.
std::optional<SipResponse> McServer::adhoc_joined_security(const SipMessage &message, const User &user,
                                                           const Session &session, SipResponse &response) {
  const bool protected_call = !session.security_group.empty();
  if (message.remote_media->protected_media != protected_call)
    return adhoc_rejected(response, user, 488,
                          warn(Warning::function_not_allowed, protected_call
                                                                  ? "clear media in an end-to-end protected adhoc group call"
                                                                  : "protected media in an adhoc group call in the clear"));
  if (protected_call && !adhoc_security_member(session.security_document, user.id))
    return adhoc_rejected(
        response, user, 488,
        warn(Warning::function_not_allowed, "end-to-end security for a user outside the preconfigured group " +
                                                session.security_group));
  return std::nullopt;
}

//------------------------------------------------------------------------------
// Helper: a timeout of the configured ad hoc call policy (configuration "adhoc_call"), or the fallback.
unsigned McServer::session_policy_timeout(const char *key, unsigned fallback) const {
  return cfg_.at(svc_.name).value("adhoc_call", Json::object()).value(key, fallback);
}

//------------------------------------------------------------------------------
// TS 24.281 clause 22.4.3.2 step 2 (TS 24.379 clause 17.4.3.2 step 2): "if the MCVideo user leaves the adhoc group call
// due to migration, may inform the remaining participants by generating a SIP MESSAGE request for notification of
// redirection according to clause 6.3.3.1.25, and sending the SIP MESSAGE request in accordance with 3GPP TS 24.229
// and IETF RFC 3428". Clause 6.3.3.1.25 (TS 24.379 clause 6.3.3.1.26): 1) a SIP MESSAGE; 2) and 3) Accept-Contact with
// the service's media feature tag and with g.3gpp.icsi-ref, each "require" and "explicit"; 4) towards the terminating
// participating function of the targeted user (this server has that role: clause 22.3.7 steps 3 to 8 make the MESSAGE
// to the user with the same Accept-Contact, the MC service information copied and the P-Asserted-Identity copied; its
// step 5 "the public user identity associated with the MCVideo ID of the calling MCVideo user" is read as the targeted
// user's, the only user the MESSAGE is for); 5) the MC service information of adhoc_redirection_info (the migrating
// user's ID in the primary system as <primary-mcvideo-id>, the operator's partner ID as <partner-mcvideo-id>); 6)
// P-Asserted-Identity the controlling function's public service identity.
void McServer::adhoc_redirection_notify(const Session &session, const std::string &leaving, const std::string &partner) {
  std::vector<std::string> participants;
  for (const auto &other : session_legs(session))
    if (other->active) participants.push_back(other->user);
  for (const auto &target : adhoc_redirection_recipients(participants, leaving)) {
    auto *user = by_id(target);
    if (!user || user->expires <= std::time(nullptr)) continue;
    const auto info = adhoc_redirection_info(target, session.group, partner, leaving);
    const auto [type, body] = message_body(service_parts(info), "mcx-" + random_id());
    sip_.request("MESSAGE", user->sip, type, body,
                 user_route(*user, {{"P-Asserted-Service", svc_.icsi},
                                    {"P-Asserted-Identity", "<" + own_service_uri() + ">"},
                                    {"Accept-Contact", feature_accept()},
                                    {"Accept-Contact", icsi_accept()}}));
    event("adhoc_redirection_notified",
          {{"user_id", target}, {"group_id", session.group}, {"migrating", leaving}, {"partner_id", partner}});
  }
}

} // namespace mcx
