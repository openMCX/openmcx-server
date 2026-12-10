//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// Temporary group sessions through the non-controlling MCPTT function of a constituent group (members of McServer):
// the controlling function of the temporary group invites the function controlling each constituent group it does
// not control itself and takes its floor requests (TS 24.379 clause 10.1.1.4.1.2); that function starts the group's
// call or joins its ongoing call to the temporary group session (clauses 10.1.1.5.2.2 and 10.1.1.5.2.3), relays the
// floor control of the group's clients and their media (TS 24.380 clause 6.5) and splits the call again when the
// temporary group session ends (clause 10.1.1.5.2.4). The MCVideo server does the same for an MCVideo group (TS
// 24.281 clauses 9.2.1.4.1.2, 9.2.1.5.2.2 to 9.2.1.5.2.4, 6.3.4.1.3 and 6.3.4.2.2.2), with the transmission control
// server interface of TS 24.581 clause 6.5 (src/mcvideo/non_controlling.cpp) in place of the floor control one.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), TS 24.581
// V19.2.0 (Rel-19).

#include "server.hpp"

#include "group_session.hpp"

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.4.1.2 with TS 23.379 clause 10.6.2.4: a member of a temporary group session that the
// controlling function reaches through the non-controlling function of its constituent group: a member of a
// constituent group controlled by another function and of no constituent group controlled here (whose members this
// function invites itself, clause 10.1.1.4.1.1). A chat temporary group session invites nobody.
bool McServer::via_non_controlling(const Session &session, const std::string &id) {
  if (!session.temporary_group || session.chat) return false;
  const auto held = regroups_.find(session.group);
  if (held == regroups_.end()) return false;
  bool remote = false;
  for (const auto &group : held->second.groups) try {
      if (!member(group_profile(group), id)) continue;
      if (non_controlling(group).empty()) return false;
      remote = true;
    } catch (const std::exception &) {
      // The constituent group's document is not available: not this one.
    }
  return remote;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.4.1.2: the controlling function of a temporary group session sends an INVITE to the
// non-controlling function of each constituent group controlled elsewhere (clause 6.3.3.1.2): Request-URI that
// function's public service identity, its own as P-Asserted-Identity (step 3), <mcptt-request-uri> the constituent
// group and <mcptt-calling-group-id> the temporary group (step 4), Recv-Info g.3gpp.mcptt-floor-request (step 5) and
// an SDP offer of its own (step 7). The leg's user is the constituent group, its floor participant in the
// arbitration; in 'G: Initialising' its final SIP response is awaited (TS 24.380 clause 6.3.4.8.1), and the floor
// request its 200 (OK) announces with "floor-taken" (2xx step 3).
void McServer::invite_non_controlling(const std::shared_ptr<Session> &session) {
  if (!current_session(session) || !session->temporary_group || session->chat) return;
  const auto held = regroups_.find(session->group);
  if (held == regroups_.end()) return;
  for (const auto &group : held->second.groups) {
    const auto peer = non_controlling(group);
    if (peer.empty() || !peers_.contains(peer) || has_leg(*session, group)) continue;
    try {
      auto leg = make_leg(group, session);
      leg->function_link = true;
      leg->link_peer = peer;
      if (session->floor_initialising) leg->constituent = group;
      negotiate_priority(*leg, group_profile(session->group), std::uint8_t{99});
      McpttInfo info;
      info.session_type = "prearranged";
      info.request_uri = group;
      info.calling_group = session->group;
      info.calling_user = session->initiator;
      info.functional_alias = session->initiator_alias;
      // Clause 6.3.3.1.2 step 11 with clauses 6.3.3.1.6 and 6.3.3.1.19: over a temporary group session in the
      // in-progress emergency or imminent peril state, the <emergency-ind> (with <alert-ind>) or <imminentperil-ind>
      // element and the Resource-Priority header field of that state, as in the invitation of a member
      // (invite_member); the non-controlling function copies them to its own invitations (clause 6.3.4.1.2 step 6).
      const auto state = priorities_[session->group];
      populate_priority(info, state);
      auto headers = function_headers(peer);
      for (auto &header : priority_headers(group_profile(session->group).value("priority_policy", Json::object()), state))
        headers.push_back(std::move(header));
      headers.push_back({"Contact", focus_contact(*session)});
      headers.push_back({"Recv-Info", link_request_package()});
      headers.push_back({"Accept-Contact", feature_accept()});
      headers.push_back({"Accept-Contact", icsi_accept()});
      std::weak_ptr<Leg> weak = leg;
      leg->dialog = sip_.invite(
          peers_.at(peer).service_uri, offer_media(*leg), priority_parts(info),
          [this, weak](const SipResponse &answer) {
            const auto link = weak.lock();
            if (!link) return;
            if (answer.status_code < 200) return link_progress(link, answer);
            if (answer.status_code / 100 != 2) return;
            // Its call proceeded without all the required members of its group (complete_setup).
            for (const auto &header : answer.headers)
              if (header.name == "Warning" &&
                  header.value.find(warn(Warning::proceeded_without_required)) != std::string::npos)
                link->link_without_required = true;
            for (const auto &part : answer.parts)
              if (part.content_type == svc_.info_mime) try {
                  if (parse_service_info_(part.body).floor_state == link_state(true)) link->awaiting_floor_info = true;
                } catch (const std::exception &) {
                  // An unreadable MCPTT information body announces no floor request.
                }
            event("non_controlling_answered",
                  {{"group_id", link->user}, {"floor_info_awaited", link->awaiting_floor_info}});
          },
          headers);
      add_leg(leg);
      notices(*session, session->arbitrator->add(group));
      event("non_controlling_invited", {{"group_id", group},
                                        {"server", peer},
                                        {"priority", priority_name(state)},
                                        {"session_uri", session->uri}});
    } catch (const std::exception &error) {
      event("non_controlling_invite_failed", {{"group_id", group}, {"reason", error.what()}});
    }
  }
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.4.2 (TS 24.281 clause 9.2.1.4.2): "Upon receiving a SIP 183 (Session Progress) response for
// a SIP INVITE request as specified in clause 10.1.1.4.1.2 containing an indication of required group members" (the
// <required> element set to "true", item 4), while "the timer TNG1 (acknowledged call setup timer) is running", the
// controlling function "shall wait until the SIP 200 (OK) response has been received to the SIP INVITE request
// specified in clause 10.1.1.4.1.2 before generating a SIP 200 (OK) response" to the originator: the constituent group
// joins the required members whose answers TNG1 awaits (complete_setup). Without TNG1 running the clause sets no
// wait, and the indication is only recorded.
void McServer::link_progress(const std::shared_ptr<Leg> &leg, const SipResponse &answer) {
  const auto session = leg->session;
  if (!session || !current_session(session) || leg->active || leg->link_required) return;
  for (const auto &part : answer.parts)
    if (part.content_type == svc_.info_mime) try {
        if (parse_service_info_(part.body).required == true) leg->link_required = true;
      } catch (const std::exception &) {
        // An unreadable MCPTT information body gives no indication.
      }
  if (!leg->link_required) return;
  const bool awaited = session->tng1_deadline != 0;
  if (awaited) session->required.insert(leg->user);
  event("non_controlling_required",
        {{"group_id", leg->user}, {"status", answer.status_code}, {"awaited", awaited}, {"session_uri", session->uri}});
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.4.1.2: a SIP INFO request in the dialog of a non-controlling function carrying a floor
// request (application/vnd.3gpp.mcptt-floor-request+xml), whose <mcptt-calling-group-id> is the constituent group
// invited: answered 200 (OK), and passed to the floor control server (TS 24.380 clause 6.3): cached in 'G:
// Initialising' (clause 6.3.4.8.3), otherwise arbitrated as a Floor Request of the constituent group's floor
// participant. The user and Track Info it names come back with the arbitration's answer.
SipResponse McServer::link_info(const SipMessage &message, const std::shared_ptr<Leg> &leg) {
  SipResponse response;
  response.status_code = 200;
  const auto session = leg->session;
  std::optional<FloorRequestBody> request;
  std::string calling_group;
  for (const auto &part : message.parts) try {
      if (part.content_type == link_request_mime()) request = parse_link_request(part.body);
      if (part.content_type == svc_.info_mime) calling_group = parse_service_info_(part.body).calling_group;
    } catch (const std::exception &error) {
      event("constituent_floor_request_refused", {{"group_id", leg->user}, {"reason", error.what()}});
      response.status_code = 400;
      return response;
    }
  if (!request) {
    // RFC 6086 section 4.2.2: an INFO of no package this dialog takes.
    response.status_code = 469;
    response.reason = "Bad Info Package";
    return response;
  }
  if (calling_group != leg->user || !current_session(session)) {
    response.status_code = 403;
    return response;
  }
  leg->link_talker = request->user_id;
  leg->link_track = request->track;
  // The SSRC the talker sends with keeps its place if it is granted (TS 24.379 annex F.5 <ssrc>).
  if (!leg->floor_granted) leg->implicit_audio_ssrc = request->ssrc;
  leg->awaiting_floor_info = false;
  event("constituent_floor_request", {{"group_id", leg->user},
                                      {"user_id", request->user_id},
                                      {"floor_type", request->floor_type},
                                      {"priority", request->priority},
                                      {"initialising", session->floor_initialising},
                                      {"session_uri", session->uri}});
  const auto priority = leg->local.floor_priority ? std::min(request->priority, *leg->local.floor_priority)
                                                  : std::uint8_t{0};
  if (session->floor_initialising) {
    session->arbitrator->cache_constituent_request({leg->user, request->floor_type == "dual", priority, 0});
    schedule([this, session] { floor_initialising_check(session); });
  } else if (request->floor_type == "general")
    notices(*session, session->arbitrator->request(leg->user, monotonic_ms(), priority,
                                                   request->track.queueing == 1 && leg->local.queueing, 0));
  return response;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.1.1 (the "SIP INVITE request for non-controlling MCPTT function of an MCPTT group"): an INVITE
// from another MCPTT function with the isfocus media feature tag in its Contact, for a group this function controls
// and has marked regrouped into the temporary group in its <mcptt-calling-group-id>. Returns true when `response` is
// the answer.
bool McServer::non_controlling_request(const SipMessage &message, const std::string &peer, SipResponse &response) {
  if (message.method != "INVITE" || legs_.contains(message.dialog_id)) return false;
  if (get_header(message.headers, "Contact").find("isfocus") == std::string_view::npos) return false;
  McpttInfo info;
  try {
    info = message_info(message, svc_);
  } catch (const std::exception &) {
    return false;
  }
  if (info.calling_group.empty() || info.request_uri.empty() || by_id(info.request_uri)) return false;
  const auto mapped = regrouped_.find(info.request_uri);
  if (mapped == regrouped_.end() || mapped->second != info.calling_group || !group_controller(info.request_uri).empty())
    return false;
  response = non_controlling_invite(message, peer, info);
  return true;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 10.1.1.5.2.2 and 10.1.1.5.2.3: the non-controlling function of the group. The media and the
// Accept-Contact header fields are checked (steps 2 and 3, 488 and 403). With the group's call ongoing it is joined
// to the temporary group session and answered at once (clause 10.1.1.5.2.3 steps 6 to 10): the floor control of
// its clients is handed to the floor control server interface (TS 24.380 clause 6.5.2.3.2), the answer's
// <floor-state> tells whether someone talks, and the current speaker goes in a SIP INFO request after the ACK
// (link_confirmed). Otherwise a call of the group starts (clause 10.1.1.5.2.2): its members are invited (steps 9
// and 12, invite_member) and the controlling function is answered once one has accepted (complete_setup, the
// controlling function's leg as the originator). The 200 (OK) carries <mcptt-called-party-id> the constituent group
// (clause 6.3.4.2.2.2 step 8) and the function's PSI (step 4, the engine's P-Asserted-Identity).
SipResponse McServer::non_controlling_invite(const SipMessage &message, const std::string &peer,
                                             const McpttInfo &info) {
  SipResponse response;
  response.peer_route = "<" + peers_.at(peer).route + ";lr>";
  const auto &group = info.request_uri;
  if (link_offer_refused(message, response)) return response;
  Json profile;
  try {
    profile = group_profile(group);
  } catch (const std::exception &) {
    response.status_code = 404;
    return response;
  }
  std::shared_ptr<Session> session;
  if (const auto found = sessions_.find(group);
      found != sessions_.end() && !group_session_releasing(found->second->dialogs, ended_here_))
    session = found->second;
  if (session && (session->non_controlling || session->private_call || session->chat)) {
    // Already in a temporary group session: the group is a constituent of one at a time.
    response.status_code = 486;
    return response;
  }
  // Clause 10.1.1.5.2.3 step 2A: a group in an emergency call state is not joined (TS 24.281 clause 9.2.1.5.2.3 has
  // no such step, and no warning text for it).
  if (svc_.service == Service::mcptt && session && priorities_.contains(group) && priorities_.at(group).emergency) {
    response.status_code = 403;
    response.headers = {{"Warning", warning_value(warn(Warning::constituent_emergency))}};
    event("non_controlling_refused", {{"group_id", group},
                                      {"temporary_group_id", info.calling_group},
                                      {"reason", "constituent group is in an emergency call state"}});
    return response;
  }
  const bool merged = session != nullptr;
  if (!merged) {
    session = std::make_shared<Session>();
    session->group = group;
    session->uri = session_service_ + ";mcptt-session=" + random_id();
    session->initiator = info.calling_user;
    session->policy = profile.value("call_policy", cfg_.at(svc_.name).value("call_policy", Json::object()));
    session->policy["protect_floor"] = profile.value("protect_floor", false);
    session->created = session->last_media = session->normal_since = monotonic_ms();
    session->members = profile.at("members").get<std::vector<std::string>>();
  }
  try {
    Leg probe;
    probe.link_peer = peer;
    validate_link_media(probe, *message.remote_media, false);
  } catch (const std::exception &error) {
    event("sdp_rejected", {{"reason", error.what()}});
    response.status_code = 488;
    return response;
  }
  auto link = make_leg(info.calling_group, session, message.remote_media->floor_ssrc);
  link->function_link = true;
  link->link_peer = peer;
  link->dialog = message.dialog_id;
  link->incoming_offer = true;
  set_leg_remote(*link, *message.remote_media);
  link->local.payload_type = message.remote_media->payload_type;
  link->local.octet_aligned = message.remote_media->octet_aligned;
  link->local.queueing = link->local.queueing && message.remote_media->queueing;
  negotiate_priority(*link, profile, message.remote_media->floor_priority);
  // The service's part of the answer (MCVideo: the video takes the offer's payload type, TS 24.281 clause 6.3.4.2.1).
  answer_service_media(*link, *message.remote_media, false);
  // TS 24.380 clause 6.5.2.3.2 step 2: the general floor control of the call is released, and step 3 (clause
  // 6.5.2.2 step 2 for a new call): a floor participant interface for each client of the group in the call, the
  // client permitted to send media keeping its permission.
  const auto owner = merged ? session->arbitrator->owner() : std::nullopt;
  // TS 24.380 clause 6.5.2.3.3 step 2 (NOTE: "The active floor request queue was built up when the non-controlling
  // MCPTT function was acting as a floor control server"; TS 24.581 clause 6.5.2.3.3 step 2, the active transmission
  // request queue): kept for the finalisation of the switch (move_floor_queue).
  session->nc_queue = merged ? session->arbitrator->queued_requests() : std::vector<QueuedFloorRequest>{};
  session->nc_acked = session->nc_floor_heard = false;
  session->arbitrator = make_media_control(session->members, floor_options());
  session->non_controlling = make_non_controlling();
  session->nc_temporary = info.calling_group;
  session->nc_link = link->dialog;
  session->nc_merged = merged;
  // Clause 6.3.4.1.2 step 6 ("shall copy the application/vnd.3gpp.mcptt-info+xml MIME body in the received SIP INVITE
  // request to the outgoing SIP INVITE request"): the emergency, imminent peril and alert indications of the
  // temporary group session are those of this function's invitations (invite_member, with the Resource-Priority
  // header field of that state, clause 10.1.1.5.2.2 step 8) and of the call here while it is part of that session
  // (call_priority); the group's own state is not changed. The clients of a call joined to the session (clause
  // 10.1.1.5.2.3) are in it already and are not told.
  session->priority = PriorityState{};
  session->priority.profile = profile;
  if (info.emergency == true) {
    session->priority.emergency = true;
    session->priority.emergency_users.insert(info.calling_user);
    if (info.alert == true) session->priority.alerts.insert(info.calling_user);
  } else if (info.imminent_peril == true) {
    session->priority.imminent = true;
    session->priority.imminent_users.insert(info.calling_user);
  }
  McpttInfo answer_info;
  answer_info.called_party = group;
  SipResponse ok;
  ok.status_code = 200;
  ok.local_media = answer_media(*link);
  ok.contact_uri = session->uri;
  ok.focus = true;
  ok.peer_route = response.peer_route;
  if (merged) {
    for (const auto &leg : session_legs(*session)) {
      if (!leg->active || leg->function_link || !leg->remote) continue;
      session->non_controlling->add(leg->user, leg->local.queueing && leg->remote->queueing, "unknown", false,
                                    owner == leg->user, leg->floor_sequence);
      // TS 24.380 clause 6.5.2.3.2 step 1 with TS 24.379 clause 6.3.4.1.3 step 3: the current speaker.
      if (owner == leg->user) {
        FloorRequestBody speaker;
        speaker.ssrc = leg->audio_ssrc;
        speaker.priority = leg->granted_priority;
        speaker.user_id = leg->user;
        speaker.track = session->non_controlling->track(leg->user);
        const auto &state = call_priority(*session);
        speaker.floor_indicator = floor_call_type_bits(session->broadcast, state.emergency, state.imminent) | 0x0100;
        session->nc_speaker = speaker;
      }
    }
    answer_info.floor_state = link_state(session->nc_speaker.has_value());
    ok.parts = priority_parts(answer_info);
    add_leg(link);
    std::vector<std::string> queued;
    for (const auto &request : session->nc_queue) queued.push_back(request.participant);
    // TS 24.379 clause 6.3.3.5: "When merging two or more active group calls into a temporary group call, the
    // controlling MCPTT function(s) hosting the active group calls shall stop timer TNG3 (group call timer)"; it does
    // not run while the call is part of the temporary group session (supervise_call_timers).
    event("non_controlling_merged", {{"group_id", group},
                                     {"temporary_group_id", info.calling_group},
                                     {"server", peer},
                                     {"floor_state", answer_info.floor_state},
                                     {"active_queue", queued},
                                     {"group_call_timer", "stopped"},
                                     {"session_uri", session->uri}});
    ok.status_code = 200;
    return ok;
  }
  answer_info.floor_state = link_state(false);
  ok.parts = priority_parts(answer_info);
  link->origin = true;
  link->awaiting_answer = true;
  link->answer = ok;
  replace_released_session(session, "");
  sessions_[group] = session;
  add_leg(link);
  // Clause 10.1.1.5.2.2 step 10 (TS 24.281 clause 9.2.1.5.2.2 step 10): with <on-network-required> members in the
  // group document (the affiliated ones are awaited, start_acknowledged_setup), a SIP 183 (Session Progress)
  // response (clause 6.3.4.2.2.1: the function's identity and feature tags, "tdialog") with the <required> element
  // set to "true". Without them no provisional response is sent before a member answers (step 11, "may").
  start_acknowledged_setup(session, "");
  schedule([this, session] { fanout(session, ""); });
  event("non_controlling_call_created", {{"group_id", group},
                                         {"temporary_group_id", info.calling_group},
                                         {"server", peer},
                                         {"priority", priority_name(session->priority)},
                                         {"session_uri", session->uri}});
  // The engine keeps the INVITE's SDP offer for the later answer (complete_setup) with a provisional response that
  // carries the local media, as for a group call's originator.
  ok.status_code = 100;
  ok.reason = "Trying";
  if (!session->required.empty()) {
    McpttInfo progress;
    progress.required = true;
    ok.status_code = 183;
    ok.reason = "Session Progress";
    ok.parts = priority_parts(progress);
    ok.provisional_parts = true;
    ok.headers.push_back({"Supported", "tdialog"});
    event("non_controlling_required_indicated",
          {{"group_id", group}, {"temporary_group_id", info.calling_group}, {"required", session->required}});
  }
  return ok;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 10.1.1.5.2.2 steps 2 and 3, 10.1.1.5.2.3 steps 1 and 2 and 10.1.1.4.2 steps 2 and 3: the SDP offer
// of the other function has the service's media plane control (488 otherwise) and the Accept-Contact header fields
// name the service's media feature tag and its ICSI (403 otherwise). True when `response` refuses the INVITE.
bool McServer::link_offer_refused(const SipMessage &message, SipResponse &response) const {
  if (!message.remote_media || message.remote_media->control == MediaControl::none) {
    response.status_code = 488;
    return true;
  }
  std::string accept;
  for (const auto &header : message.headers)
    if (header.name == "Accept-Contact") accept += header.value + ",";
  if (accept.find(svc_.feature_tag) == std::string::npos ||
      accept.find(std::string("3gpp-service.ims.icsi.") + svc_.name) == std::string::npos) {
    response.status_code = 403;
    return true;
  }
  return false;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.3.1.1 ("If incoming SIP INVITE request contains an <associated-group-id> element"): a call
// on a temporary group goes to the non-controlling function of the constituent group it is placed from (clause
// 10.1.1.5.5). Returns the server of that function when it is another one than the temporary group's controlling
// function; empty otherwise (one function controls both and is asked directly, relay_outgoing). A temporary group is
// known by its record here, which names the temporary group as its own preconfigured group (temporary_tick, and the
// regroup notice a participating function passes on). MCPTT only (TS 24.281 clause 9.2.1.5.5 is not done), and not
// for a request with an emergency, imminent peril or alert indication: clause 6.3.4.1.4 step 4 gives the
// non-controlling function's INVITE none of them, so such a call is sent to the controlling function as before.
std::string McServer::constituent_function(const McpttInfo &info) const {
  if (svc_.service != Service::mcptt || info.session_type != "prearranged" || info.associated_group.empty()) return {};
  if (info.emergency || info.imminent_peril || info.alert) return {};
  const auto held = regroups_.find(info.request_uri);
  if (held == regroups_.end() || !(held->second.temporary || held->second.preconfigured == info.request_uri)) return {};
  const auto &groups = held->second.groups;
  if (std::find(groups.begin(), groups.end(), info.associated_group) == groups.end()) return {};
  const auto function = group_controller(info.associated_group);
  if (function.empty() || function == group_controller(info.request_uri) || !peers_.contains(function)) return {};
  return function;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.5.5 (the "SIP INVITE request from participating MCPTT function for non-controlling MCPTT
// function of an MCPTT group": no isfocus media feature tag in the Contact header field): a client of a group this
// server controls places a call on the temporary group the group is part of, which another server controls, and no
// call of the group is ongoing. The media and the Accept-Contact header fields are checked (steps 2 and 3), the
// group document of the group in <associated-group-id> (step 4), the user's authorisation to initiate a call of
// the group (step 7, warning 119) and its affiliation to the group (step 8, warning 120). Then an INVITE goes to
// the controlling function of the temporary group (steps 9 and 10, clause 6.3.4.1.4): the isfocus media feature tag
// in the Contact header field, <mcptt-request-uri> the temporary group, <mcptt-calling-group-id> the group,
// <mcptt-calling-user-id> the user, its functional alias, and <required> "true" when the group document has
// required members. The client is answered when the controlling function has (temporary_origin_answered, or
// link_gone when it refuses). Returns true when `response` is the answer.
bool McServer::temporary_origin_request(const SipMessage &message, User &user, const McpttInfo &info,
                                        SipResponse &response) {
  if (svc_.service != Service::mcptt || info.session_type != "prearranged" || info.associated_group.empty())
    return false;
  const auto &group = info.associated_group;
  const auto mapped = regrouped_.find(group);
  if (mapped == regrouped_.end() || mapped->second != info.request_uri || !group_controller(group).empty()) return false;
  const auto peer = group_controller(info.request_uri);
  if (peer.empty() || !peers_.contains(peer)) return false;
  const auto refuse = [&](int status, std::optional<Warning> warning, const char *reason) {
    response.status_code = status;
    if (warning)
      response.headers = {
          {"Warning", warning_value(warn(*warning, *warning == Warning::function_not_allowed ? reason : ""))}};
    event("temporary_origin_refused",
          {{"user_id", user.id}, {"group_id", group}, {"temporary_group_id", info.request_uri}, {"reason", reason}});
    return true;
  };
  if (info.client_id != user.client) return refuse(403, std::nullopt, "client");
  // Clause 6.3.4.1.4 step 4 has no emergency, imminent peril or alert indication for the controlling function.
  if (info.emergency || info.imminent_peril || info.alert)
    return refuse(403, Warning::function_not_allowed, "a priority indication through the non-controlling function");
  // The clause covers the case "when a prearranged group session is not ongoing".
  if (const auto found = sessions_.find(group);
      found != sessions_.end() && !group_session_releasing(found->second->dialogs, ended_here_))
    return refuse(486, std::nullopt, "a call of the group is ongoing");
  if (!message.remote_media || message.remote_media->control == MediaControl::none)
    return refuse(488, std::nullopt, "media");
  Json profile;
  try {
    profile = group_profile(group);
  } catch (const std::exception &) {
    return refuse(404, std::nullopt, "group document");
  }
  if (profile.value("disabled", false)) return refuse(403, Warning::group_disabled, "group disabled");
  if (!member(profile, user.id)) return refuse(403, Warning::not_group_member, "not a member");
  if (!group_media_acceptable(message, user, profile, response)) return true;
  auto policy = profile.value("call_policy", cfg_.at(svc_.name).value("call_policy", Json::object()));
  policy["protect_floor"] = profile.value("protect_floor", false);
  auto own = info; // the request as one on the group itself
  own.request_uri = group;
  if (!group_call_admitted(message, user, own, nullptr, profile, policy, response)) return true; // 488, 119, 112
  if (!user.groups.contains(group)) return refuse(403, Warning::not_affiliated, "not affiliated");
  if (offered_floor_ssrc_refused(user, policy.value("protect_floor", false), message.remote_media->floor_ssrc))
    return refuse(488, std::nullopt, "floor SSRC");

  auto session = std::make_shared<Session>();
  session->group = group;
  session->uri = session_service_ + ";mcptt-session=" + random_id();
  session->initiator = user.id;
  session->policy = policy;
  session->created = session->last_media = session->normal_since = monotonic_ms();
  session->members = profile.at("members").get<std::vector<std::string>>();
  session->arbitrator = make_media_control(session->members, floor_options());
  session->non_controlling = make_non_controlling();
  session->nc_temporary = info.request_uri;
  session->nc_originated = session->nc_origin_pending = true;
  session->priority.profile = profile;
  // The client's leg; its implicit floor request, if any, is not taken (TS 24.380 clause 6.5 has the floor requests
  // of the group's clients relayed as Floor Request messages): the client asks for the floor once it is answered.
  const auto origin = group_call_leg(message, user, own, session, profile, true, false, std::nullopt, response);
  if (!origin) return true;
  // The client's leg is registered first, so that the link's media ports are others (media_offset).
  add_leg(origin);
  std::shared_ptr<Leg> link;
  try {
    link = make_leg(info.request_uri, session);
  } catch (const std::exception &error) {
    legs_.erase(origin->dialog);
    return refuse(500, std::nullopt, error.what());
  }
  link->function_link = true;
  link->link_peer = peer;
  negotiate_priority(*link, profile, std::uint8_t{99});
  McpttInfo out;
  out.session_type = "prearranged";
  out.request_uri = info.request_uri;
  out.calling_group = group;
  out.calling_user = user.id;
  if (!info.functional_alias.empty() && functional_alias_active(info.functional_alias, user.id))
    out.functional_alias = info.functional_alias;
  if (!policy.value("required_members", std::vector<std::string>{}).empty()) out.required = true;
  auto headers = function_headers(peer);
  headers.push_back({"Contact", focus_contact(*session)});
  headers.push_back({"Accept-Contact", feature_accept()});
  headers.push_back({"Accept-Contact", icsi_accept()});
  try {
    link->dialog = sip_.invite(peers_.at(peer).service_uri, offer_media(*link), priority_parts(out), {}, headers);
  } catch (const std::exception &error) {
    legs_.erase(origin->dialog);
    return refuse(500, std::nullopt, error.what());
  }
  session->nc_link = link->dialog;
  // The 200 (OK) of the 2xx step 2: the SDP answer, this function's identity (the engine's P-Asserted-Identity) and
  // the warning text "148 group is regrouped".
  McpttInfo answer;
  answer.calling_user = user.id;
  answer.calling_group = info.request_uri;
  response.local_media = initial_answer_media(*origin);
  response.contact_uri = session->uri;
  response.focus = true;
  response.parts = priority_parts(answer);
  response.headers = {{"Warning", warning_value(warn(Warning::regrouped))}};
  origin->answer = response;
  origin->awaiting_answer = true;
  response.headers.clear();
  response.status_code = 100;
  response.reason = "Trying";
  replace_released_session(session, user.id);
  sessions_[group] = session;
  add_leg(link);
  event("non_controlling_call_originated", {{"group_id", group},
                                            {"temporary_group_id", info.request_uri},
                                            {"user_id", user.id},
                                            {"server", peer},
                                            {"required", out.required.value_or(false)},
                                            {"session_uri", session->uri}});
  return true;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.5.5, "Upon receipt of a SIP 2xx response to the SIP INVITE request sent to the controlling
// MCPTT function": the client is answered 200 (OK) with warning 148 (step 2), this function acts as the
// non-controlling function (step 3, the floor control server interface of TS 24.380 clause 6.5) and invites the
// other members of the group (steps 4 and 5, clause 10.1.1.5.1).
void McServer::temporary_origin_answered(const std::shared_ptr<Leg> &link, const std::shared_ptr<Session> &session) {
  session->nc_origin_pending = false;
  for (const auto &leg : session_legs(*session))
    if (leg->awaiting_answer) {
      leg->awaiting_answer = false;
      answer_leg(leg, leg->answer);
    }
  event("non_controlling_origin_answered",
        {{"group_id", session->group}, {"temporary_group_id", session->nc_temporary}, {"link", link->dialog}});
  schedule([this, session] { fanout(session, session->initiator); });
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.4.2 with clause 6.3.4.1.4: an INVITE from the non-controlling function of a constituent
// group (the isfocus media feature tag in its Contact header field) for a temporary group this server controls,
// naming the constituent group in <mcptt-calling-group-id>: a client of that group placed a call on the temporary
// group (clause 10.1.1.5.5). Returns true when `response` is the answer.
bool McServer::constituent_request(const SipMessage &message, const std::string &peer, SipResponse &response) {
  if (svc_.service != Service::mcptt || message.method != "INVITE" || legs_.contains(message.dialog_id)) return false;
  if (get_header(message.headers, "Contact").find("isfocus") == std::string_view::npos) return false;
  McpttInfo info;
  try {
    info = message_info(message, svc_);
  } catch (const std::exception &) {
    return false;
  }
  if (info.calling_group.empty() || info.request_uri.empty() || info.session_type != "prearranged") return false;
  const auto held = regroups_.find(info.request_uri);
  if (held == regroups_.end() || !held->second.temporary || !held->second.controlling) return false;
  response = constituent_invite(message, peer, info);
  return true;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.4.2: the controlling function of the temporary group. The media and the Accept-Contact
// header fields are checked (steps 2 and 3); <mcptt-calling-group-id> is a constituent group, controlled by the
// sending function (step 14 a) ii), warning 120; NOTE 5: that function has assured the user's affiliation to it);
// the user is authorised to initiate the call (step 14 b), warning 119). A temporary group session is created
// (step 14 e)), in 'G: Initialising' (TS 24.380 clause 6.3.4.8); the leg of the calling function is the originator's
// side and the constituent group's floor participant; the 200 (OK) goes to it at once (step 14 f) ii) to iv)) and
// the other constituent groups are invited: those controlled elsewhere through their non-controlling functions
// (step 14 f) i), invite_non_controlling), the members of those controlled here directly (fanout). With a call on
// the temporary group ongoing, the constituent group joins it. An emergency, imminent peril or alert indication is
// refused: clause 6.3.4.1.4 step 4 gives this INVITE none.
SipResponse McServer::constituent_invite(const SipMessage &message, const std::string &peer, const McpttInfo &info) {
  SipResponse response;
  response.peer_route = "<" + peers_.at(peer).route + ";lr>";
  const auto &group = info.request_uri;
  const auto &constituent = info.calling_group;
  const auto refuse = [&](int status, std::optional<Warning> warning, const char *reason) {
    response.status_code = status;
    if (warning)
      response.headers = {
          {"Warning", warning_value(warn(*warning, *warning == Warning::function_not_allowed ? reason : ""))}};
    event("constituent_call_refused",
          {{"group_id", constituent}, {"temporary_group_id", group}, {"server", peer}, {"reason", reason}});
    return response;
  };
  if (link_offer_refused(message, response)) return response;
  const auto &groups = regroups_.at(group).groups;
  if (std::find(groups.begin(), groups.end(), constituent) == groups.end() || non_controlling(constituent) != peer)
    return refuse(403, Warning::not_affiliated, "not a constituent group of the sending function");
  if (info.emergency || info.imminent_peril || info.alert)
    return refuse(403, Warning::function_not_allowed, "a priority indication through the non-controlling function");
  Json profile;
  try {
    profile = group_profile(group);
  } catch (const std::exception &) {
    return refuse(404, std::nullopt, "group document");
  }
  if (profile.value("disabled", false)) return refuse(403, Warning::group_disabled, "group disabled");
  std::shared_ptr<Session> session;
  if (const auto found = sessions_.find(group);
      found != sessions_.end() && !group_session_releasing(found->second->dialogs, ended_here_))
    session = found->second;
  if (session && (session->chat || has_leg(*session, constituent)))
    return refuse(486, std::nullopt, "the constituent group is in the call already");
  auto policy = profile.value("call_policy", cfg_.at(svc_.name).value("call_policy", Json::object()));
  policy["protect_floor"] = profile.value("protect_floor", false);
  if (!policy_allows(policy, session ? "join_members" : "initiate_members", info.calling_user))
    return refuse(403, session ? Warning::group_call_join_not_authorised : Warning::group_call_initiation_not_authorised,
                  "not authorised");
  try {
    Leg probe;
    probe.link_peer = peer;
    validate_link_media(probe, *message.remote_media, false);
  } catch (const std::exception &error) {
    event("sdp_rejected", {{"reason", error.what()}});
    return refuse(488, std::nullopt, "media");
  }
  const bool creating = !session;
  if (creating) {
    session = std::make_shared<Session>();
    session->group = group;
    session->uri = session_service_ + ";mcptt-session=" + random_id();
    session->initiator = info.calling_user;
    session->initiator_alias = info.functional_alias;
    session->policy = policy;
    session->created = session->last_media = session->normal_since = monotonic_ms();
    session->members = profile.at("members").get<std::vector<std::string>>();
    session->arbitrator = make_media_control(session->members, floor_options());
    session->floor_initialising = session->temporary_group = true;
    session->arbitrator->initialise();
    event("floor_initialising", {{"session_uri", session->uri}, {"group_id", session->group}});
  }
  auto link = make_leg(constituent, session, message.remote_media->floor_ssrc);
  link->function_link = true;
  link->link_peer = peer;
  link->dialog = message.dialog_id;
  link->incoming_offer = true;
  link->origin = creating;
  // Clause 6.3.4.1.4 step 4 f): the group of the calling function has required members (recorded; its own call is
  // set up already when this INVITE comes).
  link->link_required = info.required == true;
  set_leg_remote(*link, *message.remote_media);
  link->local.payload_type = message.remote_media->payload_type;
  link->local.octet_aligned = message.remote_media->octet_aligned;
  link->local.queueing = link->local.queueing && message.remote_media->queueing;
  negotiate_priority(*link, profile, message.remote_media->floor_priority);
  answer_service_media(*link, *message.remote_media, false);
  McpttInfo answer;
  answer.calling_user = info.calling_user;
  answer.calling_group = group;
  populate_priority(answer, priorities_[group]);
  response.status_code = 200;
  response.local_media = answer_media(*link);
  response.contact_uri = session->uri;
  response.focus = true;
  response.parts = priority_parts(answer);
  if (creating) {
    replace_released_session(session, "");
    sessions_[group] = session;
  }
  add_leg(link);
  notices(*session, session->arbitrator->add(constituent));
  if (creating) schedule([this, session] { fanout(session, session->initiator); });
  event(creating ? "constituent_call_created" : "constituent_call_joined",
        {{"group_id", constituent},
         {"temporary_group_id", group},
         {"user_id", info.calling_user},
         {"server", peer},
         {"required", link->link_required},
         {"session_uri", session->uri}});
  return response;
}

//------------------------------------------------------------------------------
// The leg between the two functions is confirmed. At the non-controlling function (the controlling function's ACK):
// the current speaker of a call joined to the temporary group session goes in a SIP INFO request with the
// Info-Package g.3gpp.mcptt-floor-request (TS 24.379 clause 10.1.1.5.2.3, ACK step 1, clause 6.3.4.1.3), and the
// floor control server interface takes over (step 2, TS 24.380 clause 6.5.2.3.3). At the controlling function (the
// non-controlling function's 200 (OK)): the constituent group answered (TS 24.380 clause 6.3.4.8.4), and the floor
// state goes to it as to a participant.
void McServer::link_confirmed(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session) {
  leg->active = true;
  leg->answer_sent = false;
  event("function_link_active", {{"user_id", leg->user}, {"session_uri", session->uri}});
  if (!session->non_controlling) {
    // The non-controlling function that passed on its client's call (constituent_invite) is the originator's side.
    if (leg->origin) session->established = true;
    schedule([this, session] { complete_setup(session); });
    schedule([this, leg, session] { initial_floor_state(leg, session); });
    return;
  }
  if (leg->origin) session->established = true;
  if (session->nc_origin_pending) temporary_origin_answered(leg, session);
  session->nc_acked = true;
  const auto speaker = std::exchange(session->nc_speaker, std::nullopt);
  if (!speaker) return move_floor_queue(*session);
  McpttInfo info;
  info.request_uri = session->nc_temporary;
  info.calling_group = session->group;
  auto parts = priority_parts(info);
  parts.push_back({link_request_mime(), link_request_xml(*speaker), {}, "Info-Package"});
  const auto [type, body] = message_body(parts, "mcx-floor");
  try {
    sip_.request_in_dialog(leg->dialog, "INFO", type, body, {{"Info-Package", link_request_package()}},
                           [this, user = speaker->user_id](const SipResponse &answer) {
                             if (answer.status_code >= 200)
                               event("constituent_floor_request_answered",
                                     {{"user_id", user}, {"status", answer.status_code}});
                           });
    event("constituent_floor_request_sent", {{"user_id", speaker->user_id}, {"session_uri", session->uri}});
  } catch (const std::exception &error) {
    event("constituent_floor_request_failed", {{"reason", error.what()}});
  }
  move_floor_queue(*session);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.5.2.3.3 steps 2 and 3, on the request "to finalize the switch to non-controlling MCPTT function
// behaviour" (TS 24.379 clause 10.1.1.5.2.3, ACK step 2): each floor request of the active floor request queue of the
// joined call, in its order, goes to the controlling function as a Floor Request (the client's own, kept by
// floor_packet, or one with the Floor Priority it was queued with) and waits in the passive floor request queue. The
// controlling function discards floor control messages in 'G: Initialising' (clause 6.3.4.1), which it enters for
// a new temporary group session until every constituent group answered (clause 6.3.4.8): the requests go once it
// has given the floor state over the link too (Floor Idle, Floor Taken or an answer to the current speaker's request).
// MCVideo does the same with its active transmission request queue (TS 24.581 clause 6.5.2.3.3 steps 2 and 3; the
// controlling MCVideo function discards transmission control messages in 'G: Initialising' as well, LIMITATIONS).
void McServer::move_floor_queue(Session &session) {
  if (session.nc_queue.empty() || !session.nc_acked || !session.nc_floor_heard || !session.non_controlling) return;
  std::vector<std::pair<std::string, FloorPacket>> requests;
  std::vector<std::string> moved;
  for (const auto &queued : std::exchange(session.nc_queue, {}))
    for (const auto &leg : session_legs(session)) {
      if (leg->function_link || leg->user != queued.participant || !leg->active) continue;
      auto packet =
          leg->floor_request.value_or(FloorPacket{FloorType::Request, false, 0, {priority_field(queued.priority)}});
      requests.emplace_back(leg->user, std::move(packet));
      moved.push_back(leg->user);
      break;
    }
  const auto sent = non_controlling_move_queue(session, requests);
  event("non_controlling_queue_moved", {{"group_id", session.group},
                                        {"temporary_group_id", session.nc_temporary},
                                        {"users", moved},
                                        {"floor_requests", sent},
                                        {"passive_queue", session.non_controlling->passive_queue()},
                                        {"session_uri", session.uri}});
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.5.2.3.3 steps 2 and 3: the floor control server interface sends the queued requests on.
std::size_t McServer::non_controlling_move_queue(Session &session,
                                                 const std::vector<std::pair<std::string, FloorPacket>> &requests) {
  auto output = static_cast<NonControllingFloor &>(*session.non_controlling).move_queue(requests);
  const auto sent = output.upstream.size();
  non_controlling_output(session, std::move(output));
  return sent;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.5.2.4: the controlling function's BYE (or final failure) ends the temporary group session
// for the non-controlling function. A call that was joined to it goes on (the release policy of clause 6.3.8.1
// keeps it): its floor control is the group's own again (TS 24.380 clause 6.5.4.16, a new general floor control in
// 'G: Floor Idle' with Floor Idle to every client); a call started for it is released.
void McServer::link_gone(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session) {
  legs_.erase(leg->dialog);
  session->dialogs.erase(leg->dialog);
  leg->audio.reset();
  leg->floor.reset();
  const auto temporary = std::exchange(session->nc_temporary, {});
  session->non_controlling.reset();
  session->nc_queue.clear();
  session->nc_acked = session->nc_floor_heard = false;
  session->nc_link.clear();
  session->nc_speaker.reset();
  session->nc_originated = false;
  if (std::exchange(session->nc_origin_pending, false)) {
    // Clause 10.1.1.5.5, "Upon receipt of other final SIP responses": the function "shall start acting as a
    // controlling MCPTT function as specified in clause 10.1.1.4 and invite members" (NOTE 4: the call goes on with
    // the members of the group homed here): the group's own floor control, and the client is answered as the
    // originator of a group call (fanout, complete_setup), without warning 148.
    for (const auto &other : session_legs(*session))
      if (other->awaiting_answer) std::erase_if(other->answer.headers, [](const SipHeader &h) { return h.name == "Warning"; });
    session->arbitrator = make_media_control(session->members, floor_options());
    // TS 24.379 clause 6.3.3.5: acting as the controlling function of the group's call, its TNG3 starts.
    session->normal_since = monotonic_ms();
    event("non_controlling_origin_refused", {{"group_id", session->group}, {"temporary_group_id", temporary}});
    schedule([this, session] { fanout(session, session->initiator); });
    return;
  }
  if (session->nc_merged) {
    session->nc_merged = false;
    session->arbitrator = make_media_control(session->members, floor_options());
    bool told = false;
    for (const auto &other : session_legs(*session))
      if (other->active) {
        send_notice(*other, FloorNotice{FloorNoticeKind::Idle, other->user, "", 0});
        told = true;
      }
    if (told) session->arbitrator->start_idle(monotonic_ms());
    // TS 24.379 clause 6.3.3.5: "When splitting a temporary group call into independent group calls, ... the
    // controlling MCPTT function(s) hosting the independent group calls shall start TNG3 (group call timer) for each
    // group call", with the <on-network-maximum-duration> of the group document (call_policy.maximum_duration_ms).
    session->normal_since = monotonic_ms();
    event("non_controlling_split", {{"group_id", session->group},
                                    {"temporary_group_id", temporary},
                                    {"group_call_timer", "started"},
                                    {"maximum_duration_ms", session->policy.value("maximum_duration_ms", 3600000u)}});
  } else {
    for (const auto &other : session_legs(*session)) bye(other->dialog);
    event("non_controlling_released", {{"group_id", session->group}, {"temporary_group_id", temporary}});
  }
  if (session->dialogs.empty() && current_session(session)) sessions_.erase(session->group);
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.5.2.2 step 2 and 6.5.5.2.2: a client of the group accepted the invitation (or answered the
// call's earlier invitation): a floor participant interface in 'P: has no permission', told the floor state.
void McServer::non_controlling_joined(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session) {
  if (!leg->remote || !session->non_controlling) return;
  session->non_controlling->add(leg->user, leg->local.queueing && leg->remote->queueing, "unknown", false, false,
                                leg->floor_sequence);
  non_controlling_state(*leg, *session);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.5.2.2: the floor control server interface of the non-controlling MCPTT function (the MCVideo
// server has its transmission control server interface, TS 24.581 clause 6.5.2.2).
std::unique_ptr<NonControllingRelay> McServer::make_non_controlling() {
  return std::make_unique<NonControllingFloor>(random_ssrc);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.5.5.2.2: the last floor state the controlling function gave, for a client that joined since.
void McServer::non_controlling_state(Leg &leg, const Session &session) {
  non_controlling_output(session, static_cast<NonControllingFloor &>(*session.non_controlling).state_to(leg.user));
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.5.5.3.9: a Floor Revoke with cause #3 for media without the permission, once until the release.
void McServer::non_controlling_unpermitted(Leg &leg) {
  auto &relay = static_cast<NonControllingFloor &>(*leg.session->non_controlling);
  if (auto revoke = relay.unpermitted_media(leg.user)) send_floor_packet(leg, *revoke);
}

//------------------------------------------------------------------------------
// TS 24.379 annexes F.5.4 and J.1.2 (MCPTT) and TS 24.281 annexes F.5.4 and I.1.2 (MCVideo): the info package and the
// MIME type of the request a non-controlling function reports the current speaker (transmitter) of its group with.
const char *McServer::link_request_package() const {
  return svc_.service == Service::mcvideo ? transmission_request_package : floor_request_package;
}

const char *McServer::link_request_mime() const {
  return svc_.service == Service::mcvideo ? transmission_request_mime : floor_request_mime;
}

std::string McServer::link_request_xml(const FloorRequestBody &request) const {
  return svc_.service == Service::mcvideo ? transmission_request_xml(request) : floor_request_xml(request);
}

FloorRequestBody McServer::parse_link_request(std::string_view xml) const {
  return svc_.service == Service::mcvideo ? parse_transmission_request(xml) : parse_floor_request(xml);
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.4.2.2.2 step 8: the <floor-state> of the non-controlling MCPTT function's 200 (OK),
// "floor-idle" or "floor-taken". TS 24.281 clause 6.3.4.2.2.2 step 9 has a <transmission-state> "set to the state of
// the transmission" without naming its values: "transmit-idle" and "transmit-taken" here, after the states
// 'G: Transmit Idle' and 'G: Transmit Taken' of TS 24.581 clause 6.3.4.
const char *McServer::link_state(bool taken) const {
  if (svc_.service == Service::mcvideo) return taken ? "transmit-taken" : "transmit-idle";
  return taken ? "floor-taken" : "floor-idle";
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.5.4 and 6.5.5: a floor control message from a client of the group goes to its floor
// participant interface, one from the controlling function to the floor control server interface.
void McServer::non_controlling_floor(Leg &leg, const FloorPacket &packet) {
  auto &relay = static_cast<NonControllingFloor &>(*leg.session->non_controlling);
  if (leg.function_link) {
    event("non_controlling_floor_down", {{"type", static_cast<int>(packet.type)}, {"session_uri", leg.session->uri}});
    non_controlling_output(*leg.session, relay.from_controlling(packet));
    leg.session->nc_floor_heard = true;
    move_floor_queue(*leg.session);
  } else {
    event("non_controlling_floor_up",
          {{"user_id", leg.user}, {"type", static_cast<int>(packet.type)}, {"session_uri", leg.session->uri}});
    non_controlling_output(*leg.session, relay.from_client(leg.user, packet));
  }
}

//------------------------------------------------------------------------------
// Helper: the messages of the floor control server interface: to the controlling function on its leg, to each
// client on its own. A Floor Granted gives the client the SSRC the controlling function assigned (its Audio SSRC of
// Granted Participant field), which its media then carries.
void McServer::non_controlling_output(const Session &session, NonControllingFloor::Output output) {
  if (const auto link = legs_.find(session.nc_link); link != legs_.end())
    for (auto &packet : output.upstream) send_floor_packet(*link->second, std::move(packet));
  for (auto &[client, packet] : output.downstream)
    for (const auto &leg : session_legs(session)) {
      if (leg->function_link || leg->user != client) continue;
      if (packet.type == FloorType::Granted) {
        for (const auto &field : packet.fields)
          if (field.id == static_cast<std::uint8_t>(FloorFieldId::AudioSsrc)) leg->audio_ssrc = read_audio_ssrc(field);
        leg->floor_granted = true;
      } else if (packet.type == FloorType::Idle || packet.type == FloorType::Taken)
        leg->floor_granted = false;
      send_floor_packet(*leg, packet);
    }
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.5.4.12, 6.5.4.13, 6.5.5.3.9 and 6.5.5.4.2: RTP media at the non-controlling function. From the
// controlling function it goes to every client of the group in the call; from the client permitted to send media to
// the controlling function and, as the controlling function does not return a participant's own media to its leg,
// to the group's other clients too. A client without the permission gets a Floor Revoke with cause #3.
void McServer::non_controlling_audio(Leg &leg, const Datagram &datagram) {
  const auto session = leg.session;
  // RFC 4961 (media.latching): as at the controlling function (audio_packet).
  const auto source =
      eligible(leg) ? latch_check(leg, LatchStream::media, datagram, leg.local.protected_media) : LatchVerdict::refused;
  if (source == LatchVerdict::refused) {
    status_["media_dropped"] = status_.value("media_dropped", 0u) + 1;
    return;
  }
  if (leg.latch.enabled && media_keepalive(leg, LatchStream::media, datagram, leg.remote->payload_type, 0)) return;
  auto &relay = *session->non_controlling;
  if (!leg.function_link && !relay.permitted(leg.user)) {
    status_["media_dropped"] = status_.value("media_dropped", 0u) + 1;
    if (datagram.bytes.size() > 12 && source == LatchVerdict::peer) non_controlling_unpermitted(leg);
    return;
  }
  auto packet = decode_rtp(datagram.bytes);
  if (packet.payload_type != leg.remote->payload_type || (!leg.function_link && packet.ssrc != leg.audio_ssrc))
    throw std::runtime_error("RTP negotiation mismatch");
  latch_source(leg, LatchStream::media, datagram);
  session->last_media = monotonic_ms();
  if (leg.local.protected_media) {
    for (const auto &dst : session_legs(*session)) {
      if (dst.get() == &leg || !eligible(*dst, true)) continue;
      if (send_to_peer(*dst, LatchStream::media, datagram.bytes))
        status_["media_forwarded"] = status_.value("media_forwarded", 0u) + 1;
    }
    return;
  }
  const auto payload = packet.payload;
  for (const auto &dst : session_legs(*session)) {
    if (dst.get() == &leg || !eligible(*dst, true)) continue;
    packet.payload_type = dst->remote->payload_type;
    packet.payload = relay_payload(payload, RtpCodec::amr_wb, leg.remote->octet_aligned, dst->remote->octet_aligned);
    if (send_to_peer(*dst, LatchStream::media, encode_rtp(packet)))
      status_["media_forwarded"] = status_.value("media_forwarded", 0u) + 1;
  }
}

//------------------------------------------------------------------------------
// Helper: a relayed floor control message goes out on the leg with the server's floor control SSRC of that leg
// (TS 24.380 clause 4.3.3.1, floor_send_ssrc), protected as the leg's other messages (transmit_floor).
void McServer::send_floor_packet(Leg &leg, FloorPacket packet) {
  if (!leg.remote || !leg.floor) return;
  packet.ssrc = floor_send_ssrc(leg.local.floor_ssrc, leg.remote->floor_ssrc, leg.send_floor_ssrc);
  transmit_floor(leg, packet);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 8.2.3.6: the Granted Party's Identity of a Floor Taken: for the floor participant of a
// non-controlling function, the user behind it that asked for the floor (TS 24.380 clause 6.5.4.2 step 1d).
std::string McServer::floor_party(const Session &session, const std::string &participant) const {
  for (const auto &[dialog, leg] : legs_)
    if (leg->session.get() == &session && leg->function_link && leg->user == participant && !leg->link_talker.empty())
      return leg->link_talker;
  return participant;
}

//------------------------------------------------------------------------------
// The SDP of the other function of a temporary group session: the service's media plane control and an address of
// that function's server (as for a user served by a peer, validate_remote), the floor control channel on it.
void McServer::validate_link_media(const Leg &leg, const MediaDescription &media, bool uncontrolled_allowed) const {
  check_service_media(media, uncontrolled_allowed);
  const auto peer = peers_.find(leg.link_peer);
  if (peer == peers_.end() || !peer_media(peer->second, media.address) || media.floor_address != media.address)
    throw std::runtime_error("SDP address is not the other MCPTT function's");
}

} // namespace mcx
