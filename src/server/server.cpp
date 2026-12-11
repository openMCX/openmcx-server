//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The shared core of the MCPTT and MCVideo servers: construction, the run loop, the SIP dialog state callback, the
// periodic tick with its call supervision, and the status (member functions of McServer).
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19),
// TS 23.379 V19.11.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19), TS 29.283.

#include "server.hpp"

#include <sstream>

namespace mcx {

//------------------------------------------------------------------------------
// RFC 6665 section 4.2.2: "If the NOTIFY transaction fails due to the receipt of a 404, 405, 410, 416, 480-485, 489,
// 501, or 604 response to the NOTIFY request, the notifier MUST remove the corresponding subscription", and SHOULD on a
// transaction timeout. The SIP engine has ended the dialog; whichever subscription this server held under it goes, so
// that no NOTIFY is sent on it again: the affiliation status (TS 24.379 clause 9.2.2.2.5, TS 24.281 clause
// 8.2.2.2.5), service settings (clause 7.3.6.2), functional alias status (clauses 9A.2.2.2.4, 9A.2.2.3.4), group
// dynamic data (TS 24.281 clause 8.2.2.3.10), conference event package (TS 24.379 clause 10.1.3.4.1) and group key and
// document subscriptions (TS 24.481 clauses 6.3.13 and 7.7, TS 24.484 clause 6.3.13), and the client side of a
// relayed conference event or presence subscription (TS 24.379 clause 10.1.3.3, TS 24.281 clause 8.2.2.2.16; the
// client's answer to a relayed presence NOTIFY has already gone to the notifier upstream).
void McServer::subscription_ended(const std::string &dialog, int status) {
  std::vector<std::string> ended;
  if (affiliation_subscriptions_.erase(dialog)) ended.emplace_back("affiliation");
  if (settings_subscriptions_.erase(dialog)) ended.emplace_back("service_settings");
  if (gdd_subscriptions_.erase(dialog)) ended.emplace_back("group_dynamic_data");
  if (alias_subscriptions_.erase(dialog)) ended.emplace_back("functional_alias");
  if (peer_alias_subscriptions_.erase(dialog)) ended.emplace_back("peer_functional_alias");
  if (key_subscriptions_.erase(dialog)) ended.emplace_back("group_key");
  if (doc_subscriptions_.erase(dialog)) ended.emplace_back("group_document");
  if (config_subscriptions_.erase(dialog)) ended.emplace_back("configuration");
  for (auto *sessions : {&sessions_, &released_sessions_})
    for (auto &[id, session] : *sessions)
      for (auto it = session->subscriptions.begin(); it != session->subscriptions.end();)
        if (it->first == dialog || it->second.dialog == dialog) {
          it = session->subscriptions.erase(it);
          ended.emplace_back("conference");
        } else
          ++it;
  if (const auto relay = conference_relays_.find(dialog);
      relay != conference_relays_.end() && relay->second->client_dialog == dialog) {
    const auto held = relay->second;
    conference_relays_.erase(held->client_dialog);
    conference_relays_.erase(held->upstream_dialog);
    ended.emplace_back("conference_relay");
  }
  if (const auto relay = gdd_relays_.find(dialog); relay != gdd_relays_.end() && relay->second->client_dialog == dialog) {
    end_gdd_relay(relay->second);
    ended.emplace_back("presence_relay");
  }
  Json kinds = Json::array();
  for (const auto &kind : ended) kinds.push_back(kind);
  event("subscription_ended_by_notify_failure", {{"dialog", dialog}, {"status", status}, {"subscriptions", kinds}});
}

//------------------------------------------------------------------------------
// The SIP dialog state callback: a confirmed leg becomes active and is told the floor (or transmission) state of
// its call; a disconnected leg leaves its call, which is released per TS 24.379 clause 6.3.8.1 (or clauses
// 11.1.6.4.3 and 11.1.6.4.4 for an ambient listening call).
void McServer::state(std::string_view dialog, SipCallState state, int code) {
  const bool ended_here = state == SipCallState::disconnected && ended_here_.erase(std::string(dialog)) > 0;
  if (const auto relay = relays_.find(std::string(dialog)); relay != relays_.end()) {
    // A rejected INVITE disconnects before its final response is dispatched:
    // end the relay one round later, so that the response is relayed first.
    if (state == SipCallState::disconnected)
      schedule([this, relay = relay->second] { schedule([this, relay] { end_relay(relay); }); });
    return;
  }
  if (const auto pre = pre_sessions_.find(std::string(dialog)); pre != pre_sessions_.end()) {
    const auto session = pre->second; // pre_session_state may erase it
    pre_session_state(session, state);
    return;
  }
  auto it = legs_.find(std::string(dialog));
  if (it == legs_.end()) return;
  auto leg = it->second;
  auto session = leg->session;
  if (state == SipCallState::early && code / 100 == 2)
    leg->answer_sent = true; // the 2xx sent, its ACK pending
  else if (state == SipCallState::confirmed)
    leg_confirmed(leg, session);
  else if (state == SipCallState::disconnected)
    leg_disconnected(leg, session, code, ended_here);
}

//------------------------------------------------------------------------------
// The SIP dialog state callback, a confirmed leg: it becomes active (a first-to-answer invitee answering after
// another won is released; an answer stops TNP1, TS 24.379 clause 6.3.2.5), the call counts as established, and the
// leg is told the floor (or transmission) state of its call.
void McServer::leg_confirmed(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session) {
  if (leg->function_link) return link_confirmed(leg, session);
  if (session->first_to_answer && !leg->origin) {
    if (!session->private_request.target.empty() && session->private_request.target != leg->user) {
      leg->active = true; // answered after another invitee won: release it
      release_not_selected(*leg);
      return;
    }
    if (session->private_request.target.empty()) {
      leg->active = true;
      select_first_answer(session, leg);
    }
  }
  leg->active = true;
  leg->answer_sent = false;
  if (!leg->origin) session->no_answer_deadline = 0; // TS 24.379 clause 6.3.2.5: answered before TNP1 expired
  schedule([this, id = leg->dialog] { send_priority_correction(id); });
  // TS 24.379 clause 6.3.3.3: the ACK to a SIP 200 (OK) with warning 111 brings the <non-acknowledged-user> list.
  if (leg->origin && session->proceeded_without) schedule([this, id = leg->dialog] { send_non_acknowledged(id); });
  event("participant_active", {{"user_id", leg->user}, {"session_uri", session->uri}});
  policy_open(*leg);
  if (session->chat) {
    // A chat session counts as established once two members have joined.
    std::size_t active = 0;
    for (const auto &other : session_legs(*session)) active += other->active;
    if (active >= 2) session->established = true;
  } else if (leg->origin)
    session->established = true;
  schedule([this, session] {
    complete_setup(session);
    notify_conference(session);
  });
  schedule([this, leg, session] { initial_floor_state(leg, session); });
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4 (TS 24.581 clause 6.3.4): a newly active leg is told the floor (or transmission) state of
// its call: Floor Taken or Floor Idle, the originator's implicit Transmission Request (TS 24.281 clause 6.4), or
// the ambient listening floor. Runs as a scheduled task after the leg was confirmed.
void McServer::initial_floor_state(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session) {
  if (!current_session(session) || !leg->active) return;
  if (!session->ambient.empty()) {
    ambient_floor(session, *leg);
    return;
  }
  // TS 24.380 clause 6.5.5.2.2: at the non-controlling function of the group, the client's floor participant
  // interface (non_controlling.cpp).
  if (session->non_controlling) {
    if (!leg->function_link) non_controlling_joined(leg, session);
    return;
  }
  // TS 24.380 clause 6.3.4.8: in 'G: Initialising' a participant is told the floor state once it is left; the
  // initiator's implicit floor request waits for it (clause 6.3.4.8.4).
  if (session->floor_initialising) {
    floor_initialising_check(session);
    return;
  }
  // TS 24.380 clause 6.3.5.2.2 item 1b: granted by the 200 (OK) (clause 14.3.4), the participant is in 'U: permitted'
  // already; told the floor state below only if it has lost the floor since.
  if (std::exchange(leg->granted_by_answer, false) && session->arbitrator->owner() == leg->user) return;
  if (initial_service_state(leg, session)) return;
  if (session->no_media_control) return; // nothing to arbitrate (TS 24.281 clause 10.2.3)
  const auto owner = session->arbitrator->owner();
  if (owner) {
    send_notice(*leg, FloorNotice{FloorNoticeKind::Taken, leg->user, *owner, 0});
  } else {
    send_notice(*leg, FloorNotice{FloorNoticeKind::Idle, leg->user, "", 0});
    session->arbitrator->start_idle(monotonic_ms());
  }
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.3.4.2.2 and 6.3.4.8.4: a temporary group session leaves 'G: Initialising' once the initiator's
// basic floor control state machine is initialised (step 2: its leg active) and every constituent group invited has
// sent a final SIP response: no invitation sent for it in that state is still unanswered (a leg answered is active, a
// leg refused or timed out by the SIP timers is gone). The initiator's implicit floor request
// (initiator_floor_request) and the floor requests cached from the constituent groups are then arbitrated, and every
// participant is told the outcome.
void McServer::floor_initialising_check(const std::shared_ptr<Session> &session) {
  if (!current_session(session) || !session->floor_initialising) return;
  std::shared_ptr<Leg> origin;
  std::set<std::string> pending;
  for (const auto &leg : session_legs(*session)) {
    if (leg->origin) origin = leg;
    // A non-controlling function whose 200 (OK) said "floor-taken" has its floor request still to send (TS 24.379
    // clause 10.1.1.4.1.2, 2xx step 3).
    if (!leg->origin && (!leg->active || leg->awaiting_floor_info) && !leg->constituent.empty())
      pending.insert(leg->constituent);
  }
  if (!origin || !origin->active || !pending.empty()) return;
  session->floor_initialising = false;
  const auto initiator = initiator_floor_request(*origin, session);
  notices(*session, session->arbitrator->initialised(initiator, monotonic_ms()));
  const auto owner = session->arbitrator->owner();
  event("floor_initialised",
        {{"session_uri", session->uri}, {"implicit_request", initiator.has_value()}, {"owner", owner.value_or("")}});
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.8.1: a disconnected leg becomes inactive and leaves its call in a scheduled task.
void McServer::leg_disconnected(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session, int code,
                                bool ended_here) {
  // TS 24.379 clause 6.3.3.3: the final SIP 4xx, 5xx or 6xx response of an invited member that had not accepted
  // (a required member's is forwarded to the originator with the policy to abandon, complete_setup).
  if (!leg->active && !leg->origin && !ended_here && (session->invited.contains(leg->user) || leg->link_required))
    session->refused[leg->user] = code >= 400 && code < 700 ? code : 480;
  leg->active = false;
  leg->answer_sent = false;
  for (const auto &client : policy_clients_) client->close(leg->dialog);
  schedule([this, leg, session] { release_departed_leg(leg, session); });
  // TS 24.379 clause 17.4.3.2 step 2A (TS 24.281 clause 22.4.3.2 step 2A): the member's own BYE (the dialog ended
  // with 200 (OK), not by this server) leaves the ad hoc group call, after the 200 (OK) of step 2.
  if (session->adhoc && code == 200 && !ended_here)
    schedule([this, group = session->group, id = leg->user] { adhoc_alert_left(group, id); });
  // TS 24.281 clause 22.4.3.2 step 2 (TS 24.379 clause 17.4.3.2 step 2): the member leaves due to migration (its BYE's
  // Reason "User migration", clause 6.2.4.1 4), or the operator's "adhoc-migrating" named it): the remaining
  // participants are told (adhoc_redirection_notify); without the operator's partner ID, <partner-mcvideo-id> is the
  // user's own MC service ID (this server learns no other).
  if (session->adhoc && code == 200 && !ended_here) {
    const auto migrating = adhoc_migrating_.find(leg->user);
    if (migrating != adhoc_migrating_.end() || leg->leaving_migration) {
      const auto partner = migrating != adhoc_migrating_.end() ? migrating->second : leg->user;
      if (migrating != adhoc_migrating_.end()) adhoc_migrating_.erase(migrating);
      adhoc_redirection_notify(*session, leg->user, partner);
    }
  }
  event("participant_left", {{"user_id", leg->user}, {"status", code}, {"session_uri", session->uri}});
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.8.1 (or clauses 11.1.6.4.3 and 11.1.6.4.4 for an ambient listening call): remove the
// departed leg, release its floor, and release the call when the initiator left or one participant is left.
void McServer::release_departed_leg(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session) {
  if (!legs_.contains(leg->dialog)) return;
  if (const auto released = released_sessions_.find(session->uri);
      released != released_sessions_.end() && released->second == session) {
    // A call being released that a new call of its group replaced (replace_released_session): its legs only go.
    legs_.erase(leg->dialog);
    session->dialogs.erase(leg->dialog);
    leg->audio.reset();
    leg->floor.reset();
    if (session->dialogs.empty()) {
      released_sessions_.erase(released);
      event("released_call_ended", {{"group_id", session->group}, {"session_uri", session->uri}});
    }
    return;
  }
  if (!current_session(session)) return;
  // TS 24.379 clause 10.1.1.5.2.4: the controlling function of the temporary group session left.
  if (leg->function_link && session->non_controlling) return link_gone(leg, session);
  // Remove the departed leg before dispatching floor notices to survivors.
  legs_.erase(leg->dialog);
  session->dialogs.erase(leg->dialog);
  leg->audio.reset();
  leg->floor.reset();
  // TS 24.380 clause 6.5.3 step 2: at the non-controlling function the client's floor participant interface goes.
  if (session->non_controlling)
    session->non_controlling->remove(leg->user);
  else
    notices(*session, session->arbitrator->release(leg->user, monotonic_ms()));
  // TS 24.380 clause 6.3.4.8.4: a refused or failed invitation is its constituent group's final SIP response.
  if (session->floor_initialising) schedule([this, session] { floor_initialising_check(session); });
  if (!session->ambient.empty()) {
    // TS 24.379 clause 11.1.6.4.3: the listening user's BYE follows the listened-to user's
    // release; TS 24.379 clause 11.1.6.4.4: a participant's BYE releases the other one.
    if (session->ambient_released && leg->user == session->listened_to) {
      release_ambient_listening(*session);
      for (auto &next : std::exchange(session->after_release, {})) schedule(std::move(next));
    } else
      for (const auto &other : session_legs(*session))
        if (!other->awaiting_answer) bye(other->dialog);
    if (session->dialogs.empty()) {
      sessions_.erase(session->group);
      event("ambient_call_released", {{"session_uri", session->uri}, {"reason", session->ambient_release_reason}});
    } else
      complete_setup(session);
    return;
  }
  if (!session->chat && leg->origin &&
      (!session->established || session->broadcast || session->policy.value("end_when_initiator_leaves", true))) {
    for (const auto &other : session_legs(*session)) bye(other->dialog);
  }
  // TS 24.379 clause 6.3.3.2.4 3A): an authorised user's BYE with the Reason "User requested release" releases an ad hoc
  // group call for each participant (clause 6.3.3.1.5), whatever the release policy of step 3 says.
  else if (session->adhoc && leg->release_requested &&
           adhoc_release_authorised(cfg_.at(svc_.name).value("adhoc_call", Json::object()), leg->user,
                                    leg->origin || leg->user == session->initiator)) {
    event("adhoc_call_released_by_user", {{"user_id", leg->user}, {"session_uri", session->uri}});
    for (const auto &other : session_legs(*session)) bye(other->dialog);
  }
  notify_conference(session, session->dialogs.empty());
  if (session->dialogs.empty()) {
    sessions_.erase(session->group);
  } else if (session->established && session->dialogs.size() == 1 &&
             (!session->adhoc || svc_.service == Service::mcvideo)) {
    // TS 24.379 clause 6.3.8.1 item 2 (one participant left) does not list MCPTT ad hoc group calls; TS 24.281
    // clause 6.3.8.1 item 2 applies to every MCVideo group call.
    bye(*session->dialogs.begin());
  } else
    complete_setup(session);
}

//------------------------------------------------------------------------------
// The periodic tick: the location, document subscription, temporary group, SEAL ticks; floor key,
// emergency (in-progress emergency state timer), ad hoc alert and preemption supervision; the release of calls per
// TS 24.379 clauses 6.3.8.1 and 6.3.8.2 (T4, TNG3, private call timer, minimum affiliated members) and TS 23.379
// clause 10.6.2.5.2 step 3 (broadcast); policy revalidation; expiry of subscriptions and registrations; and the
// status file.
void McServer::tick() {
  auto now = monotonic_ms();
  service_config_client_.tick(now);
  if (!policy_clients_.empty()) policy_tick(now);
  location_.tick(now);
  docsub_tick(now);
  temporary_tick(now);
  seal_tick();
  mbms_tick(now);
  group_dynamic_data_tick(now);
  settings_subscription_tick(now);
  for (auto &[dialog, leg] : legs_)
    if (leg->active && !floor_key_ready(*leg)) stop_unkeyed_leg(*leg, "floor key expired or unavailable");
  for (const auto &[dialog, sub] : key_subscriptions_)
    if (!sub.pending && now >= sub.next_poll) schedule([this, dialog] { notify_key(dialog); });
  expire_emergency_states(now);
  for (const auto &[dialog, leg] : legs_) send_priority_notification(leg);
  supervise_adhoc_alerts(now);
  resume_preempted_fanouts(now);
  for (const auto &[group, session] : sessions_)
    if (session->private_call && session->no_answer_deadline && now >= session->no_answer_deadline)
      schedule([this, session] {
        if (current_session(session) && session->no_answer_deadline) expire_no_answer(session);
      });
  for (const auto &[group, session] : sessions_) supervise_session(group, session, now);
  retry_floor_messages(now);
  expire_users(now);
  csk_renewal_tick(now);
  if (now - last_save_ > 200) save_status(now);
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.3.1.16 steps 1 and 2: on expiry of TNG2 (in-progress emergency group call timer) the group
// leaves the in-progress emergency state, and its members are told.
void McServer::expire_emergency_states(std::uint64_t now) {
  for (auto &[group, priority] : priorities_) {
    if (priority.emergency && priority.emergency_deadline && now >= priority.emergency_deadline) {
      McpttInfo change;
      change.emergency = false;
      const auto profile = priority.profile;
      apply_priority(group, "", change, profile);
      schedule([this, group, change] { priority_fanout(group, "", change); });
      event("emergency_timer_expired", {{"group_id", group}});
    }
  }
}

//------------------------------------------------------------------------------
// TS 24.379 clause 12.1A: an ad hoc group emergency alert ends when its initiator is no longer authorised;
// otherwise its recipients are revised every 2 s.
void McServer::supervise_adhoc_alerts(std::uint64_t now) {
  for (auto it = adhoc_alerts_.begin(); it != adhoc_alerts_.end();) {
    const auto *initiator = by_id(it->second.initiator);
    if (!initiator || initiator->expires <= std::time(nullptr)) {
      for (const auto &id : it->second.recipients) send_adhoc_alert(it->second, it->first, id, false);
      it = adhoc_alerts_.erase(it);
      continue;
    }
    if (now - it->second.last_check >= 2000) {
      it->second.last_check = now;
      update_adhoc_alert(it->first);
    }
    ++it;
  }
}

//------------------------------------------------------------------------------
// A group call waiting for members preempted from their other calls fans out once their dialogs closed, or after
// 5 s.
void McServer::resume_preempted_fanouts(std::uint64_t now) {
  for (const auto &[group, session] : sessions_) {
    if (session->awaiting_users.empty() || session->awaiting_fanout) continue;
    // Wait until each preempted user's dialog has actually closed (not only been ended).
    std::set<std::string> busy;
    for (const auto &[dialog, leg] : legs_)
      if (leg->session != session) busy.insert(leg->user);
    bool waiting = false;
    for (const auto &id : session->awaiting_users) waiting = waiting || busy.contains(id);
    // Proceed after 5 s even if a preempted participant has not confirmed release.
    if (!waiting || now - session->awaiting_since > 5000) {
      session->awaiting_fanout = true;
      schedule([this, session] {
        session->awaiting_users.clear(); // setup supervision resumes with the fan-out
        fanout(session, session->initiator);
      });
    }
  }
}

//------------------------------------------------------------------------------
// The supervision of one call in the tick: its setup, the release of an ambient listening call at the private call
// timer (TS 24.379 clause 11.1.6.4.1 step 9), the timers of TS 24.379 clauses 6.3.8.1 and 6.3.8.2, the floor
// timers, the end of a broadcast (TS 23.379 clause 10.6.2.5.2 step 3) and the policy revalidation every 2 s.
void McServer::supervise_session(const std::string &group, const std::shared_ptr<Session> &session, std::uint64_t now) {
  complete_setup(session);
  if (!session->ambient.empty()) {
    // TS 24.379 clause 11.1.6.4.1 step 9: the private call timer runs from the invitation. The
    // listened-to user transmits throughout, so there is no inactivity release.
    const auto duration = session->policy.value("maximum_duration_ms", 3600000u);
    if (duration && now >= session->created && now - session->created >= duration)
      release_ambient(session, "private-call-expiry");
  } else if (session->established || session->chat) {
    supervise_call_timers(group, session, now);
  }
  notices(*session, session->arbitrator->tick(now));
  unpermitted_media_tick(*session, now);
  service_session_tick(session, now);

  // TS 23.379 clause 10.6.2.5.2 step 3: the broadcast ends when the initiator's
  // transmission completes (release, revoke or media timeout).
  // After an override, the call ends when the overriding transmission does.
  const auto broadcast_owner = session->arbitrator->owner();
  if (session->broadcast && session->broadcast_transmitted && !session->broadcast_released &&
      (!broadcast_owner ||
       (*broadcast_owner != session->initiator && !session->broadcast_overriders.contains(*broadcast_owner)))) {
    session->broadcast_released = true;
    event("broadcast_transmission_complete", {{"group_id", group}, {"session_uri", session->uri}});
    for (const auto &leg : session_legs(*session)) bye(leg->dialog);
  }
  if (session->private_call && now - session->last_policy_check >= 2000) {
    session->last_policy_check = now;
    revalidate_private(session);
  } else if (session->adhoc && now - session->last_policy_check >= 2000) {
    session->last_policy_check = now;
    revalidate_adhoc(session);
  } else if (now - session->last_policy_check >= 2000) {
    session->last_policy_check = now;
    revalidate_group_call(group, session, now);
  }
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.3.8.1 and 6.3.8.2: in an established (or chat) call, invite the members pending late entry,
// and release the call at T4 (Inactivity), at the private call timer or TNG3 (maximum duration), at TNG2 for an
// emergency ad hoc call (clause 17.4.2.2 step 13), or when too few members are affiliated.
void McServer::supervise_call_timers(const std::string &group, const std::shared_ptr<Session> &session,
                                     std::uint64_t now) {
  // A lone chat joiner is also supervised by the inactivity timer (T4).
  invite_late_entries(session);
  const auto inactivity = session->policy.value("inactivity_timeout_ms", 60000u);
  const auto duration = session->policy.value("maximum_duration_ms", 3600000u);
  // Priority expiry may reset normal_since later than this tick's snapshot.
  // For a private call, maximum_duration_ms is the TS 24.379 private call timer.
  // TS 24.379 clause 17.4.2.2 step 13: a priority ad hoc call runs without TNG3; TNG2 ends an
  // emergency ad hoc call.
  const auto &priority = call_priority(*session);
  const bool timed = !priority.emergency && !(session->adhoc && priority.imminent);
  const bool tng2 =
      session->adhoc && priority.emergency && priority.emergency_deadline && now >= priority.emergency_deadline;
  // TS 24.379 clause 6.3.3.5: TNG3 is stopped while the group's call is part of a temporary group session through
  // this server's non-controlling function (merged, clause 10.1.1.5.2.3, or started for it, clause 10.1.1.5.2.2,
  // where this server is no controlling function of the call), and starts again when it is split (link_gone).
  const bool tng3 = duration && timed && session->nc_temporary.empty();
  // TS 24.379 clause 11.1.4.1 NOTE: a private call without floor control is ended only by a
  // client; it has neither T4 (Inactivity) nor the private call timer.
  const bool supervised = !session->no_media_control;
  if ((supervised && inactivity && now >= session->last_media && now - session->last_media >= inactivity) ||
      (supervised && tng3 && now >= session->normal_since && now - session->normal_since >= duration) || tng2 ||
      (!session->private_call && !session->adhoc &&
       !sufficient_affiliation(group, session->members, session->policy, false)))
    for (const auto &leg : session_legs(*session)) bye(leg->dialog);
}

//------------------------------------------------------------------------------
// Late entry (TS 24.379 clause 9.2.2.2.3, new affiliations of a user): the members pending late entry are invited,
// unless they joined (they leave the list once their leg is active).
void McServer::invite_late_entries(const std::shared_ptr<Session> &session) {
  for (auto it = session->late_entry_pending.begin(); it != session->late_entry_pending.end();) {
    auto id = *it;
    if (has_leg(*session, id)) {
      bool active = false;
      for (const auto &leg : session_legs(*session))
        if (leg->user == id && leg->active) active = true;
      if (active)
        it = session->late_entry_pending.erase(it);
      else
        ++it;
      continue;
    }
    it = session->late_entry_pending.erase(it);
    try {
      invite_member(session, id);
    } catch (const std::exception &error) {
      event("late_entry_failed", {{"reason", error.what()}, {"session_uri", session->uri}});
    }
  }
}

//------------------------------------------------------------------------------
// The policy revalidation of a group call every 2 s: expired conference subscriptions are notified, the group
// document's protection policy must not change, the members follow the group document, and a participant no longer
// a member (or every participant, when the document is unavailable) is disconnected.
void McServer::revalidate_group_call(const std::string &group, const std::shared_ptr<Session> &session,
                                     std::uint64_t now) {
  bool expired_conference = false;
  for (const auto &[id, sub] : session->subscriptions)
    if (sub.expires <= std::time(nullptr)) expired_conference = true;
  if (expired_conference) notify_conference(session);
  std::vector<std::string> revoked;
  try {
    auto policy = group_profile(group);
    if (policy.value("protect_floor", false) != session->policy.value("protect_floor", false))
      throw std::runtime_error("established floor protection policy changed");
    for (const auto &leg : session_legs(*session))
      if (leg->local.protected_media != policy.value("protect_media", false))
        throw std::runtime_error("established media protection policy changed");
    session->policy = policy.value("call_policy", cfg_.at(svc_.name).value("call_policy", Json::object()));
    session->policy["protect_floor"] = policy.value("protect_floor", false);
    if (session->hierarchy.empty()) {
      const auto members = policy.at("members").get<std::vector<std::string>>();
      for (const auto &id : session->members)
        if (std::find(members.begin(), members.end(), id) == members.end())
          notices(*session, session->arbitrator->remove(id, now));
      for (const auto &id : members) notices(*session, session->arbitrator->add(id));
      session->members = members;
      // The leg between the functions of a temporary group session stands for a constituent group or the temporary
      // group, not a member (non_controlling.cpp).
      for (const auto &leg : session_legs(*session))
        if (!leg->function_link && !member(policy, leg->user)) revoked.push_back(leg->user);
    } else if (!member(policy, session->initiator)) {
      // A hierarchy call keeps its resolved receivers; losing the initiator ends it.
      for (const auto &leg : session_legs(*session)) revoked.push_back(leg->user);
    }
  } catch (const std::exception &error) {
    event("group_policy_unavailable", {{"reason", error.what()}, {"session_uri", session->uri}});
    for (const auto &leg : session_legs(*session)) revoked.push_back(leg->user);
  }
  for (const auto &id : revoked) {
    if (auto *user = by_id(id)) user->groups.erase(group);
    disconnect_user(id, session);
  }
}

//------------------------------------------------------------------------------
// TS 24.380 clause 8.2.13 (Floor Ack message): the floor control messages awaiting a Floor Ack are retransmitted;
// the ones that failed are reported.
void McServer::retry_floor_messages(std::uint64_t now) {
  for (auto &[dialog, leg] : legs_) {
    if (!leg->active || !leg->remote || !leg->floor_retries) continue;
    for (const auto &packet : leg->floor_retries->tick(now)) transmit_floor(*leg, packet);
    for (const auto type : leg->floor_retries->take_failed())
      event("floor_ack_timeout",
            {{"user_id", leg->user}, {"session_uri", leg->session->uri}, {"type", static_cast<unsigned>(type)}});
  }
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 9.2.2.2.4 and 7.3.3: an expired affiliation status subscription ends its notifications only (the
// affiliations stay, clause 9.2.2.2.11); the end of a service authorisation (clause 7.3.3 step 8) ends a served
// user's service settings and removes its binding (remove_binding), and removes a peer's user (its functional
// aliases, calls and relays); the users served here are registered again with their controllers at the registration
// refresh interval.
void McServer::expire_users(std::uint64_t now) {
  for (const auto &dialog : affiliation_subscriptions_.expired(std::time(nullptr)))
    affiliation_subscriptions_.erase(dialog);
  std::vector<std::string> ended;
  for (const auto &[sip, user] : users_)
    if (user.peer.empty() && user.expires <= std::time(nullptr)) ended.push_back(sip);
  for (const auto &sip : ended) remove_binding(users_.find(sip), "service authorisation ended");
  std::vector<std::string> expired;
  for (auto &[sip, user] : users_)
    if (user.expires && user.expires <= std::time(nullptr)) {
      user.expires = 0;
      user.groups.clear();
      expired.push_back(user.id);
    }
  for (auto &id : expired) {
    deactivate_functional_aliases(id);
    disconnect_user(id);
    end_user_relays(id);
    if (const auto *user = by_id(id)) register_with_controllers(*user, true);
  }
  peer_registration_.refresh(now);
}

//------------------------------------------------------------------------------
// The status file (at most every 200 ms): authorised and affiliated users, functional aliases, location, document
// subscriptions, XML protection counters, SEAL, relays, ad hoc alerts, regroups, group priorities and
// calls.
void McServer::save_status(std::uint64_t now) {
  status_["ready"] = true;
  status_["authorized_users"] = 0;
  status_["affiliated_users"] = 0;

  // The groups each authorised user is affiliated with here, local or served
  // by a peer, so that a test can wait for an affiliation to reach this server.
  status_["affiliations"] = Json::object();
  for (auto &[sip, user] : users_)
    if (user.expires > std::time(nullptr)) {
      status_["authorized_users"] = status_.value("authorized_users", 0u) + 1;
      if (!user.groups.empty()) {
        status_["affiliated_users"] = status_.value("affiliated_users", 0u) + 1;
        status_["affiliations"][user.id] = user.groups;
      }
    }
  status_["functional_aliases"] = functional_aliases_.activations();
  status_["location"] = location_.status();
  status_["group_document_subscriptions"] = docsub_status();
  status_["configuration_subscriptions"] = {{"counters", configsub_counters_.json()},
                                            {"active", config_subscriptions_.size()}};
  status_["service_configuration"] = service_config_client_.status();
  status_["xml_protection"] = {
      {"enabled", xml_protection()}, {"encrypted", xml_encrypted_},         {"decrypted", xml_decrypted_},
      {"refused", xml_refused_},     {"integrity", integrity_protection()}, {"signed", xml_signed_},
      {"verified", xml_verified_}};
  status_["server_role"] = role_;
  status_["seal"] = seal_status_;
  status_["relayed_calls"] = relays_.size() / 2;

  // The media port pairs in use and available.
  status_["media_ports"] = {{"total", media_slots}, {"used", legs_.size() + relays_.size()}};
  status_["adhoc_alerts"] = Json::object();
  for (const auto &[group, alert] : adhoc_alerts_)
    status_["adhoc_alerts"][group] = {{"initiator", alert.initiator}, {"recipients", alert.recipients}};
  status_["regroups"] = Json::object();
  for (const auto &[id, state] : regroups_)
    status_["regroups"][id] = {{"preconfigured", state.preconfigured},
                               {"groups", state.groups},
                               {"users", state.users},
                               {"affiliated", state.affiliated},
                               {"controller", state.controller},
                               {"controlling", state.controlling},
                               {"creator", state.creator},
                               {"temporary", state.temporary}};
  status_["regrouped_groups"] = regrouped_;
  for (const auto &client : policy_clients_) status_[client->interface_name()] = client->status();
  status_["group_priority"] = Json::object();
  for (const auto &[group, priority] : priorities_)
    status_["group_priority"][group] = {{"priority", priority_name(priority)},
                                        {"alerts", priority.alerts},
                                        {"emergency_users", priority.emergency_users}};
  save_sessions_status();
  write_status(cfg_, status_);
  last_save_ = now;
}

//------------------------------------------------------------------------------
// The calls in the status file, and the oldest call's participants, group, session URI and floor owner.
void McServer::save_sessions_status() {
  status_["sessions"] = Json::array();
  const Session *first = nullptr;
  Json first_status;
  for (const auto &[group, session] : sessions_) {
    Json entry = session_status(group, session);
    status_["sessions"].push_back(entry);
    if (!first || session->created < first->created) {
      first = session.get();
      first_status = entry;
    }
  }
  status_["participants"] = first ? first_status["participants"] : Json::array();
  status_["group_id"] = first && !first->private_call ? first->group : "";
  status_["session_uri"] = first ? first->uri : "";
  status_["floor_owner"] = first ? first->arbitrator->owner().value_or("") : "";
}

//------------------------------------------------------------------------------
// One call in the status file: its type, initiator, floor owner, active participants, priority (TS 24.379 clause
// 6.3.3.1) and, for a private or ambient listening call, its parties.
Json McServer::session_status(const std::string &group, const std::shared_ptr<Session> &session) {
  const auto &priority = call_priority(*session);
  Json entry = {{"group_id", session->private_call ? "" : group},
                {"session_uri", session->uri},
                {"call_type", !session->ambient.empty() ? "ambient"
                              : session->private_call   ? "private"
                              : session->broadcast      ? "broadcast"
                              : session->chat           ? "chat"
                              : session->adhoc          ? "adhoc"
                                                        : "prearranged"},
                {"initiator", session->initiator},
                {"floor_owner", session->arbitrator->owner().value_or("")},
                {"floor_initialising", session->floor_initialising},
                {"participants", Json::array()},
                {"established", session->established},
                {"priority", priority_name(priority)},
                {"alerts", priority.alerts}};
  // TS 24.379 clauses 10.1.1.4.1.2 and 10.1.1.5: a call in a temporary group session through a non-controlling
  // function: at that function, the temporary group, whether the call was joined to it, and the client permitted to
  // send media; at the controlling function, the constituent groups reached through one, and who talks behind each.
  if (session->non_controlling) {
    entry["non_controlling"] = {{"temporary_group_id", session->nc_temporary},
                                {"merged", session->nc_merged},
                                {"originated", session->nc_originated},
                                {"talker", session->non_controlling->talker().value_or("")},
                                {"passive_queue", session->non_controlling->passive_queue()}};
    entry["floor_owner"] = session->non_controlling->talker().value_or("");
  }
  for (const auto &leg : session_legs(*session))
    if (leg->function_link && !session->non_controlling) {
      Json waiting = Json::array();
      for (const auto &request : leg->link_waiting) waiting.push_back(request.user);
      entry["non_controlling_groups"][leg->user] = {
          {"active", leg->active}, {"talker", leg->link_talker}, {"waiting", waiting}};
    }
  if (!session->hierarchy.empty()) {
    entry["hierarchy"] = session->hierarchy;
    entry["subordinate_groups"] = session->subordinate_groups;
  }
  // An end-to-end protected ad hoc group call: the preconfigured group whose GMK keys it (TS 24.379 clause 17.4.2.2).
  if (session->adhoc) {
    entry["protected"] = !session->security_group.empty();
    entry["security_group"] = session->security_group;
  }
  if (session->private_call) {
    entry["calling_user"] = session->initiator;
    entry["called_user"] = session->private_request.target;
    entry["emergency_users"] = session->priority.emergency_users;
    entry["protected"] = session->protected_private;
    if (session->first_to_answer) {
      entry["first_to_answer"] = true;
      entry["invitees"] = session->invitees;
    }
    if (!session->ambient.empty()) {
      entry["ambient_listening_type"] = session->ambient;
      entry["listening"] = session->listening;
      entry["listened_to"] = session->listened_to;
      entry["release_reason"] = session->ambient_release_reason;
    }
  }
  for (const auto &leg : session_legs(*session))
    if (leg->active) entry["participants"].push_back(leg->user);
  return entry;
}

//------------------------------------------------------------------------------
// Construct the server from its program's service profile and its configuration: the HTTP, control, Diameter
// (TS 29.283, MCPTT-2) and SIP interfaces, the role, and the peer MCPTT servers with their SPKs (TS 33.180 clauses
// 5.5 and 11.1.3).
McServer::McServer(const ServiceProfile &service, Json cfg, bool disable_tls)
    : svc_(configured_service(service, cfg)), cfg_(std::move(cfg)), http_(cfg_.at("tls").at("ca_file")),
      tokens_(cfg_.at("tls").at("ca_file"), cfg_.value("common", Json::object())), control_(cfg_.at("control_fifo")),
      diameter_core_(start_diameter_core_for(cfg_)),
      diameter_(cfg_.contains("diameter_config") ? std::make_unique<DiameterProfileClient>(diameter_core_) : nullptr),
      sip_(
          [&] {
            auto config = sip_config(cfg_, disable_tls);
            config.service = &svc_;
            config.asserts_service = true;
            // TS 24.379 clauses 6.3.2.1.5.1 and 6.3.3.2.3.1 (TS 24.281 clauses 6.3.2.1.4.1 and 6.3.3.2.3.1): a
            // provisional answer other than 100 asserts the service's identity and supports "norefersub"; TS 24.379
            // clauses 6.3.2.1.5.2 and 6.3.3.2.3.2 (TS 24.281 clauses 6.3.2.1.4.2 and 6.3.3.2.3.2): the 200 (OK) also
            // supports "tdialog", "explicitsub" and "nosub".
            const auto identity = "<" + cfg_.at(svc_.name).at("service_uri").get<std::string>() + ">";
            config.invite_provisional_headers = {{"P-Asserted-Identity", identity}, {"Supported", "norefersub"}};
            config.invite_success_headers = {{"P-Asserted-Identity", identity},
                                             {"Supported", "tdialog, norefersub, explicitsub, nosub"}};
            // TS 24.379 clauses 10.1.1.3.1.3, 10.1.1.4.7 and 11.1.1.3.1.3 (TS 24.281 clauses 9.2.1.3.1.3, 9.2.1.4.7
            // and 10.2.2.3.1.3): the 200 (OK) to a re-INVITE asserts the identity and supports "norefersub" and
            // "tdialog".
            config.reinvite_success_headers = {{"P-Asserted-Identity", identity}, {"Supported", "norefersub, tdialog"}};
            // TS 24.379 clauses 6.3.2.2.3 steps 5 and 6, 6.3.2.2.5.2 step 6 and 6.3.2.2.6.2 step 7 (TS 24.281 the same
            // clauses): an INVITE toward a client asserts the service's identity and supports "tdialog" and
            // "norefersub". An INVITE relayed for a user to another MCPTT server keeps that user's identity.
            config.invite_request_headers = {{"P-Asserted-Identity", identity}, {"Supported", "tdialog, norefersub"}};
            return config;
          }(),
          {[this](const SipMessage &message) { return incoming(message); },
           [this](std::string_view dialog, SipCallState call_state, int code) { state(dialog, call_state, code); },
           [this](std::string_view dialog, const MediaDescription &media) { media_answered(dialog, media); },
           {},
           [](std::string_view reason) { event("sip_error", {{"reason", reason}}); },
           [this](std::string_view dialog) {
             const auto id = std::string(dialog);
             schedule([this, id] { send_priority_correction(id); });
           },
           [this](std::string_view dialog, int status) {
             schedule([this, id = std::string(dialog), status] { subscription_ended(id, status); });
           }}),
      core_address_(resolve_ipv4(cfg_.at("trusted_core"))) {
  session_service_ = cfg_.at(svc_.name).at("service_uri").get<std::string>();
  const auto &mcptt = cfg_.at(svc_.name);
  role_ = mcptt.value("role", "both");
  if (role_ != "both" && role_ != "participating" && role_ != "controlling")
    throw std::runtime_error("mcptt.role must be both, participating or controlling");
  const auto servers = mcptt.value("servers", Json::object());
  for (const auto &[name, entry] : servers.items())
    peers_[name] = configured_peer(name, entry, disable_tls);
  controller_ = mcptt.value("controller", "");
  if (const auto owner = mcptt.value("functional_alias_controller", std::string{});
      !owner.empty() && !peers_.contains(owner))
    throw std::runtime_error("mcptt.functional_alias_controller is not a configured server");
  if (role_ == "participating" && controller_.empty())
    throw std::runtime_error("a participating server needs mcptt.controller");
  if (!controller_.empty() && !peers_.contains(controller_))
    throw std::runtime_error("mcptt.controller is not a configured server");
  const auto group_controllers = mcptt.value("group_controllers", Json::object());
  for (const auto &[group, name] : group_controllers.items())
    if (!peers_.contains(name.get<std::string>()))
      throw std::runtime_error("group controller " + name.get<std::string>() + " is not a configured server");
  configured_peer_users(mcptt.value("participating_servers", Json::object()));
  status_ = {{"sip_transport", disable_tls ? "tcp" : "tls"},
             {"instance_id", random_id()},
             {"role", "server"},
             {"service", svc_.name},
             {"media_forwarded", 0},
             {"media_dropped", 0}};
  mbms_setup();
}

//------------------------------------------------------------------------------
// The SDP answer of a leg this server offered: the answer must keep the media plane control, the floor SSRC, the
// media protection, the floor priority and the queueing of the offer; otherwise the dialog is ended.
void McServer::media_answered(std::string_view dialog, const MediaDescription &answered) {
  // TS 24.379 clause 8.3.2.2: the negotiated media of a pre-established session after its modification. During a
  // call over the session the SDP is the call's and leaves the session's media as they are
  // (pre_session_takes_answered_media).
  if (const auto pre = pre_sessions_.find(std::string(dialog)); pre != pre_sessions_.end()) {
    if (!pre_session_takes_answered_media(!pre->second->call_leg.empty())) return;
    // RFC 3264 section 8.2: a call over the session without floor control keeps the session's control channel.
    pre->second->remote = session_media_keeping_control(answered, pre->second->remote);
    return;
  }
  auto it = legs_.find(std::string(dialog));
  if (it != legs_.end()) {
    try {
      // TS 24.380 clause 14.4: an "mc_floor_ssrc" this server's offer lacked (offer_media) is discarded.
      const auto media = floor_answer_received(answered, offer_media(*it->second));
      const bool uncontrolled = it->second->session->no_media_control;
      // TS 24.380 clause 14.4: parameters the answer has that the offer lacked are discarded (an
      // "mc_implicit_request" is never read from a leg this server offered).
      if (it->second->function_link)
        validate_link_media(*it->second, media, uncontrolled);
      else
        validate_remote(it->second->user, media, uncontrolled);
      if ((media.control == MediaControl::none) != uncontrolled)
        throw std::runtime_error("media plane control answer differs from offer");
      // The user's SSRC for this server's messages (peer_floor_ssrc_refused); the leg's own, again in a later answer
      // or in the negotiation of the user's offer, is the stream going on.
      if (!uncontrolled && peer_floor_ssrc_refused(*it->second, media.floor_ssrc))
        throw std::runtime_error("directional floor SSRC collision");
      if (media.protected_media != it->second->local.protected_media ||
          (media.protected_media && (media.payload_type != it->second->local.payload_type ||
                                     media.octet_aligned != it->second->local.octet_aligned)))
        throw std::runtime_error("protected media negotiation changed");
      if (!it->second->incoming_offer && media.floor_priority != it->second->local.floor_priority)
        throw std::runtime_error("floor priority answer differs from offer");
      if (media.queueing && !it->second->local.queueing)
        throw std::runtime_error("unoffered floor queueing in SDP answer");
      set_leg_remote(*it->second, media);
    } catch (const std::exception &error) {
      event("sdp_rejected", {{"reason", error.what()}});
      auto id = std::string(dialog);
      schedule([this, id] { bye(id); });
    }
  }
}

//------------------------------------------------------------------------------
// prototype/resiprocate/PLAN.md phase 4: the sockets whose packets end the SIP wait of the run loop: the floor
// control, audio and video sockets of every leg, relay and pre-established session.
std::vector<int> McServer::media_sockets() const {
  std::vector<int> sockets;
  const auto add = [&sockets](const std::unique_ptr<UdpSocket> &socket) {
    if (socket) sockets.push_back(socket->fd());
  };
  for (const auto &[id, leg] : legs_) {
    add(leg->floor);
    add(leg->audio);
    add(leg->video);
  }
  for (const auto &[id, relay] : relays_)
    if (id == relay->client_dialog) {
      add(relay->floor);
      add(relay->audio);
      add(relay->video);
    }
  for (const auto &[id, session] : pre_sessions_) {
    add(session->audio);
    add(session->rtcp);
    add(session->floor);
  }
  return sockets;
}

//------------------------------------------------------------------------------
// The run loop: provision the security keys, install the SIP body protection filters (TS 33.180 clause 9.3),
// then poll SIP (the wait ends early for a packet on a media socket, media_sockets), run the scheduled tasks, the control commands, the floor, audio and video packets of every leg
// and the relays, and tick; on quit, release every dialog.
void McServer::run() {
  if (cfg_.contains("security")) {
    keys_ = std::make_unique<KeyClient>(http_, cfg_.at("security"), cfg_.at(svc_.name).at("service_uri"));
    keys_->set_warning_handler([](std::string_view text) { event("key_warning", {{"reason", text}}); });
    provision_server_keys(*keys_, cfg_);
  }
  policy_start();
  sip_.set_body_filters(
      [this](const SipTransmission &transmission, std::vector<BodyPart> parts) {
        return protect_outgoing(transmission, std::move(parts));
      },
      [this](const SipTransmission &transmission, std::vector<BodyPart> parts) {
        return protect_incoming(transmission, std::move(parts));
      });
  sip_.start();
  event("server_started");
  while (!stopping) {
    const auto sockets = media_sockets();
    sip_.poll(std::chrono::milliseconds(5), sockets);
    pending_.run();
    for (auto &command : control_.read()) {
      if (command == "quit")
        stopping = 1;
      else if (command == "hangup") {
        for (auto &[dialog, leg] : legs_) bye(dialog);
        for (auto &[dialog, relay] : relays_) bye(dialog);
      } else if (command.starts_with("ambient-release ")) {
        // Administrator-triggered release (TS 24.379 clause 11.1.6.4.3) of the calls
        // listening to one user, or of every ambient listening call.
        const auto id = command.substr(16);
        std::vector<std::shared_ptr<Session>> found;
        for (const auto &[key, session] : sessions_)
          if (!session->ambient.empty() && (id == "all" || session->listened_to == id)) found.push_back(session);
        for (const auto &session : found) release_ambient(session, "administrator-action");
      } else if (command.starts_with("seal-")) {
        try {
          seal_command(command);
        } catch (const std::exception &error) {
          event("seal_command_failed", {{"command", command}, {"reason", error.what()}});
        }
      } else if (command.starts_with("priority-reset ")) {
        // Operator test aid (as a test system's script): the group's priority state back to normal, its emergency
        // and imminent peril states and alerts cleared (TS 24.379 clause 6.3.3.1: "MEG 1" / "MIG 1"), for a test that
        // starts a new priority call on a group whose earlier one was never cancelled (TS 37.579-2 test 6.1.2.2).
        const auto group = command.substr(15);
        priorities_[group] = PriorityState{};
        event("priority_reset", {{"group_id", group}});
      } else if (command.starts_with("pre-session-")) {
        // TS 24.379 clauses 8.3.2.2 and 8.4.2.2: the operator modifies or releases pre-established sessions.
        try {
          pre_session_command(command);
        } catch (const std::exception &error) {
          event("pre_session_command_failed", {{"command", command}, {"reason", error.what()}});
        }
      } else if (command.starts_with("adhoc-migrating ")) {
        // TS 24.281 clause 22.4.3.2 step 2 (TS 24.379 clause 17.4.3.2 step 2): how the controlling function learns that
        // a user leaves an ad hoc group call due to migration is not specified; the operator names the user (and the
        // MC service ID the partner system provides, default the same ID): "adhoc-migrating <ID> [<partner ID>]". The
        // user's next BYE leaving an ad hoc group call is taken as such a leave (leg_disconnected).
        std::istringstream words(command.substr(16));
        std::string id, partner;
        words >> id >> partner;
        if (!id.empty()) {
          adhoc_migrating_[id] = partner.empty() ? id : partner;
          event("adhoc_migrating", {{"user_id", id}, {"partner_id", adhoc_migrating_[id]}});
        }
      } else if (command.starts_with("csk-download ")) {
        send_csk_download(command.substr(13));
      } else if (command.starts_with("regroup-remove ")) {
        // TS 24.379 clause 16.2.3.3: the controlling function decides to remove a regroup.
        const auto id = command.substr(15);
        if (!regroup_decide_remove(id)) event("regroup_remove_unknown", {{"regroup", id}});
      } else if (!service_command(command)) {
        event("control_command_unknown", {{"command", command}});
      }
    }
    pre_session_poll();
    for (auto &[id, leg] : legs_) {
      // A leg's speech and media plane control in the order they arrived (the kernel's receive times): a participant
      // sends its last RTP media, then its Floor Release ('U: has permission', TS 24.380 clause 6.2.4.4), on another
      // port. When both wait here (this loop was late), the speech before the Floor Release is still the permitted
      // participant's and is forwarded; media after it, which a participant sends only in error, is dropped and
      // revoked as unpermitted (clauses 6.3.5.3.8, 6.3.5.4.6). Without receive times the speech goes first.
      std::vector<Datagram> speech, control;
      for (int index = 0; index < 32; index++) {
        auto datagram = leg->audio->receive();
        if (!datagram) break;
        speech.push_back(std::move(*datagram));
      }
      for (int index = 0; index < 32; index++) {
        auto datagram = leg->floor->receive();
        if (!datagram) break;
        control.push_back(std::move(*datagram));
      }
      for (auto &[socket, datagram] : in_arrival_order(std::move(speech), std::move(control))) {
        if (socket == 0) {
          if (pre_session_leg_stun(*leg, IceStream::Audio, datagram)) continue;
          try {
            audio_packet(*leg, datagram);
          } catch (const std::exception &error) {
            status_["media_rejected_packets"] = status_.value("media_rejected_packets", 0ULL) + 1;
            event("media_rejected", {{"reason", error.what()}});
          }
        } else {
          if (pre_session_leg_stun(*leg, IceStream::Control, datagram)) continue; // RFC 7983
          try {
            media_control_packet(*leg, datagram);
          } catch (const std::exception &error) {
            status_["floor_rejected_packets"] = status_.value("floor_rejected_packets", 0ULL) + 1;
            event("floor_rejected", {{"reason", error.what()}});
          }
        }
      }
      if (leg->video) service_media_packets(*leg);
    }
    for (auto &[id, relay] : relays_)
      if (id == relay->client_dialog) {
        relay_packets(*relay, RelayStream::floor);
        relay_packets(*relay, RelayStream::audio);
        relay_packets(*relay, RelayStream::video);
      }
    tick();
  }
  for (auto &[dialog, leg] : legs_) bye(dialog);
  for (auto &[dialog, relay] : relays_) bye(dialog);
  for (int index = 0; index < 20; index++) sip_.poll(std::chrono::milliseconds(10));
  policy_stop();
  sip_.stop();
}

} // namespace mcx
