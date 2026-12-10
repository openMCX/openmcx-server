//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// Floor control server of the MCPTT server, the interface towards the floor participant: the floor control
// messages from a client and the floor arbitration outcomes sent to it (members of McpttServer).
//
// Specifications: TS 24.380 V19.2.0 (Rel-19), TS 23.379 V19.11.0 (Rel-19).

#include "mcptt_server.hpp"

#include <algorithm>
#include <utility>

namespace mcx {

namespace {
//------------------------------------------------------------------------------
// Helper: whether the arbitration holds a request of the participant: it has the floor or is queued.
bool arbitration_holds(const MediaPlaneController &arbitrator, const std::string &participant) {
  if (arbitrator.owner() == participant) return true;
  const auto queued = arbitrator.queued_requests();
  return std::any_of(queued.begin(), queued.end(),
                     [&](const auto &request) { return request.participant == participant; });
}

//------------------------------------------------------------------------------
// Helper: the temporary identifier a Track Info field ends with: the client behind the adjacent non-controlling
// function (TS 24.380 clause 6.5.4.2 step 1b).
std::optional<std::uint32_t> last_reference(const TrackInfo &track) {
  if (track.references.empty()) return std::nullopt;
  return track.references.back();
}
} // namespace

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.5 (floor control interface towards the floor participant): a floor control packet from a
// client: Floor Ack (clause 8.2.13), Floor Request (clauses 6.3.5.3.4 and 6.3.5.4.4), Floor Release (clauses
// 6.3.5.4.5 and 6.3.5.5.3), Floor Queue Position Request (clause 6.3.5.4.7), Queued Floor Requests (clauses 6.3.5.4.12
// and 6.3.5.5.11) and Floor Revoke Request (clause 6.3.5.4.15).
void McpttServer::floor_packet(Leg &leg, const Datagram &datagram) {
  // A leg over a pre-established session takes the Acknowledge of its Connect before it is active (TS 24.380 clause
  // 9.3.2.4.7); any other leg only once active.
  const bool over_session = !leg.pre_session.empty();
  if ((!over_session && !eligible(leg)) || !leg.remote) return;
  // RFC 4961 (media.latching): from elsewhere than the peer, a candidate latches the channel once it authenticated
  // (SRTCP under the floor key) or, in the clear, carried the expected SSRC and decoded.
  if (latch_check(leg, LatchStream::control, datagram) == LatchVerdict::refused) return;
  // TS 24.380 clause 4.3.3.1: with multiplexing the SSRC this server allocated for the leg; without (clause 14.2.7:
  // the user's SDP had no "mc_floor_ssrc"), the SSRC the user sends with (the leg's local one when this server's SDP
  // gave it, else the user's own), learned from its first message; one already in use is refused
  // (learned_floor_ssrc_refused) before the packet gets an SRTCP context.
  const auto ssrc = wire_ssrc(datagram.bytes, true);
  if (!floor_receive_ok(ssrc, leg.local.floor_ssrc, leg.remote->floor_ssrc, leg.learned_floor_ssrc,
                        leg.send_floor_ssrc))
    return;
  const bool learning = !leg.remote->floor_ssrc && !leg.learned_floor_ssrc;
  if (learning && learned_floor_ssrc_refused(leg, ssrc)) return;
  auto *user = by_id(leg.user);
  auto *keys = user ? floor_keys(*user) : nullptr;
  if (floor_protected(leg) && !keys) throw std::runtime_error("floor key unavailable");
  auto bytes = floor_protected(leg) ? keys->unprotect_floor(datagram.bytes) : datagram.bytes;
  // RFC 6263 section 4.3: a client's RTCP keepalive (a receiver report without blocks) latches the channel, and is
  // not a floor control message.
  if (leg.latch.enabled && is_rtcp_keepalive(bytes.data(), bytes.size())) {
    status_["floor_keepalives"] = status_.value("floor_keepalives", 0u) + 1;
    latch_source(leg, LatchStream::control, datagram);
    return;
  }
  // TS 24.380 clause 4.1.2.1: the pre-established session call control messages share the media plane control
  // channel (an Acknowledge of a Connect or Disconnect, clauses 9.3.2.4.7 and 9.3.2.5.2).
  if (over_session && is_pre_established_message(bytes)) {
    if (const auto session = pre_sessions_.find(leg.pre_session); session != pre_sessions_.end())
      pre_session_control(session->second, bytes);
    return;
  }
  if (!eligible(leg)) return;
  auto packet = decode_floor(bytes);
  if (packet.ssrc != ssrc) return;
  validate_on_network_floor(packet);
  latch_source(leg, LatchStream::control, datagram);
  // The first message that authenticates and decodes gives the user's SSRC: its Floor Acks carry it (clause 8.2.13).
  if (learning) {
    leg.learned_floor_ssrc = ssrc;
    if (leg.floor_retries) leg.floor_retries->set_peer_ssrc(ssrc);
    event("floor_ssrc_learned", {{"user_id", leg.user}, {"ssrc", ssrc}});
  }
  const auto session = leg.session;
  // TS 24.380 clause 6.5: at the non-controlling function of the group the floor control server interface relays the
  // message (non_controlling.cpp).
  if (session->non_controlling) return non_controlling_floor(leg, packet);
  auto &arbitrator = *session->arbitrator;
  std::string id;
  std::uint8_t priority = 0;
  for (auto &field : packet.fields) {
    if (field.id == static_cast<unsigned>(FloorFieldId::UserId)) id = read_user_id(field);
    if (field.id == static_cast<unsigned>(FloorFieldId::FloorPriority)) priority = read_priority(field);
  }
  if (packet.type == FloorType::Ack) {
    if (leg.floor_retries) leg.floor_retries->receive(packet);
    return;
  }
  if (packet.ack_required) {
    FloorPacket ack{FloorType::Ack,
                    false,
                    floor_send_ssrc(leg.local.floor_ssrc, leg.remote->floor_ssrc, leg.send_floor_ssrc),
                    {source_field(2), message_type_field(packet.type)}};
    transmit_floor(leg, ack);
  }
  std::optional<TrackInfo> track;
  if (leg.function_link) {
    for (auto &field : packet.fields)
      if (field.id == static_cast<unsigned>(FloorFieldId::TrackInfo)) track = read_track_info(field);
  } else if (!id.empty() && id != leg.user)
    throw std::runtime_error("floor identity mismatch");
  // TS 24.380 clause 6.3.4.1: 'G: Initialising' (clause 6.3.4.8) has no procedure for a floor control message from a
  // participant: it is discarded.
  if (arbitrator.state() == FloorState::Initialising) {
    event("floor_message_discarded", {{"user_id", leg.user},
                                      {"session_uri", session->uri},
                                      {"state", "initialising"},
                                      {"type", static_cast<int>(packet.type)}});
    return;
  }
  if (leg.function_link) {
    // TS 24.380 clauses 6.5.4.2 to 6.5.4.5: a message the non-controlling function relays names the user behind it
    // (User ID) and the way back (Track Info), which the answer returns (send_floor_notice); one of another client
    // than the one the arbitration holds a request of waits on the leg (link_waiting).
    if (track && link_message_waits(leg, *session, arbitrator, packet.type, *track, id, priority)) return;
    if (track && (packet.type == FloorType::Request || packet.type == FloorType::Release))
      std::erase_if(leg.link_waiting,
                    [&](const auto &request) { return last_reference(request.track) == last_reference(*track); });
    if (!id.empty()) leg.link_talker = id;
    if (track) leg.link_track = track;
  }
  if (packet.type == FloorType::Request) {
    // TS 24.380 clause 6.5.2.3.3 step 2a i: the request's fields, should it be queued when the call is joined to a
    // temporary group session (move_floor_queue).
    if (!leg.function_link) leg.floor_request = packet;
    floor_request(leg, session, arbitrator, priority);
    if (leg.function_link) link_next_waiting(leg, session, arbitrator);
  } else if (packet.type == FloorType::Release) {
    if (leg.floor_retries) leg.floor_retries->cancel(FloorType::Granted);
    // TS 24.380 clause 6.3.5.7.4: a Floor Release leaves 'U: not permitted but sends media' with Floor Idle or
    // Floor Taken (below); from 'U: permitted' it is the release clause 6.3.5.3.8 looks back to.
    leg.released_floor = arbitrator.owner() == leg.user;
    leg.sends_without_permission = false;
    auto released = arbitrator.release(leg.user, monotonic_ms());
    if (leg.function_link && !leg.link_waiting.empty() && !released.empty() &&
        !arbitration_holds(arbitrator, leg.user)) {
      // The next client waiting behind the same non-controlling function asks at once: its clients get no Floor
      // Idle, which would end that client's 'U: queued' (clause 6.2.4.9.8) before the Floor Granted.
      std::erase_if(released, [&](const FloorNotice &notice) {
        return notice.recipient == leg.user && notice.kind == FloorNoticeKind::Idle;
      });
      notices(*session, released);
      link_next_waiting(leg, session, arbitrator);
    } else if (released.empty()) {
      const auto owner = arbitrator.owner();
      send_notice(leg, {owner ? FloorNoticeKind::Taken : FloorNoticeKind::Idle, leg.user, owner.value_or(""), 0});
    } else
      notices(*session, released);
    if (leg.function_link) link_next_waiting(leg, session, arbitrator);
  } else if (packet.type == FloorType::QueuePositionRequest) {
    send_notice(leg, arbitrator.queue_position(leg.user));
  } else if (packet.type == FloorType::QueuedFloorRequests) {
    queued_floor_requests(leg, session, arbitrator, packet);
  } else if (packet.type == FloorType::RevokeRequest) {
    floor_revoke_request(leg, session, arbitrator, packet);
  } else
    throw std::runtime_error("unsupported floor request");
}

//------------------------------------------------------------------------------
// The constituent group behind a non-controlling function is one floor participant here (LIMITATIONS), and the
// arbitration holds one request of it. A Floor Request, Floor Release or Floor Queue Position Request of another
// client behind that function (another last <Floor Participant Reference>) while the arbitration holds the request of
// one (it has the floor, or is queued) does not reach the arbitration (local policy): a Floor Request waits on the
// leg in arrival order and is answered with Floor Queue Position Info (its place counted after the floor request
// queue) when its Track Info has queueing, else with Floor Deny cause #1; a Floor Release takes its waiting request
// away and is answered with the floor state; a Floor Queue Position Request gets its place. Returns true when the
// message was handled so.
bool McpttServer::link_message_waits(Leg &leg, const Session &session, const MediaPlaneController &arbitrator,
                                     FloorType type, const TrackInfo &track, const std::string &user,
                                     std::uint8_t priority) {
  if (!leg.link_track || !last_reference(track) || last_reference(track) == last_reference(*leg.link_track) ||
      !arbitration_holds(arbitrator, leg.user))
    return false;
  if (type != FloorType::Request && type != FloorType::Release && type != FloorType::QueuePositionRequest) return false;
  auto &waiting = leg.link_waiting;
  auto found = std::find_if(waiting.begin(), waiting.end(), [&](const auto &request) {
    return last_reference(request.track) == last_reference(track);
  });
  const auto position = [&] {
    const auto index = static_cast<std::size_t>(found - waiting.begin());
    return static_cast<std::uint8_t>(std::min<std::size_t>(arbitrator.queued_requests().size() + index + 1, 253));
  };
  const auto owner = arbitrator.owner();
  FloorNotice notice{FloorNoticeKind::QueuePosition, leg.user, leg.user, 0, priority};
  if (type == FloorType::Request) {
    const auto capped = leg.local.floor_priority ? std::min(priority, *leg.local.floor_priority) : std::uint8_t{0};
    if (track.queueing != 1 || !leg.local.queueing || !leg.remote || !leg.remote->queueing) {
      notice = {FloorNoticeKind::Denied, leg.user, leg.user, 1};
    } else {
      if (found == waiting.end())
        found = waiting.insert(waiting.end(), Leg::LinkWaiting{track, user, capped});
      else
        *found = Leg::LinkWaiting{track, user, capped};
      notice.priority = capped;
      notice.queue_position = position();
    }
  } else if (type == FloorType::Release) {
    if (found != waiting.end()) waiting.erase(found);
    notice = {owner ? FloorNoticeKind::Taken : FloorNoticeKind::Idle, leg.user, owner.value_or(""), 0};
  } else if (found == waiting.end()) {
    notice.queue_position = 254; // TS 24.380 clause 8.2.3.5: not queued
  } else {
    notice.priority = found->priority;
    notice.queue_position = position();
  }
  leg.link_notice_track = track;
  send_notice(leg, notice);
  leg.link_notice_track.reset();
  event("constituent_floor_request_waiting", {{"group_id", leg.user},
                                              {"user_id", user},
                                              {"type", static_cast<int>(type)},
                                              {"waiting", waiting.size()},
                                              {"session_uri", session.uri}});
  return true;
}

//------------------------------------------------------------------------------
// The next request waiting behind another client of the same non-controlling function (link_message_waits) goes to
// the arbitration once it holds no request of the constituent group any more.
void McpttServer::link_next_waiting(Leg &leg, const std::shared_ptr<Session> &session,
                                    MediaPlaneController &arbitrator) {
  // A request the arbitration denies at once lets the next one ask.
  while (!leg.link_waiting.empty() && !arbitration_holds(arbitrator, leg.user) && current_session(session)) {
    auto next = leg.link_waiting.front();
    leg.link_waiting.erase(leg.link_waiting.begin());
    leg.link_track = next.track;
    if (!next.user.empty()) leg.link_talker = next.user;
    event("constituent_floor_request_resumed", {{"group_id", leg.user},
                                                {"user_id", next.user},
                                                {"waiting", leg.link_waiting.size()},
                                                {"session_uri", session->uri}});
    floor_request(leg, session, arbitrator, next.priority);
  }
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.3.5.3.4 and 6.3.5.4.4: a Floor Request from a participant: a member no longer in the group is
// disconnected; a request in an ambient listening call (TS 23.379 clause 10.14.1), from a broadcast receiver
// (clause 6.3.5.3.4 steps 1 and 2) or a receive-only user is denied; otherwise it is arbitrated with its effective
// floor priority and preemption level. An implicit floor request (implicit, clause 6.3.5.2.2 item 3b) never
// pre-empts another participant that sends media.
void McpttServer::floor_request(Leg &leg, const std::shared_ptr<Session> &session, MediaPlaneController &arbitrator,
                                std::uint8_t priority, bool implicit) {
  // Private-call authorization is revalidated periodically in tick().
  const bool unprovisioned = session->private_call || session->adhoc;
  const auto policy = unprovisioned ? Json::object() : group_profile(session->group);
  // A broadcast hierarchy reaches users through other groups; its membership
  // was resolved at setup.
  const bool member_now =
      unprovisioned || leg.function_link ||
      (session->hierarchy.empty() ? member(policy, leg.user)
                                                   : std::find(session->members.begin(), session->members.end(),
                                                               leg.user) != session->members.end());
  if (!member_now) {
    if (auto *requester = by_id(leg.user)) requester->groups.erase(session->group);
    disconnect_user(leg.user, session);
    return;
  }

  // TS 23.379 clause 10.14.1: only the listened-to user transmits in an ambient listening call.
  if (!session->ambient.empty() && leg.user != session->listened_to) {
    send_notice(leg, {FloorNoticeKind::Denied, leg.user, "", 5});
    event("floor_denied_ambient_listening", {{"user_id", leg.user}, {"session_uri", session->uri}});
    return;
  }
  // TS 24.380 clause 6.3.4.1: a Floor Request (an implicit one of an upgrade among them) in 'G: Initialising' is
  // discarded.
  if (arbitrator.state() == FloorState::Initialising) {
    event("floor_request_discarded", {{"user_id", leg.user}, {"session_uri", session->uri}, {"implicit", implicit}});
    return;
  }

  // TS 24.380 clause 6.3.5.3.4 steps 1 and 2: only the broadcast initiator reaches arbitration,
  // unless call_policy.broadcast_overriders authorises an override.
  const bool overrider = session->broadcast && leg.user != session->initiator &&
                         policy_allows_listed(session->policy, "broadcast_overriders", leg.user);
  if (session->broadcast && leg.user != session->initiator && !overrider) {
    send_notice(leg, {FloorNoticeKind::Denied, leg.user, "", 5});
    event("floor_denied_receive_only", {{"user_id", leg.user}, {"session_uri", session->uri}});
    return;
  }
  const auto rank = floor_rank(leg, *session, policy, priority, overrider, implicit, arbitrator);
  if (!rank) {
    send_notice(leg, {FloorNoticeKind::Denied, leg.user, "", 5});
    return;
  }
  priority = rank->priority;
  const auto preemptive = rank->preemptive;
  if (overrider) {
    session->broadcast_overriders.insert(leg.user);
    event("broadcast_override_requested", {{"user_id", leg.user}, {"session_uri", session->uri}});
  }
  if (arbitrator.owner() == leg.user) {
    if (arbitrator.state() == FloorState::PendingRevoke)
      send_notice(leg, {FloorNoticeKind::Revoke, leg.user, leg.user, arbitrator.revoke_cause()});
    else
      // TS 24.380 clause 6.3.4.4.8: Floor Granted again, with the T2 still running for the participant.
      send_notice(leg, {FloorNoticeKind::Granted, leg.user, leg.user, 0, leg.granted_priority, 254,
                        arbitrator.talk_time_remaining(monotonic_ms())});
  } else
    notices(*session, arbitrator.request(leg.user, monotonic_ms(), priority, leg.local.queueing && leg.remote->queueing,
                                         preemptive));

  event("floor_request", {{"user_id", leg.user},
                          {"session_uri", session->uri},
                          {"owner", arbitrator.owner().value_or("")},
                          {"implicit", implicit}});
}

//------------------------------------------------------------------------------
// TS 24.380 clause 4.1.1.4 (local policy): the effective floor priority and pre-emption level of a participant's
// floor request of the given Floor Priority: the priority capped by the negotiated "mc_priority", the configured cap
// or the member's <user-priority>; the pre-emption level 3 for an emergency participant, 2 for an imminent peril
// one, 1 for a broadcast overrider or a pre-emptive user at the pre-emptive priority, else 0. TS 24.380 clause
// 6.3.5.2.2 NOTE 5: "The initial implicit floor request will not result in pre-emption when an MCPTT client is joining
// an ongoing MCPTT call". None for a receive-only user, whose request is denied.
std::optional<McpttServer::FloorRank> McpttServer::floor_rank(const Leg &leg, const Session &session,
                                                              const Json &policy, std::uint8_t priority, bool overrider,
                                                              bool implicit, const MediaPlaneController &arbitrator) {
  // A constituent group's floor participant (non_controlling.cpp): the Floor Priority its non-controlling function
  // relays, capped by the negotiated "mc_priority", without pre-emption (local policy, clause 4.1.1.4).
  if (leg.function_link)
    return FloorRank{leg.local.floor_priority ? std::min(priority, *leg.local.floor_priority) : std::uint8_t{0}, 0};
  const auto priority_policy = policy.value("priority_policy", Json::object());
  if (priority_allowed(priority_policy, "receive_only_users", leg.user)) return std::nullopt;
  const auto caps = priority_policy.value("floor_priority_caps", policy.value("floor_priority_caps", Json::object()));

  // TS 24.380 clause 4.1.1.4: the configured cap, or the member's <user-priority> of the group document.
  const unsigned cap = caps.contains(leg.user) ? caps.value(leg.user, 0u)
                                               : policy.value("user_priorities", Json::object()).value(leg.user, 0u);
  if (cap > 99) throw std::runtime_error("invalid floor priority cap");
  priority = leg.local.floor_priority
                 ? static_cast<std::uint8_t>(std::min({unsigned(priority), unsigned(*leg.local.floor_priority), cap}))
                 : 0;
  const auto &current_priority = call_priority(session);
  const bool emergency_request = current_priority.emergency_users.contains(leg.user);
  const bool imminent_request = !current_priority.emergency && current_priority.imminent_users.contains(leg.user);
  const auto current_owner = arbitrator.owner();
  const bool joining_talker = implicit && current_owner && *current_owner != leg.user;
  const std::uint8_t preemptive =
      joining_talker      ? 0
      : emergency_request ? 3
      : imminent_request  ? 2
      : (overrider || (priority_allowed(priority_policy, "floor_preemptive_users", leg.user) &&
                       priority >= priority_policy.value("preemptive_priority", 99u)))
          ? 1
          : 0;
  return FloorRank{priority, preemptive};
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.8.4 step 1a ii: the initiator of a temporary group session negotiated an implicit floor
// request (accepted in the answer to its INVITE, TS 24.380 clause 14.3.5): it takes part in the selection when
// 'G: Initialising' is left, as a Floor Request without a Floor Priority field (as in initial_service_state), with
// its emergency or imminent peril pre-emption. The request is processed once: the flag is cleared.
std::optional<InitiatorFloorRequest> McpttServer::initiator_floor_request(Leg &leg,
                                                                          const std::shared_ptr<Session> &session) {
  if (session->no_media_control || !leg.remote || !std::exchange(leg.implicit_floor, false)) return std::nullopt;
  const auto policy = session->adhoc ? Json::object() : group_profile(session->group);
  const auto rank = floor_rank(leg, *session, policy, 0, false, true, *session->arbitrator);
  if (!rank) return std::nullopt;
  return InitiatorFloorRequest{leg.user, rank->priority, rank->preemptive};
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.5: the floor control interface towards the MCPTT client sends a floor arbitration
// outcome as Floor Granted (clause 8.2.5), Floor Taken (clause 8.2.9), Floor Queue Position Info
// (clause 8.2.12), Floor Deny (clause 8.2.6), Floor Revoke (clause 8.2.10) or Floor Idle (clause 8.2.8),
// with the Floor Indicator (clause 8.2.3.15).
void McpttServer::send_floor_notice(Leg &leg, const FloorNotice &notice) {
  if (!leg.remote) return; // no SDP answer yet: no floor control channel (send_notice checks it too)
  FloorPacket packet;
  packet.ssrc = floor_channel(leg);
  const auto &state = call_priority(*leg.session);
  // Bit F, queueing supported; bit H, a temporary group session (TS 24.380 clause 6.3.4.3.2 step 2a ii and the
  // other "with appropriate indications" of a temporary group session).
  const auto indicator = floor_call_type_bits(leg.session->broadcast, state.emergency, state.imminent) |
                         (leg.local.queueing && leg.remote->queueing ? 0x0400 : 0) |
                         (leg.session->temporary_group ? 0x0100 : 0);
  packet.fields.push_back(floor_indicator_field(static_cast<std::uint16_t>(indicator)));
  switch (notice.kind) {
  case FloorNoticeKind::Granted:
    if (!leg.floor_granted) {
      // TS 24.380 clause 14.3.6 (with TS 24.379 clause 6.2.1 NOTE 2): the grant of an implicit floor request
      // assigns the SSRC the answer returned in "mc_ssrc", unless another leg has taken it since.
      std::uint32_t candidate = std::exchange(leg.implicit_audio_ssrc, 0);
      bool collision;
      do {
        if (!candidate) candidate = random_ssrc();
        collision = false;
        for (const auto &[id, other] : legs_)
          if (other->audio_ssrc == candidate) collision = true;
        if (collision) candidate = 0;
      } while (collision);
      leg.audio_ssrc = candidate;
      leg.floor_granted = true;
    }
    packet.type = FloorType::Granted;
    leg.granted_priority = notice.priority;
    leg.sends_without_permission = leg.released_floor = false;
    if (leg.session->broadcast && leg.user == leg.session->initiator) leg.session->broadcast_transmitted = true;
    // TS 24.380 clause 14.3.4: granted by the 200 (OK)'s "mc_granted" (grant_implicit_in_answer), no Floor Granted.
    if (!leg.active && leg.granted_by_answer) return;
    // TS 24.380 clauses 6.3.4.4.2 step 1a and 6.3.4.4.8 step 1a: the T2 (Stop talking) the arbitrator applies.
    packet.fields.push_back(duration_field_ms(notice.duration_ms));
    packet.fields.push_back(audio_ssrc_field(leg.audio_ssrc));
    packet.fields.push_back(priority_field(notice.priority));
    break;
  case FloorNoticeKind::Taken:
    leg.floor_granted = false;
    leg.released_floor = false; // now 'U: not permitted and Floor Taken' (clause 6.3.5.4.2)
    packet.type = FloorType::Taken;
    packet.fields.push_back(message_sequence_field(++leg.floor_sequence));
    packet.fields.push_back(granted_party_identity_field(floor_party(*leg.session, notice.participant)));
    // TS 24.380 clause 6.3.4.4.2: Permission to Request the floor is '0' in a broadcast group call.
    // Nor may the listening user request it in an ambient listening call (TS 23.379 clause 10.14.1).
    packet.fields.push_back(permission_to_request_field(!leg.session->broadcast && leg.session->ambient.empty()));
    packet.fields.push_back(location_not_provided_field());
    for (auto &[dialog, granted] : legs_)
      if (granted->session == leg.session && granted->user == notice.participant)
        packet.fields.push_back(audio_ssrc_field(granted->audio_ssrc));
    break;
  case FloorNoticeKind::QueuePosition:
    packet.type = FloorType::QueuePositionInfo;
    packet.fields.push_back(queue_info_field(notice.queue_position, notice.priority));
    break;
  case FloorNoticeKind::Denied:
    packet.type = FloorType::Deny;
    packet.fields.push_back(reject_cause_field(notice.reject_cause));
    break;
  case FloorNoticeKind::Revoke:
    packet.type = FloorType::Revoke;
    packet.fields.push_back(reject_cause_field(notice.reject_cause));
    break;
  case FloorNoticeKind::Idle:
    leg.floor_granted = false;
    packet.type = FloorType::Idle;
    packet.fields.push_back(message_sequence_field(++leg.floor_sequence));
    break;
  }
  packet.ack_required = packet.type != FloorType::Revoke && cfg_.at(svc_.name).value("floor_ack", true);
  if (leg.function_link) {
    // TS 24.380 clauses 6.5.4.6 to 6.5.4.11: an answer to a request relayed by a non-controlling function carries the
    // request's Track Info, by which that function finds the client; Floor Idle and Floor Taken without one go to all
    // its clients, without asking it for an acknowledgement.
    if (packet.type == FloorType::Taken || packet.type == FloorType::Idle)
      packet.ack_required = false;
    if (leg.link_notice_track)
      packet.fields.push_back(track_info_field(*leg.link_notice_track));
    else if (leg.link_track && packet.type != FloorType::Taken && packet.type != FloorType::Idle)
      packet.fields.push_back(track_info_field(*leg.link_track));
  }
  if (packet.type == FloorType::Taken || packet.type == FloorType::Idle || packet.type == FloorType::Granted) {
    leg.floor_retries->cancel(FloorType::Taken);
    leg.floor_retries->cancel(FloorType::Idle);
  }
  if (packet.type == FloorType::Idle || packet.type == FloorType::Revoke || packet.type == FloorType::Taken)
    leg.floor_retries->cancel(FloorType::Granted);
  validate_on_network_floor(packet);
  // TS 24.380 clauses 10.2.3.2 and 10.2.3.3: Floor Idle and Floor Taken to a participant listening to the
  // conversation's MBMS subchannel go over it, once (src/server/mbms.cpp), and are not repeated for a Floor Ack.
  if (packet.type == FloorType::Taken || packet.type == FloorType::Idle) {
    const auto kind = packet.type == FloorType::Taken ? "taken " + notice.participant : std::string("idle");
    const auto subchannel = [&packet](std::uint32_t ssrc, std::uint16_t sequence) {
      auto copy = packet;
      copy.ssrc = ssrc;
      copy.ack_required = false;
      for (auto &field : copy.fields)
        if (field.id == static_cast<std::uint8_t>(FloorFieldId::MessageSequence))
          field = message_sequence_field(sequence);
      return encode_floor(copy);
    };
    if (mbms_control(leg, kind, subchannel)) return;
  }
  leg.floor_retries->send(packet, monotonic_ms());
  transmit_floor(leg, packet);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 4.3.3.1 (floor_send_ssrc): the SSRC of the server's floor control messages on the leg: the user's
// "mc_floor_ssrc", or without multiplexing the "SSRC of floor control server", this server's own; the user's Floor
// Ack carries the SSRC the user sends with (clause 8.2.13), which the leg's Floor Ack retransmission is set up with.
std::uint32_t McpttServer::floor_channel(Leg &leg) {
  const auto ssrc = floor_send_ssrc(leg.local.floor_ssrc, leg.remote->floor_ssrc, leg.send_floor_ssrc);
  if (!leg.floor_retries)
    leg.floor_retries = std::make_unique<FloorAckRetry>(
        ssrc, floor_ack_ssrc(leg.local.floor_ssrc, leg.remote->floor_ssrc, leg.learned_floor_ssrc), 0);
  return ssrc;
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.3.5.4.12 step 1 and 6.3.5.5.11 step 1: a user whose participant type in the group document
// (TS 24.481 clause 7.2.8, <participant-type>: dispatcher, dispatch supervisor or MC service administrator) authorises
// it, or whom the group's priority policy lists under [policy_list] (local policy: "queued_requests_cancel_users",
// "floor_revoke_users"); clause 6.3.5.4.15 NOTE leaves the authorisation of a Floor Revoke Request to the
// implementation, which takes the same rule. A private or ad hoc group call has no group document: nobody.
bool McpttServer::floor_authorised(const Session &session, const std::string &user, const char *policy_list) {
  if (session.private_call || session.adhoc) return false;
  const auto group = group_profile(session.group);
  const auto types = group.value("participant_types", Json::object());
  if (const auto type = types.find(user);
      type != types.end() && type->is_string() && queue_cancel_participant_type(type->get<std::string>()))
    return true;
  return priority_allowed(group.value("priority_policy", Json::object()), policy_list, user);
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.3.5.4.13 and 6.3.5.5.12: a Queued Floor Requests message (Cancel Result or Cancel Notification)
// to the participant; the server asks for its acknowledgement ("may", clause 8.2.2) as for its other messages
// ("floor_ack"), repeated until acknowledged (FloorAckRetry).
void McpttServer::send_queued_floor_requests(Leg &leg, FloorPacket packet) {
  if (!leg.remote || !leg.active || leg.session->no_media_control) return;
  packet.ssrc = floor_channel(leg);
  packet.ack_required = cfg_.at(svc_.name).value("floor_ack", true);
  validate_on_network_floor(packet);
  leg.floor_retries->send(packet, monotonic_ms());
  transmit_floor(leg, packet);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.5.4.12 ('U: not permitted and Floor Taken') and clause 6.3.5.5.11 ('U: permitted'), the
// same in the other states, where the floor control server has no queue to cancel (clause 6.3.4.4.13 step 1): a Cancel
// Request from a user not authorised gets a Cancel Result '1' (Not authorized; step 2a); from an authorised one it goes
// to the arbitration logic (step 1a, clause 6.3.4.4.13): each participant whose queued floor request it removes gets a
// Cancel Notification (step 2b), the requester the Cancel Result (steps 1a and 2c), and each remaining queued
// participant whose position moved and that negotiated queueing its Floor Queue Position Info (step 2d). A Cancel
// Result or Cancel Notification from a participant is not one of its messages (clause 6.2.4.7.4): not handled.
void McpttServer::queued_floor_requests(Leg &leg, const std::shared_ptr<Session> &session,
                                        MediaPlaneController &arbitrator, const FloorPacket &packet) {
  const auto purpose =
      read_queued_requests_purpose(*find_floor_field(packet, FloorFieldId::QueuedFloorRequestsPurpose));
  if (purpose != static_cast<std::uint16_t>(QueuedRequestsPurpose::CancelRequest)) {
    event("queued_floor_requests_ignored", {{"user_id", leg.user}, {"purpose", purpose}});
    return;
  }
  std::optional<std::vector<std::string>> users;
  if (const auto *list = find_floor_field(packet, FloorFieldId::ListOfQueuedUsers)) users = read_uri_list(*list);
  const auto *alias = find_floor_field(packet, FloorFieldId::FunctionalAlias);
  const auto *track = find_floor_field(packet, FloorFieldId::TrackInfo);
  if (alias) (void)read_functional_alias(*alias);
  constexpr auto result = QueuedRequestsPurpose::CancelResult;
  if (!floor_authorised(*session, leg.user, "queued_requests_cancel_users")) {
    send_queued_floor_requests(leg,
                               queued_requests_message(0, result, leg.user,
                                                       static_cast<std::uint16_t>(QueuedRequestsResult::NotAuthorized),
                                                       {}, alias, track));
    event("queued_floor_requests_refused", {{"user_id", leg.user}, {"session_uri", session->uri}});
    return;
  }
  const auto outcome = arbitrator.cancel_queued(users);
  for (const auto &removed : outcome.removed)
    for (auto &[dialog, other] : legs_)
      if (other->session == session && other->user == removed)
        send_queued_floor_requests(*other,
                                   queued_requests_message(0, QueuedRequestsPurpose::CancelNotification, leg.user));
  send_queued_floor_requests(
      leg, queued_requests_message(0, result, leg.user, outcome.result, outcome.remaining, alias, track));
  for (const auto &notice : outcome.positions)
    for (auto &[dialog, other] : legs_)
      if (other->session == session && other->user == notice.recipient && other->remote && other->local.queueing &&
          other->remote->queueing)
        send_notice(*other, notice);
  event(
      "queued_floor_requests_cancelled",
      {{"user_id", leg.user}, {"session_uri", session->uri}, {"result", outcome.result}, {"removed", outcome.removed}});
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.5.4.15: a Floor Revoke Request from an authorised participant in 'U: not permitted and Floor
// Taken' goes to the arbitration logic; clause 6.3.4.4.16: in 'G: Floor Taken' the floor of the permitted participant
// it names (Floor Revoke Request User Identity, clause 8.2.3.27, and, when present, its Audio SSRC, clause 8.2.17) is
// revoked with cause #7 (revoke_cause_revoked_by_another_client), entering 'G: pending Floor Revoke' (clause
// 6.3.4.5.2), after which its Floor Release or T3 expiry makes the floor idle (clauses 6.3.4.5.4 and 6.3.4.5.5). The
// specification gives no answer to a request it does not cover (another state, a user not authorised, a user without
// the floor): it is dropped, with an event.
void McpttServer::floor_revoke_request(Leg &leg, const std::shared_ptr<Session> &session,
                                       MediaPlaneController &arbitrator, const FloorPacket &packet) {
  const auto target = read_revoke_request_user(*find_floor_field(packet, FloorFieldId::FloorRevokeRequestUserId));
  const auto owner = arbitrator.owner();
  const auto ignore = [&](const char *reason) {
    event("floor_revoke_request_ignored",
          {{"user_id", leg.user}, {"session_uri", session->uri}, {"target", target}, {"reason", reason}});
  };
  if (!owner || *owner == leg.user) return ignore("not in 'U: not permitted and Floor Taken'");
  if (!floor_authorised(*session, leg.user, "floor_revoke_users")) return ignore("not authorised");
  if (arbitrator.state() != FloorState::Taken) return ignore("not in 'G: Floor Taken'");
  if (target != *owner) return ignore("the user named does not hold the floor");
  if (const auto *audio = find_floor_field(packet, FloorFieldId::AudioSsrc)) {
    const auto ssrc = read_audio_ssrc(*audio);
    const bool talker = std::ranges::any_of(legs_, [&](const auto &entry) {
      return entry.second->session == session && entry.second->user == target && entry.second->audio_ssrc == ssrc;
    });
    if (!talker) return ignore("the Audio SSRC is not the talker's");
  }
  notices(*session, arbitrator.revoke(target, monotonic_ms(), revoke_cause_revoked_by_another_client));
  event("floor_revoke_requested", {{"user_id", leg.user}, {"session_uri", session->uri}, {"target", target}});
}

} // namespace mcx
