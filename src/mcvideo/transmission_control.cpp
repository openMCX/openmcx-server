//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// MCVideo transmission control server: the transmission control messages it sends and receives, and the check of
// those the participating function relays (member functions of McvideoServer).
//
// Specifications: TS 24.581 V19.2.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19),
// TS 23.281 V19.10.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19).

#include "mcvideo_server.hpp"

#include "../server/implicit_floor.hpp"

#include <algorithm>

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.581 clauses 9.2.5 to 9.2.10 and 9.2.30: send an arbitration notice to a participant as its transmission
// control message. The arbitration is that of the floor arbitrator behind MediaPlaneController; its notices
// become the MCV1 messages of those clauses. Messages are sent without acknowledgement; in a group with
// protect_floor they are SRTCP under the user's CSK with the MCVideo CS-ID 8 (TS 24.281 clause 4.7.1,
// TS 33.180 clause 9.4).
void McvideoServer::send_transmission_notice(Leg &leg, const FloorNotice &notice) {
  using namespace mcx::transmission;
  if (!leg.remote) return; // no SDP answer yet: no transmission control channel (send_notice checks it too)
  Packet packet;
  packet.ssrc = leg.remote->floor_ssrc;
  switch (notice.kind) {
  case FloorNoticeKind::Granted:
    end_notify(leg);
    if (!leg.floor_granted) {
      // SSRCs for the granted user's audio and video, unique in this server: those the answer to an implicit
      // Transmission Request returned in "mc_audio_ssrc" and "mc_video_ssrc" (TS 24.581 clauses 14.3.7 and 14.3.8,
      // the participant uses them, clause 14.4) unless another leg has taken them since, else new ones. TS 24.281 clause
      // 6.3.4.1.3 step 3a: so does the transmitter a non-controlling function reported, with the SSRC of its
      // transmission request (one <ssrc>, annex F.5: taken as the audio SSRC, implicit_audio_ssrc).
      const auto fresh = [this, &leg](std::uint32_t candidate) {
        bool collision;
        do {
          if (!candidate) candidate = random_ssrc();
          collision = false;
          for (const auto &[id, other] : legs_)
            if (other.get() != &leg && (other->audio_ssrc == candidate || other->video_ssrc == candidate))
              collision = true;
          if (collision) candidate = 0;
        } while (collision);
        return candidate;
      };
      leg.audio_ssrc = fresh(std::exchange(leg.implicit_audio_ssrc, 0));
      leg.video_ssrc = fresh(std::exchange(leg.implicit_video_ssrc, 0));
      if (leg.video_ssrc == leg.audio_ssrc) leg.video_ssrc = fresh(0);
      leg.floor_granted = true;
    }
    packet.type = Type::Granted;
    leg.granted_priority = notice.priority;
    leg.sends_without_permission = leg.released_floor = false;
    // TS 24.581 clause 9.2.5: the Duration field, the transmission time the arbitrator applies (as TS 24.380
    // clause 6.3.4.4.2 step 1a; TS 24.581 leaves the value open).
    packet.fields = {duration_field_ms(notice.duration_ms), audio_ssrc_field(leg.audio_ssrc),
                     video_ssrc_field(leg.video_ssrc), priority_field(notice.priority)};
    break;
  case FloorNoticeKind::Taken:
    // TS 24.581 clauses 6.3.4.4.2 step 3, 6.3.6.3.3 and 6.3.7.3.3: another participant transmits; the member gets
    // the Media Transmission Notification of the transmission, with its Reception Mode.
    transmission_notification(leg, notice.participant);
    return;
  case FloorNoticeKind::QueuePosition:
    packet.type = Type::QueuePositionInfo;
    packet.fields = {queue_info_field(notice.queue_position, notice.priority)};
    break;
  case FloorNoticeKind::Denied:
    packet.type = Type::Rejected;
    packet.fields = {reject_cause_field(notice.reject_cause)};
    break;
  case FloorNoticeKind::Revoke:
    packet.type = Type::Revoked;
    packet.fields = {reject_cause_field(notice.reject_cause)};
    break;
  case FloorNoticeKind::Idle:
    // TS 24.581 clause 6.3.4.3.2: nobody transmits; every participant may request. The transmission the participant
    // was told of has ended (end_notify).
    end_notify(leg);
    leg.floor_granted = false;
    packet.type = Type::Idle;
    packet.fields = {message_sequence_field(++leg.floor_sequence)};
    break;
  }
  // TS 24.581 clauses 6.5.4.6, 6.5.4.7, 6.5.4.10 and 6.5.4.11: an answer to a request relayed by a non-controlling
  // function carries the request's Track Info, by which that function finds the client; Transmission Idle without
  // one goes to all its clients (clause 6.5.4.8 step 2).
  if (leg.function_link && leg.link_track && packet.type != Type::Idle)
    packet.fields.push_back(track_info_field(*leg.link_track));
  send_transmission(packet, leg);
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.4.4.2 step 3 and 6.3.5.7.4 step 3: the Media Transmission Notification of a transmission
// (the transmitter's MCVideo ID and audio and video SSRCs, Permission to Request '0' in a broadcast group call, the
// Transmission Indicator in a broadcast, emergency or imminent peril call), sent by the reception control
// arbitration logic to every other participant (clause 6.3.6.3.3 step 1) with the Reception Mode: '0' (automatic)
// in a broadcast, emergency or imminent peril call, '1' (manual) otherwise; without reception control the server
// sends every transmission to every member, and says so with '0'. The participant is in 'U: not permitted and
// Transmit Taken' (clause 6.3.5.4.2); with automatic reception the transmitter's SSRCs are in its Active SSRC List
// and it receives at once ('U: permitted to receive', clause 6.3.7.3.3 step 5), with manual reception it receives
// once it asks (Receive Media Request, clause 6.3.7.3.4).
void McvideoServer::transmission_notification(Leg &leg, const std::string &transmitter) {
  using namespace mcx::transmission;
  const Leg *granted = nullptr;
  for (const auto &[dialog, other] : legs_)
    if (other->session == leg.session && other->user == transmitter) granted = other.get();
  const auto &state = call_priority(*leg.session);
  const bool broadcast = leg.session->broadcast;
  // The leg to a constituent group's non-controlling function takes every transmission: that function sends the
  // media to all its clients (TS 24.581 clause 6.5.4.12), whose reception control messages have no procedure there.
  const bool automatic =
      leg.function_link || automatic_reception(reception_control(), broadcast, state.emergency, state.imminent);
  leg.floor_granted = false;
  leg.released_floor = false;
  leg.receiving = automatic;
  if (!granted || !leg.remote) return;
  if (const auto known = notified_.find(leg.dialog); known != notified_.end() && known->second.user != transmitter)
    end_notify(leg);
  notified_[leg.dialog] = {transmitter, granted->audio_ssrc, granted->video_ssrc};
  std::optional<std::uint16_t> indicator;
  if (broadcast || state.emergency || state.imminent)
    indicator = floor_call_type_bits(broadcast, state.emergency, state.imminent);
  // The transmitter behind a non-controlling function is the user that function named (TS 24.581 clause 6.5.4.2
  // step 1d), not the constituent group its leg stands for.
  send_transmission(media_transmission_notification(leg.remote->floor_ssrc, floor_party(*leg.session, transmitter),
                                                    granted->audio_ssrc, granted->video_ssrc, !broadcast, indicator,
                                                    automatic),
                    leg);
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.6.3.8, 6.3.7.3.7 and 6.3.7.4.7 (clause 9.2.29): the transmission the participant was told of
// with a Media Transmission Notification has ended (its transmitter's permission ended: Transmission Idle, a grant to
// another participant or to this one): the Transmission End Notify with the transmitter's identity and SSRCs. The
// participant no longer receives it (the Active SSRC List emptied).
void McvideoServer::end_notify(Leg &leg) {
  using namespace mcx::transmission;
  const auto known = notified_.find(leg.dialog);
  if (known == notified_.end()) return;
  const auto ended = known->second;
  notified_.erase(known);
  if (!leg.remote || ended.user.empty()) return;
  send_transmission({Type::EndNotify,
                     false,
                     leg.remote->floor_ssrc,
                     {transmitting_user_field(ended.user), audio_ssrc_field(ended.audio_ssrc),
                      video_ssrc_field(ended.video_ssrc)}},
                    leg);
  event("transmission_end_notified", {{"user_id", leg.user}, {"transmitter", ended.user}});
}

//------------------------------------------------------------------------------
// TS 24.581 clause 9.2 with TS 33.180 clause 9.4: encode a transmission control message and send it to the
// participant, as SRTCP when the call's transmission control is protected.
void McvideoServer::send_transmission(const mcx::transmission::Packet &packet, Leg &leg) {
  // TS 24.581 clauses 10.2.3.2 and 10.2.3.3: Transmission Idle and Media Transmission Notification to a participant
  // listening to the conversation's MBMS subchannel go over it, once (src/server/mbms.cpp).
  using mcx::transmission::Type;
  if (packet.type == Type::Idle || packet.type == Type::MediaTransmissionNotification) {
    std::string kind = packet.type == Type::Idle ? "idle" : "notification";
    if (const auto *field = mcx::transmission::find(packet, mcx::transmission::Field::TransmittingUserId))
      kind += " " + mcx::transmission::read_transmitting_user(*field);
    const auto subchannel = [&packet](std::uint32_t ssrc, std::uint16_t) {
      auto copy = packet;
      copy.ssrc = ssrc;
      copy.ack_required = false;
      return mcx::transmission::encode(copy);
    };
    if (mbms_control(leg, kind, subchannel)) return;
  }
  // Lab-only (tc-ack, lab_commands.cpp): the next message of this type to the participant asks for a Transmission
  // control Ack (the x bit, TS 24.581 clause 9.2.2.1; the server "may" ask, e.g. clauses 6.3.7.3.4 2.d and 6.3.7.4.9
  // 2.). The Ack itself is taken without further action (NOTE 3 of those clauses: an implementation option).
  auto wire = packet;
  if (const auto armed = tc_ack_.find(leg.user); armed != tc_ack_.end() && armed->second.erase(packet.type)) {
    wire.ack_required = true;
    if (armed->second.empty()) tc_ack_.erase(armed);
    event("transmission_ack_requested", {{"user_id", leg.user}, {"type", static_cast<int>(packet.type)}});
  }
  auto bytes = mcx::transmission::encode(wire);
  if (floor_protected(leg)) {
    auto *user = by_id(leg.user);
    auto *keys = user ? floor_keys(*user) : nullptr;
    if (!keys || !keys->floor_ready()) {
      stop_unkeyed_leg(leg, "transmission control security unavailable or expired");
      return;
    }
    try {
      bytes = keys->protect_floor(bytes);
    } catch (const std::exception &error) {
      stop_unkeyed_leg(leg, error.what());
      return;
    }
  }
  if (!send_to_peer(leg, LatchStream::control, bytes)) return;
  event("transmission_control_sent", {{"user_id", leg.user}, {"subtype", bytes[0] & 0x1f}});
}

//------------------------------------------------------------------------------
// Helper: the leg of the session's transmitting participant, or nullptr.
McvideoServer::Leg *McvideoServer::transmitter_leg(const std::shared_ptr<Session> &session) {
  const auto owner = session->arbitrator->owner();
  for (auto &[dialog, other] : legs_)
    if (owner && other->session == session && other->user == *owner) return other.get();
  return nullptr;
}

//------------------------------------------------------------------------------
// TS 24.581 table 9.2.3.1-1: the User ID and SSRC fields naming the session's transmitter (none when idle).
std::vector<FloorField> McvideoServer::transmitter_fields(const std::shared_ptr<Session> &session) {
  using namespace mcx::transmission;
  // TS 24.281 clause 12.2.3.2.5 step 2: in a one-from-server video pull the server transmits the recording (until
  // it has all been sent): it is the transmitter a Receive Media Request accepts (TS 24.581 clause 6.3.7.3.4).
  if (session->server_video == "stream") {
    if (session->playback.empty()) return {};
    return {transmitting_user_field(session_service_), audio_ssrc_field(0),
            video_ssrc_field(session->playback.front().second.ssrc)};
  }
  const auto *transmitter = transmitter_leg(session);
  if (!transmitter) return {};
  return {transmitting_user_field(floor_party(*session, transmitter->user)), audio_ssrc_field(transmitter->audio_ssrc),
          video_ssrc_field(transmitter->video_ssrc)};
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.4 and 6.3.5: a transmission control message from a participant (Transmission Request,
// Transmission Release, Transmission End Request, Receive Media Request, ...).
void McvideoServer::transmission_packet(Leg &leg, const Datagram &datagram) {
  using namespace mcx::transmission;
  // RFC 4961 (media.latching): from elsewhere than the peer, a candidate latches the channel once it authenticated
  // (SRTCP under the transmission control key) or, in the clear, carried the expected SSRC and decoded.
  if (!eligible(leg) || latch_check(leg, LatchStream::control, datagram) == LatchVerdict::refused) return;
  if (wire_ssrc(datagram.bytes, true) != leg.local.floor_ssrc) return;
  auto *keys = [&]() -> ProtectedCall * {
    auto *served = by_id(leg.user);
    return served ? floor_keys(*served) : nullptr;
  }();
  const auto session = leg.session;
  if (floor_protected(leg) && !keys) throw std::runtime_error("transmission control key unavailable");
  const auto plain = floor_protected(leg) ? keys->unprotect_floor(datagram.bytes) : datagram.bytes;
  // RFC 6263 section 4.3: a client's RTCP keepalive (a receiver report without blocks) latches the channel, and is
  // not a transmission control message.
  if (leg.latch.enabled && is_rtcp_keepalive(plain.data(), plain.size())) {
    status_["floor_keepalives"] = status_.value("floor_keepalives", 0u) + 1;
    latch_source(leg, LatchStream::control, datagram);
    return;
  }
  const auto packet = decode(plain);
  if (packet.ssrc != leg.local.floor_ssrc) return;
  latch_source(leg, LatchStream::control, datagram);
  // TS 24.581 clause 6.5: at the non-controlling function of the group the transmission control server interface
  // relays the message (non_controlling.cpp); the controlling function's messages are the server's (MCV1).
  if (session->non_controlling) return non_controlling_transmission(leg, packet);
  if (!from_participant(packet.type)) throw std::runtime_error("transmission control message not sent by participants");

  // The User ID names the sender, except in a remote request (TS 24.581 clauses 9.2.22 and 9.2.24),
  // where it names the user whose transmission is asked for, and on the leg to a non-controlling function, where it
  // names the user behind it (link_transmission).
  const bool remote = packet.type == Type::RemoteRequest || packet.type == Type::RemoteCancelRequest;
  if (const auto *user = find(packet, Field::UserId);
      user && !remote && !leg.function_link && read_user_id(*user) != leg.user)
    throw std::runtime_error("transmission control identity mismatch");
  auto &arbitrator = *session->arbitrator;
  // 'G: Initialising' (TS 24.380 clause 6.3.4.8, applied to a temporary group session of MCVideo) has no procedure
  // for a message from a participant: it is discarded.
  if (arbitrator.state() == FloorState::Initialising) {
    event("transmission_control_discarded", {{"user_id", leg.user},
                                             {"session_uri", session->uri},
                                             {"state", "initialising"},
                                             {"type", static_cast<int>(packet.type)}});
    return;
  }
  if (leg.function_link && !link_transmission(leg, packet)) return;
  switch (packet.type) {
  case Type::Request: {
    // A constituent group's participant stands for its members (its non-controlling function checks them).
    if (!session->private_call && !session->adhoc && !leg.function_link &&
        !member(group_profile(session->group), leg.user)) {
      disconnect_user(leg.user, session);
      return;
    }
    std::uint8_t priority = 0;
    if (const auto *field = find(packet, Field::Priority))
      priority = leg.local.floor_priority ? std::min(read_priority(*field), *leg.local.floor_priority) : 0;
    // TS 24.581 clause 4.1.1.2: a request of a user in the emergency (or imminent peril)
    // state of the call pre-empts a normal transmission, as for floor control.
    const auto &current_priority = call_priority(*session);
    const bool emergency_request = current_priority.emergency_users.contains(leg.user);
    const bool imminent_request = !current_priority.emergency && current_priority.imminent_users.contains(leg.user);
    const std::uint8_t preemptive = emergency_request ? 3 : imminent_request ? 2 : 0;
    // Lab-only (tc-reject): the request is rejected with the cause the operator gave (TS 24.581 clause 9.2.6.2),
    // the transmission state unchanged.
    if (const auto armed = tc_reject_.find(leg.user); armed != tc_reject_.end() && arbitrator.owner() != leg.user) {
      const auto cause = armed->second;
      tc_reject_.erase(armed);
      send_transmission({Type::Rejected, false, leg.remote->floor_ssrc, {reject_cause_field(cause)}}, leg);
      event("transmission_rejected", {{"user_id", leg.user}, {"cause", cause}, {"lab", true}});
      break;
    }
    // TS 24.581 clause 6.3.4.4.8: Transmission Granted again, with the transmission time still left.
    if (arbitrator.owner() == leg.user)
      send_notice(leg, {FloorNoticeKind::Granted, leg.user, leg.user, 0, leg.granted_priority, 254,
                        arbitrator.talk_time_remaining(monotonic_ms())});
    else
      notices(*session, arbitrator.request(leg.user, monotonic_ms(), priority,
                                           leg.local.queueing && leg.remote->queueing, preemptive));
    event("transmission_requested",
          {{"user_id", leg.user}, {"owner", arbitrator.owner().value_or("")}, {"preemptive", preemptive}});
    break;
  }
  case Type::Release:
    leg.released_floor = arbitrator.owner() == leg.user;
    notices(*session, arbitrator.release(leg.user, monotonic_ms()));
    event("transmission_released", {{"user_id", leg.user}});
    break;
  case Type::EndRequest: {
    // TS 24.581 clauses 9.2.20 and 9.2.21: the transmitter ends its transmission (clause 6.3.4.4.6), or a queued
    // participant withdraws its request (clause 6.2.4.9.4), which leaves the queue (clause 6.3.5.4.5 step 3).
    {
      auto fields = transmitter_fields(session);
      // To a non-controlling function, with the Track Info of the client that asked (as the answers of TS 24.581
      // clauses 6.5.4.6 to 6.5.4.11 carry it).
      if (leg.function_link && leg.link_track) fields.push_back(track_info_field(*leg.link_track));
      send_transmission({Type::EndResponse, false, leg.remote->floor_ssrc, std::move(fields)}, leg);
    }
    // TS 24.581 clause 6.3.5.7.4: it also leaves 'U: not permitted but sends media' (step 1, the acknowledgement,
    // is answered above with any other message).
    const bool sent_without_permission = leg.sends_without_permission;
    leg.sends_without_permission = false;
    leg.released_floor = arbitrator.owner() == leg.user;
    notices(*session, arbitrator.release(leg.user, monotonic_ms()));
    if (sent_without_permission) {
      if (const auto owner = arbitrator.owner())
        transmission_notification(leg, *owner); // TS 24.581 clause 6.3.5.7.4 step 3
      else
        send_notice(leg, {FloorNoticeKind::Idle, leg.user, "", 0}); // step 2: Transmission Idle
    }
    event("transmission_ended", {{"user_id", leg.user}});
    break;
  }
  case Type::ReceiveMediaRequest: {
    // TS 24.581 clauses 9.2.14 and 9.2.15: a member accepts the current transmission, or is told why not. The
    // response carries the Result field, 0 rejected or 1 granted (clauses 6.3.6.3.6 and 6.3.6.4.3 steps 1 a) ii) and
    // 2 e) ii), table 9.2.15.1-1, clause 9.2.3.17). Nothing being transmitted, or the requester's own transmission,
    // has no cause of its own in clause 9.2.15.2: cause #255 (other reason, local policy).
    auto fields = transmitter_fields(session);
    // Lab-only (tc-reject-receive): the reception control arbitration logic decides that the participant cannot
    // receive (TS 24.581 clause 6.3.7.3.4 step 2): Receive Media Response (Rejected), Result #0 and the operator's
    // Reject Cause (#0 insufficient downlink bandwidth, #1 no permission to receive).
    if (const auto armed = tc_reject_receive_.find(leg.user); armed != tc_reject_receive_.end() && !fields.empty()) {
      const auto cause = armed->second;
      tc_reject_receive_.erase(armed);
      fields.insert(fields.begin(), {result_field(false), reject_cause_field(cause)});
      leg.receiving = false;
      send_transmission({Type::ReceiveMediaResponse, false, leg.remote->floor_ssrc, std::move(fields)}, leg);
      event("reception_requested", {{"user_id", leg.user}, {"accepted", false}, {"cause", cause}, {"lab", true}});
      break;
    }
    const bool granted = !fields.empty() && arbitrator.owner() != leg.user;
    if (granted) {
      leg.receiving = true;
    } else {
      fields.insert(fields.begin(), reject_cause_field(255));
    }
    fields.insert(fields.begin(), result_field(granted));
    send_transmission({Type::ReceiveMediaResponse, false, leg.remote->floor_ssrc, std::move(fields)}, leg);
    event("reception_requested", {{"user_id", leg.user}, {"accepted", leg.receiving}});
    break;
  }
  case Type::ReceptionEndRequest:
    // TS 24.581 clauses 9.2.26 and 9.2.27: the member stops receiving the transmission.
    leg.receiving = false;
    send_transmission({Type::ReceptionEndResponse, false, leg.remote->floor_ssrc, transmitter_fields(session)}, leg);
    event("reception_ended", {{"user_id", leg.user}});
    break;
  case Type::QueuePositionRequest:
    // After a revoke with cause #7 (Queue the transmission, tc-revoke): the participant, now in 'U: queued
    // transmission' (TS 24.581 clause 6.2.4.5.5 4.b), is queued again: its request is arbitrated anew (granted at once
    // when nobody transmits, clause 6.2.4.9.9; else queued with a Queue Position Info).
    if (tc_requeue_.erase(leg.user) && arbitrator.owner() != leg.user) {
      notices(*session, arbitrator.request(leg.user, monotonic_ms(), leg.granted_priority, true, 0));
      event("transmission_requested", {{"user_id", leg.user}, {"requeued", true}});
      break;
    }
    send_notice(leg, arbitrator.queue_position(leg.user));
    break;
  case Type::EndResponse:
    // TS 24.581 clauses 6.3.5.6.8 and 6.3.4.5.7: the answer to the server's Transmission End Request (tc-end): the
    // permission ends (the media no longer forwarded) and the arbitration goes on (Transmission Idle, or the next
    // queued request granted).
    if (tc_ending_.erase(leg.user)) {
      leg.released_floor = arbitrator.owner() == leg.user;
      notices(*session, arbitrator.release(leg.user, monotonic_ms()));
      event("transmission_ended", {{"user_id", leg.user}, {"by", "server"}});
    }
    break;
  case Type::ReceptionEndResponse:
    // TS 24.581 clauses 6.3.7.3.5 and 6.3.7.4.12: the answer to the server's Media Reception End Request.
    leg.receiving = false;
    event("reception_end_answered", {{"user_id", leg.user}});
    break;
  case Type::RemoteRequest:
  case Type::RemoteCancelRequest: remote_transmission(leg, packet); break;
  case Type::Ack: break;
  default:
    event("transmission_control_ignored", {{"user_id", leg.user}, {"type", static_cast<int>(packet.type)}});
    break;
  }
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.5.3.9 and 6.3.5.4.8 ("When an ongoing session is upgraded to an emergency group call and ... a
// subsequent SDP offer included the "mc_implicit_request" fmtp attribute"): the implicit Transmission request of the
// upgrade, accepted in the re-INVITE's answer (priority_answer_media), is processed once the answer is sent: in 'G:
// Transmit Idle' it is rejected with cause #3 (Only one participant) when the requester is alone in the call (clause
// 6.3.4.3.6 items 1 and 2), else arbitrated as the participant's request with the pre-emption of its emergency or
// imminent peril state (clause 6.3.4.3.6 item 3: Transmission Granted; clause 6.3.4.4.12: the transmitter revoked
// with cause #4 and the request queued in front, Queue Position Info); a participant that already transmits is
// granted again with the time it has left (clause 6.3.4.4.8). The request is processed once: the flag is cleared.
void McvideoServer::upgrade_floor_request(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session) {
  if (session->no_media_control || !leg->remote || !std::exchange(leg->implicit_floor, false)) return;
  auto &arbitrator = *session->arbitrator;
  const auto owner = arbitrator.owner();
  if (owner == leg->user) {
    leg->implicit_audio_ssrc = leg->implicit_video_ssrc = 0;
    send_notice(*leg, {FloorNoticeKind::Granted, leg->user, leg->user, 0, leg->granted_priority, 254,
                       arbitrator.talk_time_remaining(monotonic_ms())});
    event("transmission_requested", {{"user_id", leg->user}, {"implicit", true}, {"upgrade", true}});
    return;
  }
  const auto participants = static_cast<std::size_t>(std::count_if(legs_.begin(), legs_.end(), [&](const auto &entry) {
    return entry.second->session == session && entry.second->active;
  }));
  if (upgrade_floor_outcome(participants, owner.has_value()) == UpgradeFloorOutcome::deny_only_participant) {
    leg->implicit_audio_ssrc = leg->implicit_video_ssrc = 0;
    send_notice(*leg, {FloorNoticeKind::Denied, leg->user, "", 3});
    event("transmission_rejected", {{"user_id", leg->user}, {"cause", 3}, {"upgrade", true}});
    return;
  }
  const auto &state = call_priority(*session);
  const bool emergency = state.emergency_users.contains(leg->user);
  const bool imminent = !state.emergency && state.imminent_users.contains(leg->user);
  notices(*session, arbitrator.request(leg->user, monotonic_ms(), 0, leg->local.queueing && leg->remote->queueing,
                                       emergency ? 3 : imminent ? 2 : 0));
  event("transmission_requested",
        {{"user_id", leg->user}, {"implicit", true}, {"upgrade", true}, {"owner", arbitrator.owner().value_or("")}});
}

//------------------------------------------------------------------------------
// TS 23.281 clauses 7.7.1.3.7 and 7.7.1.3.6.3 with TS 24.581 clauses 9.2.22 to 9.2.25: an authorised
// user asks the transmission control server to start, or to end, another
// participant's transmission. A start is arbitrated as that participant's own
// request would be (grant, deny or queue); an end revokes its grant with cause #5.
// The requester is the sender of the request: the Remote ID field has no field ID
// in TS 24.581 table 9.2.3.1-1. The response carries a Result field (TS 24.581 clause 9.2.3.17).
void McvideoServer::remote_transmission(Leg &leg, const mcx::transmission::Packet &packet) {
  using namespace mcx::transmission;
  const bool start = packet.type == Type::RemoteRequest;
  const auto session = leg.session;
  auto &arbitrator = *session->arbitrator;
  const auto *field = find(packet, Field::UserId);
  const auto target = field ? read_user_id(*field) : std::string{};
  Leg *target_leg = nullptr;
  for (auto &[dialog, other] : legs_)
    if (other->session == session && other->user == target && other.get() != &leg && eligible(*other))
      target_leg = other.get();

  // TS 24.484: <allow-revoke-transmit> authorises ending another user's transmission;
  // the MCVideo profile has no element for starting one, so the project profile's
  // "allow_remote_transmit" does (tests/mcvideo/MCVIDEO_PULL_PUSH_TEST.md).
  bool authorised = false;
  try {
    authorised = user_profile(leg.user).value(start ? "allow_remote_transmit" : "allow_revoke_transmit", false);
  } catch (const std::exception &) {
    authorised = false; // no profile: the right is not granted
  }
  bool done = false;
  std::string reason;
  if (!authorised)
    reason = "not authorised";
  else if (!target_leg)
    reason = "no such participant";
  else if (start) {
    if (arbitrator.owner() != target)
      notices(*session, arbitrator.request(target, monotonic_ms(), 0,
                                           target_leg->local.queueing && target_leg->remote->queueing, 0));
    done = arbitrator.owner() == target;
    if (!done) reason = "not granted";
  } else if (arbitrator.owner() != target) {
    reason = "not transmitting";
  } else {
    // Cause #5 (TS 24.581 clause 9.2.10.2): the participant's permission to send is revoked.
    send_notice(*target_leg, {FloorNoticeKind::Revoke, target, target, 5});
    notices(*session, arbitrator.release(target, monotonic_ms()));
    done = true;
  }
  send_transmission(
      {start ? Type::RemoteResponse : Type::RemoteCancelResponse, false, leg.remote->floor_ssrc, {result_field(done)}},
      leg);

  event(start ? "remote_transmission_requested" : "remote_transmission_cancelled",
        {{"user_id", leg.user}, {"target", target}, {"result", done}, {"reason", reason}});
}

//------------------------------------------------------------------------------
// TS 24.581 clause 6.4.2: the participating function passes transmission control on
// unchanged. A Remote Transmission (cancel) request from its user is checked first:
// the requester's right is checked here, at its participating function, so an
// unauthorised request is answered with Result 0 (TS 23.281 clause 7.7.1.3.7 leaves the check to "the MCVideo
// server").
bool McvideoServer::refuse_remote_request(Relay &relay, UdpSocket &socket, std::span<const std::uint8_t> plain,
                                          ProtectedCall *csk) {
  using namespace mcx::transmission;
  Packet packet;
  try {
    packet = decode(plain);
  } catch (const std::exception &) {
    return false;
  }
  if (packet.type != Type::RemoteRequest && packet.type != Type::RemoteCancelRequest) return false;
  const bool start = packet.type == Type::RemoteRequest;
  bool authorised = false;
  try {
    authorised = user_profile(relay.user).value(start ? "allow_remote_transmit" : "allow_revoke_transmit", false);
  } catch (const std::exception &) {
    // No user profile: not authorised.
  }

  // Without the client's media (relay_packets checks it too) there is nowhere to answer: the request is dropped.
  if (!relay.client_remote) return true;
  if (authorised) return false;
  const auto &client = *relay.client_remote;
  const auto reply = encode(
      {start ? Type::RemoteResponse : Type::RemoteCancelResponse, false, client.floor_ssrc, {result_field(false)}});
  socket.send(csk ? csk->protect_floor(reply) : reply, client.floor_address, client.floor_port);

  event(start ? "remote_transmission_requested" : "remote_transmission_cancelled",
        {{"user_id", relay.user}, {"result", false}, {"reason", "not authorised"}, {"relayed", false}});
  return true;
}

} // namespace mcx
