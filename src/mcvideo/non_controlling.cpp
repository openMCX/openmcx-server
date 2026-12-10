//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The MCVideo server as the non-controlling MCVideo function of an MCVideo group in a temporary group session, and as
// the controlling MCVideo function towards one (members of McvideoServer): the transmission control server interface
// that relays the transmission control of the group's clients (TS 24.581 clause 6.5), the relay of their video, and
// the transmission control of the leg between the two functions, where the constituent group is one transmission
// participant. The SIP procedures (TS 24.281 clauses 9.2.1.4.1.2 and 9.2.1.5.2) are the shared core's
// (src/server/non_controlling.cpp).
//
// Specifications: TS 24.581 V19.2.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19).

#include "mcvideo_server.hpp"

#include <algorithm>

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.581 clause 6.5.2.2: the transmission control server interface of the non-controlling MCVideo function.
std::unique_ptr<NonControllingRelay> McvideoServer::make_non_controlling() {
  return std::make_unique<transmission::NonControllingTransmission>(random_ssrc);
}

//------------------------------------------------------------------------------
// TS 24.581 clause 6.5.5.2.2: the last transmission state the controlling function gave, for a client that joined
// since.
void McvideoServer::non_controlling_state(Leg &leg, const Session &session) {
  auto &relay = static_cast<transmission::NonControllingTransmission &>(*session.non_controlling);
  non_controlling_send(session, relay.state_to(leg.user));
}

//------------------------------------------------------------------------------
// TS 24.581 clause 6.5.5.3.9: a Transmission Revoked with cause #3 for media without the permission, once until the
// client's release.
void McvideoServer::non_controlling_unpermitted(Leg &leg) {
  auto &relay = static_cast<transmission::NonControllingTransmission &>(*leg.session->non_controlling);
  if (auto revoke = relay.unpermitted_media(leg.user)) {
    revoke->ssrc = leg.remote->floor_ssrc;
    send_transmission(*revoke, leg);
  }
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.5.4 and 6.5.5: a transmission control message at the non-controlling function: from a client of
// the group it goes to its transmission participant interface, from the controlling function to the transmission
// control server interface.
void McvideoServer::non_controlling_transmission(Leg &leg, const transmission::Packet &packet) {
  auto &relay = static_cast<transmission::NonControllingTransmission &>(*leg.session->non_controlling);
  if (leg.function_link) {
    event("non_controlling_transmission_down",
          {{"type", static_cast<int>(packet.type)}, {"session_uri", leg.session->uri}});
    non_controlling_send(*leg.session, relay.from_controlling(packet));
    // TS 24.581 clause 6.5.2.3.3 step 2: the controlling function has left 'G: Initialising' (it gave the
    // transmission state over the link): the queued requests of the joined call can go (move_floor_queue).
    leg.session->nc_floor_heard = true;
    move_floor_queue(*leg.session);
  } else {
    event("non_controlling_transmission_up",
          {{"user_id", leg.user}, {"type", static_cast<int>(packet.type)}, {"session_uri", leg.session->uri}});
    non_controlling_send(*leg.session, relay.from_client(leg.user, packet));
  }
}

//------------------------------------------------------------------------------
// Helper: the messages of the transmission control server interface: to the controlling function on its leg, to each
// client on its own, with the RTCP SSRC the receiver gave for the leg (TS 24.581 clause 4.3). A Transmission Granted
// gives the client the audio and video SSRCs the controlling function assigned (clause 9.2.5), which its media then
// carries.
void McvideoServer::non_controlling_send(const Session &session,
                                         transmission::NonControllingTransmission::Output output) {
  using namespace mcx::transmission;
  if (const auto link = legs_.find(session.nc_link); link != legs_.end() && link->second->remote)
    for (auto &packet : output.upstream) {
      packet.ssrc = link->second->remote->floor_ssrc;
      send_transmission(packet, *link->second);
    }
  for (auto &[client, packet] : output.downstream)
    for (const auto &leg : session_legs(session)) {
      if (leg->function_link || leg->user != client || !leg->remote) continue;
      if (packet.type == Type::Granted) {
        if (const auto *field = find(packet, Field::AudioSsrc)) leg->audio_ssrc = read_audio_ssrc(*field);
        if (const auto *field = find(packet, Field::VideoSsrc)) leg->video_ssrc = read_video_ssrc(*field);
        leg->floor_granted = true;
      } else if (packet.type == Type::Idle || packet.type == Type::MediaTransmissionNotification)
        leg->floor_granted = false;
      packet.ssrc = leg->remote->floor_ssrc;
      send_transmission(packet, *leg);
    }
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.5.4.12, 6.5.4.13, 6.5.5.3.9 and 6.5.5.4.2: video at the non-controlling function. From the
// controlling function it goes to every client of the group in the call; from the client permitted to send media to
// the controlling function and, as the controlling function does not return a participant's own media to its leg,
// to the group's other clients too. A client without the permission gets a Transmission Revoked with cause #3. The
// video is relayed unchanged apart from the payload type of each receiver's SDP; SRTP (under a key this server does
// not hold) goes to receivers with the same protected profile.
void McvideoServer::non_controlling_video(Leg &leg, const Datagram &datagram) {
  const auto session = leg.session;
  // RFC 4961 (media.latching): as at the controlling function (video_packet).
  const auto source = eligible(leg) && leg.remote->video
                          ? latch_check(leg, LatchStream::video, datagram, leg.local.protected_media)
                          : LatchVerdict::refused;
  if (source == LatchVerdict::refused) {
    status_["media_dropped"] = status_.value("media_dropped", 0u) + 1;
    return;
  }
  if (leg.latch.enabled && media_keepalive(leg, LatchStream::video, datagram, leg.remote->video->payload_type, 0))
    return;
  if (!leg.function_link && !session->non_controlling->permitted(leg.user)) {
    status_["media_dropped"] = status_.value("media_dropped", 0u) + 1;
    if (datagram.bytes.size() > 12 && source == LatchVerdict::peer) non_controlling_unpermitted(leg);
    return;
  }
  auto packet = decode_rtp(datagram.bytes);
  if (packet.payload_type != leg.remote->video->payload_type || (!leg.function_link && packet.ssrc != leg.video_ssrc))
    throw std::runtime_error("video RTP negotiation mismatch");
  latch_source(leg, LatchStream::video, datagram);
  session->last_media = monotonic_ms();
  const auto payload = packet.payload;
  for (const auto &dst : session_legs(*session)) {
    if (dst.get() == &leg || !eligible(*dst, true) || !dst->video || !dst->remote->video) continue;
    if (leg.local.protected_media) {
      if (!dst->local.protected_media || dst->remote->video->payload_type != leg.remote->video->payload_type)
        throw std::runtime_error("protected video profile mismatch");
      if (send_to_peer(*dst, LatchStream::video, datagram.bytes))
        status_["video_forwarded"] = status_.value("video_forwarded", 0u) + 1;
      continue;
    }
    packet.payload_type = dst->remote->video->payload_type;
    packet.payload = relay_payload(payload, RtpCodec::h264, false, false);
    if (send_to_peer(*dst, LatchStream::video, encode_rtp(packet)))
      status_["video_forwarded"] = status_.value("video_forwarded", 0u) + 1;
  }
}

//------------------------------------------------------------------------------
// TS 24.581 clause 6.5.2.3.3 steps 2 and 3: the transmission control server interface sends the queued Transmission
// Requests of the joined call on (each with the fields of the client's own request, Leg::floor_request).
std::size_t
McvideoServer::non_controlling_move_queue(Session &session,
                                          const std::vector<std::pair<std::string, FloorPacket>> &requests) {
  using namespace mcx::transmission;
  std::vector<std::pair<std::string, Packet>> moved;
  for (const auto &[client, request] : requests)
    moved.emplace_back(client, Packet{Type::Request, false, 0, request.fields});
  auto output = static_cast<NonControllingTransmission &>(*session.non_controlling).move_queue(moved);
  const auto sent = output.upstream.size();
  non_controlling_send(session, std::move(output));
  return sent;
}

namespace {
//------------------------------------------------------------------------------
// Helper: whether the arbitration holds a request of the participant: it transmits or is queued.
bool arbitration_holds(const MediaPlaneController &arbitrator, const std::string &participant) {
  if (arbitrator.owner() == participant) return true;
  const auto queued = arbitrator.queued_requests();
  return std::any_of(queued.begin(), queued.end(),
                     [&](const auto &request) { return request.participant == participant; });
}

//------------------------------------------------------------------------------
// Helper: the temporary identifier a Track Info field ends with: the client behind the adjacent non-controlling
// function (TS 24.581 clause 6.5.4.2 step 1b).
std::optional<std::uint32_t> last_reference(const TrackInfo &track) {
  if (track.references.empty()) return std::nullopt;
  return track.references.back();
}
} // namespace

//------------------------------------------------------------------------------
// At the controlling function, a transmission control message on the leg to a constituent group's non-controlling
// function (TS 24.581 clauses 6.5.4.2 to 6.5.4.5): it names the client behind that function by its Track Info field
// and, in a Transmission Request, by its User ID. The constituent group is one transmission participant of the
// arbitration, so it holds one request of the group at a time: the messages of the client whose request it holds,
// or of any client while it holds none, are the participant's (the Track Info and the user are kept for the answers,
// send_transmission_notice); those of another client meanwhile are handled by link_message_waits. A message ending
// a client's wait (its Transmission Request reaching the arbitration, its Transmission Release or Transmission End
// Request) takes it off the waiting list. Returns false when the message was answered or dropped here.
bool McvideoServer::link_transmission(Leg &leg, const transmission::Packet &packet) {
  using namespace mcx::transmission;
  std::optional<TrackInfo> track;
  std::string user;
  for (const auto &field : packet.fields) {
    if (field.id == static_cast<std::uint8_t>(Field::TrackInfo)) track = read_track_info(field);
    if (field.id == static_cast<std::uint8_t>(Field::UserId)) user = read_user_id(field);
  }
  if (packet.type == Type::Ack) return true;
  if (track && link_message_waits(leg, *leg.session, packet, *track, user)) return false;
  if (track && (packet.type == Type::Request || packet.type == Type::Release || packet.type == Type::EndRequest))
    std::erase_if(leg.link_waiting,
                  [&](const auto &request) { return last_reference(request.track) == last_reference(*track); });
  if (track) leg.link_track = track;
  if (!user.empty()) leg.link_talker = user;
  return true;
}

//------------------------------------------------------------------------------
// As at the controlling MCPTT function (src/mcptt/floor_control.cpp), the constituent group behind a non-controlling
// function is one transmission participant here (LIMITATIONS). While the arbitration holds the request of one client
// behind that function (it transmits, or is queued), a message of another client (another last <Transmission
// Participant Reference>) does not reach the arbitration (local policy): a Transmission Request waits on the leg in
// arrival order and is answered with Transmission Queue Position Info (its place counted after the transmission
// request queue) when its Track Info has queueing (TS 24.581 clause 6.3.5.4.4, queueing negotiated), else with
// Transmission Rejected cause #1 (the same clause without queueing); a Transmission End Request (clause 6.3.5.4.5)
// takes its waiting request away and is answered with a Transmission End Response; a Transmission Release takes it
// away too, unanswered (the non-controlling function acknowledged it, TS 24.581 clause 6.5.5.3.10); a Queue Position
// Request gets its place (254 when it does not wait). Each answer carries the client's Track Info. Other messages are
// dropped. Returns true when the message was handled so.
bool McvideoServer::link_message_waits(Leg &leg, const Session &session, const transmission::Packet &packet,
                                       const TrackInfo &track, const std::string &user) {
  using namespace mcx::transmission;
  const auto &arbitrator = *session.arbitrator;
  if (!leg.link_track || !last_reference(track) || last_reference(track) == last_reference(*leg.link_track) ||
      !arbitration_holds(arbitrator, leg.user))
    return false;
  auto &waiting = leg.link_waiting;
  auto found = std::find_if(waiting.begin(), waiting.end(), [&](const auto &request) {
    return last_reference(request.track) == last_reference(track);
  });
  const auto position = [&] {
    const auto index = static_cast<std::size_t>(found - waiting.begin());
    return static_cast<std::uint8_t>(std::min<std::size_t>(arbitrator.queued_requests().size() + index + 1, 253));
  };
  std::optional<Packet> answer;
  switch (packet.type) {
  case Type::Request: {
    std::uint8_t priority = 0;
    if (const auto *field = find(packet, Field::Priority))
      priority = leg.local.floor_priority ? std::min(read_priority(*field), *leg.local.floor_priority) : 0;
    if (track.queueing != 1 || !leg.local.queueing || !leg.remote || !leg.remote->queueing) {
      answer = Packet{Type::Rejected, false, 0, {reject_cause_field(1)}};
    } else {
      if (found == waiting.end())
        found = waiting.insert(waiting.end(), Leg::LinkWaiting{track, user, priority});
      else
        *found = Leg::LinkWaiting{track, user, priority};
      answer = Packet{Type::QueuePositionInfo, false, 0, {queue_info_field(position(), priority)}};
    }
    break;
  }
  case Type::EndRequest:
    if (found != waiting.end()) waiting.erase(found);
    answer = Packet{Type::EndResponse, false, 0, transmitter_fields(leg.session)};
    break;
  case Type::Release:
    if (found != waiting.end()) waiting.erase(found);
    break;
  case Type::QueuePositionRequest:
    answer = Packet{Type::QueuePositionInfo,
                    false,
                    0,
                    {found == waiting.end() ? queue_info_field(254, 0) // TS 24.581 clause 9.2.3.4: not queued
                                            : queue_info_field(position(), found->priority)}};
    break;
  default: break;
  }
  if (answer && leg.remote) {
    answer->ssrc = leg.remote->floor_ssrc;
    answer->fields.push_back(track_info_field(track));
    send_transmission(*answer, leg);
  }
  event("constituent_transmission_request_waiting", {{"group_id", leg.user},
                                                     {"user_id", user},
                                                     {"type", static_cast<int>(packet.type)},
                                                     {"waiting", waiting.size()},
                                                     {"session_uri", session.uri}});
  return true;
}

//------------------------------------------------------------------------------
// A release on the leg to a non-controlling function that leaves the arbitration without a request of the
// constituent group while another client behind it waits: the next one asks at once (link_next_waiting), so the leg
// gets no Transmission Idle, which would take that client out of 'U: queued transmission' before its grant (the
// non-controlling function sends it to every client and empties its passive queue, TS 24.581 clause 6.5.4.8).
void McvideoServer::link_release(Leg &leg, std::vector<FloorNotice> &released) {
  if (leg.link_waiting.empty() || arbitration_holds(*leg.session->arbitrator, leg.user)) return;
  std::erase_if(released, [&](const FloorNotice &notice) {
    return notice.recipient == leg.user && notice.kind == FloorNoticeKind::Idle;
  });
}

//------------------------------------------------------------------------------
// The next request waiting behind another client of the same non-controlling function (link_message_waits) goes to
// the arbitration once it holds no request of the constituent group any more; one the arbitration rejects at once
// lets the next one ask.
void McvideoServer::link_next_waiting(Leg &leg, const std::shared_ptr<Session> &session) {
  while (!leg.link_waiting.empty() && !arbitration_holds(*session->arbitrator, leg.user) && current_session(session)) {
    auto next = leg.link_waiting.front();
    leg.link_waiting.erase(leg.link_waiting.begin());
    leg.link_track = next.track;
    if (!next.user.empty()) leg.link_talker = next.user;
    event("constituent_transmission_request_resumed", {{"group_id", leg.user},
                                                       {"user_id", next.user},
                                                       {"waiting", leg.link_waiting.size()},
                                                       {"session_uri", session->uri}});
    transmission_request(leg, session, next.priority);
  }
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.8.4 step 1a ii, applied to MCVideo (create_group_session): the implicit Transmission
// Request of the initiator of a temporary group session (TS 24.281 clause 6.4, accepted in the answer to its INVITE,
// TS 24.581 clause 14.3.5) takes part in the selection when 'G: Initialising' is left, with the pre-emption of its
// emergency or imminent peril state (as a Transmission Request, transmission_packet).
std::optional<InitiatorFloorRequest> McvideoServer::initiator_floor_request(Leg &leg,
                                                                            const std::shared_ptr<Session> &session) {
  if (session->no_media_control || !leg.remote || !leg.local.implicit_request) return std::nullopt;
  const auto &state = call_priority(*session);
  const bool emergency = state.emergency_users.contains(leg.user);
  const bool imminent = !state.emergency && state.imminent_users.contains(leg.user);
  event("transmission_requested", {{"user_id", leg.user}, {"implicit", true}, {"initialising", true}});
  return InitiatorFloorRequest{leg.user, 0, static_cast<std::uint8_t>(emergency ? 3 : imminent ? 2 : 0)};
}

} // namespace mcx
