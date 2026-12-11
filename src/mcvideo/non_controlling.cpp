//
// OpenMCS Licence Information : AGPL-3.0-or-later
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
// At the controlling function, a transmission control message on the leg to a constituent group's non-controlling
// function (TS 24.581 clauses 6.5.4.2 to 6.5.4.5): it names the client behind that function by its Track Info field
// and, in a Transmission Request, by its User ID. The constituent group is one transmission participant of the
// arbitration, so one client of it has a request granted or queued at a time: that client's messages are the
// participant's (the Track Info and the user are kept for the answers, send_transmission_notice). A message of
// another client of the group meanwhile is answered here, returning its own Track Info: a Transmission Request with
// Transmission Rejected, cause #255 (other reason, clause 9.2.6.2); a Transmission End Request with Transmission End
// Response; anything else is dropped. Returns false when the message was answered or dropped here.
bool McvideoServer::link_transmission(Leg &leg, const transmission::Packet &packet) {
  using namespace mcx::transmission;
  std::optional<TrackInfo> track;
  std::string user;
  for (const auto &field : packet.fields) {
    if (field.id == static_cast<std::uint8_t>(Field::TrackInfo)) track = read_track_info(field);
    if (field.id == static_cast<std::uint8_t>(Field::UserId)) user = read_user_id(field);
  }
  if (packet.type == Type::Ack) return true;
  auto &arbitrator = *leg.session->arbitrator;
  // The participant is engaged for a client while its request is granted or queued.
  const bool engaged = arbitrator.owner() == leg.user || arbitrator.queue_position(leg.user).queue_position != 254;
  const bool same_client = !track || !leg.link_track || track->references == leg.link_track->references;
  if (engaged && !same_client) {
    std::vector<FloorField> fields;
    if (packet.type == Type::Request) fields.push_back(reject_cause_field(255));
    fields.push_back(track_info_field(*track));
    if (packet.type == Type::Request)
      send_transmission({Type::Rejected, false, leg.remote->floor_ssrc, std::move(fields)}, leg);
    else if (packet.type == Type::EndRequest)
      send_transmission({Type::EndResponse, false, leg.remote->floor_ssrc, std::move(fields)}, leg);
    event("constituent_transmission_refused", {{"group_id", leg.user},
                                               {"user_id", user},
                                               {"type", static_cast<int>(packet.type)},
                                               {"session_uri", leg.session->uri}});
    return false;
  }
  if (track) leg.link_track = track;
  if (!user.empty()) leg.link_talker = user;
  return true;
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
