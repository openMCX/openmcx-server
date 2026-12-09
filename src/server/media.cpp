//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// Media relay of audio (TS 24.380 clause 6.3, floor control; TS 24.581 clause 6.3, transmission control), with one
// copy over the MBMS subchannel of the conversation for the participants listening to it (TS 24.380 clause
// 10.2.3.5, src/server/mbms.cpp). The MCVideo server relays the video (src/mcvideo/video_media.cpp).
//
// Specifications: TS 24.380 V19.2.0 (Rel-19), TS 24.581 V19.2.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19).

#include "server.hpp"

#include <arpa/inet.h>
#include <array>
#include <utility>

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.3.4.4.5 and 6.3.5.5.6: RTP media from the floor participant in 'U: permitted' is
// forwarded to the other participants; media from any other participant is dropped and revoked (clauses 6.3.5.3.8
// and 6.3.5.4.6).
void McServer::audio_packet(Leg &leg, const Datagram &datagram) {
  const auto session = leg.session;
  if (session->non_controlling) return non_controlling_audio(leg, datagram); // TS 24.380 clauses 6.5.4.12, 6.5.4.13
  // Without floor control both parties speak at once (TS 24.379 clause 11.1.2).
  const bool open = session->no_media_control;
  // RFC 4961 (media.latching): protected media (SRTP under a key this server does not hold) latches only from the
  // address the media plane control channel latched to.
  const auto source =
      eligible(leg) ? latch_check(leg, LatchStream::media, datagram, leg.local.protected_media) : LatchVerdict::refused;
  if (source == LatchVerdict::refused) {
    status_["media_dropped"] = status_.value("media_dropped", 0u) + 1;
    return;
  }
  if (leg.latch.enabled &&
      media_keepalive(leg, LatchStream::media, datagram, leg.remote->payload_type, open ? leg.remote->audio_ssrc : 0))
    return;
  if (!open && session->arbitrator->owner() != leg.user) {
    status_["media_dropped"] = status_.value("media_dropped", 0u) + 1;
    if (datagram.bytes.size() > 12 && source == LatchVerdict::peer) unpermitted_media(leg); // RTP media with payload
    return;
  }
  auto packet = decode_rtp(datagram.bytes);

  // Under floor control the SSRC of the Floor Granted; without it, the one the
  // party's SDP announced, if it announced one.
  const bool ssrc_ok =
      open ? !leg.remote->audio_ssrc || packet.ssrc == leg.remote->audio_ssrc : packet.ssrc == leg.audio_ssrc;
  if (!ssrc_ok || packet.payload_type != leg.remote->payload_type) throw std::runtime_error("RTP negotiation mismatch");
  // RFC 4961 (media.latching): a candidate whose SSRC nothing told this server has passed no check: not latched.
  if (source == LatchVerdict::candidate && open && !leg.remote->audio_ssrc) {
    status_["media_dropped"] = status_.value("media_dropped", 0u) + 1;
    return;
  }
  latch_source(leg, LatchStream::media, datagram);
  session->last_media = monotonic_ms();
  if (!open) session->arbitrator->media_received(leg.user, session->last_media);
  if (leg.floor_retries) leg.floor_retries->cancel(FloorType::Granted);
  // TS 24.380 clause 10.2.3.5: the participants listening to the conversation's MBMS subchannel share one copy sent
  // over it; the others get theirs by unicast (its NOTE).
  const auto *subchannel = mbms_conversation_start(*session);
  bool multicast_sent = false;
  if (leg.local.protected_media) {
    if (datagram.bytes.size() < 40) throw std::runtime_error("truncated protected media");
    for (auto &[id, dst] : legs_) {
      if (dst.get() == &leg || dst->session != session || !eligible(*dst, true)) continue;
      if (!dst->local.protected_media || dst->remote->payload_type != leg.remote->payload_type ||
          dst->remote->octet_aligned != leg.remote->octet_aligned)
        throw std::runtime_error("protected media profile mismatch");
      if (subchannel && multicast_leg(*dst)) {
        // The SRTP of a group call is protected with the group's GMK (TS 33.180 clause 7.4.2), the same for every
        // receiver: one copy serves them all.
        if (!std::exchange(multicast_sent, true)) send_subchannel(datagram.bytes, *session);
        continue;
      }
      if (send_to_peer(*dst, LatchStream::media, datagram.bytes))
        status_["media_forwarded"] = status_.value("media_forwarded", 0u) + 1;
    }
    return;
  }
  const auto payload = packet.payload;
  (void)unpack_amr_wb(payload, leg.remote->octet_aligned); // malformed speech is refused even with no receiver
  for (auto &[id, dst] : legs_) {
    if (dst.get() == &leg || dst->session != session || !eligible(*dst, true)) continue;
    if (subchannel && multicast_leg(*dst)) {
      if (std::exchange(multicast_sent, true)) continue;
      packet.payload_type = mbms_->payload_type;
      packet.payload = relay_payload(payload, RtpCodec::amr_wb, leg.remote->octet_aligned, mbms_->octet_aligned);
      send_subchannel(encode_rtp(packet), *session);
      continue;
    }
    packet.payload_type = dst->remote->payload_type;
    packet.payload = relay_payload(payload, RtpCodec::amr_wb, leg.remote->octet_aligned, dst->remote->octet_aligned);
    if (send_to_peer(*dst, LatchStream::media, encode_rtp(packet)))
      status_["media_forwarded"] = status_.value("media_forwarded", 0u) + 1;
  }
}

//------------------------------------------------------------------------------
// RFC 4961 (media.latching): the SDP address and port of one of a leg's streams.
std::pair<const std::string &, std::uint16_t> McServer::sdp_peer(const Leg &leg, LatchStream stream) {
  if (stream == LatchStream::control) return {leg.remote->floor_address, leg.remote->floor_port};
  if (stream == LatchStream::video) return {leg.remote->address, leg.remote->video ? leg.remote->video->port : 0};
  return {leg.remote->address, leg.remote->audio_port};
}

//------------------------------------------------------------------------------
// RFC 4961 (media.latching): the source check of a packet on a leg's stream (MediaLatch::check).
LatchVerdict McServer::latch_check(const Leg &leg, LatchStream stream, const Datagram &datagram,
                                   bool needs_control) const {
  if (!leg.remote) return LatchVerdict::refused;
  // RFC 8445 section 12: a leg over a pre-established session whose ICE completed takes the packets of the selected
  // pair (behind a NAT the client's mapped address, which is not the SDP's), as it sends to it (send_to_peer).
  if (const auto selected = pre_session_ice_peer(leg.pre_session, stream)) {
    std::array<char, INET_ADDRSTRLEN> host{};
    inet_ntop(AF_INET, &datagram.source.sin_addr, host.data(), host.size());
    if (selected->first == host.data() && selected->second == ntohs(datagram.source.sin_port)) return LatchVerdict::peer;
  }
  const auto [address, port] = sdp_peer(leg, stream);
  return leg.latch.check(stream, datagram.source, address, port, needs_control);
}

//------------------------------------------------------------------------------
// RFC 4961 (media.latching): a packet that passed the stream's checks latches the stream to its source, once per
// negotiated SDP; the event names the address.
void McServer::latch_source(Leg &leg, LatchStream stream, const Datagram &datagram) {
  if (!leg.latch.enabled || !leg.latch.latch(stream, datagram.source)) return;
  static constexpr const char *names[] = {"media", "control", "video"};
  const auto &latched = leg.latch.at(stream);
  status_["media_latched"] = status_.value("media_latched", 0u) + 1;
  event("media_latched", {{"user_id", leg.user},
                          {"stream", names[static_cast<int>(stream)]},
                          {"address", latched.address},
                          {"port", latched.host_port},
                          {"sdp_address", sdp_peer(leg, stream).first},
                          {"sdp_port", sdp_peer(leg, stream).second}});
}

//------------------------------------------------------------------------------
// RFC 6263 section 4.6 (media.latching): a client's RTP keepalive on its media or video stream (the fixed header
// only, with a payload type that is not the stream's) opens its NAT binding and is not media: true when the packet
// is one. No key authenticates it, so it latches the stream only from the address the media plane control channel
// latched to (MediaLatch::check) or, in a session without media plane control, with the SSRC of the client's SDP.
bool McServer::media_keepalive(Leg &leg, LatchStream stream, const Datagram &datagram, std::uint8_t payload_type,
                               std::uint32_t sdp_ssrc) {
  if (!is_rtp_keepalive(datagram.bytes.data(), datagram.bytes.size(), payload_type)) return false;
  status_["media_keepalives"] = status_.value("media_keepalives", 0u) + 1;
  const bool controlled = leg.remote->control != MediaControl::none;
  if (controlled ? leg.latch.at(LatchStream::control).latched
                 : sdp_ssrc && wire_ssrc(datagram.bytes, false) == sdp_ssrc)
    latch_source(leg, stream, datagram);
  return true;
}

//------------------------------------------------------------------------------
// RFC 4961 (media.latching): a packet to the peer of a leg's stream (MediaLatch::destination); none before the stream
// has one (an SDP address other than the client's, not latched yet): counted, false.
bool McServer::send_to_peer(Leg &leg, LatchStream stream, std::span<const std::uint8_t> bytes) {
  auto &socket = stream == LatchStream::control ? leg.floor : stream == LatchStream::video ? leg.video : leg.audio;
  if (!socket || !leg.remote) return false;
  // RFC 8445 section 12: a call over a pre-established session whose ICE completed sends to the selected pair.
  if (const auto selected = pre_session_ice_peer(leg.pre_session, stream)) {
    socket->send(bytes, selected->first, selected->second);
    return true;
  }
  const auto [address, port] = sdp_peer(leg, stream);
  const auto peer = leg.latch.destination(stream, address, port);
  if (!peer) {
    status_["media_unlatched_dropped"] = status_.value("media_unlatched_dropped", 0u) + 1;
    return false;
  }
  socket->send(bytes, peer->first, peer->second);
  return true;
}

//------------------------------------------------------------------------------
// RFC 8445 sections 8.1.1 and 12 (TS 24.379 clause 4.9): the remote address of the pair ICE selected for a stream of
// the pre-established session a leg's call is over, once the session's ICE completed (speech: RTP component 1;
// control: the media plane control channel); nullopt otherwise (no such session, no ICE, not completed, video). With
// host candidates on both sides it is the SDP's address; behind a NAT, the client's mapped address (peer reflexive).
std::optional<std::pair<std::string, std::uint16_t>> McServer::pre_session_ice_peer(const std::string &pre_session,
                                                                                    LatchStream stream) const {
  if (pre_session.empty() || stream == LatchStream::video) return std::nullopt;
  const auto found = pre_sessions_.find(pre_session);
  if (found == pre_sessions_.end() || !found->second->ice || found->second->ice->state() != IceState::Completed)
    return std::nullopt;
  return found->second->ice->selected(stream == LatchStream::control ? IceStream::Control : IceStream::Audio, 1);
}

//------------------------------------------------------------------------------
// RFC 4961 (media.latching): the latching of a client's leg after an SDP offer or answer: on with the option, for a
// client's leg (not a link between two functions, a user a peer server relays, nor a call over a pre-established
// session, whose addresses ICE gives). The SDP address is trusted when it is the configured device host of the user
// (validate_remote) or, without one, when the SIP core checked it; where the configuration names a host the streams
// latch only to its address. A stream whose SDP address or port changed latches again.
void McServer::reset_latch(Leg &leg, const MediaDescription &media) {
  bool on = media_latching() && !leg.function_link && leg.pre_session.empty();
  if (on)
    if (const auto *served = by_id(leg.user); served && !served->peer.empty()) on = false;
  std::optional<in_addr_t> required;
  bool trusted = true;
  if (on) {
    const auto host = client_media_host(leg.user);
    in_addr parsed{};
    if (!host.empty() && inet_pton(AF_INET, host.c_str(), &parsed) == 1) required = parsed.s_addr;
    trusted = host.empty() ? cfg_.at("sip").value("core_checks_media_address", false) : media.address == host;
  }
  std::array<bool, 3> keep{};
  if (leg.remote) {
    keep[0] = leg.remote->address == media.address && leg.remote->audio_port == media.audio_port;
    keep[1] = leg.remote->floor_address == media.floor_address && leg.remote->floor_port == media.floor_port;
    keep[2] = leg.remote->address == media.address && leg.remote->video && media.video &&
              leg.remote->video->port == media.video->port;
  }
  leg.latch.reset(on, trusted, required, keep);
}

//------------------------------------------------------------------------------
// Helper: the address of the device host the configuration names for a user ("peers"), or empty.
std::string McServer::client_media_host(const std::string &user) const {
  const auto &peers = cfg_.at("peers");
  return peers.contains(user) ? address_of(peers.at(user)) : std::string{};
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.3.5.4.6 and 6.3.5.3.8 (TS 24.581 clauses 6.3.5.4.6 and 6.3.5.3.8): RTP media from a
// participant without permission is not forwarded (the caller drops it). While another participant has the floor,
// or after this participant's own Floor Release while the floor is idle, it gets a Floor Revoke (Transmission
// Revoke) with cause #3 (No permission to send a Media Burst) and enters 'U: not permitted but sends media'
// (clause 6.3.5.7.2), with T8 (TS 24.581: T3) started.
void McServer::unpermitted_media(Leg &leg) {
  const auto now = monotonic_ms();
  if (leg.sends_without_permission) {
    leg.unpermitted_media_ms = now;
    return;
  }
  if (!leg.session->arbitrator->owner() && !leg.released_floor) return;
  leg.sends_without_permission = true;
  leg.unpermitted_revoke_ms = leg.unpermitted_media_ms = now;
  send_notice(leg, {FloorNoticeKind::Revoke, leg.user, leg.user, 3});
  event("unpermitted_media_revoked", {{"user_id", leg.user}, {"session_uri", leg.session->uri}});
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.5.7.3 (TS 24.581 clause 6.3.5.7.3): on T8 (Floor Revoke; TS 24.581: T3) expiry the Floor
// Revoke with cause #3 is sent again and T8 restarted. How often and when to give up is an implementation option
// (clause 6.3.5.7.3 NOTE): it is sent again only while the participant still sends media.
void McServer::unpermitted_media_tick(const Session &session, std::uint64_t now) {
  std::optional<std::uint64_t> t8;
  for (const auto &leg : session_legs(session)) {
    if (!leg->sends_without_permission) continue;
    if (!t8) t8 = std::max<std::uint64_t>(floor_options().revoke_retry_ms, 1);
    if (now - leg->unpermitted_revoke_ms < *t8) continue;
    const bool still_sending = leg->unpermitted_media_ms > leg->unpermitted_revoke_ms;
    leg->unpermitted_revoke_ms = now;
    if (still_sending) send_notice(*leg, {FloorNoticeKind::Revoke, leg->user, leg->user, 3});
  }
}

} // namespace mcx
