//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MCPTT server: its construction and the MCPTT-only rules of the shared core's service hooks: the SDP of an
// MCPTT call, its implicit floor request, the direction of an ambient listening call and the subject of an access
// token (members of McpttServer).
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19), TS 23.280 V19.10.1 (Rel-19),
// TS 33.180 V19.4.0 (Rel-19), TS 29.283.

#include "mcptt_server.hpp"

#include "implicit_floor.hpp"

#include <algorithm>
#include <set>
#include <utility>

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.379: construct the MCPTT server on the shared core with the MCPTT service profile; it reads user profiles
// over MCPTT-2 (TS 23.379 clause 7.5.2.3, TS 29.283), so it needs "diameter_config".
McpttServer::McpttServer(Json cfg, bool disable_tls) : McServer(mcptt_service, std::move(cfg), disable_tls) {
  if (!diameter_) throw std::runtime_error("an MCPTT server needs diameter_config (MCPTT-2)");
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.2.1 and 11.1.2: an MCPTT call has floor control and no video; a private call may have no
// floor control (uncontrolled_allowed). An "mc_implicit_request" is no reason to refuse an offer: where it is no
// implicit floor request, the INVITE "shall be regarded as received without an implicit floor request" (TS 24.379
// clause 6.4; accept_implicit_floor_request).
void McpttServer::check_service_media(const MediaDescription &media, bool uncontrolled_allowed) const {
  if (media.video.has_value() || media.control == MediaControl::transmission)
    throw std::runtime_error("media of another MC service");
  if (media.control == MediaControl::none && !uncontrolled_allowed)
    throw std::runtime_error("call requires floor control");
  // TS 24.380 clause 14.2.7: a media plane control channel without "mc_floor_ssrc" (no multiplexing) is accepted:
  // each leg has its own floor control port, and the user's SSRC is learned from its first message (floor_packet).
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.4 with TS 24.380 clauses 14.3.5 and 14.3.6: the answer to the initial INVITE of a client
// that initiates the call (initiates) accepts its implicit floor request and returns the SSRC of its speech in
// "mc_ssrc" (initial_answer_media). The floor is granted with Floor Granted once the leg is active
// (initial_service_state), or by "mc_granted" in the 200 (OK) when configured (grant_implicit_in_answer).
void McpttServer::accept_implicit_floor_request(Leg &leg, const MediaDescription &remote, bool initiates) {
  leg.implicit_floor =
      implicit_floor_accepted(remote.implicit_request, initiates, leg.local.control == MediaControl::floor);
  leg.implicit_audio_ssrc = 0;
  if (!leg.implicit_floor) return;
  std::set<std::uint32_t> in_use;
  for (const auto &[dialog, other] : legs_) {
    in_use.insert(other->audio_ssrc);
    if (other->implicit_audio_ssrc) in_use.insert(other->implicit_audio_ssrc);
  }
  leg.implicit_audio_ssrc = implicit_audio_ssrc(remote.audio_ssrc, in_use, random_ssrc);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.5.2.2 items 1 and 3 (clause 6.3.4.2.2 step 3a-i for a new call): once the leg of a client
// whose implicit floor request was accepted is active, the request is processed as a Floor Request (clause
// 6.3.4.3.3); with another participant sending media it is queued (queueing negotiated) or answered with Floor
// Taken by the core (not negotiated). Returns true when the leg has been told its state. The request is processed
// once: the flag is cleared.
bool McpttServer::initial_service_state(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session) {
  if (session->no_media_control || !leg->remote || !std::exchange(leg->implicit_floor, false)) return false;
  auto &arbitrator = *session->arbitrator;
  const auto owner = arbitrator.owner();
  const bool queueing = leg->local.queueing && leg->remote->queueing;
  const auto outcome = implicit_floor_outcome(owner && *owner != leg->user, queueing);
  if (outcome == ImplicitFloorOutcome::taken) return false; // item 3c: Floor Taken (initial_floor_state)

  // Item 3b i: the negotiated maximum priority (floor_request takes the lowest of the given one, the negotiated
  // "mc_priority" and the member's <user-priority>); a Floor Request without a Floor Priority field otherwise.
  constexpr std::uint8_t negotiated_maximum = 255;
  floor_request(*leg, session, arbitrator, outcome == ImplicitFloorOutcome::queue ? negotiated_maximum : 0, true);
  return true;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 14.3.4 (local policy, mcptt.implicit_grant_in_answer; implicit_grant_in_answer): the 200 (OK) to the
// initial INVITE whose offer has "mc_granted" grants the accepted implicit floor request when the floor is free. The
// request is processed now, as if a Floor Request was received (clauses 6.3.4.2.2 step 3b and 6.3.5.2.2 item 1:
// 'G: Floor Taken' and 'U: permitted'; the other participants get Floor Taken, T1 starts, clause 6.3.4.4.2), with no
// Floor Granted message (the "mc_granted" of the answer is the grant, the T1 row of clause 12: "Transmission of either
// a SIP message that includes an optional "mc_granted" fmtp attribute, or a Floor Granted message"). The answer's
// "mc_ssrc" is the Audio SSRC the grant assigns (clause 14.3.6: the server's own value when the offer had none). A
// request the floor control server does not grant at once (a receive-only participant) is left to be processed
// once the leg is active, as without the option, and the answer has no "mc_granted" (clause 14.3.4: "shall not
// include").
void McpttServer::grant_implicit_in_answer(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session,
                                           SipResponse &response) {
  if (!response.local_media || !leg->remote || session->no_media_control || !session->arbitrator) return;
  auto &arbitrator = *session->arbitrator;
  const bool floor_free = !arbitrator.owner() && arbitrator.state() != FloorState::Initialising;
  if (!implicit_grant_in_answer(cfg_.at(svc_.name).value("implicit_grant_in_answer", false), leg->implicit_floor,
                                leg->remote->granted, session->temporary_group || session->floor_initialising,
                                !session->ambient.empty(), !leg->pre_session.empty(), floor_free))
    return;
  leg->implicit_floor = false;
  leg->granted_by_answer = true;
  floor_request(*leg, session, arbitrator, 0, true);
  if (arbitrator.owner() != leg->user) {
    leg->granted_by_answer = false;
    leg->implicit_floor = true;
    return;
  }
  response.local_media->granted = true;
  response.local_media->granted_audio_ssrc = leg->audio_ssrc;
  event("floor_granted_in_answer",
        {{"user_id", leg->user}, {"session_uri", session->uri}, {"audio_ssrc", leg->audio_ssrc}});
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.3.4.3.6 and 6.3.4.4.12 ("R: Implicit floor request", an upgrade to an emergency or imminent
// peril call accepted with "mc_implicit_request", priority_answer_media): with nobody sending media and the requester
// alone in the call, Floor Deny with cause #3 (Only one participant); otherwise the request of the upgraded
// participant, arbitrated as a Floor Request without a Floor Priority field, with the pre-emption of
// its emergency or imminent peril state (floor_request): Floor Granted in 'G: Floor Idle' (clause 6.3.4.3.6 item 3),
// a Floor Revoke with cause #4 to the participant sending media and the request in front of the queue in 'G: Floor
// Taken' (clause 6.3.4.4.12; Floor Queue Position Info when queueing is negotiated), and Floor Granted again to a
// requester that already has the floor. The request is processed once: the flag is cleared.
void McpttServer::upgrade_floor_request(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session) {
  if (session->no_media_control || !leg->remote || !std::exchange(leg->implicit_floor, false)) return;
  auto &arbitrator = *session->arbitrator;
  const auto owner = arbitrator.owner();
  if (owner == leg->user) leg->implicit_audio_ssrc = 0; // the grant keeps the SSRC the answer returned
  const auto participants = static_cast<std::size_t>(std::count_if(legs_.begin(), legs_.end(), [&](const auto &entry) {
    return entry.second->session == session && entry.second->active;
  }));
  if (upgrade_floor_outcome(participants, owner.has_value()) == UpgradeFloorOutcome::deny_only_participant) {
    leg->implicit_audio_ssrc = 0;
    send_notice(*leg, {FloorNoticeKind::Denied, leg->user, "", 3});
    event("floor_denied_only_participant", {{"user_id", leg->user}, {"session_uri", session->uri}});
    return;
  }
  floor_request(*leg, session, arbitrator, 0);
}

//------------------------------------------------------------------------------
// TS 24.379 clause 11.1.6.3.1.1 step 9 and clause 6.2.1 step 2c: the speech of an ambient listening call is
// offered recvonly (remote-init) or sendonly (local-init).
std::optional<std::string> McpttServer::ambient_direction_refusal(const MediaDescription &media,
                                                                  const std::string &type) const {
  if (media.direction != (type == "remote-init" ? "recvonly" : "sendonly"))
    return "ambient listening SDP direction does not match the ambient listening type";
  return std::nullopt;
}

//------------------------------------------------------------------------------
// OpenMCS: the subject of an access token of OpenMCS's IdMS is the MCPTT ID.
bool McpttServer::token_subject_valid(const Json &claims) const {
  return claims.value("sub", "") == claims.value(svc_.id_claim, "");
}

} // namespace mcx
