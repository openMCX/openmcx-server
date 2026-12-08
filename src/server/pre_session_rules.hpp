//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// Which procedure a re-INVITE in the dialog of a pre-established session belongs to, the SDP answer to a call's
// re-INVITE sent in it, and the dialog a priority state change reaches a participant of a call over such a session
// in; whether a call announces a private call transfer, and whether the REFER of such a call over a session waits for
// the call's answer. Used by the MCPTT server (McServer, pre_session.cpp, private_call.cpp and priority.cpp); free of
// server state, so that the unit tests reach them.
//
// With separate controlling servers (pre_session_split.cpp): how a call the controlling function offers reaches the
// client of a session, the SDP answer the participating function gives for it, and the floor control SSRC of the
// messages it passes from the client to the controlling function.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19).
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace mcx {

//------------------------------------------------------------------------------
// What a re-INVITE in a pre-established session's dialog asks for.
enum class PreSessionReinvite {
  // TS 24.379 clause 8.3.2.1: a modification of the session (its media, e.g. the implicit floor request).
  session_modification,
  // TS 24.379 clauses 10.1.1.3.1.3, 10.1.2.3.1.2 and 11.1.1.3.1.3 ("This clause covers both on-demand session and
  // pre-established sessions"): a request of the call over the session, with the MC service information of the
  // client's procedure: the cancel of the in-progress emergency (clause 10.1.1.2.1.4 NOTE 2: "The SIP re-INVITE request
  // can be sent within an on-demand session or a pre-established session") or imminent peril state (clause
  // 10.1.1.2.1.5), or an upgrade (clauses 10.1.1.2.1.3, 6.3.2.1.8.5). It goes to the controlling function as the
  // re-INVITE of the call (clause 6.3.2.1.9), not to the session.
  call_request,
};

//------------------------------------------------------------------------------
// A re-INVITE with an application/vnd.3gpp.mcptt-info+xml body (service_info) while a call is over the session
// (call_over_session) is the call's; anything else modifies the session. Outside a call the client cancels the
// group's state by SIP MESSAGE (clause 10.1.1.2.1.4: "otherwise generate a SIP MESSAGE request ... clause 12.1.1.5"),
// so a re-INVITE then is the session's.
inline PreSessionReinvite pre_session_reinvite_kind(bool call_over_session, bool service_info) {
  return call_over_session && service_info ? PreSessionReinvite::call_request
                                           : PreSessionReinvite::session_modification;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 8.3.2.1 and 8.3.2.2: the media of a pre-established session change by its modification only. The
// peer's SDP of an offer and answer completed in the session's dialog (SipCallbacks::on_media) while a call is over
// the session (call_over_session) is not the session's: it is the offer of a request of the call (its hold or resume,
// RFC 5359 section 2.1 with TS 24.379 clause 11.1.8.2.3, its priority change or transfer announcement, clause
// 11.1.1.3.1.3: pre_session_reinvite_kind) or the answer to this function's re-INVITE for the call (clauses
// 6.3.2.2.6.3 and 6.3.3.1.6), and the next call over the session starts from the media the session was set up with
// (clause 6.3.2.1.1.2); the offer of a modification during a call is taken where it is accepted (clause 8.3.2.1 step
// 2). Outside a call it is the answer to this function's modification (clause 8.3.2.2), the session's from then on.
inline bool pre_session_takes_answered_media(bool call_over_session) { return !call_over_session; }

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.2.1.5.2 (an SDP answer based on the session's) with clause 6.3.2.1.1.2 NOTE 2 (the media as
// negotiated for the session): the SDP answer to a call's re-INVITE in the session's dialog (session: the session's
// media), with what the controlling function's answer to it (call) says of this request: the floor priority it
// negotiated (TS 24.380 clause 14.3.3) and, for the implicit floor request of an upgrade to an emergency or imminent
// peril call (TS 24.379 clause 6.4, clauses 10.1.1.2.1.3 step 7 and 11.1.1.2.1.5 "cover both on-demand session and
// pre-established sessions"), its acceptance: "mc_implicit_request" (TS 24.380 clause 14.3.5: "in responses to the
// SIP request"), "mc_ssrc" (clause 14.3.6) and "mc_granted" (clause 14.3.4). The session's own implicit floor
// request (clause 8.2.2: for the calls the session is used for) is not this request's: without the controlling
// function's acceptance the answer has none (a cancellation, or an upgrade without the attribute). The direction is
// the call's (RFC 3264 section 6.1: "recvonly" answers the "sendonly" of a hold, RFC 5359 section 2.1), which the
// session's own media do not have. Media: the server's MediaDescription (a template, so that this header needs none
// of its dependencies).
template <typename Media> Media pre_session_call_answer(Media session, const std::optional<Media> &call) {
  if (call) session.direction = call->direction;
  session.implicit_request = call && call->implicit_request;
  session.granted = call && call->granted;
  session.granted_audio_ssrc = call ? call->granted_audio_ssrc : 0;
  if (call) session.floor_priority = call->floor_priority;
  return session;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.3.3.1.6 and 10.1.1.3.6 (the participating function sends the re-INVITE towards the client), with
// clause 6.3.2.2.5.3: a participant whose call came over its pre-established session (by Connect, TS 24.380 clause
// 9.3.2.3.3) has no SIP dialog of the call; the only dialog with its client is the session's, which a priority state
// change of the call goes in (as clause 6.3.2.1.8.5 does for the originator). Otherwise the leg's own dialog.
inline const std::string &priority_reinvite_dialog(const std::string &leg_dialog,
                                                   const std::string &pre_session_dialog) {
  return pre_session_dialog.empty() ? leg_dialog : pre_session_dialog;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 11.1.8.2.3 steps 2 a) i) and 3 a) i), annex F.1.3 ac): a call (or re-INVITE) whose MCPTT-Info has
// <transfer-announced-ind> "true" announces a private call transfer; "false" or none does not. Info: McpttInfo.
template <typename Info> bool transfer_announced(const Info &info) {
  const auto found = info.service.find("transfer-announced-ind");
  return found != info.service.end() && found->second == "true";
}

//------------------------------------------------------------------------------
// TS 24.379 clause 11.1.8.2.3 step 2 b) over a pre-established session: the 200 (OK) "received for the MCPTT call" is
// the REFER's, which so waits for the call's answer (as clause 11.1.1.3.1.2 step 15 has it for a call to a functional
// alias) when the REFER's entry is a private call announcing a transfer, to carry the target's <replaces-header-value>.
template <typename Info> bool pre_session_refer_waits(const Info &entry) {
  return entry.session_type == "private" && transfer_announced(entry);
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.3.2.2.5.3 and 6.3.2.2.6.3 (step 1 of each): how the controlling function's INVITE reaches the
// invited client of a free pre-established session. An emergency or imminent peril call, or a Priv-Answer-Mode, is an
// on-demand INVITE with a Replaces naming the session (replaces); otherwise automatic commencement is the Connect
// with the 200 (OK) "Unconfirmed" sent at once (clause 6.3.2.2.5.3 steps 2 to 7), manual commencement a re-INVITE in
// the session's dialog whose 200 (OK) gives the Connect and the 200 (OK) to the controlling function (clause
// 6.3.2.2.6.3 steps 2 to 6).
enum class PreSessionOffer { replaces, automatic, manual };

inline PreSessionOffer pre_session_offer_kind(bool priority_call, bool priv_answer_mode, bool manual) {
  if (priority_call || priv_answer_mode) return PreSessionOffer::replaces;
  return manual ? PreSessionOffer::manual : PreSessionOffer::automatic;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.2.2.5.3 step 3 (and 6.3.2.2.6.3 step 4): the SDP answer to the controlling function's offer
// "based on the SDP negotiated during the pre-established session establishment and SDP offer received": the offer's
// media (codec, floor control, floor priority, queueing and protection, which the controlling function holds its
// answer to), at this function's addresses and ports (ports: the session's), with the client's speech SSRC and the
// floor control SSRC the client offered for the session ("mc_floor_ssrc", TS 24.380 clause 14.3.8: the SSRC the
// controlling function sends floor control with, which the client expects in the session's messages); no ICE (RFC
// 8839: between the servers), no implicit floor request or grant of this side, and no key management (the offer's
// I_MESSAGE is the caller's, TS 33.180 clause 7.3). Media: the server's MediaDescription.
template <typename Media> Media pre_session_relay_answer(Media offer, const Media &session, const Media &ports) {
  offer.address = offer.floor_address = ports.address;
  offer.audio_port = ports.audio_port;
  offer.rtcp_port = ports.rtcp_port;
  offer.floor_port = ports.floor_port;
  if (offer.floor_ssrc) offer.floor_ssrc = session.floor_ssrc;
  offer.audio_ssrc = session.audio_ssrc;
  offer.ice.reset();
  offer.implicit_request = offer.granted = false;
  offer.granted_audio_ssrc = 0;
  offer.key_mgmt.clear();
  return offer;
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 4.3.3.1 and 14.2.7: the client sends floor control on its session with the SSRC this function
// gave in the session's answer; the controlling function expects the one of its own SDP ("mc_floor_ssrc"). A floor
// control message passed from the client to the controlling function gets that SSRC in its RTCP header (octets 4 to
// 7, RFC 3550 section 6.7) when the controlling function gave one (ssrc not 0); returns whether it changed. A packet
// shorter than an RTCP header is left as it is.
inline bool set_floor_ssrc(std::vector<std::uint8_t> &packet, std::uint32_t ssrc) {
  if (ssrc == 0 || packet.size() < 8) return false;
  const std::uint8_t bytes[4] = {static_cast<std::uint8_t>(ssrc >> 24), static_cast<std::uint8_t>(ssrc >> 16),
                                 static_cast<std::uint8_t>(ssrc >> 8), static_cast<std::uint8_t>(ssrc)};
  bool changed = false;
  for (std::size_t index = 0; index < 4; ++index) {
    changed = changed || packet[4 + index] != bytes[index];
    packet[4 + index] = bytes[index];
  }
  return changed;
}

} // namespace mcx
