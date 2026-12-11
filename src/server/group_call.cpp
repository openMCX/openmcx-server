//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Group call sessions: legs, invitations, the broadcast hierarchy, setup completion, conference and group key
// notifications and protected floor control packets (members of McServer).
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), TS 23.379 V19.11.0 (Rel-19),
// TS 24.481 V19.3.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19), TS 24.229, RFC 5875.

#include "server.hpp"

#include "implicit_floor.hpp"

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.3.1.1 and 8.2: the public service identity for establishing a pre-established session:
// mcptt.pre_established_uri, by default the service URI with an mcptt-pre-established parameter so that the
// SIP core routes it to this server.
std::string McServer::pre_established_uri() const {
  const auto &mcptt = cfg_.at(svc_.name);
  // TS 24.281 clause 6.3.1.1 (MCVideo): the PSI "that identif[ies] the pre-established session set-up" is the
  // service's own: <service_uri>;mcvideo-pre-established (MCPTT: ;mcptt-pre-established).
  return mcptt.value("pre_established_uri",
                     mcptt.at("service_uri").get<std::string>() + ";" + svc_.name + "-pre-established");
}

//------------------------------------------------------------------------------
// TS 24.379 clause 11.1.2: an MCPTT call without floor control is accepted only where uncontrolled_allowed (a
// private call). Checks a client's SDP offer against the service, the negotiated profile and the client's
// authenticated address. An implicit floor request (TS 24.379 clause 6.4) is no reason to refuse it.
void McServer::validate_remote(const std::string &user, const MediaDescription &media, bool uncontrolled_allowed,
                               bool latches) {
  // The service's media plane control and video (check_service_media).
  check_service_media(media, uncontrolled_allowed);
  if ((media.protected_media && !keys_) || (media.queueing && !cfg_.at(svc_.name).value("floor_queue", false)))
    throw std::runtime_error("unsupported negotiated profile");

  // A peer's user is reached through its participating server's relay.
  const auto *served = by_id(user);
  if (served && !served->peer.empty()) {
    if (!peer_media(peers_.at(served->peer), media.address) || media.floor_address != media.address)
      throw std::runtime_error("SDP address is not the authenticated client");
    return;
  }
  std::string expected;
  if (cfg_.at("peers").contains(user)) expected = address_of(cfg_.at("peers").at(user));

  // A user the configuration names no device host for (one created in MCX Admin):
  // with sip.core_checks_media_address, the SIP core has already refused any SDP
  // whose address is not the sender's (the P-CSCF's check, TS 24.229 clause 5.2.7.2), so
  // the address is the authenticated client's. The floor channel must still share it.
  if (expected.empty() && cfg_.at("sip").value("core_checks_media_address", false)) {
    if (media.floor_address != media.address) throw std::runtime_error("SDP address is not the authenticated client");
    return;
  }
  // RFC 4961 (media.latching): on a leg that latches, an SDP address that is not the authenticated client's is
  // accepted, as that of a client behind a NAT, but nothing is sent to it: the leg's streams latch to the source of
  // the client's packets (reset_latch), of the configured host only when the configuration names one.
  if (latches && media_latching() && media.floor_address == media.address) return;
  if (expected.empty() || media.address != expected || media.floor_address != media.address)
    throw std::runtime_error("SDP address is not the authenticated client");
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 14.3.5 and 14.3.6: the SDP answer to a client's initial INVITE: the leg's media, with
// "mc_implicit_request" and (when there is one) "mc_ssrc" where the implicit floor request is accepted
// (accept_implicit_floor_request). Only this answer carries them: the leg's later offers and answers do not
// (clause 14.3.1: an answer has no parameter its offer lacks; clause 14.5).
MediaDescription McServer::initial_answer_media(const Leg &leg) const {
  auto media = answer_media(leg);
  if (leg.implicit_floor) {
    media.implicit_request = true;
    media.granted_audio_ssrc = leg.implicit_audio_ssrc;
    media.granted_video_ssrc = leg.implicit_video_ssrc; // MCVideo "mc_video_ssrc" (TS 24.581 clause 14.3.8)
  }
  return media;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.4: a re-INVITE upgrading the call to an emergency group or private call, or to an imminent peril
// group call (upgrade), with "mc_implicit_request" in its SDP offer is an implicit floor request (clauses
// 10.1.1.2.1.3 step 7, 10.1.2.2.1.4, 11.1.1.2.1.5); a cancellation or a re-INVITE without the attribute is none, and
// the answer is the leg's media (answer_media). An accepted one is answered as an initial INVITE's (TS 24.380 clause
// 14.3.5: "include the "mc_implicit_request" fmtp attribute in responses to the SIP request"; clause 14.3.6: "mc_ssrc"
// with the offer's "a=ssrc", or the SSRC the participant already sends with when it holds the floor; clause 14.3.4:
// no "mc_granted", the floor is granted by Floor Granted) and processed once the answer is sent, the leg's priority
// already changed (upgrade_floor_request: TS 24.380 clauses 6.3.4.3.6 and 6.3.4.4.12).
MediaDescription McServer::priority_answer_media(const std::shared_ptr<Leg> &leg, const MediaDescription &offer,
                                                 bool upgrade) {
  accept_implicit_floor_request(
      *leg, offer,
      upgrade_implicit_floor_accepted(offer.implicit_request, upgrade, leg->local.control != MediaControl::none));
  if (!leg->implicit_floor) {
    // Clause 14.3.1 (TS 24.380, TS 24.581): no "mc_implicit_request" in an answer whose offer has none or whose
    // implicit request is not accepted (the leg's media may still carry the initial INVITE's).
    auto media = answer_media(*leg);
    media.implicit_request = false;
    return media;
  }
  if (leg->floor_granted && leg->implicit_audio_ssrc) leg->implicit_audio_ssrc = leg->audio_ssrc;
  if (leg->floor_granted && leg->implicit_video_ssrc) leg->implicit_video_ssrc = leg->video_ssrc;
  event("upgrade_implicit_floor_request_accepted", {{"user_id", leg->user}, {"dialog", leg->dialog}});
  schedule([this, leg] {
    const auto session = leg->session;
    if (session && current_session(session) && leg->active) upgrade_floor_request(leg, session);
  });
  return initial_answer_media(*leg);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 14.3.8: the leg's media for an SDP answer to the user's offer (leg.remote): without
// "mc_floor_ssrc" when the offer had none (the user does not support multiplexing, clause 14.2.7).
MediaDescription McServer::answer_media(const Leg &leg) const {
  return leg.remote ? floor_answer_media(leg.local, *leg.remote) : leg.local;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 14.2.7: the leg's media for an SDP offer of this server: with "mc_floor_ssrc" when multiplexing is
// offered (floor_ssrc_advertised: in the dialog's first offer when offers_floor_ssrc; a later offer keeps the
// dialog's media plane control channel as negotiated, RFC 3264 section 8).
MediaDescription McServer::offer_media(const Leg &leg) const {
  return floor_offer_media(leg.local, floor_ssrc_advertised(leg));
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 14.2.7 and 14.3.8: whether this server's SDP in the leg's dialog carries "mc_floor_ssrc": in the
// answer to the user's offer only when that offer had one; in this server's own first offer when offers_floor_ssrc.
bool McServer::floor_ssrc_advertised(const Leg &leg) const {
  if (leg.local.control != MediaControl::floor) return false;
  return leg.incoming_offer ? leg.remote && leg.remote->floor_ssrc : offers_floor_ssrc();
}

//------------------------------------------------------------------------------
// TS 24.380 clause 14.2.7: this server supports multiplexing and includes "mc_floor_ssrc" in its offers; the MCPTT
// configuration's "offer_floor_ssrc": false leaves it out (a lab setting, to exercise clients answering an offer
// without it). MCVideo keeps "mc_transmission_ssrc" (TS 24.581 clause 14.2.7).
bool McServer::offers_floor_ssrc() const {
  return svc_.service != Service::mcptt || cfg_.at(svc_.name).value("offer_floor_ssrc", true);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 4.3.3.1: the user's media after an SDP offer or answer. A change of its media plane control
// channel (the address, port or "mc_floor_ssrc") starts the floor control streams again: the SSRC learned without
// multiplexing (Leg::learned_floor_ssrc) is forgotten, to be learned again from the user's next message, and the
// Floor Ack retransmission of messages sent on the former channel (clause 8.2.13) ends.
//
// Without multiplexing, when this server's SDP gave the user local.floor_ssrc (floor_ssrc_advertised), which the user
// "shall use" (clause 4.3.3.1), this server sends with an SSRC of its own (Leg::send_floor_ssrc), drawn as the leg's
// local one is (make_leg: never issued under the floor key, none in use under it, not the local one).
void McServer::set_leg_remote(Leg &leg, const MediaDescription &media) {
  if (leg.remote && (leg.remote->floor_ssrc != media.floor_ssrc || leg.remote->floor_port != media.floor_port ||
                     leg.remote->floor_address != media.floor_address)) {
    leg.learned_floor_ssrc = 0;
    leg.floor_retries.reset();
  }
  reset_latch(leg, media);
  leg.remote = media;
  if (media.control != MediaControl::floor || media.floor_ssrc || leg.send_floor_ssrc || !floor_ssrc_advertised(leg))
    return;
  const auto *user = floor_protected(leg) ? by_id(leg.user) : nullptr;
  auto *keys = user ? floor_keys(*user) : nullptr;
  if (keys) {
    auto reserved = floor_ssrcs_in_use(keys);
    reserved.insert(leg.local.floor_ssrc);
    leg.send_floor_ssrc = keys->issue_ssrc(random_ssrc, reserved);
  } else {
    do leg.send_floor_ssrc = random_ssrc();
    while (!leg.send_floor_ssrc || leg.send_floor_ssrc == leg.local.floor_ssrc);
  }
}

//------------------------------------------------------------------------------
// Helper: a new leg of the session for a user: its local media description and its media sockets. [offered]: the
// user's floor or transmission control SSRC from its offer, which the leg's own SSRC differs from (TS 24.380 clause
// 4.3.3.1, peer_floor_ssrc_refused).
std::shared_ptr<McServer::Leg> McServer::make_leg(const std::string &id, const std::shared_ptr<Session> &session,
                                                  std::optional<std::uint32_t> offered) {
  const auto offset = media_offset();
  auto leg = std::make_shared<Leg>();
  leg->user = id;
  leg->session = session;
  leg->local = local_media(cfg_, offset);
  leg->local.queueing = cfg_.at(svc_.name).value("floor_queue", false);
  // RFC 7714 section 8.4: the server's floor or transmission control SSRC towards a user is protected under that
  // user's CSK (or the peer's SPK) with every call, so it is one never issued under it before, and none negotiated
  // under it for a stream that has carried no packet yet (floor_ssrcs_in_use, the offered one; issue_ssrc).
  auto *keys = [&]() -> ProtectedCall * {
    const auto *user = by_id(id);
    return user ? floor_keys(*user) : nullptr;
  }();
  if (keys) {
    auto reserved = floor_ssrcs_in_use(keys);
    if (offered) reserved.insert(*offered);
    leg->local.floor_ssrc = keys->issue_ssrc(random_ssrc, reserved);
  } else if (offered) {
    while (leg->local.floor_ssrc == *offered) leg->local.floor_ssrc = random_ssrc();
  }

  // A private call is protected when its caller offers a PCK; an ad hoc call when it is end-to-end protected under
  // its preconfigured group's GMK (TS 24.379 clause 17.4.2.2 step 11).
  leg->local.protected_media = session->private_call ? session->protected_private
                               : session->adhoc      ? !session->security_group.empty()
                                                     : group_profile(session->group).value("protect_media", false);
  auto address = cfg_.at("media").at("bind").get<std::string>();
  if (session->no_media_control) {
    // No m=application, hence none of its parameters (TS 24.379 clause 11.1.2, TS 24.281 clause 10.2.3).
    // Speech is relayed with its sender's SSRC, so the server announces none of its own.
    leg->local.control = MediaControl::none;
    leg->local.queueing = leg->local.implicit_request = leg->local.granted = false;
    leg->local.floor_priority.reset();
    leg->local.audio_ssrc = 0;
  }
  // The service's media besides speech and floor control: MCVideo transmission control and video.
  leg->video = service_media(leg->local, offset, address);
  leg->audio = std::make_unique<UdpSocket>(address, leg->local.audio_port);
  leg->floor = std::make_unique<UdpSocket>(address, leg->local.floor_port);
  return leg;
}

//------------------------------------------------------------------------------
// Helper: whether the session is still the current session of its group.
bool McServer::current_session(const std::shared_ptr<Session> &session) const {
  const auto it = sessions_.find(session->group);
  return it != sessions_.end() && it->second == session;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.4.2 steps 9 and 14 (clause 10.1.2.4.1 for a chat group call): the group's call in sessions_,
// if any, is being released (group_session_releasing); it is kept in released_sessions_ until its last leg is gone,
// and the new call (not a chat call, which invites nobody) invites its remaining participants once they are out of it.
void McServer::replace_released_session(const std::shared_ptr<Session> &session, const std::string &caller) {
  const auto found = sessions_.find(session->group);
  if (found == sessions_.end() || found->second == session) return;
  const auto released = found->second;
  released_sessions_[released->uri] = released;
  std::set<std::string> remaining;
  for (const auto &leg : session_legs(*released)) remaining.insert(leg->user);
  if (!session->chat) {
    for (const auto &id : members_to_await(remaining, caller)) session->awaiting_users.insert(id);
    session->awaiting_since = monotonic_ms();
  }
  event("group_call_replaced", {{"group_id", session->group},
                                {"released_session_uri", released->uri},
                                {"session_uri", session->uri},
                                {"awaiting", session->awaiting_users}});
}

//------------------------------------------------------------------------------
// Helper: the legs of the session's dialogs.
std::vector<std::shared_ptr<McServer::Leg>> McServer::session_legs(const Session &session) const {
  std::vector<std::shared_ptr<Leg>> result;
  for (const auto &dialog : session.dialogs) {
    const auto it = legs_.find(dialog);
    if (it != legs_.end()) result.push_back(it->second);
  }
  return result;
}

//------------------------------------------------------------------------------
// Helper: whether the user has a leg in the session.
bool McServer::has_leg(const Session &session, const std::string &id) const {
  for (const auto &leg : session_legs(session))
    if (leg->user == id) return true;
  return false;
}

//------------------------------------------------------------------------------
// Helper: register the leg under its dialog and add the dialog to its session.
void McServer::add_leg(const std::shared_ptr<Leg> &leg) {
  legs_[leg->dialog] = leg;
  leg->session->dialogs.insert(leg->dialog);
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.3.5.5 and 10.1.1.4.1.1: the controlling function invites one affiliated member (in a
// broadcast hierarchy, one affiliated to a subordinate group or its own group) to the group session.
void McServer::invite_member(const std::shared_ptr<Session> &session, const std::string &id) {
  if (!current_session(session)) return;
  auto *user = by_id(id);
  if (!user || has_leg(*session, id) || !policy_allows(session->policy, "join_members", id)) return;
  if (via_non_controlling(*session, id)) return; // invited by its constituent group's non-controlling function
  std::string associated;
  if (!affiliated(id, session->group)) {
    if (session->hierarchy == "group-broadcast") {
      for (const auto &sub : session->subordinate_groups)
        if (affiliated(id, sub)) {
          associated = sub;
          break;
        }
    } else if (session->hierarchy == "user-broadcast" && !user->groups.empty() &&
               affiliated(id, *user->groups.begin())) {
      associated = *user->groups.begin();
    }
    if (associated.empty()) return;
  } else if (const auto held = regroups_.find(session->group); held != regroups_.end()) {
    // TS 24.379 clause 6.3.4.1.2 step 6b (TS 24.281 clause 6.3.4.1.2 step 6b)): the invitation to a call on a group
    // regroup names the member's constituent group in <associated-group-id>: one it is affiliated to, else one it
    // belongs to.
    for (const auto &constituent : held->second.groups)
      if (affiliated(id, constituent)) {
        associated = constituent;
        break;
      }
    for (const auto &constituent : held->second.groups) {
      if (!associated.empty()) break;
      try {
        if (member(group_profile(constituent), id)) associated = constituent;
      } catch (const std::exception &) {
        // The constituent group's document is not available: not this one.
      }
    }
  }
  // The leg of the controlling function of a temporary group session at its non-controlling function is no member.
  if (session->dialogs.size() - (session->non_controlling ? 1 : 0) >=
      session->policy.value("max_participants", session->members.size()))
    return;
  if (!user->peer.empty() && !floor_keys(*user) && !session->private_call && !session->adhoc) {
    const auto group = group_profile(session->group);
    if (group.value("protect_media", false) || group.value("protect_floor", false)) {
      event("fanout_skipped", {{"user_id", id}, {"reason", "protected media not supported across MCPTT servers"}});
      return;
    }
  }
  release_listened_to(id, ambient_reason("for"));
  auto leg = make_leg(id, session);
  // TS 24.380 clause 6.3.4.8.1: in 'G: Initialising' the final SIP response of each constituent group invited is
  // awaited. This function invites the constituent group's members itself, so the group's answer is that of the
  // invitations sent for it.
  if (session->floor_initialising) leg->constituent = associated.empty() ? session->group : associated;
  McpttInfo info;
  info.session_type = session->chat ? "chat" : "prearranged";
  info.request_uri = id;
  info.functional_alias = session->initiator_alias;
  if (session->broadcast) info.broadcast = true;
  info.associated_group = associated;
  info.calling_group = session->group;
  info.calling_user = session->initiator;
  // TS 24.379 clause 6.3.4.1.2 steps 6a and 6b: from the non-controlling function, the temporary group in
  // <mcptt-calling-group-id> and the constituent group in <associated-group-id>.
  if (!session->nc_temporary.empty()) {
    info.calling_group = session->nc_temporary;
    info.associated_group = session->group;
  }
  const auto profile = group_profile(session->group);
  negotiate_priority(*leg, profile, std::uint8_t{99});
  // At the non-controlling function of a constituent group: the state of the temporary group session, copied from
  // the controlling function's INVITE (clause 6.3.4.1.2 step 6); otherwise the group's own.
  const auto state = call_priority(*session);
  populate_priority(info, state);
  auto headers = priority_headers(profile.value("priority_policy", Json::object()), state);
  // TS 24.379 clause 10.1.1.3.2 steps 7 and 8: the member's own Answer-Mode Indication (group_answer_mode).
  if (const auto mode = group_answer_mode(*user, std::time(nullptr), session->policy.value("answer_mode", "Auto"));
      !mode.empty())
    headers.push_back({"Answer-Mode", mode});
  headers.push_back({"Contact", focus_contact(*session)});
  // TS 24.379 clauses 6.3.2.2.5.1 and 6.3.2.2.6.1, TS 24.380 clause 4.1.2.2: a member with a free pre-established
  // session is invited over it (Connect, or re-INVITE then Connect); otherwise on demand (clause 4.1.2.2 NOTE).
  if (pre_session_invite_member(session, leg, *user, info)) return;
  if (!leg->replaces.empty()) headers.push_back({"Replaces", leg->replaces});
  leg->dialog =
      sip_.invite(user_request_uri(*user), offer_media(*leg), priority_parts(info), {}, user_route(*user, headers));
  add_leg(leg);
  event("call_fanout", {{"user_id", id}, {"session_uri", session->uri}});
}

//------------------------------------------------------------------------------
// TS 23.379 clauses 10.6.2.5.2.1 and 10.6.2.5.2.2: resolve the broadcast hierarchy, release ongoing
// non-emergency calls of the users it reaches, and leave groups (or users)
// in an emergency call untouched and uninvited.
void McServer::prepare_broadcast_hierarchy(Session &session, const Json &profile, const std::string &type,
                                           const std::string &initiator) {
  session.hierarchy = type;
  std::vector<std::string> members{initiator};
  const auto add = [&](const std::string &id) {
    if (std::find(members.begin(), members.end(), id) == members.end()) members.push_back(id);
  };
  const auto release = [&](const std::shared_ptr<Session> &other, const std::string &only = {}) {
    for (const auto &leg : session_legs(*other)) {
      if (!only.empty() && leg->user != only) continue;
      session.awaiting_users.insert(leg->user);
      leg->active = false;
      bye(leg->dialog);
    }
    event("broadcast_preempted_call",
          {{"group_id", other->group}, {"user_id", only}, {"broadcast_group", session.group}});
  };
  if (type == "group-broadcast") {
    for (const auto &sub : profile.value("subordinate_groups", std::vector<std::string>{})) {
      const auto priority = priorities_.find(sub);
      if (priority != priorities_.end() && priority->second.emergency) {
        event("broadcast_subordinate_skipped", {{"group_id", sub}, {"reason", "emergency"}});
        continue;
      }
      session.subordinate_groups.push_back(sub);
      for (const auto &id : group_profile(sub).at("members").get<std::vector<std::string>>()) add(id);
      if (const auto ongoing = sessions_.find(sub); ongoing != sessions_.end()) release(ongoing->second);
    }
  } else {
    for (const auto &id : profile.at("members").get<std::vector<std::string>>()) {
      std::vector<std::shared_ptr<Session>> calls;
      bool emergency = false;
      for (const auto &[key, other] : sessions_)
        if (!other->private_call && has_leg(*other, id)) {
          calls.push_back(other);
          if (call_priority(*other).emergency) emergency = true;
        }
      if (emergency && id != initiator) {
        event("broadcast_member_skipped", {{"user_id", id}, {"reason", "emergency"}});
        continue;
      }
      add(id);
      for (const auto &other : calls) release(other, id);
    }
  }
  session.awaiting_users.erase(initiator);
  session.members = members;
  session.awaiting_since = monotonic_ms();
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.2.4.1.1 step 12a (and clause 10.1.1.4.2 step 15d): at the participant limit, a
// joiner of higher <user-priority> displaces the lowest-priority participant
// (clause 10.1.1.4.4.3). Local policy: the group's user_priorities map (absent = 0),
// and an emergency or imminent peril request outranks every normal user.
bool McServer::preempt_lower_priority_participant(const std::shared_ptr<Session> &session, const Json &profile,
                                                  const std::string &joiner, const McpttInfo &info) {
  const auto priorities = profile.value("user_priorities", Json::object());
  const auto rank = [&](const std::string &id) { return priorities.is_object() ? priorities.value(id, 0) : 0; };
  const int requested = (info.emergency == true || info.imminent_peril == true) ? 1 << 16 : rank(joiner);
  std::shared_ptr<Leg> lowest;
  for (const auto &leg : session_legs(*session))
    if (leg->active && leg->user != joiner && (!lowest || rank(leg->user) < rank(lowest->user))) lowest = leg;
  if (!lowest || rank(lowest->user) >= requested) return false;
  event("participant_preempted", {{"user_id", lowest->user}, {"by", joiner}, {"session_uri", session->uri}});
  lowest->active = false;
  notices(*session, session->arbitrator->release(lowest->user, monotonic_ms()));
  bye(lowest->dialog);
  return true;
}

//------------------------------------------------------------------------------
// Helper: whether the group is in the emergency or imminent peril state.
bool McServer::in_priority(const std::string &group) const {
  const auto found = priorities_.find(group);
  return found != priorities_.end() && (found->second.emergency || found->second.imminent);
}

//------------------------------------------------------------------------------
// Helper: invite each member of the session that has no leg yet (invite_member decides who is eligible).
void McServer::invite_chat_members(const std::shared_ptr<Session> &session) {
  if (!current_session(session)) return;
  for (const auto &id : session->members)
    if (!has_leg(*session, id)) {
      try {
        invite_member(session, id);
      } catch (const std::exception &error) {
        event("fanout_failed", {{"reason", error.what()}, {"user_id", id}, {"session_uri", session->uri}});
      }
    }
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.3.3.3 and 10.1.1.4.2 step g) ii) (TS 24.281 clause 6.3.3.3): when "there are members of the
// group document [...] that are affiliated and are marked as <on-network-required>" (call_policy required_members,
// the originator apart), the controlling function starts timer TNG1 (acknowledged call setup timer) "prior to sending
// out SIP INVITE requests inviting group members". Its value (annex B.2.1) is the group document's
// <on-network-timeout-for-acknowledgement-of-required-members> (call_policy acknowledgement_timeout_ms; without it
// the setup timeout). A private, ad hoc or chat call has no required members.
//
// TS 24.379 clause 10.1.1.5.2.2 (TS 24.281 clause 9.2.1.5.2.2): the non-controlling function of a constituent group
// starting the group's call for a temporary group session "shall wait until SIP 200 (OK) responses [...] have been
// received from all the <on-network-required> MCPTT clients before sending a SIP 200 (OK) response back to the
// controlling MCPTT function"; what it does when one does not answer "is beyond the scope of this specification and
// left to implementation" (NOTE 4): here it runs TNG1 for its own group document as the controlling function of the
// group would (complete_setup). A call joined to the session (clause 10.1.1.5.2.3) is answered at once.
void McServer::start_acknowledged_setup(const std::shared_ptr<Session> &session, const std::string &origin) {
  if (session->private_call || session->adhoc || session->chat || session->nc_merged || session->nc_originated) return;
  if (session->tng1_deadline != 0 || !session->required.empty()) return; // started already (non_controlling_invite)
  // The timer is for the answer to the originator: none when it is answered already (a temporary group session
  // placed through a non-controlling function, clauses 10.1.1.4.2 step 14 f) and 10.1.1.5.5).
  const auto legs = session_legs(*session);
  if (std::none_of(legs.begin(), legs.end(), [](const auto &leg) { return leg->awaiting_answer; })) return;
  for (const auto &id : session->policy.value("required_members", std::vector<std::string>{}))
    if (id != origin && std::find(session->members.begin(), session->members.end(), id) != session->members.end() &&
        affiliated(id, session->group))
      session->required.insert(id);
  if (session->required.empty()) return;
  const auto timeout = session->policy.value("acknowledgement_timeout_ms",
                                             session->policy.value("setup_timeout_ms", std::uint64_t{30000}));
  session->tng1_deadline = monotonic_ms() + timeout;
  event("acknowledged_call_timer_started", {{"session_uri", session->uri},
                                            {"timer", "TNG1"},
                                            {"timeout_ms", timeout},
                                            {"required", session->required},
                                            {"action", session->policy.value("acknowledgement_action", "abandon")}});
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.4.1.1: the controlling function invites the members of the group session, the
// required members (clause 6.3.3.3) first, then completes the setup.
void McServer::fanout(const std::shared_ptr<Session> &session, const std::string &origin) {
  if (!current_session(session)) return;
  // TS 24.379 clause 10.1.1.4.1.2: the constituent groups controlled elsewhere through their non-controlling
  // functions, which invite their members.
  // TNG1 starts "prior to sending out SIP INVITE requests" (clause 6.3.3.3): a non-controlling function's indication
  // of required group members counts only while it runs (clause 10.1.1.4.2).
  start_acknowledged_setup(session, origin);
  if (session->temporary_group) invite_non_controlling(session);
  auto invitees = session->members;
  const auto required = session->policy.value("required_members", std::vector<std::string>{});
  std::stable_sort(invitees.begin(), invitees.end(), [&](const auto &left, const auto &right) {
    const auto needed = [&](const auto &id) {
      return std::find(required.begin(), required.end(), id) != required.end();
    };
    return needed(left) && !needed(right);
  });
  for (auto &id : invitees) {
    if (id == origin) continue;
    try {
      invite_member(session, id);
    } catch (const std::exception &error) {
      event("fanout_failed", {{"reason", error.what()}, {"user_id", id}, {"session_uri", session->uri}});
    }
    if (has_leg(*session, id)) session->invited.insert(id);
  }
  complete_setup(session);
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.3.3.3 and 10.1.1.4.2: the answer to the originator. Without affiliated required members: the
// SIP 200 (OK) once the minimum number of participants has accepted (call_policy minimum_participants counts the
// originator: the group document's <on-network-minimum-number-to-start> plus one). With them, while TNG1 runs, when
// it expires and when a required member refuses: acknowledged_decision. The failure once nobody is pending or at the
// setup timeout.
void McServer::complete_setup(const std::shared_ptr<Session> &session) {
  if (!current_session(session) || !session->awaiting_users.empty() || session->invitation_deferred) return;
  std::shared_ptr<Leg> origin;
  std::size_t accepted = 1;
  bool pending = false;
  std::set<std::string> accepted_ids, pending_ids;
  for (const auto &leg : session_legs(*session)) {
    if (leg->awaiting_answer)
      origin = leg;
    else if (leg->active) {
      ++accepted;
      accepted_ids.insert(leg->user);
    } else {
      pending = true;
      pending_ids.insert(leg->user);
    }
  }
  if (!origin) return;
  const auto minimum = session->policy.value("minimum_participants", 2u);
  bool admitted = accepted >= minimum;
  auto decision = AcknowledgedDecision::answer;
  std::vector<std::string> missing;
  if (session->tng1_deadline != 0) {
    AcknowledgedSetup setup;
    setup.expired = monotonic_ms() >= session->tng1_deadline;
    setup.abandon = acknowledgement_abandons(session->policy.value("acknowledgement_action", "abandon"));
    setup.answered = accepted - 1;
    setup.minimum = minimum > 0 ? minimum - 1 : 0;
    setup.others_pending = pending;
    for (const auto &id : session->required) {
      if (accepted_ids.contains(id)) continue;
      missing.push_back(id);
      // A required member without a leg sent a final response, or no invitation could be sent to it.
      ++(pending_ids.contains(id) ? setup.required_outstanding : setup.required_refused);
    }
    decision = acknowledged_decision(setup);
    // A constituent group's non-controlling function answered with warning 111: its call proceeded without all the
    // required members of its group, and the originator is told as for the temporary group's own (local policy:
    // clause 10.1.1.5.2.2 NOTE 4 leaves the case open).
    if (decision == AcknowledgedDecision::answer && !session->non_controlling)
      for (const auto &leg : session_legs(*session))
        if (leg->function_link && leg->link_without_required) decision = AcknowledgedDecision::answer_without;
    admitted = decision == AcknowledgedDecision::answer || decision == AcknowledgedDecision::answer_without;
    if (decision != AcknowledgedDecision::wait) {
      // TNG1 is stopped (every required member answered, or the policy decided on a refusal) or has expired.
      event("acknowledged_call_timer_ended",
            {{"session_uri", session->uri},
             {"timer", "TNG1"},
             {"expired", setup.expired && !missing.empty()},
             {"missing", missing},
             {"answered", setup.answered},
             {"outcome", decision == AcknowledgedDecision::answer           ? "acknowledged"
                         : decision == AcknowledgedDecision::answer_without ? "proceed"
                                                                            : "abandon"}});
      session->tng1_deadline = 0;
    }
  }
  const bool abandoned = decision == AcknowledgedDecision::abandon || decision == AcknowledgedDecision::forward_refusal;
  if (admitted) {
    origin->awaiting_answer = false;
    // TS 24.379 clause 11.1.8.2.3 step 2b: the target's <replaces-header-value> reaches the requester.
    if (!session->replaces_value.empty())
      for (auto &part : origin->answer.parts)
        if (part.content_type == svc_.info_mime) {
          auto info = parse_service_info_(part.body);
          info.service["replaces-header-value"] = session->replaces_value;
          part.body = service_info_xml_(info);
        }
    // TS 24.379 clause 6.3.3.3 step 1 a) ii) (and its last but one list, step 2 c)): "the warning text set to "111
    // group call proceeded without all required group members" in a Warning header field"; the SIP INFO request
    // with the members that have not answered follows the ACK (send_non_acknowledged).
    if (decision == AcknowledgedDecision::answer_without) {
      origin->answer.headers.push_back({"Warning", warning_value(warn(Warning::proceeded_without_required))});
      // The list of the members that have not answered goes to a client, not to the controlling function of a
      // temporary group session.
      session->proceeded_without = !session->non_controlling;
    }
    grant_implicit_in_answer(origin, session, origin->answer);
    answer_leg(origin, origin->answer);
    event("call_admitted", {{"session_uri", session->uri}, {"accepted", accepted}});
  } else if (abandoned || !pending ||
             monotonic_ms() - session->created >= session->policy.value("setup_timeout_ms", 30000u)) {
    origin->awaiting_answer = false;
    SipResponse failure;
    failure.status_code = abandoned || !pending ? 480 : 408;
    failure.reason = failure.status_code == 480 ? "Temporarily Unavailable" : "Request Timeout";
    // A private or ambient listening call has one callee: relay its failure and warning (relay_callee_failure; e.g.
    // 480 warn(Warning::declined), or an ambient listening call's busy client), and for an ambient listening call its
    // MIME bodies (relayed_failure_parts).
    if (session->private_call && !session->first_to_answer && !pending &&
        relay_callee_failure(!session->ambient.empty(), session->failure_status)) {
      failure.status_code = session->failure_status;
      failure.reason.clear();
      if (!session->failure_warning.empty()) failure.headers = {{"Warning", session->failure_warning}};
      failure.parts = session->failure_parts;
    }
    // No media ports for a callee: lack of resources (TS 24.379 clause 11.1.1.3.1.1 step 1), retried later.
    if (session->capacity_reached && !pending) {
      failure.status_code = 500;
      failure.reason = "Server Internal Error";
      failure.headers = {{"Retry-After", std::to_string(capacity_retry_after())}};
    }
    // TS 24.379 clause 6.3.3.3: at the expiry of TNG1 with the action "abandon" (step 2 a)) "a SIP 480 (Temporarily
    // Unavailable) response [...] with the warning text set to "112 group call abandoned due to required group
    // members not part of the group session""; a required member's final SIP 4xx, 5xx or 6xx response before the
    // expiry is forwarded with the same warning. A call that fails for want of participants while required members
    // are missing carries the warning too (local policy; the clause leaves that case open).
    if (abandoned || !missing.empty()) {
      if (decision == AcknowledgedDecision::forward_refusal)
        for (const auto &id : missing)
          if (const auto status = session->refused.find(id); status != session->refused.end()) {
            failure.status_code = status->second;
            failure.reason.clear();
            break;
          }
      failure.headers = {{"Warning", warning_value(warn(Warning::required_members_abandoned))}};
      event("acknowledged_call_abandoned",
            {{"session_uri", session->uri}, {"status", failure.status_code}, {"missing", missing}});
    }
    answer_leg(origin, failure);
    event("call_setup_failed", {{"session_uri", session->uri}, {"status", failure.status_code}});
    // Step 2 b) and c): BYE for each confirmed dialog, CANCEL for each non-confirmed one.
    for (const auto &leg : session_legs(*session))
      if (leg != origin) bye(leg->dialog);
  }
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.3.3, its last list (TS 24.281 clause 6.3.3.3): "Upon receiving a SIP ACK to the above SIP 200
// (OK) response" that carried warning 111, when "the user profile of MCPTT client that originated the group session
// contains the element <allow-to-receive-non-acknowledged-users-information> and is set to a value of "true"" (the
// user's group_call.non_acknowledged_users), the controlling function sends, in the originator's dialog, a SIP INFO
// request with the Info-Package header field g.3gpp.mcptt-info and an application/vnd.3gpp.mcptt-info+xml body with
// a <non-acknowledged-user> element for "each of the invited members that have not sent a SIP 200 (OK) response".
// TS 24.281 clause 6.3.3.3 ends with the SIP 200 (OK) and its annex F.1.2 has no such element: MCPTT only.
void McServer::send_non_acknowledged(std::string_view dialog) {
  const auto found = legs_.find(std::string(dialog));
  if (found == legs_.end() || !found->second->session->proceeded_without) return;
  if (svc_.service != Service::mcptt) return;
  auto &leg = *found->second;
  const auto session = leg.session;
  session->proceeded_without = false;
  McpttInfo info;
  for (const auto &id : session->invited) {
    bool answered = false;
    for (const auto &other : session_legs(*session)) answered = answered || (other->user == id && other->active);
    if (!answered) info.non_acknowledged_users.push_back(id);
  }
  bool allowed = false;
  try {
    const auto rights = user_profile(leg.user).value("group_call", Json::object());
    allowed = rights.is_object() && rights.value("non_acknowledged_users", false);
  } catch (const std::exception &) {
    // The user profile is not available: no list.
  }
  event("non_acknowledged_users", {{"session_uri", session->uri},
                                   {"user_id", leg.user},
                                   {"users", info.non_acknowledged_users},
                                   {"sent", allowed && !info.non_acknowledged_users.empty()}});
  // Over a pre-established session the originator has no dialog of the call to carry the request.
  if (!allowed || info.non_acknowledged_users.empty() || !leg.pre_session.empty()) return;
  info.request_uri = leg.user;
  info.calling_group = session->group;
  sip_.request_in_dialog(
      leg.dialog, "INFO", svc_.info_mime, service_info_xml_(info),
      {{"Info-Package", std::string(svc_.feature_tag) + "-info"}, {"Content-Disposition", "Info-Package"}});
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.3.4 (content of clause 6.3.3.4): the controlling function's NOTIFY of the conference
// event package to each subscriber (or, with `only`, to the subscription of that dialog); the subscription terminates
// when the session ends, it expires (also when ended in its dialog with Expires 0) or the subscriber leaves.
void McServer::notify_conference(const std::shared_ptr<Session> &session, bool ending, std::string_view only) {
  for (auto it = session->subscriptions.begin(); it != session->subscriptions.end();) {
    if (!only.empty() && it->first != only) {
      ++it;
      continue;
    }
    auto &sub = it->second;
    const bool expired = sub.expires <= std::time(nullptr);
    const auto *user = by_id(sub.user);
    const bool departing = !has_leg(*session, sub.user) || !user || user->expires <= std::time(nullptr);
    const bool terminated = ending || expired || departing;
    ConferenceInfo conference;
    conference.session_uri = session->uri;
    conference.group_id = session->group;
    conference.version = ++sub.version;
    conference.deleted = ending;
    conference.mcvideo = svc_.service == Service::mcvideo;
    if (!ending)
      for (const auto &leg : session_legs(*session))
        if (leg->active)
          if (const auto *member = by_id(leg->user))
            conference.users.push_back({leg->user, member->sip, "connected", conference_alias(*session, leg->user)});
    McpttInfo info;
    info.request_uri = sub.user;
    info.calling_group = session->group;
    auto parts = service_parts(info);
    parts.push_back({"application/conference-info+xml", conference_info_xml(conference)});
    const auto boundary = "mcx-" + random_id();
    const auto state = terminated ? std::string("terminated;reason=") + (expired ? "timeout" : "noresource")
                                  : "active;expires=" + std::to_string(sub.expires - std::time(nullptr));
    // TS 24.379 clause 6.3.3.4 steps 1 to 4 (TS 24.281 clause 6.3.3.4): the controlling function's identity, the
    // default Expires of RFC 4575 and the service's ICSI in a P-Preferred-Service header field.
    const std::vector<SipHeader> headers = {{"P-Asserted-Identity", "<" + own_service_uri() + ">"},
                                            {"Expires", "3600"},
                                            {"P-Preferred-Service", svc_.icsi}};
    try {
      sip_.notify(sub.dialog, "conference", state, "multipart/mixed; boundary=" + boundary,
                  multipart_body(parts, boundary), headers, [this, id = sub.user](const SipResponse &response) {
                    if (response.status_code >= 300)
                      event("conference_notify_rejected",
                            {{"user_id", id}, {"status", response.status_code}, {"reason", response.reason}});
                  });
    } catch (const std::exception &error) {
      event("conference_notify_failed", {{"reason", error.what()}});
    }
    if (terminated)
      it = session->subscriptions.erase(it);
    else
      ++it;
  }
}

//------------------------------------------------------------------------------
// TS 24.481 clause 7.7 and RFC 5875: the NOTIFY of a change of the user's MCS GKTP document of a group; the
// GMS is polled for a new group key.
void McServer::notify_key(const std::string &dialog) {
  auto found = key_subscriptions_.find(dialog);
  if (found == key_subscriptions_.end() || found->second.pending) return;
  auto &sub = found->second;
  auto *user = by_id(sub.user);
  bool terminated = !user || user->expires <= std::time(nullptr) || sub.expires <= std::time(nullptr);
  std::string body;
  if (!terminated) {
    const auto &common = cfg_.at("common");
    sub.next_poll = monotonic_ms() + key_poll_ms;
    try {
      const auto now = monotonic_ms();
      const auto answer_key = sub.group + '\n' + sub.user + '\n' + std::to_string(sub.key_id);
      std::erase_if(key_answers_, [now](const auto &held) { return held.second.until <= now; });
      HttpResponse reply;
      if (const auto held = key_answers_.find(answer_key); held != key_answers_.end())
        reply = held->second.reply;
      else {
        reply = http_.request("GET",
                              common.at("gms").get<std::string>() + "/internal/gktp?group_id=" + url_encode(sub.group) +
                                  "&user_id=" + url_encode(sub.user) + "&known_key_id=" + std::to_string(sub.key_id),
                              {}, {}, common.at("client_id"), common.at("secret"));
        key_answers_[answer_key] = {reply, now + key_answer_ms};
      }
      if (reply.status == 304) return;
      if (reply.status != 200)
        terminated = true;
      else {
        auto data = reply.json();
        const std::uint32_t key_id = data.at("key_id");
        // RFC 6665 section 4.2.2 (RFC 5875 as TS 24.481 clauses 6.3.13.3.3 and 7.7 ask): a new group key, seen first
        // by this subscription (also an initial one), is a change of state that every other subscription to the
        // group's GKTP that knows an older key is told of now, not at its own next poll; the answers held for the
        // group are stale.
        bool stale = false;
        for (auto &[other_dialog, other] : key_subscriptions_)
          if (other_dialog != dialog && other.group == sub.group && other.key_id != 0 && other.key_id != key_id) {
            other.next_poll = 0;
            stale = true;
          }
        if (stale)
          std::erase_if(key_answers_, [&sub](const auto &held) { return held.first.starts_with(sub.group + '\n'); });
        sub.key_id = key_id;
        body = keying::gktp_xcap_diff(data.at("document").get<std::string>(), sub.group,
                                      common.at("gms").get<std::string>() + "/xcap-root/");
      }
    } catch (const std::exception &error) {
      // The GMS is unreachable or its answer malformed: the subscription stays, and the next poll retries.
      event("key_notify_failed", {{"group_id", sub.group}, {"user_id", sub.user}, {"reason", error.what()}});
      return;
    }
  }
  sub.pending = true;
  sip_.notify(dialog, "xcap-diff",
              terminated ? "terminated;reason=noresource"
                         : "active;expires=" + std::to_string(sub.expires - std::time(nullptr)),
              "application/xcap-diff+xml", body, {}, [this, dialog, terminated](const SipResponse &response) {
                if (response.status_code < 200) return;
                auto it = key_subscriptions_.find(dialog);
                if (it == key_subscriptions_.end()) return;
                if (terminated || response.status_code >= 300)
                  key_subscriptions_.erase(it);
                else
                  it->second.pending = false;
              });
}

//------------------------------------------------------------------------------
// TS 33.180 clause 9.4.2: the floor keys of a user's leg: its CSK when this server serves the user,
// the SPK of the peer that serves it otherwise (clause 9.4.5).
ProtectedCall *McServer::floor_keys(const User &user) const {
  if (user.peer.empty()) return user.protection.get();
  const auto peer = peers_.find(user.peer);
  return peer == peers_.end() ? nullptr : peer->second.spk.get();
}

//------------------------------------------------------------------------------
// TS 24.380 clause 4.3.3.1 (TS 24.581 clause 4.3.3.1 for transmission control): the floor or transmission control
// SSRCs, in both directions, of the calls and relays whose floor control is under [keys]: the SSRC this server
// allocated for the user's messages (local) and the one the user allocated for this server's (remote). These
// streams go on when the key changes (ProtectedCall::set_floor) and are in use under it (peer_floor_ssrc_refused).
// [except], [except_relay]: a leg or relay left out.
std::set<std::uint32_t> McServer::floor_ssrcs_in_use(const ProtectedCall *keys, const Leg *except,
                                                     const Relay *except_relay) {
  std::set<std::uint32_t> ssrcs;
  if (!keys) return ssrcs;
  for (const auto &[dialog, leg] : legs_) {
    if (leg.get() == except || !floor_protected(*leg)) continue;
    const auto *user = by_id(leg->user);
    if (!user || floor_keys(*user) != keys) continue;
    ssrcs.insert(leg->local.floor_ssrc);
    if (leg->remote) ssrcs.insert(leg->remote->floor_ssrc);
    // TS 24.380 clause 14.2.7: without multiplexing, the user's own SSRC (RFC 3711 section 3.4: it goes on across a
    // new CSK like the others).
    ssrcs.insert(leg->learned_floor_ssrc);
    ssrcs.insert(leg->send_floor_ssrc);
  }
  // TS 33.180 clauses 9.4.2 and 9.4.5: a relayed call's floor control between the client and this server is under
  // the client's CSK, and between this server and the peer under their SPK (split_relay.cpp).
  for (const auto &[dialog, relay] : relays_) {
    if (relay.get() == except_relay) continue;
    const auto *user = by_id(relay->user);
    const auto peer = peers_.find(relay->peer);
    if ((!user || user->protection.get() != keys) && (peer == peers_.end() || peer->second.spk.get() != keys))
      continue;
    ssrcs.insert(relay->local.floor_ssrc);
    if (relay->client_remote) ssrcs.insert(relay->client_remote->floor_ssrc);
    if (relay->peer_remote) ssrcs.insert(relay->peer_remote->floor_ssrc);
    ssrcs.insert(relay->client_seen_ssrc);
    ssrcs.insert(relay->peer_seen_ssrc);
  }
  ssrcs.erase(0);
  return ssrcs;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 4.3.3.1: the SSRC the user allocates in its SDP ("mc_floor_ssrc", TS 24.581: "mc_transmission_
// ssrc") is the one this server "shall use in the RTCP header of the floor control messages it sends in this
// session". Refused: the SSRC this server allocated for the leg itself, and, when the leg's floor control is
// protected, an SSRC already used under the leg's floor key (the CSK, or the SPK of the user's server) for another
// stream in either direction: one that carried floor control under it (ProtectedCall::floor_ssrc_used) or one of
// another call that is under way (floor_ssrcs_in_use). Under AEAD_AES_128_GCM (TS 33.180 clause 9.4.8) a new stream
// of this server on such an SSRC would repeat an SRTCP IV (RFC 7714 section 9.1, RFC 3711 section 9.1: "Any fixed
// keystream output, generated from the same key and index MUST only be used to encrypt once"). A leg that goes on
// with the SSRC it already has (leg.remote) is not a new stream (mcx::floor_ssrc_refused). The callers
// refuse as for the leg's own SSRC: an INVITE's offer with 488 (TS 24.379 clause 10.1.1.4.2 step 2, "shall
// determine if the media parameters are acceptable [...] and if not reject the request with a SIP 488 (Not
// Acceptable Here) response"; RFC 3261 section 13.3.1.3, "A UAS rejecting an offer contained in an INVITE SHOULD
// return a 488 (Not Acceptable Here) response"), an answer to this server's offer by ending the dialog
// (media_answered).
bool McServer::peer_floor_ssrc_refused(const Leg &leg, std::uint32_t ssrc) {
  // A call over a pre-established session goes on with the session's floor control streams (same SSRCs, same SRTCP
  // contexts, their indexes still rising: RFC 7714 section 9.4's IVs stay unique); not a new stream to refuse.
  if (pre_session_call_setup_) return false;
  const auto *user = floor_protected(leg) ? by_id(leg.user) : nullptr;
  const auto *keys = user ? floor_keys(*user) : nullptr;
  const auto current = leg.remote ? std::optional(leg.remote->floor_ssrc) : std::nullopt;
  return floor_ssrc_refused(ssrc, leg.local.floor_ssrc, current, keys, floor_ssrcs_in_use(keys, &leg));
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 4.3.3.1 and 14.2.7: without multiplexing, the SSRC of the user's first floor control message,
// before this server learns it (floor_packet): refused when it is this server's own for the leg (both directions on
// one SSRC, RFC 3550 section 8.2), and, when the leg's floor control is protected, when it is already used under the
// leg's floor key for another stream, or is one of another call under way (floor_ssrcs_in_use): the user's new
// stream on it would repeat SRTCP IVs under AEAD_AES_128_GCM (RFC 7714 sections 8.4 and 9.4, RFC 3711 section 9.1;
// mcx::floor_ssrc_refused). Checked before the packet is authenticated, so that a refused SSRC gets no SRTCP context.
//
// When this server gave the user local.floor_ssrc (Leg::send_floor_ssrc set), that SSRC is the stream this server
// allocated for the user's messages, not a new one, and is accepted (floor_receive_ok leaves out the one this server
// sends with).
bool McServer::learned_floor_ssrc_refused(const Leg &leg, std::uint32_t ssrc) {
  if (leg.send_floor_ssrc && ssrc == leg.local.floor_ssrc) return false;
  const auto *user = floor_protected(leg) ? by_id(leg.user) : nullptr;
  const auto *keys = user ? floor_keys(*user) : nullptr;
  const auto own = floor_send_ssrc(leg.local.floor_ssrc, 0, leg.send_floor_ssrc);
  const bool refused = floor_ssrc_refused(ssrc, own, std::nullopt, keys, floor_ssrcs_in_use(keys, &leg));
  if (refused) event("floor_ssrc_refused", {{"user_id", leg.user}, {"ssrc", ssrc}, {"multiplexing", false}});
  return refused;
}

//------------------------------------------------------------------------------
// peer_floor_ssrc_refused for an offer before its leg exists, so that a refused SSRC is answered before the request
// changes anything (a participant preempted, calls released for a broadcast, an ambient listening call released):
// the SSRC is refused when floor control is to be protected ([protect_floor]) and it is already used under the
// user's floor key for another stream. The leg's own SSRC is drawn apart from the offered one (make_leg).
bool McServer::offered_floor_ssrc_refused(const User &user, bool protect_floor, std::uint32_t ssrc) {
  if (pre_session_call_setup_) return false; // as peer_floor_ssrc_refused
  const auto *keys = protect_floor ? floor_keys(user) : nullptr;
  return keys && (keys->floor_ssrc_used(ssrc) || floor_ssrcs_in_use(keys).contains(ssrc));
}

//------------------------------------------------------------------------------
// A relay forwards floor control re-protected (relay_media, TS 33.180 clauses 9.4.2 and 9.4.5): towards the client
// under the client's CSK with the SSRC the client allocated ([toward_client]: the client's SDP), towards the peer
// under the SPK with the SSRC the peer allocated (the peer's SDP; TS 24.380 clause 4.3.3.1). Each side's SDP goes
// on to the other side with its SSRC (mirror), so under each key the relay's side sends with one side's SSRC and
// receives the other's ([opposite], once known). This server sends on the SSRC of [media] under that key, so it is
// refused as for a leg (peer_floor_ssrc_refused, mcx::floor_ssrc_refused): when it is the opposite direction's (both
// senders would form the same SRTCP IVs, RFC 7714 sections 8.4 and 9.4), or when it is already used under the key
// for another stream: one that carried floor control under it, or one of another call or relay under way. The stream
// going on with the SSRC it has ([current]: a re-INVITE, a session refresh) is kept. Only protected floor control
// (media.protected_media) is checked.
bool McServer::relay_floor_ssrc_refused(const Relay &relay, bool toward_client, const MediaDescription &media,
                                        std::optional<std::uint32_t> current, std::optional<std::uint32_t> opposite) {
  if (media.control == MediaControl::none || !media.protected_media) return false;
  const ProtectedCall *keys = nullptr;
  if (toward_client) {
    if (const auto *user = by_id(relay.user)) keys = user->protection.get();
  } else if (const auto peer = peers_.find(relay.peer); peer != peers_.end()) {
    keys = peer->second.spk.get();
  }
  const bool refused =
      keys && floor_ssrc_refused(media.floor_ssrc, opposite, current, keys, floor_ssrcs_in_use(keys, nullptr, &relay));
  if (refused)
    event("relay_floor_ssrc_refused", {{"user_id", relay.user},
                                       {"ssrc", media.floor_ssrc},
                                       {"key", toward_client ? "csk" : "spk"},
                                       {"opposite", opposite == media.floor_ssrc}});
  return refused;
}

//------------------------------------------------------------------------------
// TS 33.180 clause 9.4.2: whether a leg with protected floor control has its floor key.
bool McServer::floor_key_ready(const Leg &leg) {
  if (!floor_protected(leg)) return true;
  auto *user = by_id(leg.user);
  auto *keys = user ? floor_keys(*user) : nullptr;
  return keys && keys->floor_ready();
}

//------------------------------------------------------------------------------
// Helper: end a protected leg that has no usable floor key.
void McServer::stop_unkeyed_leg(Leg &leg, const std::string &reason) {
  if (!leg.active) return;
  leg.active = false;
  event("protected_leg_ended", {{"user_id", leg.user}, {"reason", reason}});
  schedule([this, id = leg.user, session = leg.session] { disconnect_user(id, session); });
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.5 and TS 33.180 clause 9.4.2: send a floor control packet on a leg, protected when the
// call's floor control is; a leg without a usable key is stopped.
void McServer::transmit_floor(Leg &leg, const FloorPacket &packet) {
  if (!leg.active || leg.held || !leg.remote || !leg.floor) return;
  auto bytes = encode_floor(packet);
  if (floor_protected(leg)) {
    auto *user = by_id(leg.user);
    auto *keys = user ? floor_keys(*user) : nullptr;
    if (!keys || !keys->floor_ready()) {
      stop_unkeyed_leg(leg, "floor security unavailable or expired");
      return;
    }
    try {
      bytes = keys->protect_floor(bytes);
    } catch (const std::exception &error) {
      stop_unkeyed_leg(leg, error.what());
      return;
    }
  }
  send_to_peer(leg, LatchStream::control, bytes);
}

} // namespace mcx
