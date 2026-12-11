//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Lab-only transmission control commands of the MCVideo server (members of McvideoServer): stimuli a conformance
// bench needs on cue from a real transmission control server, sent through the operator's control FIFO
// ("openmcx-mcvideo-server --config <file> --command '<command>'"). Each is something TS 24.581 lets the
// transmission control server do (a "may", or a decision of its arbitration or reception control logic that the
// specification leaves to the server), but which this server's own logic does not take on its own in a short test.
// Nothing changes until a command is given; the one-shot ones apply once. The commands, by MCVideo ID:
//
//   tc-ack <user> <type>[,<type>...]  the next message of each type to the user asks for a Transmission control Ack
//                                     (the x bit, TS 24.581 clause 9.2.2.1). Types: granted, rejected, revoked,
//                                     queue-info, notification, receive-response, end-request, end-response,
//                                     reception-end-request, reception-end-response, end-notify, override, idle.
//   tc-revoke <user> <cause>          Transmission Revoked to the transmitting user (clause 6.3.4.5.2) with the Reject
//                                     Cause (clause 9.2.10.2); with #7 (Queue the transmission) its Queue Position
//                                     Request queues it again.
//   tc-end <user> [<cause>]           the server's Transmission End Request to the transmitting user (clauses
//                                     6.3.4.5.2, 6.3.5.5.10, 9.2.20; default cause #2, Media burst too long); its
//                                     Transmission End Response ends the permission (clause 6.3.4.5.7).
//   tc-reception-end <user>           Media Reception End Request to a receiving user (clause 6.3.7.4.8).
//   tc-override <user> [<overrider>]  Media Reception Override Notify to a receiving user (clause 6.3.7.4.6; 9.2.28).
//   tc-reject <user> [<cause>]        the user's next Transmission Request is rejected (clause 9.2.6.2; default #1).
//   tc-reject-receive <user> [<cause>] its next Receive Media Request is rejected (clause 6.3.7.3.4 step 2;
//                                     default #1, No permission to receive).
//   tc-early <user>                   the implicit Transmission Request of the user's next call is granted before
//                                     the SIP 200 (OK) is sent (clause 6.2.4.2.2 NOTE: the participant may receive a
//                                     transmission control message first).
//   tc-reset                          forget every one-shot command not yet applied.
//
// Specifications: TS 24.581 V19.2.0 (Rel-19).

#include "mcvideo_server.hpp"

#include <sstream>

namespace mcx {

namespace {
//------------------------------------------------------------------------------
// The tc-ack type names.
std::optional<transmission::Type> ack_type(const std::string &name) {
  using transmission::Type;
  static const std::map<std::string, Type> names{
      {"granted", Type::Granted},
      {"rejected", Type::Rejected},
      {"revoked", Type::Revoked},
      {"queue-info", Type::QueuePositionInfo},
      {"notification", Type::MediaTransmissionNotification},
      {"receive-response", Type::ReceiveMediaResponse},
      {"end-request", Type::EndRequest},
      {"end-response", Type::EndResponse},
      {"reception-end-request", Type::ReceptionEndRequest},
      {"reception-end-response", Type::ReceptionEndResponse},
      {"end-notify", Type::EndNotify},
      {"override", Type::ReceptionOverrideNotification},
      {"idle", Type::Idle}};
  const auto found = names.find(name);
  if (found == names.end()) return std::nullopt;
  return found->second;
}
} // namespace

//------------------------------------------------------------------------------
// Helper: the user's active leg with transmission control; transmitting: the one holding the permission to send, else
// one that receives another participant's transmission.
McvideoServer::Leg *McvideoServer::participant_leg(const std::string &user, bool transmitting) {
  for (auto &[dialog, leg] : legs_) {
    if (leg->user != user || !leg->active || !leg->remote || !leg->session || leg->session->no_media_control) continue;
    const auto owner = leg->session->arbitrator->owner();
    if (transmitting ? owner == user : owner && *owner != user) return leg.get();
  }
  return nullptr;
}

//------------------------------------------------------------------------------
// tc-early (TS 24.581 clause 6.2.4.2.2 NOTE): the implicit Transmission Request of a new leg is arbitrated now and
// its outcome sent before the SIP 200 (OK) that answers the INVITE; initial_service_state then has nothing to tell.
void McvideoServer::early_grant(Leg &leg) {
  const auto session = leg.session;
  if (!session || session->no_media_control || !leg.remote || session->arbitrator->owner()) return;
  const auto outcome = session->arbitrator->request(leg.user, monotonic_ms(), 0, false, 0);
  std::vector<FloorNotice> others;
  for (const auto &notice : outcome)
    if (notice.recipient == leg.user)
      media_control_notice(leg, notice);
    else
      others.push_back(notice);
  notices(*session, others);
  event("transmission_requested", {{"user_id", leg.user}, {"implicit", true}, {"before_answer", true}});
}

//------------------------------------------------------------------------------
// The lab-only "tc-..." commands (see the head of this file); false for any other command.
bool McvideoServer::service_command(const std::string &command) {
  using namespace mcx::transmission;
  if (!command.starts_with("tc-")) return false;
  std::istringstream words(command);
  std::string verb, user, argument;
  words >> verb >> user >> argument;
  const auto number = [&argument](std::uint16_t fallback) {
    try {
      return argument.empty() ? fallback : static_cast<std::uint16_t>(std::stoul(argument));
    } catch (const std::exception &) {
      return fallback;
    }
  };
  const auto done = [&](bool applied, const std::string &reason = {}) {
    event("lab_command", {{"command", command}, {"applied", applied}, {"reason", reason}});
    return true;
  };
  if (verb == "tc-reset") {
    tc_ack_.clear();
    tc_reject_.clear();
    tc_reject_receive_.clear();
    tc_early_.clear();
    tc_requeue_.clear();
    return done(true);
  }
  if (user.empty()) return done(false, "no user");
  if (verb == "tc-ack") {
    std::istringstream list(argument);
    std::string name;
    while (std::getline(list, name, ',')) {
      const auto type = ack_type(name);
      if (!type) return done(false, "unknown message type " + name);
      tc_ack_[user].insert(*type);
    }
    return done(true);
  }
  if (verb == "tc-reject") {
    tc_reject_[user] = number(1);
    return done(true);
  }
  if (verb == "tc-reject-receive") {
    tc_reject_receive_[user] = number(1);
    return done(true);
  }
  if (verb == "tc-early") {
    tc_early_.insert(user);
    return done(true);
  }
  if (verb == "tc-revoke" || verb == "tc-end") {
    auto *leg = participant_leg(user, true);
    if (!leg) return done(false, "the user does not transmit");
    const auto cause = number(verb == "tc-end" ? 2 : 5);
    if (verb == "tc-revoke") {
      // TS 24.581 clauses 6.3.4.5.2 and 6.3.5.5.5: the Transmission Revoke with its Reject Cause. Cause #7: the
      // participant leaves the transmission, which ends for the others, and asks for its queue position next.
      send_notice(*leg, {FloorNoticeKind::Revoke, user, user, cause});
      if (cause == 7) {
        tc_requeue_.insert(user);
        notices(*leg->session, leg->session->arbitrator->release(user, monotonic_ms()));
      }
      return done(true);
    }
    tc_ending_.insert(user);
    send_transmission({Type::EndRequest,
                       false,
                       leg->remote->floor_ssrc,
                       {transmitting_user_field(user), audio_ssrc_field(leg->audio_ssrc),
                        video_ssrc_field(leg->video_ssrc), reject_cause_field(cause)}},
                      *leg);
    return done(true);
  }
  if (verb == "tc-reception-end" || verb == "tc-override") {
    auto *leg = participant_leg(user, false);
    if (!leg) return done(false, "the user receives no transmission");
    const auto *transmitter = transmitter_leg(leg->session);
    if (!transmitter) return done(false, "no transmitter");
    if (verb == "tc-reception-end") {
      // TS 24.581 clause 6.3.7.4.8: stop sending the media, Media Reception End Request naming the transmission.
      leg->receiving = false;
      send_transmission({Type::ReceptionEndRequest, false, leg->remote->floor_ssrc,
                         transmitter_fields(leg->session)},
                        *leg);
      return done(true);
    }
    // TS 24.581 clause 6.3.7.4.6 (table 9.2.28-1): the User ID of the receiving user, the SSRC of the transmitter,
    // the Overriding ID (the operator's, default the transmitter) and the Overridden ID (the transmitter).
    auto overriding = user_id_field(argument.empty() ? transmitter->user : argument);
    overriding.id = static_cast<std::uint8_t>(Field::OverridingId);
    auto overridden = user_id_field(transmitter->user);
    overridden.id = static_cast<std::uint8_t>(Field::OverriddenId);
    send_transmission({Type::ReceptionOverrideNotification,
                       false,
                       leg->remote->floor_ssrc,
                       {user_id_field(user), audio_ssrc_field(transmitter->video_ssrc), overriding, overridden}},
                      *leg);
    return done(true);
  }
  return done(false, "unknown command");
}

} // namespace mcx
