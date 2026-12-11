//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The shared core of the MCPTT and MCVideo servers of OpenMCS: the controlling and participating functions
// common to MCPTT (TS 24.379) and MCVideo (TS 24.281) on TS 23.280, driving the media plane control of a call
// through MediaPlaneController, and the security of both (TS 33.180). The MCPTT server (src/mcptt, floor
// control of TS 24.380) and the MCVideo server (src/mcvideo, transmission control of TS 24.581, video push and
// pull, recording) derive from McServer, pass their service profile and implement its service hooks.
//
// The class is declared here; its member functions are defined in the files of this directory,
// one per topic.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19),
// TS 24.581 V19.2.0 (Rel-19), TS 23.379 V19.11.0 (Rel-19), TS 23.280 V19.10.1 (Rel-19), TS 24.481 V19.3.0 (Rel-19),
// TS 24.484 V19.6.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19), TS 24.545, TS 29.283, RFC 3891, RFC 5359, RFC 5874.
#pragma once

#include "mcx/acknowledged_call.hpp"
#include "mcx/adhoc_call.hpp"
#include "mcx/admission.hpp"
#include "mcx/af.hpp"
#include "mcx/diameter.hpp"
#include "mcx/floor.hpp"
#include "mcx/group_dynamic_data.hpp"
#include "mcx/http.hpp"
#include "mcx/ice.hpp"
#include "mcx/key_client.hpp"
#include "mcx/key_documents.hpp"
#include "mcx/latching.hpp"
#include "mcx/location.hpp"
#include "mcx/mbms.hpp"
#include "mcx/mbms_usage.hpp"
#include "mcx/media.hpp"
#include "mcx/multicast.hpp"
#include "mcx/non_controlling.hpp"
#include "mcx/pre_established.hpp"
#include "mcx/priority_receipt.hpp"
#include "mcx/refer.hpp"
#include "mcx/private_call.hpp"
#include "mcx/protected_call.hpp"
#include "mcx/runtime.hpp"
#include "mcx/rx.hpp"
#include "mcx/seal_location.hpp"
#include "mcx/video.hpp"
#include "mcx/warning.hpp"
#include "mcx/xml_security.hpp"
#include "parts/affiliation_subscriptions.hpp"
#include "parts/alias_registry.hpp"
#include "parts/common_services.hpp"
#include "parts/counters.hpp"
#include "parts/service_config_client.hpp"
#include "parts/location_service.hpp"
#include "parts/message_parts.hpp"
#include "parts/peer_registration.hpp"
#include "parts/peers.hpp"
#include "parts/program.hpp"
#include "parts/served_users.hpp"
#include "parts/settings_subscriptions.hpp"
#include "group_session.hpp"
#include "parts/task_queue.hpp"
#include "pre_session_rules.hpp"
#include "request_values.hpp"

#include <atomic>
#include <csignal>
#include <cstring>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <mutex>
#include <set>
#include <span>
#include <thread>
#include <utility>

namespace mcx {
class McServer {
protected:
  //------------------------------------------------------------------------------
  // A service authorised user: the binding of MCPTT ID, MCPTT client ID and public user identity
  // (TS 24.379 clause 7.3.3 step 5a), and the user's affiliated groups (TS 24.379 clause 9.2.2.2.2).
  // The shared served user (parts/served_users.hpp; peer: the participating server of a user served elsewhere, over
  // MCPTT-3, TS 23.379 clause 7.5.2.4), with the core's own: the p-id of the affiliation PUBLISH being handled, for
  // the NOTIFY it triggers (TS 24.379 clause 9.2.2.2.5 step 3d, TS 24.281 clause 8.2.2.2.5 step 3d), the floor and
  // media keys of its calls. Its affiliation status subscriptions are in affiliation_subscriptions_ (ServedUser's
  // subscription is the MCData server's).
  struct User : ServedUser {
    std::string handled_pid;
    std::shared_ptr<ProtectedCall> protection;
    // TS 33.180 clause 9.2.1.4: the CSK-ID a renewal key download was sent for (0: none), and when another may be
    // sent for it if it has not been replaced by then (monotonic ms).
    std::uint32_t csk_renewing = 0;
    std::uint64_t csk_renewal_retry_ms = 0;
  };

  //------------------------------------------------------------------------------
  // A participant's subscription to the conference event package of its call (TS 24.379 clause 10.1.3.4.1).
  struct ConferenceSubscription {
    std::string user, dialog;
    std::int64_t expires = 0;
    std::uint32_t version = 0;
  };

  //------------------------------------------------------------------------------
  // The priority call conditions of a call at the controlling function: the in-progress emergency and
  // imminent peril states and the emergency alerts (TS 24.379 clause 6.3.3.1).
  struct PriorityState {
    bool emergency = false, imminent = false;
    std::set<std::string> emergency_users, imminent_users, alerts;
    std::uint64_t emergency_deadline = 0;
    Json profile = Json::object();
    std::map<std::string, EmergencyLocation> alert_locations;
  };

  //------------------------------------------------------------------------------
  // A call at the controlling function: a group call (TS 24.379 clause 10.1.1.4) or a private call
  // (TS 24.379 clause 11.1.1.4), and for MCVideo their counterparts of TS 24.281.
  struct Session {
    // For a private call, group is an internal key ("private:<id>") that can
    // never collide with a group URI; target is the called MCPTT ID.
    std::string group, uri, initiator;
    bool private_call = false;
    PrivateCallRequest private_request;
    // First-to-answer call (TS 24.379 clause 11.1.1): every permitted invitee rings;
    // the first to answer becomes private_request.target and the others are
    // cancelled or released with "not selected for call".
    bool first_to_answer = false, progress_sent = false;
    // MCVideo one-to-one video push or pull (TS 24.281 clauses 13.2 and 12.2): a private call
    // whose <session-type> the callee also receives; the pushing caller, or the
    // pulled callee, is the one that transmits. Empty for any other private call.
    std::string video_mode;
    // A one-to-server video push or a one-from-server video pull (TS 24.281 clauses
    // 13.2.3.2.3 and 12.2.3.2.5): the server itself records the pushed video ("record"), or
    // streams a recording ("stream"), named by recording_url.
    std::string server_video, recording_url;
    std::shared_ptr<std::ofstream> recording;
    std::uint64_t recording_start = 0;
    unsigned recorded = 0;
    std::vector<std::pair<std::uint64_t, RtpPacket>> playback; // offset (ms), packet
    std::size_t playback_next = 0;
    std::uint64_t playback_start = 0;
    // The target was admitted outside the <PrivateCall> list: a transferred,
    // forwarded or functional-alias call (TS 24.379 clause 11.1.1.3.1.1 steps 11c to 11e).
    bool list_exempt = false;
    // Announced transfer (TS 24.379 clause 11.1.8.2.3): a call to the target carrying
    // <transfer-announced-ind>, whose answer returns the target's dialog as
    // <replaces-header-value>; and the transferred user's call that replaces it
    // (the Replaces value of RFC 3891 passed on to the target).
    bool transfer_announced = false;
    std::string replaces_value, replaces_header;
    // The caller's transfer and forwarding indications passed on to the called user (TS 24.379 clause 6.3.3.1.2
    // step 11, private_call_passed_info): the service elements and the forwarding lists.
    McpttInfo passed_info;
    // Ambient listening call (TS 24.379 clause 11.1.6), also a private_call session:
    // the ambient listening type ("remote-init" or "local-init"), the listening
    // and listened-to MCPTT IDs, and once a release is triggered by the server
    // (TS 24.379 clause 11.1.6.4.3), the <release-reason> for the listening user's BYE.
    std::string ambient, listening, listened_to, ambient_release_reason;
    bool ambient_released = false;
    // What waits for the listened-to user's dialog to end in a server release: the
    // invitation of that user to the call that triggered it.
    std::vector<std::function<void()>> after_release;
    // The invitation of a private call waits for such a release; setup is not
    // supervised until it is sent.
    bool invitation_deferred = false;
    // End-to-end protection with a PCK (TS 33.180 clause 7.2.2): the caller's I_MESSAGE is
    // passed unchanged to the callee (TS 24.379 clause 6.3.2.1.1.1 step 4, applied by clause
    // 6.3.2.2.1); the server never holds the PCK and relays the SRTP as it is. Floor control
    // uses each user's CSK.
    bool protected_private = false;
    std::string private_key_mgmt;
    std::vector<std::string> invitees;
    // Private call priority (TS 24.379 clauses 11.1.1.4.3 to 11.1.1.4.6): the controlling
    // function's cache of the in-progress emergency private call state and alerts.
    PriorityState priority;
    std::vector<SipHeader> answer_headers;
    int failure_status = 0;
    std::string failure_warning;
    // The callee's failure response bodies passed on with it (relayed_failure_parts).
    std::vector<BodyPart> failure_parts;
    // A callee leg found no free media ports: the caller gets 500 with Retry-After (see CapacityReached).
    bool capacity_reached = false;
    // Call forwarding on no answer (TS 24.379 clause 6.3.2.5): timer TNP1's expiry and
    // the call forwarding settings of the called user.
    std::uint64_t no_answer_deadline = 0;
    std::optional<CallForwarding> no_answer_forwarding;
    Json policy;
    std::vector<std::string> members;
    // The acknowledged group call (TS 24.379 clause 6.3.3.3, TS 24.281 clause 6.3.3.3; acknowledged_call.hpp).
    // required: the affiliated <on-network-required> members of the group document (call_policy required_members),
    // set when the members are invited; with any, TNG1 (acknowledged call setup timer) runs until tng1_deadline
    // (0: never started). invited: the members an invitation was sent to. refused: the final SIP 4xx, 5xx or 6xx
    // status of each invited member that sent one. proceeded_without: the SIP 200 (OK) to the originator carried
    // warning 111, so that the SIP INFO request with the <non-acknowledged-user> elements follows its ACK. At the
    // controlling function of a temporary group session, required also holds each constituent group whose
    // non-controlling function gave the indication of required group members while TNG1 ran (clause 10.1.1.4.2); the
    // non-controlling function runs the timer for the required members of its own group (clause 10.1.1.5.2.2).
    std::set<std::string> required, invited;
    std::map<std::string, int> refused;
    std::uint64_t tng1_deadline = 0;
    bool proceeded_without = false;
    std::unique_ptr<MediaPlaneController> arbitrator; // floor or transmission control
    // A private call without media plane control: an MCVideo call without
    // transmission control (TS 24.281 clause 10.2.3) or an MCPTT call without floor control
    // (TS 24.379 clause 11.1.2). Both parties send at once, nothing is arbitrated, and only
    // the clients end the call (TS 24.379 clause 11.1.4.1 NOTE).
    bool no_media_control = false;
    std::set<std::string> dialogs, late_entry_pending;
    std::uint64_t created = 0, last_media = 0, last_policy_check = 0;
    bool established = false;
    // Broadcast group call (TS 24.379 clause 4.12): only the initiator transmits and
    // the call ends when that transmission completes.
    bool broadcast = false, broadcast_transmitted = false, broadcast_released = false;
    // Chat group call (TS 24.379 clause 10.1.2): members join individually; the
    // controlling function never invites and there is no initiator policy.
    bool chat = false;
    // Ad hoc group call (TS 24.379 clause 17): group is a server-generated ad hoc
    // group identity; members are the initiator plus the listed invitees,
    // implicitly affiliated for the life of the call.
    bool adhoc = false;
    // Ad hoc participant criteria (TS 24.379 clause 17.4.6) and the users that matched them at
    // the last evaluation.
    std::string criteria;
    std::set<std::string> criteria_matches;
    // TS 24.379 clauses 17.4.5.2.1 steps 4a and 5a: users invited or removed by a modification (clause 17.2.6),
    // which the criteria do not remove or invite again.
    std::set<std::string> manual_invites, manual_removals;
    // Functional aliases (TS 24.379 clause 9A): the initiator's active alias presented to the
    // other participants, and for a call to an alias, the called alias.
    std::string initiator_alias, called_alias;
    std::map<std::string, std::string> participant_aliases;
    // An end-to-end protected ad hoc group call (TS 24.379 clauses 17.1 and 17.4.2.2 step 11, TS 24.281 clause
    // 22.4.2.2): the preconfigured group whose GMK keys its media (TS 33.180 clause 7.3), named to every participant in
    // <preconfigured-group-id>, and that group's document (its members hold the GMK). Empty: media in the clear.
    std::string security_group;
    Json security_document;
    // An ad hoc group call's application priority (TS 24.379 clause 17.4.2.2 step 14C, TS 24.281 clause 22.4.2.2): the
    // initiator's <user-requested-priority>, used as given (NOTE 4: how it may be modified is out of scope), sent as
    // <used-priority> to every invitee (clause 17.4.2.1.1 4) f)) and to the initiator (2xx step 4 d)).
    std::optional<unsigned> used_priority;
    // Broadcast group hierarchy (TS 23.379 clause 10.6.2.5.2; project profile, as TS
    // 24.379 clause 4.12 defines no stage-3 procedure): "group-broadcast" delivers via
    // the subordinate groups, "user-broadcast" to the group's users. Fan-out
    // waits until the users of preempted calls have left them.
    std::string hierarchy;
    std::vector<std::string> subordinate_groups;
    std::set<std::string> awaiting_users;
    std::uint64_t awaiting_since = 0;
    bool awaiting_fanout = false;
    // Broadcast override (TS 23.379 clause 10.6.2.5 NOTE 3): users listed in
    // call_policy.broadcast_overriders who have taken over the transmission.
    std::set<std::string> broadcast_overriders;
    std::uint64_t normal_since = 0;
    std::map<std::string, ConferenceSubscription> subscriptions;
    // TS 24.380 clauses 6.3.4.2.2 step 4 and 6.3.4.8: a call on a temporary group formed by the GMS (a temporary group
    // session) is in 'G: Initialising' until the initiator's leg is active and every constituent group invited has
    // given its final SIP response (floor_initialising_check). temporary_group: the call is a temporary group session
    // (its floor control messages carry the Floor Indicator bit H, TS 24.380 clause 8.2.3.15).
    bool floor_initialising = false, temporary_group = false;
    // TS 24.379 clauses 10.1.1.5.2.2 and 10.1.1.5.2.3, TS 24.380 clause 6.5: this server acts as the non-controlling
    // MCPTT function of the group in the temporary group session nc_temporary, whose controlling function is reached
    // over the leg nc_link: the floor control server interface (non_controlling) relays the floor control of the
    // group's clients, and the arbitrator is not used. nc_merged: the group's call was ongoing and was joined to the
    // temporary group session (clause 10.1.1.5.2.3); it is split again when that session ends (clause 10.1.1.5.2.4).
    // nc_speaker: the current speaker, sent in a SIP INFO request once the ACK arrives (clause 10.1.1.5.2.3 step 9).
    // nc_originated: the call was placed by a client of the group on the temporary group and this function sent the
    // INVITE to the controlling function (clause 10.1.1.5.5); nc_origin_pending: that INVITE has no final response
    // yet, and the client is answered when it comes. While nc_temporary is set, the call's priority is the one the
    // controlling function gave in its INVITE (priority, call_priority), not the group's own.
    std::unique_ptr<NonControllingRelay> non_controlling;
    std::string nc_temporary, nc_link;
    bool nc_merged = false, nc_originated = false, nc_origin_pending = false;
    std::optional<FloorRequestBody> nc_speaker;
    // TS 24.380 clauses 6.5.2.3.2 and 6.5.2.3.3 step 2: the active floor request queue of a call joined to the
    // temporary group session, kept at the switch (step 1), and sent to the controlling function as Floor Requests
    // once the ACK came (nc_acked) and the controlling function has given the floor state over the link
    // (nc_floor_heard): it discards floor control messages in 'G: Initialising' (clause 6.3.4.1).
    std::vector<QueuedFloorRequest> nc_queue;
    bool nc_acked = false, nc_floor_heard = false;
  };

  //------------------------------------------------------------------------------
  // One user's dialog in a call, with its media and its floor (or transmission) control channel towards
  // the floor participant (TS 24.380 clause 6.3.5, TS 24.581 clause 6.3).
  struct Leg {
    std::string dialog, user;
    // TS 24.379 clause 10.1.1.3.1.2: the dialog of the pre-established session this leg's call runs over (its
    // media and media plane control are the session's; Connect and Disconnect take the place of the leg's SIP
    // answer and BYE); empty for an on-demand leg.
    std::string pre_session;
    // RFC 3891: the Replaces of the INVITE inviting this leg's user, naming the pre-established session it replaces
    // (TS 24.379 clauses 6.3.2.2.5.3 step 1 a and 6.3.2.2.6.3 step 1 a i); set by pre_session_invite_member.
    std::string replaces;
    std::shared_ptr<Session> session;
    std::uint8_t granted_priority = 0;
    MediaDescription local;
    std::optional<MediaDescription> remote;
    std::unique_ptr<UdpSocket> audio, floor, video; // video: MCVideo only
    bool active = false, origin = false, fanned_out = false, floor_granted = false, incoming_offer = false;
    bool awaiting_answer = false;
    // TS 24.380 clause 6.3.4.8.1: the constituent group of a temporary group session this leg's invitation was sent
    // for while the call was in 'G: Initialising'; its final SIP response is awaited there.
    std::string constituent;
    // TS 24.379 clauses 10.1.1.4.1.2 and 10.1.1.5: a leg between two MCPTT functions of a temporary group session. At
    // the controlling function, the leg to a constituent group's non-controlling function (user: the constituent
    // group's ID, its floor participant in the arbitration); at the non-controlling function, the leg from the
    // controlling function (user: the temporary group's ID). link_talker and link_track (controlling function): the
    // user behind the non-controlling function who last asked for the floor and the Track Info of that request,
    // returned with the arbitration's answer (TS 24.380 clauses 6.3.4.8.4 step 1c i and 6.5.4.6).
    // awaiting_floor_info: its 200 (OK) said "floor-taken", and the SIP INFO with the floor request is awaited
    // (TS 24.379 clause 10.1.1.4.1.2, 2xx step 3).
    // link_required (controlling function): its SIP 183 (Session Progress) carried the indication of required group
    // members (<required>, TS 24.379 clause 10.1.1.4.2 item 4), so that its SIP 200 (OK) is awaited while TNG1 runs;
    // link_without_required: its SIP 200 (OK) carried warning 111 (it proceeded without all its required members).
    bool function_link = false, awaiting_floor_info = false, link_required = false, link_without_required = false;
    std::string link_peer; // the other function's server (peers_), for its SDP address
    std::string link_talker;
    std::optional<TrackInfo> link_track;

    // At the controlling function: the Floor Requests of other clients behind the same non-controlling function, made
    // while the constituent group's floor participant holds the floor or a queued request for another client (local
    // policy, src/mcptt/floor_control.cpp); each is passed to the arbitration in turn once that one ends. Kept in
    // arrival order. link_notice_track: the Track Info a notice to one of them carries (send_floor_notice).
    struct LinkWaiting {
      TrackInfo track;
      std::string user;
      std::uint8_t priority{};
    };

    std::vector<LinkWaiting> link_waiting;
    std::optional<TrackInfo> link_notice_track;
    // TS 24.380 clause 6.5.2.3.3 step 2a i: the client's last Floor Request, whose fields go to the controlling
    // function if the request is queued when the call is joined to a temporary group session.
    std::optional<FloorPacket> floor_request;
    // This server answered the user's INVITE with a 2xx and waits for its ACK: the user, which offered, is ready to
    // receive media (RFC 3264 section 5.1), and this server, having sent its answer, may send it media at once
    // (section 6.1). The leg receives the call's media from then on; it takes part in it once confirmed (active).
    bool answer_sent = false;
    // Put on hold by its user (RFC 5359 section 2.1, for an announced transfer, TS 24.379
    // clause 11.1.8.2.3 step 1): no media or floor control is sent to or taken from it.
    bool held = false;
    // TS 24.379 clause 6.3.3.2.4 3A): the user's BYE (or, over a pre-established session, its REFER "BYE", client
    // clause 17.2.3.2.1 1)) carried the Reason "User requested release": an ad hoc group call ends for all when the user
    // is authorised (adhoc_release_authorised).
    bool release_requested = false;
    // TS 24.281 clause 6.2.4.1 4): the participant's BYE had the Reason "User migration" (clause 22.4.3.2 step 2).
    bool leaving_migration = false;
    SipResponse answer;
    std::optional<McpttInfo> pending_priority_info;

    //------------------------------------------------------------------------------
    // A priority state change queued for the participant's re-INVITE (TS 24.379 clauses 6.3.3.1.6,
    // 6.3.3.1.10 and 6.3.3.1.15).
    struct PriorityNotification {
      McpttInfo info;
      std::vector<SipHeader> headers;
    };

    std::deque<PriorityNotification> priority_notifications;
    bool priority_notification_pending = false;
    std::uint64_t priority_notification_retry = 0;
    std::uint32_t audio_ssrc = random_ssrc();
    std::uint32_t video_ssrc = random_ssrc(); // assigned with the transmission grant (TS 24.581 clause 9.2.5)
    // MCPTT (TS 24.380 clauses 14.3.5 and 14.3.6): the answer to the initial INVITE accepted the participant's
    // implicit floor request (processed, and cleared, once the leg is active: initial_service_state), and the
    // "mc_ssrc" it returned, which the first Floor Granted assigns (0: none).
    bool implicit_floor = false;
    std::uint32_t implicit_audio_ssrc = 0;
    // TS 24.380 clause 14.3.4: the 200 (OK) to the initial INVITE granted the floor with "mc_granted"
    // (grant_implicit_in_answer); the grant sends no Floor Granted, and the leg, permitted from then on, is told no
    // floor state when it becomes active (initial_floor_state).
    bool granted_by_answer = false;
    // MCVideo (TS 24.581 clauses 14.3.7 and 14.3.8): the "mc_video_ssrc" the answer returned with "mc_audio_ssrc"
    // (implicit_audio_ssrc), which the first Transmission Granted assigns (0: none).
    std::uint32_t implicit_video_ssrc = 0;
    // MCVideo reception control (TS 24.581 clause 4.1.1.2): whether this participant accepted
    // the current transmission (Receive Media Request) and gets its video relayed.
    bool receiving = true;
    std::uint16_t floor_sequence = 0;
    std::unique_ptr<FloorAckRetry> floor_retries;
    // TS 24.380 clauses 4.3.3.1 and 14.2.7: without multiplexing (the user's SDP has no "mc_floor_ssrc",
    // remote->floor_ssrc 0) the user's floor control messages carry its own SSRC, learned from its first accepted
    // message (floor_receive_ok); 0 until then. Reset when the user's floor control channel changes (set_leg_remote).
    std::uint32_t learned_floor_ssrc = 0;
    // Without multiplexing, when this server's SDP gave the user local.floor_ssrc (clause 4.3.3.1: the user "shall use"
    // it), the SSRC this server sends its own messages with, so that the two directions do not share one (RFC 3550
    // section 8.2, RFC 7714 section 9.1); 0: this server sends with local.floor_ssrc (floor_send_ssrc).
    std::uint32_t send_floor_ssrc = 0;
    // TS 24.380 clause 6.3.5.7 (TS 24.581 clause 6.3.5.7): 'U: not permitted but sends media', entered with a
    // Floor Revoke cause #3 and left on Floor Release (Transmission End Request) or a grant; T8 (TS 24.581: T3)
    // repeats the revoke. released_floor: the participant left 'U: permitted' with its own Floor Release, for
    // clause 6.3.5.3.8.
    bool sends_without_permission = false, released_floor = false;
    std::uint64_t unpermitted_revoke_ms = 0, unpermitted_media_ms = 0;
    // RFC 4961 (media.latching, include/mcx/latching.hpp): the addresses the client's media, media plane control and
    // video latched to; set from each negotiated SDP by set_leg_remote. Off (the SDP addresses) unless configured.
    MediaLatch latch;
  };

  //------------------------------------------------------------------------------
  // A group member's subscription to the group's GKTP document, its group key (TS 24.481 clause 7.7).
  struct KeySubscription {
    std::string user, group, dialog;
    std::int64_t expires = 0;
    std::uint32_t key_id = 0;
    std::uint64_t next_poll = 0;
    bool pending = false;
    bool identity_hiding = false; // the CSK came in the initial SUBSCRIBE (subscription_protection)
  };

  std::map<std::string, KeySubscription> key_subscriptions_;
  // How often the GKTP document of a key subscription is polled at the GMS (a local choice; TS 24.481 clause 7.7
  // gives no interval).
  static constexpr std::uint64_t key_poll_ms = 5000;
  // The GMS's answer for one group, user and known key, shared by the subscriptions that ask the same within
  // key_answer_ms: each poll is a blocking HTTP request, and a user may hold many subscriptions to one group's GKTP
  // (TS 24.481 clause 7.7), such as those of an earlier client instance that no NOTIFY has yet shown to be gone (RFC
  // 6665 section 4.2.2), which otherwise hold this server's loop up and delay the NOTIFY of a new group key.
  struct KeyAnswer {
    HttpResponse reply;
    std::uint64_t until = 0;
  };

  std::map<std::string, KeyAnswer> key_answers_;
  static constexpr std::uint64_t key_answer_ms = 1000;
  std::unique_ptr<KeyClient> keys_;
  // The MC service this server provides (TS 24.379 or TS 24.281): the profile its program passes, which the
  // configuration's "service" ("mcptt", the default, or "mcvideo") must name.
  const ServiceProfile &svc_;

  // ---- Service information (service_info.cpp): the MCPTT or MCVideo profile ----
  static const ServiceProfile &configured_service(const ServiceProfile &served, const Json &cfg);

  [[nodiscard]] std::string feature_accept() const;

  [[nodiscard]] std::string icsi_accept() const;

  [[nodiscard]] std::string service_tags() const;

  std::unique_ptr<MediaPlaneController> make_media_control(std::vector<std::string> members,
                                                           const FloorArbitratorOptions &options) const;

  [[nodiscard]] std::string warn(Warning warning, std::string_view detail = {}) const;

  // TS 24.379 clause 4.4.1 (TS 24.281 clause 4.4.1): a Warning header field value from this server, with its host
  // name (the SIP advertised host) as warn-agent.
  [[nodiscard]] std::string warning_value(std::string_view text) const {
    return mcx::warning_value(cfg_.at("sip").at("advertise").get<std::string>(), text);
  }

  [[nodiscard]] Affiliation service_affiliation(const std::string &user, const std::string &client) const {
    return mcx::service_affiliation(svc_, user, client, random_id());
  }

  [[nodiscard]] bool own_affiliation(const Affiliation &affiliation) const;

  [[nodiscard]] std::string service_info_xml_(const McpttInfo &info) const { return service_info_xml(info, svc_); }

  [[nodiscard]] McpttInfo parse_service_info_(std::string_view xml) const { return parse_service_info(xml, svc_); }

  [[nodiscard]] std::vector<BodyPart> service_parts(const McpttInfo &info) const { return info_parts(info, svc_); }

  Json cfg_, status_;
  HttpClient http_;
  // TS 33.180 annex B.11.2: the access tokens of the users, checked against IdMS's keys.
  AccessTokens tokens_;
  Control control_;
  // The process's freeDiameter core, shared by MCPTT-2 and Rx (src/common/diameter_core.hpp); null when neither
  // is configured.
  std::shared_ptr<DiameterCore> diameter_core_;
  // MCPTT-2 (TS 23.379 clause 7.5.2.3, TS 29.283); an MCVideo server reads the profile from the CMS instead
  // (MCVideo-2 is not used), so it runs without "diameter_config".
  std::unique_ptr<DiameterProfileClient> diameter_;

  SipEngine sip_;
  // The dialogs this server ended with its own BYE (bye()), until they are disconnected: a leg that ends otherwise
  // with a 200 was ended by its user (TS 24.379 clause 17.4.3.2, TS 24.281 clause 22.4.3.2).
  std::set<std::string> ended_here_;

  // sip_.bye, recording the dialog in ended_here_.
  void bye(std::string_view dialog, SipResponseHandler handler = {}, const std::vector<SipHeader> &headers = {},
           const std::vector<BodyPart> &parts = {}) {
    ended_here_.insert(std::string(dialog));
    // TS 24.380 clause 9.3.2.4.5: the call of a leg over a pre-established session ends with Disconnect; the
    // session stays.
    if (const auto found = legs_.find(std::string(dialog)); found != legs_.end() && !found->second->pre_session.empty()) {
      // MCVideo, TS 24.281 clause 15.3.2.3: the controlling function's BYE of an ambient viewing call with an
      // mcvideo-info body becomes a SIP INFO in the session's dialog (pre_session_release_info).
      if (pre_session_no_media_control() && !parts.empty()) return pre_session_release_info(found->second, parts);
      return pre_session_end_call(found->second);
    }
    // The same for the client side of a call relayed over a pre-established session (pre_session_split.cpp).
    if (pre_session_relay_bye(dialog)) return;
    sip_.bye(dialog, std::move(handler), headers, parts);
  }

  std::map<std::string, User> users_;
  std::map<std::string, std::shared_ptr<Leg>> legs_;
  std::map<std::string, std::shared_ptr<Session>> sessions_;
  // Group calls being released (every remaining dialog ended by this server's BYE) that a new call of the same group
  // replaced in sessions_ (TS 24.379 clause 10.1.1.4.2 steps 9 and 14, group_session_releasing), by session URI, until
  // their last leg is gone (release_departed_leg).
  std::map<std::string, std::shared_ptr<Session>> released_sessions_;
  TaskQueue pending_;
  std::uint64_t last_save_ = 0;
  std::uint64_t csk_renewal_checked_ms_ = 0; // csk_renewal_tick, once a second
  unsigned next_port_ = 0;
  std::string core_address_, session_service_;
  std::map<std::string, PriorityState> priorities_;
  // AF role towards policy control (TS 24.379 clause 4.13; src/server/policy.cpp): N5 for 5G access (TS 29.514,
  // "pcf" block) and Rx for EPS access (TS 29.214, MCPTT-5, "rx" block). An active leg whose UE is on one of their
  // accesses has a policy session with that client, keyed by the leg's dialog; any other leg (WLAN) has none.
  std::vector<std::unique_ptr<af::PolicyClient>> policy_clients_;
  std::uint64_t policy_checked_ = 0;
  static std::shared_ptr<DiameterCore> start_diameter_core_for(const Json &cfg);
  void policy_start();
  af::PolicyClient *policy_client_for(const Leg &leg) const;
  std::optional<af::SessionRequest> policy_request(const Leg &leg) const;
  void policy_open(const Leg &leg);
  void policy_event(af::PolicyClient &client, const af::Event &result);
  void policy_tick(std::uint64_t now);
  void policy_stop();
  // Functional alias activation state (TS 24.379 clause 9A.2.2.3.2): alias -> MCPTT
  // IDs in activation order. The server both serves the user and owns aliases.
  AliasRegistry functional_aliases_;
  // The "take-over-possible" functional alias status (TS 24.379 clause 3.1, TS 24.281 clause 3.1): user -> the aliases
  // whose activation it asked for and that it may take over, until its next request for them.
  std::map<std::string, std::set<std::string>> alias_takeover_possible_;

  //------------------------------------------------------------------------------
  // Functional alias status subscriptions (TS 24.379 clauses 9A.2.2.2.4 and 9A.2.2.3.4, TS 24.281
  // clauses 20.2.2.2.4 and 20.2.2.3.4), by dialog: the subscriber, and either the user whose
  // aliases or the alias whose users it follows.
  struct AliasSubscription {
    std::string subscriber, user, alias;
    std::int64_t expires = 0;
  };

  std::map<std::string, AliasSubscription> alias_subscriptions_;

  // Split servers (TS 24.379 clause 9A.2.2.2.2): the functional alias information entries of each served user whose
  // aliases another server owns: user -> alias -> status ("activating", "activated", "deactivating"), the p-id-fa of
  // the client's PUBLISH that set it (clause 9A.2.2.2.2 item 4; empty for a change of the server's own), the take-over
  // request and the current p-id-fa of the status change passed on (clause 9A.2.2.2.6 step 7).
  struct ServedAlias {
    std::string status, publish_id, onward_id;
    bool take_over = false;
  };

  std::map<std::string, std::map<std::string, ServedAlias>> served_aliases_;

  // This server's subscriptions to the owning server (TS 24.379 clause 9A.2.2.2.7): dialog -> user and alias.
  struct AliasUpstream {
    std::string user, alias;
  };

  std::map<std::string, AliasUpstream> alias_upstream_;

  // The owning server's subscriptions from serving servers (TS 24.379 clause 9A.2.2.3.4): dialog -> alias and user.
  struct PeerAliasSubscription {
    std::string alias, user;
    bool ended = false;
  };

  std::map<std::string, PeerAliasSubscription> peer_alias_subscriptions_;
  // Functional alias to group bindings (TS 24.379 clause 9A.4.2.3.2, TS 24.281 clause 20.4.2.3.2):
  // user -> group -> alias. One alias per group; an alias may be bound to several groups.
  std::map<std::string, std::map<std::string, std::string>> alias_bindings_;

  //------------------------------------------------------------------------------
  // Ad hoc group emergency alerts (TS 24.379 clause 12.1A.3): by generated ad hoc group identity. recipients: the
  // cached users of the alert (clause 12.1A.3.3 step 3), changed by criteria events and by members leaving and
  // joining the alert's ad hoc group call (clauses 17.4.3.2 step 2A, 17.4.4.1.1 step 12A, 17.4.7.1.1 step 4A);
  // matching: the users the last criteria check found, whose changes are the criteria events of the poll.
  struct AdhocAlert {
    std::string initiator, client, criteria;
    std::set<std::string> recipients, matching;
    std::optional<EmergencyLocation> location;
    std::uint64_t last_check = 0;
    // TS 24.379 clauses 12.1A.3.1 3) e) iii) D) and 12.1A.3.3 1) d): the <user-requested-priority> of the original
    // SIP MESSAGE request, sent as <used-priority> (not modified by local policy).
    std::optional<unsigned> used_priority;
    // TS 24.379 clause 12.1A.3.3, "Upon receipt of SIP 2xx responses": acknowledged, the recipients that answered
    // their alert with a 2xx (the others are the cached list of step 1); informed, the users already sent the
    // participant lists of clause 6.3.3.1.24 (step 3: "each new user determined to be authorized").
    std::set<std::string> acknowledged, informed;
  };

  std::map<std::string, AdhocAlert> adhoc_alerts_;

  //------------------------------------------------------------------------------
  // Transfer and forwarding authorisations cached for the follow-up private call
  // (TS 24.379 clause 11.1.1.3.1.1 steps 11c and 11d): calling user -> {target, deadline}.
  struct CachedMapping {
    std::string target;
    std::uint64_t deadline = 0;
  };

  std::map<std::string, CachedMapping> transfer_mappings_, forwarding_mappings_;

  //------------------------------------------------------------------------------
  // The <ric-app-level-priority> of a remotely initiated call request relayed to
  // a served remote user, keyed by that user: the group or user to be called, and
  // the Resource-Priority its follow-up call may carry (TS 24.379 clauses 10.1.5.2.2
  // step 2b and 11.1.7.2.2 step 3b).
  struct RicPriority {
    std::string target, value;
    std::uint64_t deadline = 0;
  };

  std::map<std::string, RicPriority> ric_priorities_;

  //------------------------------------------------------------------------------
  // Server roles and direct peering over MCPTT-3 (TS 23.379 clause 7.5.2.4; TS 24.379 separates participating and
  // controlling procedures). mcptt.role is "both" (combined, the default), "participating" or "controlling". The
  // peers (parts/peers.hpp) are the other participating and controlling servers of this system.
  using Peer = ServicePeer;

  std::string role_ = "both", controller_;
  std::map<std::string, Peer> peers_;

  //------------------------------------------------------------------------------
  // A call this participating function relays between a served user and a
  // controlling function on a peer (TS 24.379 clauses 10.1.1.3 and 11.1.1.3). Speech and
  // floor packets pass unchanged through one port pair, and for MCVideo the video
  // through a third port (TS 24.581 clause 6.4); each side's SDP is the other side's
  // description at those ports.
  struct Relay {
    std::string user, peer, client_dialog, peer_dialog;
    // The session alias presented to the client for the controlling function's session URI, if any.
    std::string alias;
    MediaDescription local;
    std::optional<MediaDescription> client_remote, peer_remote;
    // TS 24.380 clauses 4.3.3.1 and 14.2.7: without multiplexing (no "mc_floor_ssrc" in the SDP of the side the
    // messages go to) each side sends floor control with its own SSRC, which the relay learns from that side's first
    // accepted packet (relay_packets): the client's and the peer's; 0 until then. Reset when that side's floor
    // control channel changes (set_relay_remote).
    std::uint32_t client_seen_ssrc = 0, peer_seen_ssrc = 0;
    std::unique_ptr<UdpSocket> audio, floor, video;
    std::vector<BodyPart> bye_parts;
    // A group the user was implicitly affiliated to for this call (TS 24.379 clause 9.2.2.2.12).
    std::string implicit_group;
    bool ended = false;
    // T12: an ambient listening or viewing call relayed for its listened-to or
    // viewed-to user, whom a call request controlled elsewhere may take away
    // (TS 24.379 clause 11.1.6.4.3, TS 24.281 clause 15.4.3); what waits for its release.
    bool ambient_party = false, ambient_releasing = false, client_released = false;
    std::vector<std::function<void()>> after_release;
    // TS 24.379 clauses 10.1.1.3.1.2, 11.1.1.3.1.2 and 6.3.2.2.5.3 / 6.3.2.2.6.3 with separate controlling servers: the
    // client side of the relay is the served user's pre-established session (the dialog of PreSession), not a SIP
    // dialog: client_dialog is a local name, the relay holds the session's speech and control sockets while the call
    // is over it (pre_session_split.cpp), and the call is set up and released by the media plane call control of
    // TS 24.380 clause 9.3.2 (Connect, Disconnect). Empty for a call on demand.
    std::string pre_session;
    // The header fields of the BYE to the controlling function when the relay ends: the Reason of the client's REFER
    // "BYE" over the session (TS 24.379 clause 6.3.2.1.7, the release of an ad hoc group call, clause 17.3.3.2.1).
    std::vector<SipHeader> bye_headers;
  };

  std::map<std::string, std::shared_ptr<Relay>> relays_; // by either dialog

  // The sockets whose readability ends the run loop's SIP wait (server.cpp).
  std::vector<int> media_sockets() const;

  //------------------------------------------------------------------------------
  // A peer controlling function's session URI, presented to local clients as a
  // session URI of this server so that the SIP core routes it here (project mechanism for the
  // participating function of TS 24.379 clauses 10.1.1.3 and 11.1.1.3).
  struct SessionAlias {
    std::string peer, remote;
  };

  std::map<std::string, SessionAlias> session_aliases_;
  std::deque<std::string> alias_order_;
  // At most this many session aliases are kept (a local limit); the oldest not in use by a call goes first.
  static constexpr std::size_t max_session_aliases = 1024;

  bool session_alias_in_use(const std::string &alias) const;

  //------------------------------------------------------------------------------
  // A conference event subscription passed to a peer's controlling function (TS 24.379 clause 10.1.3.3).
  struct ConferenceRelay {
    std::string peer, client_dialog, upstream_dialog, alias;
    // NOTIFYs that arrive before the client's SUBSCRIBE has been answered.
    bool accepted = false;
    std::vector<std::pair<std::string, std::vector<BodyPart>>> pending;
  };

  std::map<std::string, std::shared_ptr<ConferenceRelay>> conference_relays_; // by either dialog

  // ---- Participating and controlling functions (split.cpp): MCPTT-3, TS 23.379 clause 7.5.2.4 ----
  std::string peer_at(const std::string &address) const { return mcx::peer_at(peers_, address); }

  static std::string address_of(const std::string &host) { return mcx::address_of(host); }

  static bool peer_media(const Peer &peer, const std::string &address) { return mcx::peer_media(peer, address); }

  std::vector<SipHeader> route_to(const std::string &peer, std::vector<SipHeader> headers = {}) const {
    return peer_route(peers_, peer, std::move(headers));
  }

  std::vector<SipHeader> user_route(const User &user, std::vector<SipHeader> headers = {}) const {
    return user.peer.empty() ? headers : route_to(user.peer, std::move(headers));
  }

  // TS 24.379 clauses 10.1.1.4.1.1 step 2, 6.3.3.1.7 step 2 and 6.3.3.1.11 step 4 (and the other requests of the
  // controlling function to a user): the Request-URI of a request to a user served by a peer is the PSI of that peer's
  // participating function, the user being named in <mcptt-request-uri>; a user served here is reached at its public
  // user identity. MCVideo (TS 24.281, the same clauses) still addresses the user's MC service ID to the peer.
  std::string user_request_uri(const User &user) const {
    return user.peer.empty() || svc_.service != Service::mcptt ? user.sip : peers_.at(user.peer).service_uri;
  }

  std::string group_controller(const std::string &group) const;

  // Private, first-to-answer, ambient listening and ad hoc calls are controlled
  // by the calling user's server; a participating-only server uses its controller.
  std::string call_controller() const { return role_ == "participating" ? controller_ : std::string{}; }

  std::string alias_controller() const;

  static std::string header_uri(std::string_view value);

  // TS 24.379 clause 9.2.2.2.6: the user's affiliations published to the controlling servers owning the groups
  // (parts/peer_registration.hpp).
  void register_with_controllers(const User &user, bool withdraw = false, bool refresh = false) {
    peer_registration_.publish(peer_user(user), withdraw, refresh);
  }

  // Helper: a user as peer registration sees it; its affiliations are current while one of its own subscriptions to
  // its affiliation status lasts (a peer's user: while its registration does).
  PeerUser peer_user(const User &user) const {
    return {user.id,
            user.client,
            user.peer,
            user.expires,
            user.groups,
            !user.peer.empty() || affiliation_subscriptions_.own_live(user.id, std::time(nullptr))};
  }

  // The entry of a user served by a peer, learned from its affiliations and requests (split.cpp).
  User &peer_served(const std::string &id, const std::string &peer);
  // The users served by peers from the configuration (<service>.participating_servers, split.cpp).
  void configured_peer_users(const Json &servers);

  unsigned media_offset() const;
  // The media port pairs one server hands out from media.rtp_port (offsets 0 to 98 in steps of two): one per leg or
  // relay, so at most 25 private calls.
  static constexpr unsigned media_slots = 50;

  // No free media ports: answered with 500 and Retry-After (TS 24.379 clause 11.1.1.3.1.1 step 1, clause
  // 10.1.1.3.1.1), not with the 403 of a refused request.
  struct CapacityReached : std::runtime_error {
    CapacityReached() : std::runtime_error("call capacity reached") {}
  };

  // No binding of the requesting public user identity to an MC service ID, or an expired one: answered with 404 and
  // Warning 141 (TS 24.379 clause 10.1.1.3.1.1 step 2a and the other originating procedures, TS 24.281
  // clause 10.1.1.3.1.1), not with the 403 of a refused request.
  struct UnknownUser : std::runtime_error {
    UnknownUser() : std::runtime_error("service authorization required") {}
  };

  // The Retry-After of that answer, in seconds: media.capacity_retry_after_s, default 5.
  unsigned capacity_retry_after() const;

  std::shared_ptr<Relay> make_relay(const std::string &user, const std::string &peer);

  static MediaDescription mirror(MediaDescription media, const MediaDescription &local);

  static std::optional<MediaDescription> sdp_of(const std::vector<BodyPart> &parts);

  static std::vector<BodyPart> application_parts(const std::vector<BodyPart> &parts);

  static std::vector<SipHeader> relayed_headers(const std::vector<SipHeader> &headers);

  // TS 24.379 clause 6.3.2.1.3 step 4: the header fields of a request passed on to a peer, with its route and this
  // participating function's PSI asserted.
  std::vector<SipHeader> relayed_to(const std::string &peer, std::vector<SipHeader> headers = {}) const;

  // TS 24.379 clauses 10.1.1.3.1.1 step 5 and 10.1.3.3 step 5: the bodies of a served user's request passed on to a
  // peer, the user in <mcptt-calling-user-id>; and the request with those bodies.
  std::vector<BodyPart> with_calling_user(std::vector<BodyPart> parts, const std::string &id) const;
  SipMessage relayed_for(const SipMessage &message, const std::string &id) const;

  // The user served here a peer's request is for: its public user identity, or its MC service ID (the Request-URI a
  // controlling server uses for a user served by a peer, peer_served); nullptr for none.
  User *served_target(const std::string &uri);
  // The user served here that a peer's controlling function addressed at this function's PSI (psi_target, split.cpp).
  User *psi_target(const SipMessage &message, const std::string &peer);

  std::string session_alias(const std::string &peer, const std::string &remote);

  std::string focus_contact_header(const std::string &uri) const { return "<" + uri + ">;isfocus" + service_tags(); }

  void add_relay(const std::shared_ptr<Relay> &relay);

  // ---- Affiliation (affiliation.cpp): TS 24.379 clause 9.2.2 ----
  unsigned affiliation_limit(const std::string &id);

  bool affiliation_limit_reached(const User &user, const McpttInfo &info);

  SipResponse &too_many_affiliations(SipResponse &response, const User &user);

  std::string begin_implicit_affiliation(User &user, const McpttInfo &info, bool alert);

  void end_implicit_affiliation(const std::string &id, const std::string &group, bool accepted);

  // ---- Requester authorisation (priority.cpp): TS 24.379 clause 6.3.3.1 ----
  Json requester_rules(const User &user, const char *section);

  std::string service_request_refusal(const User &user, const McpttInfo &info);

  void remember_service_mapping(const std::string &id, const McpttInfo &info);

  void remember_ric_priority(const std::string &remote, const std::string &target, const McpttInfo &info);

  bool ric_priority(const std::string &user, const std::string &target, const std::string &requested,
                    const Json &values);

  // ---- Relays between participating and controlling functions (split_relay.cpp): TS 24.379 clause 6.3.2 ----
  void forward_private_call(const std::string &caller, const std::string &by, const CallForwarding &forwarding,
                            const std::string &reason, const std::string &by_alias);

  void expire_no_answer(const std::shared_ptr<Session> &session);

  std::string check_service_mapping(const std::string &id, const SipMessage &message, const McpttInfo &info);

  SipResponse relay_outgoing(const SipMessage &message, User &user, const std::string &peer, const std::string &target);
  // split_relay.cpp: the location in the call request to the controlling function (talking_location.hpp).
  std::vector<BodyPart> talking_location_parts(std::vector<BodyPart> parts, const User &user, const McpttInfo &info,
                                               bool implicit);

  SipResponse relay_incoming(const SipMessage &message, const std::string &peer, const User &user);

  void relay_answer(const std::shared_ptr<Relay> &relay, const SipResponse &response, bool toward_peer);

  void end_relay(const std::shared_ptr<Relay> &relay);

  void end_user_relays(const std::string &id);

  SipResponse relay_request(const SipMessage &message, const std::shared_ptr<Relay> &relay, bool from_peer);

  SipResponse relay_reinvite(const SipMessage &message, const std::shared_ptr<Relay> &relay, bool from_peer,
                             const std::string &other, const std::vector<SipHeader> &headers);

  SipResponse relayed_reinvite_answer(const SipResponse &answer, const std::shared_ptr<Relay> &relay, bool from_peer,
                                      const MediaDescription &offer);

  SipResponse relay_message(const SipMessage &message, const std::string &target, std::vector<SipHeader> headers,
                            std::function<void(int)> done = {});

  SipResponse relay_subscription(const SipMessage &message, const User &user, const std::string &alias,
                                 const SessionAlias &target);

  void forward_conference(ConferenceRelay &relay, const std::string &state, std::vector<BodyPart> parts);

  SipResponse relay_conference(const SipMessage &message, const std::shared_ptr<ConferenceRelay> &relay,
                               bool from_peer);
  //------------------------------------------------------------------------------
  // The streams a relay passes on: TS 24.380 clauses 6.4.2 and 6.4.3, TS 24.581 clauses 6.4.2 and 6.4.3.
  enum class RelayStream { audio, floor, video };

  void relay_packets(Relay &relay, RelayStream stream);

  // The outcome of relay_floor_ssrc: the packet passes, passes and its SSRC is learned, or is refused.
  enum class RelayFloorSsrc { pass, learn, refused };

  RelayFloorSsrc relay_floor_ssrc(const Relay &relay, bool from_client, std::uint32_t ssrc,
                                  const ProtectedCall *source_key, const ProtectedCall *target_key);

  // ---- Priority call conditions (priority.cpp): TS 24.379 clause 6.3.3.1 ----
  const PriorityState &call_priority(const Session &session);

  static bool priority_allowed(const Json &policy, const char *key, const std::string &id);

  static const char *priority_name(const PriorityState &state);

  std::vector<SipHeader> priority_headers(const Json &policy, const PriorityState &state) const;

  void populate_priority(McpttInfo &info, const PriorityState &state) const;

  static std::optional<EmergencyLocation> message_location(const SipMessage &message);

  std::vector<BodyPart> priority_parts(const McpttInfo &info, const PriorityState *state = nullptr) const;

  void priority_message(User &target, McpttInfo info, bool receipt = false);

  void send_priority_notification(const std::shared_ptr<Leg> &leg);

  // TS 24.379 clause 10.1.1.4.7 step 6: what an emergency request did to the group's in-progress emergency state.
  enum class EmergencyChange { none, new_state, additional };
  void priority_fanout(const std::string &group, const std::string &sender, McpttInfo change, bool alert_only = false,
                       EmergencyChange emergency = EmergencyChange::none, bool tell_sender = false,
                       bool was_imminent = false);
  static EmergencyChange emergency_change(const McpttInfo &info, bool was_emergency, bool is_emergency);

  SipResponse &broadcast_priority_refused(SipResponse &response);

  bool validate_priority(const SipMessage &message, const User &user, const Json &profile, McpttInfo &info,
                         SipResponse &response, std::optional<McpttInfo> &correction, bool alert_only = false);

  void apply_priority(const std::string &group, const std::string &user, const McpttInfo &info, const Json &profile,
                      std::optional<EmergencyLocation> location = {});

  void negotiate_priority(Leg &leg, const Json &profile, std::optional<std::uint8_t> offer);

  FloorArbitratorOptions floor_options() const;

  // TS 24.379 clause 6.3.3.1.19 (TS 24.281 likewise) and TS 24.380 clause 11: the values of the service's service
  // configuration document (TS 24.484 clauses 8.4 and 9.4, service_config_values), as the server subscribes to it
  // and retrieves it (TS 24.484 clauses 6.3.13.2.3 and 6.3.3.2.3, parts/service_config_client.hpp); the last known
  // values stay while the CMS cannot be reached.
  Json service_config_ = Json::object();
  ServiceConfigClient service_config_client_{
      sip_, http_, cfg_, svc_,
      ServiceConfigClient::Callbacks{[this](std::function<void()> task) { schedule(std::move(task)); },
                                     [](const std::string &kind, const Json &detail) { event(kind, detail); },
                                     [this](Json values, const ServiceProtection &protection) {
                                       service_config_ = std::move(values);
                                       signalling_protection_ = protection;
                                     }}};

  Json service_resource_priority() const { return service_config_.value("resource_priority", Json::object()); }

  // TS 24.379 clauses 6.6.2.3.2 and 6.6.3.3.2 (TS 24.281 likewise): the signalling protection of the service
  // configuration document; nothing until it has been read (service_config_client_).
  std::optional<ServiceProtection> signalling_protection_;

  void schedule(std::function<void()> task) { pending_.push_back(std::move(task)); }

  // ---- Users, groups and policies (users.cpp) ----
  Json internal(const std::string &role, const std::string &path) {
    return common_document(http_, cfg_.at("common"), role, path);
  }

  User &authenticated(const SipMessage &message);
  User &peer_requester(const SipMessage &message, const std::string &peer);
  std::string conference_subscriber(const std::string &dialog) const;

  // The user with the MCPTT ID (or MCVideo ID), whether its service authorisation lasts or not.
  User *by_id(const std::string &id) { return served_by_id(users_, id, false); }

  Json group_profile(const std::string &id);

  Json with_protection(Json group) const;

  bool member(const Json &group, const std::string &id);

  // TS 33.180 clauses 7.3.1 and 7.3.5: whether the user is one the GMS gives the group's GMK to: a member, or, for a
  // group-broadcast group, a member of one of its subordinate groups (TS 23.379 clause 10.6.2.5.2.1).
  bool key_member(const Json &group, const std::string &id);

  static bool policy_allows_listed(const Json &policy, const char *key, const std::string &id);

  bool policy_allows(const Json &policy, const char *key, const std::string &id) const;

  // ---- Affiliation (affiliation.cpp): TS 24.379 clause 9.2.2 ----
  bool affiliated(const std::string &id, const std::string &group);

  bool sufficient_affiliation(const std::string &group, const std::vector<std::string> &members, const Json &policy,
                              bool include_required);

  bool accepts_mcptt(const SipMessage &message) const;

  //------------------------------------------------------------------------------
  // TS 24.379 clauses 9.2.2.3.6 and 9.2.2.3.7: a group member who joins a chat group,
  // starts an emergency or imminent peril group call, or sends an emergency
  // alert while unaffiliated is affiliated implicitly. The returned guard undoes
  // the affiliation unless the request is finally accepted (clause 9.2.2.3.11).
  struct ImplicitAffiliation {
    McServer *server = nullptr;
    std::string user, group;
    const SipResponse *response = nullptr;
    // Exceptions in flight when the guard was made: more at its end means the request failed with an exception,
    // which incoming() answers 403 after this guard is gone.
    int exceptions_at_start = std::uncaught_exceptions();
    ImplicitAffiliation() = default;
    ImplicitAffiliation(const ImplicitAffiliation &) = delete;
    ImplicitAffiliation &operator=(const ImplicitAffiliation &) = delete;

    ~ImplicitAffiliation() {
      if (!server || !response) return;
      if (!implicit_affiliation_cancelled(response->status_code, std::uncaught_exceptions() > exceptions_at_start))
        return;
      if (auto *served = server->by_id(user)) {
        served->groups.erase(group);
        event("implicit_affiliation_cancelled", {{"user_id", user}, {"group_id", group}});
      }
    }
  };

  bool implicitly_affiliate(User &user, const std::string &group, const Json &profile, const SipResponse &response,
                            ImplicitAffiliation &guard);

  // ---- Functional aliases (functional_alias.cpp): TS 24.379 clause 9A, TS 24.281 clause 20 ----
  bool is_functional_alias(const std::string &id);

  bool functional_alias_active(const std::string &alias, const std::string &id) const {
    return functional_aliases_.active(alias, id);
  }

  std::vector<std::string> functional_alias_users(const std::string &alias) const {
    return functional_aliases_.users(alias);
  }

  SipResponse functional_alias_publish(const SipMessage &message, const User &user, const McpttInfo &info,
                                       const std::string &body);

  void deactivate_functional_aliases(const std::string &id);

  // ---- Functional aliases on split servers (functional_alias_split.cpp): TS 24.379 clauses 9A.2.2.2.6, 9A.2.2.2.7
  // and 9A.2.2.3.3 to 9A.2.2.3.5 ----
  bool aliases_owned_elsewhere() const;

  SipResponse served_alias_publish(const SipMessage &message, const User &user, const McpttInfo &info,
                                   const std::string &body);

  void send_alias_onward(const std::string &id, const std::string &alias, bool activation);

  void onward_alias_answered(const std::string &id, const std::string &alias, bool activation, const std::string &pid,
                             int code);

  bool alias_takeover_offered(const std::string &id, const std::string &alias);

  void subscribe_alias_owner(const std::string &id, const std::string &alias);

  void unsubscribe_alias_owner(const std::string &id, const std::string &alias);

  SipResponse owner_alias_notify(const SipMessage &message);

  void deactivate_served_aliases(const std::string &id);

  SipResponse owned_alias_publish(const SipMessage &message, const std::string &peer);

  SipResponse owned_alias_subscribe(const SipMessage &message, const std::string &peer);

  void notify_peer_alias(const std::string &dialog, const std::string &publish_id = {});

  SipResponse alias_subscribe(const SipMessage &message, const std::string &subscriber, const McpttInfo &info,
                              const std::string &req_type, const std::string &peer = {});

  // TS 24.379 clause 9A.2.2.3.4 (TS 24.281 clause 20.2.2.3.4): a subscription to the users of an alias passed on by
  // a serving server (clause 9A.2.2.2.10), or a request in its dialog.
  bool peer_alias_users_subscribe(const SipMessage &message, const std::string &peer, const std::string &event_name,
                                  SipResponse &response);

  static const BodyPart *resource_lists_part(const SipMessage &message);

  std::string conference_alias(const Session &session, const std::string &user) const;

  std::string alias_binding_refusal(const User &user, const SipMessage &message, const McpttInfo &info);

  SipResponse alias_binding_message(const SipMessage &message, const User &user, const McpttInfo &info);

  const char *alias_user_list() const { return mcx::alias_user_list(svc_.service); }

  void notify_alias_status(const std::string &dialog, const std::string &publish_id = {});

  void alias_status_changed(const std::set<std::string> &users, const std::set<std::string> &aliases,
                            const std::string &publisher = {}, const std::string &publish_id = {});

  // ---- Affiliation (affiliation.cpp): TS 24.379 clause 9.2.2 ----
  void apply_affiliation(User &user, std::set<std::string> groups);

  // TS 24.379 clause 9.2.2.3.3 step 10 a0: of the groups the user leaves, those it may not leave.
  std::set<std::string> deaffiliation_forbidden(const User &user, const std::set<std::string> &leaving);

  void notify(User &user);

  // ---- Affiliation as other users see and change it (affiliation_requests.cpp): TS 24.379 clauses 9.2.2.2.4,
  // 9.2.2.2.5 and 9.2.2.2.8 to 9.2.2.2.10 (TS 24.281 clauses 8.2.2.2.4, 8.2.2.2.5, 8.2.2.2.8 to 8.2.2.2.10) ----
  // The subscriptions to the affiliation status of the users served here, several per user.
  AffiliationSubscriptions affiliation_subscriptions_;
  // Clause 9.2.2.2.5: one NOTIFY on one subscription with the served user's affiliation status.
  void notify_affiliation(const std::string &dialog, const User &served, const std::string &publication_id,
                          const std::string &state);
  // RFC 6665 section 4.2.2: the subscriptions to a user's affiliation status end with its binding (noresource), and
  // those it holds to other users' (rejected).
  void end_affiliation_subscriptions(const User &user);
  // Clauses 9.2.2.2.8 to 9.2.2.2.10 NOTE 4: where a request about the target's affiliation goes.
  AffiliationRoute affiliation_route_of(const std::string &target, const std::string &from_peer);
  // Clause 9.2.2.2.4 step 5: the subscription of `subscriber` to the affiliation status of `served`, granted for
  // `expires_s` (0: a fetch); its first NOTIFY follows the 200 (OK).
  void accept_affiliation_subscription(const SipMessage &message, const std::string &served,
                                       const std::string &subscriber, std::uint64_t expires_s, SipResponse &response);
  // RFC 6665 section 4.2.1.2: a SUBSCRIBE in the dialog of a subscription held here (refresh, or Expires 0 its end);
  // false when the dialog is none of them.
  bool affiliation_resubscribe(const SipMessage &message, SipResponse &response);
  // Clause 9.2.2.2.4 at the terminating participating function, and clause 9.2.2.2.10 passed on again: a subscription
  // to a user's affiliation status from a peer server, the originating MC service ID in <mcptt-calling-user-id>.
  bool peer_affiliation_subscribe(const SipMessage &message, const std::string &peer, const std::string &event_name,
                                  SipResponse &response);
  // Annex F.4: whether the request carries the affiliation command of negotiated mode.
  [[nodiscard]] bool is_affiliation_command(const SipMessage &message) const;
  // Clause 9.2.1.4 received: the request in negotiated mode from `originator` goes to the target's client (clause
  // 9.2.2.2.8) or to the server serving the target (as clause 9.2.2.2.9 for a PUBLISH); `from_peer` names the server
  // it came from, empty for a served user's request.
  SipResponse negotiated_affiliation(const SipMessage &message, const std::string &originator, McpttInfo info,
                                     const std::string &from_peer);
  // Clause 9.2.2.2.3 for another user (mandatory mode) from `originator`: the target served here changes its
  // affiliations if the originating user is authorised (step 4, 403 otherwise); a target served by another server gets
  // the PUBLISH passed on (clause 9.2.2.2.9); no server known to serve the target: 404. `from_peer` names the server
  // it came from, empty for a served user's PUBLISH.
  SipResponse other_affiliation_publish(const SipMessage &message, const std::string &originator, McpttInfo info,
                                        const std::string &from_peer);

  // ---- Pre-established sessions (pre_session.cpp): TS 24.379 clause 8, TS 24.380 clause 9.3 ----
  // TS 24.379 clause 8.1A: what the third-party REGISTER told of the SIP core's resource sharing for a public user
  // identity: the "Resource-Share: supported" of the client's REGISTER (in its message/sip body) and the
  // "+g.3gpp.registration-token" of the REGISTER's Contact.
  struct CoreRegistration {
    bool resource_sharing = false;
    std::string registration_token;
    // The Call-ID of the client's REGISTER behind the registration (its message/sip body, TS 24.229 clause 5.4.1.7):
    // a deregistration ends the binding only if it names this registration (deregistration_ends_binding).
    std::string call_id;
  };
  std::map<std::string, CoreRegistration> core_registrations_;
  void record_core_registration(const SipMessage &message, const std::string &identity);

  //------------------------------------------------------------------------------
  // TS 24.379 clause 8.2.2 with TS 24.380 clause 9.3.2: a served user's pre-established session: its dialog, the URI
  // allocated to it (step 8), the negotiated media on its own sockets (speech RTP and RTCP, floor control), its ICE
  // agent (TS 24.379 clause 4.9, controlled: the client offers), and the call setup control state machine.
  struct PreSession {
    std::string dialog, user, uri;
    MediaDescription local;
    std::optional<MediaDescription> remote;
    std::unique_ptr<UdpSocket> audio, rtcp, floor;
    // MCVideo: the session's video socket (service_media), lent to the call's leg as the others are.
    std::unique_ptr<UdpSocket> video;
    std::unique_ptr<IceAgent> ice;
    std::unique_ptr<PreEstablishedServer> control;
    bool implicit_floor = false; // TS 24.379 clause 6.4: established with an implicit floor request
    bool confirmed = false;
    std::string call_leg; // the dialog of the leg (legs_) of the call over the session; empty: not in use
    // TS 24.379 clause 6.3.2.1.8.5: the Resource-Priority of the REFER of a priority call, for the re-INVITE in the
    // session after the controlling function's 2xx.
    std::string refer_priority;
    // Operator test aid ("pre-session-refuse"): the next REFER with this indication ("emergency", "imminent") is an
    // unauthorised request (TS 24.379 clause 10.1.2.3.2 step 8: the SS's local decision of TS 37.579-2 test 6.1.2.2).
    std::string refuse_next;
    // TS 24.379 clause 17.3.2.2.1 steps 10 and 11: the REFER of an ad hoc group call over the session waits for the
    // controlling function's answer to the INVITE; its transaction (SipEngine::respond), empty when none waits.
    std::string refer_transaction;
    // The call over the session is an ad hoc group call (clause 17.3.2.2.1): the re-INVITE of a priority call is the
    // one of clause 6.3.2.1.8.10.
    bool adhoc_call = false;
    // MCVideo: the call over the session is an ambient viewing call (its REFER's final 2xx carries the release
    // capability, TS 24.281 clause 15.2.2.3 step 1) b), annex D.3).
    bool ambient_call = false;
    // MCVideo: the call's release was sent as a SIP INFO in the session's dialog (TS 24.281 clause 15.3.2.3).
    bool release_info_sent = false;
    // The Call-ID of the client's REGISTER the session was established under (CoreRegistration::call_id; empty when
    // no third-party REGISTER was received): a later registration of the user with another Call-ID is another
    // registration of the UE, whose sessions these are not (pre_sessions_end).
    std::string registration;
  };
  std::map<std::string, std::shared_ptr<PreSession>> pre_sessions_;
  bool pre_session_call_setup_ = false; // the INVITE of a call over a session is being handled (pre_session_call)

  std::string pre_established_uri() const;
  // TS 24.379 clause 8.1A: "none" (the default), "sip-core" or "rx" (mcptt.resource_sharing).
  [[nodiscard]] std::string resource_sharing_mode() const;
  void pre_session_invite(const SipMessage &message, const User &user, SipResponse &response);
  void pre_session_offer(const SipMessage &message, const User &user, SipResponse &response);
  bool pre_session_call_reinvite(const SipMessage &message, User &user, const std::shared_ptr<PreSession> &session,
                                 SipResponse &response);
  bool pre_session_refused(const SipMessage &message, const User &user, SipResponse &response);
  bool pre_session_floor_ssrc_missing(const SipMessage &message, const User &user, SipResponse &response);
  std::shared_ptr<PreSession> make_pre_session(const SipMessage &message, const User &user);
  void pre_session_state(const std::shared_ptr<PreSession> &session, SipCallState state);
  void pre_session_poll();
  void pre_session_command(const std::string &command);
  void pre_session_modify(const std::shared_ptr<PreSession> &session, std::optional<std::uint8_t> priority,
                          bool update);
  void pre_session_release(const std::shared_ptr<PreSession> &session);
  void pre_session_end(const std::shared_ptr<PreSession> &session, const std::string &reason);
  void pre_sessions_end(const std::string &user_id, const std::string &reason,
                        const std::optional<std::string> &keep_registration = std::nullopt);
  std::vector<std::shared_ptr<PreSession>> pre_sessions_of(const std::string &which) const;
  // Calls over a pre-established session (TS 24.379 clauses 10.1.1.3.1.2 and 6.3.2.2.5.3, TS 24.380 clause 9.3.2).
  std::shared_ptr<PreSession> pre_session_by_uri(const std::string &uri) const;
  void pre_session_refer(const SipMessage &message, const User &user, SipResponse &response);
  void pre_session_call(const std::string &dialog, const std::string &user_id, PreEstablishedReferRequest refer,
                        std::vector<SipHeader> headers, std::vector<BodyPart> refer_location = {});
  void pre_session_leave(const std::shared_ptr<PreSession> &session);
  // TS 24.379 clauses 17.3.2.2.1 and 17.3.4.2.1: the REFER of an ad hoc group call (setup or rejoin) over the session.
  void pre_session_adhoc_refer(const SipMessage &message, const User &user, const std::shared_ptr<PreSession> &session,
                               const PreEstablishedReferRequest &refer, McpttInfo info, SipResponse &response);
  void pre_session_adhoc_call(const std::string &dialog, const std::string &user_id, PreEstablishedReferRequest refer,
                              McpttInfo info, std::vector<SipHeader> headers, std::vector<BodyPart> refer_parts);
  // The INVITE of a call over the session handled as a client's own (invite_request), the leg bound to the session.
  void pre_session_dispatch(const std::shared_ptr<PreSession> &session, User &user, SipMessage invite,
                            const std::string &target);
  // TS 24.379 clause 17.3.2.2.1: the final response to the REFER waiting for the controlling function's answer.
  void pre_session_refer_answered(PreSession &session, const SipResponse &answer, const std::string &contact = {});
  // MCVideo (TS 24.281 clause 22.2.2.2, TS 24.581 clause 15.2.2.1 Editor's Note): no media plane call control over the
  // session; the REFER's final response tells the client the call's outcome.
  [[nodiscard]] bool pre_session_no_media_control() const { return svc_.service == Service::mcvideo; }
  // TS 24.379 clauses 6.3.2.1.8.5 and 6.3.2.1.8.10: the re-INVITE in the session after a priority call's 2xx.
  void pre_session_priority_reinvite(PreSession &session, const SipResponse &response);
  void pre_session_bind(const std::shared_ptr<PreSession> &session, const std::shared_ptr<Leg> &leg);
  void pre_session_unbind(const std::shared_ptr<PreSession> &session);
  void pre_session_answer(const std::shared_ptr<Leg> &leg, const SipResponse &response);
  void pre_session_end_call(const std::shared_ptr<Leg> &leg);
  // TS 24.379 clause 11.1.6.3.2.3: the release of an ambient listening call over the session with a <release-reason>.
  void pre_session_release_info(const std::shared_ptr<Leg> &leg, const std::vector<BodyPart> &bye_parts);
  void pre_session_send(PreSession &session, const PreEstablishedMessage &message);
  void pre_session_control(const std::shared_ptr<PreSession> &session, std::span<const std::uint8_t> bytes);
  void pre_session_events(const std::shared_ptr<PreSession> &session);
  bool pre_session_floor_protected(const PreSession &session);
  // RFC 8445 section 7.3 with RFC 7983: a STUN datagram on the socket of a leg over a pre-established session goes to
  // the session's ICE agent (its checks and keep-alives go on during the call); false for anything else.
  bool pre_session_leg_stun(const Leg &leg, IceStream stream, const Datagram &datagram);
  std::vector<BodyPart> pre_session_open_parts(const User &user, std::vector<BodyPart> parts);
  // The answer to a leg's INVITE: SipEngine::answer, or Connect/Disconnect for a leg over a pre-established session.
  void answer_leg(const std::shared_ptr<Leg> &leg, const SipResponse &response);
  // TS 24.379 clauses 6.3.2.2.5.3 and 6.3.2.2.6.3: the controlling function's invitation of a member reaches it over
  // its free pre-established session; false when it has none (or the call needs what is not implemented here).
  bool pre_session_invite_member(const std::shared_ptr<Session> &session, const std::shared_ptr<Leg> &leg,
                                 const User &user, const McpttInfo &info);
  // TS 24.281 clause 6.3.2.2.6.1 1) with TS 24.379 clause 6.3.2.2.6.3: an ad hoc group call's invitation as a re-INVITE
  // in the member's free pre-established session (mcvideo.pre_session_adhoc_reinvite); false when it has none.
  bool pre_session_adhoc_reinvite(const std::shared_ptr<Session> &call, const std::shared_ptr<Leg> &leg,
                                  const User &user, const McpttInfo &info);

  // ---- Calls over a pre-established session with separate controlling servers (pre_session_split.cpp) ----
  // The session whose REFER's INVITE is being relayed to the controlling function (pre_session_dispatch): the relay
  // relay_outgoing makes for it takes the session's media (pre_session_relay_bind).
  std::shared_ptr<PreSession> pre_session_relaying_;
  void pre_session_relay_bind(const std::shared_ptr<PreSession> &session, const std::shared_ptr<Relay> &relay);
  // The relay of the call over the session, or null.
  std::shared_ptr<Relay> pre_session_relay(const PreSession &session) const;
  // TS 24.380 clauses 9.3.2.4.10 and 9.3.2.4.11: the controlling function's answer relayed to the client as Connect or
  // Disconnect; `answer` as relay_answer passes it on, `response` as received.
  void pre_session_relay_answered(const std::shared_ptr<Relay> &relay, const SipResponse &response,
                                  const SipResponse &answer);
  // TS 24.380 clause 9.3.2.4.5: bye() of the client side of a relay over a session: Disconnect; true when dialog is
  // such a side.
  bool pre_session_relay_bye(std::string_view dialog);
  // TS 24.379 clauses 6.3.2.2.5.3 and 6.3.2.2.6.3: a call the controlling function offers to a served user with a free
  // session goes over it; false when it goes on demand (Replaces added to headers where the clauses ask for it).
  bool pre_session_relay_incoming(const std::shared_ptr<Relay> &relay, const User &user, const McpttInfo &info,
                                  std::vector<SipHeader> &headers, const std::vector<BodyPart> &parts,
                                  const std::string &contact);
  // TS 24.379 clauses 6.3.2.1.9 and 10.1.1.3.6: an in-dialog request of the controlling function for the client of a
  // relay over a session (a re-INVITE, INFO or MESSAGE) goes in the session's dialog.
  SipResponse pre_session_relay_request(const SipMessage &message, const std::shared_ptr<Relay> &relay);
  // TS 24.379 clauses 10.1.1.3.1.3 and 11.1.1.3.1.3: the client's re-INVITE for the call relayed over its session.
  void pre_session_relay_reinvite(const SipMessage &message, const std::shared_ptr<PreSession> &session,
                                  const std::shared_ptr<Relay> &relay, SipResponse &response);
  // TS 24.380 clause 4.1.2.1: a pre-established session call control message from the client on a relay's control
  // socket (an Acknowledge) goes to the session's state machine; true when the datagram is one.
  bool pre_session_relay_control(const Relay &relay, std::span<const std::uint8_t> bytes, bool clear);
  // RFC 8445 section 7.3: STUN on a relay's socket over a session goes to the session's ICE agent.
  bool pre_session_relay_stun(const Relay &relay, RelayStream stream, const Datagram &datagram);

  // ---- Group calls (group_call.cpp): TS 24.379 clause 10.1 ----

  // latches: the media is that of a leg of this server, whose streams latch with media.latching (not a relay's).
  void validate_remote(const std::string &user, const MediaDescription &media, bool uncontrolled_allowed = false,
                       bool latches = true);

  [[nodiscard]] MediaDescription initial_answer_media(const Leg &leg) const;

  [[nodiscard]] MediaDescription answer_media(const Leg &leg) const;

  // TS 24.379 clause 6.4, TS 24.380 clauses 14.3.5 and 14.3.6: the answer to the SDP offer of a re-INVITE changing
  // the call's priority (offer), accepting the implicit floor request of an upgrade (upgrade) as for an initial
  // INVITE, and the request's processing once answered (upgrade_floor_request).
  MediaDescription priority_answer_media(const std::shared_ptr<Leg> &leg, const MediaDescription &offer, bool upgrade);

  [[nodiscard]] MediaDescription offer_media(const Leg &leg) const;

  [[nodiscard]] bool offers_floor_ssrc() const;

  [[nodiscard]] bool floor_ssrc_advertised(const Leg &leg) const;

  void set_leg_remote(Leg &leg, const MediaDescription &media);

  void set_relay_remote(Relay &relay, bool client_side, const MediaDescription &media);

  bool learned_floor_ssrc_refused(const Leg &leg, std::uint32_t ssrc);

  std::shared_ptr<Leg> make_leg(const std::string &id, const std::shared_ptr<Session> &session,
                                std::optional<std::uint32_t> offered = std::nullopt);

  bool current_session(const std::shared_ptr<Session> &session) const;
  // TS 24.379 clause 10.1.1.4.2 step 14: a new group call replaces the group's call being released in sessions_; it
  // invites that call's remaining participants once they are out of it (resume_preempted_fanouts).
  void replace_released_session(const std::shared_ptr<Session> &session, const std::string &caller);

  std::vector<std::shared_ptr<Leg>> session_legs(const Session &session) const;

  bool has_leg(const Session &session, const std::string &id) const;

  void add_leg(const std::shared_ptr<Leg> &leg);

  std::string focus_contact(const Session &session) const { return "<" + session.uri + ">;isfocus" + service_tags(); }

  void invite_member(const std::shared_ptr<Session> &session, const std::string &id);

  void prepare_broadcast_hierarchy(Session &session, const Json &profile, const std::string &type,
                                   const std::string &initiator);

  bool preempt_lower_priority_participant(const std::shared_ptr<Session> &session, const Json &profile,
                                          const std::string &joiner, const McpttInfo &info);

  bool in_priority(const std::string &group) const;

  void invite_chat_members(const std::shared_ptr<Session> &session);

  void fanout(const std::shared_ptr<Session> &session, const std::string &origin);

  void complete_setup(const std::shared_ptr<Session> &session);

  // only: one subscription (its dialog) instead of all of the session's.
  void notify_conference(const std::shared_ptr<Session> &session, bool ending = false, std::string_view only = {});

  void notify_key(const std::string &dialog);

  bool floor_protected(const Leg &leg) const { return leg.session->policy.value("protect_floor", false); }

  ProtectedCall *floor_keys(const User &user) const;

  std::set<std::uint32_t> floor_ssrcs_in_use(const ProtectedCall *keys, const Leg *except = nullptr,
                                             const Relay *except_relay = nullptr);

  bool relay_floor_ssrc_refused(const Relay &relay, bool toward_client, const MediaDescription &media,
                                std::optional<std::uint32_t> current, std::optional<std::uint32_t> opposite);

  bool peer_floor_ssrc_refused(const Leg &leg, std::uint32_t ssrc);

  bool offered_floor_ssrc_refused(const User &user, bool protect_floor, std::uint32_t ssrc);

  bool floor_key_ready(const Leg &leg);

  void stop_unkeyed_leg(Leg &leg, const std::string &reason);

  void transmit_floor(Leg &leg, const FloorPacket &packet);

  // ---- Regroup (regroup.cpp): TS 24.379 clause 16 ----
  //------------------------------------------------------------------------------
  // TS 24.379 clause 16: a regroup using a preconfigured group. The controlling
  // function of the preconfigured group creates it and holds it. For a group
  // regroup (clause 16.2) the controlling function of each constituent group is a
  // non-controlling function for it and marks its own group regrouped; for a
  // user regroup (clause 16.3) the participating function of each member notifies it
  // and considers it affiliated. Every function involved keeps the same record.
  // TS 24.379 clauses 16.2.2.4 step 3 b) and d), 16.2.3.1 step 4 c) and e) and 16.2.4.1 step 7 b) and d) (TS 24.281
  // clause 21 likewise): what a regroup request carries on, function to function and on to each member: its MC
  // service information body and all its Accept-Contact and Reject-Contact header fields.
  struct RegroupCarry {
    std::string info;               // the application/vnd.3gpp.mcptt-info+xml (or MCVideo) body, if any
    std::vector<SipHeader> contact; // the Accept-Contact and Reject-Contact header fields, in order
  };

  struct RegroupState {
    std::string preconfigured;       // the group whose configuration the regroup takes
    std::string creator;             // the MCPTT ID that asked for it
    std::vector<std::string> groups; // the constituent groups of a group regroup
    std::vector<std::string> users;  // the members of a user regroup, as far as this function knows them
    // The members of a user regroup considered affiliated with it without
    // asking (TS 24.379 clause 16.3.2.4 step 3h); at the controlling function, those whose
    // participating function accepted the regroup.
    std::set<std::string> affiliated;
    std::string controller;   // the peer controlling the regroup, empty when this server does
    bool controlling = false; // this server created the regroup
    bool temporary = false;   // a temporary group formed by the GMS (TS 24.481 clause 6.3.14)
    // The members of a group regroup told of it here, so that its removal still
    // reaches them after their affiliation to it has gone (the call on a removed
    // temporary group can release them before this function sees the removal).
    std::set<std::string> told;
    RegroupCarry carry; // of the request that created the regroup
  };

  std::map<std::string, RegroupState> regroups_; // by temporary group identity
  std::map<std::string, std::string> regrouped_; // constituent group -> temporary group identity
  std::set<std::string> creating_regroups_;      // identities waiting for other functions to answer

  // The controlling function of a constituent group, empty when it is this one.
  // TS 24.379 clause 16.2.3.1 step 4a: that function is the non-controlling function of the regroup.
  std::string non_controlling(const std::string &group) const { return group_controller(group); }

  bool is_regrouped(const std::string &group) const { return regrouped_.contains(group); }

  bool regroup_vouched(const std::string &regroup, const std::string &peer) const;

  bool regroup_identity_taken(const std::string &id);

  const std::string *regroup_part(const SipMessage &message) const;

  std::vector<SipHeader> function_headers(const std::string &peer) const;

  SipResponse regroup_message(const SipMessage &message, User &user, const std::string &body);

  SipResponse regroup_create(const SipMessage &message, User &user, const Regroup &regroup);

  //------------------------------------------------------------------------------
  // A group regroup being created: the answers of the non-controlling functions awaited
  // (TS 24.379 clause 16.2.3.1 steps 4 to 7).
  struct PendingRegroup {
    std::string transaction, creator, warning;
    Regroup regroup;
    RegroupCarry carry;
    std::size_t outstanding = 0;
    bool failed = false;
    std::vector<std::string> accepted; // the non-controlling functions that said yes
  };

  void regroup_answered(const std::shared_ptr<PendingRegroup> &pending, const std::string &owner, int status,
                        const std::string &warning);

  RegroupState &regroup_store(const Regroup &regroup, const std::string &creator, bool controlling,
                              const std::string &controller = {}, const RegroupCarry &carry = {});

  RegroupCarry regroup_carry(const SipMessage &message) const;

  void send_regroup(const std::string &uri, const Regroup &regroup, const RegroupCarry &carry,
                    std::vector<SipHeader> headers, bool to_user, SipResponseHandler handler = {});

  //------------------------------------------------------------------------------
  // TS 24.379 clause 16.3.3.1: the controlling function of the preconfigured group offers a user
  // regroup to the participating function of each member, and creates it once
  // any of them has accepted.
  struct PendingUserRegroup {
    std::string transaction, creator;
    Regroup regroup;
    RegroupCarry carry;
    std::size_t outstanding = 0;
    std::vector<std::string> local; // members served by this server's own participating function
    std::set<std::string> accepted; // members whose participating function accepted
  };

  SipResponse regroup_user_create(const SipMessage &message, const User &user, const Regroup &regroup);

  void regroup_user_answered(const std::shared_ptr<PendingUserRegroup> &pending, const std::vector<std::string> &ids,
                             int status);

  SipResponse regroup_user_finish(const PendingUserRegroup &pending);

  SipResponse regroup_from_function(const std::string &peer, const std::string &body, const RegroupCarry &carry);

  void regroup_relayed(const std::string &peer, const std::string &body);

  void regroup_discard(const std::string &id, const RegroupState state);

  SipResponse regroup_remove(const User &user, const Regroup &regroup, const RegroupCarry &carry);

  void regroup_teardown(const std::string &id, const RegroupState state, const std::string &by,
                        const RegroupCarry &carry = {});

  bool regroup_decide_remove(const std::string &id);

  void regroup_member_added(const std::string &user, const std::string &group);

  void end_group_calls(const std::string &group);

  void regroup_notify(const Regroup &regroup, bool created, const std::set<std::string> &was_told = {},
                      const RegroupCarry &carry = {});

  void regroup_user_notify(Regroup notice, const std::vector<std::string> &ids, bool created,
                           const RegroupCarry &carry = {});

  // ---- Private calls (private_call.cpp): TS 24.379 clause 11.1 ----
  Json user_profile(const std::string &id);
  std::string user_organization(const std::string &id) const;

  Json callee_private_policy(const std::string &id);

  std::optional<std::string> protected_private_refusal(const User &user, const MediaDescription &media,
                                                       bool first_to_answer) const;

  std::string user_kms_uri(const std::string &id) const;

  std::optional<std::string> kms_redirect(const std::string &mikey, const std::string &callee) const;

  std::optional<std::string> protected_callee_refusal(const User &callee) const;

  Json private_call_policy() const;

  std::size_t private_calls(const std::string &id, const Session *except = nullptr) const;

  bool in_call(const std::string &id) const;

  // ---- Ambient listening and viewing (ambient.cpp): TS 24.379 clause 11.1.6, TS 24.281 clause 15 ----
  SipResponse ambient_invite(const SipMessage &message, const User &user, const McpttInfo &info);

  void ambient_floor(const std::shared_ptr<Session> &session, Leg &joined);

  void release_ambient(const std::shared_ptr<Session> &session, const std::string &reason);

  std::shared_ptr<Session> releasing_ambient(const std::vector<std::string> &users);

  void release_ambient_listening(const Session &session);

  std::string ambient_release_caps() const;

  std::string ambient_reason(const char *kind) const;

  void release_listened_to(const std::string &id, const std::string &reason);

  bool release_relayed_ambient(const std::string &id, const std::string &reason, std::function<void()> then = {});

  std::shared_ptr<Relay> releasing_relay(const std::vector<std::string> &users);

  void ambient_bye_from_participant(const SipMessage &message);

  // ---- Private calls (private_call.cpp): TS 24.379 clause 11.1 ----
  SipResponse private_invite(const SipMessage &message, const User &user, const McpttInfo &info);

  void invite_private_target(const std::shared_ptr<Session> &session, const std::string &target);

  bool private_resource_priority_allowed(const SipMessage &message, const PriorityState &state,
                                         bool emergency_requested) const;

  SipResponse private_reinvite(const SipMessage &message, const User &user, McpttInfo info,
                               const std::shared_ptr<Leg> &leg);
  // TS 24.379 clause 11.1.8.2.3 step 3: a re-INVITE with <transfer-announced-ind> goes on to the other party.
  SipResponse private_transfer_reinvite(const SipMessage &message, const User &user, const McpttInfo &info,
                                        const std::shared_ptr<Leg> &leg);

  void select_first_answer(const std::shared_ptr<Session> &session, const std::shared_ptr<Leg> &winner);

  void release_not_selected(Leg &leg);

  void revalidate_private(const std::shared_ptr<Session> &session);

  // ---- Ad hoc group calls and alerts (adhoc.cpp): TS 24.379 clauses 17 and 12.1A ----
  Json adhoc_call_policy() const;
  bool adhoc_auto_commencement(const Session &session) const;

  unsigned session_policy_timeout(const char *key, unsigned fallback) const;

  std::string adhoc_group_identity() const;

  std::shared_ptr<Leg> incoming_leg(const SipMessage &message, const User &user,
                                    const std::shared_ptr<Session> &session);

  SipResponse adhoc_invite(const SipMessage &message, const User &user, const McpttInfo &info);

  void invite_adhoc_member(const std::shared_ptr<Session> &session, const std::string &id);

  std::vector<std::string> resolve_participant_criteria(const std::string &text, const std::string &initiator);

  void add_adhoc_participant(const std::shared_ptr<Session> &session, const std::string &id);

  void remove_adhoc_participant(const std::shared_ptr<Session> &session, const std::string &id);

  void apply_participant_criteria(const std::shared_ptr<Session> &session);

  SipResponse adhoc_modify(const SipMessage &message, const User &user, const McpttInfo &info,
                           const std::shared_ptr<Leg> &leg);

  void send_adhoc_alert(const AdhocAlert &alert, const std::string &group, const std::string &target, bool active,
                        const std::string &canceller = {}, const std::string &originated_by = {});

  void update_adhoc_alert(const std::string &group);

  void adhoc_alert_acknowledged(const std::string &group, const std::string &id);

  void adhoc_alert_left(const std::string &group, const std::string &id);
  // TS 24.281 clause 22.4.3.2 step 2 with clause 6.3.3.1.25: the remaining participants told of a member's
  // migration (the MESSAGE for notification of ad hoc group call redirection).
  void adhoc_redirection_notify(const Session &session, const std::string &leaving, const std::string &partner);
  // The operator's "adhoc-migrating <ID> [<partner ID>]": users whose next leave is due to migration, with their ID in
  // the partner system.
  std::map<std::string, std::string> adhoc_migrating_;

  void adhoc_alert_joined(const std::string &group, const std::string &id);

  void send_adhoc_alert_receipt(const std::string &group, const std::string &id, const std::string &client, bool active,
                                const std::string &criteria, bool modification = false);

  SipResponse adhoc_alert_message(const SipMessage &message, const User &user, const McpttInfo &info);

  SipResponse adhoc_alert_modify(const SipMessage &message, const User &user, const McpttInfo &info);

  // ---- Services relayed by SIP MESSAGE (private_services.cpp): TS 24.379 clauses 10.1.5 and 11.1.5 to 11.1.9 ----
  void relay_service_message(const User &target, McpttInfo info, bool keep_request_uri = false,
                             const std::string &answer_transaction = {});

  SipResponse private_service_message(const SipMessage &message, const User &user, McpttInfo info);

  // TS 24.379 clause 18: the emergency remote floor request trigger (private_services.cpp).
  bool in_emergency_state(const std::string &id) const;

  bool remote_floor_call_ongoing(const std::string &group, const std::string &target, const std::string &requester);

  SipResponse remote_floor_trigger(const SipMessage &message, const User &user, const McpttInfo &info);

  // ---- Ad hoc group calls (adhoc.cpp): TS 24.379 clause 17 ----
  void revalidate_adhoc(const std::shared_ptr<Session> &session);

  // ---- Group document subscriptions (group_documents.cpp): TS 24.481 clause 6.3.13 ----
  // This server is the SIP front of the GMS: its PSI is the subscription proxy
  // function's (clause 6.3.13.3.2) and the PSI for accessing documents (clause 6.3.13.3.3). The
  // GMS itself is reached over HTTP: a change of a group document shows as a new
  // entity tag in its internal view, and is notified as an xcap-diff of RFC 5874.
  //------------------------------------------------------------------------------
  // A subscription received as the subscription proxy function (TS 24.481 clause 6.3.13.3.2).
  struct DocSubscription {
    std::string subscriber;                   // the authenticated identity: an MCPTT ID
    std::map<std::string, std::string> etags; // group ID -> entity tag last notified ("" before)
    std::int64_t expires = 0;
    bool pending = false, initial = true;
    bool server = false; // an MCS server of this system (clause 6.3.13.2.2), which may follow any group
    std::uint64_t next_poll = 0;
    bool identity_hiding = false; // the CSK came in the initial SUBSCRIBE (subscription_protection)
  };

  std::map<std::string, DocSubscription> doc_subscriptions_;

  Counters docsub_counters_{"subscriptions", "notifies", "refused"};

  void docsub_count(const char *key) { docsub_counters_.add(key); }

  static constexpr const char *groups_auid = "org.openmobilealliance.groups/global/byGroupID/";

  std::string xcap_root() const;

  static std::vector<std::string> subscribed_groups(const std::string &list);

  bool group_exists(const std::string &group);

  bool subscription_allowed(const std::string &group, const std::string &identity);

  Json docsub_status() const;

  SipResponse doc_subscribe(const SipMessage &message, const std::string &identity,
                            const std::vector<std::string> &groups, bool server = false);

  bool is_mcs_server(const std::string &identity) const;

  static std::string xcap_diff(const std::string &root,
                               const std::vector<std::tuple<std::string, std::string, std::string>> &docs);

  void notify_documents(const std::string &dialog);

  void end_doc_subscription(const std::string &dialog);

  void docsub_tick(std::uint64_t now);

  // ---- Location from the SEAL location management server (seal_location.cpp): TS 24.545 ----
  // This server is a VAL server of TS 24.545 (V19.4.0): it subscribes to users'
  // location at its system's location management server (clause 6.2.6.1.2), is notified
  // of it (clause 6.2.7), asks for it on demand (clause 6.2.8.1), asks which users are in an area (clause 6.2.9.1)
  // and cancels a client's reporting triggers (clause 6.2.5.3). Having no HTTP listener, it receives the
  // notifications on a long-poll channel at the location management server, read
  // by a thread of its own.
  //------------------------------------------------------------------------------
  // The long-poll channel of the location notifications (TS 24.545 clause 6.2.7).
  struct SealChannel {
    std::mutex mutex;
    std::deque<std::string> received;
    std::atomic<bool> running{true};
  };

  std::shared_ptr<SealChannel> seal_channel_;

  std::shared_ptr<SealChannel> seal_open_channel(const std::string &val);

  void seal_stop_channel();
  std::string seal_subscription_;
  Json seal_status_ = {
      {"subscription", ""}, {"notifications", 0}, {"positions", Json::object()}, {"history", Json::object()}};

  std::string seal_root() const;

  HttpResponse seal_post(const std::string &path, const std::string &body);

  static std::vector<std::string> comma_list(const std::string &text);

  void seal_record(const seal::Answer &answer, const char *how);

  void seal_subscribe(const std::string &users, unsigned interval, unsigned expiry);

  void seal_unsubscribe();

  void seal_locate(const std::string &users, bool history);

  // TS 24.545 clause 6.2.9.1: the users in an area.
  void seal_query(const std::string &area);

  // TS 24.545 clause 6.2.5.3: cancels a user's location reporting triggers.
  void seal_cancel(const std::string &user);

  void seal_command(const std::string &command);

  void seal_tick();

  // The SIP front of the location management server (TS 24.545 clauses 6.2.6.2.1 and 6.2.7.2): the subscriptions the
  // other MC service servers of this system made over SIP, by server, and the channel their notifications are
  // fetched on.
  struct SealFront {
    std::set<std::string> subscriptions;
    std::shared_ptr<SealChannel> channel;
    unsigned sent = 0; // notifications and subscription ends sent on
  };

  std::map<std::string, SealFront> seal_front_;

  bool seal_front_request(const SipMessage &message, SipResponse &response);

  void seal_front_forward(const std::string &server, const std::string &document);

  void seal_front_send(const std::string &server, const std::string &document);

  void seal_front_tick();

  void seal_front_status();

  // ---- Temporary groups formed by the GMS (temporary_groups.cpp): TS 24.481 clauses 6.3.14 and 6.3.15 ----
  // The GMS combines groups into a temporary group: its document lists the
  // constituent groups (<on-network-temporary>), and each constituent group's
  // document names the temporary group (<on-network-regrouped>), whichever
  // system's GMS holds it. This server reads both from its GMS and applies them
  // as a group regroup (TS 24.379 clause 16), with the temporary group's own
  // document as its configuration: the function controlling the temporary group
  // holds it, the function controlling each constituent group marks that group
  // regrouped (warning 148), and each tells the affiliated members of its own
  // constituent groups. A call on the temporary group is a group regroup call
  // (TS 24.379 clause 10.1.2.4.1 steps 5 and 6b). When the GMS removes the documents, the
  // temporary group ends, and its call with it.
  std::uint64_t next_temporary_poll_ = 0;

  void temporary_tick(std::uint64_t now);

  // A common service that did not answer is not polled for a while, so that the
  // document subscriptions do not hold this server up while it restarts.
  std::map<std::string, std::uint64_t> service_down_until_;

  bool service_down(const std::string &role) const;

  void service_failed(const std::string &role);

  // ---- Configuration management document subscriptions (configuration.cpp): TS 24.484 clause 6.3.13 ----
  // This server is also the SIP front of the CMS: its PSI serves as the PSI for
  // performing the CMS's subscription proxy function. A user subscribes to several
  // configuration management documents at once (its UE configuration and user profile
  // documents, the service configuration), whose entity tags are read from the CMS.
  //------------------------------------------------------------------------------
  // A user's subscription to configuration management documents (TS 24.484 clause 6.3.13.3.2.2).
  struct ConfigSubscription {
    std::string subscriber;
    std::string sip; // the subscriber's public user identity asserted by the SIP core (its refreshes come from it)
    // AUID, XUI and document name of each followed document -> entity tag last notified.
    std::map<std::tuple<std::string, std::string, std::string>, std::string> etags;
    std::int64_t expires = 0;
    bool pending = false, initial = true;
    std::uint64_t next_poll = 0;
    bool identity_hiding = false; // the CSK came in the initial SUBSCRIBE (subscription_protection)
  };

  std::map<std::string, ConfigSubscription> config_subscriptions_;
  Counters configsub_counters_{"subscriptions", "notifies", "refused"};
  // The documents one configuration subscription follows at most.
  static constexpr std::size_t max_config_documents = 8;

  static std::vector<ConfigDocument> subscribed_configuration(const std::string &list);

  std::map<std::tuple<std::string, std::string, std::string>, std::string>
  followed_configuration(const std::string &identity, const std::vector<ConfigDocument> &documents,
                         const ConfigSubscription *current);

  SipResponse server_config_subscribe(const SipMessage &message, const std::string &identity);
  SipResponse config_subscribe(const SipMessage &message, const std::string &identity,
                               const std::vector<ConfigDocument> &documents);

  void notify_configuration(const std::string &dialog);

  // ---- The shared service parts (src/server/parts): location (TS 24.379 clause 13, TS 24.281 clause 18) ----
  //------------------------------------------------------------------------------
  // The host of this server's service parts (service_parts.cpp, location.cpp, split.cpp): the users, peers,
  // service information and protection the shared procedures need, called per request.
  class PartsGlue final : public LocationHost, public PeerRegistrationHost {
  public:
    explicit PartsGlue(McServer &server) : server_(server) {}

    // ServiceHost (service_parts.cpp).
    std::vector<BodyPart> seal_for_client(const std::string &sip, std::vector<BodyPart> parts) override;
    std::vector<BodyPart> seal_for_peer(const std::string &peer, std::vector<BodyPart> parts) override;
    [[nodiscard]] bool peer_known(const std::string &peer) const override;
    [[nodiscard]] std::string peer_uri(const std::string &peer) const override;
    [[nodiscard]] std::vector<SipHeader> route_to(const std::string &peer,
                                                  std::vector<SipHeader> headers) const override;
    [[nodiscard]] std::string service_uri() const override;
    Json common_document(const std::string &role, const std::string &path) override;
    void send_message(const std::string &uri, const std::string &type, const std::string &body,
                      const std::vector<SipHeader> &headers, SipResponseHandler handler) override;
    void publish(const std::string &uri, const std::string &type, const std::string &body,
                 const std::vector<SipHeader> &headers, SipResponseHandler handler) override;
    void respond(const std::string &transaction, const SipResponse &response) override;
    void schedule(std::function<void()> task) override;
    // LocationHost (location.cpp).
    [[nodiscard]] Json location_settings() const override;

    [[nodiscard]] std::string location_warning(std::string_view text) const override {
      return server_.warning_value(text);
    }

    Json location_profile(const std::string &id) override;
    std::optional<LocationUser> location_user_by_id(const std::string &id) override;
    std::optional<LocationUser> location_user_by_sip(const std::string &sip) override;
    void each_location_user(const std::function<void(const std::string &id, const std::string &peer)> &visit) override;
    bool location_group_member(const std::string &group, const std::string &id) override;
    std::vector<std::string> location_alias_users(const std::string &alias) override;
    LocationInfo location_info(const SipMessage &message, const BodyPart &info_part) override;
    std::vector<BodyPart> location_info_parts(const LocationInfo &info) override;
    // PeerRegistrationHost (split.cpp).
    [[nodiscard]] const PeerMap &peer_table() const override;
    std::string registration_group_controller(const std::string &group) override;
    [[nodiscard]] std::uint64_t registration_refresh_ms() const override;
    void each_registration_user(const std::function<void(const PeerUser &)> &visit) override;
    void registration_refused(const std::string &id, const std::string &group, bool deaffiliation) override;
    [[nodiscard]] bool registration_accepted() const override;
    std::optional<PeerUser> registration_user_by_id(const std::string &id) override;
    bool registration_group_allowed(const std::string &group, const std::string &id, const std::string &peer) override;
    bool deaffiliation_refused(const std::string &id, const std::string &group) override;
    void peer_affiliation(const std::string &id, const std::string &client, const std::string &peer,
                          const std::string &group, bool affiliated) override;

  private:
    McServer &server_;
  };

  PartsGlue parts_glue_{*this};
  LocationService location_{parts_glue_, svc_, core_location_traits};
  PeerRegistration peer_registration_{parts_glue_, svc_};

  std::string own_service_uri() const { return cfg_.at(svc_.name).at("service_uri"); }

  // TS 24.379 clause 13.2.5: a request relayed to a client, without location requests and configurations.
  std::pair<std::string, std::string> without_location_requests(const std::string &type, const std::string &body);

  // ---- SIP dispatch (sip_dispatch.cpp) ----
  SipResponse incoming(const SipMessage &message);

  void send_priority_correction(std::string_view dialog);
  void send_non_acknowledged(std::string_view dialog);
  void start_acknowledged_setup(const std::shared_ptr<Session> &session, const std::string &origin);

  // ---- SIP dialog state (server.cpp) ----
  void state(std::string_view dialog, SipCallState state, int code);
  // RFC 6665 section 4.2.2: a NOTIFY of this server failed (481 from a subscriber that no longer knows the
  // subscription, a timeout, ...: notify_failure_ends_subscription); every subscription held under the dialog goes.
  void subscription_ended(const std::string &dialog, int status);

  // ---- Disconnection and floor control notices (notices.cpp): TS 24.380 clause 6.3 ----
  void disconnect_user(const std::string &id, const std::shared_ptr<Session> &only = {});

  void send_notice(Leg &leg, const FloorNotice &notice);

  void notices(const Session &session, const std::vector<FloorNotice> &floor_notices);

  static bool reachable_via_hierarchy(const Session &session, const User &user);

  bool regroup_affiliated(const User &user, const std::string &group) const;

  bool eligible(const Leg &leg, bool receiving = false);

  // ---- Media relay (media.cpp): TS 24.380 clause 6.3, TS 24.581 clause 6.3 ----
  void audio_packet(Leg &leg, const Datagram &datagram);

  void unpermitted_media(Leg &leg);

  // RFC 4961 (media.latching): the source check of a packet on a leg's stream, the latch once it passed the stream's
  // checks, and a packet sent to the stream's peer (false when it has none yet).
  static std::pair<const std::string &, std::uint16_t> sdp_peer(const Leg &leg, LatchStream stream);

  [[nodiscard]] LatchVerdict latch_check(const Leg &leg, LatchStream stream, const Datagram &datagram,
                                         bool needs_control = false) const;

  void latch_source(Leg &leg, LatchStream stream, const Datagram &datagram);

  bool send_to_peer(Leg &leg, LatchStream stream, std::span<const std::uint8_t> bytes);
  // RFC 8445 section 12: the selected pair's remote address of a stream of a completed pre-established session's ICE.
  [[nodiscard]] std::optional<std::pair<std::string, std::uint16_t>> pre_session_ice_peer(const std::string &pre_session,
                                                                                          LatchStream stream) const;

  bool media_keepalive(Leg &leg, LatchStream stream, const Datagram &datagram, std::uint8_t payload_type,
                       std::uint32_t sdp_ssrc);

  void reset_latch(Leg &leg, const MediaDescription &media);

  [[nodiscard]] std::string client_media_host(const std::string &user) const;

  // The server option media.latching (default false).
  [[nodiscard]] bool media_latching() const { return cfg_.at("media").value("latching", false); }

  void unpermitted_media_tick(const Session &session, std::uint64_t now);

  // ---- MBMS listening status reports (multicast.cpp): TS 24.379 clauses 14.2.3 and 14.2.4 ----
  [[nodiscard]] bool multicast_leg(const Leg &leg) const;

  [[nodiscard]] bool multicast_video_leg(const Leg &leg) const;

  [[nodiscard]] std::optional<std::pair<std::string, bool>> mbms_usage_part(const SipMessage &message) const;

  SipResponse mbms_usage_message(const SipMessage &message, const User &user, const std::string &body, bool mbs);

  [[nodiscard]] std::string multicast_listening_refusal(const User &user, const MbmsListeningStatus &status) const;

  void publish_multicast_listening();

  // The users whose latest listening status report for a session is "listening" (MC service ID, session URI;
  // TS 24.379 clause 14.2.3).
  std::set<std::pair<std::string, std::string>> multicast_listening_;

  // ---- MBMS bearers (mbms.cpp): TS 24.379 clause 14.2, TS 24.281 clause 16.3, TS 24.380 clause 10 ----
  [[nodiscard]] MbmsService mbms_service() const;

  void mbms_setup();

  [[nodiscard]] std::string mbms_announcement_sdp(const std::string &key_mgmt = {}) const;

  [[nodiscard]] std::vector<MbmsAnnouncement> mbms_announcements() const;

  [[nodiscard]] std::vector<MbsAnnouncement> mbs_announcements() const;

  void mbms_announce(const User &user);

  void mbms_tick(std::uint64_t now);

  void send_general_purpose(std::span<const std::uint8_t> packet, const MbmsBearerConfig &bearer);

  std::string mbms_general_purpose_status(const User &user, const MbmsListeningStatus &status);

  void publish_mbms_status();

  // TS 24.380 clause 10.2 (TS 24.581 clause 10.2): the participating function's MBMS subchannel control state
  // machine of a conversation in 'M: A conversation is active': its group and session, the bearer and the MBMS
  // subchannel allocated from its pool (the host group's tmgi is the bearer's), and timers T15 (Conversation), T16
  // (Map Group To Bearer) and T17 (Unmap Group To Bearer) with counter C17, as deadlines (0: not running).
  struct MbmsConversation {
    std::string group, session_uri;
    const MbmsBearerConfig *bearer = nullptr;
    MulticastDestination channel;
    std::uint64_t t15 = 0, t16 = 0, t17 = 0;
    unsigned c17 = 0;
    // TS 24.380 clauses 10.2.3.2 and 10.2.3.3: the message sequence number of the media control messages sent over
    // the subchannel, and the last one sent (its kind and when), so that the copies for each listener of one
    // arbitration outcome go once.
    std::uint16_t control_sequence = 0;
    std::string last_control;
    std::uint64_t last_control_ms = 0;
  };
  struct MbmsTimers {
    std::uint64_t t15 = 30000, t16 = 500, t17 = 200;
    unsigned c17 = 3;
  };

  [[nodiscard]] SubchannelMessage mbms_message(SubchannelMessageType type, const MbmsConversation &conversation) const;

  const MulticastDestination *mbms_conversation_start(const Session &session);

  void send_subchannel(std::span<const std::uint8_t> packet, const Session &session, bool video = false);

  void mbms_map(MbmsConversation &conversation, std::uint64_t now);

  void mbms_unmap(MbmsConversation &conversation, std::uint64_t now);

  void mbms_release(const std::string &session_uri, const char *reason);

  void mbms_conversation_tick(std::uint64_t now);

  bool mbms_control(Leg &leg, const std::string &kind,
                    const std::function<std::vector<std::uint8_t>(std::uint32_t, std::uint16_t)> &encode);

  MbmsTimers mbms_timers_;
  std::map<std::string, MbmsConversation> mbms_conversations_;

  // TS 24.380 clause 13 and TS 33.180 clause 9.2.2 and annex H: the MSCCK of the subchannel control messages and the
  // MuSiK of the multicast floor and transmission control, with their SRTCP contexts (made on first use), and the
  // users that took the MuSiK download (TS 24.379 clause 14.2.2.5: the others keep unicast floor control).
  std::optional<keying::KeyMessage> mbms_mscck_, mbms_musik_;
  std::unique_ptr<ProtectedCall> mbms_control_keys_, mbms_floor_keys_;
  std::set<std::string> mbms_musik_users_;

  bool mbms_signalling_keys();

  [[nodiscard]] std::vector<std::uint8_t> mbms_protect_control(std::vector<std::uint8_t> packet);

  void mbms_musik_download(const User &user);

  // TS 24.379 clause 14.2.3 step 1 a (suspension): the bearers reported as about to be suspended, whose conversations
  // moved to unicast and which take no new one until a "not-suspending" report (TS 24.380 clause 10.2.3.12).
  std::set<std::string> mbms_suspended_;
  // TS 24.379 clause 14B.2.5: the users that sent a UE session join notification, by MBS session ID.
  std::set<std::pair<std::string, std::string>> mbms_joined_;

  void mbms_suspension(const User &user, const MbmsSuspensionStatus &status);

  void mbms_move_to_unicast(MbmsConversation &conversation, std::uint64_t now);

  // TS 24.380 clause 10A.1 (TS 24.581 clause 10.5.1): the group dynamic data last sent over the bearers, by group.
  std::map<std::string, GroupDynamicData> mbms_group_data_;

  void mbms_group_dynamic_data_tick();

  // ---- Subscription to group dynamic data (group_dynamic_data.cpp): TS 24.281 clauses 8.2.2.2.16, 8.2.2.3.9 and
  // 8.2.2.3.10 (MCVideo), TS 24.379 clauses 9.2.2.2.16, 9.2.2.3.9 and 9.2.2.3.10 (MCPTT) ----
  // TS 24.380 clause 10A.1 with TS 24.379 clause 9.2.1.6 (TS 24.581 clause 10.5.1, TS 24.281 clause 8.2.1.6): a
  // group's dynamic data, the one source of the MBMS Group Dynamic Data Notify and of the PIDF of clause 8.3.1.2.
  GroupDynamicData group_dynamic_data(const std::string &group) const;
  // TS 24.281 clause 8.3.1.2 (per-group dynamic data): the document of the group now, at the server owning it.
  GroupDynamicDataDocument group_dynamic_data_document(const std::string &group) const;

  // TS 24.281 clause 8.2.2.2.16: a subscription passed on to the controlling function of the group; its NOTIFYs come
  // back to the client, its responses either way. NOTIFYs held until the client's SUBSCRIBE is answered.
  struct GddRelay {
    std::string peer, client_dialog, upstream_dialog;
    bool accepted = false;

    struct Held {
      std::string state, content_type, body, transaction;
    };

    std::vector<Held> pending;
  };

  std::map<std::string, std::shared_ptr<GddRelay>> gdd_relays_; // by either dialog
  // TS 24.281 clauses 8.2.2.3.9 and 8.2.2.3.10: the subscriptions at the server owning the groups.
  GroupDynamicDataSubscriptions gdd_subscriptions_;
  std::uint64_t gdd_next_check_ = 0;

  // The request is a subscription to group dynamic data (its filter, clause 8.3.2.2), or in the dialog of one.
  bool is_gdd_subscribe(const SipMessage &message, const std::string &event_name) const;
  // Clause 8.2.1.6 from a served client: passed on (clause 8.2.2.2.16) or, for a group this server owns, taken as
  // the controlling function (clause 8.2.2.3.9). False when the request is no such subscription.
  bool group_dynamic_data_subscribe(const SipMessage &message, User &user, const std::string &event_name,
                                    SipResponse &response);
  // Clause 8.2.2.3.9 from the participating function on a peer. False when the request is no such subscription.
  bool peer_group_dynamic_data_subscribe(const SipMessage &message, const std::string &peer,
                                         const std::string &event_name, SipResponse &response);
  // Clause 8.2.2.3.9 steps 1 to 6, with the handled MCVideo ID; and the SUBSCRIBE in the dialog of a subscription.
  SipResponse owned_gdd_subscribe(const SipMessage &message, const std::string &group, const std::string &user,
                                  const std::string &peer, const GroupDynamicDataFilter &filter);
  SipResponse owned_gdd_resubscribe(const SipMessage &message);
  // Clause 8.2.2.2.16 step 4: the SUBSCRIBE towards the controlling function.
  SipResponse relay_gdd_subscribe(const SipMessage &message, const User &user, const std::string &group,
                                  const std::string &owner);
  // The same for any presence subscription about `target` from `originator` passed on to `owner` (also TS 24.379
  // clauses 9.2.2.2.10 step 3 and 9A.2.2.2.10 step 4); without Expires, `default_expires` is asked for, or the request
  // is answered 423. `service`: elements of the request's service information kept in the one passed on (the
  // <req-type> of clause 9A.2.2.2.10).
  SipResponse relay_presence_subscribe(const SipMessage &message, const std::string &originator,
                                       const std::string &target, const std::string &owner,
                                       std::optional<std::uint64_t> default_expires, const char *relayed_event,
                                       const std::map<std::string, std::string> &service = {});
  // Clause 8.2.2.2.16, last paragraph: a request in the dialog of a relayed subscription.
  SipResponse relay_gdd_in_dialog(const SipMessage &message, const std::shared_ptr<GddRelay> &relay);
  void forward_gdd_notify(const std::shared_ptr<GddRelay> &relay, const GddRelay::Held &held);
  void end_gdd_relay(const std::shared_ptr<GddRelay> &relay);
  // Clause 8.2.2.3.10: the NOTIFY of a subscription; with `state` "terminated;..." its end.
  void notify_gdd(const std::string &dialog, const std::string &body, const std::string &state);
  std::string gdd_body(const GroupDynamicDataSubscriptions::Subscription &subscription) const;
  // Clause 8.2.2.3.10: a NOTIFY on every change of a group's dynamic data.
  void group_dynamic_data_tick(std::uint64_t now);

  // The "mbms" block, the socket of the general purpose and MBMS subchannels and the SSRC of this participating
  // function on them; none when not configured. The users the bearers were announced to, and the TMGIs whose general
  // purpose subchannel each user reported listening to (TS 24.379 clause 14.2.3).
  std::optional<MbmsConfig> mbms_;
  std::unique_ptr<UdpSocket> mbms_socket_;
  std::uint32_t mbms_ssrc_ = 0;
  std::uint64_t mbms_next_announcement_ = 0;
  std::set<std::string> mbms_announced_;
  std::map<std::string, std::set<std::string>> mbms_general_purpose_;

  // ---- XML integrity protection (xml_protection.cpp): TS 24.379 clause 6.6.3, TS 33.180 clause 9.3.5 ----
  // Each XML body of a message is signed with HMAC-SHA256 under the integrity key of
  // the hop's XPK, in an application/vnd.3gpp.mcptt-signed+xml body; on receipt the
  // signatures are verified before anything is decrypted (TS 24.379 clause 6.6.1.4), and removed.
  static constexpr const char *signed_mime = "application/vnd.3gpp.mcptt-signed+xml";
  static constexpr const char *signed_ns = "urn:3gpp:ns:mcpttSignedDoc:1.0";
  unsigned xml_signed_ = 0, xml_verified_ = 0;

  bool integrity_protection() const;

  bool signable_part(const std::string &type) const;

  std::vector<BodyPart> sign_parts(std::vector<BodyPart> parts, const xmlsec::Key &key);

  std::vector<BodyPart> verify_parts(std::vector<BodyPart> parts, const std::optional<xmlsec::Key> &key);

  // ---- XML confidentiality protection (xml_protection.cpp): TS 24.379 clause 6.6.2, TS 33.180 clause 9.3.4 ----
  // The XML elements and attribute URIs of TS 24.379 clause 4.8 are encrypted with the XPK of
  // the hop: the client's CSK towards a client, the SPK towards a peer server. The
  // SIP engine applies it to every message, just before sending and on receipt.
  unsigned xml_encrypted_ = 0, xml_decrypted_ = 0, xml_refused_ = 0;

  bool xml_protection() const;

  bool mcptt_xml_part(const std::string &type) const;

  // TS 24.379 clause 4.8, TS 24.281 clause 4.8: the sensitive data in this server's service's names.
  const xmlsec::Profile &mcptt_xml_profile() const { return xmlsec::signalling_profile(svc_.info_prefix); }

  static std::string bare_uri(std::string uri);

  std::optional<xmlsec::Key> user_xml_key(const std::string &sip) const;

  // TS 24.379 clause 7.3.7 (TS 24.281 clause 7.3.7) and TS 33.180 clauses 5.8 and 9.2.1.4: the CSK key download to
  // the user with this MC service ID, sent on the operator command "csk-download <MC service ID>" and before the
  // user's CSK reaches its Expiry time (csk_renewal_tick; renewal: the new CSK outlives the one it replaces).
  void send_csk_download(const std::string &id, bool renewal = false);

  // TS 33.180 clauses 9.2.1.2 and 9.2.1.4: the CSK renewals that are due (security.csk_renewal_lead_s before the
  // Expiry time of a served user's CSK).
  void csk_renewal_tick(std::uint64_t now);

  std::optional<xmlsec::Key> peer_xml_key(const std::string &peer, bool sending) const;

  std::vector<BodyPart> protect_outgoing(const SipTransmission &transmission, std::vector<BodyPart> parts);

  std::optional<xmlsec::Key> key_by_id(const SipTransmission &transmission, std::uint32_t id) const;

  std::vector<BodyPart> protect_incoming(const SipTransmission &transmission, std::vector<BodyPart> parts);

  // ---- Split of the call procedures (private_call, adhoc, private_services, ambient, video_push_pull) ----
  // The invitees of a private or first-to-answer call that pass the terminating checks (TS 24.379 clause
  // 11.1.1.3.2), the rejection of the last one that did not, and the forwarding on no answer of the callee.
  struct PrivateCallees {
    std::vector<std::string> reachable;
    PrivateCallDecision last_rejection{480, ""};
    std::optional<CallForwarding> no_answer_forwarding;
  };

  // private_call.cpp: rejects a private call INVITE with the status and Warning.
  SipResponse private_call_rejected(SipResponse &response, const User &user, int status,
                                    const std::string &warning = {});
  // private_call.cpp: TS 24.379 clause 11.1.1.3.1.1 steps 3 to 8, the caller and the resource list.
  std::optional<SipResponse> private_invite_admission(const SipMessage &message, const User &user,
                                                      const McpttInfo &info, SipResponse &response,
                                                      const BodyPart *&resources);
  // private_call.cpp: TS 24.379 clause 11.1.1.3.1.1 steps 11A and 12, the invitees of a first-to-answer call.
  std::optional<Warning> functional_alias_call_refused(const McpttInfo &info, const std::string &called_alias);

  std::optional<SipResponse> first_to_answer_invitees(const User &user, const McpttInfo &info,
                                                      const BodyPart &resources, SipResponse &response,
                                                      std::vector<std::string> &invitees, bool &list_exempt);
  // private_call.cpp: TS 24.379 clause 11.1.1.3.1.1 steps 9 to 11, the called user of a private call.
  std::optional<SipResponse> private_call_target(const SipMessage &message, const User &user, const McpttInfo &info,
                                                 const BodyPart &resources, SipResponse &response,
                                                 PrivateCallRequest &request, std::vector<std::string> &invitees,
                                                 bool &list_exempt);
  // private_call.cpp: TS 24.379 clause 11.1.1.3.1.1 steps 11c and 11d, the transfer or forwarding mapping.
  std::optional<SipResponse> private_call_mapping_refusal(const User &user, const McpttInfo &info,
                                                          const PrivateCallRequest &request, SipResponse &response,
                                                          Json &caller_policy);
  // private_call.cpp: TS 24.379 clause 11.1.8.2.2, the call a transferred call replaces (RFC 3891).
  std::optional<SipResponse> private_call_replaced(const std::string &replaces, const User &user, const McpttInfo &info,
                                                   bool first_to_answer, const PrivateCallRequest &request,
                                                   SipResponse &response, std::shared_ptr<Session> &replaced);
  // private_call.cpp: TS 24.379 clauses 6.3.3.1.13.1 and 6.3.3.1.13.2, emergency call and alert authorisation.
  std::optional<SipResponse> private_call_emergency(const SipMessage &message, const User &user, const McpttInfo &info,
                                                    bool first_to_answer, const PrivateCallRequest &request,
                                                    std::vector<std::string> &invitees, SipResponse &response,
                                                    PriorityState &priority, std::optional<McpttInfo> &correction);
  // private_call.cpp: TS 24.379 clause 11.1.1.3.1.1 steps 1 and 14, Resource-Priority, media and KMS.
  std::optional<SipResponse> private_call_media_refusal(const SipMessage &message, const User &user,
                                                        const McpttInfo &info, bool first_to_answer,
                                                        const PrivateCallRequest &request,
                                                        const PriorityState &priority, SipResponse &response);
  // private_call.cpp: TS 24.379 clause 11.1.1.3.2 steps 4 to 11, one invitee at the terminating function.
  std::optional<SipResponse> private_invitee_check(const SipMessage &message, const User &user, const McpttInfo &info,
                                                   bool first_to_answer, const std::string &target, unsigned limit,
                                                   const Session *replaced, SipResponse &response,
                                                   PrivateCallees &callees);
  // private_call.cpp: TS 24.379 clause 11.1.1.4.1, the session of a private or first-to-answer call.
  std::shared_ptr<Session> make_private_session(const SipMessage &message, const User &user, const McpttInfo &info,
                                                bool first_to_answer, bool list_exempt, const BodyPart &resources,
                                                const PrivateCallRequest &request, const PriorityState &priority,
                                                const std::shared_ptr<Session> &replaced, const std::string &replaces,
                                                const PrivateCallees &callees, const Json &policy);
  // private_call.cpp: TS 24.379 clause 11.1.1.4.2, the caller's leg and provisional answer.
  std::optional<SipResponse> private_caller_answer(const SipMessage &message, const User &user, const McpttInfo &info,
                                                   bool first_to_answer, const PrivateCallRequest &request,
                                                   const PriorityState &priority,
                                                   const std::optional<McpttInfo> &correction,
                                                   const std::shared_ptr<Session> &session, SipResponse &response);
  // private_call.cpp: TS 24.379 clause 11.1.1.4.1, invite the invitees once ambient or relayed calls end.
  void schedule_private_invitations(const std::shared_ptr<Session> &session);
  // private_call.cpp: rejects a private call re-INVITE, with the unchanged state when asked.
  SipResponse private_priority_rejected(SipResponse &response, const User &user, const McpttInfo &info,
                                        const PriorityState &state, int status, const std::string &warning,
                                        bool with_state = false);
  // private_call.cpp: RFC 5359 section 2.1, hold and resume of a private call.
  std::optional<SipResponse> private_hold_resume(const SipMessage &message, const User &user, const McpttInfo &info,
                                                 const std::shared_ptr<Leg> &leg, const Session &session);
  // private_call.cpp: TS 24.379 clauses 11.1.1.4.3 and 11.1.1.4.4 step 3, emergency upgrade or cancellation.
  std::optional<SipResponse> private_priority_request(const SipMessage &message, const User &user,
                                                      const McpttInfo &info, const Session &session,
                                                      SipResponse &response, PriorityState &next,
                                                      std::optional<McpttInfo> &correction);
  // private_call.cpp: TS 24.379 clauses 11.1.1.4.5 and 11.1.1.4.6, re-INVITE the other party.
  void notify_private_priority_change(const Session &session, const std::shared_ptr<Leg> &leg, const User &user,
                                      const McpttInfo &info, const std::vector<SipHeader> &headers);
  // adhoc.cpp: rejects an ad hoc group call INVITE with the status and Warning.
  SipResponse adhoc_rejected(SipResponse &response, const User &user, int status, const std::string &warning = {});
  // adhoc.cpp: TS 24.379 clause 17.4.4.1.1, rejoin an ad hoc group call by its session identity.
  SipResponse adhoc_rejoin(const SipMessage &message, const User &user, const McpttInfo &info, SipResponse &response,
                           McpttInfo &answer);
  // adhoc.cpp: TS 24.379 clause 17.4.2.2 steps 7A and 7B, a call on the ad hoc group of an emergency alert.
  std::optional<SipResponse> adhoc_alert_group_join(const SipMessage &message, const User &user, const McpttInfo &info,
                                                    SipResponse &response, McpttInfo &answer);
  // adhoc.cpp: TS 24.379 clause 17.4.2.2 steps 7A and 12, the listed invitees.
  std::optional<SipResponse> adhoc_listed_invitees(const SipMessage &message, const User &user, const McpttInfo &info,
                                                   bool alert_group, SipResponse &response,
                                                   std::vector<std::string> &invitees);
  // adhoc.cpp: TS 24.379 clause 17.4.2.2 steps 3B to 3D, priority and Resource-Priority.
  std::optional<SipResponse> adhoc_priority(const SipMessage &message, const User &user, const McpttInfo &info,
                                            const Json &adhoc_policy, SipResponse &response, PriorityState &priority);
  // adhoc.cpp: TS 24.379 clause 17.4.2.2 steps 12b and 12c, functional aliases and participant criteria.
  std::optional<SipResponse> adhoc_resolve_invitees(const User &user, const McpttInfo &info, bool has_criteria,
                                                    const Json &service_policy, SipResponse &response,
                                                    std::vector<std::string> &invitees,
                                                    std::map<std::string, std::string> &via_alias);
  // adhoc.cpp: TS 24.379 clause 17.4.2.2 steps 10 to 16, the session of a new ad hoc group call.
  std::shared_ptr<Session> make_adhoc_session(const User &user, const McpttInfo &info, bool alert_group,
                                              bool has_criteria, const PriorityState &priority,
                                              const std::vector<std::string> &invitees,
                                              const std::map<std::string, std::string> &via_alias);
  // adhoc.cpp: TS 24.379 clause 17.4.2.2 step 11, the preconfigured group of an end-to-end protected ad hoc call.
  std::optional<SipResponse> adhoc_end_to_end_security(const SipMessage &message, const User &user,
                                                       const McpttInfo &info, const std::vector<std::string> &invitees,
                                                       Session &session, SipResponse &response);
  // adhoc.cpp: TS 24.379 clauses 17.4.4.1.1 and 17.4.7.1.1, the media protection of a (re)joining user.
  std::optional<SipResponse> adhoc_joined_security(const SipMessage &message, const User &user, const Session &session,
                                                   SipResponse &response);
  // adhoc.cpp: TS 24.379 clause 17.4.2.1.1, invite the listed users of a new ad hoc group call.
  void schedule_adhoc_invitations(const std::shared_ptr<Session> &session, const std::vector<std::string> &invitees);
  // private_services.cpp: rejects a service request relayed by SIP MESSAGE.
  SipResponse private_service_rejected(SipResponse &response, const User &user, int status, const std::string &warning);
  // private_services.cpp: TS 24.379 clause 10.1.5.4, relay a remotely initiated group call request or response.
  SipResponse relay_remote_group_call(const User &user, McpttInfo &info, const std::string &target,
                                      const User &recipient, const std::string &service_type,
                                      const std::string &transaction);
  // private_services.cpp: TS 24.379 clause 10.1.4.4, TS 24.281 clause 9.2.4.4, relay a group selection change.
  SipResponse relay_group_selection_change(const User &user, McpttInfo &info, const std::string &target,
                                           const User &recipient, const std::string &service_type,
                                           const std::string &transaction);
  // private_services.cpp: TS 24.379 clauses 11.1.5.4 to 11.1.9.4, authorise a private call service request.
  std::optional<SipResponse> authorize_private_service(const User &user, McpttInfo &info, const std::string &target,
                                                       const Json &policy, const std::string &type,
                                                       SipResponse &response);
  // ambient.cpp: rejects an ambient listening call INVITE with the status and Warning.
  SipResponse ambient_rejected(SipResponse &response, const User &user, int status, const std::string &warning = {});
  // ambient.cpp: TS 24.379 clause 11.1.6.3.1.1 steps 4 to 8, the type, listed user and caller's ruleset.
  std::optional<SipResponse> ambient_caller_checks(const SipMessage &message, const User &user, const std::string &type,
                                                   SipResponse &response, PrivateCallRequest &request);
  // ambient.cpp: TS 24.379 clause 11.1.6.3.1.1 step 9, the media offer.
  std::optional<SipResponse> ambient_media_refusal(const SipMessage &message, const User &user, const std::string &type,
                                                   SipResponse &response);
  // ambient.cpp: TS 24.379 clause 11.1.6.3.2.1 steps 4 and 5, the invited user.
  std::optional<SipResponse> ambient_callee_refusal(const SipMessage &message, const User &user,
                                                    const PrivateCallRequest &request, SipResponse &response);
  // ambient.cpp: TS 24.379 clause 11.1.6.3.1.1 step 13, the session of an ambient listening call.
  std::shared_ptr<Session> make_ambient_session(const SipMessage &message, const User &user, const std::string &type,
                                                const PrivateCallRequest &request, const Json &policy);
  // ---- end of split ----

  // ---- Run loop (server.cpp) ----
  void tick();

  // ---- Split of incoming(), tick(), state(), floor_packet() (sip_dispatch.cpp, server.cpp, floor_control.cpp) ----
  // incoming() (sip_dispatch.cpp). Each procedure answers in `response`, the answer incoming() returns; the ones
  // returning bool return true when `response` is final, false when the request goes on to the next procedure.
  // TS 24.379 clauses 6.6.1.4 and 6.6.2.4.2: refusal of content that cannot be verified or decrypted.
  void refuse_unprotectable(const SipMessage &message, SipResponse &response);
  // A request from a peer MCPTT/MCVideo server (TS 24.379 clauses 13, 16).
  bool peer_request(const SipMessage &message, const std::string &peer, const std::string &event_name,
                    SipResponse &response);
  // TS 24.379 clauses 9.2.2.3.3 and 9A.2.2.3: affiliation or functional alias PUBLISH from a peer server.
  static bool per_group_affiliation(const SipMessage &message, const std::string &user);
  bool peer_presence_publish(const SipMessage &message, const std::string &peer, SipResponse &response);
  // The terminating participating function: an INVITE or MESSAGE from a peer for a user served here.
  bool terminating_request(const SipMessage &message, const std::string &peer, SipResponse &response);
  // TS 24.379 clause 7.3.3: service authorisation (PUBLISH of poc-settings).
  void service_authorization(const SipMessage &message, SipResponse &response);
  // TS 24.379 clause 7.3.4: PUBLISH of poc-settings for the service settings only.
  void service_settings_publish(const SipMessage &message, SipResponse &response);
  // TS 24.379 clauses 7.3.3 and 7.3.4 steps 8 to 11: cache the client's service settings of the request.
  bool cache_service_settings(User &user, const SipMessage &message, std::uint64_t expires);
  // TS 24.379 clauses 6.3.2.2.5.2 and 6.3.2.2.6.2 step 5: the headers of an INVITE to the served user, with an
  // Answer-Mode from its cached Answer-Mode Indication when they have neither Answer-Mode nor Priv-Answer-Mode.
  [[nodiscard]] std::vector<SipHeader> with_cached_answer_mode(std::vector<SipHeader> headers,
                                                               const User &user) const;
  // ---- Subscription to and notification of the service settings (settings_subscription.cpp): TS 24.379 clause
  // 7.3.6, TS 24.281 clause 7.3.6 ----
  SettingsSubscriptions settings_subscriptions_;
  std::uint64_t settings_next_check_ = 0;
  // TS 24.379 clause 7.3.6.1: a SUBSCRIBE for poc-settings, initial or in the dialog of a subscription.
  void settings_subscribe(const SipMessage &message, User &user, SipResponse &response);
  // RFC 6665 section 4.2.1.2: a SUBSCRIBE in the dialog of a subscription held here (refresh, or Expires 0 its end).
  void settings_resubscribe(const SipMessage &message, const User &user, SipResponse &response);
  // TS 24.379 clause 7.3.6.2: the body of a subscription, from the settings its user's client cached.
  [[nodiscard]] std::string settings_body(const SettingsSubscriptions::Subscription &subscription) const;
  // TS 24.379 clause 7.3.6.2 step 2: the NOTIFY of a subscription; with `state` "terminated;..." its end.
  void notify_settings(const std::string &dialog, const std::string &body, const std::string &state);
  // TS 24.379 clause 7.3.6.2: a NOTIFY to each subscription whose settings changed (clauses 7.3.3 and 7.3.4).
  void settings_changed();
  // RFC 6665 section 4.2.2: the subscriptions to a user's settings end (its service authorisation ended).
  void end_settings_subscriptions(const std::string &user, const char *reason);
  // RFC 6665 section 4.2.2: expired subscriptions end; changes are notified.
  void settings_subscription_tick(std::uint64_t now);
  // TS 24.379 clause 7.3.5: log-off (PUBLISH of poc-settings with Expires 0).
  void service_log_off(const SipMessage &message, SipResponse &response);
  // TS 24.379 clause 7.3.5 steps 3 and 4, clause 7.3.3 step 8: the end of a served user's service settings and the
  // removal of its binding.
  void remove_binding(std::map<std::string, User>::iterator found, const char *reason);
  [[nodiscard]] std::optional<SipResponse> plain_reinvite(const SipMessage &message, const User &user);
  // TS 24.379 clause 7.3.2: service authorisation by third-party REGISTER.
  void third_party_register(const SipMessage &message, SipResponse &response);
  // TS 24.379 clause 7.2.1 with clause 6.6.1.4: open the bodies of a client's REGISTER that uploads no CSK with the
  // CSK held for the public user identity.
  bool open_register_parts(const std::string &identity, std::vector<BodyPart> &parts, SipResponse &response);
  // TS 24.379 clause 6.6.2: accept the uploaded CSK and open the protected parts with it.
  bool open_with_uploaded_csk(const SipMessage &message, SipMessage &opened,
                              std::optional<keying::KeyMessage> &uploaded, std::string &uploader,
                              SipResponse &response);
  // TS 24.379 clause 7.3.3: bind the service authorised user.
  void bind_authorized_user(const Json &claims, const McpttInfo &info, const std::string &asserted,
                            std::map<std::string, User>::iterator old, std::string_view match, bool unknown_etag,
                            const std::optional<keying::KeyMessage> &uploaded, const std::string &uploader,
                            const std::string &profile, SipResponse &response);
  // TS 24.481 clause 6.3.13.2.2: an MCS server of this system subscribes to group documents.
  void server_document_subscribe(const SipMessage &message, const std::string &identity, SipResponse &response);
  // A request from an authenticated served user, dispatched by method and event package.
  void user_request(const SipMessage &message, User &user, const std::string &event_name, SipResponse &response);
  // TS 24.481 and TS 24.484 clauses 6.3.13.3.2.2: a client's group or configuration document subscription.
  bool client_document_subscribe(const SipMessage &message, const User &user, SipResponse &response);

  bool token_config_subscribe(const SipMessage &message, SipResponse &response);
  bool config_subscription_in_dialog(const SipMessage &message, SipResponse &response);

  static bool csk_in_subscribe(const SipMessage &message);

  std::optional<bool> subscription_protection(const std::string &dialog) const;
  // RFC 6665 section 4.2.1.2: a refresh (or end) of a group or configuration document subscription in its dialog;
  // a resource list in it is the modified list of group documents (TS 24.481 clauses 6.3.13.2.1, 6.3.13.2.2).
  bool refresh_document_subscription(const SipMessage &message, SipResponse &response);
  // Local limits of this server on the document and key subscriptions it accepts (TS 24.481 and TS 24.484 give
  // none): at most max_subscription_s per subscription and max_subscriptions of each kind; a refresh without
  // Expires lasts default_subscription_s.
  static constexpr std::uint64_t max_subscription_s = 3600;
  static constexpr std::uint64_t default_subscription_s = 3600;
  static constexpr std::size_t max_subscriptions = 256;
  // The duration a re-SUBSCRIBE asks for (default_subscription_s without Expires), or std::nullopt when its
  // Expires is malformed (RFC 3261 section 20.19).
  static std::optional<std::uint64_t> refreshed_expires(const SipMessage &message);
  // TS 24.481 clause 7.7: a group member's subscription to the group's GKTP document.
  void key_subscribe(const SipMessage &message, const User &user, SipResponse &response);
  // RFC 6665 section 4.2.1.2: a re-SUBSCRIBE in the dialog of a key subscription; false when it is none's.
  bool refresh_key_subscription(const SipMessage &message, const User &user, SipResponse &response);
  // TS 24.379 clause 10.1.3.4.1: subscription to the conference event package of a call.
  void conference_subscribe(const SipMessage &message, const User &user, SipResponse &response);
  // TS 24.379 clause 9A.2.2: functional alias status determination subscription.
  bool alias_status_subscribe(const SipMessage &message, const User &user, SipResponse &response);
  // TS 24.379 clause 9.2.1.3: subscription to the user's affiliation status.
  void affiliation_subscribe(const SipMessage &message, User &user, const std::string &event_name,
                             SipResponse &response);
  // TS 24.379 clause 9.2.2.2.3: affiliation status change (or functional alias activation) from a client.
  void affiliation_publish(const SipMessage &message, User &user, SipResponse &response);
  // TS 24.379 clause 9.2.2.2.3 steps 5 to 19: the served user's affiliations changed by a PUBLISH from `originator`
  // (the user itself, or a user authorised by step 4).
  void change_affiliation(const SipMessage &message, User &user, const std::string &originator, SipResponse &response);
  // SIP MESSAGE from a served user.
  void user_message(const SipMessage &message, User &user, SipResponse &response);
  // A SIP MESSAGE for a group or call controlled elsewhere goes on to the controlling function.
  bool message_to_controller(const SipMessage &message, User &user, const McpttInfo &info, SipResponse &response);
  // TS 24.379 clauses 12.1.3.1 to 12.1.3.3: group emergency alert and emergency state change.
  void group_alert_message(const SipMessage &message, User &user, McpttInfo &info, SipResponse &response);
  // INVITE from a served user or a peer function: call setup and re-INVITE.
  void invite_request(const SipMessage &message, User &user, SipResponse &response);
  // TS 24.379 clause 6.3.2: a call controlled elsewhere is relayed there.
  bool invite_to_controller(const SipMessage &message, User &user, const McpttInfo &info, SipResponse &response);
  // TS 24.379 clauses 10.1.1.4.2 and 10.1.2.4.1: the controlling function receives a group call request.
  void group_invite(const SipMessage &message, User &user, McpttInfo &info, SipResponse &response);
  // The group call a request joins, by session URI or group.
  bool find_group_session(const SipMessage &message, const McpttInfo &info, bool session_addressed,
                          std::shared_ptr<Session> &session, SipResponse &response);
  // TS 24.379 clause 10.1.2.4.1 steps 5, 5a and 6b: the constituent group of a call to a group regroup.
  bool regroup_constituent_allowed(const User &user, const McpttInfo &info, std::string &calling_constituent,
                                   SipResponse &response);
  // TS 24.379 clause 10.1.2.4.1 step 6: affiliation (or implicit affiliation) of the caller.
  bool group_call_affiliated(User &user, const McpttInfo &info, bool chat_request,
                             const std::string &calling_constituent, ImplicitAffiliation &implicit,
                             SipResponse &response);
  // TS 24.379 clauses 4.4.2 and 10.1.2.4.1 steps 4b and 4c: membership, call type and group restrictions.
  bool group_call_type_allowed(const User &user, const McpttInfo &info, const Json &profile, bool chat_request,
                               SipResponse &response);
  // The SDP offer and media protection of a group call request.
  bool group_media_acceptable(const SipMessage &message, const User &user, const Json &profile, SipResponse &response);
  // Media protection, call policy and required affiliated members of a group call request.
  bool group_call_admitted(const SipMessage &message, const User &user, const McpttInfo &info,
                           const std::shared_ptr<Session> &session, const Json &profile, const Json &admission_policy,
                           SipResponse &response);
  // TS 24.379 clause 10.1.1.4.7: a re-INVITE of a joined participant changing the call's priority.
  void priority_reinvite(const SipMessage &message, const User &user, McpttInfo &info,
                         const std::shared_ptr<Session> &session, const Json &profile, std::shared_ptr<Leg> leg,
                         std::optional<McpttInfo> &correction, SipResponse &response);
  // TS 24.379 clause 4.12: broadcast, duplicate and capacity checks of a new participant.
  bool group_join_allowed(const User &user, const McpttInfo &info, const std::shared_ptr<Session> &session,
                          const Json &profile, const Json &admission_policy, bool chat_request, bool broadcast_request,
                          SipResponse &response);
  // A new group call session, not yet published.
  std::shared_ptr<Session> create_group_session(const User &user, const McpttInfo &info, const Json &profile,
                                                const Json &admission_policy, const std::string &group_type,
                                                bool hierarchy, bool broadcast_request, bool chat_request);
  // The caller's leg of a group call from its SDP offer (nullptr when refused).
  std::shared_ptr<Leg> group_call_leg(const SipMessage &message, const User &user, const McpttInfo &info,
                                      const std::shared_ptr<Session> &session, const Json &profile, bool creating,
                                      bool initiates, const std::optional<McpttInfo> &correction,
                                      SipResponse &response);
  // The answer to a group call request; publishes the session and its leg.
  void answer_group_invite(const SipMessage &message, const User &user, McpttInfo &info,
                           const std::shared_ptr<Session> &session, const Json &profile,
                           const std::shared_ptr<Leg> &leg, bool creating, bool session_addressed,
                           SipResponse &response);
  // state() (server.cpp): a confirmed leg becomes active.
  void leg_confirmed(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session);
  // TS 24.380 clause 6.3.4: the floor (or transmission) state told to a newly active leg (a scheduled task).
  void initial_floor_state(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session);
  // TS 24.380 clause 6.3.4.8.4: a temporary group session leaves 'G: Initialising' once all final responses are in.
  void floor_initialising_check(const std::shared_ptr<Session> &session);

  // ---- Temporary group sessions through non-controlling functions (non_controlling.cpp) ----
  // TS 24.379 clause 10.1.1.4.1.2: whether the controlling function of a temporary group session reaches the user
  // through the non-controlling function of a constituent group controlled elsewhere, and the INVITE to that function.
  bool via_non_controlling(const Session &session, const std::string &id);
  void invite_non_controlling(const std::shared_ptr<Session> &session);
  // TS 24.379 clause 10.1.1.4.1.2: a SIP INFO request with a floor request from a non-controlling function.
  SipResponse link_info(const SipMessage &message, const std::shared_ptr<Leg> &leg);
  // TS 24.379 clauses 10.1.1.5.2.2 and 10.1.1.5.2.3: the "SIP INVITE request for non-controlling MCPTT function of an
  // MCPTT group" from the controlling function of a temporary group.
  bool non_controlling_request(const SipMessage &message, const std::string &peer, SipResponse &response);
  SipResponse non_controlling_invite(const SipMessage &message, const std::string &peer, const McpttInfo &info);
  // The leg between the functions confirmed (ACK or 2xx), or gone (TS 24.379 clause 10.1.1.5.2.4).
  void link_progress(const std::shared_ptr<Leg> &leg, const SipResponse &answer);
  // TS 24.379 clause 10.1.1.5.5 and 6.3.4.1.4: a call on a temporary group placed from a constituent group goes
  // through that group's non-controlling function. constituent_function: the server of that function for the call
  // request, when it is not the temporary group's controlling function (empty otherwise); temporary_origin_request:
  // this server is that function; constituent_request, constituent_invite: the controlling function of the
  // temporary group takes the non-controlling function's INVITE (clause 10.1.1.4.2 step 14 f)).
  std::string constituent_function(const McpttInfo &info) const;
  bool temporary_origin_request(const SipMessage &message, User &user, const McpttInfo &info, SipResponse &response);
  void temporary_origin_answered(const std::shared_ptr<Leg> &link, const std::shared_ptr<Session> &session);
  bool constituent_request(const SipMessage &message, const std::string &peer, SipResponse &response);
  SipResponse constituent_invite(const SipMessage &message, const std::string &peer, const McpttInfo &info);
  bool link_offer_refused(const SipMessage &message, SipResponse &response) const;
  void link_confirmed(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session);
  void link_gone(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session);
  // TS 24.380 clause 6.5.5.2.2: a client of the group joins the non-controlling function's floor participant
  // interfaces and is told the last floor state the controlling function gave.
  void non_controlling_joined(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session);
  // TS 24.380 clauses 6.5.4 and 6.5.5: a floor control message at the non-controlling function, from a client
  // (from_client) or from the controlling function; the relayed messages are sent on.
  void non_controlling_floor(Leg &leg, const FloorPacket &packet);
  // TS 24.380 clause 6.5.2.3.3 steps 2 and 3: the active floor request queue of a joined call goes to the controlling
  // function, once it can take it (Session::nc_queue).
  void move_floor_queue(Session &session);
  void non_controlling_output(const Session &session, NonControllingFloor::Output output);
  // TS 24.380 clauses 6.5.4.12 and 6.5.4.13: RTP media at the non-controlling function.
  void non_controlling_audio(Leg &leg, const Datagram &datagram);
  // TS 24.379 annexes F.5 and J.1.2, TS 24.281 annexes F.5 and I.1.2: the service's info package and body of the
  // request a non-controlling function reports its current speaker (or transmitter) with, and the <floor-state> (TS
  // 24.379 clause 6.3.4.2.2.2 step 8) or <transmission-state> (TS 24.281 clause 6.3.4.2.2.2 step 9) of its 200 (OK).
  [[nodiscard]] const char *link_request_package() const;
  [[nodiscard]] const char *link_request_mime() const;
  [[nodiscard]] std::string link_request_xml(const FloorRequestBody &request) const;
  [[nodiscard]] FloorRequestBody parse_link_request(std::string_view xml) const;
  [[nodiscard]] const char *link_state(bool taken) const;
  // A floor control message sent on the leg as it is, with the server's SSRC of the leg (TS 24.380 clause 4.3.3.1).
  void send_floor_packet(Leg &leg, FloorPacket packet);
  // TS 24.380 clause 8.2.3.6: the identity a Floor Taken names for a participant of the arbitration: the user behind
  // a non-controlling function for its leg.
  std::string floor_party(const Session &session, const std::string &participant) const;
  void validate_link_media(const Leg &leg, const MediaDescription &media, bool uncontrolled_allowed) const;
  // TS 24.379 clause 6.3.8.1: a disconnected leg leaves its call.
  void leg_disconnected(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session, int code,
                        bool ended_here);
  // TS 24.379 clause 6.3.8.1: remove the departed leg and release the call if due (a scheduled task).
  void release_departed_leg(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session);
  // tick() (server.cpp): TS 24.379 clause 6.3.3.1.16, expiry of TNG2.
  void expire_emergency_states(std::uint64_t now);
  // TS 24.379 clause 12.1A: ad hoc group emergency alert supervision.
  void supervise_adhoc_alerts(std::uint64_t now);
  // The fan-out of a call waiting for preempted members.
  void resume_preempted_fanouts(std::uint64_t now);
  // The supervision of one call in the tick.
  void supervise_session(const std::string &group, const std::shared_ptr<Session> &session, std::uint64_t now);
  // TS 24.379 clauses 6.3.8.1 and 6.3.8.2: late entry and the release timers of an established call.
  void supervise_call_timers(const std::string &group, const std::shared_ptr<Session> &session, std::uint64_t now);
  // Late entry: invite the members pending it.
  void invite_late_entries(const std::shared_ptr<Session> &session);
  // The policy revalidation of a group call.
  void revalidate_group_call(const std::string &group, const std::shared_ptr<Session> &session, std::uint64_t now);
  // TS 24.380 clause 8.2.13: retransmission of floor messages awaiting a Floor Ack.
  void retry_floor_messages(std::uint64_t now);
  // Expiry of affiliation subscriptions and service authorisations; registration refresh.
  void expire_users(std::uint64_t now);
  // The status file.
  void save_status(std::uint64_t now);
  // The calls in the status file.
  void save_sessions_status();
  // One call in the status file.
  Json session_status(const std::string &group, const std::shared_ptr<Session> &session);
  // McServer() (server.cpp): the SDP answer of a leg this server offered.
  void media_answered(std::string_view dialog, const MediaDescription &media);
  // ---- end of split ----

  // ---- Service hooks: where the MCPTT server (src/mcptt) and the MCVideo server (src/mcvideo) differ ----
  // Each is called per request, per call or leg event, or per media plane control packet; never per media packet.
  //------------------------------------------------------------------------------
  // TS 24.380 clause 6.3.5, TS 24.581 clauses 6.3.4 and 6.3.5: a media plane control packet from a client on a
  // leg's floor port: a floor control message (MCPTT) or a transmission control message (MCVideo).
  virtual void media_control_packet(Leg &leg, const Datagram &datagram) = 0;

  //------------------------------------------------------------------------------
  // TS 24.380 clause 6.3.5, TS 24.581 clauses 9.2.5 to 9.2.10: a floor arbitration outcome sent to a participant
  // as the service's media plane control message (send_notice has checked that the leg has the channel).
  virtual void media_control_notice(Leg &leg, const FloorNotice &notice) = 0;

  //------------------------------------------------------------------------------
  // TS 24.380 clause 6.4.2, TS 24.581 clause 6.4.2: the participating function's check of a media plane control
  // packet its client sends through a relay; true when it was answered here and is not passed on.
  virtual bool refuse_remote_request(Relay &relay, UdpSocket &socket, std::span<const std::uint8_t> plain,
                                     ProtectedCall *csk) = 0;

  //------------------------------------------------------------------------------
  // TS 24.379 clauses 6.2.1 and 11.1.2, TS 24.281 clauses 6.2.1 and 10.2.3: the service's rules for a client's
  // SDP: its media plane control and video; throws when the SDP breaks them.
  virtual void check_service_media(const MediaDescription &media, bool uncontrolled_allowed) const = 0;

  //------------------------------------------------------------------------------
  // TS 24.379 clause 6.4 with TS 24.380 clauses 14.3.5 and 14.3.6 (MCPTT): whether the answer to an initial INVITE
  // accepts the client's implicit floor request (Leg::implicit_floor); initiates: the INVITE initiates the call
  // (not a join of a chat group call that exists nor a rejoin by session identity).
  virtual void accept_implicit_floor_request(Leg &leg, const MediaDescription &remote, bool initiates) = 0;

  //------------------------------------------------------------------------------
  // TS 24.380 clauses 14.3.4 and 6.3.4.2.2 step 3b (MCPTT): when configured, the 200 (OK) `response` to the leg's
  // initial INVITE, about to be sent, grants its accepted implicit floor request with "mc_granted" if the floor can be
  // granted at once (Leg::granted_by_answer); otherwise nothing changes. None for MCVideo.
  virtual void grant_implicit_in_answer(const std::shared_ptr<Leg> & /*leg*/,
                                        const std::shared_ptr<Session> & /*session*/, SipResponse & /*response*/) {}

  //------------------------------------------------------------------------------
  // TS 24.380 clauses 6.3.4.3.6 and 6.3.4.4.12 (MCPTT): the floor control server's processing of the implicit floor
  // request of a re-INVITE upgrading the call to an emergency or imminent peril call, accepted in its answer
  // (priority_answer_media, Leg::implicit_floor); run once the answer is sent.
  virtual void upgrade_floor_request(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session) = 0;

  //------------------------------------------------------------------------------
  // TS 24.281 clause 6.2.1: the service's media of a new leg or relay besides speech and floor control (MCVideo:
  // transmission control and H.264 video at media.video_port with the leg's port offset); its video socket.
  virtual std::unique_ptr<UdpSocket> service_media(MediaDescription &local, unsigned offset,
                                                   const std::string &address) = 0;

  //------------------------------------------------------------------------------
  // TS 24.581 clause 14.3.5, TS 24.281 clause 6.2.1: the service's part of the answer to a group call's SDP offer.
  virtual void answer_service_media(Leg &leg, const MediaDescription &remote, bool creating) = 0;

  //------------------------------------------------------------------------------
  // TS 24.581 clause 6.3.4.4.5: the media of a leg besides speech (MCVideo video), read in the run loop once per
  // loop and leg that has a video socket; the packets are handled without further virtual calls.
  virtual void service_media_packets(Leg &leg) = 0;

  //------------------------------------------------------------------------------
  // A control command (the run loop's control FIFO) that is the service's own; true when it was one. The MCVideo
  // server's lab-only transmission control commands ("tc-..."), for instance; none by default.
  virtual bool service_command(const std::string & /*command*/) { return false; }

  //------------------------------------------------------------------------------
  // TS 24.281 clauses 6.4 and 13.2.3.2.3: the service's start of a newly active leg (MCVideo: the URL of a pushed
  // recording and the originator's implicit Transmission Request); true when the leg has been told its state.
  virtual bool initial_service_state(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session) = 0;

  //------------------------------------------------------------------------------
  // TS 24.380 clause 6.3.4.8.4 step 1a ii: the implicit floor request of the initiator of a temporary group session
  // still to be processed when 'G: Initialising' is left, with its floor priority and pre-emption level; none for a
  // service without that state.
  virtual std::optional<InitiatorFloorRequest> initiator_floor_request(Leg & /*leg*/,
                                                                       const std::shared_ptr<Session> & /*session*/) {
    return std::nullopt;
  }

  //------------------------------------------------------------------------------
  // TS 24.380 clause 6.5.2.2 (TS 24.581 clause 6.5.2.2): the media plane control server interface of this function
  // as the non-controlling function of a group in a temporary group session: MCPTT's floor control server interface
  // here, MCVideo's transmission control server interface in its server.
  virtual std::unique_ptr<NonControllingRelay> make_non_controlling();

  //------------------------------------------------------------------------------
  // TS 24.380 clause 6.5.5.2.2 (TS 24.581 clause 6.5.5.2.2): a client that joined the non-controlling function's
  // participant interfaces is told the last floor (or transmission) state the controlling function gave.
  virtual void non_controlling_state(Leg &leg, const Session &session);

  //------------------------------------------------------------------------------
  // TS 24.380 clause 6.5.5.3.9 (TS 24.581 clause 6.5.5.3.9): RTP media of a client without the permission at the
  // non-controlling function: a Floor Revoke (Transmission Revoked) with cause #3, once until its release.
  virtual void non_controlling_unpermitted(Leg &leg);

  //------------------------------------------------------------------------------
  // TS 24.281 clause 12.2.3.2.5 step 2: the service's supervision of one call in the tick (MCVideo: the stream of
  // a recording).
  virtual void service_session_tick(const std::shared_ptr<Session> &session, std::uint64_t now) = 0;

  //------------------------------------------------------------------------------
  // TS 24.281 clauses 12.2.3 and 13.2.3: whether a <session-type> is a one-to-one video pull or push, a private
  // call of the MCVideo service.
  [[nodiscard]] virtual bool video_one_to_one(const std::string &session_type) const = 0;

  //------------------------------------------------------------------------------
  // TS 24.281 clauses 12.2.3.2.5 and 13.2.3.2.3: an INVITE of a call type only the service has (MCVideo: video
  // pull from and push to this server); nothing when the INVITE is a group call request.
  virtual std::optional<SipResponse> service_invite(const SipMessage &message, const User &user,
                                                    const McpttInfo &info) = 0;

  //------------------------------------------------------------------------------
  // TS 24.484: the service's part of a user profile from the configuration management server.
  [[nodiscard]] virtual Json service_user_profile(Json profile, const std::string &id) const = 0;

  //------------------------------------------------------------------------------
  // TS 24.481 with TS 24.281 clause 8.2.2: the service's settings of a group document from the GMS.
  [[nodiscard]] virtual Json service_members(Json group) const = 0;

  //------------------------------------------------------------------------------
  // TS 24.379 clause 11.1.6.3.1.1 step 9: the service's rule for the SDP direction of an ambient call; the
  // Warning text of a refusal, or nothing.
  [[nodiscard]] virtual std::optional<std::string> ambient_direction_refusal(const MediaDescription &media,
                                                                             const std::string &type) const = 0;

  //------------------------------------------------------------------------------
  // TS 33.180 clause 5.1.2: whether an access token's subject fits the service's user ID claim.
  [[nodiscard]] virtual bool token_subject_valid(const Json &claims) const = 0;

  McServer(const ServiceProfile &service, Json cfg, bool disable_tls);

public:
  McServer(const McServer &) = delete;
  McServer &operator=(const McServer &) = delete;

  // The SEAL polling thread is detached; it ends after its current long poll.
  virtual ~McServer() {
    if (seal_channel_) seal_channel_->running = false;
    for (auto &[server, front] : seal_front_)
      if (front.channel) front.channel->running = false;
  }

  void run();
};
} // namespace mcx
