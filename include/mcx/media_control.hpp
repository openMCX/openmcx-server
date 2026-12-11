//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The media plane control server interface of a call: MCPTT floor control or MCVideo transmission control, with the
// notices it returns.
//
// Specifications: TS 24.380 V19.2.0 (Rel-19), TS 24.581 V19.2.0 (Rel-19).
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace mcx {
//------------------------------------------------------------------------------
// TS 24.380 clause 6.3 and TS 24.581 clause 6.3: the kind of a notice of the media plane control server of a call:
// MCPTT floor control or MCVideo transmission control. The call-handling core drives it through MediaPlaneController
// and turns the notices it returns into the protocol's messages (Floor Granted or Transmission Granted, and so on).
// The notice kinds are those of floor control; transmission control maps its messages onto them.
enum class FloorNoticeKind {
  Granted,
  Taken,
  Denied,
  Idle,
  Revoke,
  QueuePosition,
};

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4: a floor control message the server sends to one recipient, about one participant.
struct FloorNotice {
  FloorNoticeKind kind{FloorNoticeKind::Idle};
  std::string recipient;
  std::string participant;
  std::uint16_t reject_cause{};     // TS 24.380 clause 8.2.3.4: the Reject Cause field
  std::uint8_t priority{};          // TS 24.380 clause 8.2.3.2: the Floor Priority field
  std::uint8_t queue_position{254}; // TS 24.380 clause 8.2.3.5: the Queue Position Info, 254 when not queued
  // TS 24.380 clauses 6.3.4.4.2 and 6.3.4.4.8: in a Floor Granted, the value of T2 (Stop talking) for the Duration
  // field (clause 8.2.3.3), in milliseconds.
  std::uint64_t duration_ms{};

  bool operator==(const FloorNotice &) const = default;
};

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.3.4.3, 6.3.4.4, 6.3.4.5 and 6.3.4.8: the general states 'G: Floor Idle', 'G: Floor Taken',
// 'G: pending Floor Revoke' and 'G: Initialising' of the floor control server.
enum class FloorState { Idle, Taken, PendingRevoke, Initialising };

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.8.3: a floor request of an invited constituent MCPTT group of a temporary group session, the
// application/vnd.3gpp.mcptt-floor-request+xml body (TS 24.379 annex F.5) of the SIP INFO request its
// non-controlling MCPTT function sent (TS 24.379 clause 6.3.4.1.3): one current speaker of the constituent group.
struct ConstituentFloorRequest {
  std::string participant;   // <user-id>: the MCPTT ID of the user with the permission to send media
  bool dual{false};          // <floor-type> "dual" (TS 24.380 clause 6.3.6), else "general"
  std::uint8_t priority{};   // <floor-priority>
  std::uint8_t preemptive{}; // the pre-emption level clause 4.1.1.4 gives it (from its <floor-indicator>, local policy)

  bool operator==(const ConstituentFloorRequest &) const = default;
};

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.8.4 step 1a ii: the implicit floor request (clause 14) of the floor participant initialising
// the temporary group session, with its floor priority and pre-emption level (clause 4.1.1.4).
struct InitiatorFloorRequest {
  std::string participant;
  std::uint8_t priority{};
  std::uint8_t preemptive{};

  bool operator==(const InitiatorFloorRequest &) const = default;
};

//------------------------------------------------------------------------------
// TS 24.380 clause 6.5.2.3.3 step 2: a floor request in the active floor request queue (clause 6.3.4.4.4), with the
// floor priority and pre-emption level it was queued with.
struct QueuedFloorRequest {
  std::string participant;
  std::uint8_t priority{};
  std::uint8_t preemptive{};

  bool operator==(const QueuedFloorRequest &) const = default;
};

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.13: the outcome of a Queued Floor Requests Cancel Request at the floor control server
// arbitration logic: the Queued Floor Requests Result value (clause 8.2.3.25), the participants whose queued floor
// requests were removed (each gets a Cancel Notification, step 2b), the listed participants whose requests could not
// be removed and remain queued (step 2c iv), and a Floor Queue Position Info for each remaining queued participant
// whose position changed (step 2d).
struct QueuedRequestsCancellation {
  std::uint16_t result{255};
  std::vector<std::string> removed;
  std::vector<std::string> remaining;
  std::vector<FloorNotice> positions;

  bool operator==(const QueuedRequestsCancellation &) const = default;
};

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4 and TS 24.581 clause 6.3.4: the floor (or transmission) control server arbitration of a call,
// as the call-handling core drives it.
class MediaPlaneController {
public:
  virtual ~MediaPlaneController() = default;
  // TS 24.380 clauses 6.3.4.3.3 and 6.3.4.4.7: a Floor Request from a participant.
  virtual std::vector<FloorNotice> request(std::string_view participant, std::uint64_t now_ms,
                                           std::uint8_t priority = 0, bool queue_capable = false,
                                           std::uint8_t preemptive = 0) = 0;
  // TS 24.380 clause 6.3.4.4.5: RTP media received from a participant.
  virtual void media_received(std::string_view participant, std::uint64_t now_ms) = 0;
  virtual void set_priority_class(std::string_view participant, std::uint8_t priority_class) = 0;
  [[nodiscard]] virtual std::optional<std::uint8_t> admitted_priority(std::string_view participant) const = 0;
  // TS 24.380 clause 6.3.4.3.2: the floor becomes idle (T7 started).
  virtual void start_idle(std::uint64_t now_ms) = 0;
  // TS 24.380 clause 8.2.3.5: the Queue Info of a participant.
  [[nodiscard]] virtual FloorNotice queue_position(std::string_view participant) const = 0;
  [[nodiscard]] virtual FloorState state() const = 0;
  [[nodiscard]] virtual std::uint16_t revoke_cause() const = 0;
  [[nodiscard]] virtual bool awaiting_grant_media() const = 0;
  // TS 24.380 clause 6.3.4.4.8: the value of T2 (Stop talking) running for the participant granted the floor, in
  // milliseconds: all of it before its first RTP packet starts T2 (clause 6.3.4.4.5).
  [[nodiscard]] virtual std::uint64_t talk_time_remaining(std::uint64_t now_ms) const = 0;
  // TS 24.380 clauses 6.3.4.4.6 and 6.3.4.5.4: a Floor Release from a participant.
  virtual std::vector<FloorNotice> release(std::string_view participant, std::uint64_t now_ms) = 0;

  // TS 24.380 clause 6.3.4.4.13: a Queued Floor Requests Cancel Request forwarded by the interface towards an
  // authorised participant: removes the queued floor requests of the users listed, or of all users without a list.
  // An arbitration without a queue has none to remove ('2', The floor request queue is already empty).
  virtual QueuedRequestsCancellation cancel_queued(const std::optional<std::vector<std::string>> &users) {
    (void)users;
    return {2, {}, {}, {}};
  }

  // TS 24.380 clause 6.5.2.3.3 step 2: the active floor request queue, first to be granted first, for the switch to
  // the non-controlling mode. An arbitration without a queue has none.
  [[nodiscard]] virtual std::vector<QueuedFloorRequest> queued_requests() const { return {}; }

  // TS 24.380 clause 6.3.4.4.16: a Floor Revoke Request forwarded by the interface towards an authorised participant
  // revokes the floor of the permitted participant named, with the Floor Revoke <Reject Cause> given; nothing when
  // that participant does not hold the floor or a revoke is already pending.
  virtual std::vector<FloorNotice> revoke(std::string_view participant, std::uint64_t now_ms, std::uint16_t cause) {
    (void)participant, (void)now_ms, (void)cause;
    return {};
  }

  // TS 24.380 clause 6.3.4.8.2: a temporary group session enters 'G: Initialising' (clause 6.3.4.2.2 step 4). An
  // arbitration without that state (MCVideo transmission control) is never put in it.
  virtual void initialise() {}

  // TS 24.380 clause 6.3.4.8.3: in 'G: Initialising', the floor request of a constituent MCPTT group is cached.
  virtual void cache_constituent_request(const ConstituentFloorRequest &request) { (void)request; }

  // TS 24.380 clause 6.3.4.8.4: every invited constituent MCPTT group has sent a final SIP response: leaves
  // 'G: Initialising' for 'G: Floor Taken' or 'G: Floor Idle' with the notices that brings. initiator: the implicit
  // floor request of the participant initialising the session, when it negotiated one.
  virtual std::vector<FloorNotice> initialised(const std::optional<InitiatorFloorRequest> &initiator,
                                               std::uint64_t now_ms) {
    (void)initiator, (void)now_ms;
    return {};
  }

  virtual std::vector<FloorNotice> add(std::string_view participant) = 0;
  virtual std::vector<FloorNotice> remove(std::string_view participant, std::uint64_t now_ms) = 0;
  // TS 24.380 clause 6.3.4: runs the server timers.
  virtual std::vector<FloorNotice> tick(std::uint64_t now_ms) = 0;
  [[nodiscard]] virtual std::optional<std::string> owner() const = 0;
  [[nodiscard]] virtual bool is_authorized(std::string_view participant) const = 0;
};
} // namespace mcx
