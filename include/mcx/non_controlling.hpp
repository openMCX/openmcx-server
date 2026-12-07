//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The non-controlling MCPTT function of an MCPTT group in a temporary group session: the Track Info field of the floor
// control messages it relays (TS 24.380 clause 8.2.3.13), the floor request it sends the controlling MCPTT function in
// a SIP INFO request (application/vnd.3gpp.mcptt-floor-request+xml, TS 24.379 annex F.5, clause 6.3.4.1.3), and its
// floor control server interface with one floor participant interface per MCPTT client (TS 24.380 clause 6.5).
//
// Specifications: TS 24.380 V19.2.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19).
#pragma once

#include "mcx/floor.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.379 annex F.5.4 and annex J.1.2: the MIME type of the floor request and the info package that carries it.
inline constexpr const char *floor_request_mime = "application/vnd.3gpp.mcptt-floor-request+xml";
inline constexpr const char *floor_request_package = "g.3gpp.mcptt-floor-request";

//------------------------------------------------------------------------------
// TS 24.380 clause 8.2.3.13: the Track Info field: the queueing capability and participant type of the MCPTT client
// and the path of floor participant references the message was routed along (the last one added by the function
// nearest to the floor control server).
struct TrackInfo {
  std::uint8_t queueing{};
  std::string participant_type{"unknown"};
  std::vector<std::uint32_t> references;

  bool operator==(const TrackInfo &) const = default;
};

//------------------------------------------------------------------------------
// TS 24.380 clause 8.2.3.13: builds the Track Info field (the participant type padded to four octets).
FloorField track_info_field(const TrackInfo &track);

//------------------------------------------------------------------------------
// TS 24.380 clause 8.2.3.13: reads the Track Info field.
TrackInfo read_track_info(const FloorField &field);

//------------------------------------------------------------------------------
// TS 24.379 annex F.5.2 and F.5.3: one <mcptt-floor-request>: the current speaker of a constituent group, as the
// non-controlling MCPTT function reports it (clause 6.3.4.1.3 step 3).
struct FloorRequestBody {
  std::string floor_type{"general"}; // "general" or "dual" (TS 24.380 clauses 6.3.4 and 6.3.6)
  std::uint32_t ssrc{};              // the SSRC of the MCPTT client with the permission to send media
  std::uint8_t priority{};           // the actual floor priority
  std::string user_id;               // the MCPTT ID of the user with the permission to send media
  TrackInfo track;                   // <queueing-capability>, <participant-type>, <floor-participant-reference>s
  std::uint16_t floor_indicator{};   // <floor-indicator> (TS 24.380 clause 8.2.3.15)

  bool operator==(const FloorRequestBody &) const = default;
};

//------------------------------------------------------------------------------
// TS 24.379 annex F.5.2: writes the application/vnd.3gpp.mcptt-floor-request+xml body.
std::string floor_request_xml(const FloorRequestBody &request);

//------------------------------------------------------------------------------
// TS 24.379 annex F.5.2 and F.5.3: reads the application/vnd.3gpp.mcptt-floor-request+xml body; unknown elements and
// attributes are ignored.
FloorRequestBody parse_floor_request(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.380 clause 6.5: the floor control server interface of the non-controlling MCPTT function of an MCPTT group,
// with a 'floor participant interface state transition' state machine for each MCPTT client of the group in the
// session (clause 6.5.5). It relays floor control messages between the clients and the controlling MCPTT function of
// the temporary group: towards the controlling function each message carries a Track Info field ending with the
// client's temporary identifier (clauses 6.5.4.2 to 6.5.4.5); from it a message with a Track Info field goes to the
// client the last reference names, without that reference (clauses 6.5.4.6, 6.5.4.7, 6.5.4.9 1., 6.5.4.10 and
// 6.5.4.11), and a Floor Idle or Floor Taken without one to every client (clauses 6.5.4.8 2. and 6.5.4.9 2.), with a
// local Message Sequence Number. Floor Granted brings Floor Taken to the other clients (clause 6.5.4.6 step 2). Dual
// floor control is not supported (no dual floor state is stored). The caller sets the SSRC of the packets it sends.
class NonControllingFloor {
public:
  // TS 24.380 clause 6.5.5: the states of a floor participant interface (other than 'Start-stop').
  enum class State { NoPermission, HasPermission, Releasing };

  struct Output {
    std::vector<FloorPacket> upstream;                             // to the controlling MCPTT function
    std::vector<std::pair<std::string, FloorPacket>> downstream;   // to the MCPTT client named
  };

  // reference_source: the generator of the temporary identifiers (TS 24.380 clauses 6.5.2.2 step 2a and 6.5.2.3.2
  // step 3a, "a random temporary identifier between '0' and '4294967295'"); a used one is drawn again.
  explicit NonControllingFloor(std::uint32_t (*reference_source)());

  // TS 24.380 clauses 6.5.2.2 step 2 and 6.5.5.2.2: an MCPTT client of the group accepted the invitation: a temporary
  // identifier, its negotiated "mc_queueing", its participant type and privacy, and 'P: has no permission' (or 'P:
  // has permission' for the client holding the floor when the function switches from the controlling mode, clause
  // 6.5.2.3.2). sequence: the last Message Sequence Number the client was sent (clause 8.2.3.10), continued here.
  void add(const std::string &client, bool queueing, std::string participant_type = "unknown", bool privacy = false,
           bool permitted = false, std::uint16_t sequence = 0);

  // TS 24.380 clause 6.5.3 steps 1 and 2 (clauses 6.5.5.5.3 and 6.5.5.6.2): the client leaves the session.
  void remove(const std::string &client);

  // TS 24.380 clauses 6.5.5.3 and 6.5.5.4 with 6.5.4.2 to 6.5.4.5: a floor control message from a client.
  Output from_client(const std::string &client, const FloorPacket &packet);

  // TS 24.380 clauses 6.5.4.6 to 6.5.4.11 and 6.5.4.17 with 6.5.5.3, 6.5.5.4 and 6.5.5.5.2: a floor control message
  // from the controlling MCPTT function.
  Output from_controlling(const FloorPacket &packet);

  // TS 24.380 clause 6.5.5.2.2: a client that joined after the controlling function last told every client the floor
  // state (Floor Idle or Floor Taken without a Track Info field, or the Floor Taken a Floor Granted brought) is told
  // it too; nothing before any was given, or for the client holding the floor.
  Output state_to(const std::string &client);

  // TS 24.380 clause 6.5.4.13: whether RTP media of the client goes on to the controlling MCPTT function: only in
  // 'P: has permission' (clause 6.5.5.4.2); otherwise the client gets a Floor Revoke with cause #3 (clause
  // 6.5.5.3.9), once until its Floor Release (unpermitted_media).
  [[nodiscard]] bool permitted(const std::string &client) const;
  std::optional<FloorPacket> unpermitted_media(const std::string &client);

  // TS 24.379 clause 6.3.4.1.3 step 3: the client with the permission to send media and its temporary identifier,
  // for the floor request of a SIP INFO request.
  [[nodiscard]] std::optional<std::string> talker() const;
  [[nodiscard]] std::optional<std::uint32_t> reference(const std::string &client) const;
  [[nodiscard]] std::optional<State> state(const std::string &client) const;
  [[nodiscard]] TrackInfo track(const std::string &client) const;
  // TS 24.380 clause 6.5.4.2 step 2: the clients whose Floor Request waits in the passive floor request queue.
  [[nodiscard]] std::vector<std::string> passive_queue() const;

private:
  struct Participant {
    std::uint32_t reference{};
    bool queueing{false}, privacy{false};
    std::string participant_type;
    State state{State::NoPermission};
    std::uint16_t sequence{};
    std::set<FloorType> expected_acks; // clauses 6.5.5.3.2 step 2 and the like
    bool release_expected{false};      // clause 6.5.5.3.9 step 2
  };

  Participant *by_reference(std::uint32_t reference, std::string &client);
  FloorPacket upstream_copy(const std::string &client, const Participant &participant, FloorPacket packet) const;
  void deliver(Output &out, const std::string &client, Participant &participant, FloorPacket packet);
  void sequence(Participant &participant, FloorPacket &packet);
  void floor_ack(Output &out, const FloorPacket &received);

  std::uint32_t (*reference_source_)();
  std::map<std::string, Participant> participants_;
  std::vector<std::string> passive_queue_;
  std::optional<FloorPacket> last_state_;
};

} // namespace mcx
