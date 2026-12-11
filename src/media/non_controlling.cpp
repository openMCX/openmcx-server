//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The non-controlling MCPTT function of an MCPTT group: the Track Info field, the floor request body of its SIP INFO
// request and its floor control server interface; the transmission request body of the non-controlling MCVideo
// function and the participant records both services keep (include/mcx/non_controlling.hpp).
//
// Specifications: TS 24.380 V19.2.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19).

#include "mcx/non_controlling.hpp"

#include "../protocol/protocol_internal.hpp"

#include <algorithm>
#include <charconv>
#include <stdexcept>

namespace mcx {
namespace {

constexpr const char *floor_request_ns = "urn:3gpp:ns:mcpttFloorRequest:1.0";
constexpr const char *transmission_request_ns = "urn:3gpp:ns:transmissionRequest:1.0"; // TS 24.281 annex F.5.2

//------------------------------------------------------------------------------
// Helper: the field of the given ID in the packet, or nullptr.
FloorField *field_of(FloorPacket &packet, FloorFieldId id) {
  for (auto &field : packet.fields)
    if (field.id == static_cast<std::uint8_t>(id)) return &field;
  return nullptr;
}

//------------------------------------------------------------------------------
// Helper: removes the fields of the given ID from the packet.
void drop_field(FloorPacket &packet, FloorFieldId id) {
  std::erase_if(packet.fields, [id](const FloorField &field) { return field.id == static_cast<std::uint8_t>(id); });
}

//------------------------------------------------------------------------------
// Helper: sets (replacing any) the field of its ID in the packet.
void put_field(FloorPacket &packet, FloorField field) {
  for (auto &existing : packet.fields)
    if (existing.id == field.id) {
      existing = std::move(field);
      return;
    }
  packet.fields.push_back(std::move(field));
}

//------------------------------------------------------------------------------
// TS 24.380 clause 8.2.2.1: the messages a Floor Ack can acknowledge that the floor participant interface records
// as expecting one (clauses 6.5.5.3.2 to 6.5.5.3.7, 6.5.5.4.5 to 6.5.5.4.7).
bool acknowledgeable(FloorType type) {
  switch (type) {
  case FloorType::Granted:
  case FloorType::Taken:
  case FloorType::Deny:
  case FloorType::Idle:
  case FloorType::Revoke:
  case FloorType::QueuePositionInfo: return true;
  default: return false;
  }
}

//------------------------------------------------------------------------------
// Helper: the unsigned decimal value of an element; refused when not one.
template <typename Number> Number decimal(const std::string &value, const char *name) {
  Number out{};
  const auto trimmed = protocol_detail::trim(value);
  const auto [end, error] = std::from_chars(trimmed.data(), trimmed.data() + trimmed.size(), out);
  if (error != std::errc{} || end != trimmed.data() + trimmed.size() || trimmed.empty())
    throw std::runtime_error(std::string("invalid request ") + name);
  return out;
}

} // namespace

//------------------------------------------------------------------------------
// TS 24.380 clause 8.2.3.13: the Queueing Capability, the Participant Type Length and Participant Type (padded to a
// multiple of four octets) and each Floor Participant Reference (32 bits).
FloorField track_info_field(const TrackInfo &track) {
  if (track.references.empty()) throw std::runtime_error("Track Info without a floor participant reference");
  if (track.participant_type.empty() || track.participant_type.size() > 64)
    throw std::runtime_error("invalid Track Info participant type");
  FloorField field{static_cast<std::uint8_t>(FloorFieldId::TrackInfo), {}};
  field.value.push_back(track.queueing);
  field.value.push_back(static_cast<std::uint8_t>(track.participant_type.size()));
  field.value.insert(field.value.end(), track.participant_type.begin(), track.participant_type.end());
  while ((field.value.size() - 2) % 4) field.value.push_back(0);
  for (const auto reference : track.references)
    for (int shift = 24; shift >= 0; shift -= 8) field.value.push_back(static_cast<std::uint8_t>(reference >> shift));
  if (field.value.size() > 255) throw std::runtime_error("Track Info field is too large");
  return field;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 8.2.3.13: reads the Track Info field.
TrackInfo read_track_info(const FloorField &field) {
  if (field.id != static_cast<std::uint8_t>(FloorFieldId::TrackInfo) || field.value.size() < 2)
    throw std::runtime_error("invalid Track Info field");
  TrackInfo track;
  track.queueing = field.value[0];
  const std::size_t type_length = field.value[1];
  const std::size_t padded = (type_length + 3) & ~std::size_t{3};
  if (2 + padded > field.value.size()) throw std::runtime_error("truncated Track Info participant type");
  track.participant_type.assign(field.value.begin() + 2, field.value.begin() + 2 + static_cast<long>(type_length));
  const auto rest = field.value.size() - 2 - padded;
  if (!rest || rest % 4) throw std::runtime_error("invalid Track Info floor participant references");
  for (std::size_t offset = 2 + padded; offset < field.value.size(); offset += 4)
    track.references.push_back(static_cast<std::uint32_t>(field.value[offset]) << 24 |
                               static_cast<std::uint32_t>(field.value[offset + 1]) << 16 |
                               static_cast<std::uint32_t>(field.value[offset + 2]) << 8 | field.value[offset + 3]);
  return track;
}

//------------------------------------------------------------------------------
// TS 24.379 annex F.5.2: the <mcptt-floor-request> document, its elements in schema order.
std::string floor_request_xml(const FloorRequestBody &request) {
  if (request.floor_type != "general" && request.floor_type != "dual")
    throw std::runtime_error("invalid floor request floor-type");
  if (request.user_id.empty() || request.track.references.empty())
    throw std::runtime_error("incomplete floor request");
  std::string out = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><mcptt-floor-request xmlns=\"";
  out += floor_request_ns;
  out += "\"><floor-type>" + request.floor_type + "</floor-type><ssrc>" + std::to_string(request.ssrc) +
         "</ssrc><floor-priority>" + std::to_string(request.priority) + "</floor-priority><user-id>" +
         xml_escape(request.user_id) + "</user-id><track-info><queueing-capability>" +
         std::to_string(request.track.queueing) + "</queueing-capability><participant-type>" +
         xml_escape(request.track.participant_type) + "</participant-type>";
  for (const auto reference : request.track.references)
    out += "<floor-participant-reference>" + std::to_string(reference) + "</floor-participant-reference>";
  out += "</track-info><floor-indicator>" + std::to_string(request.floor_indicator) +
         "</floor-indicator></mcptt-floor-request>";
  return out;
}

//------------------------------------------------------------------------------
// TS 24.379 annex F.5.2 and F.5.3: reads one <mcptt-floor-request>.
FloorRequestBody parse_floor_request(std::string_view xml) {
  using namespace protocol_detail;
  auto doc = document(xml);
  auto *root = xmlDocGetRootElement(doc.get());
  if (!is(root, "mcptt-floor-request", floor_request_ns)) invalid("wrong floor request root element");
  const auto value = [&](xmlNode *parent, const char *name) {
    return trim(text(unique_child(parent, name, floor_request_ns)));
  };
  FloorRequestBody out;
  out.floor_type = value(root, "floor-type");
  if (out.floor_type != "general" && out.floor_type != "dual") invalid("invalid floor request floor-type");
  out.ssrc = decimal<std::uint32_t>(value(root, "ssrc"), "ssrc");
  out.priority = decimal<std::uint8_t>(value(root, "floor-priority"), "floor-priority");
  out.user_id = value(root, "user-id");
  if (out.user_id.empty()) invalid("empty floor request user-id");
  auto *track = unique_child(root, "track-info", floor_request_ns);
  out.track.queueing = decimal<std::uint8_t>(value(track, "queueing-capability"), "queueing-capability");
  out.track.participant_type = value(track, "participant-type");
  for (auto *child = track->children; child; child = child->next)
    if (is(child, "floor-participant-reference", floor_request_ns))
      out.track.references.push_back(
          decimal<std::uint32_t>(trim(text(child)), "floor-participant-reference"));
  if (out.track.references.empty()) invalid("floor request without a floor-participant-reference");
  out.floor_indicator = decimal<std::uint16_t>(value(root, "floor-indicator"), "floor-indicator");
  return out;
}

//------------------------------------------------------------------------------
// TS 24.281 annex F.5.2: the <transmission-request> document, its elements in schema order.
std::string transmission_request_xml(const FloorRequestBody &request) {
  if (request.user_id.empty() || request.track.references.empty())
    throw std::runtime_error("incomplete transmission request");
  std::string out = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><transmission-request xmlns=\"";
  out += transmission_request_ns;
  out += "\"><ssrc>" + std::to_string(request.ssrc) + "</ssrc><transmission-priority>" +
         std::to_string(request.priority) + "</transmission-priority><user-id>" + xml_escape(request.user_id) +
         "</user-id><track-info><queueing-capability>" + std::to_string(request.track.queueing) +
         "</queueing-capability><participant-type>" + xml_escape(request.track.participant_type) +
         "</participant-type>";
  for (const auto reference : request.track.references)
    out += "<transmission-participant-reference>" + std::to_string(reference) + "</transmission-participant-reference>";
  out += "</track-info><transmission-indicator>" + std::to_string(request.floor_indicator) +
         "</transmission-indicator></transmission-request>";
  return out;
}

//------------------------------------------------------------------------------
// TS 24.281 annex F.5.2 and F.5.3: reads one <transmission-request>: the root element, or the first one under a
// root of another name (the schema lets the element occur twice, which needs a wrapper the annex does not name).
FloorRequestBody parse_transmission_request(std::string_view xml) {
  using namespace protocol_detail;
  auto doc = document(xml);
  auto *root = xmlDocGetRootElement(doc.get());
  if (root && !is(root, "transmission-request", transmission_request_ns)) {
    xmlNode *inner = nullptr;
    for (auto *child = root->children; child && !inner; child = child->next)
      if (is(child, "transmission-request", transmission_request_ns)) inner = child;
    root = inner;
  }
  if (!root) invalid("wrong transmission request root element");
  const auto value = [&](xmlNode *parent, const char *name) {
    return trim(text(unique_child(parent, name, transmission_request_ns)));
  };
  FloorRequestBody out;
  out.ssrc = decimal<std::uint32_t>(value(root, "ssrc"), "ssrc");
  out.priority = decimal<std::uint8_t>(value(root, "transmission-priority"), "transmission-priority");
  out.user_id = value(root, "user-id");
  if (out.user_id.empty()) invalid("empty transmission request user-id");
  auto *track = unique_child(root, "track-info", transmission_request_ns);
  out.track.queueing = decimal<std::uint8_t>(value(track, "queueing-capability"), "queueing-capability");
  out.track.participant_type = value(track, "participant-type");
  for (auto *child = track->children; child; child = child->next)
    if (is(child, "transmission-participant-reference", transmission_request_ns))
      out.track.references.push_back(
          decimal<std::uint32_t>(trim(text(child)), "transmission-participant-reference"));
  if (out.track.references.empty()) invalid("transmission request without a transmission-participant-reference");
  out.floor_indicator = decimal<std::uint16_t>(value(root, "transmission-indicator"), "transmission-indicator");
  return out;
}

//------------------------------------------------------------------------------
NonControllingRelay::NonControllingRelay(std::uint32_t (*reference_source)()) : reference_source_(reference_source) {}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.5.2.2 step 2 and 6.5.2.3.2 step 3: a temporary identifier not in use, the negotiated
// queueing, the participant type and privacy, and the participant interface's first state.
void NonControllingRelay::add(const std::string &client, bool queueing, std::string participant_type, bool privacy,
                              bool permitted, std::uint16_t sequence) {
  if (participants_.contains(client)) return;
  Participant participant;
  std::string ignored;
  do participant.reference = reference_source_();
  while (by_reference(participant.reference, ignored));
  participant.queueing = queueing;
  participant.privacy = privacy;
  participant.participant_type = participant_type.empty() ? "unknown" : std::move(participant_type);
  participant.state = permitted ? State::HasPermission : State::NoPermission;
  participant.sequence = sequence;
  participants_[client] = std::move(participant);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.5.3: the client's state machine is released, and its request leaves the passive queue.
void NonControllingRelay::remove(const std::string &client) {
  participants_.erase(client);
  std::erase(passive_queue_, client);
}

//------------------------------------------------------------------------------
// Helper: the participant with the temporary identifier, and its client.
NonControllingRelay::Participant *NonControllingRelay::by_reference(std::uint32_t reference, std::string &client) {
  for (auto &[id, participant] : participants_)
    if (participant.reference == reference) {
      client = id;
      return &participant;
    }
  return nullptr;
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.5.4.2 step 1 to 6.5.4.5 step 1: the message towards the controlling MCPTT function: the
// client's fields, its temporary identifier at the end of its Track Info field (a new Track Info field with the
// negotiated queueing, the participant type and the identifier when it had none), and (clause 6.5.4.2 step 1d) the
// User ID of the requester unless it asked for privacy. The acknowledgement the client asked for is given here
// (clause 6.5.5.3.10 step 1a i, local policy), so none is asked upstream.
FloorPacket NonControllingFloor::upstream_copy(const std::string &client, const Participant &participant,
                                               FloorPacket packet) const {
  if (auto *track = field_of(packet, FloorFieldId::TrackInfo)) {
    auto info = read_track_info(*track);
    info.references.push_back(participant.reference);
    *track = track_info_field(info);
  } else
    packet.fields.push_back(
        track_info_field({participant.queueing ? std::uint8_t{1} : std::uint8_t{0}, participant.participant_type,
                          {participant.reference}}));
  if (packet.type == FloorType::Request && !participant.privacy && !field_of(packet, FloorFieldId::UserId))
    packet.fields.push_back(user_id_field(client));
  packet.ack_required = false;
  packet.ssrc = 0;
  return packet;
}

//------------------------------------------------------------------------------
// Helper: TS 24.380 clauses 6.5.4.8 1b, 2b and 6.5.4.9 1b, 2c: a Floor Idle or Floor Taken to a client carries the
// next local Message Sequence Number (kept per client, so that a client that came from the controlling mode keeps
// its sequence, clause 8.2.3.10).
void NonControllingFloor::sequence(Participant &participant, FloorPacket &packet) {
  if (packet.type != FloorType::Idle && packet.type != FloorType::Taken) return;
  put_field(packet, message_sequence_field(++participant.sequence));
}

//------------------------------------------------------------------------------
// Helper: a message to a client through its floor participant interface: the expected Floor Ack is recorded
// (clauses 6.5.5.3.2 step 2 and the like) and the state follows the message (clauses 6.5.5.3.5 step 3, 6.5.5.4.5
// step 3 and 6.5.5.4.6 step 3).
void NonControllingFloor::deliver(Output &out, const std::string &client, Participant &participant,
                                  FloorPacket packet) {
  if (participant.state == State::Releasing) return; // clause 6.5.5.5.3 step 1
  sequence(participant, packet);
  if (packet.ack_required && acknowledgeable(packet.type)) participant.expected_acks.insert(static_cast<int>(packet.type));
  if (packet.type == FloorType::Granted) participant.state = State::HasPermission;
  if (packet.type == FloorType::Idle) participant.state = State::NoPermission;
  if (packet.type == FloorType::Taken) {
    const auto *indicator = field_of(packet, FloorFieldId::FloorIndicator);
    const bool multi_talker = indicator && (read_floor_indicator(*indicator) & 0x0080);
    if (!multi_talker) participant.state = State::NoPermission;
  }
  packet.ssrc = 0;
  out.downstream.emplace_back(client, std::move(packet));
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.5.4.8 step 2c and 6.5.4.9 step 2e: the Floor Ack towards the controlling MCPTT function for a
// Floor Idle or Floor Taken to all clients that asked for one, with Source '3' (the non-controlling MCPTT function).
void NonControllingFloor::floor_ack(Output &out, const FloorPacket &received) {
  if (!received.ack_required) return;
  out.upstream.push_back({FloorType::Ack, false, 0, {source_field(3), message_type_field(received.type)}});
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.5.5.3.4, 6.5.5.3.8, 6.5.5.3.10, 6.5.5.4.3 and 6.5.5.5.2 with the floor control server interface
// clauses 6.5.4.2 to 6.5.4.5: a Floor Request, Floor Queue Position Request, Floor Release or Floor Ack of a client.
// Other messages have no procedure in the floor participant interface and are discarded (clause 6.5.5.1).
NonControllingFloor::Output NonControllingFloor::from_client(const std::string &client, const FloorPacket &packet) {
  Output out;
  const auto found = participants_.find(client);
  if (found == participants_.end() || found->second.state == State::Releasing) return out;
  auto &participant = found->second;
  const auto local_ack = [&] {
    // Clause 6.5.5.3.10 step 1a i (local policy) and step 2a i: the Floor Ack to the client; the Source is not named
    // by the clause: the controlling function's ('2'), as the client sees the floor control server.
    if (packet.ack_required)
      out.downstream.emplace_back(
          client, FloorPacket{FloorType::Ack, false, 0, {source_field(2), message_type_field(packet.type)}});
  };
  switch (packet.type) {
  case FloorType::Request:
    out.upstream.push_back(upstream_copy(client, participant, packet));
    // Clause 6.5.4.2 step 2: a client that supports queueing waits in the passive floor request queue.
    if (participant.queueing && std::find(passive_queue_.begin(), passive_queue_.end(), client) == passive_queue_.end())
      passive_queue_.push_back(client);
    break;
  case FloorType::QueuePositionRequest: out.upstream.push_back(upstream_copy(client, participant, packet)); break;
  case FloorType::Release:
    local_ack();
    // Clause 6.5.5.3.10 step 2: the release that a Floor Revoke for unpermitted media asked for ends there.
    if (participant.state == State::NoPermission && std::exchange(participant.release_expected, false)) break;
    out.upstream.push_back(upstream_copy(client, participant, packet));
    std::erase(passive_queue_, client); // clause 6.5.4.3 step 2
    break;
  case FloorType::Ack: {
    // Clause 6.5.5.5.2: a Floor Ack the participant interface expects goes on to the controlling function.
    const auto *type = field_of(const_cast<FloorPacket &>(packet), FloorFieldId::MessageType);
    if (!type) break;
    const auto acknowledged = read_message_type(*type);
    if (participant.expected_acks.erase(static_cast<int>(acknowledged))) out.upstream.push_back(upstream_copy(client, participant, packet));
    break;
  }
  default: break;
  }
  return out;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.5.2.3.3 steps 2 and 3 ("if an active floor request queue exists, for each queued floor request in
// the active floor request queue ... shall send a Floor Request message to the floor control server", then "shall
// move the active floor request queue to a passive floor request queue"): each request goes up as a client's Floor
// Request does (clause 6.5.4.2 step 1: its fields, the temporary identifier in a Track Info field, the User ID unless
// privacy was asked), without asking an acknowledgement, and waits in the passive floor request queue.
NonControllingFloor::Output
NonControllingFloor::move_queue(const std::vector<std::pair<std::string, FloorPacket>> &requests) {
  Output out;
  for (const auto &[client, request] : requests) {
    const auto found = participants_.find(client);
    if (found == participants_.end() || found->second.state != State::NoPermission) continue;
    auto packet = request;
    packet.type = FloorType::Request;
    out.upstream.push_back(upstream_copy(client, found->second, std::move(packet)));
    if (std::find(passive_queue_.begin(), passive_queue_.end(), client) == passive_queue_.end())
      passive_queue_.push_back(client);
  }
  return out;
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.5.4.6 to 6.5.4.11 and 6.5.4.17: a floor control message from the controlling MCPTT function.
NonControllingFloor::Output NonControllingFloor::from_controlling(const FloorPacket &received) {
  Output out;
  auto packet = received;
  auto *track_field = field_of(packet, FloorFieldId::TrackInfo);
  if (track_field) {
    // The client is named by the last <Participant Reference> value, removed from the message (or the whole field
    // when it was the only one).
    auto track = read_track_info(*track_field);
    const auto reference = track.references.back();
    track.references.pop_back();
    if (track.references.empty())
      drop_field(packet, FloorFieldId::TrackInfo);
    else
      *track_field = track_info_field(track);
    std::string client;
    auto *participant = by_reference(reference, client);
    if (!participant) return out;
    switch (packet.type) {
    case FloorType::Granted: {
      // Clause 6.5.4.6: Floor Granted to the client, Floor Taken to every other client.
      deliver(out, client, *participant, packet);
      std::erase(passive_queue_, client);
      FloorPacket taken{FloorType::Taken, false, 0, {}};
      if (const auto *indicator = field_of(packet, FloorFieldId::FloorIndicator)) taken.fields.push_back(*indicator);
      taken.fields.push_back(message_sequence_field(0));
      if (!participant->privacy) taken.fields.push_back(granted_party_identity_field(client));
      taken.fields.push_back(permission_to_request_field(true));
      taken.fields.push_back(location_not_provided_field());
      if (const auto *ssrc = field_of(packet, FloorFieldId::AudioSsrc)) taken.fields.push_back(*ssrc);
      for (auto &[other, state] : participants_)
        if (other != client) deliver(out, other, state, taken);
      last_state_ = taken;
      break;
    }
    case FloorType::Deny:
      deliver(out, client, *participant, packet);
      std::erase(passive_queue_, client); // clause 6.5.4.7 step 4
      break;
    case FloorType::Ack:
      // Clause 6.5.5.5.2: a Floor Ack from the floor control server interface goes to the client.
      if (participant->state != State::Releasing) out.downstream.emplace_back(client, packet);
      break;
    case FloorType::Idle:
    case FloorType::Taken:
    case FloorType::Revoke:
    case FloorType::QueuePositionInfo:
    case FloorType::ReleaseMultiTalker: deliver(out, client, *participant, packet); break;
    default: break;
    }
    return out;
  }
  switch (packet.type) {
  case FloorType::Idle:
    // Clause 6.5.4.8 step 2: to every client, without acknowledgement; the passive queue is emptied (step 3).
    packet.ack_required = false;
    for (auto &[client, participant] : participants_) deliver(out, client, participant, packet);
    floor_ack(out, received);
    passive_queue_.clear();
    last_state_ = packet;
    break;
  case FloorType::Taken:
    // Clause 6.5.4.9 step 2: to every client, without acknowledgement.
    packet.ack_required = false;
    for (auto &[client, participant] : participants_) deliver(out, client, participant, packet);
    floor_ack(out, received);
    last_state_ = packet;
    break;
  default: break; // no procedure without a Track Info field
  }
  return out;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.5.5.2.2: the last floor state given to every client, for a client that joined since.
NonControllingFloor::Output NonControllingFloor::state_to(const std::string &client) {
  Output out;
  const auto found = participants_.find(client);
  if (!last_state_ || found == participants_.end() || found->second.state == State::HasPermission) return out;
  deliver(out, client, found->second, *last_state_);
  return out;
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.5.5.4.2 and 6.5.4.13: only a client in 'P: has permission' has its media forwarded.
bool NonControllingRelay::permitted(const std::string &client) const {
  const auto found = participants_.find(client);
  return found != participants_.end() && found->second.state == State::HasPermission;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.5.5.3.9: media from a client in 'P: has no permission': a Floor Revoke with cause #3, and a
// Floor Release is expected (sent once until that release).
std::optional<FloorPacket> NonControllingFloor::unpermitted_media(const std::string &client) {
  const auto found = participants_.find(client);
  if (found == participants_.end() || found->second.state != State::NoPermission ||
      std::exchange(found->second.release_expected, true))
    return std::nullopt;
  return FloorPacket{FloorType::Revoke, false, 0, {reject_cause_field(3)}};
}

//------------------------------------------------------------------------------
std::optional<std::string> NonControllingRelay::talker() const {
  for (const auto &[client, participant] : participants_)
    if (participant.state == State::HasPermission) return client;
  return std::nullopt;
}

std::optional<std::uint32_t> NonControllingRelay::reference(const std::string &client) const {
  const auto found = participants_.find(client);
  if (found == participants_.end()) return std::nullopt;
  return found->second.reference;
}

std::optional<NonControllingRelay::State> NonControllingRelay::state(const std::string &client) const {
  const auto found = participants_.find(client);
  if (found == participants_.end()) return std::nullopt;
  return found->second.state;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.4.1.3 step 3e to 3g: the client's queueing capability, participant type and reference.
TrackInfo NonControllingRelay::track(const std::string &client) const {
  const auto &participant = participants_.at(client);
  return {participant.queueing ? std::uint8_t{1} : std::uint8_t{0}, participant.participant_type,
          {participant.reference}};
}

std::vector<std::string> NonControllingRelay::passive_queue() const { return passive_queue_; }

} // namespace mcx
