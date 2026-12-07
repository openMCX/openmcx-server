//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The non-controlling MCPTT function of an MCPTT group (include/mcx/non_controlling.hpp): the Track Info field, the
// floor request body of its SIP INFO request, and the floor control server interface with its floor participant
// interfaces.
//
// Specifications: TS 24.380 V19.2.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19).

#include "mcx/non_controlling.hpp"

#include <cstdio>
#include <string>

using namespace mcx;

namespace {
int failures = 0;

//------------------------------------------------------------------------------
// Helper: count and report a failed check.
void check(bool ok, const std::string &what) {
  if (ok) return;
  ++failures;
  std::fprintf(stderr, "FAILED: %s\n", what.c_str());
}

const std::string carol = "sip:carol@mcx.test", dave = "sip:dave@mcx.test";

//------------------------------------------------------------------------------
// Helper: deterministic temporary identifiers, 1 then 1 again (a used one is drawn again) then 2, 3...
std::uint32_t next_reference() {
  static const std::uint32_t values[] = {1, 1, 2, 3, 4, 5, 6, 7, 8, 9};
  static unsigned index = 0;
  return values[index++ % 10];
}

//------------------------------------------------------------------------------
// Helper: the field of the given ID, or nullptr.
const FloorField *field(const FloorPacket &packet, FloorFieldId id) {
  for (const auto &candidate : packet.fields)
    if (candidate.id == static_cast<std::uint8_t>(id)) return &candidate;
  return nullptr;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 8.2.3.13: the Track Info field round trip, padding of the participant type, and refusals.
void test_track_info() {
  const TrackInfo track{1, "dispatcher", {7, 0xfffffffe}};
  const auto encoded = track_info_field(track);
  check(encoded.value.size() == 2 + 12 + 8, "participant type padded to four octets");
  check(read_track_info(encoded) == track, "Track Info round trip");
  FloorPacket packet{FloorType::Request, false, 5, {encoded}};
  check(decode_floor(encode_floor(packet)) == packet, "Track Info survives the RTCP APP coding");
  bool refused = false;
  try {
    (void)track_info_field({0, "unknown", {}});
  } catch (const std::exception &) {
    refused = true;
  }
  check(refused, "a Track Info field needs a reference");
  refused = false;
  try {
    (void)read_track_info({static_cast<std::uint8_t>(FloorFieldId::TrackInfo), {0, 4, 'a', 'b', 'c', 'd', 0, 0}});
  } catch (const std::exception &) {
    refused = true;
  }
  check(refused, "a truncated reference is refused");
}

//------------------------------------------------------------------------------
// TS 24.379 annex F.5: the floor request body round trip, unknown elements ignored, a missing element refused.
void test_floor_request_body() {
  FloorRequestBody body;
  body.ssrc = 0x12345678;
  body.priority = 7;
  body.user_id = carol;
  body.track = {1, "unknown", {42}};
  body.floor_indicator = 0x0100;
  const auto xml = floor_request_xml(body);
  check(xml.find("<floor-type>general</floor-type>") != std::string::npos, "floor-type written");
  check(parse_floor_request(xml) == body, "floor request round trip");
  auto extended = xml;
  extended.insert(extended.find("</mcptt-floor-request>"), "<anyExt><x>1</x></anyExt>");
  check(parse_floor_request(extended) == body, "unknown elements ignored");
  bool refused = false;
  try {
    auto broken = xml;
    broken.erase(broken.find("<user-id>"), broken.find("</user-id>") + 10 - broken.find("<user-id>"));
    (void)parse_floor_request(broken);
  } catch (const std::exception &) {
    refused = true;
  }
  check(refused, "a floor request without <user-id> is refused");
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.5.4.2, 6.5.4.6, 6.5.4.9, 6.5.5.3 and 6.5.5.4: a Floor Request goes upstream with the User ID and
// a Track Info field ending in the client's temporary identifier; the Floor Granted that comes back with it reaches
// that client only, without the Track Info, and the other client gets Floor Taken; a Floor Idle to all reaches both
// with their own sequence numbers and is acknowledged upstream with Source 3.
void test_relay() {
  NonControllingFloor floor(next_reference);
  floor.add(carol, true);
  floor.add(dave, false, "dispatcher", false, false, 41);
  check(floor.reference(carol) == 1u && floor.reference(dave) == 2u, "fresh temporary identifiers");
  check(floor.state(carol) == NonControllingFloor::State::NoPermission, "'P: has no permission' on joining");

  auto out = floor.from_client(carol, {FloorType::Request, false, 9, {priority_field(5)}});
  check(out.upstream.size() == 1 && out.downstream.empty(), "Floor Request forwarded upstream only");
  const auto &request = out.upstream.at(0);
  check(field(request, FloorFieldId::UserId) && read_user_id(*field(request, FloorFieldId::UserId)) == carol,
        "User ID of the requester added");
  check(read_track_info(*field(request, FloorFieldId::TrackInfo)) == TrackInfo{1, "unknown", {1}},
        "Track Info with queueing and the temporary identifier");
  check(floor.passive_queue() == std::vector<std::string>{carol}, "queueing client in the passive queue");

  // A request carrying its own Track Info (from a function further down) gets the identifier appended.
  out = floor.from_client(dave, {FloorType::Request, false, 9, {track_info_field({0, "x", {77}})}});
  check(read_track_info(*field(out.upstream.at(0), FloorFieldId::TrackInfo)).references ==
            std::vector<std::uint32_t>{77, 2},
        "temporary identifier at the end of the Track Info");

  FloorPacket granted{FloorType::Granted, true, 3,
                      {duration_field(30), priority_field(5), audio_ssrc_field(0xabc), floor_indicator_field(0x8100),
                       track_info_field({1, "unknown", {1}})}};
  out = floor.from_controlling(granted);
  check(out.downstream.size() == 2, "Floor Granted to the requester, Floor Taken to the other client");
  check(out.downstream[0].first == carol && out.downstream[0].second.type == FloorType::Granted &&
            !field(out.downstream[0].second, FloorFieldId::TrackInfo),
        "Floor Granted without the Track Info");
  const auto &taken = out.downstream[1].second;
  check(out.downstream[1].first == dave && taken.type == FloorType::Taken && !taken.ack_required, "Floor Taken");
  check(read_granted_party_identity(*field(taken, FloorFieldId::GrantedPartyIdentity)) == carol, "granted party");
  check(read_message_sequence(*field(taken, FloorFieldId::MessageSequence)) == 42, "dave's sequence continued");
  check(read_audio_ssrc(*field(taken, FloorFieldId::AudioSsrc)) == 0xabc, "granted SSRC passed on");
  check(read_floor_indicator(*field(taken, FloorFieldId::FloorIndicator)) == 0x8100, "Floor Indicator passed on");
  check(floor.talker() == std::optional<std::string>{carol} && floor.permitted(carol) && !floor.permitted(dave),
        "carol has the permission to send media");
  check(floor.passive_queue().empty(), "granted request left the passive queue");

  // The client's Floor Ack to the Floor Granted goes upstream; an unexpected one does not.
  out = floor.from_client(carol, {FloorType::Ack, false, 9, {source_field(0), message_type_field(FloorType::Granted)}});
  check(out.upstream.size() == 1 && field(out.upstream[0], FloorFieldId::TrackInfo), "expected Floor Ack forwarded");
  out = floor.from_client(carol, {FloorType::Ack, false, 9, {source_field(0), message_type_field(FloorType::Granted)}});
  check(out.upstream.empty(), "unexpected Floor Ack discarded");

  // Floor Release with acknowledgement: acknowledged here, forwarded without asking for one.
  out = floor.from_client(carol, {FloorType::Release, true, 9, {}});
  check(out.upstream.size() == 1 && !out.upstream[0].ack_required, "Floor Release forwarded");
  check(out.downstream.size() == 1 && out.downstream[0].second.type == FloorType::Ack &&
            read_source(*field(out.downstream[0].second, FloorFieldId::Source)) == 2,
        "Floor Release acknowledged to the client");

  out = floor.from_controlling({FloorType::Idle, true, 3, {message_sequence_field(900), floor_indicator_field(0x8100)}});
  check(out.downstream.size() == 2 && !out.downstream[0].second.ack_required, "Floor Idle to every client");
  check(read_message_sequence(*field(out.downstream[1].second, FloorFieldId::MessageSequence)) == 43,
        "local sequence number, not the controlling function's");
  check(out.upstream.size() == 1 && out.upstream[0].type == FloorType::Ack &&
            read_source(*field(out.upstream[0], FloorFieldId::Source)) == 3 &&
            read_message_type(*field(out.upstream[0], FloorFieldId::MessageType)) == FloorType::Idle,
        "Floor Ack with Source 3 for the Floor Idle");
  check(!floor.talker(), "nobody permitted after Floor Idle");

  // TS 24.380 clause 6.5.5.2.2: a client joining later is told the last floor state, with its own sequence.
  floor.add("sip:erin@mcx.test", false);
  out = floor.state_to("sip:erin@mcx.test");
  check(out.downstream.size() == 1 && out.downstream[0].second.type == FloorType::Idle &&
            read_message_sequence(*field(out.downstream[0].second, FloorFieldId::MessageSequence)) == 1,
        "late client told Floor Idle");
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.5.4.7, 6.5.4.10, 6.5.5.3.9, 6.5.5.3.10 and 6.5.3: Floor Deny and Floor Revoke reach the client
// named; media without permission gets one Floor Revoke #3 and its Floor Release stays here; a removed client is not
// reached any more; a message for an unknown reference is dropped.
void test_refusals_and_release() {
  NonControllingFloor floor(next_reference);
  floor.add(carol, false, "unknown", false, true); // switched from the controlling mode while carol talked
  floor.add(dave, false);
  check(floor.talker() == std::optional<std::string>{carol}, "current speaker kept on the switch");
  const auto carol_ref = *floor.reference(carol), dave_ref = *floor.reference(dave);

  auto out = floor.from_controlling({FloorType::Revoke, false, 3,
                                     {reject_cause_field(4), track_info_field({0, "unknown", {9, carol_ref}})}});
  check(out.downstream.size() == 1 && out.downstream[0].first == carol, "Floor Revoke to the talker");
  check(read_track_info(*field(out.downstream[0].second, FloorFieldId::TrackInfo)).references ==
            std::vector<std::uint32_t>{9},
        "only the last reference removed");
  out = floor.from_controlling({FloorType::Deny, true, 3, {reject_cause_field(1), track_info_field({0, "u", {dave_ref}})}});
  check(out.downstream.size() == 1 && out.downstream[0].first == dave && out.downstream[0].second.ack_required,
        "Floor Deny to dave");
  check(floor.from_controlling({FloorType::Deny, false, 3, {reject_cause_field(1), track_info_field({0, "u", {999}})}})
            .downstream.empty(),
        "unknown reference dropped");

  const auto revoke = floor.unpermitted_media(dave);
  check(revoke && revoke->type == FloorType::Revoke, "unpermitted media revoked");
  check(!floor.unpermitted_media(dave), "revoked once until the release");
  check(!floor.unpermitted_media(carol), "a permitted client is not revoked");
  out = floor.from_client(dave, {FloorType::Release, false, 9, {}});
  check(out.upstream.empty(), "the expected Floor Release stays here");

  floor.remove(carol);
  out = floor.from_controlling({FloorType::Taken, false, 3,
                                {message_sequence_field(1), granted_party_identity_field("x"), audio_ssrc_field(1)}});
  check(out.downstream.size() == 1 && out.downstream[0].first == dave, "removed client not reached");
  check(floor.from_client(carol, {FloorType::Request, false, 9, {}}).upstream.empty(), "removed client ignored");
}

} // namespace

int main() {
  test_track_info();
  test_floor_request_body();
  test_relay();
  test_refusals_and_release();
  if (failures) return 1;
  std::puts("non-controlling function tests passed");
  return 0;
}
