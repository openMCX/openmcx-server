//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The non-controlling MCPTT function of an MCPTT group (include/mcx/non_controlling.hpp): the Track Info field, the
// floor request body of its SIP INFO request, and the floor control server interface with its floor participant
// interfaces. The non-controlling MCVideo function of an MCVideo group (include/mcx/transmission.hpp): the
// transmission request body of its SIP INFO request, the Transmission control ack fields and the transmission
// control server interface with its transmission participant interfaces.
//
// Specifications: TS 24.380 V19.2.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19), TS 24.581 V19.2.0 (Rel-19), TS 24.281
// V19.6.0 (Rel-19).

#include "mcx/non_controlling.hpp"
#include "mcx/transmission.hpp"

#include <cstdio>
#include <string>
#include <vector>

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

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.5.2.3.2 and 6.5.2.3.3 steps 2 and 3: the active floor request queue of a call joined to a
// temporary group session goes up as Floor Requests in its order (the client's own fields, its temporary identifier in
// a Track Info field, its User ID), without asking an acknowledgement, and the requests wait in the passive floor
// request queue; the client holding the floor and an unknown one are skipped. The arbitration gives its queue in
// grant order.
void test_move_queue() {
  FloorArbitratorOptions options;
  options.queue_enabled = true;
  FloorArbitrator arbitrator({carol, dave, "sip:erin@mcx.test"}, options);
  arbitrator.request(carol, 0, 1, true);
  arbitrator.request(dave, 0, 2, true);
  arbitrator.request("sip:erin@mcx.test", 0, 7, true);
  const auto queued = arbitrator.queued_requests();
  check(queued.size() == 2 && queued[0] == QueuedFloorRequest{"sip:erin@mcx.test", 7, 0} &&
            queued[1] == QueuedFloorRequest{dave, 2, 0},
        "active floor request queue in grant order");

  NonControllingFloor floor(next_reference);
  floor.add(carol, true, "unknown", false, true);
  floor.add(dave, true);
  floor.add("sip:erin@mcx.test", true, "dispatcher", true);
  const auto dave_ref = *floor.reference(dave), erin_ref = *floor.reference("sip:erin@mcx.test");
  auto out = floor.move_queue({{"sip:erin@mcx.test", {FloorType::Request, true, 5, {priority_field(7)}}},
                               {dave, {FloorType::Request, false, 0, {priority_field(2)}}},
                               {carol, {FloorType::Request, false, 0, {priority_field(1)}}},
                               {"sip:frank@mcx.test", {FloorType::Request, false, 0, {}}}});
  check(out.upstream.size() == 2 && out.downstream.empty(), "one Floor Request per queued client, none to clients");
  check(read_track_info(*field(out.upstream[0], FloorFieldId::TrackInfo)) == TrackInfo{1, "dispatcher", {erin_ref}} &&
            read_priority(*field(out.upstream[0], FloorFieldId::FloorPriority)) == 7 && !out.upstream[0].ack_required &&
            !field(out.upstream[0], FloorFieldId::UserId),
        "first queued request with its Track Info, no User ID under privacy");
  check(read_track_info(*field(out.upstream[1], FloorFieldId::TrackInfo)).references ==
                std::vector<std::uint32_t>{dave_ref} &&
            read_user_id(*field(out.upstream[1], FloorFieldId::UserId)) == dave,
        "second queued request with the User ID");
  check(floor.passive_queue() == std::vector<std::string>{"sip:erin@mcx.test", dave}, "passive queue in order");
  check(floor.move_queue({}).upstream.empty(), "no active queue, nothing sent");
}

//------------------------------------------------------------------------------
// Helper: temporary identifiers 101, 102, ... for the MCVideo cases.
std::uint32_t video_reference() {
  static std::uint32_t next = 100;
  return ++next;
}

//------------------------------------------------------------------------------
// Helper: the field of the given ID of a transmission control message, or nullptr.
const FloorField *field(const transmission::Packet &packet, transmission::Field id) {
  return transmission::find(packet, id);
}

//------------------------------------------------------------------------------
// TS 24.281 annex F.5.2 and clause 6.3.4.1.3 step 3: the transmission request body round trip, its element names,
// a wrapped document, unknown elements and refusals.
void test_transmission_request_body() {
  FloorRequestBody body;
  body.ssrc = 0x12345678;
  body.priority = 3;
  body.user_id = "sip:carol@mcx.test";
  body.track = {1, "unknown", {42, 43}};
  body.floor_indicator = 0x8000;
  const auto xml = transmission_request_xml(body);
  check(xml.find("<transmission-request xmlns=\"urn:3gpp:ns:transmissionRequest:1.0\">") != std::string::npos,
        "transmission request root and namespace");
  check(xml.find("<transmission-priority>3</transmission-priority>") != std::string::npos, "transmission-priority");
  check(xml.find("<transmission-participant-reference>42</transmission-participant-reference>"
                 "<transmission-participant-reference>43</transmission-participant-reference>") != std::string::npos,
        "transmission-participant-reference in Track Info order");
  check(xml.find("<transmission-indicator>32768</transmission-indicator>") != std::string::npos,
        "transmission-indicator");
  check(xml.find("floor") == std::string::npos, "no MCPTT name in the MCVideo body");
  check(parse_transmission_request(xml) == body, "transmission request round trip");
  const std::string ns = "urn:3gpp:ns:transmissionRequest:1.0";
  const std::string one = "<transmission-request xmlns=\"" + ns +
                          "\" x=\"1\"><ssrc>7</ssrc><transmission-priority>1</transmission-priority>"
                          "<user-id>sip:dave@mcx.test</user-id><track-info><queueing-capability>0"
                          "</queueing-capability><participant-type>unknown</participant-type>"
                          "<transmission-participant-reference>9</transmission-participant-reference><anyExt/>"
                          "</track-info><transmission-indicator>0</transmission-indicator><anyExt><other/></anyExt>"
                          "</transmission-request>";
  const auto read = parse_transmission_request(one);
  check(read.ssrc == 7 && read.user_id == "sip:dave@mcx.test" && read.track.references == std::vector<std::uint32_t>{9},
        "unknown elements and attributes ignored");
  check(parse_transmission_request("<requests>" + one + "</requests>").user_id == "sip:dave@mcx.test",
        "the first transmission-request of a wrapping document");
  for (const std::string bad :
       {std::string("<mcptt-floor-request xmlns=\"urn:3gpp:ns:mcpttFloorRequest:1.0\"/>"),
        "<transmission-request xmlns=\"" + ns + "\"><ssrc>x</ssrc></transmission-request>",
        "<transmission-request xmlns=\"" + ns +
            "\"><ssrc>1</ssrc><transmission-priority>1</transmission-priority><user-id>a</user-id><track-info>"
            "<queueing-capability>0</queueing-capability><participant-type>unknown</participant-type></track-info>"
            "<transmission-indicator>0</transmission-indicator></transmission-request>"}) {
    bool refused = false;
    try {
      (void)parse_transmission_request(bad);
    } catch (const std::exception &) {
      refused = true;
    }
    check(refused, "malformed transmission request refused");
  }
  bool refused = false;
  try {
    (void)transmission_request_xml(FloorRequestBody{});
  } catch (const std::exception &) {
    refused = true;
  }
  check(refused, "incomplete transmission request not written");
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 9.2.31, 9.2.3.10, 9.2.3.12 and 9.2.3.18: the Transmission control ack names the message by its
// Message Name and Message Type (the subtype), and survives the RTCP APP coding with a Track Info field.
void test_transmission_ack() {
  using namespace mcx::transmission;
  auto ack = transmission_ack(Type::Idle, 3);
  check(ack.type == Type::Ack && !ack.ack_required, "ack type");
  check(read_source(*field(ack, Field::Source)) == 3, "Source 3: the non-controlling MCVideo function");
  check(field(ack, Field::MessageName)->value == std::vector<std::uint8_t>({'M', 'C', 'V', '1', 0, 0}),
        "Message Name MCV1");
  check(field(ack, Field::MessageType)->value == std::vector<std::uint8_t>({15, 0}), "Message Type: subtype 15");
  check(acknowledged_type(ack) == Type::Idle, "acknowledged Transmission Idle");
  check(acknowledged_type(transmission_ack(Type::Release, 2)) == Type::Release, "MCV0 subtype 2");
  check(acknowledged_type(transmission_ack(Type::EndRequest, 2)) == Type::EndRequest, "MCV2 subtype 0");
  check(acknowledged_type(transmission_ack(Type::Granted, 0)) == Type::Granted, "MCV1 subtype 0");
  // Without a Message Name the server's table is taken first.
  Packet bare{Type::Ack, false, 1, {source_field(0), {static_cast<std::uint8_t>(Field::MessageType), {6, 0}}}};
  check(acknowledged_type(bare) == Type::MediaTransmissionNotification, "no Message Name: MCV1");
  check(!acknowledged_type(Packet{Type::Ack, false, 1, {source_field(0)}}), "no Message Type: nothing named");
  ack.ssrc = 77;
  ack.fields.push_back(track_info_field({0, "unknown", {5}}));
  check(decode(encode(ack)) == ack, "ack with Track Info survives the RTCP APP coding");
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.5.4 and 6.5.5: the transmission control server interface relays between two clients of the
// group and the controlling MCVideo function.
void test_transmission_relay() {
  using namespace mcx::transmission;
  using State = NonControllingRelay::State;
  NonControllingTransmission relay(video_reference);
  relay.add(carol, true);
  relay.add(dave, false, "unknown", false, false, 5);
  const auto carol_ref = *relay.reference(carol), dave_ref = *relay.reference(dave);
  check(carol_ref == 101 && dave_ref == 102, "temporary identifiers");
  check(relay.state(carol) == State::NoPermission && !relay.talker(), "'P: has no permission' at first");
  check(relay.state_to(carol).downstream.empty(), "no state to tell before the controlling function gave one");

  // Clause 6.5.4.2: Transmission Request up with Track Info and User ID; the passive queue.
  auto out = relay.from_client(carol, {Type::Request, false, 9, {priority_field(4)}});
  check(out.downstream.empty() && out.upstream.size() == 1, "request forwarded");
  auto up = out.upstream[0];
  check(up.type == Type::Request && field(up, Field::Priority), "request keeps the client's fields");
  check(read_track_info(*field(up, Field::TrackInfo)) == TrackInfo{1, "unknown", {carol_ref}}, "Track Info added");
  check(read_user_id(*field(up, Field::UserId)) == carol, "User ID of the requester");
  check(relay.passive_queue() == std::vector<std::string>{carol}, "queueing client in the passive queue");
  up.ssrc = 1;
  check(decode(encode(up)) == up, "relayed request survives the RTCP APP coding");
  out = relay.from_client(dave, {Type::Request, false, 9, {}});
  check(read_track_info(*field(out.upstream[0], Field::TrackInfo)).queueing == 0 && relay.passive_queue().size() == 1,
        "a client without queueing is not in the passive queue");

  // Clause 6.5.4.6: Transmission Granted down to the client named, Media Transmission Notification to the others.
  Packet granted{Type::Granted,
                 true,
                 3,
                 {duration_field_ms(30000), audio_ssrc_field(0xa1), video_ssrc_field(0xb2), priority_field(4),
                  track_info_field({1, "unknown", {carol_ref}})}};
  out = relay.from_controlling(granted);
  check(out.upstream.empty() && out.downstream.size() == 2, "granted and one notification");
  check(out.downstream[0].first == carol && out.downstream[0].second.type == Type::Granted &&
            !field(out.downstream[0].second, Field::TrackInfo) && out.downstream[0].second.ack_required,
        "Transmission Granted without the Track Info field");
  const auto &notified = out.downstream[1];
  check(notified.first == dave && notified.second.type == Type::MediaTransmissionNotification &&
            !notified.second.ack_required,
        "Media Transmission Notification to the other client, no acknowledgement");
  check(read_transmitting_user(*field(notified.second, Field::TransmittingUserId)) == carol, "the granted user");
  check(read_audio_ssrc(*field(notified.second, Field::AudioSsrc)) == 0xa1 &&
            read_video_ssrc(*field(notified.second, Field::VideoSsrc)) == 0xb2,
        "the audio and video SSRCs of the grant");
  check(read_message_sequence(*field(notified.second, Field::MessageSequence)) == 6, "local sequence continued");
  check(read_reception_mode(*field(notified.second, Field::ReceptionMode)), "Reception Mode automatic");
  check(field(notified.second, Field::PermissionToRequest)->value == std::vector<std::uint8_t>({0, 1}),
        "Permission to Request the Transmission '1'");
  check(relay.state(carol) == State::HasPermission && relay.talker() == carol && relay.permitted(carol) &&
            !relay.permitted(dave) && relay.passive_queue().empty(),
        "'P: has permission'; request left the passive queue");
  {
    auto wire = notified.second;
    wire.ssrc = 2;
    check(decode(encode(wire)) == wire, "notification survives the RTCP APP coding");
  }

  // Clause 6.5.5.5.2: the expected Transmission control ack goes up with Track Info; another one is dropped.
  auto ack = transmission_ack(Type::Granted, 0);
  out = relay.from_client(carol, ack);
  check(out.upstream.size() == 1 && out.upstream[0].type == Type::Ack &&
            read_track_info(*field(out.upstream[0], Field::TrackInfo)).references ==
                std::vector<std::uint32_t>{carol_ref},
        "expected ack forwarded with Track Info");
  check(relay.from_client(carol, ack).upstream.empty(), "ack not expected twice");
  check(relay.from_client(dave, transmission_ack(Type::Idle, 0)).upstream.empty(), "unexpected ack dropped");

  // A client that joins is told the last state; the permitted client is not.
  relay.add("sip:erin@mcx.test", false);
  out = relay.state_to("sip:erin@mcx.test");
  check(out.downstream.size() == 1 && out.downstream[0].second.type == Type::MediaTransmissionNotification &&
            read_message_sequence(*field(out.downstream[0].second, Field::MessageSequence)) == 1,
        "late client told who transmits");
  check(relay.state_to(carol).downstream.empty(), "nothing to the permitted client");
  relay.remove("sip:erin@mcx.test");

  // The Transmission End Request of the transmitter goes up as a Transmission Release does (clause 6.5.4.3); the
  // Transmission End Response comes back by its Track Info.
  out = relay.from_client(carol, {Type::EndRequest, true, 9, {}});
  check(out.downstream.size() == 1 && out.downstream[0].second.type == Type::Ack &&
            acknowledged_type(out.downstream[0].second) == Type::EndRequest &&
            read_source(*field(out.downstream[0].second, Field::Source)) == 2,
        "acknowledged here (clause 6.5.5.3.10 step 1a i)");
  check(out.upstream.size() == 1 && out.upstream[0].type == Type::EndRequest && !out.upstream[0].ack_required &&
            field(out.upstream[0], Field::TrackInfo),
        "Transmission End Request forwarded with Track Info, no acknowledgement asked");
  out = relay.from_controlling({Type::EndResponse, false, 3, {track_info_field({1, "unknown", {carol_ref}})}});
  check(out.downstream.size() == 1 && out.downstream[0].first == carol &&
            out.downstream[0].second.type == Type::EndResponse && out.downstream[0].second.fields.empty(),
        "Transmission End Response to the client named");
  check(relay.state(carol) == State::HasPermission, "permission until the controlling function says idle");

  // Clause 6.5.4.8 step 2: Transmission Idle without Track Info to every client, acknowledged with Source 3.
  out = relay.from_controlling({Type::Idle, true, 3, {message_sequence_field(40)}});
  check(out.downstream.size() == 2 && !out.downstream[0].second.ack_required, "idle to all, no acknowledgement");
  check(read_message_sequence(*field(out.downstream[0].second, Field::MessageSequence)) == 1 &&
            read_message_sequence(*field(out.downstream[1].second, Field::MessageSequence)) == 7,
        "local sequence numbers per client");
  check(out.upstream.size() == 1 && acknowledged_type(out.upstream[0]) == Type::Idle &&
            read_source(*field(out.upstream[0], Field::Source)) == 3,
        "Transmission control ack with Source 3");
  check(relay.state(carol) == State::NoPermission && !relay.talker(), "'P: has no permission' again");

  // Clause 6.5.4.9 step 2: a notification of a transmitter elsewhere, to every client, Reception Mode automatic.
  out = relay.from_controlling(media_transmission_notification(3, "sip:alice@mcx.test", 0xc1, 0xc2, true, {}, false));
  check(out.downstream.size() == 2 && out.upstream.empty(), "notification to all");
  check(read_reception_mode(*field(out.downstream[0].second, Field::ReceptionMode)) &&
            read_transmitting_user(*field(out.downstream[0].second, Field::TransmittingUserId)) ==
                "sip:alice@mcx.test",
        "received fields kept, Reception Mode automatic");

  // Clauses 6.5.4.7, 6.5.4.10 and 6.5.4.11: Rejected, Revoked and Queue Position Info to the client named.
  (void)relay.from_client(carol, {Type::Request, false, 9, {}});
  check(relay.passive_queue() == std::vector<std::string>{carol}, "queued again");
  out = relay.from_controlling(
      {Type::QueuePositionInfo, false, 3, {queue_info_field(1, 4), track_info_field({1, "unknown", {carol_ref}})}});
  check(out.downstream.size() == 1 && out.downstream[0].first == carol && relay.passive_queue().size() == 1,
        "Queue Position Info to the client; still queued");
  out = relay.from_controlling(
      {Type::Rejected, false, 3, {reject_cause_field(1), track_info_field({1, "unknown", {7, carol_ref}})}});
  check(out.downstream.size() == 1 && relay.passive_queue().empty(), "Transmission Rejected; left the passive queue");
  check(read_track_info(*field(out.downstream[0].second, Field::TrackInfo)).references ==
            std::vector<std::uint32_t>{7},
        "only the last reference removed");
  out = relay.from_controlling(
      {Type::Revoked, false, 3, {reject_cause_field(4), track_info_field({0, "unknown", {dave_ref}})}});
  check(out.downstream.size() == 1 && out.downstream[0].first == dave &&
            out.downstream[0].second.type == Type::Revoked,
        "Transmission Revoked to the client named");
  check(relay.from_controlling({Type::Revoked, false, 3, {reject_cause_field(4)}}).downstream.empty(),
        "no procedure for a Transmission Revoked without Track Info");
  check(relay.from_controlling({Type::Granted, false, 3, {track_info_field({0, "unknown", {999}})}}).downstream.empty(),
        "unknown reference dropped");

  // Clause 6.5.5.1: messages without a procedure are discarded (reception control among them).
  check(relay.from_client(dave, {Type::ReceiveMediaRequest, false, 9, {}}).upstream.empty() &&
            relay.from_client(dave, {Type::ReceptionEndRequest, false, 9, {}}).upstream.empty() &&
            relay.from_client(dave, {Type::RemoteRequest, false, 9, {user_id_field(carol)}}).upstream.empty(),
        "messages without a procedure discarded");

  // Clause 6.5.5.3.9: unpermitted media is revoked once; the release it asks for ends here.
  const auto revoke = relay.unpermitted_media(dave);
  check(revoke && revoke->type == Type::Revoked && read_reject_cause(*field(*revoke, Field::RejectCause)).cause == 3,
        "unpermitted media revoked with cause #3");
  check(!relay.unpermitted_media(dave), "revoked once until the release");
  out = relay.from_client(dave, {Type::EndRequest, false, 9, {}});
  check(out.upstream.empty() && out.downstream.size() == 1 && out.downstream[0].second.type == Type::EndResponse,
        "the expected end request is answered here");
  out = relay.from_client(dave, {Type::Release, false, 9, {}});
  check(out.upstream.size() == 1 && out.upstream[0].type == Type::Release, "a later release goes up");

  relay.remove(carol);
  out = relay.from_controlling({Type::Idle, false, 3, {message_sequence_field(1)}});
  check(out.downstream.size() == 1 && out.downstream[0].first == dave, "removed client not reached");
  check(relay.from_client(carol, {Type::Request, false, 9, {}}).upstream.empty(), "removed client ignored");

  // Clause 6.5.2.3.2 step 3: the transmitter of a call that switches to the non-controlling mode keeps its
  // permission; a broadcast grant's notification says Permission to Request '0'.
  NonControllingTransmission merged(video_reference);
  merged.add(carol, false, "unknown", false, true, 9);
  merged.add(dave, false, "", true);
  check(merged.talker() == carol && merged.track(carol).references.size() == 1, "transmitter keeps its permission");
  out = merged.from_controlling({Type::Granted,
                                 false,
                                 3,
                                 {audio_ssrc_field(1), video_ssrc_field(2), floor_indicator_field(0x4000),
                                  track_info_field({0, "unknown", {*merged.reference(dave)}})}});
  check(out.downstream.size() == 2 && out.downstream[1].first == carol, "grant to dave, notification to carol");
  check(!field(out.downstream[1].second, Field::TransmittingUserId), "privacy: the granted user is not named");
  check(field(out.downstream[1].second, Field::PermissionToRequest)->value == std::vector<std::uint8_t>({0, 0}) &&
            read_floor_indicator(*field(out.downstream[1].second, Field::Indicator)) == 0x4000,
        "broadcast: Permission to Request '0' and the Transmission Indicator of the grant");
  check(merged.state(carol) == State::NoPermission && merged.talker() == dave, "the permission moved");
  check(!field(merged.from_client(dave, {Type::Request, false, 9, {}}).upstream[0], Field::UserId),
        "privacy: no User ID added");
}

} // namespace

//------------------------------------------------------------------------------
// TS 24.581 clause 6.5.2.3.3 steps 2 and 3: the active transmission request queue of the joined call (the shared
// arbitration's, in grant order) goes to the controlling MCVideo function as Transmission Requests, and into the
// passive transmission request queue.
void test_transmission_move_queue() {
  using namespace mcx::transmission;
  FloorArbitratorOptions options;
  options.queue_enabled = true;
  FloorArbitrator arbitrator({carol, dave, "sip:erin@mcx.test"}, options);
  arbitrator.request(carol, 0, 1, true);
  arbitrator.request(dave, 0, 2, true);
  arbitrator.request("sip:erin@mcx.test", 0, 7, true);
  check(arbitrator.queued_requests().size() == 2 && arbitrator.queued_requests()[0].participant == "sip:erin@mcx.test",
        "active transmission request queue in grant order");

  NonControllingTransmission relay(video_reference);
  relay.add(carol, true, "unknown", false, true);
  relay.add(dave, true);
  relay.add("sip:erin@mcx.test", true, "dispatcher", true);
  const auto dave_ref = *relay.reference(dave), erin_ref = *relay.reference("sip:erin@mcx.test");
  const Packet dave_request{Type::Request, false, 0, {priority_field(2), track_info_field({1, "unknown", {9}})}};
  auto out = relay.move_queue({{"sip:erin@mcx.test", {Type::Request, true, 5, {priority_field(7)}}},
                               {dave, dave_request},
                               {carol, {Type::Request, false, 0, {priority_field(1)}}},
                               {"sip:frank@mcx.test", {Type::Request, false, 0, {}}}});
  check(out.upstream.size() == 2 && out.downstream.empty(),
        "one Transmission Request per queued client, none for the transmitter or an unknown client");
  check(out.upstream[0].type == Type::Request && !out.upstream[0].ack_required &&
            read_track_info(*field(out.upstream[0], Field::TrackInfo)) == TrackInfo{1, "dispatcher", {erin_ref}} &&
            read_priority(*field(out.upstream[0], Field::Priority)) == 7 && !field(out.upstream[0], Field::UserId),
        "first queued request: Track Info added (step 2a iii), no User ID under privacy");
  check(read_track_info(*field(out.upstream[1], Field::TrackInfo)).references ==
                std::vector<std::uint32_t>{9, dave_ref} &&
            read_user_id(*field(out.upstream[1], Field::UserId)) == dave,
        "second queued request: identifier at the end of its Track Info (step 2a ii), the User ID");
  check(relay.passive_queue() == std::vector<std::string>{"sip:erin@mcx.test", dave}, "passive queue in order");
  // Clause 6.5.4.7 step 4: a Transmission Rejected for a moved request takes it out of the passive queue.
  relay.from_controlling(
      {Type::Rejected, false, 0, {reject_cause_field(1), track_info_field({1, "unknown", {dave_ref}})}});
  check(relay.passive_queue() == std::vector<std::string>{"sip:erin@mcx.test"}, "rejected request leaves the queue");
  check(relay.move_queue({}).upstream.empty(), "no active queue, nothing sent");
}

int main() {
  test_track_info();
  test_floor_request_body();
  test_relay();
  test_refusals_and_release();
  test_move_queue();
  test_transmission_request_body();
  test_transmission_ack();
  test_transmission_relay();
  test_transmission_move_queue();
  if (failures) return 1;
  std::puts("non-controlling function tests passed");
  return 0;
}
