//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Floor control: the MCPT message and field codec, the floor control server arbitration and the floor participant
// timers of TS 24.380 (clauses 6.2.4, 6.3.4, 6.3.5, 8.1 and 8.2).
//
// Specifications: TS 24.380 V19.2.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19).

// Keep wire-format assertions active in release image builds too.
#ifdef NDEBUG
#undef NDEBUG
#endif
#include "mcx/floor.hpp"

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<std::uint8_t>;

//------------------------------------------------------------------------------
// Checks that the action throws std::runtime_error (a refused encode or decode).
template <typename F> void expect_runtime_error(F &&action) {
  bool threw = false;
  try {
    action();
  } catch (const std::runtime_error &) {
    threw = true;
  }
  assert(threw);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 8.1.2 and clause 8.1.3: the fixture decodes to the given header (subtype ack bit, SSRC) and
// fields, and the same packet encodes back to the fixture byte for byte.
void expect_packet(const Bytes &fixture, mcx::FloorType type, bool ack_required, std::uint32_t ssrc,
                   const std::vector<mcx::FloorField> &fields) {
  const auto decoded = mcx::decode_floor(fixture);
  assert(decoded.type == type);
  assert(decoded.ack_required == ack_required);
  assert(decoded.ssrc == ssrc);
  assert(decoded.fields == fields);

  const mcx::FloorPacket packet{type, ack_required, ssrc, fields};
  assert(mcx::encode_floor(packet) == fixture);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 8.2.4 (Floor Request), clause 8.2.5 (Floor Granted), clause 8.2.9 (Floor Taken), clause 8.2.6
// (Floor Deny), clause 8.2.7 (Floor Release), clause 8.2.8 (Floor Idle) and clause 8.2.13 (Floor Ack): hand-built
// packets round-trip byte for byte; the Audio SSRC of Granted Participant field (clause 8.2.3.16) has length 6 and
// zero spare octets.
void test_literal_packets() {
  // Hand-derived from TS 24.380 clause 8.1.2, clause 8.1.3, and clauses 8.2.3 to 8.2.13.
  const Bytes request{
      0x80, 0xcc, 0x00, 0x03, 0x01, 0x02, 0x03, 0x04, 0x4d, 0x43, 0x50, 0x54, 0x00, 0x02, 0x07, 0x00,
  };
  expect_packet(request, mcx::FloorType::Request, false, 0x01020304, {{0, {0x07, 0x00}}});

  const Bytes granted{
      0x91, 0xcc, 0x00, 0x06, 0x0a, 0x0b, 0x0c, 0x0d, 0x4d, 0x43, 0x50, 0x54, 0x01, 0x02,
      0x00, 0x1e, 0x0e, 0x06, 0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x02, 0x05, 0x00,
  };
  expect_packet(granted, mcx::FloorType::Granted, true, 0x0a0b0c0d,
                {{1, {0x00, 0x1e}}, {14, {0x11, 0x22, 0x33, 0x44, 0x00, 0x00}}, {0, {0x05, 0x00}}});

  // TS 24.380 clause 8.2.3.16: SSRC length includes both reserved octets.
  // A trailing SSRC exposed a read beyond the packet in the dissector.
  const Bytes taken{
      0x82, 0xcc, 0x00, 0x04, 0x0a, 0x0b, 0x0c, 0x0d, 0x4d, 0x43,
      0x50, 0x54, 0x0e, 0x06, 0x11, 0x22, 0x33, 0x44, 0x00, 0x00,
  };
  expect_packet(taken, mcx::FloorType::Taken, false, 0x0a0b0c0d, {mcx::audio_ssrc_field(0x11223344)});
  auto old_encoding = taken;
  old_encoding[13] = 4;
  expect_runtime_error([&] { (void)mcx::decode_floor(old_encoding); });
  auto nonzero_spare = taken;
  nonzero_spare[18] = 1;
  expect_runtime_error([&] { (void)mcx::decode_floor(nonzero_spare); });
  nonzero_spare = taken;
  nonzero_spare[19] = 1;
  expect_runtime_error([&] { (void)mcx::decode_floor(nonzero_spare); });

  const Bytes deny{
      0x83, 0xcc, 0x00, 0x03, 0x10, 0x20, 0x30, 0x40, 0x4d, 0x43, 0x50, 0x54, 0x02, 0x02, 0x00, 0x01,
  };
  expect_packet(deny, mcx::FloorType::Deny, false, 0x10203040, {{2, {0x00, 0x01}}});

  const Bytes release{
      0x94, 0xcc, 0x00, 0x02, 0x7f, 0x00, 0x00, 0x01, 0x4d, 0x43, 0x50, 0x54,
  };
  expect_packet(release, mcx::FloorType::Release, true, 0x7f000001, {});

  const Bytes idle{
      0x85, 0xcc, 0x00, 0x03, 0xde, 0xad, 0xbe, 0xef, 0x4d, 0x43, 0x50, 0x54, 0x08, 0x02, 0x12, 0x34,
  };
  expect_packet(idle, mcx::FloorType::Idle, false, 0xdeadbeef, {{8, {0x12, 0x34}}});

  const Bytes ack{
      0x8a, 0xcc, 0x00, 0x04, 0xaa, 0xbb, 0xcc, 0xdd, 0x4d, 0x43,
      0x50, 0x54, 0x0c, 0x02, 0x04, 0x00, 0x0a, 0x02, 0x00, 0x02,
  };
  expect_packet(ack, mcx::FloorType::Ack, false, 0xaabbccdd, {{12, {0x04, 0x00}}, {10, {0x00, 0x02}}});
}

//------------------------------------------------------------------------------
// TS 24.380 clause 8.2.3 (table 8.2.3.1-2): the field helpers for User ID (clause 8.2.3.8), Floor Priority
// (clause 8.2.3.2), Duration (clause 8.2.3.3), Reject Cause (clause 8.2.3.4), Audio SSRC of Granted Participant
// (clause 8.2.3.16), Message Sequence Number (clause 8.2.3.10), Source (clause 8.2.3.12) and Message Type
// (clause 8.2.3.14) write and read their values and refuse wrong lengths and values.
void test_field_helpers() {
  const auto user = mcx::user_id_field("sip:alice@example.test");
  assert(user.id == 6);
  assert(mcx::read_user_id(user) == "sip:alice@example.test");

  assert(mcx::read_priority(mcx::priority_field(197)) == 197);
  assert(mcx::read_duration(mcx::duration_field(300)) == 300);
  const auto cause = mcx::read_reject_cause(mcx::reject_cause_field(255, "policy"));
  assert(cause.cause == 255);
  assert(cause.phrase == "policy");
  assert(mcx::audio_ssrc_field(0x89abcdef).value == Bytes({0x89, 0xab, 0xcd, 0xef, 0, 0}));
  assert(mcx::read_audio_ssrc(mcx::audio_ssrc_field(0x89abcdef)) == 0x89abcdef);
  expect_runtime_error([] { (void)mcx::read_audio_ssrc({14, {1, 2, 3, 4}}); });
  expect_runtime_error([] { (void)mcx::read_audio_ssrc({14, {1, 2, 3, 4, 0, 1}}); });
  expect_runtime_error([] { (void)mcx::encode_floor({mcx::FloorType::Taken, false, 1, {{14, {1, 2, 3, 4}}}}); });
  assert(mcx::read_message_sequence(mcx::message_sequence_field(65535)) == 65535);
  assert(mcx::read_source(mcx::source_field(2)) == 2);
  assert(mcx::read_message_type(mcx::message_type_field(mcx::FloorType::Release)) == mcx::FloorType::Release);

  expect_runtime_error([] { (void)mcx::read_priority({0, {1}}); });
  expect_runtime_error([] { (void)mcx::read_priority({0, {1, 1}}); });
  expect_runtime_error([] { (void)mcx::read_source({10, {0, 4}}); });
  expect_runtime_error([] { (void)mcx::read_message_type({12, {0x1f, 0}}); });
  expect_runtime_error([] { (void)mcx::read_user_id({6, {}}); });
}

//------------------------------------------------------------------------------
// TS 24.380 clause 8.1.2 and clause 8.2.2.1 (table 8.2.2.1-1): truncated packets, a wrong RTCP version,
// padding, payload type or name, a wrong length, an unsupported subtype, an ack bit on a message without one and
// a field running past the packet are refused; oversized fields and a Floor Ack without fields are not encoded.
void test_bounds_and_malformed_packets() {
  const Bytes request{
      0x80, 0xcc, 0x00, 0x03, 0x01, 0x02, 0x03, 0x04, 0x4d, 0x43, 0x50, 0x54, 0x00, 0x02, 0x07, 0x00,
  };
  for (std::size_t size = 0; size < request.size(); ++size) {
    expect_runtime_error([&] { (void)mcx::decode_floor(std::span<const std::uint8_t>(request.data(), size)); });
  }

  auto malformed = request;
  malformed[0] = 0x40; // RTCP version 1
  expect_runtime_error([&] { (void)mcx::decode_floor(malformed); });
  malformed = request;
  malformed[0] = 0xa0; // RTCP padding is forbidden for MCPT messages
  expect_runtime_error([&] { (void)mcx::decode_floor(malformed); });
  malformed = request;
  malformed[1] = 203;
  expect_runtime_error([&] { (void)mcx::decode_floor(malformed); });
  malformed = request;
  malformed[8] = 'X';
  expect_runtime_error([&] { (void)mcx::decode_floor(malformed); });
  malformed = request;
  malformed[3] = 4; // declared length exceeds buffer
  expect_runtime_error([&] { (void)mcx::decode_floor(malformed); });
  malformed = request;
  malformed.push_back(0); // undeclared trailing octet
  expect_runtime_error([&] { (void)mcx::decode_floor(malformed); });
  malformed = request;
  malformed[0] = 0x8c; // subtype 01100: not in table 8.2.2.1-1
  expect_runtime_error([&] { (void)mcx::decode_floor(malformed); });
  malformed = request;
  malformed[0] = 0x90; // Request has no acknowledgement-bit form
  expect_runtime_error([&] { (void)mcx::decode_floor(malformed); });
  malformed = request;
  malformed[13] = 3; // field value runs into missing bytes
  expect_runtime_error([&] { (void)mcx::decode_floor(malformed); });

  expect_runtime_error([] {
    mcx::FloorPacket packet{mcx::FloorType::Request, false, 1, {{0, Bytes(256, 0)}}};
    (void)mcx::encode_floor(packet);
  });
  expect_runtime_error([] {
    mcx::FloorPacket packet{mcx::FloorType::Ack, true, 1, {}};
    (void)mcx::encode_floor(packet);
  });
  expect_runtime_error([] {
    mcx::FloorPacket packet{mcx::FloorType::Ack, false, 1, {}};
    (void)mcx::encode_floor(packet);
  });
  const Bytes empty_ack{
      0x8a, 0xcc, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x4d, 0x43, 0x50, 0x54,
  };
  expect_runtime_error([&] { (void)mcx::decode_floor(empty_ack); });
}

//------------------------------------------------------------------------------
// TS 24.380 clause 8.1.3 (table 8.1.3-2) and clause 8.1.4: a field with ID 192 or above (2-octet length)
// round-trips, and its padding is ignored on receipt.
void test_unknown_extension_field() {
  const Bytes fixture{
      0x84, 0xcc, 0x00, 0x04, 0x01, 0x00, 0x00, 0x01, 0x4d, 0x43,
      0x50, 0x54, 0xc8, 0x00, 0x02, 0xaa, 0xbb, 0x00, 0x00, 0x00,
  };
  expect_packet(fixture, mcx::FloorType::Release, false, 0x01000001, {{200, {0xaa, 0xbb}}});

  auto nonzero_padding = fixture;
  nonzero_padding.back() = 0xff;
  const auto decoded = mcx::decode_floor(nonzero_padding);
  assert((decoded.fields == std::vector<mcx::FloorField>{{200, {0xaa, 0xbb}}}));
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 8.2.14 to 8.2.17 (table 8.2.2.1-1 subtypes 01111, x1110, x1011, 00111) and the fields of
// clauses 8.2.3.17 to 8.2.3.27 (table 8.2.3.1-2 IDs 15 to 25): hand-built Floor Release Multi Talker, multi-talker
// Floor Taken, Queued Floor Requests, Unicast Media Flow Control and Floor Revoke Request round-trip byte for byte;
// the list fields keep their order and pad as clause 8.1.3 does.
void test_multi_talker_and_queue_messages() {
  // Floor Release Multi Talker: User ID "sip:a" (7 octets, padded to 8) and the releasing participant's SSRC.
  const Bytes release_multi{
      0x8f, 0xcc, 0x00, 0x06, 0x00, 0x00, 0x00, 0x01, 'M',  'C',  'P',  'T',  0x06, 0x05,
      's',  'i',  'p',  ':',  'a',  0x00, 0x0e, 0x06, 0x11, 0x22, 0x33, 0x44, 0x00, 0x00,
  };
  expect_packet(release_multi, mcx::FloorType::ReleaseMultiTalker, false, 1,
                {mcx::user_id_field("sip:a"), mcx::audio_ssrc_field(0x11223344)});
  auto with_ack = release_multi;
  with_ack[0] = 0x9f; // 01111 has no x bit
  expect_runtime_error([&] { (void)mcx::decode_floor(with_ack); });
  assert(!mcx::decode_floor_received(with_ack));

  // A multi-talker Floor Taken: List of Granted Users (2 entries, 13 octets: padded to 16), List of SSRCs in the
  // same order, Message Sequence Number and the Floor Indicator I bit (multi-talker).
  const Bytes taken_multi{
      0x82, 0xcc, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x02, 'M',  'C',  'P',  'T',  0x0f, 0x0d, 0x02, 0x05,
      's',  'i',  'p',  ':',  'a',  0x05, 's',  'i',  'p',  ':',  'b',  0x00, 0x10, 0x0a, 0x02, 0x00,
      0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x0b, 0x08, 0x02, 0x00, 0x07, 0x0d, 0x02, 0x00, 0x80,
  };
  const std::vector<mcx::FloorField> taken_fields{
      mcx::uri_list_field(mcx::FloorFieldId::ListOfGrantedUsers, {"sip:a", "sip:b"}), mcx::ssrc_list_field({10, 11}),
      mcx::message_sequence_field(7), mcx::floor_indicator_field(0x0080)};
  expect_packet(taken_multi, mcx::FloorType::Taken, false, 2, taken_fields);
  const auto taken = mcx::decode_floor(taken_multi);
  mcx::validate_on_network_floor(taken); // no Audio SSRC: the List of SSRCs names the talkers
  assert((mcx::read_uri_list(taken.fields[0]) == std::vector<std::string>{"sip:a", "sip:b"}));
  assert((mcx::read_ssrc_list(taken.fields[1]) == std::vector<std::uint32_t>{10, 11}));
  expect_runtime_error([] {
    mcx::validate_on_network_floor({mcx::FloorType::Taken, false, 2, {mcx::message_sequence_field(1)}});
  });

  // Queued Floor Requests (x1110, acknowledgement required): Cancel Request for one queued user, with the
  // requester's Functional Alias and identity (Requested Party's Identity, coded as the User ID).
  const Bytes queued{
      0x9e, 0xcc, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x03, 'M', 'C', 'P', 'T', 0x15, 0x02, 0x00, 0x00, 0x16, 0x07,
      0x01, 0x05, 's',  'i',  'p',  ':',  'q',  0x00, 0x00, 0x00, 0x11, 0x06, 's', 'i', 'p', ':', 'f',  'a',
      0x06, 0x05, 's',  'i',  'p',  ':',  'r',  0x00,
  };
  expect_packet(queued, mcx::FloorType::QueuedFloorRequests, true, 3,
                {mcx::queued_requests_purpose_field(mcx::QueuedRequestsPurpose::CancelRequest),
                 mcx::uri_list_field(mcx::FloorFieldId::ListOfQueuedUsers, {"sip:q"}),
                 mcx::functional_alias_field("sip:fa"), mcx::user_id_field("sip:r")});
  mcx::validate_on_network_floor(mcx::decode_floor(queued));
  assert(mcx::read_queued_requests_purpose(
             mcx::queued_requests_purpose_field(mcx::QueuedRequestsPurpose::CancelNotification)) == 2);
  assert(mcx::read_queued_requests_result(mcx::queued_requests_result_field(255)) == 255);
  assert(mcx::queued_requests_result_field(4).id == 23);
  assert(mcx::read_functional_alias(mcx::functional_alias_field("sip:fa")) == "sip:fa");
  // A Floor Ack for it names Message Type 14 (TS 24.380 clauses 6.2.4.7.6 and 6.2.4.9.15).
  const mcx::FloorPacket ack{mcx::FloorType::Ack, false, 3,
                             {mcx::source_field(0), mcx::message_type_field(mcx::FloorType::QueuedFloorRequests)}};
  assert(mcx::decode_floor(mcx::encode_floor(ack)) == ack);
  assert(mcx::message_type_field(mcx::FloorType::QueuedFloorRequests).value[0] == 14);
  expect_runtime_error([] {
    (void)mcx::encode_floor({mcx::FloorType::Ack,
                             false,
                             3,
                             {mcx::source_field(0), mcx::message_type_field(mcx::FloorType::ReleaseMultiTalker)}});
  });

  // Unicast Media Flow Control (x1011): User ID and the Media Flow Control Indicator, bit A '0' (stop).
  const Bytes flow{
      0x8b, 0xcc, 0x00, 0x05, 0x00, 0x00, 0x00, 0x04, 'M', 'C', 'P', 'T', 0x06, 0x05,
      's',  'i',  'p',  ':',  'u',  0x00, 0x18, 0x02, 0x00, 0x00,
  };
  expect_packet(flow, mcx::FloorType::UnicastMediaFlowControl, false, 4,
                {mcx::user_id_field("sip:u"), mcx::media_flow_control_field(false)});
  assert(mcx::read_media_flow_control(mcx::media_flow_control_field(true)));
  assert(mcx::media_flow_control_field(true).value == Bytes({0x80, 0x00}));
  assert(!mcx::read_media_flow_control(mcx::decode_floor(flow).fields[1]));

  // Floor Revoke Request (00111): Floor Priority, Floor Revoke Request User Identity, the talker's Audio SSRC.
  const Bytes revoke_request{
      0x87, 0xcc, 0x00, 0x07, 0x00, 0x00, 0x00, 0x05, 'M',  'C',  'P',  'T',  0x00, 0x02, 0x05, 0x00,
      0x19, 0x05, 's',  'i',  'p',  ':',  't',  0x00, 0x0e, 0x06, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00,
  };
  expect_packet(revoke_request, mcx::FloorType::RevokeRequest, false, 5,
                {mcx::priority_field(5), mcx::revoke_request_user_field("sip:t"), mcx::audio_ssrc_field(10)});
  assert(mcx::read_revoke_request_user(mcx::decode_floor(revoke_request).fields[1]) == "sip:t");
  expect_runtime_error([] { mcx::validate_on_network_floor({mcx::FloorType::RevokeRequest, false, 5, {}}); });

  // List of Functional Aliases, Location and List of Locations (types of table 8.2.3.21-3).
  const auto aliases = mcx::uri_list_field(mcx::FloorFieldId::ListOfFunctionalAliases, {"sip:fa1", "sip:fa2"});
  assert(aliases.id == 18 && (mcx::read_uri_list(aliases) == std::vector<std::string>{"sip:fa1", "sip:fa2"}));
  const mcx::FloorLocation geo{6, {1, 2, 3, 4, 5, 6}};
  assert(mcx::read_location(mcx::location_field(geo)) == geo);
  assert(mcx::location_field({0, {}}) == mcx::location_not_provided_field());
  const auto locations = mcx::location_list_field({{0, {}}, geo});
  assert(locations.value == Bytes({2, 0, 6, 1, 2, 3, 4, 5, 6}));
  assert((mcx::read_location_list(locations) == std::vector<mcx::FloorLocation>{{0, {}}, geo}));
  expect_runtime_error([] { (void)mcx::location_field({6, {1}}); });
  expect_runtime_error([] { (void)mcx::read_location({19, {9, 1}}); });
  expect_runtime_error([] { (void)mcx::read_location_list({20, {2, 0}}); });
  expect_runtime_error([] { (void)mcx::read_uri_list({15, {2, 1, 'a'}}); });
  expect_runtime_error([] { (void)mcx::read_uri_list({15, {1, 1, 'a', 'b'}}); });
  expect_runtime_error([] { (void)mcx::read_ssrc_list({16, {2, 0, 0, 0, 0, 1}}); });
  expect_runtime_error([] { (void)mcx::uri_list_field(mcx::FloorFieldId::UserId, {"sip:a"}); });
}

//------------------------------------------------------------------------------
// TS 24.380 clause 8.1.4: a received message of an unknown subtype is ignored whole (item 1), a field of an
// unspecified ID is kept for the caller to ignore (item 2) and a syntactically incorrect field is left out (item 3).
void test_received_message_tolerance() {
  const Bytes unknown{
      0x8c, 0xcc, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 'M', 'C', 'P', 'T',
  };
  assert(!mcx::decode_floor_received(unknown));
  // Floor Taken: a List of SSRCs whose count does not match, an unspecified field 30, then the Audio SSRC and
  // Message Sequence Number.
  const Bytes taken{
      0x82, 0xcc, 0x00, 0x08, 0x00, 0x00, 0x00, 0x02, 'M',  'C',  'P',  'T',  0x10, 0x06, 0x02, 0x00,
      0x00, 0x00, 0x00, 0x0a, 0x1e, 0x01, 0xff, 0x00, 0x0e, 0x06, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00,
      0x08, 0x02, 0x00, 0x01,
  };
  expect_runtime_error([&] { (void)mcx::decode_floor(taken); });
  const auto received = mcx::decode_floor_received(taken);
  assert(received && received->type == mcx::FloorType::Taken);
  assert(received->fields.size() == 3 && received->fields[0].id == 30);
  assert(!mcx::find_floor_field(*received, mcx::FloorFieldId::ListOfSsrcs));
  assert(mcx::read_audio_ssrc(*mcx::find_floor_field(*received, mcx::FloorFieldId::AudioSsrc)) == 10);
  mcx::validate_on_network_floor(*received);
  // The RTCP framing itself is still checked.
  auto wrong_name = unknown;
  wrong_name[8] = 'X';
  expect_runtime_error([&] { (void)mcx::decode_floor_received(wrong_name); });
}

//------------------------------------------------------------------------------
// Checks one notice from the floor arbitrator: its kind, recipient, participant and reject cause.
void assert_notice(const mcx::FloorNotice &notice, mcx::FloorNoticeKind kind, std::string recipient,
                   std::string participant, std::uint16_t cause = 0) {
  assert(notice.kind == kind);
  assert(notice.recipient == recipient);
  assert(notice.participant == participant);
  assert(notice.reject_cause == cause);
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 8.2.3.5 to 8.2.3.7, 8.2.3.9, 8.2.3.11, 8.2.3.15 and 8.2.3.21: the on-network fields
// (Queue Info, Granted Party's Identity, Permission to Request the Floor, Queue Size, Queued User ID, Floor
// Indicator, Location); a Floor Taken (clause 8.2.9) byte for byte; the Message Sequence Number (clause 8.2.3.10)
// tracker with wraparound; and the retransmission of an ack-required message until the matching Floor Ack
// (clause 8.2.13) arrives.
void test_on_network_fields_and_reliability() {
  // TS 24.380 clauses 8.2.3.5 to 8.2.3.7 and clause 8.2.3.15: fixed hand-derived field octets.
  assert((mcx::granted_party_identity_field("sip:a@b") == mcx::FloorField{4, {'s', 'i', 'p', ':', 'a', '@', 'b'}}));
  assert(mcx::read_granted_party_identity(mcx::granted_party_identity_field("sip:a@b")) == "sip:a@b");
  assert((mcx::permission_to_request_field(true) == mcx::FloorField{5, {0, 1}}));
  assert(!mcx::read_permission_to_request({5, {0, 0}}));
  expect_runtime_error([] { (void)mcx::read_permission_to_request({5, {0, 2}}); });
  assert((mcx::floor_indicator_field(0x8000) == mcx::FloorField{13, {0x80, 0}}));
  assert(mcx::read_floor_indicator({13, {0x84, 0}}) == 0x8400);
  assert((mcx::location_not_provided_field() == mcx::FloorField{19, {0}}));
  assert((mcx::queue_info_field(254, 7) == mcx::FloorField{3, {254, 7}}));
  assert(mcx::read_queue_info({3, {255, 7}}).position == 255);
  expect_runtime_error([] { (void)mcx::encode_floor({mcx::FloorType::Request, false, 1, {{13, {1}}}}); });
  mcx::FloorPacket taken{mcx::FloorType::Taken,
                         true,
                         8,
                         {mcx::granted_party_identity_field("sip:a@b"), mcx::permission_to_request_field(true),
                          mcx::message_sequence_field(65535), mcx::audio_ssrc_field(9)}};
  mcx::validate_on_network_floor(taken);
  const Bytes literal_taken{
      0x92, 0xcc, 0x00, 0x09, 0, 0, 0, 8, 'M', 'C', 'P',  'T',  4,  7, 's', 'i', 'p', ':', 'a', '@',
      'b',  0,    0,    0,    5, 2, 0, 1, 8,   2,   0xff, 0xff, 14, 6, 0,   0,   0,   9,   0,   0,
  };
  assert(mcx::encode_floor(taken) == literal_taken);
  assert(mcx::decode_floor(literal_taken) == taken);
  assert((mcx::queue_size_field(258) == mcx::FloorField{7, {1, 2}}));
  assert(mcx::read_queue_size({7, {1, 2}}) == 258);
  assert(mcx::read_queued_user_id(mcx::queued_user_id_field("sip:a@b")) == "sip:a@b");
  expect_runtime_error([] { (void)mcx::floor_indicator_field(0xc000); });
  expect_runtime_error([] { (void)mcx::floor_indicator_field(0x8001); });
  expect_runtime_error([] { (void)mcx::FloorAckRetry(1, 2, 0, 0); });
  auto missing = taken;
  missing.fields.pop_back();
  expect_runtime_error([&] { mcx::validate_on_network_floor(missing); });
  missing = taken;
  missing.fields.push_back(mcx::message_sequence_field(0));
  expect_runtime_error([&] { mcx::validate_on_network_floor(missing); });
  mcx::FloorSequenceTracker sequence;
  assert(sequence.accept(taken));
  assert(!sequence.accept(taken));
  mcx::FloorPacket idle{mcx::FloorType::Idle, true, 8, {mcx::message_sequence_field(0)}};
  assert(sequence.accept(idle));   // wraparound, same stream across Taken and Idle
  assert(!sequence.accept(taken)); // stale state must not restore a former talker
  mcx::FloorAckRetry retry(7, 8, 2, 100, 3);
  idle.ssrc = 7;
  retry.send(idle, 0);
  assert(retry.pending() == 1);
  assert(retry.tick(99).empty());
  assert(retry.tick(100) == std::vector<mcx::FloorPacket>{idle});
  mcx::FloorPacket ack{
      mcx::FloorType::Ack, false, 8, {mcx::source_field(2), mcx::message_type_field(mcx::FloorType::Idle)}};
  auto forged = ack;
  forged.ssrc = 9;
  assert(!retry.receive(forged));
  forged = ack;
  forged.fields[0] = mcx::source_field(0);
  assert(!retry.receive(forged));
  forged = ack;
  forged.fields[1] = mcx::message_type_field(mcx::FloorType::Taken);
  assert(!retry.receive(forged));
  assert(retry.receive(ack));
  assert(retry.pending() == 0);
  assert(retry.tick(200).empty());
  retry.send(idle, 300);
  assert(retry.tick(400).size() == 1);
  assert(retry.tick(500).size() == 1);
  assert(retry.tick(600).empty());
  assert(retry.pending() == 0);
  assert(retry.take_failed() == std::vector<mcx::FloorType>{mcx::FloorType::Idle});
  assert(retry.take_failed().empty());
  retry.send(idle, 700);
  retry.cancel(mcx::FloorType::Idle);
  assert(retry.pending() == 0);
  assert(retry.tick(800).empty());
  idle.ack_required = false;
  retry.send(idle, 900);
  assert(retry.pending() == 0);
  sequence.reset();
  assert(sequence.accept(taken));
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.3.3 (Floor Request in 'G: Floor Idle'), clause 6.3.4.4.8 (Floor Request while taken:
// Floor Deny, clause 8.2.6.2 cause #1 or cause #255), clause 6.3.4.4.6 (Floor Release) and clause 6.3.4.4.4
// (timer T2 (Stop talking) expired): grants, Floor Taken, denials, idle and revoke notices to every participant.
void test_arbitration() {
  // The call-handling core holds the arbitrator as a MediaPlaneController.
  {
    std::unique_ptr<mcx::MediaPlaneController> control =
        std::make_unique<mcx::FloorArbitrator>(std::vector<std::string>{"alice", "bob"}, 1000);
    const auto grant = control->request("alice", 100);
    assert(grant.size() == 2);
    assert_notice(grant[0], mcx::FloorNoticeKind::Granted, "alice", "alice");
    assert(control->owner() == std::optional<std::string>{"alice"} && control->state() == mcx::FloorState::Taken);
    control->release("alice", 200);
    assert(!control->owner().has_value());
  }
  mcx::FloorArbitrator floor({"carol", "alice", "bob", "alice"}, 1000);
  assert(!floor.owner().has_value());
  assert(floor.is_authorized("alice"));

  const auto grant = floor.request("alice", 100);
  assert(grant.size() == 3);
  assert_notice(grant[0], mcx::FloorNoticeKind::Granted, "alice", "alice");
  assert_notice(grant[1], mcx::FloorNoticeKind::Taken, "bob", "alice");
  assert_notice(grant[2], mcx::FloorNoticeKind::Taken, "carol", "alice");
  assert(floor.owner() == std::optional<std::string>{"alice"});

  assert(floor.request("alice", 200).empty()); // duplicate is idempotent
  const auto denied = floor.request("bob", 300);
  assert(denied.size() == 1);
  assert_notice(denied[0], mcx::FloorNoticeKind::Denied, "bob", "alice", 1);
  const auto unauthorized = floor.request("mallory", 400);
  assert(unauthorized.size() == 1);
  assert_notice(unauthorized[0], mcx::FloorNoticeKind::Denied, "mallory", "alice", 255);

  assert(floor.release("bob", 500).empty());
  assert(floor.owner() == std::optional<std::string>{"alice"});
  const auto idle = floor.release("alice", 600);
  assert(idle.size() == 3);
  assert_notice(idle[0], mcx::FloorNoticeKind::Idle, "alice", "");
  assert_notice(idle[1], mcx::FloorNoticeKind::Idle, "bob", "");
  assert_notice(idle[2], mcx::FloorNoticeKind::Idle, "carol", "");
  assert(!floor.owner().has_value());

  // TS 24.380 clause 6.3.4.4.5: T2 starts with the first RTP packet, not with the grant; clause 6.3.4.4.4: its
  // expiry revokes with cause #2 (Media burst too long).
  (void)floor.request("bob", 1000);
  assert(floor.tick(2500).empty());
  floor.media_received("bob", 2500);
  assert(floor.tick(3499).empty());
  const auto timeout = floor.tick(3500);
  assert(timeout.size() == 4);
  assert_notice(timeout[0], mcx::FloorNoticeKind::Revoke, "bob", "bob", 2);
  assert_notice(timeout[1], mcx::FloorNoticeKind::Idle, "alice", "");
  assert_notice(timeout[2], mcx::FloorNoticeKind::Idle, "bob", "");
  assert_notice(timeout[3], mcx::FloorNoticeKind::Idle, "carol", "");
  assert(!floor.owner().has_value());
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.4 (timer T2 expired: Floor Revoke, clause 8.2.10.2 cause #2), clause 6.3.4.5
// ('G: pending Floor Revoke', with the Floor Revoke repeated on timer T8, clause 6.3.5.6.3), clause 6.3.4.5.5
// (timer T3 (Stop talking grace) expired: the queued request with the highest priority is granted), clause
// 6.3.4.4.8 (queued Floor Request, Floor Queue Position Info) and clause 6.3.4.4.3 and clause 6.3.4.5.6 (timer T1
// (End of RTP media) expired).
void test_timed_arbitration_and_queue() {
  mcx::FloorArbitratorOptions options;
  options.max_talk_ms = 1000;
  options.media_idle_ms = 4000;
  options.revoke_grace_ms = 500;
  options.revoke_retry_ms = 200;
  options.queue_enabled = true;
  mcx::FloorArbitrator floor({"a", "b", "c", "d"}, options);
  (void)floor.request("a", 0, 3);
  assert(floor.tick(1000).empty()); // T2 starts on first media, not grant
  floor.media_received("a", 1000);
  assert(floor.request("b", 1100, 3, true)[0].kind == mcx::FloorNoticeKind::QueuePosition);
  assert(floor.request("c", 1200, 9, true)[0].queue_position == 1);
  assert(floor.queue_position("b").queue_position == 2);
  assert(floor.request("d", 1300, 7, false)[0].kind == mcx::FloorNoticeKind::Denied);
  assert(floor.tick(1999).empty());
  const auto revoke = floor.tick(2000);
  assert(revoke.size() == 1 && revoke[0].kind == mcx::FloorNoticeKind::Revoke);
  assert(revoke[0].reject_cause == 2);
  assert(floor.state() == mcx::FloorState::PendingRevoke);
  assert(floor.owner() == "a"); // media may continue during grace
  assert(floor.tick(2199).empty());
  assert(floor.tick(2200)[0].kind == mcx::FloorNoticeKind::Revoke);
  const auto next = floor.tick(2500);
  assert(next[0].kind == mcx::FloorNoticeKind::Granted);
  assert(next[0].recipient == "c" && next[0].priority == 9);
  assert(floor.owner() == "c");
  (void)floor.release("b", 2600); // queued user cancels its request
  assert(floor.queue_position("b").queue_position == 254);
  assert(floor.tick(6499)[0].kind == mcx::FloorNoticeKind::Granted);
  const auto no_media = floor.tick(6500);
  assert(no_media[0].kind == mcx::FloorNoticeKind::Idle);
  assert(floor.state() == mcx::FloorState::Idle);
  (void)floor.request("a", 7000);
  floor.media_received("a", 7100);
  (void)floor.tick(8100);
  assert(floor.release("a", 8200)[0].kind == mcx::FloorNoticeKind::Idle);
  assert(floor.tick(9000).empty());
  // End-of-media supervision remains active during stop-talking grace.
  options.media_idle_ms = 300;
  options.max_talk_ms = 100;
  mcx::FloorArbitrator silent({"a", "b"}, options);
  (void)silent.request("a", 0);
  silent.media_received("a", 0);
  assert(silent.tick(100)[0].kind == mcx::FloorNoticeKind::Revoke);
  silent.media_received("a", 150);
  assert(silent.tick(450)[0].kind == mcx::FloorNoticeKind::Idle);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.5.4.4 with TS 24.484 clause 8.4.2.7: once the queue holds <floor-control-queue>/<depth>
// requests, a further one is denied with cause #7 (Queue full); a free place takes a request again.
void test_queue_depth() {
  mcx::FloorArbitratorOptions options;
  options.queue_enabled = true;
  options.queue_depth = 1;
  mcx::FloorArbitrator floor({"a", "b", "c"}, options);
  (void)floor.request("a", 0, 3);
  assert(floor.request("b", 100, 3, true)[0].kind == mcx::FloorNoticeKind::QueuePosition);
  const auto full = floor.request("c", 200, 3, true);
  assert(full.size() == 1 && full[0].kind == mcx::FloorNoticeKind::Denied && full[0].reject_cause == 7);
  (void)floor.release("b", 300); // b leaves the queue
  assert(floor.request("c", 400, 3, true)[0].kind == mcx::FloorNoticeKind::QueuePosition);
  // A depth above 253 is held to 253 (Queue Position Info 254 and 255 are reserved).
  options.queue_depth = 1000;
  std::vector<std::string> many{"owner"};
  for (int index = 0; index < 255; ++index) many.push_back("p" + std::to_string(index));
  mcx::FloorArbitrator large(many, options);
  (void)large.request("owner", 0, 3);
  for (int index = 0; index < 253; ++index)
    assert(large.request("p" + std::to_string(index), 1, 3, true)[0].kind == mcx::FloorNoticeKind::QueuePosition);
  assert(large.request("p253", 2, 3, true)[0].reject_cause == 7);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.9 and clause 6.3.4.4.10: the Floor Granted to a queued participant is repeated on
// timer T20 (Floor Granted) up to counter C20; then timer T1 (clause 6.3.4.4.3) moves on to the next queued
// participant, whose first RTP media stops T20.
void test_queued_grant_retransmission() {
  mcx::FloorArbitratorOptions options;
  options.queue_enabled = true;
  options.grant_retry_ms = 100;
  options.max_grant_transmissions = 3;
  options.media_idle_ms = 500;
  mcx::FloorArbitrator floor({"a", "b", "c"}, options);
  (void)floor.request("a", 0);
  (void)floor.request("b", 1, 7, true);
  (void)floor.request("c", 2, 4, true);
  (void)floor.release("a", 10);
  assert(floor.awaiting_grant_media());
  assert(floor.tick(109).empty());
  const auto repeat = floor.tick(110);
  assert(repeat.size() == 1 && repeat[0].kind == mcx::FloorNoticeKind::Granted);
  assert(repeat[0].recipient == "b" && repeat[0].priority == 7);
  assert(floor.tick(210).size() == 1);
  assert(floor.tick(310).empty());
  assert(floor.owner() == "b");      // C20 exhaustion alone does not free floor
  const auto next = floor.tick(510); // T1 advances queued participant
  assert(next[0].kind == mcx::FloorNoticeKind::Granted && next[0].recipient == "c");
  floor.media_received("c", 520);
  assert(!floor.awaiting_grant_media());
  assert(floor.tick(610).empty()); // first RTP stops T20
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.2.4.4.5 and clause 6.2.4.4.6 (timer T101 (Floor Request) expired, N times), clause
// 6.2.4.4.9 (Floor Queue Position Info: 'U: queued'), clause 6.2.4.9.9 to clause 6.2.4.9.11 (timer T104 (Floor
// Queue Position Request)), clause 6.2.4.9.4, clause 6.2.4.9.12 and clause 6.2.4.9.13 (queued Floor Granted, user
// accept and timer T132 (Queued granted user action)), clause 6.2.4.6.2 and clause 6.2.4.6.3 (timer T100 (Floor
// Release)) and clause 6.2.4.3.6 (timer T103 (End of RTP media)).
void test_participant_timers() {
  mcx::FloorParticipantTimerOptions options{100, 100, 100, 300, 200, 3};
  mcx::FloorParticipantTimers timers(options);
  mcx::FloorPacket request{mcx::FloorType::Request, false, 7, {}};
  timers.send(request, 0);
  assert(timers.state() == mcx::FloorParticipantState::PendingRequest);
  assert(timers.tick(100) == std::vector<mcx::FloorPacket>{request});
  assert(timers.tick(200).size() == 1);
  assert(timers.tick(300).empty());
  assert(timers.state() == mcx::FloorParticipantState::NoPermission);
  assert(timers.take_failed() == std::vector<mcx::FloorType>{mcx::FloorType::Request});
  timers.send(request, 400);
  mcx::FloorPacket queue{mcx::FloorType::QueuePositionInfo, true, 8, {mcx::queue_info_field(1, 3)}};
  timers.receive(queue, 410);
  assert(timers.state() == mcx::FloorParticipantState::Queued);
  assert(timers.tick(500).empty());
  const mcx::FloorPacket query{mcx::FloorType::QueuePositionRequest, false, 7, {}};
  timers.send(query, 510);
  assert(timers.tick(610) == std::vector<mcx::FloorPacket>{query});
  timers.receive(queue, 620);
  assert(timers.tick(710).empty());
  mcx::FloorPacket granted{
      mcx::FloorType::Granted, true, 8, {mcx::duration_field(30), mcx::priority_field(3), mcx::audio_ssrc_field(9)}};
  timers.receive(granted, 800);
  assert(timers.awaiting_user_confirmation());
  assert(timers.confirm_queued_grant());
  assert(timers.state() == mcx::FloorParticipantState::HasPermission);
  assert(timers.tick(1000).empty());
  mcx::FloorPacket release{mcx::FloorType::Release, true, 7, {}};
  timers.send(release, 1100);
  assert(timers.tick(1200) == std::vector<mcx::FloorPacket>{release});
  mcx::FloorPacket idle{mcx::FloorType::Idle, true, 8, {mcx::message_sequence_field(1)}};
  timers.receive(idle, 1210);
  assert(timers.tick(1300).empty());
  timers.media_received(1400);
  assert(timers.remote_media_active());
  (void)timers.tick(1700);
  assert(!timers.remote_media_active());
  timers.send(request, 1800);
  timers.receive(queue, 1810);
  timers.receive(granted, 1820);
  timers.receive(granted, 1900); // repeated grant must not reset T132
  const auto abandoned = timers.tick(2020);
  assert(abandoned.size() == 1 && abandoned[0].type == mcx::FloorType::Release);
  assert(abandoned[0].ssrc == 7);
  assert(timers.state() == mcx::FloorParticipantState::NoPermission);
  assert(timers.tick(2120).empty());
  timers.send(request, 2200);
  timers.receive(queue, 2210);
  timers.send(query, 2220);
  assert(timers.tick(2320).size() == 1);
  assert(timers.tick(2420).size() == 1);
  const auto query_timeout = timers.tick(2520);
  assert(query_timeout.size() == 1 && query_timeout[0].type == mcx::FloorType::Release);
  assert(timers.state() == mcx::FloorParticipantState::PendingRelease);
  assert(timers.take_failed() == std::vector<mcx::FloorType>{mcx::FloorType::QueuePositionRequest});
  assert(timers.tick(2620).size() == 1);
  assert(timers.tick(2720).size() == 1);
  assert(timers.tick(2820).empty());
  assert(timers.state() == mcx::FloorParticipantState::NoPermission);
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.2.4.3.7 to 6.2.4.3.10, 6.2.4.4.10, 6.2.4.6.9, 6.2.4.7.4 to 6.2.4.7.6, 6.2.4.9.14 and
// 6.2.4.9.15: the participant's multi-talker and queue cancellation transitions, T134, Unicast Media Flow Control
// and Floor Revoke Request in 'U: has no permission' only; table 11.2.1-1: C100, C101 and C104 one by one.
void test_participant_multi_talker_and_queue_cancel() {
  mcx::FloorParticipantTimerOptions options{100, 100, 100, 300, 200, 3};
  options.queued_requests_ms = 500;
  options.request_transmissions = 2;
  options.release_transmissions = 4;
  mcx::FloorParticipantTimers timers(options);
  timers.set_user_id("sip:me");
  const mcx::FloorPacket stop{mcx::FloorType::UnicastMediaFlowControl, false, 7,
                              {mcx::user_id_field("sip:me"), mcx::media_flow_control_field(false)}};
  timers.send(stop, 0);
  assert(timers.state() == mcx::FloorParticipantState::NoPermission);
  const mcx::FloorPacket revoke{mcx::FloorType::RevokeRequest, false, 7, {mcx::revoke_request_user_field("sip:t")}};
  timers.send(revoke, 0);
  assert(timers.state() == mcx::FloorParticipantState::NoPermission && timers.tick(1000).empty());

  // Floor Release Multi Talker of another talker: no change in 'U: has no permission' and 'U: pending Request'.
  const mcx::FloorPacket other_released{mcx::FloorType::ReleaseMultiTalker, false, 8, {mcx::user_id_field("sip:b")}};
  timers.receive(other_released, 1000);
  assert(timers.state() == mcx::FloorParticipantState::NoPermission);
  const mcx::FloorPacket request{mcx::FloorType::Request, false, 7, {}};
  timers.send(request, 1000);
  expect_runtime_error([&] { timers.send(stop, 1000); });
  timers.receive(other_released, 1010);
  assert(timers.state() == mcx::FloorParticipantState::PendingRequest);
  assert(timers.tick(1100).size() == 1); // C101 limit 2: one retransmission
  assert(timers.tick(1200).empty() && timers.state() == mcx::FloorParticipantState::NoPermission);
  assert(timers.take_failed() == std::vector<mcx::FloorType>{mcx::FloorType::Request});

  // 'U: pending Release': another talker's release keeps the state, this participant's own ends it.
  const mcx::FloorPacket release{mcx::FloorType::Release, false, 7, {}};
  timers.send(release, 2000);
  timers.receive(other_released, 2010);
  assert(timers.state() == mcx::FloorParticipantState::PendingRelease);
  for (std::uint64_t at = 2100; at <= 2400; at += 100) assert(timers.tick(at).size() == (at < 2400 ? 1u : 0u));
  assert(timers.state() == mcx::FloorParticipantState::NoPermission); // C100 limit 4: three retransmissions
  (void)timers.take_failed();
  timers.send(release, 2500);
  timers.receive({mcx::FloorType::ReleaseMultiTalker, false, 8, {mcx::user_id_field("sip:me")}}, 2510);
  assert(timers.state() == mcx::FloorParticipantState::NoPermission && timers.tick(2600).empty());

  // Queued Floor Requests: a Cancel Request starts T134 in any state; the Cancel Result stops it; its expiry is
  // reported and changes no state.
  const mcx::FloorPacket cancel{mcx::FloorType::QueuedFloorRequests, false, 7,
                                {mcx::queued_requests_purpose_field(mcx::QueuedRequestsPurpose::CancelRequest)}};
  timers.send(cancel, 3000);
  assert(timers.queued_requests_pending());
  timers.receive({mcx::FloorType::QueuedFloorRequests, true, 8,
                  {mcx::queued_requests_purpose_field(mcx::QueuedRequestsPurpose::CancelResult),
                   mcx::queued_requests_result_field(0)}},
                 3100);
  assert(!timers.queued_requests_pending() && timers.tick(3600).empty() && timers.take_failed().empty());
  timers.send(cancel, 4000);
  assert(timers.tick(4499).empty());
  assert(timers.tick(4500).empty() && !timers.queued_requests_pending());
  assert(timers.take_failed() == std::vector<mcx::FloorType>{mcx::FloorType::QueuedFloorRequests});
  assert(timers.state() == mcx::FloorParticipantState::NoPermission);
  expect_runtime_error([&] {
    timers.send({mcx::FloorType::QueuedFloorRequests, false, 7,
                 {mcx::queued_requests_purpose_field(mcx::QueuedRequestsPurpose::CancelNotification)}},
                4600);
  });

  // 'U: queued': Floor Release Multi Talker keeps it; a Cancel Notification stops T104, enters 'U: has no permission'.
  timers.send(request, 5000);
  timers.receive({mcx::FloorType::QueuePositionInfo, false, 8, {mcx::queue_info_field(1, 0)}}, 5010);
  assert(timers.state() == mcx::FloorParticipantState::Queued);
  timers.receive(other_released, 5020);
  assert(timers.state() == mcx::FloorParticipantState::Queued);
  timers.send({mcx::FloorType::QueuePositionRequest, false, 7, {}}, 5030);
  timers.receive({mcx::FloorType::QueuedFloorRequests, false, 8,
                  {mcx::queued_requests_purpose_field(mcx::QueuedRequestsPurpose::CancelNotification),
                   mcx::user_id_field("sip:dispatcher")}},
                 5040);
  assert(timers.state() == mcx::FloorParticipantState::NoPermission);
  assert(timers.tick(5200).empty() && timers.take_failed().empty());
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.2.4.6.4 steps 5 and 6: in a session initiated as a broadcast group call, the Floor Idle in
// 'U: pending Release' enters 'Releasing' (the media transmission is completed), unless its A-bit is set; a
// session that is not a broadcast group call enters 'U: has no permission'.
void test_participant_broadcast_release() {
  mcx::FloorParticipantTimerOptions options;
  options.broadcast = true;
  mcx::FloorParticipantTimers broadcast(options);
  const mcx::FloorPacket release{mcx::FloorType::Release, false, 7, {}};
  broadcast.send(release, 0);
  const auto idle = [](std::uint16_t indicator) {
    return mcx::FloorPacket{
        mcx::FloorType::Idle, false, 8, {mcx::message_sequence_field(1), mcx::floor_indicator_field(indicator)}};
  };
  broadcast.receive(idle(0x4000), 10);
  assert(broadcast.state() == mcx::FloorParticipantState::Releasing);
  assert(broadcast.tick(5000).empty());
  expect_runtime_error([&] { broadcast.send(release, 5000); });

  mcx::FloorParticipantTimers normal_bit(options);
  normal_bit.send(release, 0);
  normal_bit.receive(idle(0x8000), 10);
  assert(normal_bit.state() == mcx::FloorParticipantState::NoPermission);

  mcx::FloorParticipantTimers group;
  group.send(release, 0);
  group.receive({mcx::FloorType::Idle, false, 8, {mcx::message_sequence_field(1)}}, 10);
  assert(group.state() == mcx::FloorParticipantState::NoPermission);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.2.4.6: in 'U: pending Release' a delayed Floor Granted does not regain the floor
// (clause 6.2.4.6.8), a Floor Ack does not end the state, and Floor Taken ends it (clause 6.2.4.6.5).
void test_release_state_reordering() {
  mcx::FloorParticipantTimers timers({100, 100, 100, 300, 200, 3});
  const mcx::FloorPacket request{mcx::FloorType::Request, false, 7, {}};
  const mcx::FloorPacket granted{
      mcx::FloorType::Granted, true, 8, {mcx::duration_field(30), mcx::priority_field(0), mcx::audio_ssrc_field(9)}};
  const mcx::FloorPacket release{mcx::FloorType::Release, true, 7, {}};
  const mcx::FloorPacket ack{
      mcx::FloorType::Ack, false, 8, {mcx::source_field(2), mcx::message_type_field(mcx::FloorType::Release)}};
  const mcx::FloorPacket taken{
      mcx::FloorType::Taken, true, 8, {mcx::message_sequence_field(2), mcx::audio_ssrc_field(10)}};
  timers.send(request, 0);
  timers.receive(granted, 10);
  timers.send(release, 20);
  timers.receive(granted, 30); // TS 24.380 clause 6.2.4.6.8: delayed Granted does not regain floor
  assert(timers.state() == mcx::FloorParticipantState::PendingRelease);
  timers.receive(ack, 40); // ACK policy does not replace a server state indication
  assert(timers.tick(120) == std::vector<mcx::FloorPacket>{release});
  timers.receive(taken, 130); // TS 24.380 clause 6.2.4.6.5 resolves queued/nonowner cancellation
  assert(timers.state() == mcx::FloorParticipantState::NoPermission);
  assert(timers.tick(220).empty());
  timers.receive(granted, 230); // unsolicited stale grant remains ignored
  assert(timers.state() == mcx::FloorParticipantState::NoPermission);
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.4: the terminating client of a remotely initiated ambient listening call, which the
// originator's implicit request asks the floor to be granted to, waits in 'U: pending Request' without sending or
// repeating a Floor Request, and enters 'U: has permission' on Floor Granted (TS 24.380 clause 6.2.4.4.2).
void test_implicit_grant() {
  mcx::FloorParticipantTimers timers({100, 100, 100, 300, 200, 3});
  const mcx::FloorPacket granted{
      mcx::FloorType::Granted, true, 8, {mcx::duration_field(30), mcx::priority_field(0), mcx::audio_ssrc_field(9)}};
  timers.expect_implicit_grant(); // TS 24.379 clause 6.4: no Floor Request is sent
  assert(timers.state() == mcx::FloorParticipantState::PendingRequest);
  assert(timers.tick(1000).empty()); // nothing to retransmit
  assert(timers.take_failed().empty());
  timers.receive(granted, 1010);
  assert(timers.state() == mcx::FloorParticipantState::HasPermission);
  bool refused = false;
  try {
    timers.expect_implicit_grant();
  } catch (const std::runtime_error &) {
    refused = true;
  }
  assert(refused);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.2.4.2.2 step 4: once the 200 (OK) accepts the implicit floor request the participant enters
// 'U: pending Request' with T101 started and C101 at 1, sending nothing; T101 expiry sends the Floor Request
// (clause 6.2.4.4.5), the C101-th expiry enters 'U: has no permission' with the request reported failed (clause
// 6.2.4.4.6); Floor Granted (clause 6.2.4.4.2), Floor Deny (clause 6.2.4.4.4) and Floor Queue Position Info (clause
// 6.2.4.4.9) end the state as for an explicit request.
void test_implicit_request_t101() {
  const mcx::FloorPacket request{mcx::FloorType::Request, false, 7, {mcx::floor_indicator_field(0x1000)}};
  const mcx::FloorPacket granted{
      mcx::FloorType::Granted, true, 8, {mcx::duration_field(30), mcx::priority_field(0), mcx::audio_ssrc_field(9)}};
  {
    mcx::FloorParticipantTimers timers({100, 100, 100, 300, 200, 3});
    timers.expect_implicit_grant(request, 0);
    assert(timers.state() == mcx::FloorParticipantState::PendingRequest);
    assert(timers.tick(99).empty());                                    // T101 running, nothing sent at the 200 (OK)
    assert(timers.tick(100) == std::vector<mcx::FloorPacket>{request}); // C101 = 2
    assert(timers.tick(150).empty());
    assert(timers.tick(200) == std::vector<mcx::FloorPacket>{request}); // C101 = 3
    assert(timers.state() == mcx::FloorParticipantState::PendingRequest);
    assert(timers.tick(300).empty()); // expired by the upper limit of C101
    assert(timers.state() == mcx::FloorParticipantState::NoPermission);
    assert(timers.take_failed() == std::vector<mcx::FloorType>{mcx::FloorType::Request});
  }
  {
    mcx::FloorParticipantTimers timers({100, 100, 100, 300, 200, 3});
    timers.expect_implicit_grant(request, 0);
    timers.receive(granted, 50);
    assert(timers.state() == mcx::FloorParticipantState::HasPermission);
    assert(timers.tick(500).empty()); // T101 stopped
    assert(timers.take_failed().empty());
  }
  {
    mcx::FloorParticipantTimers timers({100, 100, 100, 300, 200, 3});
    timers.expect_implicit_grant(request, 0);
    timers.receive({mcx::FloorType::Deny, true, 8, {mcx::reject_cause_field(1)}}, 50);
    assert(timers.state() == mcx::FloorParticipantState::NoPermission);
    assert(timers.tick(500).empty());
  }
  {
    mcx::FloorParticipantTimers timers({100, 100, 100, 300, 200, 3});
    timers.expect_implicit_grant(request, 0);
    timers.receive({mcx::FloorType::QueuePositionInfo, true, 8, {mcx::queue_info_field(1, 3)}}, 50);
    assert(timers.state() == mcx::FloorParticipantState::Queued);
    assert(timers.tick(500).empty());
  }
  {
    mcx::FloorParticipantTimers timers({100, 100, 100, 300, 200, 3});
    bool refused = false;
    try {
      timers.expect_implicit_grant({mcx::FloorType::Release, true, 7, {}}, 0); // not a Floor Request
    } catch (const std::runtime_error &) {
      refused = true;
    }
    assert(refused && timers.state() == mcx::FloorParticipantState::NoPermission);
  }
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.3.4: the Floor Idle is repeated on timer T7 (Floor Idle) up to counter C7, also
// after a Floor Release returns the floor to 'G: Floor Idle'.
void test_idle_retransmissions() {
  mcx::FloorArbitratorOptions options;
  assert(options.revoke_grace_ms == 3000);
  options.idle_retry_ms = 100;
  options.max_idle_transmissions = 3;
  mcx::FloorArbitrator floor({"a", "b"}, options);
  floor.start_idle(0); // caller sent the initial Idle while admitting the call
  assert(floor.tick(99).empty());
  assert(floor.tick(100).size() == 2);
  assert(floor.tick(200).size() == 2);
  assert(floor.tick(300).empty());
  (void)floor.request("a", 400);
  assert(floor.tick(500).empty());
  (void)floor.release("a", 600); // returned Idle counts as the first transmission
  assert(floor.tick(700).size() == 2);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.5.2.2: a participant joining an ongoing call gets Floor Idle, or Floor Taken naming
// the current talker; a participant removed from the call loses its queued request.
void test_dynamic_authorization() {
  mcx::FloorArbitratorOptions options;
  options.queue_enabled = true;
  mcx::FloorArbitrator floor({"a", "b"}, options);
  const auto idle = floor.add("c");
  assert(idle.size() == 1);
  assert_notice(idle[0], mcx::FloorNoticeKind::Idle, "c", "");
  assert(floor.add("c").empty());
  assert(floor.is_authorized("c"));
  expect_runtime_error([&] { (void)floor.add(""); });
  (void)floor.request("a", 0, 7);
  (void)floor.request("b", 1, 3, true);
  const auto taken = floor.add("d");
  assert(taken.size() == 1);
  assert_notice(taken[0], mcx::FloorNoticeKind::Taken, "d", "a");
  assert(taken[0].priority == 7);
  assert(floor.owner() == "a");
  assert(floor.queue_position("b").queue_position == 1);
  assert(floor.request("d", 2, 2, true)[0].queue_position == 2);
  const auto next = floor.release("a", 3);
  assert(next[0].recipient == "b");
  assert(floor.owner() == "b");
  (void)floor.remove("d", 4);
  assert(!floor.is_authorized("d"));
  assert(floor.queue_position("d").queue_position == 254);
  assert(floor.owner() == "b");
  (void)floor.add("d");
  (void)floor.release("b", 5);
  assert(floor.request("d", 6)[0].kind == mcx::FloorNoticeKind::Granted);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.7: a Floor Request with pre-emptive priority revokes the current talker
// (Floor Revoke, clause 8.2.10.2 cause #4) and is granted after the grace period; an equal or lower priority is
// denied.
void test_preemptive_floor_request() {
  mcx::FloorArbitratorOptions options;
  options.queue_enabled = false;
  options.revoke_grace_ms = 300;
  options.revoke_retry_ms = 100;
  options.media_idle_ms = 10000;
  mcx::FloorArbitrator floor({"alice", "bob", "carol"}, options);
  (void)floor.request("alice", 0, 5);
  floor.media_received("alice", 1);
  auto preempt = floor.request("bob", 10, 8, false, true);
  assert(preempt.size() == 1);
  assert(preempt[0].kind == mcx::FloorNoticeKind::Revoke && preempt[0].recipient == "alice" &&
         preempt[0].reject_cause == 4);
  assert(floor.owner() == "alice" && floor.state() == mcx::FloorState::PendingRevoke);
  auto retry = floor.tick(110);
  assert(retry.size() == 1 && retry[0].kind == mcx::FloorNoticeKind::Revoke && retry[0].reject_cause == 4);
  auto granted = floor.tick(310);
  assert(granted[0].kind == mcx::FloorNoticeKind::Granted && granted[0].recipient == "bob");
  assert(floor.owner() == "bob");
  auto equal = floor.request("carol", 311, 9, false, true);
  assert(equal[0].kind == mcx::FloorNoticeKind::Denied && floor.owner() == "bob");
  auto emergency = floor.request("carol", 320, 1, false, 2);
  assert(emergency[0].kind == mcx::FloorNoticeKind::Revoke && emergency[0].reject_cause == 4);
  assert(floor.release("bob", 321)[0].recipient == "carol");
  floor.set_priority_class("carol", 3);
  assert(floor.request("alice", 322, 99, false, 2)[0].kind == mcx::FloorNoticeKind::Denied);
  floor.set_priority_class("carol", 0);
  assert(floor.request("alice", 323, 99, false, 2)[0].kind == mcx::FloorNoticeKind::Revoke);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.7: a pre-emption keeps the queue, the pre-emptor goes first, and its admitted
// priority ends with its Floor Release.
void test_preemption_preserves_queue_and_release() {
  mcx::FloorArbitratorOptions options;
  options.queue_enabled = true;
  mcx::FloorArbitrator floor({"a", "b", "c", "d"}, options);
  (void)floor.request("a", 0, 1);
  (void)floor.request("b", 1, 9, true);
  (void)floor.request("c", 2, 2, true);
  auto preempt = floor.request("c", 3, 2, true, true);
  assert(preempt[0].kind == mcx::FloorNoticeKind::Revoke && preempt[0].reject_cause == 4);
  assert(preempt[1].kind == mcx::FloorNoticeKind::QueuePosition && preempt[1].queue_position == 1);
  assert(floor.queue_position("b").queue_position == 2);
  assert(floor.admitted_priority("c") == 2);
  assert(floor.admitted_priority("a") == 1);
  assert(!floor.admitted_priority("d"));
  floor.set_priority_class("c", floor.admitted_priority("c").value_or(0) >= 2 ? 1 : 0);
  // An ordinary higher numeric request cannot overtake the preemptor.
  (void)floor.request("d", 4, 99, true);
  assert(floor.release("a", 5)[0].recipient == "c");
  assert(floor.release("c", 6)[0].recipient == "d");
  assert(!floor.admitted_priority("c"));
  assert(floor.release("d", 7)[0].recipient == "b");
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.11: when the permitted participant leaves the call the floor becomes idle for the
// others.
void test_departure_releases_owner() {
  mcx::FloorArbitrator floor({"alice", "bob"}, 1000);
  (void)floor.request("alice", 10);
  const auto notices = floor.remove("alice", 20);
  assert(notices.size() == 1);
  assert_notice(notices[0], mcx::FloorNoticeKind::Idle, "bob", "");
  assert(!floor.owner().has_value());
  assert(!floor.is_authorized("alice"));
  assert(floor.remove("unknown", 30).empty());
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.13: a Cancel Request on an empty queue gets '2' (step 1a ii); with a List of Queued Users
// the listed requests are removed with '0', '5' (some listed not queued) or '3' (none queued) (step 2c ii); without a
// list every queued request is removed (step 2a); the remaining queued participants whose position moved get their
// Queue Info (step 2d); the floor stays taken (step 2e). An arbitration without a queue (the interface default) has
// nothing to remove.
void test_queued_requests_cancel() {
  mcx::FloorArbitratorOptions options;
  options.queue_enabled = true;
  mcx::FloorArbitrator floor({"a", "b", "c", "d", "e"}, options);
  const auto empty = floor.cancel_queued(std::nullopt);
  assert(empty.result == 2 && empty.removed.empty() && empty.positions.empty());
  (void)floor.request("a", 0);
  assert(floor.cancel_queued(std::vector<std::string>{"b"}).result == 2); // floor taken, queue still empty
  (void)floor.request("b", 1, 5, true);
  (void)floor.request("c", 2, 5, true);
  (void)floor.request("d", 3, 5, true);
  assert(floor.queue_position("d").queue_position == 3);

  // One listed and queued, one listed and not: '5'; c and d move up.
  auto some = floor.cancel_queued(std::vector<std::string>{"b", "e"});
  assert(some.result == static_cast<std::uint16_t>(mcx::QueuedRequestsResult::SomeNotQueued));
  assert(some.removed == std::vector<std::string>{"b"} && some.remaining.empty());
  assert(some.positions.size() == 2);
  assert(some.positions[0].kind == mcx::FloorNoticeKind::QueuePosition && some.positions[0].recipient == "c" &&
         some.positions[0].queue_position == 1 && some.positions[0].priority == 5);
  assert(some.positions[1].recipient == "d" && some.positions[1].queue_position == 2);
  assert(floor.queue_position("b").queue_position == 254);
  assert(floor.owner() == "a" && floor.state() == mcx::FloorState::Taken);

  // None of the listed queued: '3', nothing changes.
  auto none = floor.cancel_queued(std::vector<std::string>{"b", "e"});
  assert(none.result == 3 && none.removed.empty() && none.positions.empty());

  // The last one listed (twice): '0', the one before it keeps its position.
  auto last = floor.cancel_queued(std::vector<std::string>{"d", "d"});
  assert(last.result == 0 && last.removed == std::vector<std::string>{"d"} && last.positions.empty());

  // Without a list: all removed, '0'; the floor is idle on release, nobody granted.
  (void)floor.request("e", 10, 1, true);
  auto all = floor.cancel_queued(std::nullopt);
  assert(all.result == 0 && (all.removed == std::vector<std::string>{"c", "e"}) && all.positions.empty());
  const auto released = floor.release("a", 11);
  assert(!released.empty() && released[0].kind == mcx::FloorNoticeKind::Idle && !floor.owner());

  // The interface's default: no queue.
  struct NoQueue : mcx::MediaPlaneController {
    std::vector<mcx::FloorNotice> request(std::string_view, std::uint64_t, std::uint8_t, bool, std::uint8_t) override {
      return {};
    }

    void media_received(std::string_view, std::uint64_t) override {}

    void set_priority_class(std::string_view, std::uint8_t) override {}

    std::optional<std::uint8_t> admitted_priority(std::string_view) const override { return std::nullopt; }

    void start_idle(std::uint64_t) override {}

    mcx::FloorNotice queue_position(std::string_view) const override { return {}; }

    mcx::FloorState state() const override { return mcx::FloorState::Idle; }

    std::uint16_t revoke_cause() const override { return 0; }

    bool awaiting_grant_media() const override { return false; }

    std::uint64_t talk_time_remaining(std::uint64_t) const override { return 0; }

    std::vector<mcx::FloorNotice> release(std::string_view, std::uint64_t) override { return {}; }

    std::vector<mcx::FloorNotice> add(std::string_view) override { return {}; }

    std::vector<mcx::FloorNotice> remove(std::string_view, std::uint64_t) override { return {}; }

    std::vector<mcx::FloorNotice> tick(std::uint64_t) override { return {}; }

    std::optional<std::string> owner() const override { return std::nullopt; }

    bool is_authorized(std::string_view) const override { return true; }
  } no_queue;

  assert(no_queue.cancel_queued(std::nullopt).result == 2);
  assert(no_queue.revoke("a", 0, 7).empty());
}

//------------------------------------------------------------------------------
// TS 24.380 clause 8.2.15: the server's Queued Floor Requests: a Cancel Result with its result, the Requested Party's
// Identity (the requester's User ID), the List of Queued Users still queued and the request's Functional Alias and
// Track Info; a Cancel Notification with the Requested Party's Identity and no result; both decode and pass the
// on-network checks. Clauses 6.3.5.4.12 and 6.3.5.5.11: the participant types that may cancel others' requests.
void test_queued_requests_messages() {
  const auto alias = mcx::functional_alias_field("sip:dispatch.fa@mcx.test");
  const auto result = mcx::queued_requests_message(9, mcx::QueuedRequestsPurpose::CancelResult,
                                                   "sip:alice.mcptt@mcx.test", 1, {"sip:c@x"}, &alias);
  mcx::validate_on_network_floor(result);
  const auto decoded = mcx::decode_floor(mcx::encode_floor(result));
  assert(decoded.type == mcx::FloorType::QueuedFloorRequests && decoded.ssrc == 9);
  assert(mcx::read_queued_requests_purpose(
             *mcx::find_floor_field(decoded, mcx::FloorFieldId::QueuedFloorRequestsPurpose)) == 1);
  assert(mcx::read_queued_requests_result(
             *mcx::find_floor_field(decoded, mcx::FloorFieldId::QueuedFloorRequestsResult)) == 1);
  assert(mcx::read_user_id(*mcx::find_floor_field(decoded, mcx::FloorFieldId::UserId)) == "sip:alice.mcptt@mcx.test");
  assert(mcx::read_uri_list(*mcx::find_floor_field(decoded, mcx::FloorFieldId::ListOfQueuedUsers)) ==
         std::vector<std::string>{"sip:c@x"});
  assert(mcx::read_functional_alias(*mcx::find_floor_field(decoded, mcx::FloorFieldId::FunctionalAlias)) ==
         "sip:dispatch.fa@mcx.test");

  const auto notification =
      mcx::queued_requests_message(9, mcx::QueuedRequestsPurpose::CancelNotification, "sip:alice.mcptt@mcx.test");
  mcx::validate_on_network_floor(notification);
  assert(notification.fields.size() == 2);
  assert(mcx::read_queued_requests_purpose(notification.fields[0]) == 2);
  assert(!mcx::find_floor_field(notification, mcx::FloorFieldId::QueuedFloorRequestsResult));
  assert(!mcx::find_floor_field(notification, mcx::FloorFieldId::ListOfQueuedUsers));

  expect_runtime_error([] { (void)mcx::queued_requests_message(9, mcx::QueuedRequestsPurpose::CancelResult, "u"); });
  expect_runtime_error(
      [] { (void)mcx::queued_requests_message(9, mcx::QueuedRequestsPurpose::CancelNotification, "u", 0); });
  expect_runtime_error(
      [] { (void)mcx::queued_requests_message(9, mcx::QueuedRequestsPurpose::CancelRequest, "u", std::nullopt); });
  expect_runtime_error([] {
    const auto wrong = mcx::user_id_field("sip:x");
    (void)mcx::queued_requests_message(9, mcx::QueuedRequestsPurpose::CancelResult, "u", 0, {}, &wrong);
  });

  assert(mcx::queue_cancel_participant_type("dispatcher"));
  assert(mcx::queue_cancel_participant_type("Dispatch Supervisor"));
  assert(mcx::queue_cancel_participant_type("MC service administrator"));
  assert(mcx::queue_cancel_participant_type("mc-service_administrator"));
  assert(!mcx::queue_cancel_participant_type("first responder"));
  assert(!mcx::queue_cancel_participant_type(""));
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.16: a Floor Revoke Request against the permitted participant revokes its floor with cause
// #7 (Revoked by another MCPTT client, clause 8.2.10.2) and enters 'G: pending Floor Revoke' with T1 and T20 stopped;
// Floor Revoke is repeated, and the floor goes idle on the participant's Floor Release (clause 6.3.4.5.4) or on T3
// expiry (clause 6.3.4.5.5), or to the head of the queue. Another participant, or a second request, changes nothing.
void test_floor_revoke_request() {
  static_assert(mcx::revoke_cause_revoked_by_another_client == 7);
  mcx::FloorArbitratorOptions options;
  options.queue_enabled = true;
  options.revoke_grace_ms = 300;
  options.revoke_retry_ms = 100;
  options.media_idle_ms = 50; // T1 would end the floor at 50 ms without the revoke stopping it
  options.grant_retry_ms = 20;
  mcx::FloorArbitrator floor({"a", "b", "c"}, options);
  assert(floor.revoke("a", 0, 7).empty()); // 'G: Floor Idle'
  (void)floor.request("a", 0, 3);
  assert(floor.revoke("b", 1, 7).empty()); // b does not hold the floor
  const auto revoked = floor.revoke("a", 1, mcx::revoke_cause_revoked_by_another_client);
  assert(revoked.size() == 1);
  assert_notice(revoked[0], mcx::FloorNoticeKind::Revoke, "a", "a", 7);
  assert(revoked[0].reject_cause == 7 && revoked[0].priority == 3);
  assert(floor.state() == mcx::FloorState::PendingRevoke && floor.revoke_cause() == 7);
  assert(floor.revoke("a", 2, 7).empty()); // already pending
  // T1 stopped: no end of the floor at 60 ms; Floor Revoke repeated at 101 ms.
  assert(floor.tick(60).empty() && floor.owner() == "a");
  const auto again = floor.tick(101);
  assert(again.size() == 1 && again[0].kind == mcx::FloorNoticeKind::Revoke && again[0].reject_cause == 7);
  // A Floor Request of the revoked participant gets the Floor Revoke again (the server reads revoke_cause()).
  assert(floor.request("a", 102).empty());
  // The participant's Floor Release: Floor Idle to all.
  const auto idle = floor.release("a", 150);
  assert(idle.size() == 3 && std::all_of(idle.begin(), idle.end(),
                                         [](const auto &notice) { return notice.kind == mcx::FloorNoticeKind::Idle; }));
  assert(!floor.owner() && floor.state() == mcx::FloorState::Idle);

  // T3 expiry without a Floor Release: the floor goes to the queued participant.
  (void)floor.request("b", 200);
  floor.media_received("b", 201);
  (void)floor.request("c", 202, 0, true);
  (void)floor.revoke("b", 210, 7);
  floor.media_received("b", 220); // RTP media in 'G: pending Floor Revoke' restarts T1 (clause 6.3.4.5.3)
  assert(floor.tick(260).empty() && floor.owner() == "b");         // T1 restarted at 220
  assert(floor.tick(275).size() == 1 + 2 && floor.owner() == "c"); // T1 (50 ms) expired: Granted c, Taken a and b
  (void)floor.release("c", 280);

  // Without T3 (grace 0) the revoke ends the floor at once: Floor Revoke then Floor Idle.
  mcx::FloorArbitrator immediate({"a", "b"}, 1000);
  (void)immediate.request("a", 0);
  const auto at_once = immediate.revoke("a", 5, 7);
  assert(at_once.size() == 3 && at_once[0].kind == mcx::FloorNoticeKind::Revoke &&
         at_once[1].kind == mcx::FloorNoticeKind::Idle && at_once[2].kind == mcx::FloorNoticeKind::Idle);
  assert(!immediate.owner());
}

} // namespace

//------------------------------------------------------------------------------
// Broadcast group call: TS 24.380 clause 8.2.3.15 (the Floor Indicator B-bit and its combinations) and
// clause 6.3.5.3.4 (Floor Deny with cause #5 (Receive only)).
void test_broadcast_fields() {
  assert((mcx::floor_indicator_field(0x4000) == mcx::FloorField{13, {0x40, 0}}));
  expect_runtime_error([] { (void)mcx::floor_indicator_field(0x4000 | 0x8000); }); // broadcast and normal
  // Local policy (TS 24.380 clause 8.2.3.15): B combines with D or E only.
  assert(mcx::floor_indicator_field(0x4000 | 0x1000).value == (Bytes{0x50, 0}));            // emergency broadcast
  assert(mcx::floor_indicator_field(0x4000 | 0x0800 | 0x0400).value == (Bytes{0x4c, 0}));   // imminent-peril broadcast
  expect_runtime_error([] { (void)mcx::floor_indicator_field(0x4000 | 0x1000 | 0x0800); }); // emergency and imminent
  expect_runtime_error([] { (void)mcx::floor_indicator_field(0x8000 | 0x1000); });          // normal and emergency
  expect_runtime_error([] { (void)mcx::floor_indicator_field(0x4000 | 0x2000); });          // broadcast and system
  assert(mcx::floor_call_type_bits(false, false, false) == 0x8000);
  assert(mcx::floor_call_type_bits(true, false, false) == 0x4000);
  assert(mcx::floor_call_type_bits(false, true, true) == 0x1000);
  assert(mcx::floor_call_type_bits(false, false, true) == 0x0800);
  assert(mcx::floor_call_type_bits(true, true, false) == 0x5000);
  assert(mcx::floor_call_type_bits(true, false, true) == 0x4800);
  assert(mcx::floor_indicator_field(0x4000 | 0x0400).value == (Bytes{0x44, 0})); // queueing capability may combine
  mcx::FloorPacket taken{mcx::FloorType::Taken,
                         true,
                         8,
                         {mcx::floor_indicator_field(0x4000), mcx::message_sequence_field(1),
                          mcx::granted_party_identity_field("sip:a@b"), mcx::permission_to_request_field(false),
                          mcx::audio_ssrc_field(9)}};
  mcx::validate_on_network_floor(taken);
  const Bytes literal_taken{
      0x92, 0xcc, 0x00, 0x0a, 0,   0,   0,   8, 'M', 'C', 'P', 'T', 13, 2, 0x40, 0, 8, 2, 0, 1, 4, 7,
      's',  'i',  'p',  ':',  'a', '@', 'b', 0, 0,   0,   5,   2,   0,  0, 14,   6, 0, 0, 0, 9, 0, 0,
  };
  // RFC 3550 section 6.4.1: the length (octets 2 and 3) is the packet's size in 32-bit words minus one, 10 here.
  assert(mcx::encode_floor(taken) == literal_taken);
  const auto decoded = mcx::decode_floor(mcx::encode_floor(taken));
  unsigned permission_fields = 0, indicator_fields = 0;
  for (const auto &field : decoded.fields) {
    if (field.id == 5) {
      ++permission_fields;
      assert(!mcx::read_permission_to_request(field));
    }
    if (field.id == 13) {
      ++indicator_fields;
      assert(mcx::read_floor_indicator(field) == 0x4000);
    }
  }
  assert(permission_fields == 1 && indicator_fields == 1);
  mcx::FloorPacket deny{
      mcx::FloorType::Deny, true, 8, {mcx::floor_indicator_field(0x4000), mcx::reject_cause_field(5)}};
  mcx::validate_on_network_floor(deny);
  const auto denied = mcx::decode_floor(mcx::encode_floor(deny));
  assert(denied.type == mcx::FloorType::Deny && mcx::read_reject_cause(denied.fields[1]).cause == 5);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.2 step 1a: the Floor Granted carries T2 (Stop talking), the value the arbitrator applies,
// also when repeated on T20; clause 6.3.4.4.8 step 1a: a Floor Request from the permitted participant gets the T2
// still running for it, which starts with its first RTP packet (clause 6.3.4.4.5). The Duration field is in whole
// seconds, rounded up.
void test_granted_duration() {
  assert(mcx::read_duration(mcx::duration_field_ms(14500)) == 15);
  assert(mcx::read_duration(mcx::duration_field_ms(15000)) == 15);
  assert(mcx::read_duration(mcx::duration_field_ms(0)) == 0);
  assert(mcx::read_duration(mcx::duration_field_ms(1000000000)) == 65535);

  mcx::FloorArbitratorOptions options;
  options.max_talk_ms = 20000;
  options.queue_enabled = true;
  options.grant_retry_ms = 100;
  options.media_idle_ms = 60000;
  mcx::FloorArbitrator floor({"a", "b"}, options);
  const auto grant = floor.request("a", 0);
  assert(grant[0].kind == mcx::FloorNoticeKind::Granted && grant[0].duration_ms == 20000);
  assert(floor.talk_time_remaining(500) == 20000); // T2 not started before the first RTP packet
  floor.media_received("a", 1000);
  assert(floor.talk_time_remaining(1000) == 20000);
  assert(floor.talk_time_remaining(6500) == 14500);
  assert(floor.talk_time_remaining(21000) == 0);
  assert(floor.request("a", 6500).empty()); // the server answers it from talk_time_remaining()

  (void)floor.request("b", 7000, 0, true);
  (void)floor.release("a", 8000);
  const auto repeat = floor.tick(8100); // T20: the queued participant's Floor Granted again
  assert(repeat.size() == 1 && repeat[0].recipient == "b" && repeat[0].duration_ms == 20000);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 4.3.3.1 with clauses 14.2.7 and 14.3.8: the SSRCs of a floor control channel with and without
// multiplexing (floor_send_ssrc, floor_receive_ok, floor_ack_ssrc), and clause 8.2.13: a Floor Ack carrying the
// peer's own SSRC is matched once the SSRC is learned (FloorAckRetry::set_peer_ssrc).
void test_floor_ssrc_without_multiplexing() {
  constexpr std::uint32_t local = 0x1000, remote = 0x2000, own = 0x3000, client = 0x4000, other = 0x5000;
  // With multiplexing: this endpoint sends with the peer's "mc_floor_ssrc" and receives its own allocation only.
  static_assert(mcx::floor_send_ssrc(local, remote) == remote);
  static_assert(mcx::floor_send_ssrc(local, remote, own) == remote);
  static_assert(mcx::floor_receive_ok(local, local, remote, 0));
  static_assert(!mcx::floor_receive_ok(remote, local, remote, 0));
  static_assert(!mcx::floor_receive_ok(client, local, remote, client)); // a learned SSRC plays no part
  static_assert(mcx::floor_ack_ssrc(local, remote, client) == local);
  // Without (remote 0): this endpoint sends with its own SSRC, the local one unless the peer was given it.
  static_assert(mcx::floor_send_ssrc(local, 0) == local);
  static_assert(mcx::floor_send_ssrc(local, 0, own) == own);
  // Before learning: any SSRC but 0 and the one this endpoint sends with.
  static_assert(mcx::floor_receive_ok(client, local, 0, 0));
  static_assert(!mcx::floor_receive_ok(0, local, 0, 0));
  static_assert(!mcx::floor_receive_ok(local, local, 0, 0));
  static_assert(mcx::floor_receive_ok(local, local, 0, 0, own)); // the peer was given local and uses it
  static_assert(!mcx::floor_receive_ok(own, local, 0, 0, own));
  // Once learned: only the learned one.
  static_assert(mcx::floor_receive_ok(client, local, 0, client));
  static_assert(!mcx::floor_receive_ok(other, local, 0, client));
  static_assert(!mcx::floor_receive_ok(local, local, 0, client, own));
  static_assert(mcx::floor_ack_ssrc(local, 0, 0) == 0);
  static_assert(mcx::floor_ack_ssrc(local, 0, client) == client);

  // A Floor Granted sent before the peer's first message: its Ack, with the peer's own SSRC, is matched only once
  // that SSRC is learned.
  mcx::FloorAckRetry retry(local, mcx::floor_ack_ssrc(local, 0, 0), 2, 100, 3);
  mcx::FloorPacket idle{mcx::FloorType::Idle, true, local, {mcx::message_sequence_field(1)}};
  retry.send(idle, 0);
  const mcx::FloorPacket ack{
      mcx::FloorType::Ack, false, client, {mcx::source_field(2), mcx::message_type_field(mcx::FloorType::Idle)}};
  assert(!retry.receive(ack));
  assert(retry.pending() == 1);
  retry.set_peer_ssrc(client);
  auto forged = ack;
  forged.ssrc = other;
  assert(!retry.receive(forged));
  assert(retry.receive(ack));
  assert(retry.pending() == 0);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.8 ('G: Initialising' of a temporary group session): clause 6.3.4.8.2 entry (no Floor Idle,
// no timer), clause 6.3.4.1 (a Floor Request or Floor Release in it is discarded), clause 6.3.4.8.3 (the floor
// requests of the constituent groups are cached) and clause 6.3.4.8.4 (all final SIP responses: step 1 the highest
// priority among the cached "general" requests and the initiator's implicit request is granted, the others get
// Floor Revoke cause #4; step 2 "dual" requests are not acted on; step 3a the initiator's implicit request alone is
// granted; step 3b without one the floor goes idle).
void test_initialising() {
  mcx::FloorArbitratorOptions options;
  options.max_talk_ms = 1000;
  options.idle_retry_ms = 100;
  // Step 3b: no cached request and no implicit floor request: 'G: Floor Idle', Floor Idle to all, T7 started.
  {
    mcx::FloorArbitrator floor({"alice", "bob"}, options);
    floor.initialise();
    assert(floor.state() == mcx::FloorState::Initialising);
    assert(floor.request("bob", 10).empty());
    assert(floor.release("bob", 20).empty());
    assert(floor.add("carol").empty());
    floor.start_idle(30);
    assert(floor.tick(10000).empty()); // no timers run (clause 6.3.4.8.1)
    assert(!floor.owner().has_value());
    const auto idle = floor.initialised(std::nullopt, 10000);
    assert(idle.size() == 3);
    assert_notice(idle[0], mcx::FloorNoticeKind::Idle, "alice", "");
    assert_notice(idle[2], mcx::FloorNoticeKind::Idle, "carol", "");
    assert(floor.state() == mcx::FloorState::Idle);
    assert(floor.tick(10100).size() == 3);                  // T7 runs from the Floor Idle
    assert(floor.initialised(std::nullopt, 10200).empty()); // left once only
    const auto grant = floor.request("bob", 10300);
    assert_notice(grant[0], mcx::FloorNoticeKind::Granted, "bob", "bob");
  }
  // Step 3a: the initiator's implicit floor request is granted once all final responses are in.
  {
    std::unique_ptr<mcx::MediaPlaneController> floor =
        std::make_unique<mcx::FloorArbitrator>(std::vector<std::string>{"alice", "bob"}, options);
    floor->initialise();
    const auto grant = floor->initialised(mcx::InitiatorFloorRequest{"alice", 5, 0}, 100);
    assert(grant.size() == 2);
    assert_notice(grant[0], mcx::FloorNoticeKind::Granted, "alice", "alice");
    assert(grant[0].priority == 5 && grant[0].duration_ms == 1000);
    assert_notice(grant[1], mcx::FloorNoticeKind::Taken, "bob", "alice");
    assert(floor->state() == mcx::FloorState::Taken);
  }
  // Step 1: a cached constituent request of a higher floor priority wins over the initiator, which gets Floor Taken;
  // the other cached request gets Floor Revoke with cause #4. A request cached outside the state is discarded.
  {
    mcx::FloorArbitrator floor({"alice", "bob"}, options);
    floor.cache_constituent_request({"dave", false, 9, 0});
    floor.initialise();
    floor.cache_constituent_request({"carol", false, 7, 0});
    floor.cache_constituent_request({"erin", false, 3, 0});
    floor.cache_constituent_request({"erin", false, 8, 0});   // a later body for the same user replaces the first
    floor.cache_constituent_request({"frank", true, 200, 3}); // dual: not acted on
    const auto notices = floor.initialised(mcx::InitiatorFloorRequest{"alice", 5, 0}, 100);
    assert(notices.size() == 4);
    assert_notice(notices[0], mcx::FloorNoticeKind::Revoke, "carol", "carol", 4);
    assert(notices[0].priority == 7);
    assert_notice(notices[1], mcx::FloorNoticeKind::Granted, "erin", "erin");
    assert(notices[1].priority == 8);
    assert_notice(notices[2], mcx::FloorNoticeKind::Taken, "alice", "erin");
    assert_notice(notices[3], mcx::FloorNoticeKind::Taken, "bob", "erin");
    assert(floor.owner() == std::optional<std::string>{"erin"} && floor.is_authorized("erin"));
    assert(!floor.is_authorized("frank") && !floor.is_authorized("dave"));
  }
  // Step 1a ii: pre-emption first (clause 4.1.1.4): the initiator of an emergency call (level 3) wins over a
  // constituent group's imminent peril talker (level 2) of a higher floor priority, and the talker is revoked; on equal
  // priorities the initiator is granted; without an implicit floor request it is not a candidate.
  {
    mcx::FloorArbitrator floor({"alice", "bob"}, options);
    floor.initialise();
    floor.cache_constituent_request({"carol", false, 15, 2});
    const auto notices = floor.initialised(mcx::InitiatorFloorRequest{"alice", 1, 3}, 100);
    assert_notice(notices[0], mcx::FloorNoticeKind::Revoke, "carol", "carol", 4);
    assert_notice(notices[1], mcx::FloorNoticeKind::Granted, "alice", "alice");
  }
  {
    mcx::FloorArbitrator floor({"alice", "bob"}, options);
    floor.initialise();
    floor.cache_constituent_request({"carol", false, 5, 0});
    const auto tie = floor.initialised(mcx::InitiatorFloorRequest{"alice", 5, 0}, 100);
    assert_notice(tie[0], mcx::FloorNoticeKind::Revoke, "carol", "carol", 4);
    assert_notice(tie[1], mcx::FloorNoticeKind::Granted, "alice", "alice");
  }
  {
    mcx::FloorArbitrator floor({"alice", "bob"}, options);
    floor.initialise();
    floor.cache_constituent_request({"carol", false, 0, 0});
    const auto notices = floor.initialised(std::nullopt, 100);
    assert(notices.size() == 3);
    assert_notice(notices[0], mcx::FloorNoticeKind::Granted, "carol", "carol");
    assert_notice(notices[1], mcx::FloorNoticeKind::Taken, "alice", "carol");
  }
  // Only "dual" requests cached: as without a cached request (step 3).
  {
    mcx::FloorArbitrator floor({"alice", "bob"}, options);
    floor.initialise();
    floor.cache_constituent_request({"carol", true, 0, 0});
    const auto notices = floor.initialised(mcx::InitiatorFloorRequest{"alice", 0, 0}, 100);
    assert(notices.size() == 2);
    assert_notice(notices[0], mcx::FloorNoticeKind::Granted, "alice", "alice");
  }
}

//------------------------------------------------------------------------------
// Runs every floor control test.
int main() {
  test_preemptive_floor_request();
  test_preemption_preserves_queue_and_release();
  test_literal_packets();
  test_field_helpers();
  test_bounds_and_malformed_packets();
  test_unknown_extension_field();
  test_multi_talker_and_queue_messages();
  test_received_message_tolerance();
  test_on_network_fields_and_reliability();
  test_arbitration();
  test_timed_arbitration_and_queue();
  test_queue_depth();
  test_queued_grant_retransmission();
  test_granted_duration();
  test_participant_timers();
  test_participant_multi_talker_and_queue_cancel();
  test_participant_broadcast_release();
  test_release_state_reordering();
  test_implicit_grant();
  test_implicit_request_t101();
  test_idle_retransmissions();
  test_dynamic_authorization();
  test_departure_releases_owner();
  test_queued_requests_cancel();
  test_queued_requests_messages();
  test_floor_revoke_request();
  test_broadcast_fields();
  test_floor_ssrc_without_multiplexing();
  test_initialising();
  std::cout << "floor tests passed\n";
}
