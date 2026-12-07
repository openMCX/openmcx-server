//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The protection between an MC server and its peer servers under the SPK (src/server/parts/peer_protection.hpp), as
// the MCData server applies it: XML confidentiality and integrity and the MCData Data signalling payloads, both ways,
// as <protection-between-mcdata-servers> enables it, and the refusals of content that cannot be opened.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19).
#ifdef NDEBUG
#undef NDEBUG
#endif
#include "mcx/mcdata.hpp"
#include "parts/peer_protection.hpp"

#include <cassert>
#include <iostream>
#include <stdexcept>
#include <string>
using namespace mcx;

namespace {
//------------------------------------------------------------------------------
// Helper: the text of the error the call throws, or empty when it throws none.
template <typename Call> std::string error_of(Call call) {
  try {
    call();
  } catch (const std::exception &error) {
    return error.what();
  }
  return {};
}

// The two servers' PSIs and the SPK provisioned for the pair (TS 33.180 clause 5.5, purpose tag 3).
const std::string server_a = "sip:mcdata-a@mcx.example", server_b = "sip:mcdata-b@mcx.example";
const Json spk = {{"id", 0x30000011U}, {"key", std::string(32, 'c')}, {"rand", std::string(32, 'd')}};

//------------------------------------------------------------------------------
// Helper: the peer as a server sees it: its host and PSI, with or without the SPK.
ServicePeer peer(const std::string &service_uri, const Json &key) {
  Json entry = {{"host", "10.0.0.9"}, {"service_uri", service_uri}};
  if (!key.is_null()) entry["spk"] = key;
  return configured_peer("peer", entry, false);
}

//------------------------------------------------------------------------------
// The MCData rules: the sensitive content of TS 24.282 clause 4.6 (a part of DataServer::xml_profile), the signatures
// body of TS 24.379 annex F.6 and the Protected Payload wire profile of the labs.
PeerProtectionRules rules() {
  static const xmlsec::Profile profile{{"mcdata-request-uri", "mcdata-calling-user-id", "mcdata-client-id"},
                                       {{"entry", "uri"}}};
  PeerProtectionRules out;
  out.protected_xml = [](std::string_view type) {
    return type == mcdata::info_mime || type == "application/resource-lists+xml";
  };
  out.profile = &profile;
  out.signed_mime = "application/vnd.3gpp.mcptt-signed+xml";
  out.signed_namespace = "urn:3gpp:ns:mcpttSignedDoc:1.0";
  out.signalling_mime = mcdata::signalling_mime;
  out.signalling_profile = keying::KeyParameterWireProfile{10, 1, 0x79, 0x78};
  return out;
}

//------------------------------------------------------------------------------
// A one-to-one standalone SDS as a controlling function would send it to the terminating participating function:
// MCData-Info, the target in a resource list, the SDS SIGNALLING PAYLOAD and the DATA PAYLOAD.
std::vector<BodyPart> sds_parts() {
  mcdata::Info info;
  info.request_type = "one-to-one-sds";
  info.request_uri = "sip:bob.mcdata@mcx.example";
  info.calling_user = "sip:alice.mcdata@mcx.example";
  mcdata::SdsSignalling signalling;
  signalling.date_time = 1700000000;
  mcdata::DataPayload data;
  data.payloads.push_back({mcdata::ContentType::Text, "hello"});
  return {{mcdata::info_mime, mcdata::info_xml(info)},
          {"application/resource-lists+xml",
           "<?xml version=\"1.0\"?><resource-lists xmlns=\"urn:ietf:params:xml:ns:resource-lists\"><list>"
           "<entry uri=\"sip:bob.mcdata@mcx.example\"/></list></resource-lists>"},
          {mcdata::signalling_mime, mcdata::encode(signalling)},
          {mcdata::payload_mime, mcdata::encode(data)}};
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 6.5.2.3.2, 6.5.3.3.2 and 6.6.3.3 (TS 33.180 clauses 9.3.3, 9.3.4, 9.3.5, 8.5.4 and 9.5): with
// protection between servers enabled, server A encrypts the sensitive XML content under the SPK, signs every XML MIME
// body and seals the MCData Data signalling; the DATA PAYLOAD (end to end, clause 6.6.3.3) is left alone. Server B
// opens them under the same SPK, keyed to A's PSI, and gets the original bodies.
void Clause_6_5_ProtectedBothWays() {
  const auto original = sds_parts();
  PeerProtectionCounts sent, received;
  const auto protected_parts = protect_for_peer(original, peer(server_b, spk), server_a, true, rules(), sent);
  assert(protected_parts.size() == original.size() + 1);
  assert(xmlsec::is_protected(protected_parts[0].body) && xmlsec::key_id(protected_parts[0].body) == 0x30000011U);
  assert(protected_parts[0].body.find("alice.mcdata") == std::string::npos);
  assert(xmlsec::is_protected(protected_parts[1].body) &&
         protected_parts[1].body.find("bob.mcdata") == std::string::npos);
  assert(static_cast<std::uint8_t>(protected_parts[2].body[0]) & 0x40);
  const std::span bytes(reinterpret_cast<const std::uint8_t *>(protected_parts[2].body.data()),
                        protected_parts[2].body.size());
  assert(keying::payload_key_id(bytes) == 0x30000011U);
  assert(protected_parts[3].body == original[3].body);
  assert(protected_parts.back().content_type == "application/vnd.3gpp.mcptt-signed+xml");
  assert(xmlsec::signature_key_id(protected_parts.back().body) == 0x30000011U);
  assert(sent.encrypted == 2 && sent.signed_bodies == 1 && sent.sealed == 1);

  const auto opened = unprotect_from_peer(protected_parts, peer(server_a, spk), rules(), received);
  assert(opened.size() == original.size());
  for (std::size_t index = 0; index < original.size(); ++index) {
    assert(opened[index].content_type == original[index].content_type);
    if (index < 2)
      assert(mcdata::parse_info(opened[0].body).calling_user == "sip:alice.mcdata@mcx.example" &&
             !xmlsec::is_protected(opened[index].body));
    else
      assert(opened[index].body == original[index].body);
  }
  assert(received.verified == 1 && received.decrypted == 2 && received.opened == 1);
  // Protected again it is not protected twice.
  PeerProtectionCounts again;
  const auto twice = protect_for_peer(protected_parts, peer(server_b, spk), server_a, true, rules(), again);
  assert(twice.size() == protected_parts.size() && again.encrypted == 0 && again.signed_bodies == 0 &&
         again.sealed == 0);
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 6.5.2.3.2 and 6.5.3.3.2: <allow-signalling-protection> "false" sends the content without
// protection; before the service configuration document is read, whether it applies is unknown and nothing that it
// would protect is sent (never in the clear instead); a message without such content goes as it is.
void Clause_6_5_2_3_2_Configuration() {
  PeerProtectionCounts counts;
  const auto original = sds_parts();
  const auto clear = protect_for_peer(original, peer(server_b, spk), server_a, false, rules(), counts);
  assert(clear.size() == original.size() && clear[0].body == original[0].body && clear[2].body == original[2].body);
  assert(error_of([&] {
           (void)protect_for_peer(original, peer(server_b, spk), server_a, std::nullopt, rules(), counts);
         }).starts_with("the service configuration document has not been read"));
  const std::vector<BodyPart> sdp{{"application/sdp", "v=0\r\n"}};
  assert(protect_for_peer(sdp, peer(server_b, Json()), server_a, std::nullopt, rules(), counts).size() == 1);
  // TS 33.180 clause 9.3.3: protection enabled towards a peer without an SPK: not sent.
  assert(error_of([&] { (void)protect_for_peer(original, peer(server_b, Json()), server_a, true, rules(), counts); }) ==
         "no SPK of the peer server for the protection between servers enabled");
  assert(counts.encrypted == 0 && counts.signed_bodies == 0 && counts.sealed == 0);
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 6.5.3.4.2 steps 3 to 5, 6.5.2.4.2 steps 1 and 3 and 6.6.3.4: content from the peer that cannot be
// opened under the SPK shared with it: a modified signed body, signatures under another key or keyed to another PSI
// are "139"; encrypted XML under another key "140"; a sealed signalling body under another key is refused. Content
// in the clear passes as it is.
void Clause_6_5_3_4_2_Refusals() {
  PeerProtectionCounts counts;
  const auto protected_parts = protect_for_peer(sds_parts(), peer(server_b, spk), server_a, true, rules(), counts);
  auto modified = protected_parts;
  modified[0].body.replace(modified[0].body.find("one-to-one-sds"), 14, "one-to-one-fd!");
  assert(
      error_of([&] { (void)unprotect_from_peer(modified, peer(server_a, spk), rules(), counts); }).starts_with("139 "));
  Json other = spk;
  other["id"] = 0x30000012U;
  assert(error_of([&] { (void)unprotect_from_peer(protected_parts, peer(server_a, other), rules(), counts); }) ==
         "139 signatures under another key than the SPK of the peer server");
  // The key derives from the sender's PSI (TS 33.180 annex F.1.4): a peer known under another PSI does not verify.
  assert(error_of([&] {
           (void)unprotect_from_peer(protected_parts, peer(server_b, spk), rules(), counts);
         }).starts_with("139 "));
  assert(error_of([&] { (void)unprotect_from_peer(protected_parts, peer(server_a, Json()), rules(), counts); }) ==
         "139 no SPK of the peer server for the signatures");
  auto unsigned_parts = protected_parts;
  unsigned_parts.pop_back();
  assert(error_of([&] { (void)unprotect_from_peer(unsigned_parts, peer(server_a, other), rules(), counts); }) ==
         "140 XML encrypted under another key than the SPK of the peer server");
  Json same_id = spk;
  same_id["key"] = std::string(32, 'e');
  assert(error_of([&] {
           (void)unprotect_from_peer(unsigned_parts, peer(server_a, same_id), rules(), counts);
         }).starts_with("140 "));
  const std::vector<BodyPart> sealed{protected_parts[2]};
  assert(error_of([&] {
           (void)unprotect_from_peer(sealed, peer(server_a, other), rules(), counts);
         }).starts_with("signalling: "));
  assert(error_of([&] {
           (void)unprotect_from_peer(sealed, peer(server_a, same_id), rules(), counts);
         }).starts_with("signalling: "));
  const auto clear = sds_parts();
  const auto passed = unprotect_from_peer(clear, peer(server_a, spk), rules(), counts);
  assert(passed.size() == clear.size() && passed[0].body == clear[0].body && passed[2].body == clear[2].body);
}
} // namespace

//------------------------------------------------------------------------------
int main() {
  Clause_6_5_ProtectedBothWays();
  Clause_6_5_2_3_2_Configuration();
  Clause_6_5_3_4_2_Refusals();
  std::cout << "peer_protection: all checks passed\n";
}
