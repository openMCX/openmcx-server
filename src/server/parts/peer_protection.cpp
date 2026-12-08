//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The protection of the signalling between an MC server and its peer servers with the SPK (peer_protection.hpp).
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19).

#include "parts/peer_protection.hpp"

#include "mcx/http.hpp"

#include <algorithm>
#include <ctime>
#include <span>
#include <stdexcept>

namespace mcx {

namespace {
// TS 33.180 clause 8.5.1: bit 7 of the message type marks a Protected Payload message.
constexpr std::uint8_t protected_type_bit = 0x40;

//------------------------------------------------------------------------------
// Helper: whether a body is an MCData Data signalling body of the service, in the clear or protected.
bool signalling_part(const BodyPart &part, const PeerProtectionRules &rules, bool protected_body) {
  if (!rules.signalling_profile || part.content_type != rules.signalling_mime || part.body.empty()) return false;
  return ((static_cast<std::uint8_t>(part.body[0]) & protected_type_bit) != 0) == protected_body;
}

//------------------------------------------------------------------------------
// Helper: whether a body is an XML MIME body to sign (every one but the signatures body, TS 24.282 clause 6.5.3.1).
bool signable_part(const BodyPart &part, const PeerProtectionRules &rules) {
  return part.content_type != rules.signed_mime && xmlsec::is_xml_mime(part.content_type);
}

//------------------------------------------------------------------------------
// TS 33.180 annex E.6.10: an SPK past its Expiry time is no longer used (a provisioned SPK has none of its own,
// configured_spk).
void require_spk_in_use(const keying::KeyMessage &spk, const char *warning) {
  try {
    keying::require_in_use(spk, static_cast<std::uint64_t>(std::time(nullptr)));
  } catch (const std::exception &error) {
    throw std::runtime_error(std::string(warning) + "SPK " + std::to_string(spk.csb_id) + ": " + error.what());
  }
}
} // namespace

//------------------------------------------------------------------------------
// TS 33.180 clause 9.3.3: the XPK between servers is the SPK, the XPK-ID the SPK-ID.
std::optional<xmlsec::Key> peer_xml_key(const ServicePeer &peer, const std::string &sender_uri) {
  if (!peer.spk_key) return std::nullopt;
  return xmlsec::Key{peer.spk_key->key, peer.spk_key->csb_id, sender_uri};
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 6.5.2.3.2 (with 6.5.2.3.3 and 6.5.2.3.4), 6.5.3.3.2 (with 6.5.3.3.3) and 6.6.3.3: the bodies to
// the peer under the SPK. The MCData Data signalling bodies are sealed first (TS 33.180 clause 8.5.4, DPPK the SPK,
// clause 9.5.1), then the XML content encrypted, then every XML MIME body signed (TS 33.180 clause 9.3.5: "all XML
// MIME bodies").
std::vector<BodyPart> protect_for_peer(std::vector<BodyPart> parts, const ServicePeer &peer, const std::string &own_uri,
                                       std::optional<bool> enabled, const PeerProtectionRules &rules,
                                       PeerProtectionCounts &counts) {
  const auto any = [&parts](auto condition) { return std::any_of(parts.begin(), parts.end(), condition); };
  const bool encryptable = any([&rules](const BodyPart &part) {
    return rules.protected_xml(part.content_type) && !xmlsec::is_protected(part.body);
  });
  const bool signable = !any([&rules](const BodyPart &part) { return part.content_type == rules.signed_mime; }) &&
                        any([&rules](const BodyPart &part) { return signable_part(part, rules); });
  const bool sealable = any([&rules](const BodyPart &part) { return signalling_part(part, rules, false); });
  if (!encryptable && !signable && !sealable) return parts;
  if (!enabled)
    throw std::runtime_error(
        "the service configuration document has not been read: protection between servers unknown");
  if (!*enabled) return parts; // TS 24.282 clauses 6.5.2.3.2 and 6.5.3.3.2: "false": sent without protection
  const auto key = peer_xml_key(peer, own_uri);
  if (!key) throw std::runtime_error("no SPK of the peer server for the protection between servers enabled");
  require_spk_in_use(*peer.spk_key, "");
  if (sealable)
    for (auto &part : parts) {
      if (!signalling_part(part, rules, false)) continue;
      keying::ProtectedPayload message;
      message.message_type = static_cast<std::uint8_t>(part.body[0]) | protected_type_bit;
      message.unix_seconds = static_cast<std::uint64_t>(std::time(nullptr));
      message.dppk_id = peer.spk_key->csb_id;
      message.plain.assign(part.body.begin(), part.body.end());
      const auto sealed = keying::seal_payload(message, peer.spk_key->key, *rules.signalling_profile);
      part.body.assign(sealed.begin(), sealed.end());
      ++counts.sealed;
    }
  if (encryptable)
    for (auto &part : parts)
      if (rules.protected_xml(part.content_type) && !xmlsec::is_protected(part.body)) {
        part.body = xmlsec::encrypt(part.body, *key, *rules.profile);
        ++counts.encrypted;
      }
  if (signable) {
    std::vector<xmlsec::SignedBody> bodies;
    for (auto &part : parts)
      if (signable_part(part, rules)) {
        if (part.content_id.empty()) part.content_id = random_id().substr(0, 16) + "@mcx";
        bodies.push_back({part.content_id, part.body});
      }
    parts.push_back({rules.signed_mime, xmlsec::sign(bodies, *key, rules.signed_namespace)});
    ++counts.signed_bodies;
  }
  return parts;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 6.5.1.4 (integrity first, step 1), clauses 6.5.3.4.2, 6.5.2.4.2 and 6.5.2.4.3, and clause 6.6.3.4
// (TS 33.180 clause 8.5.4): the bodies from the peer opened under the SPK the XPK-ID names; the key is selected by the
// XPK-ID (6.5.3.4.2 step 4), and content under any other key than the SPK shared with this peer cannot be opened.
std::vector<BodyPart> unprotect_from_peer(std::vector<BodyPart> parts, const ServicePeer &peer,
                                          const PeerProtectionRules &rules, PeerProtectionCounts &counts) {
  const auto key = peer_xml_key(peer, peer.service_uri);
  const auto signatures = std::find_if(
      parts.begin(), parts.end(), [&rules](const BodyPart &part) { return part.content_type == rules.signed_mime; });
  if (signatures != parts.end()) {
    if (!key) throw std::runtime_error("139 no SPK of the peer server for the signatures");
    if (xmlsec::signature_key_id(signatures->body) != key->id)
      throw std::runtime_error("139 signatures under another key than the SPK of the peer server");
    require_spk_in_use(*peer.spk_key, "139 ");
    std::vector<xmlsec::SignedBody> bodies;
    for (const auto &part : parts)
      if (part.content_type != rules.signed_mime && !part.content_id.empty())
        bodies.push_back({part.content_id, part.body});
    try {
      (void)xmlsec::verify(signatures->body, bodies, *key);
    } catch (const std::exception &error) {
      throw std::runtime_error(std::string("139 ") + error.what());
    }
    ++counts.verified;
    parts.erase(signatures);
  }
  for (auto &part : parts) {
    if (!rules.protected_xml(part.content_type) || !xmlsec::is_protected(part.body)) continue;
    if (!key) throw std::runtime_error("140 no SPK of the peer server for the encrypted XML");
    if (xmlsec::key_id(part.body) != key->id)
      throw std::runtime_error("140 XML encrypted under another key than the SPK of the peer server");
    require_spk_in_use(*peer.spk_key, "140 ");
    try {
      part.body = xmlsec::decrypt(part.body, *key);
    } catch (const std::exception &error) {
      throw std::runtime_error(std::string("140 ") + error.what());
    }
    ++counts.decrypted;
  }
  for (auto &part : parts) {
    if (!signalling_part(part, rules, true)) continue;
    const std::span bytes(reinterpret_cast<const std::uint8_t *>(part.body.data()), part.body.size());
    if (!peer.spk_key) throw std::runtime_error("signalling: no SPK of the peer server");
    try {
      if (keying::payload_key_id(bytes) != peer.spk_key->csb_id)
        throw std::runtime_error("under another key than the SPK of the peer server");
      require_spk_in_use(*peer.spk_key, "");
      const auto opened = keying::open_payload(bytes, peer.spk_key->key, *rules.signalling_profile);
      if (opened.plain.empty() || (opened.message_type & 0x3f) != (opened.plain[0] & 0x3f) || (opened.plain[0] & 0xc0))
        throw std::runtime_error("protected signalling type mismatch");
      part.body.assign(opened.plain.begin(), opened.plain.end());
    } catch (const std::exception &error) {
      throw std::runtime_error(std::string("signalling: ") + error.what());
    }
    ++counts.opened;
  }
  return parts;
}

} // namespace mcx
