//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The protection of the signalling between an MC server and a peer server of its MC system with the SPK both share
// (TS 33.180 clauses 5.5 and 9.3.3): the confidentiality protected XML content and the XML signatures (TS 33.180
// clauses 9.3.4 and 9.3.5), and for MCData the MCData Data signalling payloads (TS 33.180 clauses 8.5.4 and 9.5.3).
// Used by the MCData server (DataServer); the MCPTT and MCVideo servers protect towards their peers in
// McServer::protect_outgoing and protect_incoming.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19).
#pragma once

#include "mcx/keying.hpp"
#include "mcx/sip.hpp"
#include "mcx/xml_security.hpp"
#include "parts/peers.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace mcx {

//------------------------------------------------------------------------------
// What the service protects between servers: the XML bodies that carry confidentiality protected content and their
// elements and attributes (TS 24.282 clause 4.6), the root namespace of the signatures body, and the wire profile of
// the Protected Payload message when the service's MCData Data signalling bodies (signalling_mime) are protected too.
struct PeerProtectionRules {
  std::function<bool(std::string_view)> protected_xml;
  const xmlsec::Profile *profile = nullptr;
  std::string signed_mime, signed_namespace;
  std::string signalling_mime;
  std::optional<keying::KeyParameterWireProfile> signalling_profile;
};

//------------------------------------------------------------------------------
// The protection applied and removed towards the peers, as the status reports it.
struct PeerProtectionCounts {
  std::uint64_t encrypted = 0, decrypted = 0, signed_bodies = 0, verified = 0, sealed = 0, opened = 0;
};

//------------------------------------------------------------------------------
// TS 33.180 clause 9.3.3 and TS 24.282 clauses 6.5.2.2 and 6.5.3.2: between servers the XPK is the SPK and the XPK-ID
// the SPK-ID; the key derives from them and the sending server's PSI (P0 of TS 33.180 annex F.1.4). Nothing when the
// peer has no SPK.
std::optional<xmlsec::Key> peer_xml_key(const ServicePeer &peer, const std::string &sender_uri);

//------------------------------------------------------------------------------
// TS 24.282 clauses 6.5.2.3.2, 6.5.3.3.2 and 6.6.3.3 (TS 33.180 clauses 9.3.4, 9.3.5 and 9.5): the bodies of a SIP
// request or response to the peer, protected under the SPK when <protection-between-mcdata-servers>
// <allow-signalling-protection> enables it (enabled; TS 24.484 clause 10.4.2.6: "true" when absent): the content of the
// protected XML encrypted, every XML MIME body signed, the MCData Data signalling bodies sealed. Throws, so that the
// message is not sent, when protection applies to a body and the peer has no SPK, or when it is not known whether
// it applies (no service configuration read: enabled is nothing); never sends in the clear instead.
std::vector<BodyPart> protect_for_peer(std::vector<BodyPart> parts, const ServicePeer &peer, const std::string &own_uri,
                                       std::optional<bool> enabled, const PeerProtectionRules &rules,
                                       PeerProtectionCounts &counts);

//------------------------------------------------------------------------------
// TS 24.282 clauses 6.5.1.4, 6.5.2.4, 6.5.3.4 and 6.6.3.4: the bodies of a SIP request or response from the peer with
// its protection removed under the SPK, signatures first: a signature that does not verify, or one under another key,
// throws "139 ..." (clause 6.5.3.4.2 steps 3 and 5), encrypted XML that cannot be decrypted "140 ..." (clause
// 6.5.2.4.2 steps 1 and 3), a protected MCData Data signalling body that cannot be opened "signalling ...". Content
// in the clear passes as it is.
std::vector<BodyPart> unprotect_from_peer(std::vector<BodyPart> parts, const ServicePeer &peer,
                                          const PeerProtectionRules &rules, PeerProtectionCounts &counts);

} // namespace mcx
