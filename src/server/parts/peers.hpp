//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The peers of an MC server: the other participating and controlling servers of its own MC system (TS 23.379 clause
// 7.5.2.4 over MCPTT-3), from the configuration: their addresses, route, PSI and the Signalling Protection Key shared
// with them (TS 33.180 clause 5.5). Used by the MCPTT and MCVideo servers (McServer), which can run as a split of a
// participating and a controlling function.
//
// Specifications: TS 23.379 V19.11.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19), RFC 3261.
#pragma once

#include "mcx/keying.hpp"
#include "mcx/protected_call.hpp"
#include "mcx/runtime.hpp"
#include "mcx/sip.hpp"

#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace mcx {
//------------------------------------------------------------------------------
// A configured peer. Every configured peer is trusted: its requests are accepted by source address.
struct ServicePeer {
  // host: its SIP host; route: the Route towards it; service_uri: its PSI. media_host: its media address when it
  // differs from its SIP host (a server on several networks).
  std::string host, media_host, route, service_uri;
  // A controlling server of this system.
  bool controlling = false;
  // TS 33.180 clauses 5.5 and 9.4.5: the SPK as the KFC of the floor and media control between the two servers.
  std::shared_ptr<ProtectedCall> spk;
  // TS 33.180 clauses 5.5 and 11.1.3: the SPK of the signalling bodies and XML exchanged with the peer (the XPK).
  std::optional<keying::KeyMessage> spk_key;
};

using PeerMap = std::map<std::string, ServicePeer>;

//------------------------------------------------------------------------------
// TS 33.180 clause 5.5: an SPK provisioned in the configuration ({"id", "key", "rand"}, hex), with purpose tag 3 in
// its SPK-ID; it is active from now with no expiry of its own, named after the peer.
keying::KeyMessage configured_spk(const Json &spk, const std::string &name);

//------------------------------------------------------------------------------
// A peer from the configuration's "servers" entry.
ServicePeer configured_peer(const std::string &name, const Json &entry, bool disable_tls);

//------------------------------------------------------------------------------
// Helper: the IPv4 address a host name resolves to, or empty when it does not resolve.
std::string address_of(const std::string &host);

//------------------------------------------------------------------------------
// Helper: the configured peer whose SIP host or media host has the address; empty for none.
std::string peer_at(const PeerMap &peers, const std::string &address);

//------------------------------------------------------------------------------
// Helper: whether a media description came from the peer's media address.
bool peer_media(const ServicePeer &peer, const std::string &address);

//------------------------------------------------------------------------------
// RFC 3261 section 8.1.2: the header fields with a loose Route towards the peer added.
std::vector<SipHeader> peer_route(const PeerMap &peers, const std::string &peer, std::vector<SipHeader> headers);

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.4.1.1 NOTE 4: the participating servers of users from the configuration ({MC service ID:
// peer name}); a name that is not a configured peer is refused.
std::map<std::string, std::string> configured_peer_users(const Json &servers, const PeerMap &peers);

//------------------------------------------------------------------------------
// TS 24.379 clauses 10.1.1.4.1.1 step 2, 6.3.3.1.7 step 2 and 6.3.3.1.11 step 4 at the terminating participating
// function: the MC service ID in <mcptt-request-uri> (info) of an INVITE or MESSAGE that a peer's controlling function
// sent to this function's PSI (own_psi); empty when the request is not one. An INVITE of a
// controlling function has a focus Contact (clause 6.3.3.1.2 step 1). A request a peer's participating function passes
// on to a controlling function names its own user in <mcptt-calling-user-id> (clause 6.3.2.1.3): when this server
// controls calls (controls), a MESSAGE whose calling user the peer serves (served_by_peer) is not one.
std::string psi_request_user(const SipMessage &message, const McpttInfo &info, const std::string &own_psi,
                             const ServicePeer &peer, bool controls, bool served_by_peer);
} // namespace mcx
