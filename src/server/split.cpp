//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The split of an MC server into participating and controlling functions within one MC system, over MCPTT-3
// (TS 23.379 clause 7.5.2.4): routes, peer registration, relays.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 23.379 V19.11.0 (Rel-19).

#include "server.hpp"

namespace mcx {

//------------------------------------------------------------------------------
// Helper: the configured peer servers.
const PeerMap &McServer::PartsGlue::peer_table() const { return server_.peers_; }

//------------------------------------------------------------------------------
// Helper: the server controlling a group's calls, empty for this server.
std::string McServer::PartsGlue::registration_group_controller(const std::string &group) {
  return server_.group_controller(group);
}

//------------------------------------------------------------------------------
// Helper: <service>.registration_refresh_ms, every minute by default.
std::uint64_t McServer::PartsGlue::registration_refresh_ms() const {
  return server_.cfg_.at(server_.svc_.name).value("registration_refresh_ms", 60000U);
}

//------------------------------------------------------------------------------
// Helper: every user known here.
void McServer::PartsGlue::each_registration_user(const std::function<void(const PeerUser &)> &visit) {
  for (const auto &[sip, user] : server_.users_) visit(server_.peer_user(user));
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.6, last paragraph: the server owning the group refused a served user's affiliation (the
// group entry is removed) or de-affiliation (clause 9.2.2.3.3 step 10 a0: the user stays affiliated, as on a single
// server, deaffiliation_forbidden); the user's subscribers are told the outcome (clause 9.2.2.2.5).
void McServer::PartsGlue::registration_refused(const std::string &id, const std::string &group, bool deaffiliation) {
  auto *user = server_.by_id(id);
  if (!user || !user->peer.empty() || user->groups.contains(group) == deaffiliation) return;
  auto groups = user->groups;
  if (deaffiliation)
    groups.insert(group);
  else
    groups.erase(group);
  event(deaffiliation ? "deaffiliation_refused" : "affiliation_refused",
        {{"user_id", id}, {"group_id", group}, {"reason", "refused by the controlling server"}});
  server_.apply_affiliation(*user, std::move(groups));
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.3.3: a participating-only server takes no affiliation from its peers.
bool McServer::PartsGlue::registration_accepted() const { return server_.role_ != "participating"; }

//------------------------------------------------------------------------------
// Helper: the user with the MC service ID, live or not.
std::optional<PeerUser> McServer::PartsGlue::registration_user_by_id(const std::string &id) {
  const auto *user = server_.by_id(id);
  return user ? std::optional(server_.peer_user(*user)) : std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.3.3 steps 4 and 5: an affiliation to a group of the GMS controlled here, of a member of the
// group (or of a regroup the peer vouches for).
bool McServer::PartsGlue::registration_group_allowed(const std::string &group, const std::string &id,
                                                     const std::string &peer) {
  if (!server_.group_controller(group).empty()) return false;
  try {
    return server_.member(server_.group_profile(group), id) || server_.regroup_vouched(group, peer);
  } catch (const std::exception &) { // no group document
    return false;
  }
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.3.3 step 10 a0 (deaffiliation_forbidden).
bool McServer::PartsGlue::deaffiliation_refused(const std::string &id, const std::string &group) {
  const auto *user = server_.by_id(id);
  return user && !server_.deaffiliation_forbidden(*user, {group}).empty();
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.3.3 steps 10 a) and 11: the user's entry at this controlling server, served by the peer: its
// client, its group affiliations (apply_affiliation), with no end of its own (Expires 4294967295, step 6). A user
// moving from another peer loses its calls.
void McServer::PartsGlue::peer_affiliation(const std::string &id, const std::string &client, const std::string &peer,
                                           const std::string &group, bool affiliated) {
  auto &user = server_.peer_served(id, peer);
  if (!client.empty()) user.client = client;
  auto groups = user.groups;
  if (affiliated)
    groups.insert(group);
  else
    groups.erase(group);
  if (groups != user.groups) server_.apply_affiliation(user, std::move(groups));
}

//------------------------------------------------------------------------------
// The entry of a user served by a peer, learned from the peer's affiliations and requests (TS 24.379 clauses
// 9.2.2.3.3 and 6.3.2.1.3: the MC service ID from <mcptt-calling-user-id>) or configured (configured_peer_users):
// keyed by its MC service ID. The requests this controlling server sends towards it go to that peer's PSI
// (user_request_uri, through the peer's route, user_route). How the controlling function finds the participating
// function serving a user is out of the scope of TS 24.379 (clause 10.1.1.4.1.1 NOTE 4). A user moving from another
// peer loses its calls.
McServer::User &McServer::peer_served(const std::string &id, const std::string &peer) {
  auto *user = by_id(id);
  if (!user) {
    user = &users_[id];
    user->id = user->sip = id;
  }
  if (!user->peer.empty() && user->peer != peer) schedule([this, id] { disconnect_user(id); });
  user->peer = peer;
  user->expires = std::time(nullptr) + static_cast<std::time_t>(max_expires_s);
  return *user;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.4.1.1 NOTE 4 (how the controlling function finds the terminating participating function of a
// user is out of its scope): <service>.participating_servers, {MC service ID: peer}, names the peer serving each user
// before that peer passed on any affiliation or request of the user, so that the user can be called from here at once.
// A participating-only server controls no calls and takes none. What a peer later passes on for a user moves it there.
void McServer::configured_peer_users(const Json &servers) {
  const auto users = mcx::configured_peer_users(servers, peers_);
  if (!users.empty() && role_ == "participating")
    throw std::runtime_error(std::string("a participating server takes no ") + svc_.name + ".participating_servers");
  for (const auto &[id, peer] : users)
    if (!by_id(id)) peer_served(id, peer);
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 10.1.1.3.2, 11.1.1.3.2 and 6.3.2.2.11 at the terminating participating function, with clauses
// 10.1.1.4.1.1 step 2, 6.3.3.1.7 step 2 and 6.3.3.1.11 step 4 of the controlling function: the user served here that a
// peer's controlling function addressed at this function's PSI, named in <mcptt-request-uri> (psi_request_user);
// nullptr for none.
McServer::User *McServer::psi_target(const SipMessage &message, const std::string &peer) {
  if (legs_.contains(message.dialog_id) || (message.method != "INVITE" && message.method != "MESSAGE")) return nullptr;
  McpttInfo info;
  try {
    info = message_info(message, svc_);
  } catch (const std::exception &) {
    return nullptr;
  }
  const auto *caller = info.calling_user.empty() ? nullptr : by_id(info.calling_user);
  const auto id = psi_request_user(message, info, own_service_uri(), peers_.at(peer), role_ != "participating",
                                   caller && caller->peer == peer);
  auto *user = id.empty() ? nullptr : by_id(id);
  return user && user->peer.empty() ? user : nullptr;
}

//------------------------------------------------------------------------------
// Helper: the server controlling a group's calls, or empty for this server.
std::string McServer::group_controller(const std::string &group) const {
  const auto groups = cfg_.at(svc_.name).value("group_controllers", Json::object());
  // A regroup is controlled where it was created (TS 24.379 clause 16). A record kept only to pass a regroup notice
  // on to users names the function that sent the notice, which for a temporary group may be the controlling function
  // of a constituent group (TS 24.379 clause 10.1.1.5); a configured controller of the group takes precedence then.
  if (const auto regroup = regroups_.find(group); regroup != regroups_.end()) {
    const auto &held = regroup->second;
    const bool passing = !held.temporary && !held.controlling && held.creator.empty();
    if (!(passing && groups.contains(group))) return held.controller;
  }
  if (groups.contains(group)) return groups.at(group).get<std::string>();
  return role_ == "participating" ? controller_ : std::string{};
}

//------------------------------------------------------------------------------
// Helper: the server owning the functional aliases this server's users activate:
// mcptt.functional_alias_controller, else as for private calls.
std::string McServer::alias_controller() const {
  const auto owner = cfg_.at(svc_.name).value("functional_alias_controller", std::string{});
  return owner.empty() ? call_controller() : owner;
}

//------------------------------------------------------------------------------
// Helper: the URI of a name-addr header value (inside '<' and '>'), else the value up to its first ';'.
std::string McServer::header_uri(std::string_view value) {
  const auto start = value.find('<'), end = value.find('>');
  if (start == std::string_view::npos || end == std::string_view::npos || end < start)
    return std::string(value.substr(0, value.find(';')));
  return std::string(value.substr(start + 1, end - start - 1));
}

//------------------------------------------------------------------------------
// Helper: the first free offset from media.rtp_port (in steps of two) among the legs and relays.
unsigned McServer::media_offset() const {
  std::set<unsigned> used;
  for (const auto &[dialog, leg] : legs_) used.insert(leg->local.audio_port);
  for (const auto &[dialog, relay] : relays_) used.insert(relay->local.audio_port);
  for (const auto &[dialog, session] : pre_sessions_) used.insert(session->local.audio_port);
  const unsigned base = cfg_.at("media").at("rtp_port").get<unsigned>();
  for (unsigned offset = 0; offset < 2 * media_slots; offset += 2)
    if (!used.contains(base + offset)) return offset;
  throw CapacityReached();
}

//------------------------------------------------------------------------------
// Helper: the Retry-After (seconds) of the 500 answered when no media ports are free.
unsigned McServer::capacity_retry_after() const { return cfg_.at("media").value("capacity_retry_after_s", 5u); }

//------------------------------------------------------------------------------
// Helper: a relay for a user's call through a peer, with its own audio, floor (and video) ports.
std::shared_ptr<McServer::Relay> McServer::make_relay(const std::string &user, const std::string &peer) {
  auto relay = std::make_shared<Relay>();
  relay->user = user;
  relay->peer = peer;
  const auto offset = media_offset();
  relay->local = local_media(cfg_, offset);
  const auto address = cfg_.at("media").at("bind").get<std::string>();
  relay->audio = std::make_unique<UdpSocket>(address, relay->local.audio_port);
  relay->floor = std::make_unique<UdpSocket>(address, relay->local.floor_port);
  // The service's media besides speech and floor control, with the same offset as the audio, as for a leg.
  relay->video = service_media(relay->local, offset, address);
  return relay;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 4.3.3.1: one side's media of a relay after an SDP offer or answer ([client_side]: the client's).
// A change of that side's media plane control channel (its address, port or "mc_floor_ssrc") starts its floor control
// stream again: the SSRC learned from it without multiplexing (Relay::client_seen_ssrc, peer_seen_ssrc) is learned
// again from its next packet.
void McServer::set_relay_remote(Relay &relay, bool client_side, const MediaDescription &media) {
  auto &remote = client_side ? relay.client_remote : relay.peer_remote;
  auto &seen = client_side ? relay.client_seen_ssrc : relay.peer_seen_ssrc;
  if (remote && (remote->floor_ssrc != media.floor_ssrc || remote->floor_port != media.floor_port ||
                 remote->floor_address != media.floor_address))
    seen = 0;
  remote = media;
}

//------------------------------------------------------------------------------
// Helper: a media description with this server's addresses and ports in place of the other side's.
MediaDescription McServer::mirror(MediaDescription media, const MediaDescription &local) {
  media.address = media.floor_address = local.address;
  media.audio_port = local.audio_port;
  media.rtcp_port = local.rtcp_port;
  media.floor_port = local.floor_port;
  if (media.video && local.video) {
    media.video->port = local.video->port;
    media.video->rtcp_port = local.video->rtcp_port;
  }
  return media;
}

//------------------------------------------------------------------------------
// Helper: the SDP of a message's body parts, if it has one.
std::optional<MediaDescription> McServer::sdp_of(const std::vector<BodyPart> &parts) {
  for (const auto &part : parts)
    if (part.content_type.starts_with("application/sdp")) return parse_sdp(part.body);
  return std::nullopt;
}

//------------------------------------------------------------------------------
// Helper: the body parts other than the SDP.
std::vector<BodyPart> McServer::application_parts(const std::vector<BodyPart> &parts) {
  std::vector<BodyPart> result;
  for (const auto &part : parts)
    if (!part.content_type.starts_with("application/sdp")) result.push_back(part);
  return result;
}

//------------------------------------------------------------------------------
// Helper: the headers a relay passes on. The SIP engine adds its own Contact, route and
// session timer headers.
std::vector<SipHeader> McServer::relayed_headers(const std::vector<SipHeader> &headers) {
  static const std::set<std::string> names{
      "accept-contact", "answer-mode", "priv-answer-mode",   "resource-priority", "alert-info",
      "feature-caps",   "warning",     "p-asserted-service", "info-package",      "content-disposition"};
  std::vector<SipHeader> result;
  for (const auto &header : headers) {
    auto name = header.name;
    for (auto &character : name) character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
    if (names.contains(name)) result.push_back(header);
  }
  return result;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.2.1.3 step 4 (and clauses 10.1.3.3, 16.2.2.2 step 5 e) for the requests other than INVITE): a
// request the participating function passes on for a served user asserts the participating function's PSI, not the
// user's identity; the user is named in the service information (with_calling_user).
std::vector<SipHeader> McServer::relayed_to(const std::string &peer, std::vector<SipHeader> headers) const {
  headers.push_back({"P-Asserted-Identity", "<" + own_service_uri() + ">"});
  return route_to(peer, std::move(headers));
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.3.2.1.3 step 8 with 10.1.1.3.1.1 step 5 (and 11.1.1.3.1.1, 10.1.3.3 step 5, TS 24.281 likewise):
// the service information of the request, copied, with <mcptt-calling-user-id> set to the served user's MC service
// ID; one with that element alone when the request has none. A signature of the client (TS 24.379 clause 6.6.3) no
// longer covers the changed body and is left out: the body to the peer is signed with the SPK as the protection
// between servers asks (protect_outgoing).
std::vector<BodyPart> McServer::with_calling_user(std::vector<BodyPart> parts, const std::string &id) const {
  std::erase_if(parts, [](const BodyPart &part) { return part.content_type == signed_mime; });
  bool found = false;
  for (auto &part : parts)
    if (part.content_type == svc_.info_mime) {
      part.body = service_info_with_calling_user(part.body, id, svc_);
      found = true;
    }
  if (!found) {
    McpttInfo info;
    info.calling_user = id;
    parts.push_back({svc_.info_mime, service_info_xml_(info)});
  }
  return parts;
}

//------------------------------------------------------------------------------
// Helper: the request with its bodies as with_calling_user gives them.
SipMessage McServer::relayed_for(const SipMessage &message, const std::string &id) const {
  auto relayed = message;
  relayed.parts = with_calling_user(message.parts.empty() && !message.body.empty()
                                        ? parse_body_parts(message.content_type, message.body)
                                        : message.parts,
                                    id);
  std::tie(relayed.content_type, relayed.body) = message_body(relayed.parts, "mcx-" + random_id());
  return relayed;
}

//------------------------------------------------------------------------------
// Helper: the user served here with the public user identity, else with the MC service ID.
McServer::User *McServer::served_target(const std::string &uri) {
  if (const auto found = users_.find(uri); found != users_.end())
    return found->second.peer.empty() ? &found->second : nullptr;
  auto *user = by_id(uri);
  return user && user->peer.empty() ? user : nullptr;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 4.5: the participating function allocates its own MCPTT session identity for one received
// from the controlling function and keeps the mapping (the most recent 1024).
std::string McServer::session_alias(const std::string &peer, const std::string &remote) {
  for (const auto &[alias, target] : session_aliases_)
    if (target.peer == peer && target.remote == remote) return alias;
  // Keep the controlling function's session identifier, so that within one
  // domain the alias is the controlling function's session URI itself.
  const auto marker = remote.find(";mcptt-session=");
  auto alias =
      session_service_ + (marker == std::string::npos ? ";mcptt-session=" + random_id() : remote.substr(marker));
  if (session_aliases_.contains(alias)) alias = session_service_ + ";mcptt-session=" + random_id();
  session_aliases_[alias] = {peer, remote};
  alias_order_.push_back(alias);
  // Beyond the limit the oldest alias no call uses goes; one still in use stays (its call needs it), and so does
  // the new one (last).
  for (auto oldest = alias_order_.begin();
       alias_order_.size() > max_session_aliases && std::next(oldest) != alias_order_.end();)
    if (session_alias_in_use(*oldest))
      ++oldest;
    else {
      session_aliases_.erase(*oldest);
      oldest = alias_order_.erase(oldest);
    }
  return alias;
}

//------------------------------------------------------------------------------
// Helper: whether a relayed call or a relayed conference subscription uses the session alias.
bool McServer::session_alias_in_use(const std::string &alias) const {
  return std::any_of(relays_.begin(), relays_.end(),
                     [&](const auto &entry) { return !entry.second->ended && entry.second->alias == alias; }) ||
         std::any_of(conference_relays_.begin(), conference_relays_.end(),
                     [&](const auto &entry) { return entry.second->alias == alias; });
}

//------------------------------------------------------------------------------
// Helper: a relay is found by the dialog on either side.
void McServer::add_relay(const std::shared_ptr<Relay> &relay) {
  relays_[relay->client_dialog] = relay;
  relays_[relay->peer_dialog] = relay;
}

} // namespace mcx
