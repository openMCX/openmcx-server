//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// Peer registration, both sides (peer_registration.hpp). The clauses are those of TS 24.379 clause 9.2.2; TS 24.281
// clauses 8.2.2.2.6 and 8.2.2.3.3 are the same for MCVideo, without step 10 a0, and TS 24.282 clauses 8.3.2.6 and
// 8.3.3.3 for MCData, without step 10 a0, with the MCData service information (annex D.1).
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), TS 24.282 V19.7.0 (Rel-19), RFC 3261,
// RFC 3856, RFC 3903.

#include "parts/peer_registration.hpp"

#include "mcx/http.hpp"
#include "mcx/mcdata.hpp"
#include "request_values.hpp"

#include <ctime>
#include <tuple>

namespace mcx {

//------------------------------------------------------------------------------
PeerRegistration::PeerRegistration(PeerRegistrationHost &host, const ServiceProfile &service)
    : host_(host), service_(service) {}

//------------------------------------------------------------------------------
// Helper: an event name with the service's prefix.
std::string PeerRegistration::event_name(std::string_view suffix) const {
  return std::string(service_.event_prefix) + std::string(suffix);
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.6 step 2 (TS 24.281 clause 8.2.2.2.6, TS 24.282 clause 8.3.2.6 step 2): the service
// information of a peer registration: the group in <...-request-uri>, the user in <...-calling-user-id>. MCData has its
// own document (TS 24.282 annex D.1).
std::string PeerRegistration::info_body(const std::string &group, const std::string &id) const {
  if (service_.service == Service::mcdata) {
    mcdata::Info info;
    info.request_uri = group;
    info.calling_user = id;
    return mcdata::info_xml(info);
  }
  McpttInfo info;
  info.request_uri = group;
  info.calling_user = id;
  return service_info_xml(info, service_);
}

//------------------------------------------------------------------------------
// Helper: the group and the user of a received peer registration (info_body); throws when the body is missing.
std::pair<std::string, std::string> PeerRegistration::info_of(const SipMessage &message) const {
  if (service_.service != Service::mcdata) {
    const auto info = message_info(message, service_);
    return {info.request_uri, info.calling_user};
  }
  std::optional<mcdata::Info> found;
  for (const auto &part : message.parts)
    if (part.content_type == service_.info_mime) {
      if (found) throw std::runtime_error("duplicate MCData info");
      found = mcdata::parse_info(part.body);
    }
  if (!found) throw std::runtime_error("MCData information missing");
  return {found->request_uri, found->calling_user};
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.6: the PUBLISH of one served user's (de-)affiliation to one group, to the peer owning the
// group: the Request-URI its PSI (step 1); the service information with the group in <mcptt-request-uri> and the user
// in <mcptt-calling-user-id> (step 2); the service's ICSI in P-Asserted-Service (step 3); Expires 4294967295 for an
// affiliation (step 4), 0 for a de-affiliation (step 5); this server's PSI in P-Asserted-Identity (step 6); a new p-id
// (step 7) and the per-group affiliation PIDF with the user's client while it is affiliated (step 10). RFC 3856: Event
// "presence". The bodies are protected as any body to that peer. A final response above 299 refuses the change (last
// paragraph): an affiliation is removed from the user, a refused de-affiliation (clause 9.2.2.3.3 step 10 a0) keeps
// the user affiliated (registration_refused).
void PeerRegistration::publish_group(const std::string &id, const std::string &client, const std::string &group,
                                     const std::string &name, bool affiliate, bool refresh) {
  GroupAffiliation affiliation;
  affiliation.group_id = group;
  affiliation.user_id = id;
  affiliation.publication_id = random_id();
  if (affiliate) affiliation.clients = {client};
  affiliation.mcvideo = service_.service == Service::mcvideo;
  affiliation.mcdata = service_.service == Service::mcdata;
  const std::string expires = affiliate ? "4294967295" : "0";
  std::vector<SipHeader> headers{{"Event", "presence"},
                                 {"Expires", expires},
                                 {"P-Asserted-Identity", "<" + host_.service_uri() + ">"},
                                 {"P-Asserted-Service", service_.icsi}};
  try {
    const auto parts = host_.seal_for_peer(name, {{service_.info_mime, info_body(group, id)},
                                                  {"application/pidf+xml", group_affiliation_xml(affiliation)}});
    const auto [type, body] = message_body(parts, "mcx-" + random_id());
    host_.publish(host_.peer_table().at(name).service_uri, type, body, host_.route_to(name, std::move(headers)),
                  [this, id, client, group, name, affiliate, refresh](const SipResponse &response) {
                    if (response.status_code < 200) return;
                    host_.schedule([this, id, client, group, name, affiliate, refresh, status = response.status_code] {
                      if (status >= 300 || !refresh)
                        event(event_name("peer_affiliation_published"), {{"user_id", id},
                                                                         {"group_id", group},
                                                                         {"server", name},
                                                                         {"affiliate", affiliate},
                                                                         {"status", status}});
                      if (status < 300) return;
                      // What was published matches the outcome: the user's change below publishes nothing.
                      if (affiliate) {
                        if (const auto found = published_.find(id); found != published_.end())
                          found->second.groups.erase(group);
                      } else {
                        auto &kept = published_[id];
                        if (kept.client.empty()) kept.client = client;
                        kept.groups[group] = name;
                      }
                      host_.registration_refused(id, group, !affiliate);
                    });
                  });
  } catch (const std::exception &error) {
    event(event_name("peer_affiliation_failed"),
          {{"user_id", id}, {"group_id", group}, {"server", name}, {"reason", error.what()}});
  }
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.6 (NOTE 1: one user per PUBLISH): each group whose affiliation changed for a served user
// goes to the controlling server owning that group, one PUBLISH per group: an affiliation for a group newly affiliated
// (or for every group when the client changed, or on a refresh: "due to near expiration of the previously published
// information"), a de-affiliation for a group no longer affiliated. A user whose service authorisation ended, who is
// withdrawn, or whose affiliations are not current, is affiliated to no group.
void PeerRegistration::publish(const PeerUser &user, bool withdraw, bool refresh) {
  if (!user.peer.empty()) return;
  std::map<std::string, std::string> wanted;
  if (!withdraw && user.expires > std::time(nullptr) && user.affiliations_current)
    for (const auto &group : user.groups) {
      const auto name = host_.registration_group_controller(group);
      const auto peer = host_.peer_table().find(name);
      if (peer != host_.peer_table().end() && peer->second.controlling) wanted[group] = name;
    }
  const auto found = published_.find(user.id);
  const Published before = found == published_.end() ? Published{} : found->second;
  if (wanted.empty())
    published_.erase(user.id);
  else
    published_[user.id] = {user.client, wanted};
  for (const auto &[group, name] : before.groups)
    if (const auto kept = wanted.find(group); kept == wanted.end() || kept->second != name)
      publish_group(user.id, before.client, group, name, false, refresh);
  for (const auto &[group, name] : wanted)
    if (const auto was = before.groups.find(group);
        refresh || before.client != user.client || was == before.groups.end() || was->second != name)
      publish_group(user.id, user.client, group, name, true, refresh);
}

//------------------------------------------------------------------------------
// Helper: the affiliations published again every <service>.registration_refresh_ms, so that a restarted peer learns
// them again.
void PeerRegistration::refresh(std::uint64_t now) {
  const auto period = host_.registration_refresh_ms();
  if (!period || host_.peer_table().empty() || now - last_refresh_ < period) return;
  last_refresh_ = now;
  host_.each_registration_user([&](const PeerUser &user) {
    if (user.peer.empty() && user.expires > std::time(nullptr)) publish(user, false, true);
  });
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.3.3 (TS 24.281 clause 8.2.2.3.3): the server owning the group receives a peer's affiliation
// status change of one user to one group: the group from <mcptt-request-uri> (step 1), the user from
// <mcptt-calling-user-id> (step 2); 423 with Min-Expires 4294967295 for no Expires or one between 0 and 4294967295
// (step 3); 403 for a group of no GMS document or not controlled here, or a user who is no member (steps 4 and 5); 403
// for a de-affiliation the group document forbids (step 10 a0, before the 200 of step 6 that it replaces); else 200
// with the Expires (step 6). A document about another group or user changes nothing (steps 7 and 8); otherwise the
// user's entry is removed from the group (step 10 a) or set with its client (step 11), learning the peer serving the
// user. A participating-only server, and a user served here, are refused (403).
SipResponse PeerRegistration::receive(const SipMessage &message, const std::string &peer) {
  SipResponse response;
  response.status_code = 403;
  if (!host_.registration_accepted()) return response;
  std::string group, id;
  std::optional<GroupAffiliation> document;
  try {
    std::tie(group, id) = info_of(message);
    for (const auto &part : message.parts)
      if (part.content_type == "application/pidf+xml") {
        if (document) throw std::runtime_error("duplicate PIDF");
        document = parse_group_affiliation(part.body);
      }
  } catch (const std::exception &) {
    response.status_code = 400;
    return response;
  }
  // Step 1: the group, step 2: the user (info_of).
  if (group.empty() || id.empty() || !document) {
    response.status_code = 400;
    return response;
  }
  const auto header = get_header(message.headers, "Expires");
  const auto expires = parse_expires(header);
  if (header.empty() || (expires && *expires != 0 && *expires < max_expires_s)) { // step 3
    response.status_code = 423;
    response.headers = {{"Min-Expires", std::to_string(max_expires_s)}};
    return response;
  }
  if (!expires) {
    response.status_code = 400;
    return response;
  }
  const auto refuse = [&](const char *reason) {
    event(event_name("peer_affiliation_refused"),
          {{"user_id", id}, {"group_id", group}, {"server", peer}, {"reason", reason}});
    return response;
  };
  if (const auto user = host_.registration_user_by_id(id);
      user && user->peer.empty() && user->expires > std::time(nullptr))
    return refuse("user served here");
  if (!host_.registration_group_allowed(group, id, peer)) return refuse("unknown group or not a member"); // 4, 5
  const bool removing = *expires == 0;
  const bool applies = document->group_id == group && document->user_id == id && // steps 7 and 8
                       document->mcvideo == (service_.service == Service::mcvideo) &&
                       document->mcdata == (service_.service == Service::mcdata);
  if (removing && applies && host_.deaffiliation_refused(id, group)) return refuse("de-affiliation forbidden");
  response.status_code = 200; // step 6
  response.headers = {{"Expires", std::to_string(*expires)}};
  if (!applies) return response;
  const bool affiliated = !removing && !document->clients.empty();
  host_.peer_affiliation(id, document->clients.empty() ? std::string{} : document->clients.front(), peer, group,
                         affiliated);
  event(event_name("peer_affiliation"), {{"user_id", id},
                                         {"group_id", group},
                                         {"server", peer},
                                         {"affiliated", affiliated},
                                         {"p_id", document->publication_id}});
  return response;
}

} // namespace mcx
