//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The KMS of a user of this domain (TS 33.180 clause 5.2.8.2.3 Case D: the KMS URIs "supported by the domain based on
// the user's (IDRr) current state") from a site configuration document, and whether an I_MESSAGE's receiver KMS is
// that one. Used by the MCPTT and MCVideo servers (McServer::user_kms_uri, McServer::kms_redirect); free of server
// state, so that the unit tests reach it.
//
// Specifications: TS 33.180 V19.4.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19).
#pragma once

#include <nlohmann/json.hpp>

#include <optional>
#include <string>
#include <string_view>

namespace mcx {

//------------------------------------------------------------------------------
// The KMS URI a site configuration document (the users[] of site.json) gives the user whose MC service ID (the
// id_claim member: mcptt_id, mcvideo_id or mcdata_id) is id: the KMS that provisions the user's key material (the
// <kms> of its MCS UE initial configuration, TS 24.484 clause 7.2.2.1 3) f)). std::nullopt when the user is not
// listed or has no (or an empty) kms_uri: the server's own Home KMS then. Malformed entries are skipped.
inline std::optional<std::string> site_user_kms(const nlohmann::json &site, std::string_view id_claim,
                                                std::string_view id) {
  if (!site.is_object() || id.empty()) return std::nullopt;
  const auto users = site.find("users");
  if (users == site.end() || !users->is_array()) return std::nullopt;
  for (const auto &user : *users) {
    if (!user.is_object()) continue;
    const auto own = user.find(std::string(id_claim));
    if (own == user.end() || !own->is_string() || own->get<std::string>() != id) continue;
    const auto kms = user.find("kms_uri");
    if (kms == user.end() || !kms->is_string() || kms->get<std::string>().empty()) return std::nullopt;
    return kms->get<std::string>();
  }
  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 33.180 clause 5.2.8.2.3 Case D: whether an MCX server in the path creates a KRR for an I_MESSAGE towards a
// user: its IDRkmsr (receiver_kms) is not the KMS that keys the user (user_kms). An unreadable IDRkmsr (empty) is
// left to the receiver.
inline bool kms_redirect_needed(std::string_view receiver_kms, std::string_view user_kms) {
  return !receiver_kms.empty() && !user_kms.empty() && receiver_kms != user_kms;
}

} // namespace mcx
