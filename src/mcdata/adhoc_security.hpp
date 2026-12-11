//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

#pragma once
// End-to-end security of MCData ad hoc group data communications, header only so that the decisions are unit tested
// without the server: the preconfigured group whose security related information (its GMK) protects the payloads of
// an ad hoc group (chosen as for an MCPTT ad hoc group call, include/mcx/adhoc_call.hpp), when one is asked for, the
// participants that hold its GMK, and the requests that do not agree with the protection of their ad hoc group.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19).
#include <mcx/adhoc_call.hpp>

#include <nlohmann/json.hpp>

#include <optional>
#include <string>
#include <vector>

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.282 clause 24.1 ("the resulting ad hoc group uses the configuration of a separate preconfigured MCData group",
// "the security related information is used from this preconfigured group") with TS 24.481 clause 7.2.4.2: what
// select_adhoc_security_group and adhoc_security_member read of a group document as the MCData server holds it: its
// <preconfigured-group-use-only>, whether the GMS issues its GMK (TS 33.180 clause 5.7: a group with protected media)
// and its MCData members (the MCData IDs of the document's "mcdata" section).
inline nlohmann::json adhoc_security_view(const nlohmann::json &document) {
  nlohmann::json view{
      {"preconfigured_use_only", false}, {"protect_media", false}, {"members", nlohmann::json::array()}};
  if (!document.is_object()) return view;
  for (const auto *flag : {"preconfigured_use_only", "protect_media"})
    if (document.contains(flag) && document.at(flag).is_boolean()) view[flag] = document.at(flag);
  if (!document.contains("mcdata") || !document.at("mcdata").is_object()) return view;
  const auto &settings = document.at("mcdata");
  if (settings.contains("members") && settings.at("members").is_array())
    for (const auto &member : settings.at("members"))
      if (member.is_string()) view["members"].push_back(member);
  return view;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 24.4.2.2 step 14 (an INVITE with <end-to-end-security> "true": "shall determine the preconfigured
// group from which security related materials can be used by the adhoc group data communication participants to
// communicate securely"), clause 24.4.7.2 step 6 ii) (ad hoc group determination: "if the end-to-end encryption is
// required", the <preconfigured-group>) and clause 9.2.2.2.1 3A) a) iv) A) (an ad hoc group standalone SDS naming the
// <preconfigured-group> of a determination): whether a request that creates an ad hoc group asks for its end-to-end
// security. Local policy for the determination, which carries no indication: encryption is required when the server is
// configured with preconfigured groups for it (mcdata.adhoc.security_groups).
//   determination: an "ad-hoc-group-determination";  configured: security groups are configured;
//   end_to_end_security: the <end-to-end-security> of the request;  named: its <preconfigured-group>.
inline bool adhoc_security_requested(bool determination, bool configured,
                                     const std::optional<bool> &end_to_end_security, const std::string &named) {
  return end_to_end_security.value_or(false) || !named.empty() || (determination && configured);
}

//------------------------------------------------------------------------------
// The same for a request to an ad hoc group that exists (a follow-up SDS, a communication over the media plane to its
// identity): the group keeps the protection it was created with. Empty when the request agrees with it, else why not:
// end-to-end security asked for on a group created in the clear, or a <preconfigured-group> other than the group's.
//   security_group: the preconfigured group of the ad hoc group, empty for one in the clear.
inline std::string adhoc_security_conflict(const std::string &security_group,
                                           const std::optional<bool> &end_to_end_security, const std::string &named) {
  if (security_group.empty() && (end_to_end_security.value_or(false) || !named.empty()))
    return "end-to-end security for an adhoc group in the clear";
  if (!named.empty() && named != security_group) return "another preconfigured group than the adhoc group's";
  return {};
}

//------------------------------------------------------------------------------
// TS 33.180 clauses 5.7 and 8.4 with TS 24.282 clause 24.1: a participant of an end-to-end protected ad hoc group needs
// the GMK of its preconfigured group, which the GMS gives that group's members: the participants that are members
// (kept, in order) and those that are not (left out: they could not open a payload). view: adhoc_security_view of the
// preconfigured group's document.
struct AdhocSecured {
  std::vector<std::string> kept, left_out;
};

inline AdhocSecured adhoc_security_participants(const nlohmann::json &view,
                                                const std::vector<std::string> &participants) {
  AdhocSecured result;
  for (const auto &id : participants) (adhoc_security_member(view, id) ? result.kept : result.left_out).push_back(id);
  return result;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 6.6.3.1 with TS 33.180 clause 8.5.1 (bit 7 of the message type marks a Protected Payload message):
// a DATA PAYLOAD sent in the clear to an end-to-end protected ad hoc group is not passed on, as the clear media of a
// protected ad hoc group call is not (TS 24.379 clause 17.4.2.2); one protected for a group in the clear is passed on
// (the server holds no GMK and cannot tell under which key it is).
inline bool adhoc_clear_payload_refused(const std::string &security_group, bool protected_payload) {
  return !security_group.empty() && !protected_payload;
}

} // namespace mcx
