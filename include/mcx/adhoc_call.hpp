//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Ad hoc group call admission: the authorisation of the request, the participant criteria and the participant list
// modification; the ad hoc group emergency alert's request kinds, recipient determination and receipt; the "SIP REFER
// request for a pre-established session" of an ad hoc group call at the participating function (TS 24.379 clauses
// 17.3.2.2.1 and 17.3.4.2.1).
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19).
#pragma once
#include "mcx/protocol.hpp"
#include "mcx/refer.hpp"
#include "mcx/sip.hpp"
#include "mcx/warning.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace mcx {
//------------------------------------------------------------------------------
// TS 33.180 clauses 9.4.1 and 9.4.2: "RTCP encryption is required between the MC UE and MCX Server"; floor (and
// transmission) control between a client and the server is protected under the client's CSK. An ad hoc group has no
// group document whose <protect-floor-control-signalling> (TS 24.481 clause 7.2.8) a prearranged group call follows,
// so its floor control is protected as the server's keying configuration says (security.protect_floor, the same
// setting its clients read), and only with the server's key management client (keyed). security: the server's
// "security" block, or null.
inline bool adhoc_floor_protected(const nlohmann::json &security, bool keyed) {
  return keyed && security.is_object() && security.contains("protect_floor") &&
         security.at("protect_floor").is_boolean() && security.at("protect_floor").get<bool>();
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.3.2.1.1 step 9 and clause 17.4.2.2 steps 4 to 7: the outcome of ad hoc group call admission.
//   service: server mcptt.adhoc_call  {"enabled": bool, "max_participants": N}
//            (<allow-adhoc-group-call-support>, <max-no-participants>)
//   policy:  user profile adhoc_call  {"allow": bool}  (<allow-adhoc-group-call>)
// Absent elements deny, as in the service configuration and profile schemas.
struct AdhocCallDecision {
  int status = 0; // 0 admits the request
  std::string warning;

  explicit operator bool() const { return status == 0; }
};

//------------------------------------------------------------------------------
// TS 24.379 clause 17.3.2.1.1 step 9 and clause 17.4.2.2 steps 4 to 7: ad hoc group call admission. On success,
// invitees holds the listed users without the caller, in order.
inline AdhocCallDecision authorize_adhoc_call(const nlohmann::json &service, const nlohmann::json &policy,
                                              const std::string &caller, std::vector<std::string> &invitees,
                                              bool has_criteria = false,
                                              const ServiceProfile &mc_service = mcptt_service) {
  const auto deny = [](int status, std::string warning) { return AdhocCallDecision{status, std::move(warning)}; };
  const auto flag = [](const nlohmann::json &object, const char *key) {
    return object.is_object() && object.contains(key) && object.at(key).is_boolean() && object.at(key).get<bool>();
  };
  if (!flag(policy, "allow")) return deny(403, warning_text(mc_service, Warning::adhoc_initiation_not_authorised));
  if (!flag(service, "enabled")) return deny(403, warning_text(mc_service, Warning::adhoc_not_supported));
  // A list together with criteria is ambiguous (TS 24.379 clause 17.4.2.2 step 7). Criteria alone are resolved later
  // (TS 24.379 clause 17.4.6), and the limit applies to the result.
  if (has_criteria && !invitees.empty())
    return deny(403, warning_text(mc_service, Warning::adhoc_participants_unknown));
  if (has_criteria) return {};
  invitees.erase(std::remove(invitees.begin(), invitees.end(), caller), invitees.end());
  if (invitees.empty()) return deny(403, warning_text(mc_service, Warning::adhoc_participants_unknown));
  const auto limit = service.is_object() ? service.value("max_participants", 0u) : 0u;
  if (!limit || invitees.size() > limit)
    return deny(403, warning_text(mc_service, Warning::adhoc_too_many_participants));
  return {};
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.4.6.1: a participant criterion; the content of the criteria is local policy.
// This implementation accepts a comma-separated list of
//   "affiliated:<group URI>"  users currently affiliated to the group
//   "member:<group URI>"      members of the group in the GMS
// and invites the union of the matching users.
struct ParticipantCriterion {
  std::string kind, group;
};

//------------------------------------------------------------------------------
// TS 24.379 clause 17.4.6.1: parses the comma-separated <call-participants-criterias> (at most 16 criteria).
inline std::vector<ParticipantCriterion> parse_participant_criteria(const std::string &text) {
  std::vector<ParticipantCriterion> criteria;
  std::size_t start = 0;
  while (start <= text.size()) {
    auto end = text.find(',', start);
    if (end == std::string::npos) end = text.size();
    auto item = text.substr(start, end - start);
    item.erase(0, item.find_first_not_of(" \t"));
    item.erase(item.find_last_not_of(" \t") + 1);
    const auto colon = item.find(':');
    if (colon == std::string::npos) throw std::invalid_argument("participant criterion lacks a kind");
    ParticipantCriterion criterion{item.substr(0, colon), item.substr(colon + 1)};
    if ((criterion.kind != "affiliated" && criterion.kind != "member") ||
        !(criterion.group.starts_with("sip:") || criterion.group.starts_with("sips:")) || criterion.group.size() < 6)
      throw std::invalid_argument("unsupported participant criterion");
    criteria.push_back(std::move(criterion));
    if (criteria.size() > 16) throw std::invalid_argument("too many participant criteria");
    start = end + 1;
  }
  if (criteria.empty()) throw std::invalid_argument("empty participant criteria");
  return criteria;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.2.6.1.1 step 2: participant list modification: every entry carries a "method" URI parameter of
// INVITE or BYE.
struct ParticipantChanges {
  std::vector<std::string> invite, remove;
};

//------------------------------------------------------------------------------
// TS 24.379 clause 17.2.6.1.1 step 2: splits the entries into the users to invite and to remove by their "method"
// URI parameter; refuses a missing, duplicate or other method and a user both invited and removed.
inline ParticipantChanges split_participant_changes(const std::vector<std::string> &entries) {
  ParticipantChanges changes;
  for (const auto &entry : entries) {
    const auto semicolon = entry.find(';');
    if (semicolon == std::string::npos) throw std::invalid_argument("participant entry lacks a method parameter");
    const auto uri = entry.substr(0, semicolon);
    std::string method;
    std::size_t at = semicolon;
    while (at != std::string::npos) {
      const auto next = entry.find(';', at + 1);
      const auto parameter = entry.substr(at + 1, next == std::string::npos ? std::string::npos : next - at - 1);
      std::string name = parameter.substr(0, parameter.find('='));
      std::transform(name.begin(), name.end(), name.begin(),
                     [](unsigned char character) { return std::tolower(character); });
      if (name == "method") {
        if (!method.empty()) throw std::invalid_argument("duplicate method parameter");
        method = parameter.find('=') == std::string::npos ? "" : parameter.substr(parameter.find('=') + 1);
      }
      at = next;
    }

    auto &target = method == "INVITE" ? changes.invite
                   : method == "BYE"  ? changes.remove
                                      : throw std::invalid_argument("participant method must be INVITE or BYE");
    if (std::find(target.begin(), target.end(), uri) == target.end()) target.push_back(uri);
  }

  for (const auto &uri : changes.invite)
    if (std::find(changes.remove.begin(), changes.remove.end(), uri) != changes.remove.end())
      throw std::invalid_argument("participant both invited and removed");
  return changes;
}
//------------------------------------------------------------------------------
// TS 24.379 clause 17.2.2.1.1 step 10 c) iii) and clause 17.4.2.2 step 11 (TS 24.281 clauses 22.2.2.1.1 step 10 d)
// iii) and 22.4.2.2): an end-to-end protected ad hoc group call is requested with <end-to-end-security> "true" and
// offers protected media (RTP/SAVP, TS 33.180 clause 7.3). The one without the other cannot be keyed: the detail of
// the refusal (warning 100), or empty when the request is consistent.
inline std::string adhoc_security_mismatch(bool protected_media, const std::optional<bool> &end_to_end_security) {
  const bool requested = end_to_end_security.value_or(false);
  if (protected_media && !requested) return "protected media in an adhoc group call without end-to-end security";
  if (!protected_media && requested) return "end-to-end security in an adhoc group call without protected media";
  return {};
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.4.2.2 step 11 (TS 24.281 clause 22.4.2.2 step 11): "shall determine the preconfigured group from
// which security related materials can be used by the adhoc group call participants to communicate securely"; how is
// local policy (clause 17.1: "the security related information is used from this preconfigured group"). Here: the
// first group of the service's adhoc_call.security_groups (configuration, in order) whose document (lookup, which
// throws for an unknown group) is a preconfigured group, <preconfigured-group-use-only> "true" (TS 24.481 clause
// 7.2.4.2; clause 17.1 NOTE 1: "a preconfigured group that is intended only to provide configuration for the adhoc
// group", which "is not used for the MCPTT group communication"), protects media, so that the GMS issues its GMK
// (TS 33.180 clause 5.7), and lists the caller (only members hold the GMK); one listing every invitee is preferred,
// else the one listing most of them.
// Invitees that are not members cannot key the call and are not invited (adhoc_security_member). Empty when there is
// none.
struct AdhocSecurityGroup {
  std::string group;
  nlohmann::json document;
};

template <typename Lookup>
AdhocSecurityGroup select_adhoc_security_group(const nlohmann::json &service, const std::string &caller,
                                               const std::vector<std::string> &invitees, Lookup &&lookup) {
  AdhocSecurityGroup best;
  std::size_t best_count = 0;
  if (!service.is_object() || !service.contains("security_groups") || !service.at("security_groups").is_array())
    return best;
  for (const auto &entry : service.at("security_groups")) {
    if (!entry.is_string()) continue;
    nlohmann::json document;
    try {
      document = lookup(entry.get<std::string>());
    } catch (const std::exception &) {
      continue;
    }
    if (!document.is_object() || !document.value("preconfigured_use_only", false) ||
        !document.value("protect_media", true) || !document.contains("members") || !document.at("members").is_array())
      continue;
    const auto members = document.at("members").get<std::vector<std::string>>();
    const auto listed = [&](const std::string &id) { return std::find(members.begin(), members.end(), id) != members.end(); };
    if (!listed(caller)) continue;
    const auto count = static_cast<std::size_t>(std::count_if(invitees.begin(), invitees.end(), listed));
    if (best.group.empty() || count > best_count) {
      best = {entry.get<std::string>(), document};
      best_count = count;
    }
    if (count == invitees.size()) break;
  }
  return best;
}

//------------------------------------------------------------------------------
// TS 33.180 clauses 5.7 and 7.3 with TS 24.379 clause 17.1: a participant of an end-to-end protected ad hoc group call
// needs the GMK of its preconfigured group, which the GMS gives that group's members: whether the user is one.
inline bool adhoc_security_member(const nlohmann::json &document, const std::string &id) {
  if (!document.is_object() || !document.contains("members") || !document.at("members").is_array()) return false;
  const auto members = document.at("members").get<std::vector<std::string>>();
  return std::find(members.begin(), members.end(), id) != members.end();
}

//------------------------------------------------------------------------------
// TS 24.379 clause 12.1A.3 (TS 24.281 clause 12.1A.3): the SIP MESSAGE requests with <adhoc-alert-ind> the
// controlling function receives for an ad hoc group emergency alert:
//   initiation    <adhoc-alert-ind> "true" (clause 12.1A.3.1 step 3);
//   modification  <adhoc-alert-ind> "true" with <req-type> "ad-hoc-emergency-alert-participant-criteria-modification"
//                 (the client's request of clause 12.1A.1.5 step 4 c) i) and ii), handled per clause 12.1A.3.7;
//                 TS 24.281 clauses 12.1A.1.4 and 12.1A.3.5);
//   cancellation  <adhoc-alert-ind> "false" (clause 12.1A.3.1 step 2a, clause 12.1A.3.2).
inline constexpr const char *adhoc_alert_modification_type = "ad-hoc-emergency-alert-participant-criteria-modification";

enum class AdhocAlertRequest { initiation, modification, cancellation };

inline AdhocAlertRequest adhoc_alert_request(bool alert_ind, const std::map<std::string, std::string> &service) {
  if (!alert_ind) return AdhocAlertRequest::cancellation;
  const auto type = service.find("req-type");
  return type != service.end() && type->second == adhoc_alert_modification_type ? AdhocAlertRequest::modification
                                                                                : AdhocAlertRequest::initiation;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 12.1A.3.3 steps 1 and 2 (and clause 12.1A.3.7 steps 3a and 5 for a criteria modification): the
// users newly meeting the criteria are sent the alert, those no longer meeting them its withdrawal; the cache (step
// 3) is recipients (the users the alert stands at) and matching (the users the last determination found). A user
// alerted or withdrawn only by a join or leave of the alert's ad hoc group call (clauses 17.4.7.1.1 step 4A, 17.4.3.2
// step 2A) is no change of the determination and is left as it is.
struct AdhocAlertChanges {
  std::vector<std::string> alerted, withdrawn;
};

inline AdhocAlertChanges rematch_adhoc_alert(std::set<std::string> &recipients, std::set<std::string> &matching,
                                             std::set<std::string> now) {
  AdhocAlertChanges changes;
  for (const auto &id : now)
    if (!matching.contains(id) && recipients.insert(id).second) changes.alerted.push_back(id);
  for (const auto &id : matching)
    if (!now.contains(id) && recipients.erase(id)) changes.withdrawn.push_back(id);
  matching = std::move(now);
  return changes;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 12.1A.3.3 (TS 24.281 clause 12.1A.3.3), "Upon receipt of SIP 2xx responses to the outgoing SIP
// MESSAGE requests", steps 2 and 3 with clause 6.3.3.1.13.10: the users of the alert (its recipients and its
// initiator) not yet sent the participant lists that `authorized` finds authorised
// (<allow-to-recv-adhoc-group-emergency-alert-participants-info>) are those to send them now; they are added to
// `informed`, so that each user is sent them once ("for each new user determined to be authorized"). A user found
// unauthorised is asked again at the next 2xx.
template <typename Authorized>
std::vector<std::string> adhoc_alert_newly_authorized(const std::string &initiator,
                                                      const std::set<std::string> &recipients,
                                                      std::set<std::string> &informed, Authorized &&authorized) {
  auto members = recipients;
  members.insert(initiator);
  std::vector<std::string> out;
  for (const auto &id : members)
    if (!informed.contains(id) && authorized(id)) {
      informed.insert(id);
      out.push_back(id);
    }
  return out;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.3.1.24 step 5 (TS 24.281 clause 12.1A.3.3): the MCPTT information of the SIP MESSAGE with the
// participant lists of an ad hoc group emergency alert: <mcptt-request-uri> the targeted user, <mcptt-calling-group-id>
// the ad hoc group identity, and in <anyExt> the <adhoc-alert-participant-list> (every user the alert stands at,
// "irrespective if they have acknowledged"), the <adhoc-alert-participant-not-ack-list> (those of them that have not
// answered their alert with a 2xx, the list cached per the 2xx step 1) and the <call-participants-criterias>. Users
// withdrawn from the alert (no longer meeting the criteria, clause 12.1A.3.3 step 2, or gone from its ad hoc group
// call, clause 17.4.3.2 step 2A) no longer belong to the ad hoc group and are in neither list.
inline McpttInfo adhoc_alert_participants_info(const std::string &group, const std::string &target,
                                               const std::string &criteria, const std::set<std::string> &recipients,
                                               const std::set<std::string> &acknowledged) {
  McpttInfo info;
  info.request_uri = target;
  info.calling_group = group;
  info.participant_criteria = criteria;
  info.adhoc_alert_participants = std::vector<std::string>(recipients.begin(), recipients.end());
  info.adhoc_alert_not_acknowledged.emplace();
  for (const auto &id : recipients)
    if (!acknowledged.contains(id)) info.adhoc_alert_not_acknowledged->push_back(id);
  return info;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 12.1A.3.2 step 4 (TS 24.281 clause 12.1A.3.2 step 4): an authorised cancellation (clause
// 6.3.3.1.13.9: the canceller's <allow-cancel-adhoc-group-emergency-alert>, whoever started the alert) clears the
// outstanding alert of the user its <originated-by> names (step 4 b)), or without one the sender's (step 4 c)). The
// alert the request names (its ad hoc group identity) must be that user's; otherwise there is nothing to cancel
// (std::nullopt). Step 4 d) tells "each members of the adhoc group" of the cancellation: the users the alert stands at
// and its initiator, with no exception for the sender, so a canceller who is a member gets the notification as well as
// the receipt of step 4 g); a canceller who is not a member gets the receipt only.
inline std::optional<std::vector<std::string>> adhoc_alert_cancel_notified(const std::string &initiator,
                                                                           const std::set<std::string> &recipients,
                                                                           const std::string &sender,
                                                                           const std::string &originated_by) {
  if (initiator != (originated_by.empty() ? sender : originated_by)) return std::nullopt;
  auto members = recipients;
  members.insert(initiator);
  return std::vector<std::string>(members.begin(), members.end());
}

//------------------------------------------------------------------------------
// TS 24.379 clause 12.1A.3.2 step 4 d) i) to v) with clause 6.3.3.1.11: the MCPTT information of the SIP MESSAGE
// telling a member of the cancellation: <mcptt-calling-user-id> the one of the request (the canceller, as its
// participating function set it, clause 12.1A.2.1 step 9), <originated-by> copied from the request when it has one,
// <adhoc-alert-ind> "false"; <mcptt-calling-group-id> the ad hoc group identity and <mcptt-request-uri> the member.
inline McpttInfo adhoc_alert_cancel_info(const std::string &group, const std::string &target,
                                         const std::string &calling_user, const std::string &originated_by,
                                         const std::string &criteria) {
  McpttInfo info;
  info.request_uri = target;
  info.calling_user = calling_user;
  info.calling_group = group;
  info.adhoc_alert = false;
  info.originated_by = originated_by;
  info.participant_criteria = criteria;
  return info;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 12.1A.3.1 step 3e, 12.1A.3.2 step 4 g) and 12.1A.3.7 step 3e, each with clause 6.3.3.1.20 step 6
// (TS 24.281 clauses 12.1A.3.1, 12.1A.3.2 and 12.1A.3.5 with clause 6.3.3.1.19): the MCPTT information of the SIP
// MESSAGE confirming to the originator the receipt of
//   an alert (active true): <mcptt-client-id>, <mcptt-calling-group-id>, <adhoc-alert-ind> "true",
//       <adhoc-alert-ind-rcvd> "true", <call-participants-criterias> (clause 12.1A.3.1 step 3e i) to iii));
//   a cancellation (active false): <adhoc-alert-ind> "false", <adhoc-alert-ind-rcvd> "true", <mcptt-client-id>,
//       <mcptt-calling-group-id> (clause 12.1A.3.2 step 4 g) i) A) to D));
//   a participant criteria modification (modification true): <mcptt-client-id>, <mcptt-calling-group-id>,
//       <resp-type> "ad-hoc-emergency-alert-participant-criteria-modification", <adhoc-alert-ind-rcvd> "true" and
//       <call-participants-criterias> (clause 12.1A.3.7 step 3e i) to iii)); without <adhoc-alert-ind>, which that
//       step does not list;
// each with <mcptt-request-uri> the originator's MCPTT ID (clause 6.3.3.1.20 step 6).
inline McpttInfo adhoc_alert_receipt_info(const std::string &group, const std::string &id, const std::string &client,
                                          bool active, const std::string &criteria, bool modification = false) {
  McpttInfo receipt;
  receipt.request_uri = id;
  receipt.client_id = client;
  receipt.calling_group = group;
  if (modification)
    receipt.service["resp-type"] = adhoc_alert_modification_type;
  else
    receipt.adhoc_alert = active;
  receipt.adhoc_alert_received = true;
  receipt.participant_criteria = criteria;
  return receipt;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.3.2.2.1 (TS 24.281 clause 22.3.2.2.1) and clause 17.3.4.2.1: the participating function and a
// "SIP REFER request for a pre-established session" of an ad hoc group call.
//
// What the REFER asks for: the call with the list of users of the resource list the Refer-To's "cid" names (condition
// 1 a), client clause 17.2.2.2.1 step 7), with the criteria of the MCPTT-Info body the "cid" names (condition 1 b),
// client step 8), on the ad hoc group of an emergency alert (the single entry of the list is that group, with
// <adhoc-grp-emg-alert-grp-ind> "true": client step 9, steps 6 b) and 12 a)), or the rejoin of an ongoing call by its
// MCPTT session identity (clause 17.3.4.2.1).
enum class AdhocReferKind { list, criteria, alert_group, rejoin };

inline AdhocReferKind adhoc_refer_kind(const PreEstablishedReferRequest &refer, const McpttInfo &info) {
  if (refer.rejoin) return AdhocReferKind::rejoin;
  if (refer.criteria) return AdhocReferKind::criteria;
  return info.adhoc_emergency_alert_group == true ? AdhocReferKind::alert_group : AdhocReferKind::list;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.3.2.2.1 condition 2) ("an application/vnd.3gpp.mcptt-info MIME body with the <session-type>
// element set to "adhoc"") and clause 17.3.4.2.1 (the MCPTT-Info "in an hname "body" parameter in the headers portion
// of the SIP URI" of the Refer-To): the MC service information body (`info_mime`) a REFER for a pre-established
// session carries for an ad hoc group call: for a rejoin, the one of the Refer-To's hname "body", else one of the
// REFER's own bodies; for a call by criteria, the one the "cid" names first. The entry's hname "body" of a list (that
// of the prearranged, chat and private call REFERs, clause 10.1.1.3.1.2) is not looked at: an ad hoc group call's
// entries carry only header fields (client clause 17.2.2.2.1 step 7 b)). None when there is none.
inline std::optional<BodyPart> adhoc_refer_info(const PreEstablishedReferRequest &refer,
                                                const std::vector<BodyPart> &refer_parts, std::string_view info_mime) {
  const auto find = [&](const std::vector<BodyPart> &parts) -> std::optional<BodyPart> {
    for (const auto &part : parts)
      if (part.content_type == info_mime) return part;
    return std::nullopt;
  };
  if (refer.rejoin)
    if (auto info = find(refer.entry.body)) return info;
  if (refer.criteria)
    if (auto info = find(refer.referred_parts)) return info;
  return find(refer_parts);
}

//------------------------------------------------------------------------------
// What a "SIP REFER request for a pre-established session" that is no leave asks the participating function for, from
// its form (parse_pre_established_refer) and the MC service information adhoc_refer_info finds (`info`, none when
// there is none):
//   adhoc               <session-type> "adhoc": an ad hoc group call, its setup (clause 17.3.2.2.1) or rejoin (clause
//                       17.3.4.2.1);
//   prearranged_rejoin  a Refer-To naming the MCPTT session identity with the MCPTT-Info <session-type> "prearranged"
//                       in its headers portion: the rejoin of a prearranged group call (client clause 10.1.1.2.4.2 1)
//                       and 2), which follows clause 10.1.1.2.2.1 with that Refer-To);
//   call                a resource list entry (clauses 10.1.1.3.1.2, 10.1.2.3.2, 11.1.1.3.1.2);
//   refused             the criteria form of clause 17.3.2.2.1 1) b) without <session-type> "adhoc", or a rejoin
//                       Refer-To of any other session type: 400 (Bad Request).
enum class PreEstablishedReferUse { adhoc, prearranged_rejoin, call, refused };

inline PreEstablishedReferUse pre_established_refer_use(const PreEstablishedReferRequest &refer,
                                                        const std::optional<McpttInfo> &info) {
  if (info && info->session_type == "adhoc") return PreEstablishedReferUse::adhoc;
  if (refer.rejoin)
    return info && info->session_type == "prearranged" ? PreEstablishedReferUse::prearranged_rejoin
                                                       : PreEstablishedReferUse::refused;
  return refer.criteria ? PreEstablishedReferUse::refused : PreEstablishedReferUse::call;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.3.2.2.1 steps 4 to 9B: the checks of the participating function before it accepts the REFER
// (step 10), in their order:
//   step 4   local policy: the user is not authorised to initiate ad hoc group calls: 403, warning 184;
//   step 7   no controlling function is known for the call (step 6): 404, warning 142;
//   step 8   the user profile has no <allow-adhoc-group-call> "true": 403, warning 185;
//   step 9A  clause 6.3.2.1.8.9 with clause 6.3.3.1.25: <adhoc-emergency-ind> and <imminentperil-ind> both included:
//            403, warning 150;
//   step 9B  an <adhoc-emergency-ind> (a) or <imminentperil-ind> (b) "true" that clause 6.3.2.1.8.8 finds unauthorised
//            (<allow-emergency-adhoc-group-call>, <allow-imminent-peril-adhoc-group-call>): 403 without a warning.
// Step 5 (<MaxSimultaneousCallsN6>) is the caller's: a pre-established session carries one call at a time.
//   locally_authorised  the local policy of step 4;
//   controller_known    steps 6 and 7;
//   profile             the user profile's ad hoc group call rules {"allow", "emergency", "imminent"} (TS 24.484
//                       <allow-adhoc-group-call>, <allow-emergency-adhoc-group-call>,
//                       <allow-imminent-peril-adhoc-group-call>); absent elements deny.
inline AdhocCallDecision check_adhoc_refer(bool locally_authorised, bool controller_known,
                                           const nlohmann::json &profile, const McpttInfo &info,
                                           const ServiceProfile &mc_service = mcptt_service) {
  const auto deny = [&](int status, Warning warning) {
    return AdhocCallDecision{status, warning_text(mc_service, warning)};
  };
  const auto flag = [&](const char *key) {
    return profile.is_object() && profile.contains(key) && profile.at(key).is_boolean() && profile.at(key).get<bool>();
  };
  if (!locally_authorised) return deny(403, Warning::adhoc_calls_not_authorised);
  if (!controller_known) return deny(404, Warning::controller_unknown);
  if (!flag("allow")) return deny(403, Warning::adhoc_initiation_not_authorised);
  if (info.adhoc_emergency.has_value() && info.imminent_peril.has_value())
    return deny(403, Warning::invalid_mime_combination);
  if ((info.adhoc_emergency == true && !flag("emergency")) || (info.imminent_peril == true && !flag("imminent")))
    return AdhocCallDecision{403, {}};
  return {};
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.3.2.2.1 step 4, local policy of the participating function: the service's ad hoc group call
// configuration may name the MCPTT IDs allowed to initiate ad hoc group calls ("initiators", an array); without it
// every user is (the user profile's <allow-adhoc-group-call> of step 8 decides).
inline bool adhoc_locally_authorised(const nlohmann::json &service, const std::string &user) {
  if (!service.is_object() || !service.contains("initiators") || !service.at("initiators").is_array()) return true;
  const auto &list = service.at("initiators");
  return std::any_of(list.begin(), list.end(), [&](const nlohmann::json &entry) {
    return entry.is_string() && entry.get<std::string>() == user;
  });
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.3.2.4 3A) (client clauses 17.2.3.1.1 and 17.2.3.2.1 1)): a Reason header field value (RFC 3326
// section 2: reason-value *("," reason-value), reason-value = protocol *(SEMI reason-params)) with the protocol "SIP",
// the cause 200 and the reason-text "User requested release" asks the controlling function to release an ad hoc group
// call for every participant. The protocol and parameter names are matched without case, the reason-text exactly.
inline bool sip_reason_text_is(std::string_view reason, std::string_view wanted) {
  const auto lower = [](std::string_view text) {
    std::string out(text);
    for (auto &c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
  };
  const auto trim = [](std::string_view text) {
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.front()))) text.remove_prefix(1);
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back()))) text.remove_suffix(1);
    return text;
  };
  // Tokens split at ';' and ',' outside quoted strings; a ',' ends a reason-value.
  std::vector<std::vector<std::string>> values(1);
  std::string token;
  bool quoted = false;
  for (std::size_t i = 0; i < reason.size(); ++i) {
    const char c = reason[i];
    if (quoted && c == '\\' && i + 1 < reason.size()) {
      token += c;
      token += reason[++i];
      continue;
    }
    if (c == '"') quoted = !quoted;
    if (!quoted && (c == ';' || c == ',')) {
      values.back().push_back(token);
      token.clear();
      if (c == ',') values.emplace_back();
      continue;
    }
    token += c;
  }
  values.back().push_back(token);
  for (const auto &value : values) {
    if (value.empty() || lower(trim(value.front())) != "sip") continue;
    std::string cause;
    std::optional<std::string> text;
    for (std::size_t i = 1; i < value.size(); ++i) {
      const std::string_view param = value[i];
      const auto equals = param.find('=');
      if (equals == std::string_view::npos) continue;
      const auto name = lower(trim(param.substr(0, equals)));
      const auto content = trim(param.substr(equals + 1));
      if (name == "cause") cause = std::string(content);
      if (name == "text" && content.size() >= 2 && content.front() == '"' && content.back() == '"') {
        std::string unquoted;
        for (std::size_t j = 1; j + 1 < content.size(); ++j) {
          if (content[j] == '\\' && j + 2 < content.size()) ++j;
          unquoted += content[j];
        }
        text = unquoted;
      }
    }
    if (cause == "200" && text == wanted) return true;
  }
  return false;
}

inline bool adhoc_release_requested(std::string_view reason) { return sip_reason_text_is(reason, "User requested release"); }

//------------------------------------------------------------------------------
// TS 24.281 clause 6.2.4.1 4) (TS 24.379 clause 6.2.4.1 4)): a client leaving "due to migration" sets the Reason with
// the protocol SIP, the cause 200 and the reason-text "User migration"; the controlling function then may tell the
// remaining participants of an ad hoc group call (clause 22.4.3.2 step 2).
inline bool leave_due_to_migration(std::string_view reason) { return sip_reason_text_is(reason, "User migration"); }

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.3.2.4 3A): the user releasing an ad hoc group call for all is "an authorized user, determined
// by local policy". The local policy here: the call's initiator, and the MCPTT IDs the service's ad hoc group call
// configuration lists in "release_authorised" (an array).
inline bool adhoc_release_authorised(const nlohmann::json &service, const std::string &user, bool initiator) {
  if (initiator) return true;
  if (!service.is_object() || !service.contains("release_authorised") || !service.at("release_authorised").is_array())
    return false;
  const auto &list = service.at("release_authorised");
  return std::any_of(list.begin(), list.end(), [&](const nlohmann::json &entry) {
    return entry.is_string() && entry.get<std::string>() == user;
  });
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.3.2.2.1 steps 12 and 13 with clause 6.3.2.1.4, and clause 17.3.4.2.1: what the INVITE to the
// controlling function names:
//   request_uri   step 13: the public service identity of the controlling function (`controlling_psi`); for a rejoin
//                 (clause 17.3.4.2.1) the MCPTT session identity of the Refer-To;
//   headers       clause 6.3.2.1.4 step 1: the header fields of the headers portion of the entry's SIP URI (the first
//                 entry's: client clause 17.2.2.2.1 step 7 b) gives every entry the same), or for a rejoin of the
//                 Refer-To's, without the Answer-Mode and Priv-Answer-Mode of step 14;
//   request_group step 12 a): for a call on the ad hoc group of an emergency alert, the group of the entry, copied to
//                 the <mcptt-request-uri> (no resource list goes to the controlling function);
//   list          clause 6.3.2.1.4 step 13 a): for a call with a list of users, the resource list's entries without
//                 the hname "body" (and, as the controlling function reads MCPTT IDs and functional aliases, clause
//                 17.4.2.2 step 12 a) and b), without their other header fields, which step 1 put in the INVITE).
struct AdhocReferInvite {
  std::string request_uri;
  std::vector<SipHeader> headers;
  std::string request_group;
  std::vector<std::string> list;
};

inline AdhocReferInvite adhoc_refer_invite(const PreEstablishedReferRequest &refer, AdhocReferKind kind,
                                           std::string_view controlling_psi) {
  AdhocReferInvite invite;
  invite.request_uri = kind == AdhocReferKind::rejoin ? refer.session_identity : std::string(controlling_psi);
  for (const auto &header : refer.entry.headers) {
    const auto lower = [](std::string text) {
      std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) { return std::tolower(c); });
      return text;
    };
    const auto name = lower(header.name);
    if (name == "answer-mode" || name == "priv-answer-mode") continue; // step 14
    invite.headers.push_back(header);
  }
  if (kind == AdhocReferKind::alert_group) {
    invite.request_group = refer.entry.target;
  } else if (kind == AdhocReferKind::list) {
    for (const auto &uri : refer.entry_uris) {
      auto target = parse_refer_entry_uri(uri).target;
      if (std::find(invite.list.begin(), invite.list.end(), target) == invite.list.end())
        invite.list.push_back(std::move(target));
    }
  }
  return invite;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.3.2.2.1, on the controlling function's answer to the INVITE: the final response to the REFER that
// was waiting for it (steps 10 and 11):
//   a 2xx: the generated 200 (OK) (step 10, with Refer-Sub "false", NOTE 10, and Supported "norefersub" of RFC 4488)
//          with the MC service information body (`info_mime`) of the 2xx (2xx step 2);
//   a 4xx, 5xx or 6xx: a response with its status, its Warning header fields and its MC service information body
//          (the <adhoc-emergency-ind> or <imminentperil-ind> "false" of clause 17.4.2.2 steps 3B and 3C, which the
//          client reads, clause 6.2.8.1.23), generated per TS 24.229 (4xx step 1).
inline SipResponse adhoc_refer_final_response(const SipResponse &answer, std::string_view info_mime) {
  SipResponse response;
  response.status_code = answer.status_code / 100 == 2 ? 200 : answer.status_code;
  if (answer.status_code / 100 == 2)
    response.headers = {{"Refer-Sub", "false"}, {"Supported", "norefersub"}};
  else {
    response.reason = answer.reason;
    for (const auto &header : answer.headers)
      if (header.name == "Warning") response.headers.push_back(header);
  }
  for (const auto &part : answer.parts)
    if (part.content_type == info_mime) response.parts.push_back({part.content_type, part.body});
  if (response.parts.empty() && answer.content_type == info_mime && !answer.body.empty())
    response.parts.push_back({answer.content_type, answer.body});
  return response;
}

//------------------------------------------------------------------------------
// TS 24.281 clause 22.4.3.2 step 2 (TS 24.379 clause 17.4.3.2 step 2): "if the MCVideo user leaves the adhoc group call
// due to migration, may inform the remaining participants by generating a SIP MESSAGE request for notification of
// redirection according to clause 6.3.3.1.25": the participants told, every one of `participants` but the one leaving
// (each once, in the given order).
inline std::vector<std::string> adhoc_redirection_recipients(const std::vector<std::string> &participants,
                                                             const std::string &leaving) {
  std::vector<std::string> out;
  for (const auto &id : participants)
    if (id != leaving && std::find(out.begin(), out.end(), id) == out.end()) out.push_back(id);
  return out;
}

//------------------------------------------------------------------------------
// TS 24.281 clause 6.3.3.1.25 step 5 (TS 24.379 clause 6.3.3.1.26 step 5): the MC service information of the SIP
// MESSAGE request for notification of ad hoc group call redirection to `target`: a) <mcvideo-request-uri> the targeted
// user's MCVideo ID; b) <mcvideo-calling-group-id> the ad hoc group identity; c) <anyExt> with i) <forwarding-reason>
// "migrated", ii) <partner-mcvideo-id> the MCVideo ID the partner MCVideo system provides and iii)
// <primary-mcvideo-id> the one the primary MCVideo system provides (the migrating user's).
inline McpttInfo adhoc_redirection_info(const std::string &target, const std::string &group,
                                        const std::string &partner_id, const std::string &primary_id) {
  McpttInfo info;
  info.request_uri = target;
  info.calling_group = group;
  info.service["forwarding-reason"] = "migrated";
  info.partner_mcvideo_id = partner_id;
  info.primary_mcvideo_id = primary_id;
  return info;
}

//------------------------------------------------------------------------------
// TS 24.281 clause 6.3.2.2.6.1 1) (and 6.3.2.2.5.1 1)): an invited client with a pre-established session without an
// associated MCVideo session is invited over it, by the actions of "clause 6.3.2.2.6.3" (6.3.2.2.5.3), which TS 24.281
// does not have; as TS 24.379 clause 6.3.2.2.6.3 (MCVideo has no media plane Connect for the automatic commencement
// form of clause 6.3.2.2.5.3, TS 24.581 clause 15.2.2.1 Editor's Note) the invitation is a SIP re-INVITE in the
// session's dialog with the call's MCVideo-Info and the session's media (step 1 of that clause: an emergency or
// imminent peril call takes an INVITE with Replaces instead). The client takes it as clause 22.2.2.2.2 says (the
// procedures of clause 22.2.2.1.2 for a re-INVITE without an associated MCVideo session). This server does so for an
// ad hoc group call's invitation when its MCVideo configuration has "pre_session_adhoc_reinvite" true (off by
// default, so the on-demand invitation stays testable), not for a priority call. An end-to-end protected ad hoc group
// call goes so too: its media are under the GMK of the preconfigured group the MCVideo-Info names (TS 24.281 clause
// 22.2.2.1.2 step 8), no key material in the SDP offer, which is the session's (protected) media.
inline bool adhoc_pre_session_reinvite(bool enabled, bool emergency, bool imminent_peril) {
  return enabled && !emergency && !imminent_peril;
}

} // namespace mcx
