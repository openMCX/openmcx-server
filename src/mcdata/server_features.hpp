//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The decisions of the MCData server features of TS 24.282 step 6 package D, kept apart from the SIP engine so that
// they can be tested on their own (tests/test_mcdata_features.cpp): the rights of the user profile they read, the
// affiliation status subscriptions to another user (clause 8.3.2.4), ad hoc group determination (clause 24.4.7.2),
// the deferred list (clause 11.3), the ad hoc group emergency alert (clauses 16.2A.3, 6.3.7.2.8 and 6.3.7.2.9) and the regroup using
// a preconfigured group (clauses 23.2.3 and 23.3.3).
//
// Where the specification leaves a point open, this coding takes:
//   - the rights: the CMS serves one user record per user (services/internal/common/config.go User). The MCData user
//     profile elements <allow-request-affiliated-groups>, <allow-request-to-affiliate-other-users> and <allow-regroup>
//     (TS 24.484 clause 10.3.2.1) are read from its "mcdata" object when there, else from the record's own
//     "request_affiliated_groups", "affiliate_others" and "regroup" (the same elements of the MCPTT profile the record
//     also carries);
//   - the ad hoc group identity of a determination (clause 24.4.7.2 step 3) and the regroup: a URI of the server's
//     domain with a random user part; the ad hoc group lives as long as an ad hoc group of a data communication;
//   - an ad hoc group emergency alert's cancellation (clause 16.2A.3.2 step 4 d)) is told to the members and the
//     alert's originator, except its sender (answered by the receipt).
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19), RFC 6665.
#pragma once

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mcx::features {

using Json = nlohmann::json;

//------------------------------------------------------------------------------
// TS 24.282 annex D.3: the MIME type of the (de-)affiliation request of negotiated mode (clauses 8.2.4, 8.3.2.8).
inline constexpr const char *affiliation_command_mime = "application/vnd.3gpp.mcdata-affiliation-command+xml";
// TS 24.282 annex D.6: the regroup request (clauses 23.2.1.1, 23.3.1.1, 23.2.1.2).
inline constexpr const char *regroup_mime = "application/vnd.3gpp.mcdata-regroup+xml";

//------------------------------------------------------------------------------
// Helper: a boolean right of the user record, from its "mcdata" object first (see the header comment).
inline bool profile_right(const Json &profile, const char *key) {
  if (!profile.is_object()) return false;
  if (const auto found = profile.find("mcdata"); found != profile.end() && found->is_object())
    if (const auto right = found->find(key); right != found->end() && right->is_boolean()) return right->get<bool>();
  const auto right = profile.find(key);
  return right != profile.end() && right->is_boolean() && right->get<bool>();
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.4 step 4: the originating user may learn another user's affiliation status
// (<allow-request-affiliated-groups>, or the right to change it, <allow-request-to-affiliate-other-users>).
inline bool may_watch_affiliation(const Json &profile) {
  return profile_right(profile, "request_affiliated_groups") || profile_right(profile, "affiliate_others");
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.3 step 4 (mandatory mode) and clause 8.3.2.8 step 3 (negotiated mode): the originating user
// may change another user's affiliation status (<allow-request-to-affiliate-other-users>).
inline bool may_affiliate_others(const Json &profile) { return profile_right(profile, "affiliate_others"); }

//------------------------------------------------------------------------------
// TS 24.282 clauses 23.2.3.1 step 3 and 23.3.3.1 step 3: the user may create (and remove) a regroup (<allow-regroup>).
inline bool may_regroup(const Json &profile) { return profile_right(profile, "regroup"); }

//------------------------------------------------------------------------------
// TS 24.282 clauses 6.3.7.2.8 and 6.3.7.2.9: <allow-activate-adhoc-group-emergency-alert> (cancel false) or
// <allow-cancel-adhoc-group-emergency-alert> (cancel true) of the MCData user profile: the "mcdata" object's
// "adhoc_alert" / "adhoc_alert_cancel" when there, else the record's "adhoc_call" "alert" / "alert_cancel" (the same
// elements of the MCPTT profile, TS 24.484 clause 8.3.2.1, which the record also carries).
inline bool may_adhoc_alert(const Json &profile, bool cancel) {
  if (!profile.is_object()) return false;
  const char *key = cancel ? "adhoc_alert_cancel" : "adhoc_alert";
  if (const auto found = profile.find("mcdata"); found != profile.end() && found->is_object())
    if (const auto right = found->find(key); right != found->end() && right->is_boolean()) return right->get<bool>();
  const auto call = profile.find("adhoc_call");
  if (call == profile.end() || !call->is_object()) return false;
  const auto right = call->find(cancel ? "alert_cancel" : "alert");
  return right != call->end() && right->is_boolean() && right->get<bool>();
}

inline bool may_activate_adhoc_alert(const Json &profile) { return may_adhoc_alert(profile, false); }

inline bool may_cancel_adhoc_alert(const Json &profile) { return may_adhoc_alert(profile, true); }

//------------------------------------------------------------------------------
// TS 24.282 clause 16.2A.3.2 step 4 d): the members told of the cancellation of an ad hoc group emergency alert: the
// members of the ad hoc group and the alert's originator, except the sender of the cancellation, which the receipt of
// step 4 g) answers.
inline std::vector<std::string> adhoc_cancel_recipients(const std::set<std::string> &members,
                                                        const std::string &originator, const std::string &sender) {
  std::set<std::string> all(members.begin(), members.end());
  if (!originator.empty()) all.insert(originator);
  all.erase(sender);
  return {all.begin(), all.end()};
}

//------------------------------------------------------------------------------
// TS 24.282 clause 16.2A.3.3 steps 1 and 2: of the members before (`was`) and after (`now`) a change of the criteria,
// those newly meeting them (told <adhoc-alert-ind> true) and those no longer meeting them (told false).
inline std::pair<std::vector<std::string>, std::vector<std::string>>
adhoc_member_changes(const std::set<std::string> &was, const std::set<std::string> &now) {
  std::pair<std::vector<std::string>, std::vector<std::string>> changes;
  std::set_difference(now.begin(), now.end(), was.begin(), was.end(), std::back_inserter(changes.first));
  std::set_difference(was.begin(), was.end(), now.begin(), now.end(), std::back_inserter(changes.second));
  return changes;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 16.2A.3.1 step 3 b) ii) with clause 16.2A.3.3: the users told of a new alert request on an ad hoc
// group whose participants were `was` and are `now`: all of `now` (told <adhoc-alert-ind> true), and those of `was`
// no longer meeting the criteria (told false).
inline std::pair<std::vector<std::string>, std::vector<std::string>>
adhoc_alert_recipients(const std::set<std::string> &was, const std::set<std::string> &now) {
  return {std::vector<std::string>(now.begin(), now.end()), adhoc_member_changes(was, now).second};
}

//------------------------------------------------------------------------------
// TS 24.282 clause 24.4.5.1.1 step 3: <allow-to-modify-adhoc-group-data-comn-participants-info> of the MCData user
// profile: the "mcdata" object's "adhoc_modify" when there, else the record's "adhoc_call" "modify" (the MCPTT
// profile's <allow-to-modify-adhoc-group-call-participants-info>, TS 24.484 clause 8.3.2.1, which the record carries
// as for the ad hoc alert rights above).
inline bool may_modify_adhoc(const Json &profile) {
  if (!profile.is_object()) return false;
  if (const auto found = profile.find("mcdata"); found != profile.end() && found->is_object())
    if (const auto right = found->find("adhoc_modify"); right != found->end() && right->is_boolean())
      return right->get<bool>();
  const auto call = profile.find("adhoc_call");
  if (call == profile.end() || !call->is_object()) return false;
  const auto right = call->find("modify");
  return right != call->end() && right->is_boolean() && right->get<bool>();
}

//------------------------------------------------------------------------------
// TS 24.282 clause 24.4.5.1.1 step 4: what a participants modification of an ad hoc group session asks for, from the
// "uri" attributes of its resource list (`entries`, each "<MCData ID>;method=INVITE" or ";method=BYE", RFC 4662 / the
// MCPTT form of TS 24.379 clause 17.2.6.1.1, with any headers portion) or, without a list, the users meeting the new
// criteria (`criteria_members`, step 4 b) with clause 24.4.6.1): the users to invite (a), ii) A), iii)) and to remove
// (a), ii) B), iv)) given the current participants `members` (the originator among them). The originator is neither
// invited nor removed by it. With criteria, everyone meeting them not yet a participant is invited and every
// participant no longer meeting them (but the originator) removed.
struct AdhocModification {
  std::vector<std::string> invite, remove;
};

inline AdhocModification adhoc_modification(const std::set<std::string> &members, const std::string &originator,
                                            const std::vector<std::string> &entries,
                                            const std::optional<std::vector<std::string>> &criteria_members) {
  AdhocModification out;
  const auto push = [](std::vector<std::string> &list, const std::string &id) {
    if (std::find(list.begin(), list.end(), id) == list.end()) list.push_back(id);
  };
  if (criteria_members) {
    std::set<std::string> meeting(criteria_members->begin(), criteria_members->end());
    for (const auto &id : meeting)
      if (id != originator && !members.contains(id)) push(out.invite, id);
    for (const auto &id : members)
      if (id != originator && !meeting.contains(id)) push(out.remove, id);
    return out;
  }
  for (const auto &entry : entries) {
    const auto uri = entry.substr(0, entry.find('?'));
    const auto semicolon = uri.find(';');
    const auto id = uri.substr(0, semicolon);
    std::string method;
    if (semicolon != std::string::npos) {
      const auto at = uri.find("method=", semicolon);
      if (at != std::string::npos) method = uri.substr(at + 7, uri.find(';', at) - at - 7);
    }
    std::transform(method.begin(), method.end(), method.begin(), [](unsigned char c) { return std::toupper(c); });
    if (id.empty() || id == originator) continue;
    if (method == "BYE") {
      if (members.contains(id)) push(out.remove, id);
    } else if (!members.contains(id)) {
      push(out.invite, id); // "INVITE", or no method: the entry is a user to invite (step 2 of the clause's list)
    }
  }
  return out;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 24.4.5.1.1 step 4 a) i): whether the participants after the modification exceed
// <max-no-participants> (`limit`, 0: none configured): the existing participants and the newly invited users.
inline bool adhoc_over_limit(std::size_t participants, std::size_t invited, std::size_t limit) {
  return limit != 0 && participants + invited > limit;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 24.3.2.2.1 condition 2: a REFER for a pre-established session that starts an ad hoc group data
// communication: its MCData-Info's request type (<session-type> in the clause, <request-type> in the MCData-Info of
// annex D.1; SPEC_DEFECTS D-130) "adhoc-group-sds-session" (standalone SDS or SDS session) or "adhoc-group-fd-session".
inline bool pre_refer_adhoc(std::string_view request_type) {
  return request_type == "adhoc-group-sds-session" || request_type == "adhoc-group-fd-session";
}

//------------------------------------------------------------------------------
// TS 24.282 clause 24.3.2.2.1 step 11 with clause 24.2.2.2.1 steps 7 and 13: the subservice of an ad hoc REFER, "fd"
// for "adhoc-group-fd-session" (the INVITE built from it asserts the FD ICSI and carries the FD SIGNALLING PAYLOAD;
// the 200 (OK)'s focus Contact has the FD tags), else "sds".
inline const char *pre_adhoc_subservice(std::string_view request_type) {
  return request_type == "adhoc-group-fd-session" ? "fd" : "sds";
}

//------------------------------------------------------------------------------
// TS 24.282 clause 24.4.2.2 steps 9A and 9B a) with clause 16.2A.3: the participants of an ad hoc group data
// communication that follows an ad hoc group emergency alert (<adhoc-grp-emg-alert-grp-ind> "true", the group in
// <mcdata-request-uri>): the users with an outstanding alert on the group (`initiators`) and the users meeting its
// criteria (`members`), without the requesting user; none when no alert group is known (9A: 403 with warning 240).
inline std::vector<std::string> adhoc_alert_group_members(const std::set<std::string> &initiators,
                                                          const std::set<std::string> &members,
                                                          const std::string &sender) {
  std::set<std::string> all(initiators);
  all.insert(members.begin(), members.end());
  all.erase(sender);
  return {all.begin(), all.end()};
}

//------------------------------------------------------------------------------
// TS 24.282 clause 24.3.2.2.1 step 11 with clause 24.2.2.2.1 step 8 b): the MCData IDs of the called users from the
// "uri" attributes of the REFER's resource list, without the headers portion (the Accept-Contact header fields,
// RFC 3261 section 19.1.1) the client puts there.
inline std::vector<std::string> pre_refer_targets(const std::vector<std::string> &entry_uris) {
  std::vector<std::string> out;
  for (const auto &uri : entry_uris) {
    auto target = uri.substr(0, uri.find('?'));
    if (!target.empty() && std::find(out.begin(), out.end(), target) == out.end()) out.push_back(target);
  }
  return out;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.4 steps 1 to 5 at the combined originating and terminating participating function: the
// answer to an initial SUBSCRIBE for the affiliation status of `served` from `originating`: 200 for the user's own;
// 404 for a user not served here (clause 8.3.2.10 would forward it; no other server is known); 403 for an originating
// user without the right (step 4); else 200.
inline int affiliation_watch_status(std::string_view served, std::string_view originating, bool served_here,
                                    bool authorised) {
  if (served == originating) return 200;
  if (!served_here) return 404;
  return authorised ? 200 : 403;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.8 steps 1 to 3: the answer of the terminating participating function to an affiliation
// status change request in negotiated mode: 0 (forward it, steps 4 and 5) for an authorised originating user and a
// target served here; 403 for a request without a target or an unauthorised originating user (step 3); 404 for a
// target not served here (or not service authorised).
inline int negotiated_affiliation_status(std::string_view target, std::string_view originating, bool served_here,
                                         bool authorised) {
  if (target.empty() || originating.empty()) return 403;
  if (!authorised) return 403;
  if (!served_here) return 404;
  return 0;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 11.3.3.2: a stored deferred group communication of a user: the transfer (Message ID), its group
// (empty for a one-to-one FD) and the FD SIGNALLING PAYLOAD delivered to the user.
struct Deferral {
  std::string message_id, group, signalling;
};

//------------------------------------------------------------------------------
// TS 24.282 clause 11.3.3.2 with clause 12.2.3: a recipient's FD NOTIFICATION about the transfer `message_id`: FILE
// DOWNLOAD DEFERRED (deferred true) stores it once (the latest notification wins), any other disposition (accepted,
// rejected, completed) takes it off the list.
inline void record_deferral(std::vector<Deferral> &list, const Deferral &entry, bool deferred) {
  std::erase_if(list, [&](const Deferral &kept) { return kept.message_id == entry.message_id; });
  if (deferred && !entry.signalling.empty()) list.push_back(entry);
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 11.3.3.2 2) and 15.1.12.1: the payloads of the DEFERRED DATA RESPONSE of a list: each stored
// communication whose transfer is still `available` gives its Deferred FD signalling payload and, for a group
// communication, its MCData group ID; at most 255 (Number of payloads, one octet, clause 15.2.12).
struct DeferredPayloads {
  std::vector<std::string> fd_payloads, groups;
};

template <typename Available>
inline DeferredPayloads deferred_payloads(std::vector<Deferral> &list, Available available) {
  std::erase_if(list, [&](const Deferral &entry) { return !available(entry.message_id); });
  DeferredPayloads payloads;
  for (const auto &entry : list) {
    if (payloads.fd_payloads.size() == 255) break;
    payloads.fd_payloads.push_back(entry.signalling);
    if (!entry.group.empty()) payloads.groups.push_back(entry.group);
  }
  return payloads;
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 23.2.3.1 step 3 and 23.3.3.1 step 3, 23.2.4.1 step 2: the answer of the controlling function to a
// regroup creation whose identity, constituent groups and users are known: 403 (warning 165) for an identity in use;
// 480 for a constituent group already regrouped or unknown (the non-controlling function's 403 "148", step 7), or a
// user regroup of which no user is served (23.3.3.1 step 7); else 0 (created).
inline int regroup_create_status(bool identity_in_use, bool constituent_refused, bool user_regroup,
                                 std::size_t served_users) {
  if (identity_in_use) return 403;
  if (constituent_refused) return 480;
  if (user_regroup && served_users == 0) return 480;
  return 0;
}

} // namespace mcx::features
