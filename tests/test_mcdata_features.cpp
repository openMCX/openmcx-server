//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The decisions of the MCData server features of TS 24.282 step 6 package D (src/mcdata/server_features.hpp): the user
// profile rights they read, the answers to the subscription to another user's affiliation status and to the
// negotiated-mode affiliation request, the deferred list, the ad hoc group emergency alert's recipients and the regroup
// creation's answer.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19).
#ifdef NDEBUG
#undef NDEBUG
#endif
#include "server_features.hpp"

#include <cassert>
#include <iostream>
using namespace mcx::features;

//------------------------------------------------------------------------------
// TS 24.484 clause 10.3.2.1 via the CMS user record: the "mcdata" object first, else the record's own element; a
// non-boolean or missing element is no right.
static void RightsFromTheRecord() {
  assert(!profile_right(Json(), "regroup"));
  assert(!profile_right(Json::object(), "regroup"));
  assert(profile_right(Json{{"regroup", true}}, "regroup"));
  assert(!profile_right(Json{{"regroup", "true"}}, "regroup"));
  // the MCData profile's own value wins over the record's, also when it denies
  assert(!profile_right(Json{{"regroup", true}, {"mcdata", {{"regroup", false}}}}, "regroup"));
  assert(profile_right(Json{{"regroup", false}, {"mcdata", {{"regroup", true}}}}, "regroup"));
  assert(may_regroup(Json{{"regroup", true}}));
  assert(may_affiliate_others(Json{{"affiliate_others", true}}));
  assert(!may_affiliate_others(Json{{"request_affiliated_groups", true}}));
  // clause 8.3.2.4 step 4: either right lets the user learn another user's affiliation status
  assert(may_watch_affiliation(Json{{"request_affiliated_groups", true}}));
  assert(may_watch_affiliation(Json{{"affiliate_others", true}}));
  assert(!may_watch_affiliation(Json{{"regroup", true}}));
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 6.3.7.2.8 and 6.3.7.2.9: the ad hoc group emergency alert rights, from "mcdata" or "adhoc_call".
static void AdhocAlertRights() {
  assert(!may_activate_adhoc_alert(Json::object()));
  assert(may_activate_adhoc_alert(Json{{"adhoc_call", {{"alert", true}}}}));
  assert(!may_cancel_adhoc_alert(Json{{"adhoc_call", {{"alert", true}}}}));
  assert(may_cancel_adhoc_alert(Json{{"adhoc_call", {{"alert_cancel", true}}}}));
  assert(!may_activate_adhoc_alert(Json{{"adhoc_call", {{"alert", true}}}, {"mcdata", {{"adhoc_alert", false}}}}));
  assert(may_cancel_adhoc_alert(Json{{"mcdata", {{"adhoc_alert_cancel", true}}}}));
  assert(!may_activate_adhoc_alert(Json{{"adhoc_call", true}}));
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.4 steps 1 to 5 and clause 8.3.2.8 steps 1 to 3.
static void AffiliationAnswers() {
  assert(affiliation_watch_status("a", "a", true, false) == 200); // the user's own status needs no right
  assert(affiliation_watch_status("b", "a", false, true) == 404);
  assert(affiliation_watch_status("b", "a", true, false) == 403);
  assert(affiliation_watch_status("b", "a", true, true) == 200);
  assert(negotiated_affiliation_status("", "a", true, true) == 403);
  assert(negotiated_affiliation_status("b", "a", true, false) == 403);
  assert(negotiated_affiliation_status("b", "a", false, false) == 403); // step 3 before the target is looked for
  assert(negotiated_affiliation_status("b", "a", false, true) == 404);
  assert(negotiated_affiliation_status("b", "a", true, true) == 0);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 11.3.3.2: a FILE DOWNLOAD DEFERRED stores the communication once; another disposition removes it;
// a transfer no longer available is not listed; a one-to-one FD has no group ID.
static void DeferredList() {
  std::vector<Deferral> list;
  record_deferral(list, {"m1", "sip:g@x", "fd1"}, true);
  record_deferral(list, {"m1", "sip:g@x", "fd1"}, true);
  assert(list.size() == 1);
  record_deferral(list, {"m2", "", "fd2"}, true);
  record_deferral(list, {"m3", "sip:g@x", ""}, true); // nothing to list without the payload
  assert(list.size() == 2);
  auto payloads = deferred_payloads(list, [](const std::string &) { return true; });
  assert(payloads.fd_payloads == (std::vector<std::string>{"fd1", "fd2"}));
  assert(payloads.groups == (std::vector<std::string>{"sip:g@x"}));
  record_deferral(list, {"m1", "sip:g@x", "fd1"}, false); // accepted, rejected or completed later
  assert(list.size() == 1 && list.front().message_id == "m2");
  payloads = deferred_payloads(list, [](const std::string &id) { return id != "m2"; });
  assert(payloads.fd_payloads.empty() && payloads.groups.empty() && list.empty());
  for (int at = 0; at < 300; ++at) record_deferral(list, {std::to_string(at), "", "fd"}, true);
  assert(deferred_payloads(list, [](const std::string &) { return true; }).fd_payloads.size() == 255);
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 16.2A.3.2 step 4 d) and 16.2A.3.3 steps 1 and 2.
static void AdhocAlertRecipients() {
  const std::set<std::string> members{"b", "c"};
  assert(adhoc_cancel_recipients(members, "a", "a") == (std::vector<std::string>{"b", "c"}));
  assert(adhoc_cancel_recipients(members, "a", "b") == (std::vector<std::string>{"a", "c"}));
  assert(adhoc_cancel_recipients(members, "", "z") == (std::vector<std::string>{"b", "c"}));
  const auto [joined, left] = adhoc_member_changes({"b", "c"}, {"c", "d"});
  assert(joined == (std::vector<std::string>{"d"}));
  assert(left == (std::vector<std::string>{"b"}));
  assert(adhoc_member_changes({}, {"b"}).first.size() == 1);
  // a repeated alert (same criteria ongoing) reaches every participant again; a user left out of the criteria is told
  const auto [told, ended] = adhoc_alert_recipients({"b", "c"}, {"b", "c", "d"});
  assert(told == (std::vector<std::string>{"b", "c", "d"}));
  assert(ended.empty());
  assert(adhoc_alert_recipients({"b", "c"}, {"c"}).second == (std::vector<std::string>{"b"}));
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 23.2.3.1 steps 3 and 7, 23.3.3.1 steps 3 and 7.
static void RegroupCreation() {
  assert(regroup_create_status(true, true, false, 3) == 403); // identity in use first
  assert(regroup_create_status(false, true, false, 3) == 480);
  assert(regroup_create_status(false, false, true, 0) == 480);
  assert(regroup_create_status(false, false, false, 0) == 0); // a group regroup of groups without members
  assert(regroup_create_status(false, false, true, 2) == 0);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 24.4.5.1.1 steps 3 and 4: the right to modify, the users to invite and remove (list and criteria),
// the participant limit; clause 24.3.2.2.1: the ad hoc REFER and its called users.
static void AdhocModificationPlan() {
  assert(!may_modify_adhoc(Json::object()));
  assert(may_modify_adhoc(Json{{"adhoc_call", {{"modify", true}}}}));
  assert(!may_modify_adhoc(Json{{"mcdata", {{"adhoc_modify", false}}}, {"adhoc_call", {{"modify", true}}}}));
  assert(may_modify_adhoc(Json{{"mcdata", {{"adhoc_modify", true}}}}));
  const std::set<std::string> members{"sip:a@x", "sip:b@x", "sip:c@x"};
  auto plan = adhoc_modification(members, "sip:a@x", {"sip:c@x;method=BYE", "sip:d@x;method=INVITE"}, std::nullopt);
  assert(plan.remove == (std::vector<std::string>{"sip:c@x"}));
  assert(plan.invite == (std::vector<std::string>{"sip:d@x"}));
  // a participant invited again, a non-participant removed and the originator: nothing to do
  plan = adhoc_modification(members, "sip:a@x", {"sip:b@x;method=INVITE", "sip:e@x;method=bye", "sip:a@x;method=BYE"},
                            std::nullopt);
  assert(plan.invite.empty() && plan.remove.empty());
  plan = adhoc_modification(members, "sip:a@x", {}, std::vector<std::string>{"sip:b@x", "sip:e@x", "sip:a@x"});
  assert(plan.invite == (std::vector<std::string>{"sip:e@x"}));
  assert(plan.remove == (std::vector<std::string>{"sip:c@x"}));
  assert(!adhoc_over_limit(3, 2, 0));
  assert(!adhoc_over_limit(3, 2, 5));
  assert(adhoc_over_limit(3, 3, 5));
  assert(pre_refer_adhoc("adhoc-group-sds-session") && pre_refer_adhoc("adhoc-group-fd-session"));
  assert(!pre_refer_adhoc("group-sds-session"));
  assert(pre_refer_targets({"sip:b@x?Accept-Contact=*%3B%2Bg.3gpp.mcdata.sds", "sip:c@x", "sip:b@x"}) ==
         (std::vector<std::string>{"sip:b@x", "sip:c@x"}));
  // clause 24.2.2.2.1 steps 7, 13 (step 6 package N5b): the FD form of the REFER
  assert(std::string(pre_adhoc_subservice("adhoc-group-fd-session")) == "fd");
  assert(std::string(pre_adhoc_subservice("adhoc-group-sds-session")) == "sds");
  // clause 24.4.2.2 steps 9A, 9B a): the participants of a communication following an ad hoc group emergency alert
  assert(adhoc_alert_group_members({"sip:a@x"}, {"sip:b@x", "sip:c@x"}, "sip:a@x") ==
         (std::vector<std::string>{"sip:b@x", "sip:c@x"}));
  assert(adhoc_alert_group_members({"sip:b@x"}, {"sip:a@x", "sip:c@x"}, "sip:a@x") ==
         (std::vector<std::string>{"sip:b@x", "sip:c@x"}));
  assert(adhoc_alert_group_members({}, {}, "sip:a@x").empty());
}

int main() {
  RightsFromTheRecord();
  AdhocAlertRights();
  AffiliationAnswers();
  DeferredList();
  AdhocAlertRecipients();
  RegroupCreation();
  AdhocModificationPlan();
  std::cout << "mcdata features: all passed\n";
}
