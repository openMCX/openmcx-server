//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// Functional alias activations (src/server/parts/alias_registry.hpp): the per-alias admission by the alias
// definition for each service, the take-over, the refresh, the deactivation and the queries; on split servers, the
// owning server's status applied to a served user's entry, and the entries a served MCData user's PUBLISH leaves.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), TS 24.282 V19.7.0 (Rel-19), TS 24.484
// V19.6.0 (Rel-19).
#ifdef NDEBUG
#undef NDEBUG
#endif
#include "parts/alias_registry.hpp"

#include <cassert>
#include <iostream>
using namespace mcx;

namespace {
//------------------------------------------------------------------------------
// TS 24.484 clause 8.4.2.1: a definition with its user list for each service.
Json definition(unsigned limit, bool takeover) {
  return {{"users", {"alice", "bob"}},
          {"mcvideo_users", {"alice"}},
          {"mcdata_users", {"bob"}},
          {"max_simultaneous_activations", limit},
          {"allow_takeover", takeover}};
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9A.2.2.3.3, TS 24.282 clause 22.2.2.3.3 step 4a: each service reads its own user list; a
// definition with no activation allowed refuses every one.
void Clause_9A_2_2_3_3_UserListAndLimitZero() {
  AliasRegistry registry;
  auto change = registry.change();
  const AliasAdmissionRules mcptt{Service::mcptt, false, true, false, [] { return false; }};
  const AliasAdmissionRules mcvideo{Service::mcvideo, false, true, false, [] { return false; }};
  const AliasAdmissionRules mcdata{Service::mcdata, false, false, true, [] { return false; }};
  assert(AliasRegistry::admit(change, "fa", "bob", definition(2, false), mcptt) == AliasAdmission::Admitted);
  assert(AliasRegistry::admit(change, "fv", "bob", definition(2, false), mcvideo) == AliasAdmission::NotListed);
  assert(AliasRegistry::admit(change, "fb", "alice", definition(2, false), mcdata) == AliasAdmission::NotListed);
  assert(AliasRegistry::admit(change, "fc", "bob", definition(0, true), mcdata) == AliasAdmission::NoneAllowed);
  assert(registry.commit(std::move(change)).empty());
  assert(registry.active("fa", "bob") && !registry.contains("fb") && !registry.contains("fc") &&
         !registry.contains("fv"));
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.3.3 steps 5 and 6 (TS 24.484 clauses 8.4.2.1 and 8.3.2.1): at the limit, the oldest
// activation is taken over only when the request asks, the definition allows and the user may; the user's own
// permission is asked only when needed, or (MCData) before the other conditions.
void Clause_22_2_2_3_3_TakeOver() {
  AliasRegistry registry;
  auto change = registry.change();
  unsigned asked = 0;
  const auto may = [&] {
    ++asked;
    return true;
  };
  assert(AliasRegistry::admit(change, "fa", "alice", definition(1, true), {Service::mcptt, false, true, false, may}) ==
         AliasAdmission::Admitted);
  assert(AliasRegistry::admit(change, "fa", "bob", definition(1, true), {Service::mcptt, false, true, false, may}) ==
         AliasAdmission::LimitReached);
  assert(asked == 0);
  assert(AliasRegistry::admit(change, "fa", "bob", definition(1, true), {Service::mcptt, false, true, true, may}) ==
         AliasAdmission::LimitReached);
  assert(asked == 1);
  assert(AliasRegistry::admit(change, "fa", "bob", definition(1, false), {Service::mcptt, true, true, false, may}) ==
         AliasAdmission::LimitReached);
  assert(AliasRegistry::admit(change, "fa", "bob", definition(1, true), {Service::mcptt, true, true, false, may}) ==
         AliasAdmission::Admitted);
  const auto taken = registry.commit(std::move(change));
  assert(taken.size() == 1 && taken.front() == std::make_pair(std::string("fa"), std::string("alice")));
  assert(registry.users("fa") == std::vector<std::string>{"bob"});
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9A.2.2.3.3: an active user is refreshed (the core); without the refresh (MCData, which removes the
// user's set first) a repeated alias counts again against the limit.
void Clause_9A_2_2_3_3_Refresh() {
  AliasRegistry registry;
  auto change = registry.change();
  const AliasAdmissionRules core{Service::mcptt, false, true, false, [] { return false; }};
  const AliasAdmissionRules data{Service::mcdata, false, false, true, [] { return false; }};
  assert(AliasRegistry::admit(change, "fa", "bob", definition(1, false), core) == AliasAdmission::Admitted);
  assert(AliasRegistry::admit(change, "fa", "bob", definition(1, false), core) == AliasAdmission::Admitted);
  assert(AliasRegistry::admit(change, "fa", "bob", definition(1, false), data) == AliasAdmission::LimitReached);
  registry.commit(std::move(change));
  assert(registry.users("fa").size() == 1);
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9A.2.2.3.6, TS 24.282 clauses 22.2.2.3.6 and 22.2.2.2.8: deactivation returns the aliases the user
// had and drops aliases left without users; the users of an alias but the sender.
void Clause_9A_2_2_3_6_Deactivate() {
  AliasRegistry registry;
  auto change = registry.change();
  const AliasAdmissionRules core{Service::mcptt, false, true, false, [] { return false; }};
  AliasRegistry::admit(change, "fa", "alice", definition(2, false), core);
  AliasRegistry::admit(change, "fa", "bob", definition(2, false), core);
  AliasRegistry::admit(change, "fb", "alice", definition(2, false), core);
  registry.commit(std::move(change));
  assert(registry.users("fa", "alice") == std::vector<std::string>{"bob"});
  assert(registry.deactivate("alice") == std::set<std::string>({"fa", "fb"}));
  assert(!registry.contains("fb") && registry.activations().size() == 1 && registry.users("none").empty());
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9A.2.2.2.7 (TS 24.281 clause 20.2.2.2.7) at the server serving the user: the owning server's NOTIFY
// activates a listed activating entry (step 1) and deactivates an unlisted activated or deactivating one (step 2) or
// an activating one whose current p-id-fa it carries (step 3); the user's NOTIFY with that outcome carries the
// client's p-id-fa (clause 9A.2.2.2.5 step 2c, clause 9A.2.1.3), except for a change of an activated alias.
void Clause_9A_2_2_2_7_OwnerStatus() {
  auto outcome = served_alias_owner_status("activating", true, "onward", "onward", "client");
  assert(outcome.changed && !outcome.removed && outcome.handled == "client"); // step 1
  outcome = served_alias_owner_status("activating", true, "", "onward", "client");
  assert(outcome.changed && !outcome.removed && outcome.handled == "client"); // step 1, a NOTIFY without p-id-fa
  outcome = served_alias_owner_status("activating", false, "onward", "onward", "client");
  assert(outcome.changed && outcome.removed && outcome.handled == "client"); // step 3
  outcome = served_alias_owner_status("activating", false, "", "onward", "client");
  assert(!outcome.changed && outcome.handled.empty()); // step 3: not this PUBLISH's outcome yet
  outcome = served_alias_owner_status("deactivating", false, "", "onward", "client");
  assert(outcome.changed && outcome.removed && outcome.handled == "client"); // step 2
  outcome = served_alias_owner_status("deactivating", false, "", "onward", "");
  assert(outcome.changed && outcome.removed && outcome.handled.empty()); // a deactivation of the server's own
  outcome = served_alias_owner_status("activated", false, "", "onward", "client");
  assert(outcome.changed && outcome.removed && outcome.handled.empty()); // step 2: a take-over at the owning server
  outcome = served_alias_owner_status("activated", true, "onward", "onward", "client");
  assert(!outcome.changed && outcome.handled.empty()); // nothing new
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.2.3 steps 12 to 15 at the MCData server serving the user: the PUBLISH names the whole set;
// only the aliases whose status changes are passed on to the owning server.
void Clause_22_2_2_2_3_ServedEntries() {
  std::map<std::string, ServedAliasEntry> entries;
  // Step 12 c: new entries are "activating" with the client's p-id-fa, each passed on (step 15 a).
  auto onward = served_alias_candidates(entries, {"fa", "fb"}, false, "p1", false);
  assert((onward == std::vector<std::pair<std::string, bool>>{{"fa", true}, {"fb", true}}));
  assert(entries.at("fa").status == "activating" && entries.at("fa").publish_id == "p1" && !entries.at("fa").take_over);
  // Step 12 a: listed again while activating or activated: as it is, nothing passed on.
  entries.at("fa").status = "activated";
  onward = served_alias_candidates(entries, {"fa", "fb"}, false, "p2", true);
  assert(onward.empty() && entries.at("fa").publish_id == "p1" && entries.at("fb").status == "activating");
  // Step 12 b: one not listed any more becomes "deactivating" (step 15 d); step 12 c: a new one with <take-over>.
  onward = served_alias_candidates(entries, {"fa", "fc"}, false, "p3", true);
  assert((onward == std::vector<std::pair<std::string, bool>>{{"fb", false}, {"fc", true}}));
  assert(entries.at("fb").status == "deactivating" && entries.at("fb").publish_id == "p3");
  assert(entries.at("fc").status == "activating" && entries.at("fc").take_over);
  // A deactivating entry that is still not listed is not passed on again.
  onward = served_alias_candidates(entries, {"fa", "fc"}, false, "p4", false);
  assert(onward.empty() && entries.at("fb").publish_id == "p3");
  // Step 12 a ii: a deactivating entry listed again is activated again (step 15 c).
  onward = served_alias_candidates(entries, {"fa", "fb", "fc"}, false, "p5", false);
  assert((onward == std::vector<std::pair<std::string, bool>>{{"fb", true}}));
  assert(entries.at("fb").status == "activating" && entries.at("fb").publish_id == "p5");
  // Step 13: Expires 0 deactivates every entry, whatever the PUBLISH lists.
  entries.at("fb").status = "activated";
  onward = served_alias_candidates(entries, {"fa"}, true, "p6", false);
  assert((onward == std::vector<std::pair<std::string, bool>>{{"fa", false}, {"fb", false}, {"fc", false}}));
  for (const auto &[alias, entry] : entries) assert(entry.status == "deactivating" && entry.publish_id == "p6");
  assert(served_alias_candidates(entries, {}, true, "p7", false).empty());
}
} // namespace

//------------------------------------------------------------------------------
int main() {
  Clause_9A_2_2_3_3_UserListAndLimitZero();
  Clause_22_2_2_3_3_TakeOver();
  Clause_9A_2_2_3_3_Refresh();
  Clause_9A_2_2_3_6_Deactivate();
  Clause_9A_2_2_2_7_OwnerStatus();
  Clause_22_2_2_2_3_ServedEntries();
  std::cout << "alias_registry: all checks passed\n";
}
