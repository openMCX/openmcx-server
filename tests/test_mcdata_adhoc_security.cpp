//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The MCData server's decisions of src/mcdata/adhoc_security.hpp: the preconfigured group whose GMK protects an ad hoc
// group data communication end to end, the requests that ask for it, the participants that hold its GMK and the
// requests that do not agree with the protection of their ad hoc group.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19).
#ifdef NDEBUG
#undef NDEBUG
#endif
#include "adhoc_security.hpp"

#include <cassert>
#include <iostream>
#include <stdexcept>
using namespace mcx;
using Json = nlohmann::json;

namespace {
const std::string a = "sip:a@example.test", b = "sip:b@example.test", c = "sip:c@example.test",
                  d = "sip:d@example.test";

// A group document as the GMS gives it to the MCData server: MCPTT members at the top, MCData IDs in "mcdata".
Json document(bool use_only, bool protect, std::vector<std::string> members) {
  return {{"id", "sip:g@example.test"},
          {"members", {"sip:mcptt-a@example.test"}},
          {"preconfigured_use_only", use_only},
          {"protect_media", protect},
          {"mcdata", {{"members", std::move(members)}}}};
}
} // namespace

//------------------------------------------------------------------------------
// TS 24.282 clause 24.1 with TS 24.481 clause 7.2.4.2: the view of a group document: its MCData members, not the MCPTT
// ones; a document without an MCData section has none, and no flag is assumed.
static void Clause_24_1_ViewOfThePreconfiguredGroup() {
  const auto view = adhoc_security_view(document(true, true, {a, b}));
  assert(view.at("preconfigured_use_only") == true && view.at("protect_media") == true);
  assert(view.at("members") == Json({a, b}));
  assert(adhoc_security_member(view, a) && !adhoc_security_member(view, "sip:mcptt-a@example.test"));
  const auto bare = adhoc_security_view(Json{{"members", {a}}});
  assert(bare.at("preconfigured_use_only") == false && bare.at("protect_media") == false && bare.at("members").empty());
  assert(adhoc_security_view(Json("text")).at("members").empty());
  Json mixed = document(true, true, {a});
  mixed["mcdata"]["members"].push_back(7);
  assert(adhoc_security_view(mixed).at("members") == Json({a}));
}

//------------------------------------------------------------------------------
// TS 24.282 clause 24.4.2.2 step 14 with clause 24.1: the preconfigured group is the first configured one that is
// preconfigured use only, protected (its GMK is issued, TS 33.180 clause 5.7) and lists the sender among its MCData
// members; one listing every participant is preferred.
static void Clause_24_4_2_2_Step14_PreconfiguredGroupDetermined() {
  const std::map<std::string, Json> documents{
      {"sip:plain@example.test", document(false, true, {a, b, c})},
      {"sip:clear@example.test", document(true, false, {a, b, c})},
      {"sip:others@example.test", document(true, true, {b, c})},
      {"sip:some@example.test", document(true, true, {a, b})},
      {"sip:all@example.test", document(true, true, {a, b, c})}};
  const auto lookup = [&](const std::string &id) {
    const auto found = documents.find(id);
    if (found == documents.end()) throw std::runtime_error("no such group");
    return adhoc_security_view(found->second);
  };
  const Json service{{"security_groups",
                      {"sip:unknown@example.test", "sip:plain@example.test", "sip:clear@example.test",
                       "sip:others@example.test", "sip:some@example.test", "sip:all@example.test"}}};
  assert(select_adhoc_security_group(service, a, {b, c}, lookup).group == "sip:all@example.test");
  assert(select_adhoc_security_group(service, a, {b}, lookup).group == "sip:some@example.test");
  assert(select_adhoc_security_group(service, c, {b}, lookup).group == "sip:others@example.test");
  assert(select_adhoc_security_group(service, d, {a, b}, lookup).group.empty());
  assert(select_adhoc_security_group(Json::object(), a, {b}, lookup).group.empty());
  // The participants outside the group hold no GMK and are left out.
  const auto chosen = select_adhoc_security_group(service, a, {b, d}, lookup);
  assert(chosen.group == "sip:some@example.test");
  const auto secured = adhoc_security_participants(chosen.document, {b, d});
  assert(secured.kept == std::vector<std::string>{b} && secured.left_out == std::vector<std::string>{d});
  assert(adhoc_security_participants(chosen.document, {d}).kept.empty());
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 24.4.2.2 step 14 (<end-to-end-security> "true"), 9.2.2.2.1 3A) a) iv) A) (a <preconfigured-group>
// named) and 24.4.7.2 step 6 ii) (a determination when encryption is required: security groups configured).
static void Clause_24_4_7_2_SecurityRequested() {
  assert(adhoc_security_requested(false, true, true, ""));
  assert(adhoc_security_requested(false, false, true, ""));
  assert(!adhoc_security_requested(false, true, false, ""));
  assert(!adhoc_security_requested(false, true, std::nullopt, ""));
  assert(adhoc_security_requested(false, true, std::nullopt, "sip:all@example.test"));
  assert(adhoc_security_requested(true, true, std::nullopt, ""));
  assert(!adhoc_security_requested(true, false, std::nullopt, ""));
}

//------------------------------------------------------------------------------
// An ad hoc group keeps the protection it was created with: a request to it that asks for another is refused.
static void Clause_24_4_2_2_ExistingGroupKeepsItsProtection() {
  assert(adhoc_security_conflict("", std::nullopt, "").empty());
  assert(adhoc_security_conflict("", false, "").empty());
  assert(!adhoc_security_conflict("", true, "").empty());
  assert(!adhoc_security_conflict("", std::nullopt, "sip:all@example.test").empty());
  assert(adhoc_security_conflict("sip:all@example.test", std::nullopt, "").empty());
  assert(adhoc_security_conflict("sip:all@example.test", true, "sip:all@example.test").empty());
  assert(!adhoc_security_conflict("sip:all@example.test", true, "sip:some@example.test").empty());
}

//------------------------------------------------------------------------------
// TS 24.282 clause 6.6.3.1: a DATA PAYLOAD in the clear is not passed on to an end-to-end protected ad hoc group.
static void Clause_6_6_3_1_ClearPayloadToAProtectedGroup() {
  assert(adhoc_clear_payload_refused("sip:all@example.test", false));
  assert(!adhoc_clear_payload_refused("sip:all@example.test", true));
  assert(!adhoc_clear_payload_refused("", false));
  assert(!adhoc_clear_payload_refused("", true));
}

int main() {
  Clause_24_1_ViewOfThePreconfiguredGroup();
  Clause_24_4_2_2_Step14_PreconfiguredGroupDetermined();
  Clause_24_4_7_2_SecurityRequested();
  Clause_24_4_2_2_ExistingGroupKeepsItsProtection();
  Clause_6_6_3_1_ClearPayloadToAProtectedGroup();
  std::cout << "mcdata adhoc security: all tests passed\n";
  return 0;
}
