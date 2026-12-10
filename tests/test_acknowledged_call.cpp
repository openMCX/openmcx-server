//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The acknowledged group call (include/mcx/acknowledged_call.hpp): what the controlling function does with the
// originator's INVITE while timer TNG1 runs, at its expiry and at a required member's refusal, and the
// <non-acknowledged-user> elements of the SIP INFO request that follows a call that went ahead.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19) clauses 6.3.3.3 and 10.1.1.4.2 and annex F.1, TS 24.481 V19.3.0 (Rel-19)
// clause 7.2.4.2.
#ifdef NDEBUG
#undef NDEBUG
#endif
#include "mcx/acknowledged_call.hpp"
#include "mcx/protocol.hpp"
#include "mcx/service.hpp"

#include <cassert>
#include <iostream>
using namespace mcx;

//------------------------------------------------------------------------------
// Helper: a setup with one required member, two members invited and a minimum number to start of one.
static AcknowledgedSetup setup(bool abandon) {
  AcknowledgedSetup result;
  result.abandon = abandon;
  result.minimum = 1;
  result.required_outstanding = 1;
  result.others_pending = true;
  return result;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.3.3: "When the controlling MCPTT function receives all SIP 200 (OK) responses [...] from all
// affiliated and <on-network-required> members then the controlling MCPTT function shall stop timer TNG1 [...] and
// if the local counter [...] is greater than or equal to the value of the <on-network-minimum-number-to-start>
// element [...] shall send a SIP 200 (OK) response".
static void AllRequiredAnsweredAnswersAtTheMinimum() {
  for (const bool abandon : {false, true}) {
    auto state = setup(abandon);
    assert(acknowledged_decision(state) == AcknowledgedDecision::wait); // TNG1 running, the required member pending
    state.required_outstanding = 0;
    state.answered = 1;
    assert(acknowledged_decision(state) == AcknowledgedDecision::answer); // a non-required member may still be pending
    state.minimum = 2;
    assert(acknowledged_decision(state) == AcknowledgedDecision::wait); // below the minimum number to start
    state.expired = true; // TNG1 was stopped: its time passing changes nothing
    assert(acknowledged_decision(state) == AcknowledgedDecision::wait);
    state.answered = 2;
    assert(acknowledged_decision(state) == AcknowledgedDecision::answer);
  }
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.3.3: "After expiry of timer TNG1 [...] and the local counter [...] is less than the value
// [...] shall wait until further responses have been received [...] before continuing with the timer TNG1 expiry
// procedures"; then step 1 ("proceed": SIP 200 (OK) with warning 111) or step 2 ("abandon": SIP 480 with warning 112).
static void ExpiryProceedsOrAbandonsOnceTheMinimumIsReached() {
  for (const bool abandon : {false, true}) {
    auto state = setup(abandon);
    state.expired = true;
    assert(acknowledged_decision(state) == AcknowledgedDecision::wait); // nobody has answered yet
    state.answered = 1;
    assert(acknowledged_decision(state) ==
           (abandon ? AcknowledgedDecision::abandon : AcknowledgedDecision::answer_without));
    // The required member refused before, another is still outstanding at the expiry: the same.
    state.required_refused = 1;
    assert(acknowledged_decision(state) ==
           (abandon ? AcknowledgedDecision::abandon : AcknowledgedDecision::answer_without));
    // A minimum number to start of zero: the expiry alone decides.
    state.answered = 0;
    state.minimum = 0;
    assert(acknowledged_decision(state) ==
           (abandon ? AcknowledgedDecision::abandon : AcknowledgedDecision::answer_without));
  }
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.3.3: a "final SIP 4xx, 5xx or 6xx response from an affiliated and <on-network-required> group
// member prior to expiry of timer TNG1": with the policy to abandon (NOTE 3) it is forwarded with warning 112 at
// once; with the policy to proceed (NOTE 4), "if all other invited clients have not yet responded, shall continue
// running timer TNG1", and "if all other invited clients have responded" the SIP 200 (OK) carries warning 111.
static void RefusalBeforeExpiryFollowsThePolicy() {
  auto abandoning = setup(true);
  abandoning.required_outstanding = 0;
  abandoning.required_refused = 1;
  assert(acknowledged_decision(abandoning) == AcknowledgedDecision::forward_refusal);
  abandoning.answered = 1; // whatever the counter says
  abandoning.others_pending = false;
  assert(acknowledged_decision(abandoning) == AcknowledgedDecision::forward_refusal);

  auto proceeding = setup(false);
  proceeding.required_outstanding = 0;
  proceeding.required_refused = 1;
  assert(acknowledged_decision(proceeding) == AcknowledgedDecision::wait); // others pending: TNG1 runs on
  proceeding.answered = 1;
  assert(acknowledged_decision(proceeding) == AcknowledgedDecision::wait);
  proceeding.others_pending = false;
  assert(acknowledged_decision(proceeding) == AcknowledgedDecision::answer_without);
  proceeding.answered = 0; // every other member refused too: below the minimum, nothing to proceed with
  assert(acknowledged_decision(proceeding) == AcknowledgedDecision::wait);
  // Another required member is still pending when the first refuses: TNG1 runs on, and its expiry proceeds.
  proceeding = setup(false);
  proceeding.required_refused = 1;
  proceeding.answered = 1;
  assert(acknowledged_decision(proceeding) == AcknowledgedDecision::wait);
  proceeding.expired = true;
  assert(acknowledged_decision(proceeding) == AcknowledgedDecision::answer_without);
}

//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.4.2 u): a value other than "proceed" and "abandon" "is interpreted as having the value
// specified by the abandon-action ABNF rule" (table 7.2.2-1: the values are lower case).
static void UnknownActionAbandons() {
  assert(!acknowledgement_abandons("proceed"));
  assert(acknowledgement_abandons("abandon"));
  assert(acknowledgement_abandons("Proceed"));
  assert(acknowledgement_abandons("continue"));
  assert(acknowledgement_abandons(""));
}

//------------------------------------------------------------------------------
// TS 24.379 annex F.1.3 n): "one or more <non-acknowledged-user> elements set to the MCPTT IDs of invited members to a
// group call that have not sent a SIP 200 (OK) response", each a contentType with <mcpttURI> (annex F.1.2), in
// <anyExt>; read back in order. TS 24.281 annex F.1.2 has no such element.
static void NonAcknowledgedUsersRoundTrip() {
  McpttInfo info;
  info.request_uri = "sip:alice@example.test";
  info.calling_group = "sip:group@example.test";
  info.non_acknowledged_users = {"sip:bob@example.test", "sip:carol@example.test"};
  const auto xml = service_info_xml(info, mcptt_service);
  assert(xml.find("<anyExt><non-acknowledged-user type=\"Normal\"><mcpttURI>sip:bob@example.test</mcpttURI>"
                  "</non-acknowledged-user><non-acknowledged-user type=\"Normal\"><mcpttURI>sip:carol@example.test"
                  "</mcpttURI></non-acknowledged-user></anyExt>") != std::string::npos);
  const auto parsed = parse_service_info(xml, mcptt_service);
  assert(parsed.non_acknowledged_users == info.non_acknowledged_users);
  assert(parsed.calling_group == "sip:group@example.test");
  assert(
      parse_service_info(service_info_xml(McpttInfo{}, mcptt_service), mcptt_service).non_acknowledged_users.empty());
  assert(service_info_xml(info, mcvideo_service).find("non-acknowledged-user") == std::string::npos);
  // Not a URI: refused when written.
  info.non_acknowledged_users = {"bob"};
  bool refused = false;
  try {
    (void)service_info_xml(info, mcptt_service);
  } catch (const std::exception &) {
    refused = true;
  }
  assert(refused);
}

//------------------------------------------------------------------------------
// TS 24.379 annex F.1.3 7) (TS 24.281 annex F.1.2): the <required> element of the SIP 183 (Session Progress) of a
// non-controlling function whose group document has <on-network-required> members (TS 24.379 clauses 10.1.1.5.2.2
// step 10 and 10.1.1.4.2 item 4): a contentType with the service's boolean, after the calling group identity and
// before <emergency-ind> (annex F.1.2); read back, and absent unless set.
static void RequiredIndicationRoundTrip() {
  McpttInfo info;
  info.required = true;
  info.emergency = false;
  const auto xml = service_info_xml(info, mcptt_service);
  const auto at = xml.find("<required type=\"Normal\"><mcpttBoolean>true</mcpttBoolean></required>");
  assert(at != std::string::npos && at < xml.find("<emergency-ind"));
  assert(parse_service_info(xml, mcptt_service).required == true);
  assert(service_info_xml(info, mcvideo_service)
             .find("<required type=\"Normal\"><mcvideoBoolean>true</mcvideoBoolean></required>") != std::string::npos);
  assert(parse_service_info(service_info_xml(info, mcvideo_service), mcvideo_service).required == true);
  McpttInfo plain;
  plain.calling_group = "sip:group@example.test";
  assert(service_info_xml(plain, mcptt_service).find("<required") == std::string::npos);
  assert(!parse_service_info(service_info_xml(plain, mcptt_service), mcptt_service).required.has_value());
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.4.2: a non-controlling function that gave the indication of required group members counts
// as a required member whose SIP 200 (OK) is outstanding while TNG1 runs: the originator is not answered although
// every client the controlling function invited itself has answered; its SIP 200 (OK) stops the wait; at the expiry,
// or on its final failure response, clause 6.3.3.3 applies as for a required member.
static void RequiredConstituentGroupIsAwaited() {
  AcknowledgedSetup setup;
  setup.minimum = 1;
  setup.answered = 1;            // the temporary group's own required member answered
  setup.required_outstanding = 1; // the constituent group's non-controlling function has not
  setup.others_pending = true;
  assert(acknowledged_decision(setup) == AcknowledgedDecision::wait);
  setup.required_outstanding = 0;
  setup.others_pending = false;
  setup.answered = 2;
  assert(acknowledged_decision(setup) == AcknowledgedDecision::answer);
  setup.required_outstanding = 1;
  setup.expired = true;
  setup.abandon = false;
  assert(acknowledged_decision(setup) == AcknowledgedDecision::answer_without);
  setup.expired = false;
  setup.required_outstanding = 0;
  setup.required_refused = 1; // the non-controlling function abandoned its call (480 with warning 112)
  setup.abandon = true;
  assert(acknowledged_decision(setup) == AcknowledgedDecision::forward_refusal);
}

int main() {
  RequiredIndicationRoundTrip();
  RequiredConstituentGroupIsAwaited();
  AllRequiredAnsweredAnswersAtTheMinimum();
  ExpiryProceedsOrAbandonsOnceTheMinimumIsReached();
  RefusalBeforeExpiryFollowsThePolicy();
  UnknownActionAbandons();
  NonAcknowledgedUsersRoundTrip();
  std::cout << "acknowledged call tests passed\n";
}
