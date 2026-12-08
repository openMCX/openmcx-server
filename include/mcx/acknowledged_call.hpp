//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The acknowledged group call: what the controlling function does with the originator's INVITE of a prearranged
// group call while the timer TNG1 (acknowledged call setup timer) runs, when it expires and when a required member
// refuses. Free of server state, so that the unit tests reach it (tests/test_acknowledged_call.cpp).
//
// Specifications: TS 24.379 V19.7.0 (Rel-19) clauses 6.3.3.3 and 10.1.1.4.2, TS 24.281 V19.6.0 (Rel-19) clause
// 6.3.3.3, TS 24.481 V19.3.0 (Rel-19) clause 7.2.4.2.
#pragma once

#include <cstddef>
#include <string_view>

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.3.3: the setup of a group call whose group document has affiliated <on-network-required>
// members, as the controlling function sees it at one moment.
struct AcknowledgedSetup {
  // TNG1 has run for the <on-network-timeout-for-acknowledgement-of-required-members> of the group document.
  bool expired = false;
  // <on-network-action-upon-expiration-of-timeout-for-acknowledgement-of-required-members> is "abandon" (false:
  // "proceed").
  bool abandon = true;
  // "the local counter of the number of SIP 200 (OK) responses received from invited members".
  std::size_t answered = 0;
  // <on-network-minimum-number-to-start>.
  std::size_t minimum = 0;
  // Affiliated <on-network-required> members whose SIP 200 (OK) is outstanding, and those that sent a final SIP 4xx,
  // 5xx or 6xx response (or could not be invited at all).
  std::size_t required_outstanding = 0, required_refused = 0;
  // An invited member, required or not, has sent no final response yet.
  bool others_pending = false;
};

//------------------------------------------------------------------------------
// What follows for the originator's INVITE.
enum class AcknowledgedDecision {
  wait,            // nothing yet: TNG1 runs on, or the minimum number to start is awaited
  answer,          // SIP 200 (OK): every required member has acknowledged
  answer_without,  // SIP 200 (OK) with warning "111 group call proceeded without all required group members"
  abandon,         // SIP 480 with warning 112, the invited members released (expiry, action "abandon")
  forward_refusal, // the required member's final response forwarded with warning 112, the others released
};

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.3.3, in the order of its paragraphs:
// - every affiliated <on-network-required> member has sent SIP 200 (OK): TNG1 is stopped, and the SIP 200 (OK) goes
//   to the originator once the counter is "greater than or equal to" the minimum number to start (also clause
//   10.1.1.4.2, "the timer TNG1 [...] is not running" and the counter "is equal to" that value);
// - a final SIP 4xx, 5xx or 6xx response of a required member "prior to expiry of timer TNG1": with the policy to
//   abandon (NOTE 3) TNG1 is stopped and that response is forwarded with warning 112; with the policy to proceed
//   (NOTE 4) TNG1 runs on while other invited clients have not responded, and once all have and the counter has the
//   minimum, TNG1 is stopped and the SIP 200 (OK) carries warning 111;
// - after expiry with the counter below the minimum the function "shall wait until further responses have been
//   received" and the counter reaches it "before continuing with the timer TNG1 expiry procedures";
// - after expiry with the counter at the minimum: step 1 ("proceed": SIP 200 (OK) with warning 111) or step 2
//   ("abandon": SIP 480 with warning 112, BYE and CANCEL to the invited members).
constexpr AcknowledgedDecision acknowledged_decision(const AcknowledgedSetup &setup) {
  const bool minimum_reached = setup.answered >= setup.minimum;
  if (setup.required_outstanding == 0 && setup.required_refused == 0)
    return minimum_reached ? AcknowledgedDecision::answer : AcknowledgedDecision::wait;
  if (!setup.expired) {
    if (setup.required_refused == 0) return AcknowledgedDecision::wait;
    if (setup.abandon) return AcknowledgedDecision::forward_refusal;
    return minimum_reached && !setup.others_pending ? AcknowledgedDecision::answer_without : AcknowledgedDecision::wait;
  }
  if (!minimum_reached) return AcknowledgedDecision::wait;
  return setup.abandon ? AcknowledgedDecision::abandon : AcknowledgedDecision::answer_without;
}

//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.4.2 u) and table 7.2.2-1: the action is "proceed" or "abandon"; any other value "is
// interpreted as having the value specified by the abandon-action ABNF rule". An absent element is taken the same way.
constexpr bool acknowledgement_abandons(std::string_view action) { return action != "proceed"; }

} // namespace mcx
