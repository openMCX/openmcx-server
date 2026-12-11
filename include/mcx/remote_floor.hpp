//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The emergency remote floor request trigger at the MCPTT server: combined originating participating, controlling and
// terminating participating function (TS 24.379 clause 18.1.2 and 18.1.3): the decisions and the MCPTT information
// passed on, kept free of the server state so that they can be unit tested.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19).

#pragma once

#include "mcx/protocol.hpp"
#include "mcx/sip.hpp"
#include "mcx/warning.hpp"

#include <cctype>
#include <optional>
#include <string>
#include <string_view>

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.379 clause 18.1.1.1 2) d) ii) A) and annex F.1.3 aq) x): the <req-type> of the trigger.
inline constexpr std::string_view remote_floor_trigger_type = "emergency-remote-floor-request-trigger";

//------------------------------------------------------------------------------
// Whether a SIP MESSAGE's MCPTT information is an emergency remote floor request trigger (TS 24.379 clause 18.1.1.1
// 2) d) ii) A)).
inline bool is_remote_floor_trigger(const McpttInfo &info) {
  const auto found = info.service.find("req-type");
  return found != info.service.end() && found->second == remote_floor_trigger_type;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 18.1.2.2 steps 4 to 7 (terminating participating function), the checks after the binding of step 3:
//   - group (the trigger's <mcptt-request-uri> names a group, so <mcptt-calling-group-id> does on the way to the
//     target, clause 18.1.3 step 6) a)) and no ongoing emergency group call on that group: 197 (step 5);
//   - private (no group) and no ongoing emergency private call between the target and the requester: 198 (step 6);
//   - the target's MCPTT emergency state not set: 199 (step 7).
// Each is a SIP 403 (Forbidden) with that warning; nothing when the trigger goes on to the target's client.
inline std::optional<Warning> remote_floor_refusal(bool group, bool emergency_call_ongoing, bool target_in_emergency) {
  if (!emergency_call_ongoing)
    return group ? Warning::emergency_group_call_not_ongoing : Warning::emergency_private_call_not_ongoing;
  if (!target_in_emergency) return Warning::remote_user_not_in_emergency;
  return std::nullopt;
}

//------------------------------------------------------------------------------
// The MCPTT information of the SIP MESSAGE to the target's client: a copy of the received one (TS 24.379 clauses
// 18.1.2.1 step 8, 18.1.3 step 6, 18.1.2.2 step 11) where
//   - <mcptt-calling-user-id> is the requesting user (clause 18.1.2.1 step 10);
//   - <mcptt-calling-group-id> is the group of the received <mcptt-request-uri>, if any (clause 18.1.3 step 6) a));
//   - <mcptt-request-uri> is the targeted user of the resource list (clause 18.1.3 step 6) b));
//   - the requester's <mcptt-client-id> is not passed on (it identifies the requesting client to its own
//     participating function, TS 24.379 annex F.1.3 17)).
inline McpttInfo remote_floor_trigger_out(McpttInfo received, const std::string &requester, const std::string &target) {
  received.calling_group = received.request_uri;
  received.request_uri = target;
  received.calling_user = requester;
  received.client_id.clear();
  return received;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 18.1.2.2, 18.1.3 and 18.1.2.1 (each "Upon receipt of a SIP 2xx / 4xx, 5xx or 6xx response"): the
// target client's final response goes back to the requesting client: a 2xx as 200 (OK), any other with its status,
// reason and Warning header fields (TS 24.379 clause 18.1.1.2 steps 2) to 4): the client's 197, 198 or 199), and a
// Retry-After (RFC 3261 section 20.33) where given.
inline SipResponse remote_floor_reply(const SipResponse &answer) {
  SipResponse reply;
  if (answer.status_code >= 200 && answer.status_code < 300) {
    reply.status_code = 200;
    return reply;
  }
  reply.status_code = answer.status_code;
  reply.reason = answer.reason;
  for (const auto &header : answer.headers) {
    std::string name = header.name;
    for (auto &character : name) character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
    if (name == "warning" || name == "retry-after") reply.headers.push_back(header);
  }
  return reply;
}

} // namespace mcx
