//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The controlling function's SIP MESSAGE to the originator of an emergency alert, its cancellation, an in-progress
// emergency group state cancellation or an in-progress imminent peril group state cancellation sent outside a call.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19).

#pragma once

#include "mcx/protocol.hpp"

#include <string>

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.379 clause 12.1.3.1 steps 3) and 3a): which clause handles an accepted SIP MESSAGE request for emergency
// notification, and clauses 6.3.3.1.20 and 10.1.6.4.1.1: the MCPTT information the originator is then sent:
//   - <alert-ind> "true": clause 12.1.3.1 4) b) v): <alert-ind> "true", <alert-ind-rcvd> "true", <mcptt-client-id>;
//   - <alert-ind> "false" with a call ongoing on the group (step 3), or without <emergency-ind> "false": clause
//     12.1.3.2 2) g) to j): <alert-ind> "false", <alert-ind-rcvd> "true", <mcptt-client-id>, and, when the request
//     carried <emergency-ind> "false" (an authorised cancellation, 2) j) i)), <emergency-ind> "false";
//   - <emergency-ind> "false" with no call ongoing on the group (step 3a; also with a call ongoing when the request
//     has no <alert-ind> "false", which step 3 would take): clause 12.1.3.3 2) g) to j):
//     <emergency-ind> "false", <emergency-ind-rcvd> "true", <mcptt-client-id>, and, when the request carried
//     <alert-ind> "false" (an authorised alert cancellation, 2) j) i)), <alert-ind> "false"; no <alert-ind-rcvd>,
//     which that clause does not list (the UE reads the <alert-ind> of this receipt, clause 12.1.1.5 2) and 3));
//   - <imminentperil-ind> "false" alone: clause 10.1.6.4.1.1 sends no receipt; the originator, an affiliated member,
//     gets the notification of step 6): <mcptt-calling-user-id> and <imminentperil-ind> "false".
// The unauthorised variants (clauses 12.1.3.2 1) b) viii), 12.1.3.3 1) b) vi)) do not arise: such a request is refused
// with a SIP 403 (Forbidden) response. <mcptt-request-uri> is the originator's MCPTT ID (clause 6.3.3.1.20 6)).
// Every message also names the group and the originator (<mcptt-calling-group-id>, <mcptt-calling-user-id>), as the
// clause 6.3.3.1.11 notifications do, by which the UE tells the group the receipt is for; the receipt of an alert
// cancellation (in either clause) keeps the request's <originated-by> (the user whose alert was cancelled, clause 12.1.3.2 2) a)), which
// 2) h) does not list, so that a third party's receipt is not taken for the cancellation of its own alert.
inline McpttInfo priority_receipt_info(const McpttInfo &request, const std::string &group, const std::string &id,
                                       bool call_ongoing) {
  McpttInfo receipt;
  receipt.request_uri = id;
  receipt.calling_group = group;
  receipt.calling_user = id;
  if (request.alert == true) {
    receipt.alert = true;
    receipt.alert_received = true;
    receipt.client_id = request.client_id;
  } else if (request.emergency == false && (!call_ongoing || request.alert != false)) {
    receipt.emergency = false;
    receipt.emergency_received = true;
    receipt.client_id = request.client_id;
    if (request.alert == false) {
      receipt.alert = false;
      receipt.originated_by = request.originated_by;
    }
  } else if (request.alert == false) {
    receipt.alert = false;
    receipt.alert_received = true;
    receipt.client_id = request.client_id;
    receipt.originated_by = request.originated_by;
    if (request.emergency == false) receipt.emergency = false;
  } else {
    receipt.imminent_peril = request.imminent_peril;
  }
  return receipt;
}

//------------------------------------------------------------------------------
// Whether the sender of an accepted SIP MESSAGE request for emergency notification (or for an imminent peril state
// cancel), itself an affiliated member, is among the members the controlling function's notification SIP MESSAGEs go
// to, besides its receipt, by the clause each fan-out follows:
//   - <alert-ind>, <emergency-ind> or <imminentperil-ind> "true": no; clause 12.1.3.1 4) b) ii) "each of the other
//     affiliated members of the group" (the alert), and "other" in the clauses on a new emergency state;
//   - <emergency-ind> "false" (with <alert-ind> "false" or not): only when not joined in a call on the group (sender_joined
//     false); with a call ongoing, clause 12.1.3.2 1) b) iii) and 2) d) iii) re-INVITE "the other affiliated and joined
//     members" and 1) b) iv) and 2) d) iv) send the MESSAGE to "each of the affiliated but not joined members", no
//     exception for the sender; with no call ongoing, clause 12.1.3.3 2) d) "for each of the affiliated members";
//   - <alert-ind> "false" alone: yes; clause 12.1.3.2 2) c) "for each of the affiliated members of the group", joined
//     or not;
//   - <imminentperil-ind> "false" alone: no further message; clause 10.1.6.4.1.1 6) tells "each of the affiliated
//     members", the sender included, and the sender's one is the message priority_receipt_info builds (that clause has
//     no receipt), so the fan-out leaves the sender out not to send it twice.
inline bool priority_fanout_tells_sender(const McpttInfo &request, bool sender_joined) {
  if (request.alert == true || request.emergency == true || request.imminent_peril == true) return false;
  if (request.emergency == false) return !sender_joined;
  return request.alert == false;
}

//------------------------------------------------------------------------------
// Whether an alert change (<alert-ind> present in the request) is notified to the affiliated members in a SIP MESSAGE
// of its own, with <alert-ind> only, besides the notifications of the group's emergency state:
//   - with an authorised in-progress emergency state cancellation in the same request (<emergency-ind> "false"; an
//     unauthorised one is refused): no. TS 24.379 clause 12.1.3.2 2) c) sends the alert-only notification only "if the
//     received SIP MESSAGE request does not contain an <emergency-ind> element set to a value of "false" or is an
//     unauthorised request for an MCPTT emergency call cancellation"; otherwise 2) d) iii) re-INVITEs the joined
//     members (clause 6.3.3.1.6) and 2) d) iv) sends the affiliated but not joined members one SIP MESSAGE with both
//     <alert-ind> "false" and <emergency-ind> "false". Likewise for a re-INVITE (TS 24.379 clause 10.1.2.4.1.2 6) e),
//     f) and NOTE 4 for a chat group, clause 10.1.1.4.7 step 8 d), f) and NOTE 3 for a pre-arranged group);
//   - otherwise: yes, when the request carries <alert-ind>.
inline bool separate_alert_notification(const McpttInfo &change) {
  return change.alert.has_value() && change.emergency != false;
}

} // namespace mcx
