//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The controlling function's MESSAGE to the originator of an emergency alert, an alert cancellation, an in-progress
// emergency group state cancellation, both cancellations at once, or an imminent peril group state cancellation
// (include/mcx/priority_receipt.hpp), and its <mcpttinfo> document.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19).

#include "mcx/priority_receipt.hpp"

#include <cstdio>
#include <string>

using namespace mcx;

namespace {
int failures = 0;

//------------------------------------------------------------------------------
// Helper: count and report a failed check.
void check(bool ok, const std::string &what) {
  if (ok) return;
  ++failures;
  std::fprintf(stderr, "FAILED: %s\n", what.c_str());
}

const std::string group = "sip:operations@mcx.test", alice = "sip:alice@mcx.test", bob = "sip:bob@mcx.test",
                  client = "urn:uuid:00000000-0000-0000-0000-00000000000a";

//------------------------------------------------------------------------------
// Helper: the request of the originator.
McpttInfo request(std::optional<bool> alert, std::optional<bool> emergency, std::optional<bool> imminent = {}) {
  McpttInfo info;
  info.request_uri = group;
  info.client_id = client;
  info.alert = alert;
  info.emergency = emergency;
  info.imminent_peril = imminent;
  return info;
}

//------------------------------------------------------------------------------
// Helper: the receipt as sent (written and read back).
McpttInfo sent(const McpttInfo &receipt) { return parse_mcptt_info(mcptt_info_xml(receipt)); }

//------------------------------------------------------------------------------
// Helper: the MCVideo receipt as sent, in an application/vnd.3gpp.mcvideo-info+xml body (written and read back).
McpttInfo sent_video(const McpttInfo &receipt) {
  return parse_service_info(service_info_xml(receipt, mcvideo_service), mcvideo_service);
}

//------------------------------------------------------------------------------
// The elements every message names: the originator (request URI, calling user) and the group.
void common(const McpttInfo &receipt, const std::string &what) {
  check(receipt.request_uri == alice && receipt.calling_user == alice && receipt.calling_group == group,
        what + ": <mcptt-request-uri>, <mcptt-calling-user-id> or <mcptt-calling-group-id> wrong");
}
} // namespace

int main() {
  for (const bool call : {false, true}) {
    const std::string in = call ? " (call ongoing)" : " (no call)";

    // TS 24.379 clause 12.1.3.1 4) b) v): <alert-ind> "true", <alert-ind-rcvd> "true", <mcptt-client-id>.
    auto alert = sent(priority_receipt_info(request(true, {}), group, alice, call));
    common(alert, "alert" + in);
    check(alert.alert == true && alert.alert_received == true && alert.client_id == client && !alert.emergency &&
              !alert.emergency_received,
          "alert receipt" + in);

    // TS 24.379 clause 12.1.3.2 2) h), i): <alert-ind> "false", <alert-ind-rcvd> "true", <mcptt-client-id>; no
    // <emergency-ind> (2) j) applies only to a request with <emergency-ind> "false"), no <emergency-ind-rcvd>.
    auto cancel = sent(priority_receipt_info(request(false, {}), group, alice, call));
    common(cancel, "alert cancel" + in);
    check(cancel.alert == false && cancel.alert_received == true && cancel.client_id == client && !cancel.emergency &&
              !cancel.emergency_received,
          "alert cancellation receipt" + in);

    // A third party's cancellation keeps <originated-by> (the user whose alert it cancelled).
    auto third_request = request(false, {});
    third_request.originated_by = bob;
    check(sent(priority_receipt_info(third_request, group, alice, call)).originated_by == bob,
          "third-party alert cancellation receipt lacks <originated-by>" + in);

    // TS 24.379 clause 12.1.3.1 3a) to 12.1.3.3 2) h), i): <emergency-ind> "false", <emergency-ind-rcvd> "true",
    // <mcptt-client-id>; no <alert-ind> (the request had none, 2) j)), no <alert-ind-rcvd>. With a call ongoing and no
    // <alert-ind> "false" in the request, clause 12.1.3.1 step 3) does not apply either: the same receipt.
    auto emergency = sent(priority_receipt_info(request({}, false), group, alice, call));
    common(emergency, "emergency cancel" + in);
    check(emergency.emergency == false && emergency.emergency_received == true && emergency.client_id == client &&
              !emergency.alert && !emergency.alert_received,
          "in-progress emergency cancellation receipt" + in);
  }

  // Both cancellations, no call ongoing: clause 12.1.3.1 3a) to 12.1.3.3 2) h) to j) i): <emergency-ind> "false",
  // <emergency-ind-rcvd> "true", <mcptt-client-id>, <alert-ind> "false"; no <alert-ind-rcvd>.
  auto both = sent(priority_receipt_info(request(false, false), group, alice, false));
  common(both, "both, no call");
  check(both.emergency == false && both.emergency_received == true && both.alert == false && !both.alert_received &&
            both.client_id == client,
        "receipt of both cancellations without a call");

  // Both cancellations with a call ongoing: clause 12.1.3.1 3) to 12.1.3.2 2) h) to j) i): <alert-ind> "false",
  // <alert-ind-rcvd> "true", <mcptt-client-id>, <emergency-ind> "false"; no <emergency-ind-rcvd>.
  auto both_call = sent(priority_receipt_info(request(false, false), group, alice, true));
  common(both_call, "both, call ongoing");
  check(both_call.alert == false && both_call.alert_received == true && both_call.emergency == false &&
            !both_call.emergency_received && both_call.client_id == client,
        "receipt of both cancellations during a call");

  // TS 24.379 clause 10.1.6.4.1.1 6): no receipt; the originator's notification, <imminentperil-ind> "false" and
  // <mcptt-calling-user-id>, without any receipt indication or <mcptt-client-id>.
  auto imminent = sent(priority_receipt_info(request({}, {}, false), group, alice, false));
  common(imminent, "imminent peril cancel");
  check(imminent.imminent_peril == false && !imminent.alert && !imminent.emergency && !imminent.alert_received &&
            !imminent.emergency_received && imminent.client_id.empty(),
        "imminent peril state cancellation notification");

  // The receipt's <emergency-ind-rcvd> is in <anyExt> (TS 24.379 annex F.1.2, F.1.3 19) p)).
  const auto xml = mcptt_info_xml(priority_receipt_info(request({}, false), group, alice, false));
  check(xml.find("<anyExt><emergency-ind-rcvd type=\"Normal\"><mcpttBoolean>true</mcpttBoolean>") !=
            std::string::npos,
        "<emergency-ind-rcvd> not in <anyExt>: " + xml);

  // Whether the sender is also among the members the notification MESSAGEs go to (priority_fanout_tells_sender).
  for (const bool joined : {false, true}) {
    const std::string in = joined ? " (sender joined)" : " (sender not joined)";
    // TS 24.379 clause 12.1.3.1 4) b) ii): an alert goes to "each of the other affiliated members".
    check(!priority_fanout_tells_sender(request(true, {}), joined), "alert told to its sender" + in);
    check(!priority_fanout_tells_sender(request({}, true), joined), "new emergency state told to its sender" + in);
    // Clause 12.1.3.2 2) c): an alert cancellation goes to "each of the affiliated members", the sender too.
    auto by_other = request(false, {});
    by_other.originated_by = bob;
    check(priority_fanout_tells_sender(request(false, {}), joined), "alert cancellation not told to its sender" + in);
    check(priority_fanout_tells_sender(by_other, joined),
          "cancellation of another user's alert not told to its sender" + in);
    // Clauses 12.1.3.2 1) b) iv), 2) d) iv) ("affiliated but not joined members") and 12.1.3.3 2) d): an emergency
    // state cancellation goes to the sender when it is not joined; a joined sender is not re-INVITEd (iii): "other").
    check(priority_fanout_tells_sender(request({}, false), joined) == !joined,
          "emergency state cancellation told to the sender wrongly" + in);
    check(priority_fanout_tells_sender(request(false, false), joined) == !joined,
          "emergency state and alert cancellation told to the sender wrongly" + in);
    // Clause 10.1.6.4.1.1 6): the sender's notification is the one priority_receipt_info builds; not a second one.
    check(!priority_fanout_tells_sender(request({}, {}, false), joined),
          "imminent peril state cancellation told to its sender twice" + in);
  }

  // Whether an alert change goes in a SIP MESSAGE of its own, <alert-ind> only (separate_alert_notification).
  // TS 24.379 clause 12.1.3.2 2) c): an alert cancellation alone, or an alert, does.
  check(separate_alert_notification(request(false, {})), "alert cancellation alone not notified");
  check(separate_alert_notification(request(true, {})), "alert not notified");
  // Clause 12.1.3.2 2) d) iii), iv) (and clauses 10.1.1.4.7 8), 10.1.2.4.1.2 6) for a re-INVITE): with an authorised
  // emergency state cancellation, the re-INVITE or the one MESSAGE with both <alert-ind> and <emergency-ind> "false"
  // carries the alert cancellation; no alert-only MESSAGE besides (the redundant notification seen on the bench).
  check(!separate_alert_notification(request(false, false)), "alert-only MESSAGE sent besides the combined cancellation");
  // No <alert-ind>: nothing to notify on its own.
  check(!separate_alert_notification(request({}, false)), "alert-only MESSAGE without <alert-ind>");
  check(!separate_alert_notification(request({}, {}, false)), "alert-only MESSAGE for an imminent peril cancel");

  // TS 24.281 clause 11.2.3.1 4) b) v): <alert-ind> "true", <alert-ind-rcvd> "true", <mcvideo-client-id>.
  auto video_alert = sent_video(mcvideo_priority_receipt_info(request(true, {}), group, alice, true));
  common(video_alert, "MCVideo alert");
  check(video_alert.alert == true && video_alert.alert_received == true && video_alert.client_id == client &&
            !video_alert.emergency,
        "MCVideo alert receipt");

  // TS 24.281 clause 11.2.3.2 2) g) to i): <alert-ind> "false", <alert-ind-rcvd> "true", <mcvideo-client-id>; no
  // <emergency-ind> (2) j) needs one in the request).
  auto video_cancel = sent_video(mcvideo_priority_receipt_info(request(false, {}), group, alice, true));
  common(video_cancel, "MCVideo alert cancel");
  check(video_cancel.alert == false && video_cancel.alert_received == true && video_cancel.client_id == client &&
            !video_cancel.emergency,
        "MCVideo alert cancellation receipt");

  // Clause 11.2.3.2 2) j) i): with an authorised emergency call cancellation, also <emergency-ind> "false". Unlike
  // TS 24.379 clause 12.1.3.3, still <alert-ind-rcvd> "true", which the client waits for (clause 11.2.1.2): the
  // receipt the MCVideo client in "MVEA 4" did not get before.
  auto video_both = sent_video(mcvideo_priority_receipt_info(request(false, false), group, alice, true));
  common(video_both, "MCVideo both");
  check(video_both.alert == false && video_both.alert_received == true && video_both.emergency == false &&
            video_both.client_id == client,
        "MCVideo receipt of both cancellations");
  const auto both_xml = service_info_xml(mcvideo_priority_receipt_info(request(false, false), group, alice, true),
                                         mcvideo_service);
  check(both_xml.find("<alert-ind-rcvd type=\"Normal\"><mcvideoBoolean>true</mcvideoBoolean></alert-ind-rcvd>") !=
                std::string::npos &&
            both_xml.find("<mcvideo-client-id type=\"Normal\"><mcvideoString>" + client) != std::string::npos &&
            both_xml.find("emergency-ind-rcvd") == std::string::npos,
        "MCVideo receipt body: " + both_xml);

  // A third party's cancellation keeps <originated-by>, as for MCPTT.
  auto video_third = request(false, {});
  video_third.originated_by = bob;
  check(sent_video(mcvideo_priority_receipt_info(video_third, group, alice, true)).originated_by == bob,
        "third-party MCVideo alert cancellation receipt lacks <originated-by>");

  // Clause 11.2.3.2 1) b) vii) to ix): an unauthorised alert cancellation with an authorised emergency call
  // cancellation: <alert-ind> "true", <alert-ind-rcvd> "true", <emergency-ind> "false", <mcvideo-client-id>.
  auto video_refused = sent_video(mcvideo_priority_receipt_info(request(false, false), group, alice, false));
  common(video_refused, "MCVideo unauthorised alert cancel");
  check(video_refused.alert == true && video_refused.alert_received == true && video_refused.emergency == false &&
            video_refused.client_id == client && video_refused.originated_by.empty(),
        "MCVideo receipt of an unauthorised alert cancellation with the emergency state cancellation");

  // TS 24.379 clause 12.1.3.2 1) b) vii) to ix): an unauthorised MCPTT alert cancellation with an authorised emergency
  // call cancellation, a call ongoing: <alert-ind> "true", <alert-ind-rcvd> "true", <emergency-ind> "false",
  // <mcptt-client-id>; no <emergency-ind-rcvd>.
  auto kept = sent(kept_alert_receipt_info(request(false, false), group, alice));
  common(kept, "MCPTT unauthorised alert cancel");
  check(kept.alert == true && kept.alert_received == true && kept.emergency == false && !kept.emergency_received &&
            kept.client_id == client,
        "MCPTT receipt of an unauthorised alert cancellation with the emergency call cancellation");

  // Without <alert-ind> (no clause of TS 24.281 11.2.3): as priority_receipt_info, never <alert-ind-rcvd>.
  auto video_imminent = sent_video(mcvideo_priority_receipt_info(request({}, {}, false), group, alice, true));
  check(video_imminent.imminent_peril == false && !video_imminent.alert && !video_imminent.alert_received,
        "MCVideo imminent peril state cancellation notification");

  if (failures) {
    std::fprintf(stderr, "%d check(s) failed\n", failures);
    return 1;
  }
  std::printf("priority receipt tests passed\n");
  return 0;
}
