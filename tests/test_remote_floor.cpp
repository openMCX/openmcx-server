//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The emergency remote floor request trigger at the MCPTT server (include/mcx/remote_floor.hpp): its recognition, the
// terminating participating function's refusals, the MCPTT information passed on to the targeted client and the
// response returned to the requester.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19).

#include "mcx/remote_floor.hpp"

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

const std::string group = "sip:operations@mcx.test", alice = "sip:alice@mcx.test", carol = "sip:carol@mcx.test",
                  client = "urn:uuid:00000000-0000-0000-0000-00000000000c";

//------------------------------------------------------------------------------
// Helper: the trigger as the requesting client sends it (TS 24.379 clause 18.1.1.1 2) d)): the group (or none, a
// private call), <req-type>, its own client ID.
McpttInfo trigger(const std::string &request_uri) {
  McpttInfo info;
  info.request_uri = request_uri;
  info.client_id = client;
  info.service["req-type"] = std::string(remote_floor_trigger_type);
  return info;
}
} // namespace

int main() {
  // TS 24.379 clause 18.1.1.1 2) d) ii) A): recognised by its <req-type>, and only by that value.
  check(is_remote_floor_trigger(trigger(group)), "trigger not recognised");
  auto other = trigger(group);
  other.service["req-type"] = "ad-hoc-emergency-alert-participant-criteria-modification";
  check(!is_remote_floor_trigger(other), "another <req-type> taken for the trigger");
  check(!is_remote_floor_trigger(McpttInfo{}), "an emergency alert MESSAGE (no <req-type>) taken for the trigger");

  // TS 24.379 clause 18.1.2.2 steps 5 to 7, in that order.
  const auto code = [](std::optional<Warning> warning) { return warning ? warning_entry(mcptt_service, *warning).code : 0; };
  check(code(remote_floor_refusal(true, false, true)) == 197, "group trigger without emergency group call not 197");
  check(code(remote_floor_refusal(true, false, false)) == 197, "step 5 not checked before step 7");
  check(code(remote_floor_refusal(false, false, true)) == 198, "private trigger without emergency private call not 198");
  check(code(remote_floor_refusal(true, true, false)) == 199, "target not in the emergency state not 199");
  check(code(remote_floor_refusal(false, true, false)) == 199, "private: target not in the emergency state not 199");
  check(!remote_floor_refusal(true, true, true) && !remote_floor_refusal(false, true, true),
        "an acceptable trigger refused");

  // TS 24.379 clauses 18.1.2.1 step 10 and 18.1.3 step 6) a), b): the MCPTT information to the target.
  const auto out = remote_floor_trigger_out(trigger(group), carol, alice);
  check(out.calling_group == group, "<mcptt-calling-group-id> not the triggered group (18.1.3 6) a))");
  check(out.request_uri == alice, "<mcptt-request-uri> not the targeted user (18.1.3 6) b))");
  check(out.calling_user == carol, "<mcptt-calling-user-id> not the requester (18.1.2.1 10))");
  check(out.client_id.empty(), "the requester's <mcptt-client-id> passed on");
  check(is_remote_floor_trigger(out), "<req-type> not copied (18.1.2.1 8), 18.1.3 6), 18.1.2.2 11))");
  // A private call trigger (no group): no <mcptt-calling-group-id>, so the client takes it for a private call
  // (TS 24.379 clause 18.1.1.2 step 1).
  const auto private_out = remote_floor_trigger_out(trigger(""), carol, alice);
  check(private_out.calling_group.empty() && private_out.request_uri == alice, "private trigger passed on wrongly");
  // The serialised body is valid MCPTT information (annex F.1) with <req-type> in <anyExt>.
  const auto xml = service_info_xml(out, mcptt_service);
  check(xml.find("emergency-remote-floor-request-trigger") != std::string::npos &&
            xml.find("<anyExt>") != std::string::npos,
        "<req-type> not written");
  const auto back = parse_service_info(xml, mcptt_service);
  check(back.calling_group == group && back.request_uri == alice && back.calling_user == carol &&
            is_remote_floor_trigger(back),
        "MCPTT information to the target does not round trip");

  // The target client's final response back to the requester.
  SipResponse ok;
  ok.status_code = 202;
  ok.headers = {{"Warning", "399 x \"ignored\""}};
  const auto ok_reply = remote_floor_reply(ok);
  check(ok_reply.status_code == 200 && ok_reply.headers.empty(), "a 2xx not returned as 200 (OK)");
  SipResponse refused;
  refused.status_code = 403;
  refused.reason = "Forbidden";
  refused.headers = {{"Warning", "399 client-a \"199 remote user is not in emergency state\""},
                     {"Contact", "<sip:alice@client-a>"},
                     {"retry-after", "5"}};
  const auto refused_reply = remote_floor_reply(refused);
  check(refused_reply.status_code == 403 && refused_reply.reason == "Forbidden", "a 4xx not returned with its status");
  check(refused_reply.headers.size() == 2 && refused_reply.headers[0].name == "Warning" &&
            refused_reply.headers[1].name == "retry-after",
        "the client's Warning (or Retry-After) not returned, or other header fields copied");
  SipResponse timeout;
  timeout.status_code = 408;
  check(remote_floor_reply(timeout).status_code == 408, "a timeout not returned");

  if (failures) {
    std::fprintf(stderr, "%d check(s) failed\n", failures);
    return 1;
  }
  std::printf("remote floor request trigger tests passed\n");
  return 0;
}
