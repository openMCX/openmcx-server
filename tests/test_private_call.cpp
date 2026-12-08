//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// Private call: the resource-lists body naming the called user and the authorisation checks of the participating
// MCPTT function for private, first-to-answer and emergency private calls and alerts; the SIP INFO request releasing
// an ambient listening call over a pre-established session (TS 24.379 clause 11.1.6.3.2.3).
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19).

#include "mcx/private_call.hpp"
#include "mcx/protocol.hpp"

#include <functional>
#include <iostream>
#include <stdexcept>

using namespace mcx;

//------------------------------------------------------------------------------
// Throws the message when the condition does not hold.
static void check(bool condition, const char *message) {
  if (!condition) throw std::runtime_error(message);
}

//------------------------------------------------------------------------------
// Checks that the action throws (malformed input refused).
static void rejects(const std::function<void()> &fn) {
  bool failed = false;
  try {
    fn();
  } catch (const std::exception &) {
    failed = true;
  }
  check(failed, "malformed input was accepted");
}

//------------------------------------------------------------------------------
// TS 24.379 clause 4.4.2 (table 4.4.2-2): the three-digit warning code of a refusal's Warning header field text.
static std::string warning_code(const PrivateCallDecision &decision) { return decision.warning.substr(0, 3); }

//------------------------------------------------------------------------------
// TS 24.379 clause 11.1.1.3.1.1 steps 8 to 12 and 18 (originating private and first-to-answer call), clause
// 11.1.1.3.2 steps 8 and 9 (terminating private call), clause 6.3.3.1.13.1 and clause 6.3.3.1.13.2 (emergency alert
// and emergency private call authorisation), with the user profile defaults of TS 24.484 clause 8.3.2.7.
int main() {
  const std::string alice = "sip:alice@mcx.test", bob = "sip:bob@mcx.test", carol = "sip:carol@mcx.test";

  // Resource list round trip carries exactly one called MCPTT ID.
  const auto list = private_call_resource_list(bob);
  check(parse_private_call_target(list) == bob, "called party lost");
  check(list.find("urn:ietf:params:xml:ns:resource-lists") != std::string::npos, "resource-lists namespace missing");
  rejects([&] { (void)private_call_resource_list(""); });
  rejects([&] { (void)private_call_resource_list("tel:+123"); });
  rejects([&] { (void)private_call_resource_list("sip:a\"b@mcx.test"); });
  auto two = list;
  two.insert(two.find("</list>"), "<entry uri=\"" + carol + "\"/>");
  rejects([&] { (void)parse_private_call_target(two); }); // TS 24.379 clause 11.1.1.3.1.1 step 9: more than one entry
  auto two_lists = list;
  two_lists.insert(two_lists.find("</resource-lists>"), "<list><entry uri=\"" + carol + "\"/></list>");
  rejects([&] { (void)parse_private_call_target(two_lists); });
  auto empty = list;
  empty.replace(empty.find("<entry"), empty.find("/>") + 2 - empty.find("<entry"), "");
  rejects([&] { (void)parse_private_call_target(empty); });
  auto wrong_ns = list;
  wrong_ns.replace(wrong_ns.find("resource-lists\""), 15, "resource-list\"");
  rejects([&] { (void)parse_private_call_target(wrong_ns); });
  auto foreign = list;
  foreign.insert(foreign.find("</list>"), "<external anchor=\"x\"/>");
  rejects([&] { (void)parse_private_call_target(foreign); });

  const nlohmann::json full = {
      {"allow", true}, {"automatic_commencement", true}, {"manual_commencement", true}, {"force_auto_answer", true}};
  check(bool(authorize_private_call(full, {alice, bob, "Auto", ""})), "authorised automatic call rejected");
  check(bool(authorize_private_call(full, {alice, bob, "Manual", ""})), "authorised manual call rejected");
  check(bool(authorize_private_call(full, {alice, bob, "", "Auto"})), "authorised forced call rejected");
  check(bool(authorize_private_call(full, {alice, bob, "", ""})), "callee-selected mode rejected");

  // Absent elements deny (TS 24.484 clause 8.3.2.7, table 8.3.2.7-7: ruleset defaults).
  check(warning_code(authorize_private_call(nlohmann::json::object(), {alice, bob, "Auto", ""})) == "107",
        "missing allow-private-call");
  check(warning_code(authorize_private_call({{"allow", false}}, {alice, bob, "Auto", ""})) == "107",
        "allow=false accepted");
  check(warning_code(authorize_private_call({{"allow", "true"}}, {alice, bob, "Auto", ""})) == "107",
        "non-boolean flag accepted");
  check(warning_code(authorize_private_call({{"allow", true}}, {alice, bob, "Auto", ""})) == "125",
        "automatic commencement not checked");
  check(warning_code(authorize_private_call({{"allow", true}}, {alice, bob, "Manual", ""})) == "126",
        "manual commencement not checked");
  check(warning_code(authorize_private_call({{"allow", true}, {"automatic_commencement", true}},
                                            {alice, bob, "Auto", "Auto"})) == "143",
        "force auto answer not checked");
  // RFC 5373 section 2: unknown values are ignored; TS 24.379 clause 11.1.1.3.1.1 step 18 a: Priv-Answer-Mode
  // "Manual" needs no authorisation; the header field parameters are not part of the value.
  check(authorize_private_call({{"allow", true}}, {alice, bob, "Sometimes", ""}).status == 0,
        "unknown Answer-Mode refused");
  check(authorize_private_call({{"allow", true}}, {alice, bob, "", "Manual"}).status == 0,
        "Priv-Answer-Mode Manual refused");
  check(authorize_private_call({{"allow", true}}, {alice, bob, "", "Sometimes"}).status == 0,
        "unknown Priv-Answer-Mode refused");
  check(warning_code(authorize_private_call({{"allow", true}}, {alice, bob, "Auto;require", ""})) == "125",
        "Answer-Mode with a parameter not checked");
  check(warning_code(authorize_private_call({{"allow", true}, {"manual_commencement", true}},
                                            {alice, bob, "Manual", "Auto"})) == "143",
        "Answer-Mode Manual skipped the force auto answer check");
  check(answer_mode_value(" Auto ;require") == "Auto" && answer_mode_value("").empty(), "answer-mode value");

  // Called party determination.
  check(warning_code(authorize_private_call(full, {alice, alice, "Auto", ""})) == "145", "self call accepted");
  check(warning_code(authorize_private_call(full, {alice, "", "Auto", ""})) == "145", "empty target accepted");

  // <PrivateCall> list restricts targets unless calls outside it are allowed.
  auto listed = full;
  listed["targets"] = {bob};
  check(bool(authorize_private_call(listed, {alice, bob, "Auto", ""})), "listed target rejected");
  const auto unlisted = authorize_private_call(listed, {alice, carol, "Auto", ""});
  check(unlisted.status == 403 && warning_code(unlisted) == "144", "unlisted target accepted");
  listed["any_target"] = true;
  check(bool(authorize_private_call(listed, {alice, carol, "Auto", ""})), "any_target ignored");

  // First-to-answer originating checks (TS 24.379 clause 11.1.1.3.1.1 steps 8 to 12 and step 15a).
  const std::string dave = "sip:dave@mcx.test";
  auto fta = full;
  fta["first_to_answer"] = true;
  const auto both = authorize_first_to_answer(fta, alice, {bob, carol});
  check(bool(both) && both.targets == std::vector<std::string>({bob, carol}),
        "authorised first-to-answer call rejected");
  check(bool(authorize_first_to_answer(fta, alice, {bob})), "single invitee refused");
  const auto self = authorize_first_to_answer(fta, alice, {bob, alice, "", bob, carol});
  check(bool(self) && self.targets == std::vector<std::string>({bob, carol}),
        "caller, empty or repeated invitee not dropped");
  check(warning_code(authorize_first_to_answer(fta, alice, {alice, ""})) == "145", "list without invitee accepted");
  check(warning_code(authorize_first_to_answer(full, alice, {bob, carol})) == "156",
        "first-to-answer without permission");
  check(warning_code(authorize_first_to_answer({{"first_to_answer", true}}, alice, {bob, carol})) == "107",
        "first-to-answer without private call permission");
  fta["targets"] = {bob, carol};
  const auto filtered = authorize_first_to_answer(fta, alice, {bob, dave});
  check(bool(filtered) && filtered.targets == std::vector<std::string>({bob}), "unlisted invitee not filtered out");
  const auto none = authorize_first_to_answer(fta, alice, {dave, "sip:erin@mcx.test"});
  check(none.status == 403 && warning_code(none) == "153", "all-unlisted first-to-answer call accepted");
  fta["any_target"] = true;
  check(authorize_first_to_answer(fta, alice, {bob, dave}).targets.size() == 2,
        "any_target ignored for first-to-answer");

  // Terminating checks on the called user's ruleset (TS 24.379 clause 11.1.1.3.2 steps 8 and 9).
  check(bool(authorize_private_callee(nlohmann::json::object(), alice)), "absent callee policy rejected");
  check(bool(authorize_private_callee(nlohmann::json(), alice)), "missing callee profile ruleset rejected");
  check(bool(authorize_private_callee({{"callable", true}}, alice)), "callable user rejected");
  const auto uncallable = authorize_private_callee({{"callable", false}, {"incoming_from", {alice}}}, alice);
  check(uncallable.status == 403 && warning_code(uncallable) == "127", "uncallable user accepted");
  check(bool(authorize_private_callee({{"callable", "false"}}, alice)), "non-boolean callable treated as false");
  const nlohmann::json incoming = {{"incoming_from", {alice}}};
  check(bool(authorize_private_callee(incoming, alice)), "listed caller rejected");
  const auto unlisted_caller = authorize_private_callee(incoming, carol);
  check(unlisted_caller.status == 403 && warning_code(unlisted_caller) == "159", "unlisted caller accepted");
  check(bool(authorize_private_callee({{"incoming_from", {alice}}, {"incoming_any", true}}, carol)),
        "incoming_any ignored");
  check(bool(authorize_private_callee({{"incoming_from", nlohmann::json::array()}}, carol)),
        "empty incoming list restricted callers");

  // TS 24.379 clauses 11.1.1.3.2 steps 4 and 6 and 6.3.2.5 with TS 24.484 clause 8.3.2.7: the called user's call
  // forwarding needs <allow-call-forwarding>, <call-forwarding-on>, a defined <call-forwarding-condition> and a target.
  {
    nlohmann::json forwarding = {{"allow_forwarding", true},
                                 {"forwarding_on", true},
                                 {"forwarding_condition", "immediate"},
                                 {"forwarding_target", carol}};
    const auto immediate = call_forwarding_of(forwarding);
    check(immediate && immediate->condition == "immediate" && immediate->target == carol &&
              !immediate->to_functional_alias && immediate->no_answer_timeout_ms == 20000,
          "immediate forwarding not read (TNP1 20 s by default, clause B.2.2)");
    for (const auto *key : {"allow_forwarding", "forwarding_on"}) {
      auto off = forwarding;
      off[key] = false;
      check(!call_forwarding_of(off), "forwarding without <allow-call-forwarding> or <call-forwarding-on>");
      off.erase(key);
      check(!call_forwarding_of(off), "absent <allow-call-forwarding> or <call-forwarding-on> taken as true");
    }
    auto other = forwarding;
    other["forwarding_condition"] = "busy";
    check(!call_forwarding_of(other), "a condition TS 24.484 does not define forwards");
    other = forwarding;
    other.erase("forwarding_target");
    check(!call_forwarding_of(other), "forwarding without a target");
    other = forwarding;
    other["forwarding_condition"] = "no-answer";
    other["forward_to_functional_alias"] = true;
    other["forward_no_answer_timeout_ms"] = 3000;
    const auto no_answer = call_forwarding_of(other);
    check(no_answer && no_answer->condition == "no-answer" && no_answer->to_functional_alias &&
              no_answer->no_answer_timeout_ms == 3000,
          "no-answer forwarding to a functional alias not read");
    check(!call_forwarding_of(nlohmann::json()), "forwarding without a policy");

    // Steps 4 a) and 6 a), clause 6.3.2.5 1): warning 174 from the forwarding lists of the request.
    McpttInfo first;
    check(!forwardings_exceeded("immediate", first, 1) && !forwardings_exceeded("no-answer", first, 1),
          "a call without forwarding lists refused");
    McpttInfo forwarded;
    forwarded.forwarding_immediate_list = std::vector<ForwardingEntry>{};
    forwarded.forwarding_other_list = std::vector<ForwardingEntry>{};
    check(!forwardings_exceeded("immediate", forwarded, 1) && !forwardings_exceeded("no-answer", forwarded, 1),
          "empty forwarding lists refused");
    forwarded.forwarding_immediate_list->push_back({bob, "", {{"forwarding-sequence-number", "1"}}});
    check(forwardings_exceeded("immediate", forwarded, 1), "<max-immediate-forwardings> 1 reached but forwarded");
    check(!forwardings_exceeded("immediate", forwarded, 2), "<max-immediate-forwardings> 2 not reached but refused");
    check(!forwardings_exceeded("no-answer", forwarded, 1), "an immediate forwarding stops a no-answer forwarding");
    forwarded.forwarding_other_list->push_back({dave, "", {{"forwarding-reason", "manual-input"}}});
    check(forwardings_exceeded("no-answer", forwarded, 5), "a second no-answer forwarding allowed");
    check(!forwardings_exceeded("immediate", forwarded, 5), "the other list limits immediate forwarding");
  }
  // Emergency private call and alert authorisation (TS 24.379 clause 6.3.3.1.13.1 and clause 6.3.3.1.13.2).
  check(!authorize_emergency_private(nlohmann::json::object(), bob), "absent emergency permission accepted");
  check(!authorize_emergency_private({{"emergency_any", true}}, bob), "recipient scope without permission accepted");
  check(authorize_emergency_private({{"emergency", true}, {"emergency_any", true}}, bob), "LocallyDetermined rejected");
  const nlohmann::json preconfigured = {{"emergency", true}, {"emergency_recipients", {bob}}};
  check(authorize_emergency_private(preconfigured, bob), "UsePreConfigured recipient rejected");
  check(!authorize_emergency_private(preconfigured, carol), "unlisted emergency recipient accepted");
  check(!authorize_emergency_private({{"emergency", true}}, bob), "emergency without recipient scope accepted");
  // MCData emergency one-to-one communication (TS 24.282 clause 6.3.7.2.6): <allow-emergency-private-call> and the
  // target among the <MCDataPrivateRecipient> entries, or any target ("LocallyDetermined").
  check(!authorize_mcdata_emergency_private(nlohmann::json::object(), bob),
        "MCData: absent emergency permission accepted");
  check(!authorize_mcdata_emergency_private({{"emergency_private", true}}, bob),
        "MCData: emergency one-to-one without recipient scope accepted");
  check(!authorize_mcdata_emergency_private({{"emergency_private_any", true}}, bob),
        "MCData: recipient scope without permission accepted");
  check(authorize_mcdata_emergency_private({{"emergency_private", true}, {"emergency_private_any", true}}, bob),
        "MCData: LocallyDetermined rejected");
  const nlohmann::json data_preconfigured = {{"emergency_private", true}, {"emergency_private_recipients", {bob}}};
  check(authorize_mcdata_emergency_private(data_preconfigured, bob), "MCData: UsePreConfigured recipient rejected");
  check(!authorize_mcdata_emergency_private(data_preconfigured, carol), "MCData: unlisted recipient accepted");
  check(!authorize_mcdata_emergency_private({{"emergency", true}, {"emergency_any", true}}, bob),
        "MCData: the MCPTT emergency private call rights accepted");
  // TS 24.379 clauses 11.1.1.3.1.1 step 13 and 11.1.1.3.2 step 10: the functional alias call policy.
  {
    const std::string dispatcher = "sip:dispatcher@example.com", medic = "sip:medic@example.com",
                      chief = "sip:chief@example.com";
    const nlohmann::json unrestricted = {{"id", medic}};
    const nlohmann::json calls_medic = {{"id", dispatcher}, {"allowed_to_call", {medic}}};
    const nlohmann::json from_chief = {{"id", medic}, {"allowed_called_from", {chief}}};
    check(!functional_alias_call_refusal(unrestricted, dispatcher, unrestricted, medic),
          "an alias without a policy refused");
    check(!functional_alias_call_refusal(calls_medic, dispatcher, unrestricted, medic),
          "an allowed called alias refused");
    check(functional_alias_call_refusal(calls_medic, dispatcher, unrestricted, chief) ==
              Warning::alias_call_not_allowed,
          "a call to an alias outside <ListOfAllowedFAsToCall> not refused with 171");
    check(functional_alias_call_refusal(unrestricted, dispatcher, from_chief, medic) ==
              Warning::alias_caller_not_allowed,
          "a call from an alias outside <ListOfAllowedFAsToBeCalledFrom> not refused with 172");
    check(!functional_alias_call_refusal(unrestricted, chief, from_chief, medic), "an allowed calling alias refused");
    // 171 is checked first (originating step 13 before terminating step 10).
    check(functional_alias_call_refusal(calls_medic, dispatcher, from_chief, chief) == Warning::alias_call_not_allowed,
          "171 not checked before 172");
    // Empty lists and calls without a calling alias restrict nothing.
    check(
        !functional_alias_call_refusal({{"allowed_to_call", nlohmann::json::array()}}, dispatcher, unrestricted, chief),
        "an empty <ListOfAllowedFAsToCall> restricted the call");
    check(!functional_alias_call_refusal(calls_medic, "", from_chief, chief), "a call without a calling alias refused");
    check(warning_text(mcptt_service, Warning::alias_call_not_allowed) ==
                  "171 functional alias not allowed to call this particular functional alias" &&
              warning_text(mcptt_service, Warning::alias_caller_not_allowed) ==
                  "172 functional alias not allowed to be called from this functional alias",
          "warning 171 or 172 text wrong");
    // TS 24.281 table 4.4.2-2 (clauses 10.2.2.3.1.1 step 11A and 10.2.2.3.2 step 6B): the same codes and texts.
    check(warning_text(mcvideo_service, Warning::alias_call_not_allowed) ==
                  "171 functional alias not allowed to call this particular functional alias" &&
              warning_text(mcvideo_service, Warning::alias_caller_not_allowed) ==
                  "172 functional alias not allowed to be called from this functional alias",
          "MCVideo warning 171 or 172 text wrong");
  }
  check(authorize_private_alert({{"alert", true}, {"alert_recipients", {carol}}}, carol),
        "listed alert recipient rejected");
  check(!authorize_private_alert({{"alert", true}, {"alert_recipients", {carol}}}, bob),
        "unlisted alert recipient accepted");
  check(!authorize_private_alert({{"emergency", true}, {"emergency_any", true}}, bob),
        "emergency permission granted alert");
  check(private_policy_flag({{"emergency_cancel", true}}, "emergency_cancel") &&
            !private_policy_flag({{"emergency_cancel", "true"}}, "emergency_cancel"),
        "cancel flag parsing");

  // TS 24.380 clauses 14.2.7 and 14.3.8 (TS 24.379 clause 11.1.1.4.2.2 / 11.1.1.3.2): the answer of the controlling
  // function to a private call offer without "mc_floor_ssrc" (no multiplexing) has none; one with it gets the
  // function's own; TS 24.380 clause 14.4: an "mc_floor_ssrc" in the answer to an offer without one is discarded.
  {
    MediaDescription client;
    client.address = client.floor_address = "192.0.2.10";
    client.audio_port = 40000;
    client.rtcp_port = 40001;
    client.floor_port = 40002;
    client.floor_ssrc = 0;
    MediaDescription server = client;
    server.address = server.floor_address = "192.0.2.1";
    server.floor_ssrc = 0x1234;
    const auto offer = parse_sdp(make_sdp(client, 1));
    check(offer.control == MediaControl::floor && offer.floor_ssrc == 0, "offer without mc_floor_ssrc refused");
    const auto answer = make_sdp(floor_answer_media(server, offer), 2);
    check(answer.find("mc_floor_ssrc") == std::string::npos, "answer to a non-multiplexed offer has mc_floor_ssrc");
    check(parse_sdp(answer).floor_ssrc == 0, "answer without mc_floor_ssrc read back");
    client.floor_ssrc = 0x5678;
    const auto multiplexed = make_sdp(floor_answer_media(server, parse_sdp(make_sdp(client, 3))), 4);
    check(multiplexed.find("mc_floor_ssrc=4660") != std::string::npos, "answer to a multiplexed offer lacks it");
    // The terminating side: this server's offer with and without multiplexing (mcptt.offer_floor_ssrc).
    check(floor_offer_media(server, true).floor_ssrc == 0x1234, "offer with multiplexing lacks mc_floor_ssrc");
    check(make_sdp(floor_offer_media(server, false), 5).find("mc_floor_ssrc") == std::string::npos,
          "offer without multiplexing has mc_floor_ssrc");
    check(floor_answer_received(client, floor_offer_media(server, false)).floor_ssrc == 0,
          "unoffered mc_floor_ssrc of an answer kept");
    check(floor_answer_received(client, server).floor_ssrc == 0x5678, "offered mc_floor_ssrc of an answer lost");
    // A call without floor control keeps its media as they are.
    auto uncontrolled = server;
    uncontrolled.control = MediaControl::none;
    check(floor_answer_media(uncontrolled, offer).floor_ssrc == 0x1234, "no control channel changed");
  }
  {
    // TS 24.379 clause 11.1.1.3.1.1 step 18, clause 11.1.1.4.1 step 3: the commencement mode towards the called user.
    const auto one = [](const std::vector<SipHeader> &headers, const std::string &name, const std::string &value) {
      return headers.size() == 1 && headers[0].name == name && headers[0].value == value;
    };
    check(one(private_call_commencement_headers({alice, bob, "", ""}, true), "Priv-Answer-Mode", "Manual"),
          "first-to-answer call does not ring");
    check(one(private_call_commencement_headers({alice, bob, "Auto", "Auto"}, false), "Priv-Answer-Mode", "Auto"),
          "forced automatic commencement lost");
    check(one(private_call_commencement_headers({alice, bob, "Manual", ""}, false), "Answer-Mode", "Manual"),
          "Answer-Mode not passed on");
    check(one(private_call_commencement_headers({alice, bob, "Auto", "Manual"}, false), "Answer-Mode", "Auto"),
          "Answer-Mode not preferred to a Priv-Answer-Mode Manual");
    // Steps 14A a) and 14C a): a forwarded call's Priv-Answer-Mode "Manual" stays a manual commencement (it was
    // dropped, and the called user's own automatic Answer-Mode Indication answered the call).
    check(one(private_call_commencement_headers({alice, bob, "", "Manual"}, false), "Answer-Mode", "Manual"),
          "forwarded manual call not kept manual");
    check(one(private_call_commencement_headers({alice, bob, "", "Manual;require"}, false), "Answer-Mode", "Manual"),
          "Priv-Answer-Mode parameters not ignored");
    check(private_call_commencement_headers({alice, bob, "", ""}, false).empty(), "commencement mode invented");

    // TS 24.379 clause 6.3.3.1.2 step 11: the transfer and forwarding indications go on to the called user; the
    // private call service requests do not.
    const std::map<std::string, std::string> forwarded{{"call-forwarding-ind", "true"},
                                                       {"forwarding-sequence-number", "1"},
                                                       {"request-type", "forward-private-call-request"}};
    check(private_call_passed_service(forwarded) ==
              std::map<std::string, std::string>{{"call-forwarding-ind", "true"}, {"forwarding-sequence-number", "1"}},
          "forwarding indication not passed on");
    check(private_call_passed_service({{"call-transfer-ind", "true"}}) ==
              std::map<std::string, std::string>{{"call-transfer-ind", "true"}},
          "transfer indication not passed on");
    check(private_call_passed_service({{"response-type", "transfer-private-call-response"}}).empty(),
          "a service response passed on");

    // TS 24.379 clause 6.3.3.1.2 step 11 with clause 11.1.1.2.1.1 14C) e) ii) C), D) and annex F.1.3 w): the INVITE
    // of a call forwarded on no answer reaches the forwarding target with the <forwarding-other-list> (and
    // <forwarding-immediate-list>) its caller's client filled; the server dropped them (P.4.11 step 11), so the target
    // client could not apply clauses 11.1.9.2.1 1A) and 11.1.1.3.2 6) a).
    const std::string caller_info =
        "<?xml version=\"1.0\"?><mcpttinfo xmlns=\"urn:3gpp:ns:mcpttInfo:1.0\"><mcptt-Params>"
        "<session-type>private</session-type><anyExt><call-forwarding-ind>true</call-forwarding-ind>"
        "<forwarding-sequence-number>1</forwarding-sequence-number><forwarding-immediate-list/>"
        "<forwarding-other-list><entry><uri-entry>sip:d@example.com</uri-entry><anyExt>"
        "<forwarding-sequence-number>1</forwarding-sequence-number>"
        "<forwarded-by-mcptt-id>sip:d@example.com</forwarded-by-mcptt-id>"
        "<forwarding-target-id>sip:alice@example.com</forwarding-target-id>"
        "<forwarding-reason>no-answer</forwarding-reason></anyExt></entry></forwarding-other-list>"
        "</anyExt></mcptt-Params></mcpttinfo>";
    const auto caller = parse_mcptt_info(caller_info);
    McpttInfo invite;
    invite.session_type = "private";
    invite.request_uri = "sip:alice@example.com";
    invite.calling_user = "sip:b@example.com";
    add_private_call_passed_info(invite, private_call_passed_info(caller));
    const auto received = parse_mcptt_info(mcptt_info_xml(invite));
    const std::vector<ForwardingEntry> other{{"sip:d@example.com",
                                              "",
                                              {{"forwarding-sequence-number", "1"},
                                               {"forwarded-by-mcptt-id", "sip:d@example.com"},
                                               {"forwarding-target-id", "sip:alice@example.com"},
                                               {"forwarding-reason", "no-answer"}}}};
    check(received.forwarding_other_list == other, "forwarding-other-list not passed on to the called user");
    check(received.forwarding_immediate_list && received.forwarding_immediate_list->empty(),
          "forwarding-immediate-list not passed on to the called user");
    check(received.service.at("call-forwarding-ind") == "true" &&
              received.service.at("forwarding-sequence-number") == "1",
          "forwarding indication lost with the lists");
    McpttInfo plain_invite;
    add_private_call_passed_info(plain_invite, private_call_passed_info(McpttInfo{}));
    check(!plain_invite.forwarding_other_list && !plain_invite.forwarding_immediate_list,
          "forwarding lists invented for a call not forwarded");
  }
  {
    // TS 24.379 clause 11.1.6.3.2.3 step 1): only a BYE with an application/vnd.3gpp.mcptt-info+xml body gives a SIP
    // INFO request.
    check(!ambient_release_info({}), "an INFO for a BYE without body");
    check(!ambient_release_info({{"application/sdp", "v=0"}}), "an INFO for a BYE without MCPTT-Info");
    McpttInfo release;
    release.release_reason = "call-request-for-listened-to-client";
    const std::vector<BodyPart> bye{{mcptt_service.info_mime, service_info_xml(release, mcptt_service)},
                                    {"application/vnd.3gpp.mcptt-signed+xml", "<signature/>", "sig"}};
    const auto info = ambient_release_info(bye);
    check(info.has_value(), "no INFO for a BYE with MCPTT-Info");
    // Step 1) b) with annex J.2.2.4 and J.2.2.7: the g.3gpp.mcptt-info package, Content-Disposition "Info-Package".
    const auto header = [&](const char *name) {
      for (const auto &field : info->headers)
        if (field.name == name) return field.value;
      return std::string();
    };
    check(header("Info-Package") == "g.3gpp.mcptt-info",
          "Info-Package not g.3gpp.mcptt-info (clause 11.1.6.3.2.3 1) b))");
    check(header("Content-Disposition") == "Info-Package", "Content-Disposition not Info-Package (annex J.2.2.7)");
    // Step 1) c): the BYE's MCPTT-Info copied, its <release-reason> unchanged, the signature part with it.
    check(info->parts.size() == 2 && info->parts[0].body == bye[0].body && info->parts[1].content_id == "sig",
          "the BYE's MIME body not copied (clause 11.1.6.3.2.3 1) c))");
    check(parse_service_info(info->parts[0].body, mcptt_service).release_reason ==
              "call-request-for-listened-to-client",
          "the <release-reason> lost");
  }
  // The callee's failure response relayed to the caller (relay_callee_failure).
  {
    // TS 24.379 clause 11.1.6.2.1.2 2) a) i) with clause 11.1.6.4.2: an occupied listened-to (or listening) client's
    // rejection, whatever its code, reaches the caller of an ambient listening call.
    for (const int status : {403, 480, 486, 488, 500, 603})
      check(relay_callee_failure(true, status), "an ambient listening callee's failure not relayed");
    check(!relay_callee_failure(true, 0), "an ambient listening call without callee failure relayed one");
    // A private call keeps relaying only the decline and busy outcomes.
    for (const int status : {480, 486, 488, 603})
      check(relay_callee_failure(false, status), "a private callee's decline or busy outcome not relayed");
    check(!relay_callee_failure(false, 403) && !relay_callee_failure(false, 500),
          "a private callee's other failure not mapped to 480");
  }
  // The callee's failure response MIME bodies relayed to the caller (relayed_failure_parts).
  {
    const std::vector<BodyPart> parts{{"application/vnd.3gpp.mcptt-info+xml", "<mcpttinfo/>"},
                                      {"application/sdp", "v=0"},
                                      {"application/vnd.3gpp.mcptt-signed+xml", "<signature/>"},
                                      {"application/vnd.3gpp.mcptt-location-info+xml", "<location-info/>"}};
    // TS 24.379 clause 11.1.6.4.2: "including any MIME bodies contained therein", the response "that does not contain
    // SDP"; the callee's signature is not carried over (signed again for the caller).
    const auto relayed = relayed_failure_parts(true, parts);
    check(relayed.size() == 2 && relayed[0].content_type == "application/vnd.3gpp.mcptt-info+xml" &&
              relayed[1].content_type == "application/vnd.3gpp.mcptt-location-info+xml",
          "an ambient listening callee's failure response bodies not relayed");
    check(relayed_failure_parts(false, parts).empty(), "a private callee's failure response bodies relayed");
    check(relayed_failure_parts(true, {}).empty(), "bodies invented for a failure response without any");
  }
  // The <release-reason> on the listened-to user's BYE (ambient_listened_to_release): TS 24.379 annex F.1.3 19) b) ii)
  // and TS 37.579-2 table 6.2.16.3.3-8 for the administrator's release; clause 11.1.6.4.3 3) b) to d) reasons stay on
  // the listening user's BYE.
  check(ambient_listened_to_release("administrator-action"), "administrator release without reason to listened-to");
  for (const auto *reason : {"private-call-expiry", "call-request-for-listened-to-client",
                             "call-request-initiated-by-listened-to-client"})
    check(!ambient_listened_to_release(reason), (std::string("listened-to BYE given ") + reason).c_str());
  // TS 24.581 clause 13.3.2 2. and TS 33.180 clause 9.4: the transmission control of a one-to-server video push or
  // one-from-server video pull call (server_video_floor_protection) is SRTCP under the user's CSK as the server's
  // keying configuration says, though the call's media is not protected; the call is refused without the CSK.
  {
    const nlohmann::json on{{"protect_floor", true}, {"protect_media", true}}, off{{"protect_floor", false}};
    check(server_video_floor_protection(on, true, true) == std::optional<bool>(true),
          "server video transmission control left clear though configured protected");
    check(!server_video_floor_protection(on, true, false).has_value(),
          "server video call admitted with protected transmission control but no CSK");
    check(server_video_floor_protection(off, true, true) == std::optional<bool>(false),
          "server video transmission control protected though configured off");
    check(server_video_floor_protection(off, true, false) == std::optional<bool>(false),
          "clear server video call refused for a missing CSK");
    check(server_video_floor_protection(on, false, true) == std::optional<bool>(false),
          "server video transmission control protected without the key management client");
    check(server_video_floor_protection(nlohmann::json(), true, true) == std::optional<bool>(false),
          "server video transmission control protected without a security block");
  }
  std::cout << "private call authorization and resource-list tests passed\n";
}
