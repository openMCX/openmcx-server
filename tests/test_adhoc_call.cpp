//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Ad hoc group call: the resource list of invited users, the controlling function's admission checks with their
// warnings, participant criteria and participant list modification entries.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19).
#include "mcx/adhoc_call.hpp"
#include "mcx/protocol.hpp"
#include "mcx/service.hpp"

#include <algorithm>
#include <functional>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>

using namespace mcx;

//------------------------------------------------------------------------------
// Test helper: fail the test with the message when the condition is false.
static void check(bool condition, const char *message) {
  if (!condition) throw std::runtime_error(message);
}

//------------------------------------------------------------------------------
// Test helper: the function must throw (malformed input refused).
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
// Test helper: the three-digit warning code of a refusal (TS 24.379 table 4.4.2-1).
static std::string code(const AdhocCallDecision &decision) { return decision.warning.substr(0, 3); }

//------------------------------------------------------------------------------
// TS 24.379 clause 17.3.2.2.1 and clause 17.3.4.2.1: the participating function and the REFER of an ad hoc group call
// over a pre-established session: its kind (conditions 1 a) and b), step 12 a), clause 17.3.4.2.1), its MCPTT-Info
// (condition 2), the checks of steps 4 to 9B with their warnings (184, 142, 185, 150), the INVITE's Request-URI, header
// fields, <mcptt-request-uri> and resource list (steps 12 to 14 with clause 6.3.2.1.4 steps 1 and 13), and the final
// response to the REFER (2xx step 2, 4xx step 1).
static void adhoc_refer_over_pre_established_session() {
  const std::string bob = "sip:b@mcx.test", carol = "sip:c@mcx.test", group = "sip:adhoc-1@mcx.test";
  const std::string info_xml = "<?xml version=\"1.0\"?><mcpttinfo xmlns=\"urn:3gpp:ns:mcpttInfo:1.0\"><mcptt-Params>"
                               "<session-type>adhoc</session-type></mcptt-Params></mcpttinfo>";
  // Condition 1 a) (client clause 17.2.2.2.1 step 7): a list, the MCPTT-Info a body of the REFER itself.
  const auto list_part = refer_resource_list_part(
      std::vector<ReferEntry>{{bob, refer_accept_contacts(), {}}, {carol, refer_accept_contacts(), {}}}, "l@ue", "b");
  const std::vector<BodyPart> list_parts{list_part, {mcptt_mime, info_xml}};
  const auto list_refer = parse_pre_established_refer({{"Refer-To", cid_refer_to("l@ue")}}, list_parts);
  const auto info = adhoc_refer_info(list_refer, list_parts, mcptt_mime);
  check(info && info->body == info_xml, "condition 2: the REFER's own MCPTT-Info not found");
  McpttInfo adhoc;
  adhoc.session_type = "adhoc";
  check(adhoc_refer_kind(list_refer, adhoc) == AdhocReferKind::list, "list REFER kind");
  auto invite = adhoc_refer_invite(list_refer, AdhocReferKind::list, "sip:mcptt@mcx.test");
  check(invite.request_uri == "sip:mcptt@mcx.test", "step 13: the controlling function's PSI");
  check(invite.list == std::vector<std::string>({bob, carol}),
        "clause 6.3.2.1.4 step 13 a): the list's entries without their headers portion");
  check(invite.headers.size() == 2 && invite.headers.front().name == "Accept-Contact",
        "clause 6.3.2.1.4 step 1: the entry's header fields");
  check(invite.request_group.empty(), "no <mcptt-request-uri> set for a list");
  // A REFER whose only MCPTT-Info is in the entry's hname "body" (a prearranged, chat or private call) is not read as
  // an ad hoc group call's.
  const auto chat_part = refer_resource_list_part(ReferEntry{bob, {}, {{mcptt_mime, info_xml}}}, "l@ue", "b");
  const auto chat = parse_pre_established_refer({{"Refer-To", cid_refer_to("l@ue")}}, {chat_part});
  check(!adhoc_refer_info(chat, {chat_part}, mcptt_mime), "the entry's MCPTT-Info read as the REFER's");

  // Step 12 a) (client clause 17.2.2.2.1 step 9): the ad hoc group of an emergency alert to <mcptt-request-uri>, no
  // resource list; step 14: no Answer-Mode or Priv-Answer-Mode.
  const auto alert_part = refer_resource_list_part(
      ReferEntry{
          group, {{"Accept-Contact", "*;+g.3gpp.mcptt"}, {"Answer-Mode", "Auto"}, {"Priv-Answer-Mode", "Auto"}}, {}},
      "g@ue", "b");
  const auto alert_refer = parse_pre_established_refer({{"Refer-To", cid_refer_to("g@ue")}}, {alert_part});
  McpttInfo alert = adhoc;
  alert.adhoc_emergency_alert_group = true;
  check(adhoc_refer_kind(alert_refer, alert) == AdhocReferKind::alert_group, "alert group REFER kind");
  invite = adhoc_refer_invite(alert_refer, AdhocReferKind::alert_group, "sip:mcptt@mcx.test");
  check(invite.request_group == group && invite.list.empty(), "step 12 a): the group copied, no resource list");
  check(invite.headers.size() == 1 && invite.headers.front().name == "Accept-Contact",
        "step 14: Answer-Mode and Priv-Answer-Mode not copied");

  // Condition 1 b) (client clause 17.2.2.2.1 step 8): the criteria; the cid names the MCPTT-Info.
  const std::vector<BodyPart> criteria_parts{{mcptt_mime, info_xml, "c@ue"}};
  const auto criteria = parse_pre_established_refer({{"Refer-To", cid_refer_to("c@ue")}}, criteria_parts);
  check(adhoc_refer_kind(criteria, adhoc) == AdhocReferKind::criteria, "criteria REFER kind");
  check(adhoc_refer_info(criteria, criteria_parts, mcptt_mime).has_value(), "the criteria's MCPTT-Info");
  invite = adhoc_refer_invite(criteria, AdhocReferKind::criteria, "sip:mcptt@mcx.test");
  check(invite.list.empty() && invite.request_group.empty(), "NOTE 11: no list with criteria");

  // Clause 17.3.4.2.1: the rejoin: the Request-URI is the session identity of the Refer-To, the MCPTT-Info that of its
  // hname "body" first.
  const std::string identity = "sip:mcptt@mcx.test;mcptt-session=s1";
  const auto rejoin_to =
      "<" + identity + "?Content-Type=" + escape_uri_header(mcptt_mime) + "&body=" + escape_uri_header(info_xml) + ">";
  const std::vector<BodyPart> rejoin_parts{{mcptt_mime, "<other/>"}};
  const auto rejoin = parse_pre_established_refer({{"Refer-To", rejoin_to}}, rejoin_parts);
  check(adhoc_refer_kind(rejoin, adhoc) == AdhocReferKind::rejoin, "rejoin REFER kind");
  check(adhoc_refer_info(rejoin, rejoin_parts, mcptt_mime)->body == info_xml, "the Refer-To's MCPTT-Info first");
  check(adhoc_refer_invite(rejoin, AdhocReferKind::rejoin, "sip:mcptt@mcx.test").request_uri == identity,
        "clause 17.3.4.2.1: the Request-URI is the session identity");

  // What each REFER asks for: client clause 10.1.1.2.4.2 1) and 2): the rejoin Refer-To with <session-type>
  // "prearranged" rejoins a prearranged group call; with "adhoc" it is clause 17.3.4.2.1's; any other session type in
  // a rejoin Refer-To, and the criteria form without "adhoc", are refused; a resource list entry is a call.
  check(pre_established_refer_use(rejoin, adhoc) == PreEstablishedReferUse::adhoc, "ad hoc rejoin use");
  McpttInfo prearranged;
  prearranged.session_type = "prearranged";
  check(pre_established_refer_use(rejoin, prearranged) == PreEstablishedReferUse::prearranged_rejoin,
        "10.1.1.2.4.2: prearranged rejoin");
  McpttInfo chat_info;
  chat_info.session_type = "chat";
  check(pre_established_refer_use(rejoin, chat_info) == PreEstablishedReferUse::refused,
        "chat rejoin Refer-To refused");
  check(pre_established_refer_use(rejoin, std::nullopt) == PreEstablishedReferUse::refused,
        "rejoin Refer-To without MCPTT-Info refused");
  check(pre_established_refer_use(criteria, prearranged) == PreEstablishedReferUse::refused,
        "17.3.2.2.1 1) b): criteria without adhoc refused");
  check(pre_established_refer_use(alert_refer, std::nullopt) == PreEstablishedReferUse::call,
        "10.1.1.3.1.2: a resource list entry is a call");

  // Steps 4 to 9B, in order.
  const nlohmann::json profile = {{"allow", true}, {"emergency", true}};
  check(bool(check_adhoc_refer(true, true, profile, adhoc)), "authorised REFER refused");
  auto decision = check_adhoc_refer(false, false, nlohmann::json::object(), adhoc);
  check(decision.status == 403 && code(decision) == "184", "step 4: local policy, 403 warning 184");
  decision = check_adhoc_refer(true, false, nlohmann::json::object(), adhoc);
  check(decision.status == 404 && code(decision) == "142", "step 7: no controlling function, 404 warning 142");
  decision = check_adhoc_refer(true, true, {{"allow", false}}, adhoc);
  check(decision.status == 403 && code(decision) == "185", "step 8: <allow-adhoc-group-call> false, 403 warning 185");
  McpttInfo both = adhoc;
  both.adhoc_emergency = true;
  both.imminent_peril = false;
  decision = check_adhoc_refer(true, true, profile, both);
  check(decision.status == 403 && code(decision) == "150", "step 9A: emergency and imminent peril, warning 150");
  McpttInfo imminent = adhoc;
  imminent.imminent_peril = true;
  decision = check_adhoc_refer(true, true, profile, imminent);
  check(decision.status == 403 && decision.warning.empty(), "step 9B b): unauthorised imminent peril, 403");
  McpttInfo emergency = adhoc;
  emergency.adhoc_emergency = true;
  check(bool(check_adhoc_refer(true, true, profile, emergency)), "step 9B a): authorised emergency refused");
  check(check_adhoc_refer(true, true, {{"allow", true}}, emergency).status == 403,
        "step 9B a): unauthorised emergency accepted");
  check(code(check_adhoc_refer(false, true, profile, adhoc, mcvideo_service)) == "184", "MCVideo 184");

  // Step 4's local policy (the service's "initiators").
  check(adhoc_locally_authorised(nlohmann::json::object(), bob), "no local policy denies");
  check(adhoc_locally_authorised({{"initiators", {bob}}}, bob) &&
            !adhoc_locally_authorised({{"initiators", {bob}}}, carol),
        "initiators list");

  // The REFER's final response: 2xx step 2 (the 2xx's MCPTT-Info, Refer-Sub "false"); 4xx step 1 (status, Warning,
  // MCPTT-Info).
  SipResponse ok;
  ok.status_code = 200;
  ok.parts = {{"application/sdp", "v=0\r\n"}, {mcptt_mime, info_xml}};
  ok.headers = {{"P-Answer-State", "Unconfirmed"}};
  auto final_response = adhoc_refer_final_response(ok, mcptt_mime);
  check(final_response.status_code == 200 && final_response.parts.size() == 1 &&
            final_response.parts.front().body == info_xml,
        "2xx step 2: the 200 (OK) with the 2xx's MCPTT-Info only");
  const auto has = [&](const char *name, const char *value) {
    return std::any_of(final_response.headers.begin(), final_response.headers.end(),
                       [&](const SipHeader &header) { return header.name == name && header.value == value; });
  };
  check(has("Refer-Sub", "false") && has("Supported", "norefersub"), "NOTE 10: Refer-Sub false");
  SipResponse refused;
  refused.status_code = 403;
  refused.headers = {{"Warning", "399 mcptt \"185 user is not authorised to initiate the adhoc group call\""},
                     {"Contact", "<sip:x>"}};
  refused.content_type = mcptt_mime;
  refused.body = info_xml;
  final_response = adhoc_refer_final_response(refused, mcptt_mime);
  check(final_response.status_code == 403 && final_response.headers.size() == 1 &&
            final_response.headers.front().name == "Warning" && final_response.parts.size() == 1,
        "4xx step 1: the status, the Warning and the MCPTT-Info");
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.3.2.4 3A): the Reason (RFC 3326 section 2) of the release for all of an ad hoc group call
// (client clauses 17.2.3.1.1 1) and 17.2.3.2.1 1)): protocol SIP, cause 200, reason-text "User requested release",
// as the client wrote it (P.6.7, REFER "BYE" #586) and with RFC 3326 spacing, case and several reason-values; a leave
// (no Reason, another cause, another text, another protocol) is not one. The authorised user: the initiator and the
// "release_authorised" users of the local policy.
static void adhoc_release_for_all() {
  check(adhoc_release_requested("SIP;cause=200;text=\"User requested release\""), "the client's Reason");
  check(adhoc_release_requested("SIP ;cause=200 ;text=\"User requested release\""), "RFC 3326 spacing");
  check(adhoc_release_requested("sip; Cause=200; TEXT=\"User requested release\""), "protocol and names in any case");
  check(adhoc_release_requested("Q.850;cause=16, SIP;cause=200;text=\"User requested release\""),
        "second reason-value");
  check(adhoc_release_requested("SIP;text=\"User requested release\";cause=200"), "parameters in any order");
  check(!adhoc_release_requested(""), "no Reason: a leave");
  check(!adhoc_release_requested("SIP;cause=200;text=\"Call completed elsewhere\""), "another reason-text");
  check(!adhoc_release_requested("SIP;cause=487;text=\"User requested release\""), "another cause");
  check(!adhoc_release_requested("Q.850;cause=200;text=\"User requested release\""), "another protocol");
  check(!adhoc_release_requested("SIP;cause=200"), "no reason-text");
  check(!adhoc_release_requested("SIP;cause=200;text=\"User requested release, not\""), "a longer reason-text");

  const std::string alice = "alice", bob = "bob";
  check(adhoc_release_authorised(nlohmann::json::object(), alice, true), "the initiator is authorised");
  check(!adhoc_release_authorised(nlohmann::json::object(), bob, false), "another participant is not");
  check(adhoc_release_authorised({{"release_authorised", {bob}}}, bob, false), "a listed participant is");
  check(!adhoc_release_authorised({{"release_authorised", "bob"}}, bob, false), "a malformed list names no one");
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.2.2.1.1 step 11: the application/resource-lists+xml MIME body of invited users; clause
// 17.4.2.2 steps 4 to 7 and clause 17.3.2.1.1 step 9: the ad hoc group call admission checks and their warnings
// (185, 186, 187, 189); clause 17.4.6.1: participant criteria (local policy); clause 17.2.6.1.1 step 2: the
// "method" SIP URI parameter (INVITE or BYE) of participant list modification entries.
//------------------------------------------------------------------------------
// TS 24.379 clause 12.1A.3.3, "Upon receipt of SIP 2xx responses", with clauses 6.3.3.1.13.10 and 6.3.3.1.24: after a
// 2xx, the authorised users of the alert are sent its participant lists, each once; the lists hold every recipient and
// those that have not acknowledged.
static void adhoc_alert_participant_lists() {
  const std::string caller = "sip:a@mcx.test", bob = "sip:b@mcx.test", carol = "sip:c@mcx.test",
                    dave = "sip:d@mcx.test", adhoc = "sip:adhoc-z@mcx.test", criteria = "member:sip:ops@mcx.test";
  // bob, carol and dave alerted; bob acknowledged (2xx). The initiator (caller) and carol are authorised
  // (<allow-to-recv-adhoc-group-emergency-alert-participants-info>), bob and dave are not.
  std::set<std::string> recipients{bob, carol, dave}, acknowledged{bob}, informed;
  int asked = 0;
  const auto authorized = [&](const std::string &id) {
    ++asked;
    return id == caller || id == carol;
  };
  auto sent = adhoc_alert_newly_authorized(caller, recipients, informed, authorized);
  check(sent == std::vector<std::string>({caller, carol}), "participant lists not sent to the authorised users only");
  check(asked == 4, "authorisation not determined for every user of the alert, the initiator included");
  // Step 3: "each new user determined to be authorized": the next 2xx (carol's) sends nothing again.
  acknowledged.insert(carol);
  sent = adhoc_alert_newly_authorized(caller, recipients, informed, authorized);
  check(sent.empty(), "participant lists sent twice to the same user");
  // A user newly authorised (dave's profile changed) at a later 2xx is sent them then.
  sent = adhoc_alert_newly_authorized(caller, recipients, informed, [&](const std::string &id) { return id == dave; });
  check(sent == std::vector<std::string>({dave}), "newly authorised user not sent the participant lists");

  // Clause 6.3.3.1.24 step 5: the total list, those without a 2xx, the criteria, the target and the ad hoc group.
  acknowledged = {bob};
  const auto info = adhoc_alert_participants_info(adhoc, carol, criteria, recipients, acknowledged);
  const auto xml = mcptt_info_xml(info);
  check(xml.find("<adhoc-alert-participant-list><entry><uri-entry>sip:b@mcx.test</uri-entry></entry>") !=
                std::string::npos &&
            xml.find("<adhoc-alert-participant-not-ack-list><entry><uri-entry>sip:c@mcx.test</uri-entry></entry>") !=
                std::string::npos &&
            xml.find("<adhoc-alert-ind>") == std::string::npos,
        "participant lists not written as mcpttIdListType, or <adhoc-alert-ind> added");
  const auto parsed = parse_mcptt_info(xml);
  check(parsed.request_uri == carol && parsed.calling_group == adhoc && parsed.participant_criteria == criteria,
        "participant list message elements wrong");
  check(parsed.adhoc_alert_participants == std::vector<std::string>({bob, carol, dave}),
        "total participant list wrong");
  check(parsed.adhoc_alert_not_acknowledged == std::vector<std::string>({carol, dave}),
        "not-acknowledged participant list wrong");
  // Everyone acknowledged: the not-acknowledged list is present and empty.
  const auto all =
      parse_mcptt_info(mcptt_info_xml(adhoc_alert_participants_info(adhoc, carol, criteria, recipients, recipients)));
  check(all.adhoc_alert_not_acknowledged && all.adhoc_alert_not_acknowledged->empty(),
        "empty not-acknowledged list not kept");
  // A withdrawn user (no longer meeting the criteria) is in neither list.
  const auto withdrawn = parse_mcptt_info(
      mcptt_info_xml(adhoc_alert_participants_info(adhoc, carol, criteria, {bob, carol}, acknowledged)));
  check(withdrawn.adhoc_alert_participants == std::vector<std::string>({bob, carol}) &&
            withdrawn.adhoc_alert_not_acknowledged == std::vector<std::string>({carol}),
        "withdrawn user kept in the participant lists");
}

//------------------------------------------------------------------------------
// TS 24.281 clause 22.4.3.2 step 2 with clause 6.3.3.1.25 step 5: the notification of ad hoc group call redirection
// goes to the remaining participants, with the targeted user, the ad hoc group and the migrating user's IDs.
static void adhoc_redirection() {
  const std::string alice = "sip:alice@example.org", bob = "sip:bob@example.org", carol = "sip:carol@example.org";
  check(adhoc_redirection_recipients({alice, bob, carol, alice}, bob) == std::vector<std::string>({alice, carol}),
        "redirection recipients: the remaining participants, each once");
  check(adhoc_redirection_recipients({bob}, bob).empty(), "the migrating user is not told");
  // TS 24.281 clause 6.2.4.1 4): the leave due to migration is the BYE's Reason SIP, cause 200, "User migration".
  check(leave_due_to_migration("SIP;cause=200;text=\"User migration\""), "6.2.4.1 4): Reason User migration");
  check(!leave_due_to_migration("SIP;cause=200;text=\"User requested release\""), "a release is no migration");
  check(!leave_due_to_migration("Q.850;cause=200;text=\"User migration\""), "not the SIP protocol");
  check(adhoc_release_requested("SIP;cause=200;text=\"User requested release\""), "release still recognised");
  const auto info = adhoc_redirection_info(alice, "sip:adhoc-1@example.org", "sip:bob@partner.example.org", bob);
  const auto xml = service_info_xml(info, mcvideo_service);
  check(xml.find("<mcvideo-request-uri") != std::string::npos, "5) a) <mcvideo-request-uri> missing");
  check(xml.find("<forwarding-reason>migrated</forwarding-reason>") != std::string::npos,
        "5) c) i) <forwarding-reason> migrated missing");
  const auto back = parse_service_info(xml, mcvideo_service);
  check(back.request_uri == alice && back.calling_group == "sip:adhoc-1@example.org" &&
            back.partner_mcvideo_id == "sip:bob@partner.example.org" && back.primary_mcvideo_id == bob &&
            back.service.at("forwarding-reason") == "migrated",
        "6.3.3.1.25 step 5 elements wrong");
}

//------------------------------------------------------------------------------
// TS 24.281 clause 6.3.2.2.6.1 1) with TS 24.379 clause 6.3.2.2.6.3: the re-INVITE over the pre-established session
// only when configured, and not for a priority call (an INVITE with Replaces, step 1).
static void adhoc_pre_session_reinvite_choice() {
  check(adhoc_pre_session_reinvite(true, false, false), "configured: an ad hoc call goes over the session");
  check(!adhoc_pre_session_reinvite(false, false, false), "not configured: on demand");
  check(!adhoc_pre_session_reinvite(true, true, false), "an emergency call: not a re-INVITE (step 1)");
  check(!adhoc_pre_session_reinvite(true, false, true), "an imminent peril call: not a re-INVITE (step 1)");
}

int main() {
  const std::string caller = "sip:a@mcx.test", bob = "sip:b@mcx.test", carol = "sip:c@mcx.test",
                    dave = "sip:d@mcx.test";

  // TS 24.379 clause 17.2.2.1.1 step 11: multi-entry resource list: round trip, order kept, duplicates dropped.
  const auto list = resource_list_xml({bob, carol, bob});
  const auto parsed = parse_resource_list_targets(list);
  check(parsed == std::vector<std::string>({bob, carol}), "resource list entries lost or reordered");
  auto split = list;
  split.insert(split.find("</resource-lists>"), "<list><entry uri=\"" + dave + "\"/></list>");
  check(parse_resource_list_targets(split).back() == dave, "second list ignored");
  rejects([] { (void)resource_list_xml({}); });
  rejects([] { (void)resource_list_xml({"tel:+1"}); });
  rejects([&] { (void)parse_resource_list_targets(list.substr(0, list.find("<entry")) + "</list></resource-lists>"); });
  auto foreign = list;
  foreign.insert(foreign.find("</list>"), "<external anchor=\"x\"/>");
  rejects([&] { (void)parse_resource_list_targets(foreign); });
  std::string many = "<?xml version=\"1.0\"?><resource-lists xmlns=\"urn:ietf:params:xml:ns:resource-lists\"><list>";
  // No count limit: 200 entries are read (the configured maximum of participants is checked by the procedure).
  for (int index = 0; index < 200; ++index) many += "<entry uri=\"sip:u" + std::to_string(index) + "@mcx.test\"/>";
  check(parse_resource_list_targets(many + "</list></resource-lists>").size() == 200, "200 resource-list entries");

  // TS 24.379 clause 17.4.2.2 steps 4 to 7: allowed (185), supported (186), participants determinable (187),
  // within the participant limit (189); the caller is not an invitee of its own call.
  const nlohmann::json service = {{"enabled", true}, {"max_participants", 2}};
  const nlohmann::json allowed = {{"allow", true}};
  std::vector<std::string> invitees{bob, caller, carol};
  check(bool(authorize_adhoc_call(service, allowed, caller, invitees)), "authorised ad hoc call rejected");
  check(invitees == std::vector<std::string>({bob, carol}), "caller not removed from invitees");

  invitees = {bob};
  check(code(authorize_adhoc_call(service, nlohmann::json::object(), caller, invitees)) == "185",
        "missing allow accepted");
  invitees = {bob};
  check(code(authorize_adhoc_call(service, {{"allow", "true"}}, caller, invitees)) == "185",
        "non-boolean allow accepted");
  invitees = {bob};
  check(code(authorize_adhoc_call({{"max_participants", 2}}, allowed, caller, invitees)) == "186",
        "disabled service accepted");
  invitees = {caller};
  check(code(authorize_adhoc_call(service, allowed, caller, invitees)) == "187", "self-only list accepted");
  invitees = {bob};
  check(code(authorize_adhoc_call(service, allowed, caller, invitees, true)) == "187", "list with criteria accepted");
  invitees.clear();
  check(bool(authorize_adhoc_call(service, allowed, caller, invitees, true)), "criteria-only call rejected");
  invitees = {bob, carol, dave};
  const auto over = authorize_adhoc_call(service, allowed, caller, invitees);
  check(over.status == 403 && code(over) == "189", "participant limit not enforced");
  invitees = {bob};
  check(code(authorize_adhoc_call({{"enabled", true}}, allowed, caller, invitees)) == "189", "missing limit must deny");
  // TS 24.379 clause 17.4.6.1: participant criteria (local policy vocabulary); clause 17.2.6.1.1 step 2: the
  // modification entries.
  const auto criteria = parse_participant_criteria("affiliated:sip:team@mcx.test, member:sip:ops@mcx.test");
  check(criteria.size() == 2 && criteria[0].kind == "affiliated" && criteria[0].group == "sip:team@mcx.test" &&
            criteria[1].kind == "member" && criteria[1].group == "sip:ops@mcx.test",
        "criteria not parsed");
  for (const char *bad : {"", "affiliated", "location:sip:x@y", "member:tel:1", "affiliated:sip:a@b,"})
    rejects([&] { (void)parse_participant_criteria(bad); });
  const auto changes =
      split_participant_changes({bob + ";method=INVITE", carol + ";METHOD=BYE", bob + ";method=INVITE"});
  check(changes.invite == std::vector<std::string>({bob}) && changes.remove == std::vector<std::string>({carol}),
        "changes not split");
  rejects([&] { (void)split_participant_changes({bob}); });
  rejects([&] { (void)split_participant_changes({bob + ";method=REFER"}); });
  rejects([&] { (void)split_participant_changes({bob + ";method=INVITE", bob + ";method=BYE"}); });
  rejects([&] { (void)split_participant_changes({bob + ";method=INVITE;method=BYE"}); });

  // TS 24.380 clauses 14.2.7 and 14.3.8 (TS 24.379 clause 17.4.2.2 step 12): the controlling function's answer to an
  // ad hoc group call offer without "mc_floor_ssrc" (no multiplexing) has none.
  {
    MediaDescription client;
    client.address = client.floor_address = "192.0.2.10";
    client.audio_port = 40000;
    client.rtcp_port = 40001;
    client.floor_port = 40002;
    client.queueing = true;
    MediaDescription server = client;
    server.address = server.floor_address = "192.0.2.1";
    server.floor_ssrc = 0x1234;
    const auto offer = parse_sdp(make_sdp(client, 1));
    check(offer.floor_ssrc == 0 && offer.queueing, "offer without mc_floor_ssrc read");
    const auto answer = floor_answer_media(server, offer);
    check(answer.floor_ssrc == 0 && answer.queueing, "answer keeps queueing, drops mc_floor_ssrc");
    const auto written = make_sdp(answer, 2);
    check(written.find("mc_floor_ssrc") == std::string::npos && written.find("mc_queueing") != std::string::npos,
          "written answer without mc_floor_ssrc");
  }
  // TS 33.180 clauses 9.4.1 and 9.4.2: ad hoc floor control is protected under the CSK as the server's keying
  // configuration says, as its clients protect it; never without the key management client or with the setting off.
  check(adhoc_floor_protected({{"protect_floor", true}}, true), "configured floor protection ignored");
  check(!adhoc_floor_protected({{"protect_floor", true}}, false), "floor protected without the key client");
  check(!adhoc_floor_protected({{"protect_floor", false}}, true), "floor protected though configured off");
  check(!adhoc_floor_protected({{"protect_media", true}}, true), "absent protect_floor protected the floor");
  check(!adhoc_floor_protected(nlohmann::json(), true), "no security block protected the floor");
  check(!adhoc_floor_protected({{"protect_floor", "yes"}}, true), "non-boolean protect_floor protected the floor");
  // TS 24.379 clause 17.2.2.1.1 step 10 c) iii) and clause 17.4.2.2 step 11: <end-to-end-security> goes with protected
  // media; either alone is refused.
  check(adhoc_security_mismatch(false, std::nullopt).empty(), "clear ad hoc call refused");
  check(adhoc_security_mismatch(false, false).empty(), "clear ad hoc call with end-to-end-security false refused");
  check(adhoc_security_mismatch(true, true).empty(), "end-to-end protected ad hoc call refused");
  check(!adhoc_security_mismatch(true, std::nullopt).empty(), "protected media without end-to-end security accepted");
  check(!adhoc_security_mismatch(true, false).empty(), "protected media with end-to-end-security false accepted");
  check(!adhoc_security_mismatch(false, true).empty(), "end-to-end security without protected media accepted");
  // TS 24.379 clause 17.4.2.2 step 11 (local policy): the preconfigured group of an end-to-end protected ad hoc call.
  {
    const std::string full = "sip:adhoc-full@mcx.test", partial = "sip:adhoc-partial@mcx.test",
                      clear = "sip:adhoc-clear@mcx.test", foreign = "sip:adhoc-foreign@mcx.test",
                      missing = "sip:adhoc-missing@mcx.test", ordinary = "sip:adhoc-ordinary@mcx.test";
    const std::map<std::string, nlohmann::json> documents = {
        {full, {{"members", {caller, bob, carol}}, {"protect_media", true}, {"preconfigured_use_only", true}}},
        {partial, {{"members", {caller, bob}}, {"protect_media", true}, {"preconfigured_use_only", true}}},
        {clear, {{"members", {caller, bob, carol}}, {"protect_media", false}, {"preconfigured_use_only", true}}},
        {foreign, {{"members", {bob, carol}}, {"protect_media", true}, {"preconfigured_use_only", true}}},
        // A group for group communications (no <preconfigured-group-use-only> "true"), otherwise the best choice.
        {ordinary, {{"members", {caller, bob, carol}}, {"protect_media", true}}},
    };
    const auto lookup = [&](const std::string &id) {
      const auto found = documents.find(id);
      if (found == documents.end()) throw std::runtime_error("unknown group");
      return found->second;
    };
    const auto pick = [&](std::vector<std::string> groups, std::vector<std::string> invited) {
      return select_adhoc_security_group(nlohmann::json{{"security_groups", groups}}, caller, invited, lookup).group;
    };
    check(pick({partial, full}, {bob, carol}) == full, "the group listing every invitee not preferred");
    check(pick({full, partial}, {bob}) == full, "the first group listing every invitee not taken");
    check(pick({partial}, {bob, carol}) == partial, "a group listing some invitees refused");
    check(pick({missing, clear, foreign}, {bob}).empty(), "unknown, clear or caller-less group chosen");
    check(pick({missing, clear, partial}, {bob}) == partial, "a usable group after unusable ones not found");
    // Clause 17.1 NOTE 1 with TS 24.481 clause 7.2.4.2: only a preconfigured group provides the security context.
    check(pick({ordinary}, {bob, carol}).empty(), "a group without <preconfigured-group-use-only> chosen");
    check(pick({ordinary, partial}, {bob, carol}) == partial,
          "a group without <preconfigured-group-use-only> preferred to a preconfigured one");
    check(select_adhoc_security_group(nlohmann::json::object(), caller, {bob}, lookup).group.empty(),
          "a group chosen without security_groups");
    check(select_adhoc_security_group(nlohmann::json{{"security_groups", full}}, caller, {bob}, lookup).group.empty(),
          "a non-array security_groups used");
    const auto chosen = select_adhoc_security_group(nlohmann::json{{"security_groups", {full}}}, caller, {}, lookup);
    check(chosen.group == full && chosen.document.at("members").size() == 3, "criteria call (no list) without group");
    check(adhoc_security_member(chosen.document, carol), "member not recognised");
    check(!adhoc_security_member(documents.at(partial), carol) && !adhoc_security_member(nlohmann::json(), carol),
          "non-member recognised");
  }

  // TS 24.379 clause 12.1A.3.7 (TS 24.281 clause 12.1A.3.5): a participant criteria modification of an outstanding
  // ad hoc group emergency alert. The controlling function's alert cache is modelled here as the server keeps it
  // (ad hoc group identity -> recipients and matching users), driven by the request kinds as parsed from the wire.
  {
    const std::string adhoc = "sip:adhoc-x@mcx.test", client = "urn:uuid:ca7d82f8-ad0c-403d-b9cf-0f9bee86cb3c";
    // Clause 12.1A.1.1 / 12.1A.3.1: the initiation, as the OpenMCS client sends it.
    const auto initiation = parse_mcptt_info(
        "<?xml version=\"1.0\"?><mcpttinfo xmlns=\"urn:3gpp:ns:mcpttInfo:1.0\"><mcptt-Params><mcptt-client-id>"
        "<mcpttString>" +
        client +
        "</mcpttString></mcptt-client-id><anyExt><call-participants-criterias>"
        "affiliated:sip:operations@mcx.test</call-participants-criterias><adhoc-alert-ind>true</adhoc-alert-ind>"
        "</anyExt></mcptt-Params></mcpttinfo>");
    // Clause 12.1A.1.5 step 4: the modification as captured from the client (P.5.3, frame 516, XML protection
    // removed): <mcptt-request-uri> the ad hoc group identity, <req-type>, <adhoc-alert-ind> "true", new criteria.
    const auto modification = parse_mcptt_info(
        "<?xml version=\"1.0\"?><mcpttinfo xmlns=\"urn:3gpp:ns:mcpttInfo:1.0\"><mcptt-Params><mcptt-request-uri>"
        "<mcpttURI>" +
        adhoc + "</mcpttURI></mcptt-request-uri><mcptt-client-id><mcpttString>" + client +
        "</mcpttString></mcptt-client-id><anyExt><call-participants-criterias>member:sip:operations@mcx.test"
        "</call-participants-criterias><req-type>ad-hoc-emergency-alert-participant-criteria-modification</req-type>"
        "<adhoc-alert-ind>true</adhoc-alert-ind></anyExt></mcptt-Params></mcpttinfo>");
    const auto cancellation = parse_mcptt_info(
        "<?xml version=\"1.0\"?><mcpttinfo xmlns=\"urn:3gpp:ns:mcpttInfo:1.0\"><mcptt-Params><mcptt-request-uri>"
        "<mcpttURI>" +
        adhoc + "</mcpttURI></mcptt-request-uri><mcptt-client-id><mcpttString>" + client +
        "</mcpttString></mcptt-client-id><anyExt><adhoc-alert-ind>false</adhoc-alert-ind></anyExt></mcptt-Params>"
        "</mcpttinfo>");
    check(adhoc_alert_request(*initiation.adhoc_alert, initiation.service) == AdhocAlertRequest::initiation,
          "alert initiation not recognised");
    check(adhoc_alert_request(*modification.adhoc_alert, modification.service) == AdhocAlertRequest::modification,
          "criteria modification taken for a new alert");
    check(modification.request_uri == adhoc && modification.participant_criteria == "member:sip:operations@mcx.test",
          "modification lost its ad hoc group or criteria");
    check(adhoc_alert_request(*cancellation.adhoc_alert, cancellation.service) == AdhocAlertRequest::cancellation,
          "cancellation not recognised");
    check(adhoc_alert_request(true, {{"req-type", "functional-alias-status-determination"}}) ==
              AdhocAlertRequest::initiation,
          "another req-type taken for a modification");

    struct Alert {
      std::set<std::string> recipients, matching;
    };

    std::map<std::string, Alert> alerts;
    // Initiation: bob and carol meet the criteria and are alerted.
    auto &alert = alerts[adhoc];
    auto changes = rematch_adhoc_alert(alert.recipients, alert.matching, {bob, carol});
    check(changes.alerted == std::vector<std::string>({bob, carol}) && changes.withdrawn.empty(),
          "initial alert recipients wrong");
    // A recipient who joined the alert's ad hoc group call without meeting the criteria (clause 17.4.7.1.1 step 4A).
    alert.recipients.insert(dave);
    // Modification (steps 3a and 5): carol and dave now meet the criteria, bob no longer: bob withdrawn, dave already
    // alerted (no second alert), carol unchanged; the same ad hoc group identity, one alert.
    const auto found = alerts.find(modification.request_uri);
    check(found != alerts.end(), "modification does not find the outstanding alert");
    changes = rematch_adhoc_alert(found->second.recipients, found->second.matching, {carol, dave});
    check(changes.withdrawn == std::vector<std::string>({bob}), "user no longer meeting the criteria not withdrawn");
    check(changes.alerted.empty(), "user already alerted alerted again");
    check(alerts.size() == 1 && found->second.recipients == std::set<std::string>({carol, dave}),
          "modification did not keep one alert with the new recipients");
    changes = rematch_adhoc_alert(found->second.recipients, found->second.matching, {carol, dave, bob});
    check(changes.alerted == std::vector<std::string>({bob}) && changes.withdrawn.empty(),
          "user newly meeting the criteria not alerted");
    // Step 3e: the participant criteria modification response.
    const auto receipt_xml =
        mcptt_info_xml(adhoc_alert_receipt_info(adhoc, caller, client, true, modification.participant_criteria, true));
    // TS 24.379 annex F.1.2 and F.1.3 2) c): <resp-type> is a contentType, its value in <mcpttString>.
    check(receipt_xml.find("<resp-type type=\"Normal\"><mcpttString>ad-hoc-emergency-alert-participant-criteria-"
                           "modification</mcpttString></resp-type>") != std::string::npos &&
              receipt_xml.find("<adhoc-alert-ind-rcvd>true</adhoc-alert-ind-rcvd>") != std::string::npos &&
              receipt_xml.find("<adhoc-alert-ind>") == std::string::npos,
          "modification response lacks <resp-type> or <adhoc-alert-ind-rcvd>, or has <adhoc-alert-ind>");
    const auto receipt = parse_mcptt_info(receipt_xml);
    check(receipt.calling_group == adhoc && receipt.client_id == client && receipt.request_uri == caller &&
              receipt.participant_criteria == "member:sip:operations@mcx.test" &&
              receipt.service.at("resp-type") == adhoc_alert_modification_type && receipt.adhoc_alert_received == true,
          "modification response elements wrong");
    // The alert's own receipt (clause 12.1A.3.1 step 3e) keeps <adhoc-alert-ind> and has no <resp-type>.
    const auto alert_receipt = parse_mcptt_info(
        mcptt_info_xml(adhoc_alert_receipt_info(adhoc, caller, client, true, initiation.participant_criteria)));
    check(alert_receipt.adhoc_alert == true && !alert_receipt.service.contains("resp-type"), "alert receipt changed");
    // Cancellation of the (one) alert by its identity leaves none.
    alerts.erase(cancellation.request_uri);
    check(alerts.empty(), "an alert left after the cancellation");
  }

  // TS 24.379 clause 12.1A.3.2 step 4 with clause 6.3.3.1.13.9: the cancellation of an ad hoc group emergency alert by
  // a user other than its initiator, <originated-by> naming the initiator.
  {
    const std::string adhoc = "sip:adhoc-y@mcx.test", client = "urn:uuid:0d1c4d8e-5b8a-4c55-9d0e-2f0b7e1c3a11";
    // The request as an authorised other user (dave) sends it: <originated-by> the initiator (caller).
    const auto other = parse_mcptt_info(
        "<?xml version=\"1.0\"?><mcpttinfo xmlns=\"urn:3gpp:ns:mcpttInfo:1.0\"><mcptt-Params><mcptt-request-uri>"
        "<mcpttURI>" +
        adhoc + "</mcpttURI></mcptt-request-uri><mcptt-client-id><mcpttString>" + client +
        "</mcpttString></mcptt-client-id><originated-by><mcpttURI>" + caller +
        "</mcpttURI></originated-by><anyExt><adhoc-alert-ind>false</adhoc-alert-ind></anyExt></mcptt-Params>"
        "</mcpttinfo>");
    check(other.originated_by == caller &&
              adhoc_alert_request(*other.adhoc_alert, other.service) == AdhocAlertRequest::cancellation,
          "cancellation with <originated-by> not parsed");
    // Step 4 b): the alert of the user <originated-by> names is cancelled; the members told (step 4 d)) are the
    // recipients and the initiator, the canceller (dave, a recipient) among them: "each members of the adhoc group",
    // no exception for the sender (who also gets the receipt of step 4 g)).
    const std::set<std::string> recipients{bob, carol, dave};
    const auto by_other = adhoc_alert_cancel_notified(caller, recipients, dave, other.originated_by);
    check(by_other && *by_other == std::vector<std::string>({caller, bob, carol, dave}),
          "cancellation by another user refused or did not tell every member, the canceller included");
    // A canceller who is not a member of the ad hoc group: the recipients and the initiator are told, not the canceller.
    const auto by_outsider = adhoc_alert_cancel_notified(caller, {bob, carol}, dave, caller);
    check(by_outsider && *by_outsider == std::vector<std::string>({caller, bob, carol}),
          "cancellation by a user outside the ad hoc group told the wrong members");
    // Step 4 c): without <originated-by> the sender's own alert: the initiator's cancellation tells every member, the
    // initiator included.
    const auto own = adhoc_alert_cancel_notified(caller, recipients, caller, "");
    check(own && *own == std::vector<std::string>({caller, bob, carol, dave}), "own cancellation members wrong");
    // Another user's request without <originated-by> cancels that user's alert, not this one; <originated-by>
    // naming a user who did not start this alert cancels nothing.
    check(!adhoc_alert_cancel_notified(caller, recipients, dave, ""), "another user's alert cancelled as the sender's");
    check(!adhoc_alert_cancel_notified(caller, recipients, dave, bob), "alert of another originator cancelled");
    // Step 4 d) ii), iii) and v): the notification carries the canceller as <mcptt-calling-user-id>, the request's
    // <originated-by> and <adhoc-alert-ind> "false".
    const auto notice_xml = mcptt_info_xml(adhoc_alert_cancel_info(adhoc, bob, dave, other.originated_by, ""));
    check(notice_xml.find("<adhoc-alert-ind>false</adhoc-alert-ind>") != std::string::npos,
          "notification lacks <adhoc-alert-ind> false");
    const auto notice = parse_mcptt_info(notice_xml);
    check(notice.calling_user == dave && notice.originated_by == caller && notice.calling_group == adhoc &&
              notice.request_uri == bob && notice.adhoc_alert == false,
          "cancellation notification elements wrong");
    // Without <originated-by> in the request, the notification has none (step 4 d) iii)).
    check(mcptt_info_xml(adhoc_alert_cancel_info(adhoc, bob, caller, "", "")).find("originated-by") ==
              std::string::npos,
          "<originated-by> added to the notification of an own cancellation");
  }
  adhoc_refer_over_pre_established_session();
  adhoc_release_for_all();
  adhoc_alert_participant_lists();
  adhoc_redirection();
  adhoc_pre_session_reinvite_choice();
  std::cout << "ad hoc authorization and resource-list tests passed\n";
}
