//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Private call admission of the participating function: the on-demand, first-to-answer and emergency private call
// authorisation checks against the user profile <ruleset>.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), RFC 5373.
#pragma once
#include "mcx/adhoc_call.hpp"
#include "mcx/protocol.hpp"
#include "mcx/sip.hpp"
#include "mcx/warning.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace mcx {
// Subset of the user-profile <ruleset> of TS 24.484 clause 8.3 (the MCPTT user profile configuration document)
// relevant to on-demand private calls, as served by the CMS internal user resource:
//   {"allow": bool,                  <allow-private-call>
//    "automatic_commencement": bool, <allow-automatic-commencement>
//    "manual_commencement": bool,    <allow-manual-commencement>
//    "force_auto_answer": bool,      <allow-force-auto-answer>
//    "targets": [MCPTT ID...],       <PrivateCall> <entry> list
//    "any_target": bool,             call users outside <PrivateCall>
//    "callable": bool,               false: unable to participate in private calls
//    "incoming_from": [MCPTT ID...], <IncomingPrivateCallList> <entry> list
//    "incoming_any": bool}           receive calls from users outside that list
// Absent elements mean "not authorised", as in the profile schema. The exception is "callable": an absent flag leaves
// the user callable, so only an explicit false marks the user as unable to participate.

//------------------------------------------------------------------------------
// TS 24.581 clause 13.3.2 2. and TS 33.180 clause 9.4: whether the transmission control of a one-to-server video push
// or one-from-server video pull call (TS 24.281 clauses 13.2.3.2.3 and 12.2.3.2.5, this server the far end) is SRTCP
// under the user's CSK. Such a call carries no protected media (the server holds no PCK and refuses it), so its
// transmission control cannot follow the offer's protected media as a private call between two clients does. Like
// an ad hoc group call it has no group document either, and follows the server's keying configuration
// (adhoc_floor_protected: security.protect_floor, the setting its clients read, with the key management client).
// security: the server's "security" block, or null; keyed: the key management client is there; csk_ready: the user's
// CSK is known and in use. Returns true or false, or nothing when protection is configured but the user's CSK is
// missing: the call is then refused.
inline std::optional<bool> server_video_floor_protection(const nlohmann::json &security, bool keyed, bool csk_ready) {
  if (!adhoc_floor_protected(security, keyed)) return false;
  if (!csk_ready) return std::nullopt;
  return true;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 11.1.1.3.1.1: what the originating participating function checks of a private call request.
struct PrivateCallRequest {
  std::string caller, target;
  std::string answer_mode;      // RFC 5373 Answer-Mode value, empty when absent
  std::string priv_answer_mode; // RFC 5373 Priv-Answer-Mode value
};

//------------------------------------------------------------------------------
// Helper: the outcome of an admission check: 0 admits, otherwise the SIP status code and the Warning text.
struct PrivateCallDecision {
  int status = 0; // 0 admits the request
  std::string warning;

  explicit operator bool() const { return status == 0; }
};

//------------------------------------------------------------------------------
// TS 24.379 clause 11.1.1.3.1.1 steps 9 to 11 and 18 b): the originating participating-function checks (single
// called party, profile authorisation, commencement mode, target list, forced automatic answer). An answer-mode value
// other than "Auto" and "Manual" is ignored (RFC 5373 section 2: "implementations MUST ignore unknown values"), and
// a Priv-Answer-Mode of "Manual" needs no authorisation (step 18 a). Not implemented: the transfer, forwarding and
// functional-alias branches.
inline PrivateCallDecision authorize_private_call(const nlohmann::json &policy, const PrivateCallRequest &request,
                                                  const ServiceProfile &service = mcptt_service) {
  const auto deny = [](int status, std::string warning) { return PrivateCallDecision{status, std::move(warning)}; };
  const auto flag = [&](const char *key) {
    return policy.is_object() && policy.contains(key) && policy.at(key).is_boolean() && policy.at(key).get<bool>();
  };

  if (request.target.empty() || request.target == request.caller)
    return deny(403, warning_text(service, Warning::called_party_unknown));
  if (!flag("allow")) return deny(403, warning_text(service, Warning::private_call_not_authorised));
  const auto mode = answer_mode_value(request.answer_mode);
  if (mode == "Auto" && !flag("automatic_commencement"))
    return deny(403, warning_text(service, Warning::automatic_commencement_not_authorised));
  if (mode == "Manual" && !flag("manual_commencement"))
    return deny(403, warning_text(service, Warning::manual_commencement_not_authorised));

  std::vector<std::string> targets;
  if (policy.is_object() && policy.contains("targets")) targets = policy.at("targets").get<std::vector<std::string>>();
  if (!targets.empty() && !flag("any_target") &&
      std::find(targets.begin(), targets.end(), request.target) == targets.end())
    return deny(403, warning_text(service, Warning::callee_not_authorised));
  if (answer_mode_value(request.priv_answer_mode) == "Auto" && !flag("force_auto_answer"))
    return deny(403, warning_text(service, Warning::force_auto_answer_not_authorised));
  return {};
}

//------------------------------------------------------------------------------
// TS 24.379 clause 11.1.1.3.1.1 step 18 (with clause 6.3.3.1.2 steps 9 and 10) and clause 11.1.1.4.1 step 3: the
// commencement mode header field of the INVITE to the called user. A first-to-answer call always rings (Priv-Answer-Mode
// "Manual"); an (authorised) Priv-Answer-Mode "Auto" is passed on (step 18 c); otherwise the Answer-Mode as received
// (step 18 d). A Priv-Answer-Mode "Manual" is not passed on (step 18 a), but the manual commencement it asks for is
// kept as Answer-Mode "Manual" when the request has no Answer-Mode: a forwarded or transferred call carries the
// commencement mode of the call it continues in Priv-Answer-Mode (clause 11.1.1.2.1.1 steps 14A a) and 14C a)), and
// without a header field the terminating function would apply the called user's own Answer-Mode Indication (clause
// 6.3.2.2.5.2 step 5), which may be automatic. Values are compared as RFC 5373 tokens (answer_mode_value).
inline std::vector<SipHeader> private_call_commencement_headers(const PrivateCallRequest &request,
                                                                bool first_to_answer) {
  if (first_to_answer) return {{"Priv-Answer-Mode", "Manual"}};
  const auto forced = answer_mode_value(request.priv_answer_mode);
  if (forced == "Auto") return {{"Priv-Answer-Mode", "Auto"}};
  if (!request.answer_mode.empty()) return {{"Answer-Mode", request.answer_mode}};
  if (forced == "Manual") return {{"Answer-Mode", "Manual"}};
  return {};
}

//------------------------------------------------------------------------------
// TS 24.379 clause 11.1.1.4.1 step 1 with clause 6.3.3.1.2 step 11 ("shall copy the application/vnd.3gpp.mcptt-info+xml
// MIME body to the outgoing INVITE request"): the private call service elements of the caller's <anyExt> that the
// INVITE to the called user carries on: the transfer (<call-transfer-ind>, clause 11.1.1.2.1.1 step 14A b)) and
// forwarding indications (<call-forwarding-ind> and its <forwarding-sequence-number>, step 14C), with the forwarding
// details the request names (annex F.1.3). The called client learns that the call is a transferred or forwarded one
// (clause 11.1.1.2.1.2). Other elements (requests and responses of the private call services) are not copied.
inline std::map<std::string, std::string>
private_call_passed_service(const std::map<std::string, std::string> &service) {
  static const char *const passed[] = {
      "call-transfer-ind",     "call-forwarding-ind",           "forwarding-sequence-number", "forwarding-reason",
      "forwarded-by-mcptt-id", "forwarded-by-functional-alias", "forwarding-target-orig-id"};
  std::map<std::string, std::string> out;
  for (const auto *name : passed)
    if (const auto found = service.find(name); found != service.end()) out.emplace(found->first, found->second);
  return out;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.3.1.2 step 11 with clause 11.1.1.2.1.1 14C) e) ii) and annex F.1.3 w): what of the caller's
// MCPTT-Info the INVITE to the called user carries on: the passed service elements above, and the
// <forwarding-immediate-list> and <forwarding-other-list> the forwarded call's client filled (14C) b) to e)), which the
// called client and its participating function check (clauses 11.1.9.2.1 1A), 11.1.1.3.2 6) a), 6.3.2.5).
inline McpttInfo private_call_passed_info(const McpttInfo &caller) {
  McpttInfo out;
  out.service = private_call_passed_service(caller.service);
  out.forwarding_immediate_list = caller.forwarding_immediate_list;
  out.forwarding_other_list = caller.forwarding_other_list;
  return out;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.3.1.2 step 11: adds what private_call_passed_info kept to the MCPTT-Info of the INVITE to the
// called user.
inline void add_private_call_passed_info(McpttInfo &invite, const McpttInfo &passed) {
  invite.service.insert(passed.service.begin(), passed.service.end());
  invite.forwarding_immediate_list = passed.forwarding_immediate_list;
  invite.forwarding_other_list = passed.forwarding_other_list;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 11.1.1.3.1.1 steps 8 to 12 and 15 a): the originating checks for a first-to-answer call:
// "first_to_answer" mirrors <allow-request-first-to-answer-call>. On success, targets holds the invitees permitted by
// the <PrivateCall> list.
struct FirstToAnswerDecision : PrivateCallDecision {
  std::vector<std::string> targets;
};

//------------------------------------------------------------------------------
// TS 24.379 clause 11.1.1.3.1.1 steps 8 to 12 and 15 a): the first-to-answer call checks. First-to-answer calls are
// MCPTT only (TS 24.281 has none).
inline FirstToAnswerDecision authorize_first_to_answer(const nlohmann::json &policy, const std::string &caller,
                                                       const std::vector<std::string> &requested) {
  const ServiceProfile &service = mcptt_service;
  const auto deny = [](int status, std::string warning) {
    FirstToAnswerDecision decision;
    decision.status = status;
    decision.warning = std::move(warning);
    return decision;
  };
  const auto flag = [&](const char *key) {
    return policy.is_object() && policy.contains(key) && policy.at(key).is_boolean() && policy.at(key).get<bool>();
  };

  // The caller, empty entries and repeats call nobody; the clause refuses only a request that leaves no one to call
  // (step 8: 145). Two or more invitees are the client's rule (clause 11.1), not a check of the participating function.
  std::vector<std::string> targets;
  for (const auto &target : requested)
    if (!target.empty() && target != caller && std::find(targets.begin(), targets.end(), target) == targets.end())
      targets.push_back(target);
  if (targets.empty()) return deny(403, warning_text(service, Warning::called_party_unknown));
  if (!flag("allow")) return deny(403, warning_text(service, Warning::private_call_not_authorised));
  if (!flag("first_to_answer")) return deny(403, warning_text(service, Warning::first_to_answer_not_authorised));

  std::vector<std::string> listed;
  if (policy.is_object() && policy.contains("targets")) listed = policy.at("targets").get<std::vector<std::string>>();
  if (!listed.empty() && !flag("any_target")) {
    std::erase_if(targets,
                  [&](const auto &target) { return std::find(listed.begin(), listed.end(), target) == listed.end(); });
    if (targets.empty()) return deny(403, warning_text(service, Warning::first_to_answer_none_callable));
  }

  FirstToAnswerDecision decision;
  decision.targets = std::move(targets);
  return decision;
}

// Emergency private call and private emergency alert authorisation (TS 24.379 clauses 6.3.3.1.13.1 to 6.3.3.1.13.4)
// from the requesting user's ruleset:
//   "emergency": <allow-emergency-private-call>
//   "emergency_recipients": <MCPTTPrivateRecipient> entries ("UsePreConfigured")
//   "emergency_any": entry-info "LocallyDetermined"
//   "emergency_cancel": <allow-cancel-private-emergency-call>
//   "alert", "alert_recipients", "alert_any": <allow-activate-emergency-alert>
//                                            and <PrivateEmergencyAlert>
//   "alert_cancel": <allow-cancel-emergency-alert>

//------------------------------------------------------------------------------
// Helper: whether a <ruleset> flag of the policy is present and true.
inline bool private_policy_flag(const nlohmann::json &policy, const char *key) {
  return policy.is_object() && policy.contains(key) && policy.at(key).is_boolean() && policy.at(key).get<bool>();
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.3.3.1.13.1 and 6.3.3.1.13.2: whether the flag allows the request and the target is a permitted
// recipient: any recipient ("LocallyDetermined") or one of the listed ones ("UsePreConfigured").
inline bool private_recipient_allowed(const nlohmann::json &policy, const char *allow, const char *list,
                                      const char *any, const std::string &target) {
  if (!private_policy_flag(policy, allow)) return false;
  if (private_policy_flag(policy, any)) return true;
  if (!policy.contains(list)) return false;
  const auto ids = policy.at(list).get<std::vector<std::string>>();
  return std::find(ids.begin(), ids.end(), target) != ids.end();
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 11.1.1.3.1.1 step 13 (11.1.1.3.1.2 step 12 for a REFER) and 11.1.1.3.2 step 10, and TS 24.281
// clauses 10.2.2.3.1.1 step 11A (10.2.2.3.1.2 step 10A) and 10.2.2.3.2 step 6B: the functional alias call policy of a
// private or first-to-answer call made with the calling functional alias (<functional-alias-URI>) to the called one.
// calling and called are the definitions of the two aliases as the CMS serves them (TS 24.484 clauses 8.3.2.1 and
// 9.3.2.1: the entry of the alias in the users' <FunctionalAliasList>): "allowed_to_call", its
// <ListOfAllowedFAsToCall>, and "allowed_called_from", its <ListOfAllowedFAsToBeCalledFrom>. A list absent or empty restricts nothing. Warning 171
// when the called alias is not among those the calling alias may call, 172 when the calling alias is not among those
// the called alias may be called from; nothing when the call may go on.
inline std::optional<Warning> functional_alias_call_refusal(const nlohmann::json &calling,
                                                            const std::string &calling_alias,
                                                            const nlohmann::json &called,
                                                            const std::string &called_alias) {
  if (calling_alias.empty() || called_alias.empty()) return std::nullopt;
  const auto excluded = [](const nlohmann::json &definition, const char *key, const std::string &alias) {
    if (!definition.is_object() || !definition.contains(key) || !definition.at(key).is_array()) return false;
    const auto &list = definition.at(key);
    return !list.empty() && std::find(list.begin(), list.end(), nlohmann::json(alias)) == list.end();
  };
  if (excluded(calling, "allowed_to_call", called_alias)) return Warning::alias_call_not_allowed;
  if (excluded(called, "allowed_called_from", calling_alias)) return Warning::alias_caller_not_allowed;
  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.3.1.13.2: authorisation for initiating an MCPTT emergency private call to the target.
inline bool authorize_emergency_private(const nlohmann::json &policy, const std::string &target) {
  return private_recipient_allowed(policy, "emergency", "emergency_recipients", "emergency_any", target);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 6.3.7.2.6 (as TS 24.379 clause 6.3.3.1.13.2 for MCPTT): authorisation for initiating an MCData
// emergency one-to-one communication to the target: <allow-emergency-private-call> of the calling user's "mcdata"
// record ("emergency_private"), and the target an <MCDataPrivateRecipient> of its <EmergencyCall> ("UsePreConfigured",
// "emergency_private_recipients") or any user ("LocallyDetermined", "emergency_private_any").
inline bool authorize_mcdata_emergency_private(const nlohmann::json &policy, const std::string &target) {
  return private_recipient_allowed(policy, "emergency_private", "emergency_private_recipients", "emergency_private_any",
                                   target);
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.3.1.13.1: authorisation for initiating an MCPTT emergency alert to the target.
inline bool authorize_private_alert(const nlohmann::json &policy, const std::string &target) {
  return private_recipient_allowed(policy, "alert", "alert_recipients", "alert_any", target);
}

//------------------------------------------------------------------------------
// TS 24.379 clause 11.1.1.3.2 steps 8 and 9: the terminating participating-function checks, applied to the called
// user's own ruleset.
inline PrivateCallDecision authorize_private_callee(const nlohmann::json &policy, const std::string &caller,
                                                    const ServiceProfile &service = mcptt_service) {
  if (!policy.is_object()) return {};
  if (policy.contains("callable") && policy.at("callable").is_boolean() && !policy.at("callable").get<bool>())
    return {403, warning_text(service, Warning::not_callable_in_private_call)};
  std::vector<std::string> allowed;
  if (policy.contains("incoming_from")) allowed = policy.at("incoming_from").get<std::vector<std::string>>();
  const bool any = policy.contains("incoming_any") && policy.at("incoming_any").is_boolean() &&
                   policy.at("incoming_any").get<bool>();
  if (!allowed.empty() && !any && std::find(allowed.begin(), allowed.end(), caller) == allowed.end())
    return {403, warning_text(service, Warning::caller_not_permitted)};
  return {};
}

//------------------------------------------------------------------------------
// TS 24.484 clause 8.3.2.7: the call forwarding settings of a called user, as the CMS serves them in its
// <private-call> policy: <allow-call-forwarding> of the <ruleset> ("allow_forwarding") and, in the <anyExt> of
// <OnNetwork>, <call-forwarding-on> ("forwarding_on"), <call-forwarding-condition> ("forwarding_condition"),
// <call-forwarding-target> ("forwarding_target"), <forward-to-functional-alias> ("forward_to_functional_alias") and
// <call-forwarding-no-answer-timeout> ("forward_no_answer_timeout_ms").
struct CallForwarding {
  std::string condition; // "immediate" or "no-answer"
  std::string target;    // an MCPTT ID, or a functional alias with to_functional_alias
  bool to_functional_alias = false;
  unsigned no_answer_timeout_ms = 20000; // TNP1: 20 s without <call-forwarding-no-answer-timeout> (clause B.2.2)
};

//------------------------------------------------------------------------------
// TS 24.379 clause 11.1.1.3.2 steps 4 and 6 and clause 6.3.2.5 conditions 1) to 3): the called user's call
// forwarding applies when <allow-call-forwarding> and <call-forwarding-on> are "true" (absent is "false", TS 24.484
// tables 8.3.2.7-52 and 8.3.2.7-53) and <call-forwarding-condition> is "immediate" or "no-answer", the two values of
// TS 24.484 clause 8.3.2.7. Without a <call-forwarding-target> there is nothing to forward to.
inline std::optional<CallForwarding> call_forwarding_of(const nlohmann::json &policy) {
  if (!private_policy_flag(policy, "allow_forwarding") || !private_policy_flag(policy, "forwarding_on"))
    return std::nullopt;
  const auto text = [&](const char *key) {
    return policy.contains(key) && policy.at(key).is_string() ? policy.at(key).get<std::string>() : std::string{};
  };
  CallForwarding out;
  out.condition = text("forwarding_condition");
  out.target = text("forwarding_target");
  if ((out.condition != "immediate" && out.condition != "no-answer") || out.target.empty()) return std::nullopt;
  out.to_functional_alias = private_policy_flag(policy, "forward_to_functional_alias");
  if (const auto timeout = policy.find("forward_no_answer_timeout_ms");
      timeout != policy.end() && timeout->is_number_integer() && timeout->get<long long>() > 0)
    out.no_answer_timeout_ms = timeout->get<unsigned>();
  return out;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 11.1.1.3.2 step 4 a): a call to a user with immediate forwarding whose <forwarding-immediate-list>
// exists and holds <max-immediate-forwardings> entries (the immediate forwardings already made, clause 11.1.1.2.1.1
// 14C) b)) has reached that maximum; step 6 a) and clause 6.3.2.5 1): a call to forward on no answer whose
// <forwarding-other-list> has an <entry> (a no-answer or manual forwarding already made, 14C) c)) is not forwarded
// again. Either is refused with 403 and warning 174.
inline bool forwardings_exceeded(const std::string &condition, const McpttInfo &info, unsigned max_immediate) {
  if (condition == "immediate")
    return info.forwarding_immediate_list && info.forwarding_immediate_list->size() >= max_immediate;
  return info.forwarding_other_list && !info.forwarding_other_list->empty();
}

//------------------------------------------------------------------------------
// The SIP INFO request of TS 24.379 clause 11.1.6.3.2.3 step 1) a) to c): its header fields and body parts.
struct InfoRequest {
  std::vector<SipHeader> headers;
  std::vector<BodyPart> parts;
};

//------------------------------------------------------------------------------
// TS 24.379 clause 11.1.6.3.2.3 (the terminating participating function receives the controlling function's SIP BYE
// request for an ambient listening call of a user with a pre-established session): step 1) applies only "if the SIP
// BYE request contains an application/vnd.3gpp.mcptt-info+xml MIME body" (nothing otherwise); then the SIP INFO
// request (RFC 6086) has b) the Info-Package header field "g.3gpp.mcptt-info" (annex J.2.2.4) with the
// Content-Disposition "Info-Package" (annex J.2.2.7), and c) the contents of the BYE's MIME body: every part of the
// BYE is copied as it is, so that an XML signature over the MCPTT-Info (TS 24.379 clause 6.6.3) stays with it.
inline std::optional<InfoRequest> ambient_release_info(const std::vector<BodyPart> &bye_parts,
                                                       const ServiceProfile &service = mcptt_service) {
  if (std::none_of(bye_parts.begin(), bye_parts.end(),
                   [&](const BodyPart &part) { return part.content_type == service.info_mime; }))
    return std::nullopt;
  return InfoRequest{
      {{"Info-Package", std::string(service.feature_tag) + "-info"}, {"Content-Disposition", "Info-Package"}},
      bye_parts};
}

//------------------------------------------------------------------------------
// Whether the controlling function answers the caller of a call with one callee (a private call, not first-to-answer)
// with the callee's own failure response (its status and Warning) rather than 480 (Temporarily Unavailable):
//   - a private call: the callee's decline or busy outcome, 480, 486, 488 or 603 (other codes map to 480);
//   - an ambient listening call: any failure response of the callee's client. The participating and controlling
//     function procedures (TS 24.379 clauses 11.1.6.3.1.1, 11.1.6.3.2.1, 11.1.6.4.1, 11.1.6.4.2) have no busy
//     check of their own; the terminating client rejects when occupied (clause 11.1.6.2.1.2 1) a), 2) a) i): "an
//     appropriate reject code ... and warning texts"), and clause 11.1.6.4.2 "shall forward any other SIP response
//     that does not contain SDP ... along the signalling path to the originating network".
inline bool relay_callee_failure(bool ambient, int status) {
  if (ambient) return status >= 300;
  return status == 480 || status == 486 || status == 488 || status == 603;
}

//------------------------------------------------------------------------------
// Whether the server initiated release of an ambient listening call (TS 24.379 clause 11.1.6.4.3) gives the
// listened-to user's BYE the <release-reason> too. Clause 11.1.6.4.3 steps 3 and 4 only "generate a SIP BYE" towards
// the listened-to client and list the <release-reason> for the listening user's BYE; annex F.1.3 19) b) ii) defines
// "administrator-action" for any "ambient listening call ... released by an MCPTT administrator", and TS 37.579-2
// test 6.2.16 (table 6.2.16.3.3-7/-8: the SS BYE to the listened-to UE with <release-reason> "administrator-action")
// expects it. The listened-to client gives no indication either way (clause 11.1.6.2.1.4 2)). So: the
// administrator's release only; the other reasons stay on the listening user's BYE alone.
inline bool ambient_listened_to_release(std::string_view reason) { return reason == "administrator-action"; }

//------------------------------------------------------------------------------
// The MIME bodies of the callee's failure response that go with it to the caller (relay_callee_failure): for an
// ambient listening call every one but an SDP body (TS 24.379 clause 11.1.6.4.2: "shall forward any other SIP response
// that does not contain SDP, including any MIME bodies contained therein"); none for a private call (its status and
// Warning only, as before). An XML signature of the callee's bodies (TS 24.379 clause 6.6.3) is not passed on: it was
// checked on receipt, and the bodies are signed again for the caller (TS 33.180 clause 9.3).
inline std::vector<BodyPart> relayed_failure_parts(bool ambient, const std::vector<BodyPart> &parts) {
  std::vector<BodyPart> relayed;
  if (!ambient) return relayed;
  for (const auto &part : parts)
    if (part.content_type != "application/sdp" && !part.content_type.ends_with("-signed+xml")) relayed.push_back(part);
  return relayed;
}
} // namespace mcx
