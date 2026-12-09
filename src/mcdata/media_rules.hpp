//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

#pragma once
// Decisions of the MCData server on service authorisation and the media plane, header only so that they are unit
// tested without the server: the request that uploads a new CSK, the size limits of a standalone SDS over MSRP
// (one-to-one and group) and their check, and the one-to-one file distribution whose originator waits for the
// recipient's answer, the functional alias a one-to-one communication over the media plane called, and the copy of a
// file sent over the media plane kept in the MCData message store.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.582 V19.0.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19), RFC 4975.
#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace mcx {

// RFC 4975 section 7.3: the MSRP status of a refused SEND (TS 24.582 clause 6.3.1.3 step 3: "the error code 403").
constexpr unsigned msrp_ok = 200;
constexpr unsigned msrp_forbidden = 403;

//------------------------------------------------------------------------------
// TS 24.282 clause 7.3.3 steps 2 and 3 (clause 7.2.2 steps 3 and 4) with TS 33.180 clause 9.2.1.3: a service
// authorisation (a SIP PUBLISH for poc-settings, or the client's REGISTER that a third-party REGISTER carries, clause
// 7.3.2) with a CSK upload (an application/mikey body) is protected with the CSK it uploads. It is opened with that CSK
// when the upload is accepted (authorise_csk), never with the CSK of an earlier binding of the same identity: a client
// that restarted without logging off uploads a new CSK, and the old one cannot open its request.
inline bool uploads_csk(std::string_view method, std::string_view event,
                        const std::vector<std::string_view> &content_types) {
  const bool authorisation = method == "REGISTER" || (method == "PUBLISH" && event == "poc-settings");
  return authorisation &&
         std::ranges::find(content_types, std::string_view("application/mikey")) != content_types.end();
}

//------------------------------------------------------------------------------
// TS 24.582 clause 6.3.1.3 steps 2a and 2b: a group SDS over the media plane is held to both group limits,
// <mcdata-max-data-in-single-request> and <mcdata-on-network-max-data-size-for-SDS>: the smaller of those set (0:
// none set).
inline std::uint64_t tightest_limit(std::uint64_t first, std::uint64_t second) {
  if (!first) return second;
  if (!second) return first;
  return std::min(first, second);
}

//------------------------------------------------------------------------------
// TS 24.582 clause 6.3.1.3 step 1 (TS 24.282 clause 11.1 step 3): a standalone one-to-one SDS over the media plane is
// held to <max-data-size-sds-bytes> of the MCData service configuration document (TS 24.484); a one-to-one FD or SDS
// session is not a standalone SDS and has no such limit on its SENDs (0: none).
inline std::uint64_t one_to_one_sds_limit(bool file_request, bool session, std::uint64_t max_data_size_sds) {
  return file_request || session ? 0 : max_data_size_sds;
}

//------------------------------------------------------------------------------
// TS 24.582 clause 6.3.1.3 steps 1 to 4: the MSRP status of the SEND of a standalone SDS over the media plane: 403
// above its limit (step 1: <max-data-size-sds-bytes> one-to-one; step 2: the group's), and the procedure stops; else
// 200 (OK) and the message is forwarded. A limit of 0 is none.
inline unsigned standalone_sds_send_status(std::uint64_t payload_bytes, std::uint64_t limit) {
  return limit && payload_bytes > limit ? msrp_forbidden : msrp_ok;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 10.2.5.4.4: the originator of a one-to-one FD over the media plane is answered with the invited
// client's final response. When the invited client's leg ends (it declined, 480 with its warning), the originator's
// INVITE is still unanswered: the communication is not released then (TS 24.282 clause 13.2.2.2.4, "only one
// participant left"), which would end the INVITE with 487 and lose the refusal; the refusal answers it instead.
inline bool release_waits_for_answer(bool leaving_is_originator, bool originator_awaits_answer) {
  return !leaving_is_originator && originator_awaits_answer;
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.3.4.4 step 6a1, 9.2.4.4.4 and 10.2.5.4.4 step 8a1: a one-to-one SDS or FD over the media plane
// to a functional alias is redirected with 300 (Multiple Choices) to a user that activated it; the originator then
// invites that user with the alias in <called-functional-alias-URI> (clauses 9.2.3.2.3 step 3, 9.2.4.2.3 step 3 and
// 10.2.5.2.3 step 3). The recipient is told which alias was called, as on the signalling plane (clause 9.2.2.4.2 step
// 6A b-ii-D: the element reaches the recipient), in IP connectivity and in an ad hoc group communication (clause
// 24.4.2.2 step 15b-iv): the called alias per recipient (media_deliver), none when the request names none.
inline std::map<std::string, std::string> one_to_one_called_alias(const std::string &recipient,
                                                                  const std::string &called_alias) {
  if (recipient.empty() || called_alias.empty()) return {};
  return {{recipient, called_alias}};
}

//------------------------------------------------------------------------------
// TS 24.282 clause 21.3.1 with separate MCData functions: the controlling function, which holds the MSRP media, hands
// the copy of a communication over the media plane to the participating function of each user in one SIP MESSAGE
// request (message_store.cpp, hand_over_copy), which a SIP connection carries up to a size: a larger copy (a file)
// is not handed over.
constexpr std::uint64_t max_store_copy_bytes = 4U * 1024U * 1024U;

// The OpenMCX body that marks that SIP MESSAGE request as a copy to store, not a request to deliver: a JSON object
// with the "direction" of the copy ("In" or "Out") and the "file_name" and "file_type" of its file.
inline constexpr const char *store_copy_mime = "application/vnd.openmcx.mcdata-msgstore-copy+json";

inline bool store_copy_fits(std::uint64_t bytes) { return bytes <= max_store_copy_bytes; }

//------------------------------------------------------------------------------
// RFC 5547 section 6: the "type" of a file-selector (the media type of the file offered over the media plane, TS
// 24.282 clause 10.2.5.2.1), without its parameters; "application/octet-stream" when the selector names none.
inline std::string file_selector_type(std::string_view selector) {
  for (std::size_t at = selector.find("type:"); at != std::string_view::npos; at = selector.find("type:", at + 1)) {
    if (at != 0 && selector[at - 1] != ' ') continue;
    auto value = selector.substr(at + 5);
    value = value.substr(0, value.find_first_of(" ;"));
    if (value.find('/') != std::string_view::npos && value.find('"') == std::string_view::npos)
      return std::string(value);
  }
  return "application/octet-stream";
}

//------------------------------------------------------------------------------
// OMA NMS clause 6.1.5 (TS 24.282 clause 21.2.5A.1): the Content-Disposition of a payload part of a deposited object,
// with the name of the file it holds (RFC 7578 section 4.2), from which the message store answers a FileName search
// (OMA NMS clause 6.8); the characters that would end the parameter are left out.
inline std::string attachment_disposition(std::string_view file_name) {
  std::string name;
  for (const char character : file_name)
    if (character != '"' && character != '\\' && static_cast<unsigned char>(character) >= 0x20 && character != 0x7f)
      name += character;
  return name.empty() ? "form-data; name=\"attachments\""
                      : "form-data; name=\"attachments\"; filename=\"" + name + "\"";
}

//------------------------------------------------------------------------------
// TS 24.282 clause 6.3.7.1.1: the priority indications of the controlling function's re-INVITE to the other
// participants of a group session when a participant raises or cancels the group's in-progress emergency state.
// Step 3 (the state is "true"): <emergency-ind> "true" (b); c) the emergency alert of the received request passed on
// (clause 6.3.7.1.3: <alert-ind> "true", <mc-org>, the location body) when it carried <alert-ind> "true" and the alert
// is authorised (clause 6.3.7.2.1), otherwise <alert-ind> "false"; d) <imminentperil-ind> "false" when the group was
// in the imminent peril state (an upgrade). Step 4 (the state is "false"): b) for an authorised cancellation (clause
// 6.3.7.2.3) <emergency-ind> "false", and ii) when the request also cancelled an alert (<alert-ind> "false") that the
// user may cancel (clause 6.3.7.2.2), <alert-ind> "false" and its <originated-by> copied.
struct GroupEmergencyRelay {
  std::optional<bool> emergency, imminent_peril, alert;
  bool alert_details = false; // clause 6.3.7.1.3 steps 2 to 4: <mc-org> and the location body
  bool originated_by = false; // step 4 b) ii) B): the received <originated-by> copied
};

inline GroupEmergencyRelay group_emergency_relay(bool state_emergency, bool imminent_was,
                                                 std::optional<bool> received_alert, bool alert_authorised,
                                                 bool cancel_authorised, bool alert_cancel_authorised) {
  GroupEmergencyRelay relay;
  if (state_emergency) {
    relay.emergency = true;
    relay.alert = received_alert == true && alert_authorised;
    relay.alert_details = *relay.alert;
    if (imminent_was) relay.imminent_peril = false;
    return relay;
  }
  if (!cancel_authorised) return relay;
  relay.emergency = false;
  if (received_alert == false && alert_cancel_authorised) {
    relay.alert = false;
    relay.originated_by = true;
  }
  return relay;
}

// A re-INVITE inside an established MCData media plane session: a session refresh (RFC 4028 sections 9 and 10: the
// refresher's re-INVITE, here without an MCData-Info body because it asks for no change, TS 24.282 clauses 6.2.7 and
// 6.2.8.4 put one in every priority change) is answered 200 (OK) with the session as it is; with an MCData-Info body it
// is a priority change (TS 24.282 clauses 6.3.7.1.1, 6.3.7.2.3).
enum class ReinviteKind { refresh, priority };

inline ReinviteKind reinvite_kind(bool has_info_body) {
  return has_info_body ? ReinviteKind::priority : ReinviteKind::refresh;
}

//------------------------------------------------------------------------------
// RFC 4145 section 4.1, RFC 6135 section 4 and RFC 4975 section 14 with TS 24.582 clauses 6.1.1.2.1 2), 6.1.2.2.1 2),
// 7.1.2.1 2) and 12: this function's MSRP end in its answer to a client's offer (an on-demand media-plane INVITE, or
// the INVITE of a pre-established session). An offer that would listen ("passive") is refused, both sides would; so is
// an msrps offer ("TCP/TLS/MSRP") when this function has no certificate. This function connects ("active") only when
// it wants to (the lab hooks msrp-active and msrp-active-pre) and the offer listens too ("actpass" on a real port: an
// "actpass" offer on port 9, RFC 6544 section 4.5, cannot be connected to); otherwise it listens ("passive"). The
// connection runs over TLS exactly when the offer asked for it: the answer keeps the offer's transport (RFC 3264
// section 6).
struct MsrpAnswerPlan {
  bool refused = false;
  std::string reason; // why it is refused
  std::string setup;  // "passive" or "active"
  bool tls = false;
};

inline MsrpAnswerPlan msrp_answer_plan(std::string_view offer_setup, std::uint16_t offer_port, bool offer_secure,
                                       bool tls_available, bool wants_to_connect) {
  MsrpAnswerPlan plan;
  if (offer_setup == "passive") {
    plan.refused = true;
    plan.reason = "an offer that listens: both sides would";
  } else if (offer_secure && !tls_available) {
    plan.refused = true;
    plan.reason = "an msrps offer and no TLS certificate for the media plane";
  }
  if (plan.refused) return plan;
  plan.tls = offer_secure;
  plan.setup =
      wants_to_connect && offer_setup == "actpass" && offer_port != 0 && offer_port != 9 ? "active" : "passive";
  return plan;
}

} // namespace mcx
