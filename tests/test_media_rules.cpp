//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MCData server's decisions of src/mcdata/media_rules.hpp: a service authorisation that uploads a new CSK is not
// opened with the old one, the MSRP status of a standalone SDS over the media plane against its size limits
// (one-to-one and group), and the release that waits for the invited client's answer to a one-to-one FD, and the
// called functional alias passed on to the recipient of a one-to-one communication over the media plane.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.582 V19.0.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19).
#ifdef NDEBUG
#undef NDEBUG
#endif
#include "media_rules.hpp"

#include <cassert>
#include <iostream>
using namespace mcx;

//------------------------------------------------------------------------------
// TS 24.282 clause 7.3.3 steps 2 and 3 with TS 33.180 clause 9.2.1.3: a PUBLISH for poc-settings, or the client's
// REGISTER, that uploads a CSK is opened with that CSK; other requests (a one-to-one SDS carries its PCK in an
// application/mikey body, clause 9.2.2.2.1 step 2c) and an authorisation without upload are opened with the binding's.
static void Clause_7_3_3_CskUploadOpenedWithItsOwnCsk() {
  const std::vector<std::string_view> upload{"application/vnd.3gpp.mcdata-info+xml", "application/poc-settings+xml",
                                             "application/mikey"};
  const std::vector<std::string_view> renewal{"application/vnd.3gpp.mcdata-info+xml", "application/poc-settings+xml"};
  assert(uploads_csk("PUBLISH", "poc-settings", upload));
  assert(uploads_csk("REGISTER", "", upload));
  assert(!uploads_csk("PUBLISH", "poc-settings", renewal));
  assert(!uploads_csk("MESSAGE", "", upload));
  assert(!uploads_csk("PUBLISH", "presence", upload));
  assert(!uploads_csk("INVITE", "", upload));
}

//------------------------------------------------------------------------------
// TS 24.582 clause 6.3.1.3 steps 2a and 2b: the smaller of the group's two limits applies; an unset one (0) does not.
static void Clause_6_3_1_3_GroupLimitsBoth() {
  assert(tightest_limit(0, 0) == 0);
  assert(tightest_limit(500, 0) == 500);
  assert(tightest_limit(0, 400) == 400);
  assert(tightest_limit(500, 400) == 400);
  assert(tightest_limit(300, 400) == 300);
}

//------------------------------------------------------------------------------
// TS 24.582 clause 6.3.1.3 step 1: a standalone one-to-one SDS is held to <max-data-size-sds-bytes>; a one-to-one FD
// or SDS session over the media plane is not.
static void Clause_6_3_1_3_OneToOneLimit() {
  assert(one_to_one_sds_limit(false, false, 4096) == 4096);
  assert(one_to_one_sds_limit(false, false, 0) == 0);
  assert(one_to_one_sds_limit(true, false, 4096) == 0);
  assert(one_to_one_sds_limit(false, true, 4096) == 0);
}

//------------------------------------------------------------------------------
// TS 24.582 clause 6.3.1.3 steps 1 and 3: a standalone one-to-one SDS above <max-data-size-sds-bytes> is answered 403
// (and not forwarded), one at or below it 200, whatever the signalling plane limit, which a media plane SDS is not held
// to (TS 24.282 clause 9.2.1.1: the media plane carries an SDS above <max-payload-size-sds-cplane-bytes>).
static void Clause_6_3_1_3_OneToOneSendAnsweredByItsSize() {
  const auto limit = one_to_one_sds_limit(false, false, 4096);
  assert(standalone_sds_send_status(4097, limit) == msrp_forbidden);
  assert(standalone_sds_send_status(4096, limit) == msrp_ok);
  assert(standalone_sds_send_status(3000, limit) == msrp_ok); // above a 1000-byte signalling plane limit
  assert(standalone_sds_send_status(1u << 20, one_to_one_sds_limit(false, false, 0)) == msrp_ok);
  assert(standalone_sds_send_status(1u << 20, one_to_one_sds_limit(false, true, 4096)) == msrp_ok);
}

//------------------------------------------------------------------------------
// TS 24.582 clause 6.3.1.3 steps 3 and 4: a SEND above the limit is answered 403, one within it (or without a limit)
// 200.
static void Clause_6_3_1_3_SendAnsweredByItsSize() {
  assert(standalone_sds_send_status(401, 400) == msrp_forbidden);
  assert(standalone_sds_send_status(400, 400) == msrp_ok);
  assert(standalone_sds_send_status(10, 400) == msrp_ok);
  assert(standalone_sds_send_status(100000, 0) == msrp_ok);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 10.2.5.4.4: the invited leg of a one-to-one FD ending while the originator's INVITE waits for its
// final response does not release the communication; the originator leaving, or a leg ending once it is answered,
// does.
static void Clause_10_2_5_4_4_DeclineAnswersTheOriginator() {
  assert(release_waits_for_answer(false, true));
  assert(!release_waits_for_answer(true, true));
  assert(!release_waits_for_answer(false, false));
  assert(!release_waits_for_answer(true, false));
}

//------------------------------------------------------------------------------
// Runs every test; an assert ends the program on the first failure.
//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.3.4.4 step 6a1 and 9.2.3.2.3 step 3: after the 300 (Multiple Choices) for a functional alias,
// the originator's INVITE to the selected user names the alias in <called-functional-alias-URI>; the recipient is told
// it (the called alias of its delivery). A one-to-one request that names no alias tells the recipient none.
static void Clause_9_2_3_4_4_CalledAliasReachesTheSelectedUser() {
  const auto aliases = one_to_one_called_alias("sip:client-c@mcx.test", "sip:patrol-car-12.fa@mcx.test");
  assert(aliases.size() == 1 && aliases.at("sip:client-c@mcx.test") == "sip:patrol-car-12.fa@mcx.test");
  assert(one_to_one_called_alias("sip:client-c@mcx.test", "").empty());
  assert(one_to_one_called_alias("", "sip:patrol-car-12.fa@mcx.test").empty());
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 21.2.5A.1 and 21.3.1 for a file sent over the media plane (clause 10.2.5): its copy is deposited
// under the media type of its file-selector (RFC 5547 section 6) and with its name in the Content-Disposition of its
// payload part (OMA NMS clause 6.1.5); the controlling function hands a copy over to a participating function up to
// max_store_copy_bytes.
static void Clause_21_3_1_MediaPlaneFileCopy() {
  assert(file_selector_type("name:\"plan.txt\" type:text/plain size:42 hash:sha-256:AB:CD") == "text/plain");
  assert(file_selector_type("name:\"type:x/y\" size:42") == "application/octet-stream");
  assert(file_selector_type("type:image/png;q=1 size:1") == "image/png");
  assert(file_selector_type("size:42") == "application/octet-stream");
  assert(file_selector_type("type:bad size:42") == "application/octet-stream");
  assert(file_selector_type("") == "application/octet-stream");
  assert(attachment_disposition("") == "form-data; name=\"attachments\"");
  assert(attachment_disposition("plan.txt") == "form-data; name=\"attachments\"; filename=\"plan.txt\"");
  assert(attachment_disposition("a\"b\\c\r\nd") == "form-data; name=\"attachments\"; filename=\"abcd\"");
  assert(store_copy_fits(0) && store_copy_fits(max_store_copy_bytes) && !store_copy_fits(max_store_copy_bytes + 1));
  assert(std::string_view(store_copy_mime) != "application/vnd.3gpp.mcdata-info+xml");
}

//------------------------------------------------------------------------------
// TS 24.282 clause 6.3.7.1.1: the re-INVITE to the other participants passes the emergency alert of a group upgrade on
// (3) c): <alert-ind> "true" when authorised, else "false"), marks the upgrade from imminent peril (3) d)), and on an
// authorised cancellation of the alert copies <alert-ind> "false" and <originated-by> (4) b) ii)).
static void Clause_6_3_7_1_1_GroupUpgradeRelaysTheAlert() {
  auto relay = group_emergency_relay(true, false, true, true, true, true);
  assert(relay.emergency == true && relay.alert == true && relay.alert_details && !relay.imminent_peril);
  relay = group_emergency_relay(true, false, true, false, true, true);
  assert(relay.emergency == true && relay.alert == false && !relay.alert_details);
  relay = group_emergency_relay(true, true, std::nullopt, true, true, true);
  assert(relay.alert == false && relay.imminent_peril == false);
  relay = group_emergency_relay(false, false, false, true, true, true);
  assert(relay.emergency == false && relay.alert == false && relay.originated_by);
  relay = group_emergency_relay(false, false, false, true, true, false);
  assert(relay.emergency == false && !relay.alert && !relay.originated_by);
  relay = group_emergency_relay(false, false, std::nullopt, true, true, true);
  assert(relay.emergency == false && !relay.alert && !relay.originated_by);
  relay = group_emergency_relay(false, false, false, true, false, true);
  assert(!relay.emergency && !relay.alert);
}

//------------------------------------------------------------------------------
// RFC 4028 sections 9 and 10: the refresher's re-INVITE without an MCData-Info body refreshes the session (it was
// answered 403 "199 expected MIME bodies", and the session expired: suite D.13.1 step 5 on the real lab).
static void Rfc_4028_RefreshReinviteIsNotAPriorityChange() {
  assert(reinvite_kind(false) == ReinviteKind::refresh);
  assert(reinvite_kind(true) == ReinviteKind::priority);
}

//------------------------------------------------------------------------------
// RFC 4145 section 4.1 with TS 24.582 clauses 6.1.1.2.1 2)b) and 12: this function connects (the lab hooks msrp-active,
// msrp-active-pre) only to an offer that listens; over TLS exactly when the offer is msrps, which needs a certificate.
static void Rfc_4145_AnswerSetupAndTransport() {
  auto plan = msrp_answer_plan("actpass", 40000, false, false, false);
  assert(!plan.refused && plan.setup == "passive" && !plan.tls);
  plan = msrp_answer_plan("actpass", 40000, false, false, true);
  assert(!plan.refused && plan.setup == "active" && !plan.tls);
  plan = msrp_answer_plan("actpass", 40000, true, true, true);
  assert(!plan.refused && plan.setup == "active" && plan.tls);
  plan = msrp_answer_plan("actpass", 40000, true, true, false);
  assert(!plan.refused && plan.setup == "passive" && plan.tls);
  // an offerer that only connects is listened for, the hook notwithstanding
  plan = msrp_answer_plan("active", 9, false, false, true);
  assert(!plan.refused && plan.setup == "passive");
  plan = msrp_answer_plan("actpass", 9, false, false, true); // RFC 6544 section 4.5: port 9, nothing listening
  assert(!plan.refused && plan.setup == "passive");
  plan = msrp_answer_plan("passive", 40000, false, true, false);
  assert(plan.refused);
  plan = msrp_answer_plan("actpass", 40000, true, false, false); // msrps without a certificate
  assert(plan.refused && plan.reason.find("TLS") != std::string::npos);
}

int main() {
  Rfc_4145_AnswerSetupAndTransport();
  Clause_21_3_1_MediaPlaneFileCopy();
  Rfc_4028_RefreshReinviteIsNotAPriorityChange();
  Clause_6_3_7_1_1_GroupUpgradeRelaysTheAlert();
  Clause_9_2_3_4_4_CalledAliasReachesTheSelectedUser();
  Clause_7_3_3_CskUploadOpenedWithItsOwnCsk();
  Clause_6_3_1_3_GroupLimitsBoth();
  Clause_6_3_1_3_SendAnsweredByItsSize();
  Clause_6_3_1_3_OneToOneLimit();
  Clause_6_3_1_3_OneToOneSendAnsweredByItsSize();
  Clause_10_2_5_4_4_DeclineAnswersTheOriginator();
  std::cout << "media rules: all tests passed\n";
  return 0;
}
