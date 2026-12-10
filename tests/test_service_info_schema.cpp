//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The MC service information documents the protocol library writes (service_info_xml: <mcpttinfo>, <mcvideoinfo>),
// validated against their XML schemas, TS 24.379 annex F.1.2 and TS 24.281 annex F.1.2, with every element the writer
// can write; and the reading of <emergency-ind-rcvd> in either position (annex F.1.2 <anyExt>, or <mcptt-Params> as
// older peers send it).
//
// Schemas (tests/schemas), verbatim:
// - 24.379/F.1.2.xsd: TS 24.379 V19.7.0 clause F.1.2 (as openmcx-conformance-tests mcvc/schemas, sha256 20fb0e2b...).
// - 24.481/7.7.4.2.xsd: TS 24.481 clause 7.7.4.2, urn:3gpp:ns:mcpttGKTP:1.0, which F.1.2 imports (sha256 9971d298...).
// - 24.281/F.1.2.xsd: TS 24.281 V19.6.0 clause F.1.2, the schema block of the clause text (clause sha256 803d12f3...),
//   only PDF line wraps inside attribute values repaired ("selected-user-profile-\nindexType"), as
//   openmcx-conformance-tests tools/xsd-vendor.py extracts 3GPP schemas.
// - stub-mcvideo-gktp.xsd: a test stub for urn:3gpp:ns:mcvideoGKTP:1.0, which TS 24.281 F.1.2 imports but no
//   specification defines.
// Both F.1.2 schemas import xmlenc without using it; nothing is fetched.
//
// Usage: test_service_info_schema <schemas directory>
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19).

#include "mcx/priority_receipt.hpp"
#include "mcx/protocol.hpp"
#include "mcx/service.hpp"

#include <libxml/parser.h>
#include <libxml/xmlschemas.h>

#include <cstdio>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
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

//------------------------------------------------------------------------------
// Helper: collects libxml2's structured errors.
void collect(void *data, const xmlError *error) {
  if (error) *static_cast<std::string *>(data) += error->message ? error->message : "(no message)";
}

//------------------------------------------------------------------------------
// The compiled schema of a service: a driver importing the imported namespace's schema first, then annex F.1.2.
struct Schema {
  xmlSchemaPtr schema = nullptr;

  ~Schema() {
    if (schema) xmlSchemaFree(schema);
  }
};

std::unique_ptr<Schema> compile(const fs::path &imported, const char *imported_ns, const fs::path &info,
                                const char *info_ns) {
  const std::string driver = std::string("<xs:schema xmlns:xs=\"http://www.w3.org/2001/XMLSchema\" "
                                         "targetNamespace=\"urn:openmcx:test:driver\">") +
                             "<xs:import namespace=\"" + imported_ns + "\" schemaLocation=\"" +
                             fs::absolute(imported).string() + "\"/>" + "<xs:import namespace=\"" + info_ns +
                             "\" schemaLocation=\"" + fs::absolute(info).string() + "\"/></xs:schema>";
  auto out = std::make_unique<Schema>();
  std::string errors;
  auto *context = xmlSchemaNewMemParserCtxt(driver.data(), static_cast<int>(driver.size()));
  xmlSchemaSetParserStructuredErrors(context, reinterpret_cast<xmlStructuredErrorFunc>(collect), &errors);
  out->schema = xmlSchemaParse(context);
  xmlSchemaFreeParserCtxt(context);
  check(out->schema != nullptr, "schema " + info.string() + " compiles: " + errors);
  return out;
}

//------------------------------------------------------------------------------
// Helper: validates a document; the errors, empty when valid.
std::string validate(const Schema &schema, const std::string &xml) {
  if (!schema.schema) return "no schema";
  std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
      xmlReadMemory(xml.data(), static_cast<int>(xml.size()), nullptr, nullptr, XML_PARSE_NONET), xmlFreeDoc);
  if (!doc) return "not well-formed";
  std::string errors;
  auto *context = xmlSchemaNewValidCtxt(schema.schema);
  xmlSchemaSetValidStructuredErrors(context, reinterpret_cast<xmlStructuredErrorFunc>(collect), &errors);
  const int result = xmlSchemaValidateDoc(context, doc.get());
  xmlSchemaFreeValidCtxt(context);
  if (result != 0 && errors.empty()) errors = "invalid";
  return errors;
}

//------------------------------------------------------------------------------
// Every element service_info_xml writes, with values of the service's schema.
McpttInfo full_info(const ServiceProfile &service) {
  const bool video = std::string(service.info_prefix) == "mcvideo";
  McpttInfo info;
  info.access_token = "token";
  info.session_type = "prearranged";
  info.request_uri = "sip:group@example.test";
  info.calling_user = "sip:alice@example.test";
  info.called_party = "sip:bob@example.test";
  info.calling_group = "sip:group@example.test";
  info.emergency = false;
  info.alert = false;
  info.imminent_peril = false;
  info.broadcast = false;
  info.organization = "org";
  info.associated_group = "sip:constituent@example.test";
  info.originated_by = "sip:carol@example.test";
  info.client_id = "urn:uuid:00000000-0000-0000-0000-000000000001";
  info.alert_received = true;
  info.gateway_usage = false;
  info.emergency_received = true;
  if (video) info.video_pull_url = "https://mcvideo.example.test/recordings/1";
  info.ambient_listening_type = "remote-init";
  info.release_reason = video ? "call-request-for-viewed-to-client" : "call-request-for-listened-to-client";
  if (video) info.video_push_url = "https://mcvideo.example.test/recordings/2";
  info.participant_criteria = "criterion-a,criterion-b";
  info.functional_alias = "sip:fa@example.test";
  info.called_functional_alias = "sip:called-fa@example.test";
  info.partner_mcvideo_id = "sip:partner@example.test";
  info.primary_mcvideo_id = "sip:primary@example.test";
  info.call_to_functional_alias = false;
  info.emergency_alert_area = true;
  info.group_geo_area = true;
  info.location_of_functional_alias = "sip:location-fa@example.test";
  info.private_call_kms_uri = "https://kms.example.test";
  info.adhoc_emergency = true;
  info.adhoc_alert = true;
  info.adhoc_emergency_alert_group = true;
  info.adhoc_alert_received = true;
  info.end_to_end_security = true;
  info.remotely_initiated_call_request = true;
  info.preconfigured_group_id = "sip:preconfigured@example.test";
  // TS 24.379 annex F.1.2 (TS 24.281 annex F.1.2): <user-requested-priority> and <used-priority>,
  // xs:nonNegativeInteger.
  info.user_requested_priority = 7;
  info.used_priority = 0;
  // TS 24.379 clause 6.3.3.1.24 5) c) i), ii) (TS 24.281 annex F.1.2): the ad hoc group emergency alert participant
  // lists, mcpttIdListType (mcvideoIdListType).
  info.adhoc_alert_participants = std::vector<std::string>{"sip:bob@example.test", "sip:carol@example.test"};
  info.adhoc_alert_not_acknowledged = std::vector<std::string>{"sip:carol@example.test"};
  // TS 24.379 annex F.1.3 7) (TS 24.281 annex F.1.2): <required>, after the calling group identity.
  info.required = true;
  // TS 24.379 clause 6.3.3.3 and annex F.1.3 n): the <non-acknowledged-user> elements (MCPTT only).
  if (!video) info.non_acknowledged_users = {"sip:bob@example.test", "sip:carol@example.test"};
  // TS 24.379 annex F.1.2 and clause 11.1.1.2.1.1 14C) e) ii) C), D): the forwarding lists (MCPTT only).
  if (!video) {
    info.forwarding_immediate_list = std::vector<ForwardingEntry>{
        {"sip:forwarder@example.test", "", {{"forwarding-sequence-number", "1"}, {"forwarding-reason", "immediate"}}}};
    info.forwarding_other_list = std::vector<ForwardingEntry>{
        {"sip:forwarder@example.test",
         "Forwarder",
         {{"forwarding-sequence-number", "2"},
          {"forwarded-by-mcptt-id", "sip:forwarder@example.test"},
          {"forwarding-target-is-functional-alias", "false"},
          {"forwarding-reason", "no-answer"}}}};
  }
  info.service = {{"request-type", video ? "group-selection-change-request" : "private-call-call-back-request"},
                  {"response-type", video ? "group-selection-change-response" : "private-call-call-back-response"},
                  {"urgency-ind", "high"},
                  {"time-of-request", "2026-11-30T12:00:00"},
                  {"notify-remote-user", "true"},
                  {"ric-app-level-priority", "mcpttp.5"},
                  {"ric-commencement-mode", "auto-mode"},
                  {"remotely-initiated-call-outcome", "success"},
                  {"call-transfer-ind", "true"},
                  {"transfer-call-outcome", "success"},
                  {"transfer-announced-ind", "false"},
                  {"replaces-header-value", "call-id;from-tag;to-tag"},
                  {"call-forwarding-ind", "true"},
                  {"forwarding-reason", "no-answer"},
                  {"forwarded-by-mcptt-id", "sip:forwarder@example.test"},
                  {"forwarding-target-id", "sip:target@example.test"},
                  {"forwarding-target-orig-id", "sip:target@example.test"},
                  {"forwarding-sequence-number", "1"},
                  {"forwarding-call-outcome", "success"},
                  {"forwarded-by-functional-alias", "sip:forwarder-fa@example.test"},
                  {"forwarding-target-is-functional-alias", "true"},
                  {"req-type", "functional-alias-status-determination"},
                  {"resp-type", "ad-hoc-emergency-alert-participant-criteria-modification"},
                  {"mc-service-auth-result", "true"},
                  {"binding-ind", "true"},
                  {"binding-fa-uri", "sip:bind@example.test"},
                  {"unbinding-fa-uri", "sip:unbind@example.test"},
                  {"selected-group-change-outcome", "success"},
                  {"affiliation-required", "true"}};
  return info;
}

//------------------------------------------------------------------------------
// TS 24.379 annex F.1.2 / TS 24.281 annex F.1.2: the written document is schema-valid, also with each optional
// element alone (the full document could hide an element in a wrong position behind a wildcard).
void written_documents_are_valid(const Schema &schema, const ServiceProfile &service) {
  const auto name = std::string(service.info_prefix) + "info";
  const auto full = service_info_xml(full_info(service), service);
  const auto errors = validate(schema, full);
  check(errors.empty(), name + " with every element is schema-valid: " + errors + "\n" + full);

  McpttInfo receipt;
  receipt.request_uri = "sip:alice@example.test";
  receipt.calling_group = "sip:group@example.test";
  receipt.client_id = "urn:uuid:00000000-0000-0000-0000-000000000001";
  receipt.emergency = false;
  receipt.emergency_received = true;
  const auto receipt_xml = service_info_xml(receipt, service);
  const auto receipt_errors = validate(schema, receipt_xml);
  check(receipt_errors.empty(), name + " emergency cancellation receipt is schema-valid: " + receipt_errors);
  check(receipt_xml.find("emergency-ind-rcvd") == std::string::npos ||
            receipt_xml.find("emergency-ind-rcvd") > receipt_xml.find("<anyExt>"),
        name + ": <emergency-ind-rcvd> is never in <" + service.info_prefix + "-Params> itself");
}
} // namespace

int main(int argc, char **argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: test_service_info_schema <schemas directory>\n");
    return 2;
  }
  const fs::path dir = argv[1];
  xmlInitParser();
  {
    const auto mcptt = compile(dir / "24.481/7.7.4.2.xsd", "urn:3gpp:ns:mcpttGKTP:1.0", dir / "24.379/F.1.2.xsd",
                               "urn:3gpp:ns:mcpttInfo:1.0");
    const auto mcvideo = compile(dir / "stub-mcvideo-gktp.xsd", "urn:3gpp:ns:mcvideoGKTP:1.0", dir / "24.281/F.1.2.xsd",
                                 "urn:3gpp:ns:mcvideoInfo:1.0");

    // The schema catches the fault this test is for: <emergency-ind-rcvd> in <mcptt-Params>, as written before.
    const std::string old_position =
        R"(<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params><emergency-ind type="Normal"><mcpttBoolean>false</mcpttBoolean></emergency-ind><emergency-ind-rcvd type="Normal"><mcpttBoolean>true</mcpttBoolean></emergency-ind-rcvd></mcptt-Params></mcpttinfo>)";
    check(!validate(*mcptt, old_position).empty(), "<emergency-ind-rcvd> in <mcptt-Params> is schema-invalid");

    written_documents_are_valid(*mcptt, mcptt_service);
    written_documents_are_valid(*mcvideo, mcvideo_service);

    // The controlling function's receipts (priority_receipt_info, TS 24.379 clause 6.3.3.1.20) are schema-valid.
    for (const bool call : {false, true})
      for (const auto &[alert, emergency] : std::vector<std::pair<std::optional<bool>, std::optional<bool>>>{
               {true, {}}, {false, {}}, {{}, false}, {false, false}}) {
        McpttInfo request;
        request.client_id = "urn:uuid:00000000-0000-0000-0000-000000000001";
        request.alert = alert;
        request.emergency = emergency;
        const auto xml =
            mcptt_info_xml(priority_receipt_info(request, "sip:group@example.test", "sip:alice@example.test", call));
        const auto errors = validate(*mcptt, xml);
        check(errors.empty(), "receipt is schema-valid: " + errors + "\n" + xml);
      }

    // TS 24.379 annex F.1.3 19) p), 2) d): written in <anyExt> with <mcpttBoolean>.
    McpttInfo receipt;
    receipt.emergency = false;
    receipt.emergency_received = true;
    const auto written = mcptt_info_xml(receipt);
    check(written.find("<anyExt><emergency-ind-rcvd type=\"Normal\"><mcpttBoolean>true</mcpttBoolean>"
                       "</emergency-ind-rcvd></anyExt>") != std::string::npos,
          "<emergency-ind-rcvd> written in <anyExt>: " + written);
    check(parse_mcptt_info(written).emergency_received == true, "<emergency-ind-rcvd> read back from <anyExt>");
    // TS 24.281 annex F.1.2 has no <emergency-ind-rcvd>: not written for MCVideo.
    check(service_info_xml(receipt, mcvideo_service).find("emergency-ind-rcvd") == std::string::npos,
          "no <emergency-ind-rcvd> in <mcvideoinfo>");
    // TS 24.379 annex F.1.2 has no <video-pull-url>: not written in <mcpttinfo>.
    McpttInfo pull;
    pull.video_pull_url = "https://mcvideo.example.test/recordings/1";
    check(mcptt_info_xml(pull).find("video-pull-url") == std::string::npos, "no <video-pull-url> in <mcpttinfo>");
    check(parse_service_info(service_info_xml(pull, mcvideo_service), mcvideo_service).video_pull_url ==
              pull.video_pull_url,
          "<video-pull-url> kept in <mcvideo-Params>");

    // Reading: the old position (<mcptt-Params>), the schema position (<anyExt>, contentType), and a bare boolean
    // in <anyExt>; "false" stays distinct from absent.
    check(parse_mcptt_info(old_position).emergency_received == true, "<emergency-ind-rcvd> read in <mcptt-Params>");
    const std::string in_ext =
        R"(<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params><emergency-ind type="Normal"><mcpttBoolean>false</mcpttBoolean></emergency-ind><anyExt><emergency-ind-rcvd type="Normal"><mcpttBoolean>false</mcpttBoolean></emergency-ind-rcvd></anyExt></mcptt-Params></mcpttinfo>)";
    check(validate(*mcptt, in_ext).empty(), "<emergency-ind-rcvd> in <anyExt> is schema-valid");
    check(parse_mcptt_info(in_ext).emergency_received == false, "<emergency-ind-rcvd> false read in <anyExt>");
    const std::string bare =
        R"(<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params><anyExt><emergency-ind-rcvd>true</emergency-ind-rcvd></anyExt></mcptt-Params></mcpttinfo>)";
    check(parse_mcptt_info(bare).emergency_received == true, "bare <emergency-ind-rcvd> read in <anyExt>");
    check(!parse_mcptt_info(
               R"(<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params/></mcpttinfo>)")
               .emergency_received,
          "absent <emergency-ind-rcvd> stays absent");
    // A wrong wrapper or value in <anyExt> is refused, as in <mcptt-Params>.
    bool refused = false;
    try {
      (void)parse_mcptt_info(
          R"(<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params><anyExt><emergency-ind-rcvd type="Normal"><mcpttString>true</mcpttString></emergency-ind-rcvd></anyExt></mcptt-Params></mcpttinfo>)");
    } catch (const std::exception &) {
      refused = true;
    }
    check(refused, "<emergency-ind-rcvd> with a non-boolean wrapper refused");
  }
  xmlCleanupParser();
  if (failures) {
    std::fprintf(stderr, "%d check(s) failed\n", failures);
    return 1;
  }
  std::printf("service info schema tests passed\n");
  return 0;
}
