//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// SEAL location management documents: the client's configuration, location and history reports,
// subscriptions, requests and notifications (urn:3gpp:ns:sealLocationInfo:1.0).
//
// Specifications: TS 24.545 V19.4.0 (Rel-19), TS 23.434 (not kept locally).

#include "mcx/seal_location.hpp"

#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace mcx::seal;

namespace {
//------------------------------------------------------------------------------
// Fails the test, naming the source line, when condition is false (not assert: the tests are built with NDEBUG).
void check_at(bool condition, int line) {
  if (!condition) {
    throw std::runtime_error("check failed at line " + std::to_string(line));
  }
}
} // namespace

#define check(condition) check_at((condition), __LINE__)

//------------------------------------------------------------------------------
// TS 24.545 location management client and server documents: parsing, building and refusing
// malformed input.
static void run_tests() {
  // TS 24.545 clause 6.2.7.2 c): the notification channel's long poll is waited for whole, with room for the answer
  // (the location management server holds it at most 10 s and removes what it hands over).
  check(notification_wait_s > 0 && notification_wait_s <= 10);
  check(notification_poll_total_ms >= notification_wait_s * 1000L + 2000L);

  // TS 24.545 clause 6.2.2.3.1: the configuration a client reads.
  const auto config = parse_configuration(
      "<?xml version=\"1.0\"?><location-info xmlns=\"urn:3gpp:ns:sealLocationInfo:1.0\"><identity><VAL-user-id>"
      "<sealURI>sip:alice@mcx.test</sealURI></VAL-user-id></identity><configuration><location-information>"
      "<current-geographical-coordinate/></location-information><triggering-criteria><periodic-report "
      "trigger-id=\"periodic\">5"
      "</periodic-report></triggering-criteria><minimum-interval-length>1</minimum-interval-length></"
      "configuration><anyExt>"
      "<report-uri xmlns=\"urn:openmcx:ns:sealLocation:1.0\">https://lms:8443/r</report-uri>"
      "<history-uri "
      "xmlns=\"urn:openmcx:ns:sealLocation:1.0\">https://lms:8443/h</history-uri></anyExt></location-info>");
  check(config.periodic == 5 && config.minimum_interval == 1 && config.report_uri == "https://lms:8443/r" &&
        config.history_uri == "https://lms:8443/h");

  // A report and a history report carry the coordinate as <threebytes>, longitude first.
  const Fix fix{4473924, 93206, "2026-09-26T00:00:00Z", false, {}};
  // TS 24.545 clause 6.2.2.3.1 c) 2) ii) B): the other triggers of <triggering-criteria>, each with its trigger-id,
  // and the channel of the SLM-S's requests.
  const std::string head = "<?xml version=\"1.0\"?><location-info xmlns=\"urn:3gpp:ns:sealLocationInfo:1.0\">";
  const std::string corner = "<longitude><threebytes>93206</threebytes></longitude><latitude><threebytes>4473924"
                             "</threebytes></latitude>";
  const auto full = parse_configuration(
      head +
      "<configuration><location-information><current-serving-NCGI/><current-geographical-coordinate/>"
      "</location-information><triggering-criteria><cell-change><any-cell-change trigger-id=\"cell-any\"/>"
      "<enter-specific-cell trigger-id=\"cell-enter-1\">0010010000000000000000000000000001</enter-specific-cell>"
      "</cell-change><tracking-area-change><exit-specific-tracking-area trigger-id=\"ta-exit-1\">"
      "0010011111111111111111</exit-specific-tracking-area></tracking-area-change>"
      "<periodic-report trigger-id=\"periodic\">2</periodic-report>"
      "<travelled-distance trigger-id=\"distance\">500</travelled-distance><vertical-application-event>"
      "<location-configuration-received trigger-id=\"configuration-received\"/></vertical-application-event>"
      "<geographical-area-change><any-area-change trigger-id=\"area-any\"/><enter-specific-area "
      "trigger-id=\"area-enter\"><geographical-area><polygon-area><Corner>" +
      corner + "</Corner><Corner>" + corner + "</Corner><Corner>" + corner +
      "</Corner></polygon-area></geographical-area></enter-specific-area><exit-specific-area "
      "trigger-id=\"area-exit\"><geographical-area><ellipsoid-area><Center>" +
      corner +
      "</Center><Radius>800</Radius><OffsetAngle>0</OffsetAngle><IncludedAngle>179</IncludedAngle>"
      "</ellipsoid-area></geographical-area></exit-specific-area></geographical-area-change>"
      "</triggering-criteria><minimum-interval-length>1</minimum-interval-length></configuration><anyExt>"
      "<request-uri xmlns=\"urn:openmcx:ns:sealLocation:1.0\">https://lms:8443/q</request-uri></anyExt>"
      "</location-info>");
  using Kind = mcx::location::Trigger::Kind;
  const auto &triggers = full.reporting.triggers;
  const auto trigger = [&](const std::string &id) -> const mcx::location::Trigger & {
    for (const auto &entry : triggers)
      if (entry.id == id) return entry;
    throw std::runtime_error("no trigger " + id);
  };
  check(full.periodic == 2 && full.request_uri == "https://lms:8443/q" && triggers.size() == 9);
  check(full.reporting.non_emergency && full.reporting.non_emergency->coordinate &&
        full.reporting.non_emergency->serving_ncgi && full.reporting.non_emergency->minimum_interval == 1);
  check(trigger("cell-any").kind == Kind::AnyChange &&
        trigger("cell-any").dimension == mcx::location::Dimension::NrCell);
  check(trigger("cell-enter-1").kind == Kind::Enter &&
        trigger("cell-enter-1").value == "0010010000000000000000000000000001");
  check(trigger("ta-exit-1").kind == Kind::Exit &&
        trigger("ta-exit-1").dimension == mcx::location::Dimension::TrackingArea5G);
  check(trigger("distance").kind == Kind::Distance && trigger("distance").amount == 500);
  check(trigger("configuration-received").event == mcx::location::Event::LocationConfigurationReceived);
  check(trigger("area-any").kind == Kind::AnyArea && trigger("area-enter").area.polygon.size() == 3 &&
        trigger("area-enter").area.polygon[0].latitude == 4473924);
  check(trigger("area-exit").kind == Kind::ExitArea && trigger("area-exit").area.center &&
        trigger("area-exit").area.radius == 800 && trigger("area-exit").area.included_angle == 179);
  // The triggers drive the reporter of the MC location reporting: a cell change and the distance travelled fire.
  mcx::location::Reporter reporter;
  reporter.configure(full.reporting, 0);
  reporter.position(mcx::location::Point::at(48.0, 2.0), 0);
  reporter.radio(mcx::location::Dimension::NrCell, "0010010000000000000000000000000000", 0);
  reporter.radio(mcx::location::Dimension::NrCell, "0010010000000000000000000000000001", 0);
  reporter.position(mcx::location::Point::at(48.1, 2.1), 0);
  const auto due = reporter.poll(1500);
  check(due && due->location.serving_ncgi == "0010010000000000000000000000000001" && due->location.coordinate);
  for (const std::string id : {"cell-any", "cell-enter-1", "distance", "configuration-received"})
    check(std::find(due->triggers.begin(), due->triggers.end(), id) != due->triggers.end());
  // TS 24.545 clause 6.2.5.1: a configuration without child elements cancels.
  check(parse_configuration(head + "<configuration/></location-info>").reporting.cancels());
  // A trigger without its trigger-id is refused.
  bool no_id = false;
  try {
    (void)parse_configuration(head + "<configuration><triggering-criteria><travelled-distance>5"
                                     "</travelled-distance></triggering-criteria></configuration></location-info>");
  } catch (const std::runtime_error &) {
    no_id = true;
  }
  check(no_id);
  // TS 24.545 clause 6.2.2.2.2 c) 2): a report with each trigger met, the serving cell and, answering a request, its
  // request-id.
  Fix cell_fix = fix;
  cell_fix.ncgi = "0010010000000000000000000000000001";
  const auto answered = report_xml("sip:alice@mcx.test", {"cell-any", "distance"}, cell_fix, "r7");
  check(answered.find("<report report-id=\"r7\"><trigger-id>cell-any</trigger-id><trigger-id>distance</trigger-id>"
                      "<current-location><current-serving-NCGI><Ncgi>0010010000000000000000000000000001</Ncgi>"
                      "</current-serving-NCGI><current-geographical-coordinate>") != std::string::npos);
  // TS 24.545 clauses 6.2.3.1 and 6.2.5.1: what the SLM-S sends a client.
  const auto demand = parse_demand(head + "<requested-identity><VAL-user-id><sealURI>sip:bob@mcx.test</sealURI>"
                                          "</VAL-user-id></requested-identity><request request-id=\"r7\">"
                                          "<location-information><current-geographical-coordinate/>"
                                          "</location-information></request></location-info>");
  check(demand.kind == Demand::Kind::Request && demand.request_id == "r7" && demand.user == "sip:bob@mcx.test");
  const auto cancel = parse_demand(head + "<identity><VAL-user-id><sealURI>sip:bob@mcx.test</sealURI></VAL-user-id>"
                                          "</identity><configuration></configuration></location-info>");
  check(cancel.kind == Demand::Kind::Cancel && cancel.user == "sip:bob@mcx.test");
  for (const std::string bad : {head + "<request/></location-info>",
                                head + "<configuration><minimum-interval-length>1</minimum-interval-length>"
                                       "</configuration></location-info>"}) {
    bool refused = false;
    try {
      (void)parse_demand(bad);
    } catch (const std::runtime_error &) {
      refused = true;
    }
    check(refused);
  }
  // TS 24.545 clauses 6.2.4.1, 6.2.9.1 and 6.2.5.3: the requests of a user and of a server.
  check(report_request_xml("sip:alice@mcx.test", "sip:bob@mcx.test")
            .find("<requested-identity><VAL-user-id><sealURI>sip:bob@mcx.test</sealURI></VAL-user-id>"
                  "</requested-identity><report-request trigger-id=\"request\"><immediate-report-indicator>true") !=
        std::string::npos);
  mcx::location::Area arc;
  arc.center = mcx::location::Point::at(48.0, 2.0);
  arc.radius = 300;
  arc.included_angle = 179;
  check(area_query_xml("sip:mcptt@mcx.test", arc)
            .find("<location-based-query><ellipsoid-arc-area><Center><longitude><threebytes>") != std::string::npos);
  check(area_query_xml("sip:mcptt@mcx.test", trigger("area-enter").area)
            .find("<location-based-query><polygon-area><Corner><longitude><threebytes>93206") != std::string::npos);
  check(cancel_xml("sip:mcptt@mcx.test", "sip:bob@mcx.test")
            .find("<anyExt><VAL-user-id><sealURI>sip:bob@mcx.test</sealURI></VAL-user-id></anyExt><configuration/>") !=
        std::string::npos);
  const auto in_area = parse_answer(head + "<location-based-response><identities-list><VAL-user-id><sealURI>"
                                           "sip:bob@mcx.test</sealURI></VAL-user-id></identities-list>"
                                           "</location-based-response></location-info>");
  check(in_area.area_response && in_area.area_users == std::vector<std::string>{"sip:bob@mcx.test"});
  const auto with_cell =
      parse_answer(head +
                   "<reports><loc-info-report><VAL-user-id><sealURI>sip:bob@mcx.test</sealURI></VAL-user-id>"
                   "<latest-location><latest-serving-NCGI><Ncgi>0010010000000000000000000000000001</Ncgi>"
                   "</latest-serving-NCGI><latest-coordinate>" +
                   corner + "</latest-coordinate></latest-location></loc-info-report></reports></location-info>");
  check(with_cell.reports.size() == 1 && with_cell.reports[0].fix.ncgi == "0010010000000000000000000000000001" &&
        with_cell.reports[0].fix.longitude == 93206);
  const auto report = report_xml("sip:alice@mcx.test", "periodic", fix);
  check(report.find("<trigger-id>periodic</trigger-id>") != std::string::npos);
  check(
      report.find("<longitude><threebytes>93206</threebytes></longitude><latitude><threebytes>4473924</threebytes>") !=
      std::string::npos);
  const auto history = history_xml("history", {fix, fix});
  check(history.find("<anyExt><history-loc-result-report><subscription-identifier>history") != std::string::npos);

  // A subscription names the users, the interval and the duration.
  const auto sub = subscription_xml("sip:mcptt@mcx.test", {"sip:bob@mcx.test", "sip:erin@other.test"}, 2, 300);
  check(sub.find("<time-interval-length>2</time-interval-length><expiry-time>300</expiry-time>") != std::string::npos);
  check(unsubscription_xml("sip:mcptt@mcx.test", "7")
            .find("<subscription-identifier>7</subscription-identifier><expiry-time>0") != std::string::npos);
  check(request_xml("sip:mcptt@mcx.test", {"sip:bob@mcx.test"}, true).find("<history xmlns=") != std::string::npos);

  // A notification, with a history position marked.
  const auto answer = parse_answer(
      "<?xml version=\"1.0\"?><location-info "
      "xmlns=\"urn:3gpp:ns:sealLocationInfo:1.0\"><identity><VAL-user-id><sealURI>"
      "sip:mcptt@mcx.test</sealURI></VAL-user-id></identity><notification "
      "trigger-id=\"history\"><identities-list><VAL-user-id>"
      "<sealURI>sip:bob@mcx.test</sealURI></VAL-user-id></"
      "identities-list><reports><loc-info-report><VAL-user-id><sealURI>"
      "sip:bob@mcx.test</sealURI></VAL-user-id><latest-location><latest-coordinate><longitude><threebytes>93206</"
      "threebytes>"
      "</longitude><latitude><threebytes>4473924</threebytes></latitude></latest-coordinate></latest-location><anyExt>"
      "<timestamp>2026-09-26T00:00:00Z</timestamp><history xmlns=\"urn:openmcx:ns:sealLocation:1.0\"/></anyExt>"
      "</loc-info-report></reports><subscription-identifier>7</subscription-identifier></notification></"
      "location-info>");
  check(answer.notification && answer.trigger == "history" && answer.subscription == "7" && answer.users.size() == 1);
  check(answer.reports.size() == 1 && answer.reports[0].user == "sip:bob@mcx.test" &&
        answer.reports[0].fix.latitude == 4473924 && answer.reports[0].fix.history &&
        answer.reports[0].fix.timestamp == "2026-09-26T00:00:00Z");

  // A subscription's answer and its end.
  const auto accepted =
      parse_answer("<location-info xmlns=\"urn:3gpp:ns:sealLocationInfo:1.0\"><subscription-identifier>3"
                   "</subscription-identifier><expiry-time>300</expiry-time></location-info>");
  check(!accepted.notification && accepted.subscription == "3" && accepted.expiry == 300);

  // TS 24.545 clauses 6.2.6.2.1.1 p) and 6.2.6.2.1.2 d): over SIP the SLM-S answers with a <subscription>.
  const auto created = subscription_answer_xml("7", 300, {"sip:bob@mcx.test"});
  check(created.find("<subscription><identities-list><VAL-user-id><sealURI>sip:bob@mcx.test</sealURI></VAL-user-id>"
                     "</identities-list><subscription-identifier>7</subscription-identifier><expiry-time>300"
                     "</expiry-time></subscription>") != std::string::npos);
  const auto over_sip = parse_answer(created);
  check(over_sip.subscription == "7" && over_sip.expiry == 300 &&
        over_sip.users == std::vector<std::string>{"sip:bob@mcx.test"} && !over_sip.notification);
  const auto deleted = parse_answer(subscription_answer_xml("7", std::nullopt, {}));
  check(deleted.subscription == "7" && !deleted.expiry && deleted.users.empty());
  check(sender(sub) == "sip:mcptt@mcx.test" && sender(created).empty());
  // Refused: another namespace, a DTD, a coordinate out of range.
  for (const std::string bad :
       {"<location-info xmlns=\"urn:other\"/>", "<!DOCTYPE x><location-info/>",
        "<location-info xmlns=\"urn:3gpp:ns:sealLocationInfo:1.0\"><notification><reports><loc-info-report>"
        "<latest-location><latest-coordinate><longitude><threebytes>99999999</threebytes></longitude>"
        "<latitude><threebytes>1</threebytes></latitude></latest-coordinate></latest-location>"
        "</loc-info-report></reports></notification></location-info>"}) {
    bool refused = false;
    try {
      (void)parse_answer(bad);
    } catch (const std::runtime_error &) {
      refused = true;
    }
    check(refused);
  }
}

//------------------------------------------------------------------------------
// Runs the tests; a failed check (or an unexpected exception) fails the run with its message instead of
// terminating the process.
int main() {
  try {
    run_tests();
  } catch (const std::exception &error) {
    std::cerr << "seal location tests failed: " << error.what() << '\n';
    return 1;
  }
  std::cout << "seal location tests passed\n";
  return 0;
}
