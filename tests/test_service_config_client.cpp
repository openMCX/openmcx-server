//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MC server as a client of its service configuration document (src/server/parts/service_config_client.hpp): the
// values it applies from the MCPTT, MCVideo and MCData documents, the Request-URI of its SUBSCRIBE, the NOTIFYs that
// name the document, and the CMS side's reading of that Request-URI (src/server/request_values.hpp).
//
// Specifications: TS 24.484 V19.6.0 (Rel-19), RFC 5875, RFC 3261.
#ifdef NDEBUG
#undef NDEBUG
#endif
#include "parts/service_config_client.hpp"
#include "request_values.hpp"

#include <cassert>
#include <iostream>
#include <stdexcept>
using namespace mcx;

namespace {
//------------------------------------------------------------------------------
// Helper: a service configuration document of the namespace "<service>ServiceConfig" with the <on-network> content.
std::string document(const std::string &service, const std::string &on_network) {
  return "<?xml version=\"1.0\" encoding=\"UTF-8\"?><service-configuration-info xmlns=\"urn:3gpp:ns:" + service +
         "ServiceConfig:1.0\"><service-configuration-params domain=\"example.org\"><on-network>" + on_network +
         "</on-network></service-configuration-params></service-configuration-info>";
}

//------------------------------------------------------------------------------
// Helper: the three resource priority elements.
std::string priorities(const std::string &emergency = "15", const std::string &normal = "0") {
  const auto one = [](const char *name, const std::string &level) {
    return std::string("<") + name + "><resource-priority-namespace>mcpttp</resource-priority-namespace>" +
           "<resource-priority-priority>" + level + "</resource-priority-priority></" + name + ">";
  };
  return one("emergency-resource-priority", emergency) + one("imminent-peril-resource-priority", "10") +
         one("normal-resource-priority", normal);
}

//------------------------------------------------------------------------------
// TS 24.484 clause 8.4.2.1 with TS 24.379 clauses 6.6.2.3.2 and 6.6.3.3.2: the MCPTT document as the CMS writes it
// (services/internal/common/service_config.go): the Resource-Priority values, the protection flags (an absent one
// enabled), and the floor control values in milliseconds.
void McpttDocumentValues() {
  const auto xml = document(
      "mcptt", "<transmit-time><time-limit>PT45S</time-limit></transmit-time><floor-control-queue><depth>4</depth>"
               "</floor-control-queue><fc-timers-counters><T1-end-of-rtp-media>PT4S</T1-end-of-rtp-media>"
               "<T3-stop-talking-grace>PT1M2.5S</T3-stop-talking-grace><T20-floor-granted>PT0.25S</T20-floor-granted>"
               "<C20-floor-granted>5</C20-floor-granted></fc-timers-counters><signalling-protection>"
               "<confidentiality-protection>false</confidentiality-protection></signalling-protection>"
               "<protection-between-mcptt-servers><allow-floor-control-protection>0</allow-floor-control-protection>"
               "</protection-between-mcptt-servers>" +
                   priorities("14", "2") +
                   "<anyExt><max-simultaneous-authorizations>1</max-simultaneous-authorizations>"
                   "<max-immediate-forwardings>3</max-immediate-forwardings></anyExt>");
  const auto values = service_config_values(xml, mcptt_service);
  assert(values.at("resource_priority").at("emergency") == "mcpttp.14");
  assert(values.at("resource_priority").at("imminent") == "mcpttp.10");
  assert(values.at("resource_priority").at("imminent_peril") == "mcpttp.10");
  assert(values.at("resource_priority").at("normal") == "mcpttp.2");
  assert(values.at("signalling_protection").at("confidentiality") == false);
  assert(values.at("signalling_protection").at("integrity") == true);
  assert(values.at("protection_between_servers").at("allow_signalling") == true);
  assert(values.at("protection_between_servers").at("allow_floor_control") == false);
  assert(values.at("transmit_time_limit_ms") == 45000);
  assert(values.at("floor_queue") == true && values.at("floor_queue_depth") == 4);
  const auto &timers = values.at("fc_timers_counters");
  assert(timers.at("t1") == 4000 && timers.at("t3") == 62500 && timers.at("t20") == 250 && timers.at("c20") == 5);
  assert(!timers.contains("t8"));
  assert(values.at("max_immediate_forwardings") == 3);

  // Without the optional elements: T2 30 s, no queue, one immediate forwarding.
  const auto bare = service_config_values(
      document("mcptt", "<fc-timers-counters/>" + priorities() + "<anyExt/>"), mcptt_service);
  assert(bare.at("transmit_time_limit_ms") == 30000 && bare.at("floor_queue") == false);
  assert(bare.at("max_immediate_forwardings") == 1);
  assert(bare.at("signalling_protection").at("confidentiality") == true);
}

//------------------------------------------------------------------------------
// TS 24.484 clauses 9.4.2.1 and 10.4.2.1: the MCVideo document's transmission control protection; the MCData
// document's resource priorities in the <anyExt> and its file availability (no <max-file-availability>: no limit).
void VideoAndDataDocumentValues() {
  const auto video = service_config_values(
      document("mcvideo", "<protection-between-mcvideo-servers><allow-signalling-protection>false"
                          "</allow-signalling-protection><allow-transmission-control-protection>false"
                          "</allow-transmission-control-protection></protection-between-mcvideo-servers>" +
                              priorities()),
      mcvideo_service);
  assert(video.at("protection_between_servers").at("allow_signalling") == false);
  assert(video.at("protection_between_servers").at("allow_transmission_control") == false);
  assert(!video.contains("transmit_time_limit_ms"));

  const auto data = service_config_values(
      document("mcdata", "<file-availability><default-file-availability>90</default-file-availability>"
                         "</file-availability><anyExt>" +
                             priorities("13") + "</anyExt>"),
      mcdata_service);
  assert(data.at("resource_priority").at("emergency") == "mcpttp.13");
  assert(data.at("default_file_availability_s") == 90);
  assert(data.at("max_file_availability_s") == 4294967295ULL);
  assert(!data.at("protection_between_servers").contains("allow_floor_control"));
}

//------------------------------------------------------------------------------
// Helper: whether reading the document fails.
bool refused(const std::string &xml, const ServiceProfile &svc) {
  try {
    (void)service_config_values(xml, svc);
  } catch (const std::exception &) {
    return true;
  }
  return false;
}

//------------------------------------------------------------------------------
// A document of another service, an invalid duration and an invalid priority are not applied.
void InvalidDocumentsRefused() {
  const auto video = document("mcvideo", priorities());
  assert(refused(video, mcptt_service) && refused(video, mcdata_service));
  assert(refused(document("mcptt", "<fc-timers-counters/>" + priorities()), mcvideo_service));
  for (const char *duration : {"4S", "PT", "PTS", "PT4", "PT1S2M", "PT1.5M", "PT0.0001S", "P1D"})
    assert(refused(document("mcptt", std::string("<fc-timers-counters><T1-end-of-rtp-media>") + duration +
                                         "</T1-end-of-rtp-media></fc-timers-counters>" + priorities()),
                   mcptt_service));
  assert(refused(document("mcptt", "<fc-timers-counters/>" + priorities("16")), mcptt_service));
  assert(refused("<not-xml", mcptt_service));
}

//------------------------------------------------------------------------------
// TS 24.484 clause 6.3.13.2.3 a): the CMS PSI with the "auid" parameter; clause 6.3.13.3.2.4 b): the CMS reads the
// parameter and the base URI back, also among other parameters.
void SubscriptionRequestUri() {
  const auto uri = service_config_subscription_uri("sip:mcptt@example.org", mcvideo_service);
  assert(uri == "sip:mcptt@example.org;auid=org.3gpp.mcvideo.service-config");
  assert(request_uri_auid(uri) == "org.3gpp.mcvideo.service-config");
  assert(request_uri_base(uri) == "sip:mcptt@example.org");
  assert(request_uri_auid("sip:mcptt@example.org;transport=tls;auid=org.3gpp.mcdata.service-config?x=y") ==
         "org.3gpp.mcdata.service-config");
  assert(!request_uri_auid("sip:mcptt@example.org"));
  assert(!request_uri_auid("sip:mcptt@example.org;auid="));
  assert(!request_uri_auid("sip:mcptt@example.org;auid=%zz"));
  assert(!request_uri_auid("sip:mcptt@example.org;xauid=org.3gpp.mcptt.service-config"));
  assert(request_uri_base("sip:mcptt@example.org?a=b") == "sip:mcptt@example.org");
  assert(service_config_auid(mcdata_service) == "org.3gpp.mcdata.service-config");
}

//------------------------------------------------------------------------------
// RFC 5875 section 4.1 as the MCPTT server's notifier writes it (src/server/configuration.cpp): a <document> whose
// "sel" is the service's document in the global tree names it; another service's or a user's document does not.
void NotifyNamesTheDocument() {
  const auto diff = [](const std::string &documents) {
    return "<?xml version=\"1.0\" encoding=\"UTF-8\"?><xcap-diff xmlns=\"urn:ietf:params:xml:ns:xcap-diff\" "
           "xcap-root=\"https://cms:8443/xcap-root/\">" +
           documents + "</xcap-diff>";
  };
  assert(xcap_diff_names_service_config(
      diff("<document sel=\"org.3gpp.mcvideo.service-config/global/service-config.xml\" new-etag=\"a\"/>"),
      mcvideo_service));
  assert(xcap_diff_names_service_config(
      diff("<document new-etag=\"b\" sel=\"/org.3gpp.mcptt.service-config/global/service%2Dconfig.xml\"/>"),
      mcptt_service));
  assert(!xcap_diff_names_service_config(
      diff("<document sel=\"org.3gpp.mcptt.service-config/global/service-config.xml\"/>"), mcvideo_service));
  assert(!xcap_diff_names_service_config(
      diff("<document sel=\"org.3gpp.mcdata.user-profile/users/sip:a@x/service-config.xml\"/>"), mcdata_service));
  assert(!xcap_diff_names_service_config(
      diff("<document sel=\"xorg.3gpp.mcdata.service-config/global/service-config.xml\"/>"), mcdata_service));
  assert(!xcap_diff_names_service_config(diff(""), mcdata_service));
}
} // namespace

//------------------------------------------------------------------------------
int main() {
  McpttDocumentValues();
  VideoAndDataDocumentValues();
  InvalidDocumentsRefused();
  SubscriptionRequestUri();
  NotifyNamesTheDocument();
  std::cout << "service configuration client tests passed\n";
  return 0;
}
