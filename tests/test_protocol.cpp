//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// MCPTT and MCVideo protocol bodies: mcpttinfo, mcvideoinfo, location, conference-info, PIDF, regroup, profiles, SDP.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19),
// TS 24.581 V19.2.0 (Rel-19), TS 24.282 V19.7.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19),
// TS 24.229, RFC 4575, RFC 4567, RFC 2046, RFC 8101.

#include "mcx/protocol.hpp"

#include <functional>
#include <iostream>
#include <stdexcept>

using namespace mcx;

//------------------------------------------------------------------------------
// Fails the test with the given message when the condition does not hold.
static void check(bool condition, const char *message) {
  if (!condition) throw std::runtime_error(message);
}

//------------------------------------------------------------------------------
// Checks that the operation throws: the codec refuses the malformed input.
static void rejects(const std::function<void()> &operation) {
  bool failed = false;
  try {
    operation();
  } catch (const std::exception &) {
    failed = true;
  }
  check(failed, "malformed input was accepted");
}

//------------------------------------------------------------------------------
// The codecs of the MCPTT and MCVideo bodies: each round trip, its schema order, and the refusal of malformed input.
int main() {
  // TS 24.379 clause 6.2.9.1 and annex F.3: the emergency location report, <ReportType> "Emergency".
  EmergencyLocation location{0, 16777215};
  const auto location_xml = emergency_location_xml(location);
  const auto location_copy = parse_emergency_location(location_xml);
  check(location_copy.latitude == 0 && location_copy.longitude == 16777215, "encoded emergency coordinates lost");
  check(location_xml.find("ReportType=\"Emergency\"") != std::string::npos &&
            location_xml.find("<threebytes>") != std::string::npos,
        "location schema wrappers missing");
  rejects([&] { (void)emergency_location_xml({16777216, 0}); });
  for (const auto &[from, to] :
       std::vector<std::pair<std::string, std::string>>{{"mcpttLocationInfo", "wrongLocationInfo"},
                                                        {"16777215", "16777216"},
                                                        {"16777215", "-1"},
                                                        {"16777215", "1.5"},
                                                        {"Normal", "Hashed"},
                                                        {"Emergency", "NonEmergency"},
                                                        {"threebytes", "three-bytes"}}) {
    auto bad = location_xml;
    auto pos = bad.find(from);
    bad.replace(pos, from.size(), to);
    rejects([&] { (void)parse_emergency_location(bad); });
  }
  auto duplicate_location = location_xml;
  const auto start = duplicate_location.find("<latitude");
  const auto end = duplicate_location.find("</latitude>", start) + std::string("</latitude>").size();
  duplicate_location.insert(end, duplicate_location.substr(start, end - start));
  rejects([&] { (void)parse_emergency_location(duplicate_location); });
  rejects([&] {
    (void)parse_emergency_location_parts({{mcptt_location_mime, location_xml}, {mcptt_location_mime, location_xml}});
  });
  // TS 24.379 clauses 6.3.2.1.3 step 9 and 10.1.1.3.1.1 steps 7 and 9 with annex F.3.3: a call request's location
  // <Report> may be "NonEmergency" (the participating function copies it on); it is no emergency location, and is
  // not refused. The annex F.3.2 extensions (<anyExt> <locTimestamp>) and a coordinate the server decrypted ("Encrypted"
  // with a plain <threebytes>, clause 6.6.2.4.2) are read; an unknown ReportType or element still is refused.
  {
    auto non_emergency = location_xml;
    non_emergency.replace(non_emergency.find("Emergency"), 9, "NonEmergency");
    check(!parse_emergency_location_parts({{mcptt_location_mime, non_emergency}}).has_value(),
          "NonEmergency location report taken as the emergency location");
    auto stamped = location_xml;
    stamped.replace(stamped.find("</CurrentLocation>"), 0,
                    "<anyExt><locTimestamp>2026-12-01T08:21:40Z</locTimestamp></anyExt>");
    for (auto pos = stamped.find("\"Normal\""); pos != std::string::npos; pos = stamped.find("\"Normal\""))
      stamped.replace(pos, 8, "\"Encrypted\"");
    const auto read = parse_emergency_location_parts({{mcptt_location_mime, stamped}});
    check(read && read->latitude == 0 && read->longitude == 16777215, "extended emergency location report not read");
    auto stamped_non_emergency = stamped;
    stamped_non_emergency.replace(stamped_non_emergency.find("Emergency"), 9, "NonEmergency");
    check(!parse_emergency_location_parts({{mcptt_location_mime, stamped_non_emergency}}).has_value(),
          "extended NonEmergency location report");
    auto unknown_type = location_xml;
    unknown_type.replace(unknown_type.find("Emergency"), 9, "Sometimes");
    rejects([&] { (void)parse_emergency_location_parts({{mcptt_location_mime, unknown_type}}); });
    auto unknown_element = non_emergency;
    unknown_element.replace(unknown_element.find("<CurrentLocation>"), 0, "<Unknown/>");
    rejects([&] { (void)parse_emergency_location_parts({{mcptt_location_mime, unknown_element}}); });
    auto still_encrypted = location_xml;
    still_encrypted.replace(still_encrypted.find("<threebytes>"), 0, "<x:EncryptedData xmlns:x=\"http://www.w3.org/2001/04/xmlenc#\"/>");
    rejects([&] { (void)parse_emergency_location_parts({{mcptt_location_mime, still_encrypted}}); });
    rejects([&] { (void)parse_emergency_location_parts({{mcptt_location_mime, non_emergency}, {mcptt_location_mime, non_emergency}}); });
  }
  // TS 24.379 clause 6.2.9.1 step 2)c)i): a client configured with <EmergencyLocationInformation> <ServingEcgi>
  // sends an emergency alert whose <CurrentLocation> has a <CurrentServingEcgi> and no <CurrentCoordinate>
  // (annex F.3.3: every element of tCurrentLocationType is optional). Once decrypted (type "Normal", clause
  // 6.6.2.4.2) it is an emergency location, kept whole and written back as received (clause 6.3.3.1.12 step 4), in
  // each service's namespace; a still encrypted cell or a malformed one is refused.
  {
    const std::string ecgi = "0010010000000000000000000000000001";
    const std::string ecgi_only =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><location-info xmlns=\"urn:3gpp:ns:mcpttLocationInfo:1.0\">"
        "<Report ReportType=\"Emergency\"><CurrentLocation><CurrentServingEcgi type=\"Normal\"><Ecgi>" +
        ecgi +
        "</Ecgi></CurrentServingEcgi><anyExt><locTimestamp>2026-12-01T23:15:42Z</locTimestamp></anyExt>"
        "</CurrentLocation></Report></location-info>";
    const auto read = parse_emergency_location_parts({{mcptt_location_mime, ecgi_only}});
    check(read && read->current && read->current->serving_ecgi == ecgi && !read->current->coordinate &&
              read->current->timestamp == "2026-12-01T23:15:42Z",
          "emergency location without CurrentCoordinate not read");
    const auto written = service_location_xml(*read, mcptt_service);
    check(written.find("ReportType=\"Emergency\"") != std::string::npos &&
              written.find("<CurrentServingEcgi type=\"Normal\"><Ecgi>" + ecgi + "</Ecgi>") != std::string::npos &&
              written.find("CurrentCoordinate") == std::string::npos &&
              written.find("<locTimestamp>2026-12-01T23:15:42Z</locTimestamp>") != std::string::npos,
          "emergency location without CurrentCoordinate not copied");
    const auto again = parse_emergency_location_parts({{mcptt_location_mime, written}});
    check(again && again->current == read->current, "copied emergency location differs");
    const auto video = parse_emergency_location_parts(
        {{mcvideo_service.location_mime, service_location_xml(*read, mcvideo_service)}});
    check(video && video->current == read->current, "MCVideo emergency location without coordinate");
    const auto data = parse_emergency_location_parts(
        {{"application/vnd.3gpp.mcdata-location-info+xml", service_location_xml(*read, mcdata_service)}});
    check(data && data->current == read->current, "MCData emergency location without coordinate");
    check(parse_emergency_location(ecgi_only).current.has_value(), "emergency location document without coordinate");
    auto encrypted = ecgi_only;
    encrypted.replace(encrypted.find("\"Normal\"><Ecgi>"), 8, "\"Encrypted\"");
    rejects([&] { (void)parse_emergency_location_parts({{mcptt_location_mime, encrypted}}); });
    auto malformed = ecgi_only;
    malformed.replace(malformed.find(ecgi), ecgi.size(), "00100100");
    rejects([&] { (void)parse_emergency_location_parts({{mcptt_location_mime, malformed}}); });
    auto non_emergency = ecgi_only;
    non_emergency.replace(non_emergency.find("Emergency"), 9, "NonEmergency");
    check(!parse_emergency_location_parts({{mcptt_location_mime, non_emergency}}).has_value(),
          "NonEmergency location report without coordinate taken as the emergency location");
    // An empty <CurrentLocation> (nothing known) is an Emergency report too.
    auto empty = ecgi_only;
    const auto from = empty.find("<CurrentServingEcgi"), to = empty.find("</CurrentLocation>");
    empty.erase(from, to - from);
    const auto nothing = parse_emergency_location_parts({{mcptt_location_mime, empty}});
    check(nothing && nothing->current && *nothing->current == location::Current{}, "empty emergency location");
  }
  // TS 24.282 annex D.4: the MCData location-info part is read too; each MIME type needs its own namespace.
  {
    const auto mcdata_location = emergency_location_xml(location, true);
    const auto found =
        parse_emergency_location_parts({{"application/vnd.3gpp.mcdata-location-info+xml", mcdata_location}});
    check(found && found->longitude == 16777215, "MCData emergency location part not read");
    rejects([&] { (void)parse_emergency_location_parts({{mcptt_location_mime, mcdata_location}}); });
    rejects([&] { (void)parse_emergency_location_parts({{mcvideo_service.location_mime, location_xml}}); });
    check(service_location_xml(location, mcvideo_service).find("urn:3gpp:ns:mcvideoLocationInfo:1.0") !=
              std::string::npos,
          "MCVideo emergency location namespace");
    check(parse_emergency_location_parts(
              {{mcvideo_service.location_mime, service_location_xml(location, mcvideo_service)}})
              .has_value(),
          "MCVideo emergency location part not read");
  }

  // TS 24.379 clause 6.3.3.4 and RFC 4575: conference-info names the group in "entity", one <endpoint> per <user>.
  ConferenceInfo conference;
  conference.session_uri = "sip:focus@example.test;mcptt-session=abc";
  conference.group_id = "sip:rescue@example.test";
  conference.version = 7;
  conference.users = {{"sip:medic@example.test", "sip:device@example.test", "connected", "sip:alias@example.test"},
                      {"sip:driver@example.test", "sip:radio@example.test", "disconnected", ""}};
  auto conference_xml = conference_info_xml(conference);
  check(conference_xml.find("entity=\"sip:rescue@example.test\"") != std::string::npos,
        "MCPTT conference entity must identify group, not session");
  auto conference_copy = parse_conference_info(conference_xml);
  check(conference_copy.session_uri == conference.session_uri && conference_copy.group_id == conference.group_id &&
            conference_copy.version == 7 && conference_copy.full && !conference_copy.deleted &&
            conference_copy.users.size() == 2,
        "conference identity/version/users lost");
  check(conference_copy.users[0].functional_alias == conference.users[0].functional_alias &&
            conference_copy.users[1].status == "disconnected",
        "conference endpoint data lost");
  check(conference_xml.find("mcvideoConfInfo") == std::string::npos && !conference_copy.mcvideo,
        "MCPTT conference uses the MCPTT extension namespace");
  {
    // TS 24.281 clause 9.2.3.6.1.2: an MCVideo conference-info document's <functional-alias> is in the MCVideo
    // extension namespace.
    auto video = conference;
    video.mcvideo = true;
    const auto video_xml = conference_info_xml(video);
    const auto back = parse_conference_info(video_xml);
    check(video_xml.find("urn:3gpp:ns:mcvideoConfInfo:1.0") != std::string::npos &&
              video_xml.find("mcpttConfInfo") == std::string::npos && back.mcvideo &&
              back.users[0].functional_alias == conference.users[0].functional_alias,
          "MCVideo conference functional alias namespace");
  }
  conference.full = false;
  check(!parse_conference_info(conference_info_xml(conference)).full, "partial conference state lost");
  {
    // RFC 4575 section 5.6: a partial notification removes a user with state "deleted", without <endpoint>.
    auto partial = conference;
    partial.users = {{"sip:bob@example.test", {}, "disconnected", {}, "deleted"}};
    const auto back = parse_conference_info(conference_info_xml(partial));
    check(!back.full && back.users.size() == 1 && back.users[0].state == "deleted" &&
              back.users[0].status == "disconnected",
          "a deleted user of a partial notification");
    rejects([&] {
      (void)parse_conference_info(R"(<conference-info xmlns="urn:ietf:params:xml:ns:conference-info" )"
                                  R"(entity="sip:g@example.test" state="partial" version="2"><users>)"
                                  R"(<user entity="sip:bob@example.test" state="gone"/></users></conference-info>)");
    });
  }
  conference.deleted = true;
  conference.users.clear();
  check(parse_conference_info(conference_info_xml(conference)).deleted, "deleted conference state lost");
  rejects([&] {
    auto bad = conference;
    bad.group_id = "not a URI";
    conference_info_xml(bad);
  });
  rejects([&] {
    auto bad = conference;
    bad.session_uri = "sip:a@example.test\r\nInjected:x";
    conference_info_xml(bad);
  });
  rejects([&] {
    auto bad = conference_copy;
    bad.users.push_back(bad.users[0]);
    conference_info_xml(bad);
  });
  rejects([&] {
    auto bad = conference_copy;
    bad.users[0].status = "nonsense";
    conference_info_xml(bad);
  });
  rejects([&] {
    auto bad = conference_xml;
    bad.replace(bad.find("version=\"7\""), 11, "version=\"-1\"");
    parse_conference_info(bad);
  });
  rejects([&] {
    auto bad = conference_xml;
    bad.replace(bad.find("version=\"7\""), 11, "version=\"4294967296\"");
    parse_conference_info(bad);
  });
  rejects([&] {
    parse_conference_info("<conference-info xmlns='evil' entity='sip:x@example.test' version='1' state='full'/>");
  });
  {
    // A DTD with an external entity in front of an otherwise valid document: refused for the DTD alone.
    (void)parse_conference_info(conference_xml);
    auto with_dtd = conference_xml;
    const auto root = with_dtd.find("<conference-info");
    with_dtd.insert(root, "<!DOCTYPE conference-info [<!ENTITY a SYSTEM 'file:///etc/passwd'>]>");
    rejects([&] { parse_conference_info(with_dtd); });
  }
  rejects([&] {
    auto bad = conference_xml;
    auto position = bad.find("<status>connected</status>");
    bad.insert(position, "<status>disconnected</status>");
    parse_conference_info(bad);
  });
  auto escaped_conference = conference_copy;
  escaped_conference.session_uri = "sip:focus@example.test;token=a&b";
  check(parse_conference_info(conference_info_xml(escaped_conference)).session_uri == escaped_conference.session_uri,
        "conference URI escaping changed value");
  const std::string independent_conference =
      R"(<c:conference-info xmlns:c="urn:ietf:params:xml:ns:conference-info" entity="sip:group@example.test" version="0" state="full"><c:users><c:user entity="sip:user@example.test"><c:endpoint entity="urn:uuid:device"><c:status>connected</c:status></c:endpoint></c:user></c:users></c:conference-info>)";
  auto external_conference = parse_conference_info(independent_conference);
  check(external_conference.session_uri.empty() && external_conference.version == 0 &&
            external_conference.users[0].endpoint_uri == "urn:uuid:device",
        "standard prefixed conference body without optional description rejected");
  rejects([&] {
    auto bad = independent_conference;
    bad.insert(bad.find("</c:user>"),
               "<c:endpoint entity='urn:uuid:other'><c:status>connected</c:status></c:endpoint>");
    parse_conference_info(bad);
  });
  rejects([&] {
    auto bad = independent_conference;
    const std::string identity = " entity=\"urn:uuid:device\"";
    bad.erase(bad.find(identity), identity.size());
    parse_conference_info(bad);
  });
  rejects([&] {
    auto bad = conference_xml;
    bad.insert(bad.find("</status>"), "<nested/>");
    parse_conference_info(bad);
  });
  // TS 24.379 clause 7.4.1.2.2: the application/poc-settings+xml body with the mcsSettings extension.
  auto settings = poc_settings_xml("urn:uuid:test-client");
  check(settings.find("<entity id=\"urn:uuid:test-client\">") != std::string::npos, "PoC entity missing");
  check(settings.find("urn:3gpp:mcsSettings:1.0") != std::string::npos, "MCS settings namespace wrong");
  check(settings.find("<answer-mode>automatic</answer-mode>") != std::string::npos, "PoC answer mode wrong");
  // TS 24.281 clause 7.2.3 4) a): the current answer mode; clause 7.4.1.2.2: read back per <entity>.
  const auto manual_settings = parse_poc_settings(poc_settings_xml("urn:uuid:test-client", 3, true));
  check(manual_settings.size() == 1 && manual_settings[0].id == "urn:uuid:test-client" &&
            manual_settings[0].answer_mode == "manual" && manual_settings[0].profile_index == 3u &&
            manual_settings[0].multiplex_support == false,
        "PoC settings round trip wrong");
  // TS 24.379 clauses 6.2.10 and 7.2.2 6) c): <multiplex-support> as the client supports multiplexing; false by
  // default (the two-argument and three-argument forms).
  check(parse_poc_settings(poc_settings_xml("urn:uuid:test-client"))[0].multiplex_support == false,
        "default multiplex support not false");
  const auto multiplexing = parse_poc_settings(poc_settings_xml("urn:uuid:test-client", 1, false, true));
  check(multiplexing.size() == 1 && multiplexing[0].multiplex_support == true && multiplexing[0].profile_index == 1u &&
            multiplexing[0].answer_mode == "automatic",
        "multiplex support true lost");
  check(parse_poc_settings(poc_settings_xml("urn:uuid:test-client", 1, true, false))[0].multiplex_support == false,
        "multiplex support false lost");
  // TS 24.281 table 7.4.1.2.2-3: two clients, the extension elements unprefixed as in the example.
  const auto two = parse_poc_settings(
      R"(<?xml version="1.0"?><poc-settings xmlns="urn:oma:params:xml:ns:poc:poc-settings"><entity id="urn:uuid:a"><am-settings><answer-mode>automatic</answer-mode></am-settings><selected-user-profile-index><user-profile-index>1</user-profile-index></selected-user-profile-index><multiplex-support>true</multiplex-support></entity><entity id="urn:uuid:b"><am-settings><answer-mode>manual</answer-mode></am-settings><selected-user-profile-index><user-profile-index>2</user-profile-index></selected-user-profile-index></entity></poc-settings>)");
  check(two.size() == 2 && two[1].id == "urn:uuid:b" && two[1].answer_mode == "manual" && two[1].profile_index == 2u &&
            !two[1].multiplex_support,
        "PoC settings of two clients wrong");
  rejects([] {
    (void)parse_poc_settings(
        R"(<?xml version="1.0"?><poc-settings xmlns="urn:oma:params:xml:ns:poc:poc-settings"><entity/></poc-settings>)");
  });
  // TS 24.379 annex F.1: the application/vnd.3gpp.mcptt-info+xml body.
  const std::string fixture =
      R"(<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params><session-type>prearranged</session-type><mcptt-request-uri type="Normal"><mcpttURI>sip:rescue@example.test</mcpttURI></mcptt-request-uri><mcptt-client-id type="Normal"><mcpttString>urn:uuid:client-a</mcpttString></mcptt-client-id></mcptt-Params></mcpttinfo>)";
  // TS 24.281 annex F.1: <mcvideoinfo> is <mcpttinfo> with the mcvideo prefix and namespace.
  const std::string video_fixture =
      R"(<?xml version="1.0"?><mcvideoinfo xmlns="urn:3gpp:ns:mcvideoInfo:1.0"><mcvideo-Params><session-type>prearranged</session-type><mcvideo-request-uri type="Normal"><mcvideoURI>sip:rescue@example.test</mcvideoURI></mcvideo-request-uri><mcvideo-calling-user-id type="Normal"><mcvideoURI>sip:alice@example.test</mcvideoURI></mcvideo-calling-user-id><emergency-ind type="Normal"><mcvideoBoolean>true</mcvideoBoolean></emergency-ind><mcvideo-client-id type="Normal"><mcvideoString>urn:uuid:client-a</mcvideoString></mcvideo-client-id></mcvideo-Params></mcvideoinfo>)";
  const auto video = parse_service_info(video_fixture, mcvideo_service);
  check(video.request_uri == "sip:rescue@example.test" && video.calling_user == "sip:alice@example.test" &&
            video.client_id == "urn:uuid:client-a" && video.emergency == true && video.session_type == "prearranged",
        "MCVideo information must parse");
  check(service_info_xml(video, mcvideo_service) == video_fixture, "MCVideo information must round-trip byte for byte");
  // TS 24.281 clauses 12.2.2.4 and 13.2.3.2.3: <video-pull-url> in <mcvideo-Params> (a
  // contentType), <video-push-url> in <anyExt> (an anyURI, sent in the SIP INFO).
  const std::string pull_fixture =
      R"(<?xml version="1.0"?><mcvideoinfo xmlns="urn:3gpp:ns:mcvideoInfo:1.0"><mcvideo-Params><session-type>one-from-server video pull</session-type><mcvideo-client-id type="Normal"><mcvideoString>urn:uuid:client-a</mcvideoString></mcvideo-client-id><video-pull-url type="Normal"><mcvideoURI>https://mcvideo-server/recordings/0a1b</mcvideoURI></video-pull-url></mcvideo-Params></mcvideoinfo>)";
  const auto pull = parse_service_info(pull_fixture, mcvideo_service);
  check(pull.session_type == "one-from-server video pull" &&
            pull.video_pull_url == "https://mcvideo-server/recordings/0a1b",
        "a video pull URL must parse");
  check(service_info_xml(pull, mcvideo_service) == pull_fixture, "a video pull request must round-trip byte for byte");
  // TS 24.281 clauses 7.2.1 and 7.2.2 with annex F.1.2: <gw-mcvideo-usage> (xs:boolean) after <video-pull-url>.
  const std::string gateway_fixture =
      R"(<?xml version="1.0"?><mcvideoinfo xmlns="urn:3gpp:ns:mcvideoInfo:1.0"><mcvideo-Params><mcvideo-client-id type="Normal"><mcvideoString>urn:uuid:client-a</mcvideoString></mcvideo-client-id><gw-mcvideo-usage>true</gw-mcvideo-usage></mcvideo-Params></mcvideoinfo>)";
  const auto gateway = parse_service_info(gateway_fixture, mcvideo_service);
  check(gateway.gateway_usage == true, "<gw-mcvideo-usage> must parse");
  check(service_info_xml(gateway, mcvideo_service) == gateway_fixture,
        "<gw-mcvideo-usage> must round-trip byte for byte");
  // TS 24.379 clauses 7.2.1 3) and 7.2.2 5)c) with annex F.1.2: <gw-mcptt-usage> (xs:boolean) after <alert-ind-rcvd>.
  const std::string mcptt_gateway_fixture =
      R"(<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params><mcptt-client-id type="Normal"><mcpttString>urn:uuid:client-a</mcpttString></mcptt-client-id><gw-mcptt-usage>true</gw-mcptt-usage></mcptt-Params></mcpttinfo>)";
  const auto mcptt_gateway = parse_service_info(mcptt_gateway_fixture, mcptt_service);
  check(mcptt_gateway.gateway_usage == true, "<gw-mcptt-usage> must parse");
  check(mcptt_info_xml(mcptt_gateway) == mcptt_gateway_fixture, "<gw-mcptt-usage> must round-trip byte for byte");
  check(!parse_mcptt_info(mcptt_info_xml(McpttInfo{})).gateway_usage, "no <gw-mcptt-usage> unless set");
  check(mcptt_info_xml(mcptt_gateway).find("gw-mcvideo-usage") == std::string::npos &&
            service_info_xml(gateway, mcvideo_service).find("gw-mcptt-usage") == std::string::npos,
        "each service writes its own gateway element");
  const std::string push_fixture =
      R"(<?xml version="1.0"?><mcvideoinfo xmlns="urn:3gpp:ns:mcvideoInfo:1.0"><mcvideo-Params><anyExt><video-push-url>https://mcvideo-server/recordings/0a1b</video-push-url></anyExt></mcvideo-Params></mcvideoinfo>)";
  const auto push = parse_service_info(push_fixture, mcvideo_service);
  check(push.video_push_url == "https://mcvideo-server/recordings/0a1b", "a video push URL must parse");
  check(service_info_xml(push, mcvideo_service) == push_fixture, "a video push URL must round-trip byte for byte");
  // TS 24.281 clause 6.3.3.1.25 step 5 and annex F.1.3: the notification of ad hoc group call redirection carries the
  // migrating user's <partner-mcvideo-id> and <primary-mcvideo-id> (contentType) with <forwarding-reason> "migrated";
  // clause 22.4.2.1.1 step 4 c): <preconfigured-group-id> (xs:anyURI) for an end-to-end protected ad hoc group call.
  const std::string redirection_fixture =
      R"(<?xml version="1.0"?><mcvideoinfo xmlns="urn:3gpp:ns:mcvideoInfo:1.0"><mcvideo-Params><mcvideo-request-uri type="Normal"><mcvideoURI>sip:alice@example.test</mcvideoURI></mcvideo-request-uri><mcvideo-calling-group-id type="Normal"><mcvideoURI>sip:adhoc-1@example.test</mcvideoURI></mcvideo-calling-group-id><anyExt><partner-mcvideo-id type="Normal"><mcvideoURI>sip:bob@partner.test</mcvideoURI></partner-mcvideo-id><primary-mcvideo-id type="Normal"><mcvideoURI>sip:bob@example.test</mcvideoURI></primary-mcvideo-id><forwarding-reason>migrated</forwarding-reason><preconfigured-group-id>sip:preconf@example.test</preconfigured-group-id></anyExt></mcvideo-Params></mcvideoinfo>)";
  const auto redirection = parse_service_info(redirection_fixture, mcvideo_service);
  check(redirection.partner_mcvideo_id == "sip:bob@partner.test" &&
            redirection.primary_mcvideo_id == "sip:bob@example.test" &&
            redirection.service.at("forwarding-reason") == "migrated" &&
            redirection.preconfigured_group_id == "sip:preconf@example.test",
        "the ad hoc redirection and preconfigured group elements must parse");
  check(service_info_xml(redirection, mcvideo_service) == redirection_fixture,
        "the ad hoc redirection elements must round-trip byte for byte");
  // TS 24.281 clause 15.2.1.1 step 8 and annex F.1: an ambient viewing call names its type in
  // <ambient-viewing-type>, and its release reasons speak of the viewed-to client.
  McpttInfo viewing;
  viewing.session_type = "ambient-viewing";
  viewing.ambient_listening_type = "remote-init";
  viewing.release_reason = "call-request-initiated-by-viewed-to-client";
  const auto viewing_xml = service_info_xml(viewing, mcvideo_service);
  check(viewing_xml.find("<ambient-viewing-type>remote-init</ambient-viewing-type>") != std::string::npos &&
            viewing_xml.find("ambient-listening-type") == std::string::npos,
        "MCVideo writes <ambient-viewing-type>");
  const auto viewing_back = parse_service_info(viewing_xml, mcvideo_service);
  check(viewing_back.ambient_listening_type == "remote-init" &&
            viewing_back.release_reason == "call-request-initiated-by-viewed-to-client",
        "an ambient viewing call must round-trip");
  McpttInfo ambient_listening;
  ambient_listening.ambient_listening_type = "local-init";
  check(service_info_xml(ambient_listening, mcptt_service)
                .find("<ambient-listening-type>local-init</ambient-listening-type>") != std::string::npos,
        "MCPTT still writes <ambient-listening-type>");
  bool mixed = false;
  try {
    (void)parse_mcptt_info(video_fixture);
  } catch (const std::exception &) {
    mixed = true;
  }
  check(mixed, "an MCPTT parser must refuse MCVideo information");
  // TS 24.379 annex F.1: <mcptt-calling-group-id>, <emergency-ind> and <alert-ind> (contentType booleans).
  auto terminating_fixture = fixture;
  terminating_fixture.insert(
      terminating_fixture.find("</mcptt-Params>"),
      "<mcptt-calling-group-id type=\"Normal\"><mcpttURI>sip:rescue@example.test</mcpttURI></mcptt-calling-group-id>");
  check(mcptt_info_xml(parse_mcptt_info(terminating_fixture)).find("mcptt-calling-group-id") != std::string::npos,
        "terminating invitation must preserve calling group separately from target user");
  auto emergency_fixture = fixture;
  emergency_fixture.insert(emergency_fixture.find("</mcptt-Params>"),
                           "<emergency-ind type=\"Normal\"><mcpttBoolean>true</mcpttBoolean></emergency-ind><alert-ind "
                           "type=\"Normal\"><mcpttBoolean>false</mcpttBoolean></alert-ind>");
  check(mcptt_info_xml(parse_mcptt_info(emergency_fixture)).find("<mcpttBoolean>true</mcpttBoolean>") !=
            std::string::npos,
        "emergency call indication must survive parsing");
  auto priority_info = parse_mcptt_info(emergency_fixture);
  check(priority_info.emergency == true && priority_info.alert == false && !priority_info.imminent_peril,
        "false and absent priority flags must be distinct");
  priority_info.emergency = false;
  priority_info.originated_by = "sip:originator@example.test";
  priority_info.alert_received = true;
  priority_info.emergency_received = true;
  auto priority_copy = parse_mcptt_info(mcptt_info_xml(priority_info));
  check(priority_copy.emergency == false && priority_copy.alert_received == true &&
            priority_copy.emergency_received == true && priority_copy.originated_by == priority_info.originated_by,
        "priority cancellation state lost");
  for (const auto *value : {"TRUE", "yes", "", "<x>true</x>"}) {
    auto bad = fixture;
    bad.insert(bad.find("</mcptt-Params>"), "<emergency-ind>" + std::string(value) + "</emergency-ind>");
    rejects([&] { parse_mcptt_info(bad); });
  }
  for (const auto *protection : {"Encrypted", "unsupported"}) {
    auto bad = emergency_fixture;
    auto flag_type = bad.find("type=\"Normal\"", bad.find("<emergency-ind"));
    bad.replace(flag_type, 13, "type=\"" + std::string(protection) + "\"");
    rejects([&] { parse_mcptt_info(bad); });
  }
  auto conflicting_wrapper = emergency_fixture;
  conflicting_wrapper.insert(conflicting_wrapper.find("</emergency-ind>"), "<mcpttString>false</mcpttString>");
  rejects([&] { parse_mcptt_info(conflicting_wrapper); });
  auto duplicate = emergency_fixture;
  duplicate.insert(duplicate.find("</mcptt-Params>"), "<emergency-ind>false</emergency-ind>");
  rejects([&] { parse_mcptt_info(duplicate); });
  auto info = parse_mcptt_info(fixture);
  check(info.request_uri == "sip:rescue@example.test", "group identity parsed incorrectly");
  check(info.client_id == "urn:uuid:client-a", "client identity parsed incorrectly");
  check(info.session_type == "prearranged", "call type parsed incorrectly");
  info.access_token = "header.payload.signature";
  auto encoded = mcptt_info_xml(info);
  check(encoded.find("<mcpttURI>sip:rescue@example.test</mcpttURI>") != std::string::npos, "URI wrapper missing");
  check(parse_mcptt_info(encoded).access_token == info.access_token, "token lost");
  {
    // A DTD with an external entity in front of an otherwise valid <mcpttinfo>: refused for the DTD alone.
    auto with_dtd = encoded;
    with_dtd.insert(with_dtd.find("<mcpttinfo"), "<!DOCTYPE mcpttinfo [<!ENTITY a SYSTEM 'file:///etc/passwd'>]>");
    rejects([&] { parse_mcptt_info(with_dtd); });
  }
  rejects([&] { parse_mcptt_info("<mcpttinfo xmlns='evil'><mcptt-Params/></mcpttinfo>"); });
  rejects([&] {
    parse_mcptt_info("<mcpttinfo "
                     "xmlns='urn:3gpp:ns:mcpttInfo:1.0'><mcptt-Params><session-"
                     "type>a</session-type><session-type>b</session-type></"
                     "mcptt-Params></mcpttinfo>");
  });
  {
    // A well-formed <mcpttinfo> above the 64 KiB body limit, refused for its size.
    auto oversized = info;
    oversized.participant_criteria = std::string(70000, 'x');
    auto large = encoded;
    large.insert(large.find("</mcptt-Params>"), "<anyExt><call-participants-criterias>" + std::string(70000, 'x') +
                                                    "</call-participants-criterias></anyExt>");
    rejects([&] { parse_mcptt_info(large); });
    rejects([&] { (void)mcptt_info_xml(oversized); });
  }
  // TS 24.379 clause 9.3.1.2: the affiliation PIDF, <affiliation> elements and the <p-id> of the publication.
  auto affiliation = parse_affiliation(
      R"(<presence xmlns="urn:ietf:params:xml:ns:pidf" xmlns:mc="urn:3gpp:ns:mcpttPresInfo:1.0" entity="sip:medic@example.test"><tuple id="urn:uuid:client-a"><status><mc:affiliation group="sip:rescue@example.test"/></status></tuple><mc:p-id>unique-publication</mc:p-id></presence>)");
  check(affiliation.user_id == "sip:medic@example.test", "PIDF entity lost");
  check(affiliation.groups.size() == 1 && affiliation.groups[0] == "sip:rescue@example.test", "PIDF group lost");
  check(parse_affiliation(affiliation_xml(affiliation, false)).client_id == "urn:uuid:client-a", "PIDF tuple lost");
  {
    // TS 24.281 clause 8.3.1.2: MCVideo affiliation in urn:3gpp:ns:mcvideoPresInfo:1.0.
    Affiliation video{"sip:alice.mcvideo@mcx.test", "urn:uuid:client-a", "pid", {"sip:operations@mcx.test"}, {}};
    video.mcvideo = true;
    const auto xml = affiliation_xml(video, true);
    check(xml.find("xmlns:mc=\"urn:3gpp:ns:mcvideoPresInfo:1.0\"") != std::string::npos,
          "MCVideo affiliation namespace");
    const auto back = parse_affiliation(xml);
    check(back.mcvideo && !back.mcdata && back.groups == video.groups && back.publication_id == "pid" &&
              back.statuses == std::vector<std::string>{"affiliated"},
          "MCVideo affiliation round trip");
    check(!parse_affiliation(affiliation_xml(affiliation, false)).mcvideo, "MCPTT affiliation is not MCVideo");
    // Without groups, the p-id still names the service (a de-affiliation from every
    // group, or a participating server's peer registration before any affiliation).
    Affiliation none{"sip:alice.mcvideo@mcx.test", "urn:uuid:client-a", "pid", {}, {}};
    none.mcvideo = true;
    const auto empty = parse_affiliation(affiliation_xml(none, false));
    check(empty.mcvideo && !empty.mcdata && empty.groups.empty() && empty.publication_id == "pid",
          "MCVideo affiliation without groups keeps its service");
    none.mcvideo = false;
    none.mcdata = true;
    check(parse_affiliation(affiliation_xml(none, false)).mcdata,
          "MCData affiliation without groups keeps its service");
    none.mcdata = false;
    const auto plain = parse_affiliation(affiliation_xml(none, false));
    check(!plain.mcvideo && !plain.mcdata && plain.publication_id == "pid", "MCPTT affiliation without groups");
    auto mixed = xml;
    mixed.insert(mixed.find("</status>"),
                 "<mp:affiliation xmlns:mp=\"urn:3gpp:ns:mcpttPresInfo:1.0\" group=\"sip:x@mcx.test\"/>");
    rejects([&] { parse_affiliation(mixed); });
    // TS 24.379 clause 9.3.1.2: a notification has one <tuple> per client of the user: the client reads its own,
    // and none of its own is no group; a request has the one tuple of its client. No count limit on groups.
    const std::string two =
        R"(<presence xmlns="urn:ietf:params:xml:ns:pidf" xmlns:mc="urn:3gpp:ns:mcpttPresInfo:1.0" entity="sip:a@x">)"
        R"(<tuple id="urn:uuid:phone"><status><mc:affiliation group="sip:g1@x" status="affiliated"/></status></tuple>)"
        R"(<tuple id="urn:uuid:tablet"><status><mc:affiliation group="sip:g2@x" status="affiliating"/>)"
        R"(<mc:affiliation group="sip:g3@x"/></status></tuple></presence>)";
    const auto tablet = parse_affiliation(two, "urn:uuid:tablet");
    check(tablet.client_id == "urn:uuid:tablet" &&
              tablet.groups == std::vector<std::string>{"sip:g2@x", "sip:g3@x"} &&
              tablet.statuses == std::vector<std::string>{"affiliating", ""},
          "the client's own tuple of a notification");
    const auto other = parse_affiliation(two, "urn:uuid:laptop");
    check(other.client_id == "urn:uuid:laptop" && other.groups.empty(), "no tuple of the client: no group");
    rejects([&] { parse_affiliation(two); });
    std::string many = R"(<presence xmlns="urn:ietf:params:xml:ns:pidf" xmlns:mc="urn:3gpp:ns:mcpttPresInfo:1.0" )"
                       R"(entity="sip:a@x"><tuple id="urn:uuid:phone"><status>)";
    for (int index = 0; index < 100; ++index)
      many += "<mc:affiliation group=\"sip:g" + std::to_string(index) + "@x\"/>";
    many += "</status></tuple></presence>";
    check(parse_affiliation(many).groups.size() == 100, "100 groups read");
    auto both = video;
    both.mcdata = true;
    rejects([&] { (void)affiliation_xml(both, false); });
  }
  {
    // TS 24.379 clause 9.2.2.2.6 step 10 with clause 9.3.1.2 (per-group affiliation information): the group in
    // "entity", the user's tuple, one <affiliation> per client, the <p-id>, no "expires"; read back as clause 9.2.2.3.3
    // reads it. A per-user document is refused; MCVideo (TS 24.281 clause 8.3.1.2) has its own namespace.
    GroupAffiliation group{"sip:rescue@mcx.test", "sip:medic@mcx.test", "p-1", {"urn:uuid:client-a"}};
    const auto xml = group_affiliation_xml(group);
    check(xml.find("entity=\"sip:rescue@mcx.test\"") != std::string::npos &&
              xml.find("<tuple id=\"sip:medic@mcx.test\">") != std::string::npos &&
              xml.find("client=\"urn:uuid:client-a\"") != std::string::npos && xml.find("expires") == std::string::npos,
          "per-group affiliation document");
    const auto back = parse_group_affiliation(xml);
    check(back.group_id == group.group_id && back.user_id == group.user_id && back.clients == group.clients &&
              back.publication_id == "p-1" && !back.mcvideo,
          "per-group affiliation round trip");
    group.clients.clear();
    group.mcvideo = true;
    const auto removed = parse_group_affiliation(group_affiliation_xml(group));
    check(removed.clients.empty() && removed.mcvideo && removed.publication_id == "p-1",
          "per-group de-affiliation keeps its service");
    // TS 24.282 clauses 8.3.2.6 step 10 and 8.4.1: MCData in its own namespace, both ways.
    group.mcvideo = false;
    group.mcdata = true;
    const auto data_removed = parse_group_affiliation(group_affiliation_xml(group));
    check(data_removed.mcdata && !data_removed.mcvideo && data_removed.publication_id == "p-1",
          "MCData per-group de-affiliation keeps its service");
    group.clients = {"urn:uuid:client-a"};
    const auto data_xml = group_affiliation_xml(group);
    const auto data_back = parse_group_affiliation(data_xml);
    check(data_xml.find("urn:3gpp:ns:mcdataPresInfo:1.0") != std::string::npos && data_back.mcdata &&
              data_back.clients == group.clients,
          "MCData per-group affiliation round trip");
    group.mcvideo = true;
    rejects([&] { (void)group_affiliation_xml(group); });
    rejects([&] { parse_group_affiliation(affiliation_xml(affiliation, false)); });
    // TS 24.379 clauses 6.3.2.1.3 and 10.1.1.3.1.1 step 5: the calling user set in a copy of the service information,
    // the other elements kept; an element already there is replaced.
    McpttInfo call;
    call.session_type = "prearranged";
    call.request_uri = "sip:rescue@mcx.test";
    call.client_id = "urn:uuid:client-a";
    auto relayed =
        parse_mcptt_info(service_info_with_calling_user(mcptt_info_xml(call), "sip:medic@mcx.test", mcptt_service));
    check(service_info_with_calling_user(mcptt_info_xml(call), "sip:medic@mcx.test", mcptt_service)
                  .find("<mcptt-calling-user-id type=\"Normal\"><mcpttURI>sip:medic@mcx.test</mcpttURI>") !=
              std::string::npos,
          "calling user written as a Normal contentType");
    check(relayed.calling_user == "sip:medic@mcx.test" && relayed.request_uri == call.request_uri &&
              relayed.session_type == "prearranged" && relayed.client_id == call.client_id,
          "calling user added to the service information");
    call.calling_user = "sip:spoofed@mcx.test";
    relayed =
        parse_mcptt_info(service_info_with_calling_user(mcptt_info_xml(call), "sip:medic@mcx.test", mcptt_service));
    check(relayed.calling_user == "sip:medic@mcx.test", "calling user replaced");
    McpttInfo empty;
    check(parse_mcptt_info(service_info_with_calling_user(mcptt_info_xml(empty), "sip:a@x", mcptt_service))
                  .calling_user == "sip:a@x",
          "calling user in empty service information");
  }

  // TS 24.379 clause 6.2.1 and TS 24.380 clause 12.1.2.3: the SDP offer with the "mc_priority" and "mc_floor_ssrc"
  // fmtp attributes (TS 24.380 clauses 14.2.3 and 14.2.7).
  const std::string sdp = "v=0\r\no=- 123 1 IN IP4 192.0.2.1\r\ns=MCPTT\r\nc=IN IP4 "
                          "192.0.2.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP "
                          "110\r\ni=speech\r\na=rtpmap:110 AMR-WB/16000/1\r\na=fmtp:110 "
                          "octet-align=0\r\na=rtcp:4001\r\nm=application 5000 udp "
                          "MCPTT\r\na=fmtp:MCPTT mc_floor_ssrc=12345\r\n";
  auto priority_sdp = sdp;
  priority_sdp.insert(priority_sdp.find("mc_floor_ssrc="), "mc_priority=12;");
  auto negotiated = parse_sdp(priority_sdp);
  check(negotiated.floor_priority == 12, "negotiated floor priority lost");
  check(parse_sdp(make_sdp(negotiated, 456)).floor_priority == 12, "floor priority SDP round trip lost");
  for (const auto *parameters :
       {"mc_priority=100;", "mc_priority=-1;", "mc_priority=;", "mc_priority=1;mc_priority=2;"}) {
    auto bad = sdp;
    bad.insert(bad.find("mc_floor_ssrc="), parameters);
    rejects([&] { parse_sdp(bad); });
  }
  auto media = parse_sdp(sdp);
  check(!media.floor_priority, "missing floor priority must remain absent");
  check(media.audio_port == 4000 && media.floor_port == 5000, "SDP ports lost");
  check(media.payload_type == 110 && media.floor_ssrc == 12345, "negotiated identifiers lost");
  check(!media.octet_aligned && !media.queueing, "implicit unsupported capability");
  check(parse_sdp(make_sdp(media, 789)).payload_type == 110, "generated SDP changed PT");
  // TS 24.379 clause 11.1.1.2.1.1 step 11 and RFC 4567: the PCK travels in a=key-mgmt.
  auto keyed = media;
  keyed.protected_media = true;
  keyed.key_mgmt = "AQIDBAUG";
  const auto keyed_sdp = make_sdp(keyed, 791);
  check(keyed_sdp.find("a=key-mgmt:mikey AQIDBAUG\r\n") != std::string::npos, "key-mgmt attribute missing");
  check(parse_sdp(keyed_sdp).key_mgmt == "AQIDBAUG", "key-mgmt SDP round trip lost");
  check(parse_sdp(make_sdp(media, 792)).key_mgmt.empty(), "clear SDP gained key management");
  {
    auto clear_keyed = keyed;
    clear_keyed.protected_media = false;
    rejects([&] { make_sdp(clear_keyed, 793); });
    auto bad = keyed_sdp;
    bad.replace(bad.find("RTP/SAVP"), 8, "RTP/AVP");
    rejects([&] { parse_sdp(bad); });
    for (const auto *value : {"a=key-mgmt:mikey AQID*AUG", "a=key-mgmt:kerberos AQIDBAUG", "a=key-mgmt:mikey AQIDBA"}) {
      auto wrong = keyed_sdp;
      wrong.replace(wrong.find("a=key-mgmt:mikey AQIDBAUG"), 25, value);
      rejects([&] { parse_sdp(wrong); });
    }
  }
  // TS 24.379 clause 6.2.1 step 2 c: ambient listening offers carry sendonly or recvonly.
  check(media.direction == "sendrecv", "absent direction must default to sendrecv");
  auto listening = media;
  listening.direction = "recvonly";
  listening.implicit_request = true;
  const auto listening_sdp = make_sdp(listening, 790);
  check(listening_sdp.find("a=recvonly\r\n") != std::string::npos &&
            listening_sdp.find("a=sendrecv") == std::string::npos,
        "direction not encoded");
  check(parse_sdp(listening_sdp).direction == "recvonly" && parse_sdp(listening_sdp).implicit_request,
        "direction or implicit request lost");
  listening.direction = "both";
  rejects([&] { (void)make_sdp(listening, 791); });
  {
    // TS 24.380 clauses 14.2.5, 14.3.5 and 14.3.6: an offer's "mc_implicit_request" and the "mc_ssrc" an answer
    // returns for it; clause 14.4: the offerer reads "mc_ssrc" (an MCVideo answer names it "mc_audio_ssrc").
    auto implicit = media;
    implicit.implicit_request = true;
    implicit.granted_audio_ssrc = 4242;
    const auto implicit_sdp = make_sdp(implicit, 794);
    check(implicit_sdp.find("a=fmtp:MCPTT mc_floor_ssrc=12345;mc_implicit_request;mc_ssrc=4242\r\n") !=
                  std::string::npos &&
              implicit_sdp.find("mc_audio_ssrc") == std::string::npos,
          "implicit floor request or mc_ssrc not encoded");
    const auto read = parse_sdp(implicit_sdp);
    check(read.implicit_request && read.granted_audio_ssrc == 4242, "implicit floor request or mc_ssrc lost");
    auto offer = sdp;
    offer.replace(offer.find("mc_floor_ssrc=12345"), 19, "mc_floor_ssrc=12345;mc_implicit_request");
    check(parse_sdp(offer).implicit_request && !parse_sdp(offer).granted_audio_ssrc, "implicit offer misread");
    auto bad = sdp;
    bad.replace(bad.find("mc_floor_ssrc=12345"), 19, "mc_floor_ssrc=12345;mc_ssrc=x");
    rejects([&] { parse_sdp(bad); });
    auto granted = media;
    granted.granted = true; // MCPTT "mc_granted" (TS 24.380 clauses 14.2.4 and 14.3.4) is written
    check(make_sdp(granted, 795).find(";mc_granted") != std::string::npos, "MCPTT mc_granted not written");
  }
  auto malformed_rtcp = sdp;
  malformed_rtcp.replace(malformed_rtcp.find("a=rtcp:4001"), 11, "a=rtcp:");
  rejects([&] { parse_sdp(malformed_rtcp); });
  auto wrong = sdp;
  wrong.replace(wrong.find("AMR-WB/16000/1"), 14, "PCMU/8000/1");
  rejects([&] { parse_sdp(wrong); });
  wrong = sdp;
  wrong.replace(wrong.find("audio 4000"), 10, "audio 99999");
  rejects([&] { parse_sdp(wrong); });
  wrong = sdp;
  wrong += "m=audio 4444 RTP/AVP 110\r\n";
  rejects([&] { parse_sdp(wrong); });
  // RFC 4566 section 5: "v=" comes first.
  wrong = sdp;
  wrong.erase(0, 5);
  wrong.insert(wrong.find("s=MCPTT"), "v=0\r\n");
  rejects([&] { parse_sdp(wrong); });
  rejects([&] { parse_sdp("o=- 1 1 IN IP4 192.0.2.1\r\n" + sdp); });
  // RFC 4566 section 6: "a=fmtp" is a media-level attribute.
  wrong = sdp;
  wrong.insert(wrong.find("m=audio"), "a=fmtp:110 octet-align=1\r\n");
  rejects([&] { parse_sdp(wrong); });
  // RFC 3264 section 8.4: an inactive stream is read and written back.
  {
    auto held = sdp;
    held.insert(held.find("a=rtcp:4001"), "a=inactive\r\n");
    const auto inactive = parse_sdp(held);
    check(inactive.direction == "inactive", "inactive direction lost");
    check(parse_sdp(make_sdp(inactive, 794)).direction == "inactive", "inactive SDP round trip lost");
  }
  // TS 24.380 clauses 14.2.7 and 14.3.8: "mc_floor_ssrc" only with multiplexing; an offer with "mc_priority" alone
  // (clauses 14.2.1, 14.2.3) is valid, and an answer to it writes no "mc_floor_ssrc" (clause 14.3.1).
  {
    auto plain = sdp;
    plain.replace(plain.find("mc_floor_ssrc=12345"), 19, "mc_priority=3");
    const auto offer = parse_sdp(plain);
    check(offer.control == MediaControl::floor && offer.floor_ssrc == 0 && offer.floor_priority == 3 &&
              !offer.queueing,
          "an offer without mc_floor_ssrc is valid");
    const auto answer = make_sdp(offer, 796);
    check(answer.find("a=fmtp:MCPTT mc_priority=3\r\n") != std::string::npos &&
              answer.find("mc_floor_ssrc") == std::string::npos,
          "the answer has no mc_floor_ssrc");
    check(parse_sdp(answer).floor_ssrc == 0, "no mc_floor_ssrc round trip");
    auto bare = sdp;
    bare.erase(bare.find("a=fmtp:MCPTT"));
    const auto no_fmtp = parse_sdp(bare);
    check(no_fmtp.control == MediaControl::floor && no_fmtp.floor_ssrc == 0, "an offer without fmtp is valid");
    const auto bare_answer = make_sdp(no_fmtp, 797);
    check(bare_answer.find("a=fmtp:MCPTT") == std::string::npos &&
              bare_answer.find("m=application 5000 udp MCPTT\r\n") != std::string::npos,
          "the media plane control channel without fmtp parameters");
    check(make_sdp(media, 798).find("a=fmtp:MCPTT mc_floor_ssrc=12345\r\n") != std::string::npos,
          "mc_floor_ssrc written");
  }

  {
    // An MCPTT offer stays exactly what it was before MCVideo (TS 24.379 clause 6.2.1).
    MediaDescription ptt;
    ptt.address = ptt.floor_address = "192.0.2.1";
    ptt.audio_port = 4000;
    ptt.rtcp_port = 4001;
    ptt.floor_port = 5000;
    ptt.floor_ssrc = 12345;
    ptt.audio_ssrc = 777;
    ptt.queueing = true;
    check(make_sdp(ptt, 1) ==
              "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=MCPTT\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n"
              "m=audio 4000 RTP/AVP 96\r\ni=speech\r\na=rtpmap:96 AMR-WB/16000/1\r\n"
              "a=fmtp:96 octet-align=0;mode-change-capability=2;max-red=0\r\na=ptime:20\r\na=maxptime:240\r\na=sendrecv\r\n"
              "a=rtcp:4001\r\na=ssrc:777 cname:mcptt\r\nm=application 5000 udp MCPTT\r\n"
              "a=fmtp:MCPTT mc_floor_ssrc=12345;mc_queueing\r\n",
          "MCPTT SDP changed");
    // TS 24.281 clause 6.2.1 and TS 24.581 clause 12.1.2: audio, H.264 video and "udp MCVideo".
    MediaDescription mcv = ptt;
    mcv.control = MediaControl::transmission;
    VideoMedia video_media;
    video_media.port = 4002;
    video_media.rtcp_port = 4003;
    video_media.ssrc = 888;
    mcv.video = video_media;
    mcv.implicit_request = true;
    mcv.granted = true;
    const auto video_sdp = make_sdp(mcv, 2);
    check(video_sdp ==
              "v=0\r\no=- 2 1 IN IP4 192.0.2.1\r\ns=MCVideo\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n"
              "m=audio 4000 RTP/AVP 96\r\ni=audio component of MCVideo\r\na=rtpmap:96 AMR-WB/16000/1\r\n"
              "a=fmtp:96 octet-align=0;mode-change-capability=2;max-red=0\r\na=ptime:20\r\na=maxptime:240\r\na=sendrecv\r\n"
              "a=rtcp:4001\r\na=ssrc:777 cname:mcvideo\r\n"
              "m=video 4002 RTP/AVP 97\r\ni=video component of MCVideo\r\na=rtpmap:97 H264/90000\r\n"
              "a=fmtp:97 profile-level-id=42e01f;packetization-mode=1\r\na=sendrecv\r\na=rtcp:4003\r\n"
              "a=ssrc:888 cname:mcvideo\r\nm=application 5000 udp MCVideo\r\n"
              "a=fmtp:MCVideo mc_transmission_ssrc=12345;mc_queueing;mc_implicit_request;mc_granted\r\n",
          "MCVideo SDP layout");
    const auto back = parse_sdp(video_sdp);
    check(back.control == MediaControl::transmission && back.video && back.video->port == 4002 &&
              back.video->rtcp_port == 4003 && back.video->payload_type == 97 &&
              back.video->profile_level_id == "42e01f" && back.video->packetization_mode == 1 &&
              back.floor_ssrc == 12345 && back.granted && back.implicit_request && back.queueing,
          "MCVideo SDP round trip");
    // TS 24.581 clause 12.1.2.3 (table 12.1.2.3-1) writes the parameters with COLON between them.
    auto colon = video_sdp;
    colon.replace(colon.find("mc_transmission_ssrc=12345;mc_queueing"), 38, "mc_transmission_ssrc=12345:mc_queueing");
    check(parse_sdp(colon).queueing, "colon-separated MCVideo parameters");
    // TS 24.581 clause 14.2.7: MCVideo has "mc_transmission_ssrc" always.
    auto no_ssrc = video_sdp;
    no_ssrc.erase(no_ssrc.find("mc_transmission_ssrc=12345;"), 27);
    rejects([&] { parse_sdp(no_ssrc); });
    auto unset = mcv;
    unset.floor_ssrc = 0;
    rejects([&] { (void)make_sdp(unset, 3); });
    auto answer = mcv;
    answer.granted_audio_ssrc = 5;
    answer.granted_video_ssrc = 6;
    const auto answered = parse_sdp(make_sdp(answer, 3));
    check(answered.granted_audio_ssrc == 5 && answered.granted_video_ssrc == 6, "granted SSRCs round trip");
    // TS 24.581 clauses 12.1.2.3, 14.2.3 and 14.2.6: "mc_priority" and "mc_reception_priority" (1*2(DIGIT)) of the
    // MCVideo transmission control channel.
    {
      auto prio = mcv;
      prio.floor_priority = 7;
      prio.reception_priority = 4;
      const auto prio_sdp = make_sdp(prio, 6);
      check(prio_sdp.find("a=fmtp:MCVideo mc_transmission_ssrc=12345;mc_priority=7;mc_reception_priority=4;") !=
                std::string::npos,
            "MCVideo priorities written");
      const auto prio_back = parse_sdp(prio_sdp);
      check(prio_back.floor_priority == 7 && prio_back.reception_priority == 4 && prio_back.queueing,
            "MCVideo priorities round trip");
      check(!parse_sdp(video_sdp).reception_priority, "no mc_reception_priority by default");
      auto colon_prio = prio_sdp;
      colon_prio.replace(colon_prio.find(";mc_reception_priority"), 1, ":");
      check(parse_sdp(colon_prio).reception_priority == 4, "colon-separated mc_reception_priority");
      for (const char *bad : {"mc_reception_priority=100", "mc_reception_priority=", "mc_reception_priority=x",
                              "mc_reception_priority=4;mc_reception_priority=5"}) {
        auto wrong = video_sdp;
        wrong.replace(wrong.find("mc_queueing"), 11, std::string(bad) + ";mc_queueing");
        rejects([&] { (void)parse_sdp(wrong); });
      }
      auto too_high = mcv;
      too_high.reception_priority = 100;
      rejects([&] { (void)make_sdp(too_high, 7); });
      auto in_ptt = ptt;
      in_ptt.reception_priority = 3;
      rejects([&] { (void)make_sdp(in_ptt, 8); });
      auto uncontrolled = mcv;
      uncontrolled.control = MediaControl::none;
      uncontrolled.implicit_request = uncontrolled.granted = uncontrolled.queueing = false;
      uncontrolled.reception_priority = 3;
      rejects([&] { (void)make_sdp(uncontrolled, 9); });
    }
    // Video in an MCPTT call, MCVideo without video, another codec: all refused.
    auto in_mcptt = video_sdp;
    in_mcptt.replace(in_mcptt.find("udp MCVideo"), 11, "udp MCPTT")
        .replace(in_mcptt.find("a=fmtp:MCVideo mc_transmission_ssrc"), 35, "a=fmtp:MCPTT mc_floor_ssrc");
    rejects([&] { parse_sdp(in_mcptt); });
    auto no_video = video_sdp;
    no_video.erase(no_video.find("m=video"), no_video.find("m=application") - no_video.find("m=video"));
    rejects([&] { parse_sdp(no_video); });
    auto vp8 = video_sdp;
    vp8.replace(vp8.find("H264/90000"), 10, "VP8/90000");
    rejects([&] { parse_sdp(vp8); });
    auto ptt_video = ptt;
    ptt_video.video = video_media;
    rejects([&] { (void)make_sdp(ptt_video, 4); });
    auto clash = mcv;
    clash.video->port = 5000;
    rejects([&] { (void)make_sdp(clash, 5); });
    check(back.video->ssrc == 888, "video SSRC round trip");
    // TS 24.281 clause 10.2.3: a private call without transmission control has no m=application.
    auto open = mcv;
    open.control = MediaControl::none;
    open.implicit_request = open.granted = open.queueing = false;
    const auto open_sdp = make_sdp(open, 6);
    check(open_sdp.find("m=application") == std::string::npos && open_sdp.find("m=video") != std::string::npos,
          "no transmission control section");
    const auto open_back = parse_sdp(open_sdp);
    check(open_back.control == MediaControl::none && open_back.video && open_back.video->ssrc == 888,
          "MCVideo without transmission control round trip");
    auto open_queue = open;
    open_queue.queueing = true;
    rejects([&] { (void)make_sdp(open_queue, 7); });
    // TS 24.379 clause 11.1.2: an MCPTT private call without floor control has speech only.
    auto ptt_open = ptt;
    ptt_open.control = MediaControl::none;
    rejects([&] { (void)make_sdp(ptt_open, 8); }); // mc_queueing needs floor control
    ptt_open.queueing = false;
    const auto ptt_open_sdp = make_sdp(ptt_open, 8);
    check(ptt_open_sdp.find("m=application") == std::string::npos &&
              ptt_open_sdp.find("s=MCPTT") != std::string::npos &&
              ptt_open_sdp.find("a=ssrc:777 cname:mcptt") != std::string::npos,
          "MCPTT SDP without floor control");
    const auto ptt_open_back = parse_sdp(ptt_open_sdp);
    check(ptt_open_back.control == MediaControl::none && !ptt_open_back.video && ptt_open_back.audio_ssrc == 777 &&
              !ptt_open_back.floor_port && !ptt_open_back.floor_ssrc,
          "MCPTT without floor control round trip");
    auto no_floor = make_sdp(ptt, 9);
    no_floor.erase(no_floor.find("m=application"));
    check(parse_sdp(no_floor).control == MediaControl::none, "an SDP without m=application has no floor control");
    auto ptt_video_open = ptt_open;
    ptt_video_open.video = mcv.video;
    check(make_sdp(ptt_video_open, 10).find("s=MCVideo") != std::string::npos, "video without control is MCVideo");
    auto conflicting = ptt_open_sdp + "a=ssrc:778 cname:mcptt\r\n";
    rejects([&] { parse_sdp(conflicting); });
    // The port overlaps make_sdp refuses are refused when read: the video RTCP port (RFC 3605) on the control or
    // the audio RTP port, the video RTP port on the audio RTCP port.
    for (const auto &[from, to] : std::vector<std::pair<std::string, std::string>>{
             {"a=rtcp:4003", "a=rtcp:5000"}, {"a=rtcp:4003", "a=rtcp:4000"}, {"m=video 4002", "m=video 4001"}}) {
      auto overlapping = video_sdp;
      overlapping.replace(overlapping.find(from), from.size(), to);
      rejects([&] { parse_sdp(overlapping); });
    }
  }
  // RFC 2046 section 5.1: the multipart/mixed body of the INVITE (mcptt-info and SDP).
  std::vector<BodyPart> parts{{"application/vnd.3gpp.mcptt-info+xml", fixture}, {"application/sdp", sdp}};
  auto multi = multipart_body(parts, "fixture-boundary");
  auto decoded = parse_body_parts("multipart/mixed; boundary=\"fixture-boundary\"", multi);
  check(decoded.size() == 2 && decoded[1].body == sdp, "multipart body changed");
  // RFC 3261 section 7.4: one part travels as it is, several as multipart/mixed.
  const auto single = message_body({parts.front()}, "fixture-boundary");
  const auto several = message_body(parts, "fixture-boundary");
  check(single.first == parts.front().content_type && single.second == fixture &&
            several.first == "multipart/mixed; boundary=fixture-boundary" && several.second == multi,
        "message body of one or several parts");
  // RFC 2046 section 5.1.1 and RFC 2045 section 5.1: the boundary loses its quotes only when it has both (the IS
  // proxy rebuilds a body with it).
  check(multipart_boundary("multipart/mixed; boundary=\"fixture-boundary\"") == "fixture-boundary" &&
            multipart_boundary("multipart/mixed;Boundary=abc;x=1") == "abc" &&
            multipart_boundary("multipart/mixed; charset=x; boundary=a-b_c") == "a-b_c",
        "MIME boundary not read");
  for (const auto *type :
       {"multipart/mixed; boundary=\"abc", "multipart/mixed; boundary=abc\"", "multipart/mixed; boundary=\"\"",
        "multipart/mixed", "multipart/mixed; boundary=a; boundary=b"})
    rejects([&] { (void)multipart_boundary(type); });
  rejects([&] {
    parse_body_parts("multipart/mixed; boundary=x", "--x\r\nContent-Type: application/sdp\r\n\r\nmissing-end");
  });
  rejects([&] { multipart_body(parts, "x\r\nInjected: yes"); });
  // TS 24.379 annex F.1: <broadcast-ind> and <associated-group-id>.
  McpttInfo broadcast_info;
  broadcast_info.session_type = "prearranged";
  broadcast_info.request_uri = "sip:group@mcx.test";
  broadcast_info.broadcast = true;
  const auto broadcast_xml = mcptt_info_xml(broadcast_info);
  check(broadcast_xml.find("<broadcast-ind>true</broadcast-ind>") != std::string::npos, "broadcast-ind not encoded");
  check(parse_mcptt_info(broadcast_xml).broadcast == true, "broadcast-ind lost");
  broadcast_info.associated_group = "sip:subordinate@mcx.test";
  const auto associated_xml = mcptt_info_xml(broadcast_info);
  check(associated_xml.find(
            "</broadcast-ind><associated-group-id type=\"Normal\"><mcpttURI>sip:subordinate@mcx.test</mcpttURI>") !=
            std::string::npos,
        "associated-group-id not encoded in schema order");
  // TS 24.379 clause 6.3.3.1.12 and annex F.1: <mc-org>, an xs:string between <broadcast-ind> and
  // <associated-group-id>.
  broadcast_info.organization = "Alpha <Fire>";
  const auto organization_xml = mcptt_info_xml(broadcast_info);
  check(organization_xml.find("</broadcast-ind><mc-org>Alpha &lt;Fire&gt;</mc-org><associated-group-id") !=
            std::string::npos,
        "mc-org not encoded in schema order");
  check(parse_mcptt_info(organization_xml).organization == "Alpha <Fire>", "mc-org lost");
  // TS 24.379 annex F.1.2: <floor-state> of a non-controlling function's 200 (OK), between <mc-org> and
  // <associated-group-id> (clause 6.3.4.2.2.2 step 8).
  broadcast_info.floor_state = "floor-taken";
  const auto floor_state_xml = mcptt_info_xml(broadcast_info);
  check(floor_state_xml.find("</mc-org><floor-state>floor-taken</floor-state><associated-group-id") !=
            std::string::npos,
        "floor-state not encoded in schema order");
  check(parse_mcptt_info(floor_state_xml).floor_state == "floor-taken", "floor-state lost");
  broadcast_info.floor_state.clear();
  check(parse_mcptt_info(associated_xml).associated_group == "sip:subordinate@mcx.test", "associated-group-id lost");
  {
    // TS 24.281 annex F.1: the MCVideo <associated-group-id> is an xs:string (plain text, not <mcvideoURI>); it is
    // read plain or wrapped, in <mcvideo-Params> or in <anyExt> (TS 24.281 clause 9.2.1.2.1.1 step 14 d) i)).
    McpttInfo video;
    video.session_type = "prearranged";
    video.request_uri = "sip:regroup@mcx.test";
    video.associated_group = "sip:constituent@mcx.test";
    const auto video_xml = service_info_xml(video, mcvideo_service);
    check(video_xml.find("<associated-group-id>sip:constituent@mcx.test</associated-group-id>") != std::string::npos,
          "MCVideo associated-group-id must be plain text");
    check(parse_service_info(video_xml, mcvideo_service).associated_group == video.associated_group,
          "MCVideo associated-group-id lost");
    auto wrapped_xml = video_xml;
    wrapped_xml.replace(wrapped_xml.find("sip:constituent@mcx.test"), 24,
                        "<mcvideoURI>sip:constituent@mcx.test</mcvideoURI>");
    check(parse_service_info(wrapped_xml, mcvideo_service).associated_group == video.associated_group,
          "a wrapped MCVideo associated-group-id must be read");
    auto in_ext = video_xml;
    const auto element = std::string("<associated-group-id>sip:constituent@mcx.test</associated-group-id>");
    in_ext.erase(in_ext.find(element), element.size());
    in_ext.replace(in_ext.find("</mcvideo-Params>"), 17, "<anyExt>" + element + "</anyExt></mcvideo-Params>");
    check(parse_service_info(in_ext, mcvideo_service).associated_group == video.associated_group,
          "an MCVideo associated-group-id in <anyExt> must be read");
    // TS 24.281 clause 6.3.4.2.2.2 step 9: <transmission-state> of a non-controlling MCVideo function's 200 (OK);
    // annex F.1.2 declares no such element in <mcvideo-Params>, so it is carried in <anyExt>.
    video.floor_state = "transmit-taken";
    const auto state_xml = service_info_xml(video, mcvideo_service);
    const auto ext_at = state_xml.find("<anyExt>");
    check(ext_at != std::string::npos &&
              state_xml.find("<transmission-state>transmit-taken</transmission-state>") > ext_at &&
              state_xml.find("<transmission-state>") < state_xml.find("</anyExt>"),
          "transmission-state must be written in <anyExt>");
    check(parse_service_info(state_xml, mcvideo_service).floor_state == "transmit-taken", "transmission-state lost");
    check(state_xml.find("floor-state") == std::string::npos, "MCVideo information must not carry <floor-state>");
  }
  broadcast_info.associated_group.clear();
  broadcast_info.broadcast.reset();
  check(!parse_mcptt_info(mcptt_info_xml(broadcast_info)).broadcast, "absent broadcast-ind must mean non-broadcast");
  // TS 24.379 clause 11.1.1.4.2 steps 5 and 8 a (first-to-answer): <mcptt-called-party-id> in the 200 OK and the
  // BYE <anyExt><release-reason>.
  McpttInfo answered;
  answered.session_type = "first-to-answer";
  answered.calling_user = "sip:alice@mcx.test";
  answered.called_party = "sip:bob@mcx.test";
  const auto answered_xml = mcptt_info_xml(answered);
  check(answered_xml.find(
            "<mcptt-called-party-id type=\"Normal\"><mcpttURI>sip:bob@mcx.test</mcpttURI></mcptt-called-party-id>") !=
            std::string::npos,
        "called party not encoded");
  check(answered_xml.find("</mcptt-calling-user-id><mcptt-called-party-id ") != std::string::npos,
        "called party out of schema order");
  const auto answered_copy = parse_mcptt_info(answered_xml);
  check(answered_copy.called_party == answered.called_party && answered_copy.session_type == "first-to-answer",
        "called party lost");
  McpttInfo released;
  released.release_reason = "not selected for call";
  const auto released_xml = mcptt_info_xml(released);
  check(released_xml.find("<anyExt><release-reason>not selected for call</release-reason></anyExt></mcptt-Params>") !=
            std::string::npos,
        "release reason not encoded in anyExt");
  check(parse_mcptt_info(released_xml).release_reason == "not selected for call", "release reason lost");
  check(parse_mcptt_info(mcptt_info_xml(answered)).release_reason.empty(), "absent release reason invented");
  released.release_reason = "because";
  rejects([&] { (void)mcptt_info_xml(released); });
  auto bad_reason = released_xml;
  bad_reason.replace(bad_reason.find("not selected for call"), 21, "not selected");
  rejects([&] { (void)parse_mcptt_info(bad_reason); });
  // TS 24.379 annex F.1: the ambient listening type precedes the release reason in <anyExt> (schema order).
  McpttInfo ambient;
  ambient.session_type = "ambient-listening";
  ambient.ambient_listening_type = "remote-init";
  ambient.release_reason = "private-call-expiry";
  const auto ambient_xml = mcptt_info_xml(ambient);
  check(ambient_xml.find("<session-type>ambient-listening</session-type>") != std::string::npos &&
            ambient_xml.find("<anyExt><ambient-listening-type>remote-init</"
                             "ambient-listening-type><release-reason>private-call-expiry</release-reason></anyExt>") !=
                std::string::npos,
        "ambient listening type not encoded");
  const auto ambient_copy = parse_mcptt_info(ambient_xml);
  check(ambient_copy.ambient_listening_type == "remote-init" && ambient_copy.release_reason == "private-call-expiry",
        "ambient listening type lost");
  ambient.ambient_listening_type = "remote";
  rejects([&] { (void)mcptt_info_xml(ambient); });
  auto bad_ambient = ambient_xml;
  bad_ambient.replace(bad_ambient.find(">remote-init<"), 13, ">nearby-init<");
  rejects([&] { (void)parse_mcptt_info(bad_ambient); });
  // TS 24.379 annex F.1: the ad hoc priority indicators live in <anyExt> as plain booleans.
  McpttInfo adhoc;
  adhoc.session_type = "adhoc";
  adhoc.adhoc_emergency = true;
  adhoc.adhoc_alert = false;
  const auto adhoc_xml = mcptt_info_xml(adhoc);
  check(
      adhoc_xml.find(
          "<anyExt><adhoc-emergency-ind>true</adhoc-emergency-ind><adhoc-alert-ind>false</adhoc-alert-ind></anyExt>") !=
          std::string::npos,
      "ad hoc indicators not encoded");
  const auto adhoc_copy = parse_mcptt_info(adhoc_xml);
  check(adhoc_copy.adhoc_emergency == true && adhoc_copy.adhoc_alert == false &&
            !adhoc_copy.adhoc_emergency_alert_group,
        "ad hoc indicators lost");
  adhoc.adhoc_alert_received = true;
  adhoc.adhoc_emergency_alert_group = true;
  check(parse_mcptt_info(mcptt_info_xml(adhoc)).adhoc_alert_received == true &&
            parse_mcptt_info(mcptt_info_xml(adhoc)).adhoc_emergency_alert_group == true,
        "ad hoc alert flags lost");
  adhoc.adhoc_alert_received.reset();
  adhoc.adhoc_emergency_alert_group.reset();
  adhoc.participant_criteria = "affiliated:sip:team@mcx.test";
  check(parse_mcptt_info(mcptt_info_xml(adhoc)).participant_criteria == "affiliated:sip:team@mcx.test",
        "criteria lost");
  check(mcptt_info_xml(adhoc).find("<anyExt><call-participants-criterias>") != std::string::npos,
        "criteria not in anyExt");
  auto bad_adhoc = adhoc_xml;
  bad_adhoc.replace(bad_adhoc.find(">true<"), 6, ">yes<");
  rejects([&] { (void)parse_mcptt_info(bad_adhoc); });
  // TS 24.484 clause 8.3.2.1 item 11: the rights of the profile <ruleset>, as served by the CMS.
  const std::string profile_head =
      "<mcptt-user-profile xmlns=\"urn:3gpp:mcptt:user-profile:1.0\" XUI-URI=\"sip:a@x\" user-profile-index=\"1\">"
      "<Status>true</Status><cp:ruleset xmlns:cp=\"urn:ietf:params:xml:ns:common-policy\"><cp:rule "
      "id=\"r\"><cp:actions>";
  const std::string profile_tail = "</cp:actions></cp:rule></cp:ruleset></mcptt-user-profile>";
  const auto actions = parse_profile_actions(
      profile_head +
      "<allow-private-call>true</allow-private-call><allow-force-auto-answer>false</allow-force-auto-answer>"
      "<allow-transmit-data xmlns=\"urn:3gpp:ns:mcdata:user-profile:1.0\"> 1 </allow-transmit-data>"
      "<anyExt><allow-call-transfer>true</allow-call-transfer><allow-call-forward-manual-input>true</"
      "allow-call-forward-manual-input></anyExt>"
      "<other xmlns=\"urn:x\">true</other>" +
      profile_tail);
  check(actions == std::set<std::string>({"allow-private-call", "allow-transmit-data", "allow-call-transfer",
                                          "allow-call-forward-manual-input", "allow-call-fwd-manual-any"}),
        "profile actions not parsed");
  check(parse_profile_actions("<mcptt-user-profile xmlns=\"urn:3gpp:mcptt:user-profile:1.0\"/>").empty(),
        "absent ruleset grants actions");
  rejects([&] { (void)parse_profile_actions("<profile xmlns=\"urn:x\"/>"); });
  rejects([&] {
    (void)parse_profile_actions(profile_head + "<allow-private-call>yes</allow-private-call>" + profile_tail);
  });
  // TS 24.484 clause 8.3.2.1 item 8 d) i) and clause 8.3.2.7 (TS 24.379 clause 6.2.8.3.9 1)): the <PrivateCallKMSURI>
  // of a target's <PrivateCallURI>, else the list's; empty when neither (the KMS of the initial configuration).
  {
    const std::string kms_head =
        "<mcptt-user-profile xmlns=\"urn:3gpp:mcptt:user-profile:1.0\" XUI-URI=\"sip:a@x\"><Common><PrivateCall>"
        "<PrivateCallList><PrivateCallURI><uri-entry>sip:b@x</uri-entry><anyExt><PrivateCallKMSURI><PrivateCallKMSURI>"
        "<uri-entry>https://kms2:8443</uri-entry></PrivateCallKMSURI></PrivateCallKMSURI></anyExt></PrivateCallURI>"
        "<PrivateCallURI><uri-entry>sip:c@x</uri-entry></PrivateCallURI>";
    const std::string kms_tail = "</PrivateCallList></PrivateCall></Common></mcptt-user-profile>";
    check(parse_profile_private_call_kms(kms_head + kms_tail) ==
              std::map<std::string, std::string>({{"sip:b@x", "https://kms2:8443"}, {"sip:c@x", ""}}),
          "PrivateCallKMSURI of a PrivateCallURI");
    check(parse_profile_private_call_kms(kms_head +
                                         "<anyExt><PrivateCallKMSURI><PrivateCallKMSURI><uri-entry>https://kms3:8443"
                                         "</uri-entry></PrivateCallKMSURI></PrivateCallKMSURI></anyExt>" +
                                         kms_tail) ==
              std::map<std::string, std::string>({{"sip:b@x", "https://kms2:8443"}, {"sip:c@x", "https://kms3:8443"}}),
          "PrivateCallKMSURI of the PrivateCallList");
    check(parse_profile_private_call_kms("<mcptt-user-profile xmlns=\"urn:3gpp:mcptt:user-profile:1.0\"/>").empty(),
          "no PrivateCallList");
    rejects([&] {
      (void)parse_profile_private_call_kms(
          "<mcvideo-user-profile xmlns=\"urn:3gpp:ns:mcvideo:user-profile:1.0\" XUI-URI=\"sip:v@x\"/>");
    });
  }
  // TS 26.179 clause 4.1.3: the AMR-WB format offers max-red 0, ptime 20, maxptime 240 and no mode-set; a peer's
  // mode-set (RFC 4867 section 8.1) is read and limits the mode sent.
  {
    MediaDescription offer;
    offer.address = offer.floor_address = "192.0.2.1";
    offer.audio_port = 4000;
    offer.rtcp_port = 4001;
    offer.floor_port = 5000;
    offer.floor_ssrc = 12345;
    const auto sdp = make_sdp(offer, 1);
    check(sdp.find(";mode-change-capability=2;max-red=0") != std::string::npos && sdp.find("a=maxptime:240") != std::string::npos &&
              sdp.find("mode-set") == std::string::npos,
          "AMR-WB offer per TS 26.179");
    auto remote = parse_sdp(std::string(sdp).replace(sdp.find("max-red=0"), 9, "max-red=0;mode-set=0,1,2"));
    check(remote.mode_set == std::vector<std::uint8_t>{0, 1, 2}, "mode-set parsed");
    check(amr_wb_send_mode(2, remote.mode_set) == 2 && amr_wb_send_mode(8, remote.mode_set) == 2 &&
              amr_wb_send_mode(0, {}) == 0 && amr_wb_send_mode(1, {4, 6}) == 4,
          "send mode within the mode-set");
    rejects([&] { (void)parse_sdp(std::string(sdp).replace(sdp.find("max-red=0"), 9, "mode-set=9")); });
    // TS 24.380 clauses 14.2.6 and 14.3.7: "mc_no_floor_ctrl" written alone and read, the floor attributes discarded.
    auto without = offer;
    without.no_floor_control = true;
    const auto no_floor_sdp = make_sdp(without, 1);
    check(no_floor_sdp.find("a=fmtp:MCPTT mc_floor_ssrc=12345;mc_no_floor_ctrl\r\n") != std::string::npos,
          "mc_no_floor_ctrl written");
    check(parse_sdp(no_floor_sdp).no_floor_control, "mc_no_floor_ctrl read");
    // TS 24.380 clauses 14.2.4 and 14.3.4: "mc_granted" of MCPTT, read as for MCVideo.
    auto granted_offer = offer;
    granted_offer.granted = granted_offer.implicit_request = true;
    const auto granted_sdp = make_sdp(granted_offer, 1);
    check(granted_sdp.find(";mc_granted") != std::string::npos && parse_sdp(granted_sdp).granted,
          "MCPTT mc_granted written and read");
    const auto with_floor_attributes =
        std::string(no_floor_sdp).replace(no_floor_sdp.find(";mc_no_floor_ctrl"), 17,
                                          ";mc_priority=5;mc_implicit_request;mc_no_floor_ctrl");
    const auto discarded = parse_sdp(with_floor_attributes);
    check(discarded.no_floor_control && !discarded.floor_priority && !discarded.implicit_request,
          "floor control attributes discarded with mc_no_floor_ctrl");
    without.floor_priority = 3;
    rejects([&] { (void)make_sdp(without, 1); });
  }
  // TS 24.484 clauses 8.4.2.1 and 10.4.2.1: the resource priorities of the service configuration documents, RFC 8101
  // namespaces only; MCData's in the <anyExt> of <on-network>.
  {
    const auto rp = [](const char *element, const char *space, const char *level) {
      return std::string("<") + element + "><resource-priority-namespace>" + space +
             "</resource-priority-namespace><resource-priority-priority>" + level + "</resource-priority-priority></" +
             element + ">";
    };
    const auto three = rp("emergency-resource-priority", "mcpttp", "15") +
                       rp("imminent-peril-resource-priority", "mcpttp", "10") +
                       rp("normal-resource-priority", "mcpttq", "0");
    const auto mcptt = parse_service_resource_priorities(
        "<service-configuration-info xmlns=\"urn:3gpp:ns:mcpttServiceConfig:1.0\"><service-configuration-params "
        "domain=\"x\"><on-network>" + three + "</on-network></service-configuration-params></service-configuration-info>");
    check(mcptt.at("emergency") == "mcpttp.15" && mcptt.at("imminent") == "mcpttp.10" && mcptt.at("normal") == "mcpttq.0",
          "MCPTT service configuration resource priorities");
    const auto mcdata = parse_service_resource_priorities(
        "<service-configuration-info xmlns=\"urn:3gpp:ns:mcdataServiceConfig:1.0\"><service-configuration-params "
        "domain=\"x\"><on-network><anyExt>" + three + "</anyExt></on-network></service-configuration-params>"
        "</service-configuration-info>");
    check(mcdata.at("emergency") == "mcpttp.15", "MCData service configuration resource priorities");
    for (const auto *bad : {"mcptt", "mcpttp.16"})
      rejects([&] {
        const std::string space = std::string(bad) == "mcptt" ? "mcptt" : "mcpttp";
        const std::string level = std::string(bad) == "mcptt" ? "15" : "16";
        (void)parse_service_resource_priorities(
            "<service-configuration-info xmlns=\"urn:3gpp:ns:mcpttServiceConfig:1.0\"><service-configuration-params "
            "domain=\"x\"><on-network>" + rp("emergency-resource-priority", space.c_str(), level.c_str()) +
            rp("imminent-peril-resource-priority", "mcpttp", "10") + rp("normal-resource-priority", "mcpttp", "0") +
            "</on-network></service-configuration-params></service-configuration-info>");
      });
  }
  // TS 24.484 clause 7.2.2.1 item 4: the <GMS-URI> of the UE initial configuration (TS 24.483 clause 8.2.9).
  {
    const auto initial = [](const std::string &on_network) {
      return "<mcptt-UE-initial-configuration xmlns=\"urn:3gpp:mcptt:mcpttUEinitConfig:1.0\" domain=\"x\"><on-network>" +
             on_network + "</on-network></mcptt-UE-initial-configuration>";
    };
    check(parse_initial_gms_uri(initial("<GMS-XCAP-root-URI>https://gms</GMS-XCAP-root-URI><GMS-URI>"
                                        "sip:gms-proxy@x</GMS-URI>")) == "sip:gms-proxy@x",
          "GMS-URI of the UE initial configuration");
    rejects([&] { (void)parse_initial_gms_uri(initial("")); });
    rejects([&] { (void)parse_initial_gms_uri(initial("<GMS-URI></GMS-URI>")); });
    // TS 24.484 clause 7.2.2.1 item 3 c), g): the home HTTP proxy and its TLS tunnel authentication.
    const auto server_info = [&](const std::string &proxy, const std::string &mutual) {
      return initial("<App-Server-Info><idms-auth-endpoint>https://idms/a</idms-auth-endpoint><idms-token-endpoint>"
                     "https://idms/t</idms-token-endpoint>" + proxy + "<gms>https://gms</gms><cms>https://cms</cms>"
                     "<kms>https://kms</kms><tls-tunnel-auth-method>" + mutual + "</tls-tunnel-auth-method>"
                     "</App-Server-Info><GMS-URI>sip:gms-proxy@x</GMS-URI>");
    };
    const auto proxy = parse_initial_http_proxy(server_info("<http-proxy>https://proxy.x:8443</http-proxy>",
                                                            "<mutual-authentication>false</mutual-authentication>"));
    check(proxy.uri == "https://proxy.x:8443" && !proxy.mutual, "home HTTP proxy of the UE initial configuration");
    check(parse_initial_http_proxy(server_info("<http-proxy/>", "<mutual-authentication>1</mutual-authentication>"
                                               "<x509>MII</x509>")).mutual,
          "mutual TLS tunnel authentication");
    check(parse_initial_http_proxy(server_info("<http-proxy></http-proxy>",
                                               "<mutual-authentication>0</mutual-authentication>")).uri.empty(),
          "no home HTTP proxy");
    rejects([&] { (void)parse_initial_http_proxy(initial("<GMS-URI>sip:gms-proxy@x</GMS-URI>")); });
    rejects([&] { (void)parse_initial_http_proxy(server_info("", "<mutual-authentication>false</mutual-authentication>")); });
    rejects([&] { (void)parse_initial_http_proxy(server_info("<http-proxy/>", "<mutual-authentication>yes</mutual-authentication>")); });
    // TS 24.484 clause 7.2.2.1 item 3 f): the KMS of the UE initial configuration.
    check(parse_initial_kms(server_info("<http-proxy/>", "<mutual-authentication>false</mutual-authentication>")) ==
              "https://kms",
          "KMS of the UE initial configuration");
    check(parse_initial_kms(initial("<App-Server-Info><kms/></App-Server-Info>")).empty(), "no KMS named");
    rejects([&] { (void)parse_initial_kms(initial("<App-Server-Info><gms>https://gms</gms></App-Server-Info>")); });
    rejects([&] { (void)parse_initial_kms(initial("<GMS-URI>sip:gms-proxy@x</GMS-URI>")); });
  }
  // TS 24.379 clauses 6.6.2.3 and 6.6.3.3, TS 24.484 clauses 8.4.2.1, 9.4.2.1 and 10.4.2.1: the signalling protection
  // of a service configuration document; an absent element (or parent) means enabled, only "false" disables.
  {
    const auto document = [](const char *ns, const std::string &on_network) {
      return std::string("<service-configuration-info xmlns=\"urn:3gpp:ns:") + ns +
             "ServiceConfig:1.0\"><service-configuration-params domain=\"x\"><on-network>" + on_network +
             "</on-network></service-configuration-params></service-configuration-info>";
    };
    const auto absent = parse_service_protection(document("mcptt", ""));
    check(absent.confidentiality && absent.integrity && absent.between_servers && absent.between_servers_control,
          "absent protection elements: enabled");
    const auto off = parse_service_protection(document(
        "mcptt", "<signalling-protection><confidentiality-protection>false</confidentiality-protection>"
                 "<integrity-protection>0</integrity-protection></signalling-protection>"
                 "<protection-between-mcptt-servers><allow-signalling-protection>false</allow-signalling-protection>"
                 "</protection-between-mcptt-servers>"));
    check(!off.confidentiality && !off.integrity && !off.between_servers && off.between_servers_control,
          "MCPTT protection disabled by false, floor control between servers still enabled when absent");
    const auto video = parse_service_protection(document(
        "mcvideo", "<signalling-protection><integrity-protection>true</integrity-protection></signalling-protection>"
                   "<protection-between-mcvideo-servers><allow-transmission-control-protection>false"
                   "</allow-transmission-control-protection></protection-between-mcvideo-servers>"));
    check(video.confidentiality && video.integrity && video.between_servers && !video.between_servers_control,
          "MCVideo transmission control protection between servers");
    const auto data = parse_service_protection(
        document("mcdata", "<signalling-protection><confidentiality-protection>false</confidentiality-protection>"
                           "</signalling-protection><protection-between-mcdata-servers/>"));
    check(!data.confidentiality && data.integrity && data.between_servers && data.between_servers_control,
          "MCData protection");
    // TS 24.484 clause 10.4.2.1 item 2: <tx-and-rx-control>; absent elements are no limit.
    check(!parse_mcdata_tx_limits(document("mcdata", "")).max_payload_size_sds_cplane, "no SDS c-plane limit");
    const auto limits = parse_mcdata_tx_limits(
        document("mcdata", "<tx-and-rx-control><max-data-size-sds-bytes>500</max-data-size-sds-bytes>"
                           "<max-payload-size-sds-cplane-bytes>0</max-payload-size-sds-cplane-bytes>"
                           "</tx-and-rx-control>"));
    check(limits.max_data_size_sds == 500 && limits.max_payload_size_sds_cplane == 0 && !limits.max_data_size_fd,
          "MCData SDS limits");
    // TS 24.484 clause 9.4.2.1 item c and 9.4.2.6: <adhoc-group-call>; absent, ad hoc group calls are not supported.
    check(!parse_service_adhoc(document("mcvideo", "")).supported, "ad hoc group calls not supported when absent");
    const auto adhoc = parse_service_adhoc(
        document("mcvideo", "<anyExt><adhoc-group-call><allow-adhoc-group-call-support>true"
                            "</allow-adhoc-group-call-support><max-no-participants>8</max-no-participants>"
                            "</adhoc-group-call></anyExt>"));
    check(adhoc.supported && adhoc.max_participants == 8, "ad hoc group calls supported");
    check(!parse_service_adhoc(document("mcvideo", "<anyExt><adhoc-group-call><allow-adhoc-group-call-support>false"
                                                   "</allow-adhoc-group-call-support><max-no-participants>8"
                                                   "</max-no-participants></adhoc-group-call></anyExt>"))
               .supported,
          "ad hoc group calls not allowed");
    // TS 24.484 clause 8.4.2.1 item 13 d): the MCPTT document carries it at the same place, in its own namespace,
    // after <max-simultaneous-authorizations> (TS 24.379 clause 17.2.2.2.1, first paragraph).
    check(!parse_service_adhoc(document("mcptt", "<anyExt><max-simultaneous-authorizations>1"
                                                 "</max-simultaneous-authorizations></anyExt>"))
               .supported,
          "MCPTT: ad hoc group calls not supported when absent");
    const auto mcptt_adhoc = parse_service_adhoc(
        document("mcptt", "<anyExt><max-simultaneous-authorizations>1</max-simultaneous-authorizations>"
                          "<adhoc-group-call><allow-adhoc-group-call-support>true</allow-adhoc-group-call-support>"
                          "<max-no-participants>3</max-no-participants><max-duration-of-call>PT30S"
                          "</max-duration-of-call></adhoc-group-call></anyExt>"));
    check(mcptt_adhoc.supported && mcptt_adhoc.max_participants == 3, "MCPTT: ad hoc group calls supported");
    rejects([&] {
      (void)parse_service_adhoc(document("mcvideo", "<anyExt><adhoc-group-call><allow-adhoc-group-call-support>yes"
                                                    "</allow-adhoc-group-call-support></adhoc-group-call></anyExt>"));
    });
    // Another service's element is not this document's: ignored, so the default applies.
    check(parse_service_protection(document("mcdata", "<protection-between-mcptt-servers><allow-signalling-protection>"
                                                      "false</allow-signalling-protection>"
                                                      "</protection-between-mcptt-servers>"))
              .between_servers,
          "another service's element ignored");
    rejects([&] {
      (void)parse_service_protection(document(
          "mcptt", "<signalling-protection><integrity-protection>yes</integrity-protection></signalling-protection>"));
    });
    rejects(
        [&] { (void)parse_service_protection(document("mcptt", "<signalling-protection/><signalling-protection/>")); });
  }
  // TS 24.481 clauses 7.2.2 and 7.2.8: <preconfigured-group-use-only> of the group document (TS 24.379
  // clause 10.1.5.2.1 step 1A).
  const std::string group_doc =
      "<group xmlns=\"urn:oma:xml:poc:list-service\" xmlns:gi=\"urn:3gpp:ns:mcpttGroupInfo:1.0\">"
      "<list-service uri=\"sip:g@x\"><list><entry uri=\"sip:a@x\"/></list>";
  const std::string group_end = "</list-service></group>";
  check(group_preconfigured_use_only(
            group_doc + "<gi:preconfigured-group-use-only>true</gi:preconfigured-group-use-only>" + group_end),
        "preconfigured-group-use-only lost");
  // TS 24.481 clause 7.2.4.2: the audio cut-in and multi-talker elements; absent, their defaults.
  {
    const auto none = parse_group_floor_settings(group_doc + group_end);
    check(!none.audio_cut_in && !none.multi_talker && none.max_talkers == 1 && none.mixing_entity == "NW" &&
              none.multi_talker_allowed.empty(),
          "group floor settings defaults");
    const auto set = parse_group_floor_settings(
        "<group xmlns=\"urn:oma:xml:poc:list-service\" xmlns:gi=\"urn:3gpp:ns:mcpttGroupInfo:1.0\">"
        "<list-service uri=\"sip:g@x\"><list><entry uri=\"sip:a@x\"><gi:multi-talker-allowed/></entry>"
        "<entry uri=\"sip:b@x\"/></list><gi:mcptt-on-network-audio-cut-in>true</gi:mcptt-on-network-audio-cut-in>"
        "<gi:multi-talker-control>true</gi:multi-talker-control>"
        "<gi:max-number-simultaneous-talkers>3</gi:max-number-simultaneous-talkers>"
        "<gi:audio-mixing-entity>UE</gi:audio-mixing-entity>" +
        group_end);
    check(set.audio_cut_in && set.multi_talker && set.max_talkers == 3 && set.mixing_entity == "UE" &&
              set.multi_talker_allowed == std::vector<std::string>{"sip:a@x"},
          "group floor settings");
    check(parse_group_floor_settings(group_doc + "<gi:audio-mixing-entity>XY</gi:audio-mixing-entity>" + group_end)
                  .mixing_entity == "NW",
          "unknown audio mixing entity is NW");
    rejects([&] {
      (void)parse_group_floor_settings(group_doc + "<gi:multi-talker-control>maybe</gi:multi-talker-control>" +
                                       group_end);
    });
  }
  // TS 24.481 clause 7.2.4.2: a temporary group's constituents, a constituent's regroups.
  check(group_temporary_constituents(group_doc +
                                     "<gi:on-network-temporary><gi:constituent-MCPTT-group-IDs><gi:constituent-MCPTT-"
                                     "group-ID>sip:a@x</gi:constituent-MCPTT-group-ID><gi:constituent-MCPTT-group-ID>"
                                     "sip:b@x</gi:constituent-MCPTT-group-ID></gi:constituent-MCPTT-group-IDs>"
                                     "</gi:on-network-temporary>" + group_end) ==
            std::vector<std::string>{"sip:a@x", "sip:b@x"},
        "temporary group constituents");
  check(group_regrouped_tgis(group_doc + "<gi:on-network-regrouped temporary-MCPTT-group-ID=\"sip:t@x\"/>" + group_end) ==
                std::vector<std::string>{"sip:t@x"} &&
            group_temporary_constituents(group_doc + group_end).empty(),
        "regrouped temporary group IDs");
  // TS 24.282 clause 11.1 5), 10): the SDS elements of an MCData group document.
  {
    const auto none = parse_mcdata_group_sds(group_doc + group_end);
    check(!none.allow_sds && !none.max_sds_bytes && !none.preconfigured_use_only, "no SDS elements");
    const auto set = parse_mcdata_group_sds(
        group_doc + "<gi:mcdata-allow-short-data-service>true</gi:mcdata-allow-short-data-service>"
                    "<gi:mcdata-on-network-max-data-size-for-SDS>20</gi:mcdata-on-network-max-data-size-for-SDS>" +
        group_end);
    check(set.allow_sds && set.max_sds_bytes == 20u, "MCData group SDS elements");
    check(none.allow_fd && !none.max_fd_bytes, "FD allowed when <mcdata-allow-file-distribution> is absent");
    const auto fd = parse_mcdata_group_sds(
        group_doc + "<gi:mcdata-allow-file-distribution>false</gi:mcdata-allow-file-distribution>"
                    "<gi:mcdata-on-network-max-data-size-for-FD>10000</gi:mcdata-on-network-max-data-size-for-FD>" +
        group_end);
    check(!fd.allow_fd && fd.max_fd_bytes == 10000u, "MCData group FD elements (TS 24.282 clauses 10.1, 11.1 6))");
  }
  check(!group_preconfigured_use_only(group_doc + group_end) &&
            !group_preconfigured_use_only(
                group_doc + "<gi:preconfigured-group-use-only>false</gi:preconfigured-group-use-only>" + group_end),
        "absent or false preconfigured-group-use-only restricts the group");
  rejects([&] {
    (void)group_preconfigured_use_only(
        group_doc + "<gi:preconfigured-group-use-only>yes</gi:preconfigured-group-use-only>" + group_end);
  });
  rejects([&] { (void)group_preconfigured_use_only("<list-service xmlns=\"urn:oma:xml:xdm:group-list\"/>"); });
  // TS 24.481 clauses 7.2.2, 7.2.8 and 7.2.12.1 with RFC 4745: the actions of the group's ruleset granted to a user
  // (TS 24.281 clause 6.2.8.1.6 b): <mcvideo-allow-emergency-alert>).
  {
    const std::string rules =
        "<group xmlns=\"urn:oma:xml:poc:list-service\" xmlns:gi=\"urn:3gpp:ns:mcpttGroupInfo:1.0\" "
        "xmlns:cp=\"urn:ietf:params:xml:ns:common-policy\"><list-service uri=\"sip:g@x\"><list>"
        "<entry uri=\"sip:a@x\"><gi:mcvideo-mcvideo-id uri=\"sip:av@x\"/></entry><entry uri=\"sip:b@x\"/></list>"
        "<cp:ruleset><cp:rule id=\"m\"><cp:conditions><is-list-member/></cp:conditions><cp:actions>"
        "<gi:on-network-allow-getting-member-list>true</gi:on-network-allow-getting-member-list></cp:actions>"
        "</cp:rule><cp:rule id=\"one\"><cp:conditions><cp:identity><cp:one id=\"sip:av@x\"/></cp:identity>"
        "</cp:conditions><cp:actions><gi:mcvideo-allow-emergency-alert>true</gi:mcvideo-allow-emergency-alert>"
        "</cp:actions></cp:rule><cp:rule id=\"unknown\"><cp:conditions><gi:unknown-condition/></cp:conditions>"
        "<cp:actions><gi:mcvideo-allow-imminent-peril-call>true</gi:mcvideo-allow-imminent-peril-call></cp:actions>"
        "</cp:rule><cp:rule id=\"no\"><cp:conditions><cp:identity><cp:one id=\"sip:b@x\"/></cp:identity>"
        "</cp:conditions><cp:actions><gi:mcvideo-allow-emergency-alert>false</gi:mcvideo-allow-emergency-alert>"
        "</cp:actions></cp:rule></cp:ruleset></list-service></group>";
    check(group_document_allows(rules, "mcvideo-allow-emergency-alert", {"sip:a@x", "sip:av@x"}),
          "group ruleset: an <identity> rule grants the action");
    check(!group_document_allows(rules, "mcvideo-allow-emergency-alert", {"sip:b@x"}),
          "group ruleset: false for another user");
    check(group_document_allows(rules, "on-network-allow-getting-member-list", {"sip:av@x"}) &&
              group_document_allows(rules, "on-network-allow-getting-member-list", {"sip:b@x"}) &&
              !group_document_allows(rules, "on-network-allow-getting-member-list", {"sip:c@x"}),
          "group ruleset: <is-list-member> by entry uri or MCVideo ID");
    check(!group_document_allows(rules, "mcvideo-allow-imminent-peril-call", {"sip:av@x"}),
          "group ruleset: a rule with an unknown condition does not apply");
    check(!group_document_allows(group_doc + group_end, "mcvideo-allow-emergency-alert", {"sip:a@x"}),
          "group ruleset: no ruleset grants nothing");
  }
  // TS 24.282 clause 14.2.1 and TS 24.481 clause 7.2.8: enhanced status, the allow flag and the <status> entries
  // by <id>.
  const auto value = [](const char *id, const char *text) {
    return std::string("<gi:status><gi:id>") + id + "</gi:id><gi:shortText><gi:langType>en</gi:langType><gi:langText>" +
           text + "</gi:langText></gi:shortText><gi:description><gi:langType>en</gi:langType><gi:langText>" + text +
           "</gi:langText></gi:description></gi:status>";
  };
  const auto status =
      group_enhanced_status(group_doc +
                            "<gi:mcdata-allow-enhanced-status>true</"
                            "gi:mcdata-allow-enhanced-status><gi:mcdata-enhanced-status-operational-values>" +
                            value("1", "On scene") + value("2", "En route &amp; ready") +
                            "</gi:mcdata-enhanced-status-operational-values>" + group_end);
  check(status.allowed && status.values.size() == 2 &&
            status.values[0] == std::pair<std::string, std::string>{"1", "On scene"} &&
            status.values[1].second == "En route & ready",
        "enhanced status values");
  check(!group_enhanced_status(group_doc + group_end).allowed, "absent enhanced status allowed");
  rejects([&] {
    (void)group_enhanced_status(group_doc + "<gi:mcdata-allow-enhanced-status>maybe</gi:mcdata-allow-enhanced-status>" +
                                group_end);
  });
  rejects([&] {
    (void)group_enhanced_status(group_doc + "<gi:mcdata-enhanced-status-operational-values>" + value("1", "a") +
                                value("1", "b") + "</gi:mcdata-enhanced-status-operational-values>" + group_end);
  });
  rejects([&] {
    (void)group_enhanced_status(group_doc + "<gi:mcdata-enhanced-status-operational-values>" + value("x", "a") +
                                "</gi:mcdata-enhanced-status-operational-values>" + group_end);
  });
  // TS 24.379 clauses 11.1.5 to 11.1.9 and annex F.1: the private call service elements.
  McpttInfo callback;
  callback.service = {{"request-type", "private-call-call-back-request"},
                      {"urgency-ind", "high"},
                      {"time-of-request", "2026-09-22T10:00:00Z"}};
  const auto callback_xml = mcptt_info_xml(callback);
  check(
      callback_xml.find("<request-type>private-call-call-back-request</request-type><urgency-ind>high</urgency-ind>") !=
          std::string::npos,
      "service elements not in schema order");
  check(parse_mcptt_info(callback_xml).service == callback.service, "service elements lost");
  callback.service["urgency-ind"] = "urgent";
  rejects([&] { (void)mcptt_info_xml(callback); });
  callback.service = {{"made-up", "x"}};
  rejects([&] { (void)mcptt_info_xml(callback); });
  callback.service = {{"forwarding-target-id", "not a uri"}};
  rejects([&] { (void)mcptt_info_xml(callback); });
  auto bad_service = callback_xml;
  bad_service.replace(bad_service.find(">high<"), 6, ">soon<");
  rejects([&] { (void)parse_mcptt_info(bad_service); });
  // TS 24.379 clause 10.1.5.2.1 step 3 d ii D: <ric-app-level-priority>, an RFC 8101 namespace.priority.
  McpttInfo ric;
  ric.service = {{"request-type", "remotely-initiated-group-call-request"},
                 {"notify-remote-user", "true"},
                 {"ric-app-level-priority", "mcptt.5"}};
  const auto ric_xml = mcptt_info_xml(ric);
  check(ric_xml.find(
            "<notify-remote-user>true</notify-remote-user><ric-app-level-priority>mcptt.5</ric-app-level-priority>") !=
            std::string::npos,
        "ric-app-level-priority not in schema order");
  check(parse_mcptt_info(ric_xml).service == ric.service, "ric-app-level-priority lost");
  for (const auto *bad : {"mcptt", "mcptt.", ".5", "mcptt.x", "mc ptt.5", "mcptt.5,mcptt.6"}) {
    ric.service["ric-app-level-priority"] = bad;
    rejects([&] { (void)mcptt_info_xml(ric); });
  }
  // TS 24.379 clause 9A.2.1.3 step 2 b) and annex F.1.3: the functional alias status determination is a
  // <request-type> value; the users of an alias are asked for with <req-type> (step 2a b)).
  McpttInfo status_request;
  status_request.service = {{"request-type", "functional-alias-status-determination"}};
  check(mcptt_info_xml(status_request).find("<request-type>functional-alias-status-determination</request-type>") !=
            std::string::npos,
        "functional alias status determination not in <request-type>");
  check(parse_mcptt_info(mcptt_info_xml(status_request)).service == status_request.service,
        "functional alias status determination lost");
  status_request.service = {{"req-type", "fa-user-status-determination"}};
  check(parse_mcptt_info(mcptt_info_xml(status_request)).service == status_request.service,
        "functional alias user status determination lost");
  // TS 24.379 clause 18.1.1.1 2) d) ii) A): the emergency remote floor request trigger.
  status_request.service = {{"req-type", "emergency-remote-floor-request-trigger"}};
  check(parse_mcptt_info(mcptt_info_xml(status_request)).service == status_request.service,
        "emergency remote floor request trigger lost");
  // TS 24.379 annex F.1.2, F.1.3 2) a), c): <req-type> and <resp-type> are written as contentType, type "Normal" with
  // the value in <mcpttString> (TS 24.281 annex F.1.2: <mcvideoString>).
  check(mcptt_info_xml(status_request)
                .find("<req-type type=\"Normal\"><mcpttString>emergency-remote-floor-request-trigger</mcpttString>"
                      "</req-type>") != std::string::npos,
        "<req-type> not written as contentType");
  {
    McpttInfo response;
    response.service = {{"resp-type", "ad-hoc-emergency-alert-participant-criteria-modification"}};
    check(mcptt_info_xml(response).find("<resp-type type=\"Normal\"><mcpttString>ad-hoc-emergency-alert-participant-"
                                        "criteria-modification</mcpttString></resp-type>") != std::string::npos,
          "<resp-type> not written as contentType");
    check(service_info_xml(status_request, mcvideo_service)
                  .find("<req-type type=\"Normal\"><mcvideoString>emergency-remote-floor-request-trigger"
                        "</mcvideoString></req-type>") != std::string::npos,
          "MCVideo <req-type> not written in <mcvideoString>");
  }
  // Both forms are read: the contentType (with or without "type") and the bare text older peers send.
  {
    const std::string bare = "<?xml version=\"1.0\"?><mcpttinfo xmlns=\"urn:3gpp:ns:mcpttInfo:1.0\"><mcptt-Params>"
                             "<anyExt><req-type>fa-user-status-determination</req-type><resp-type>ad-hoc-emergency-"
                             "alert-participant-criteria-modification</resp-type></anyExt></mcptt-Params></mcpttinfo>";
    const auto bare_copy = parse_mcptt_info(bare);
    check(bare_copy.service.at("req-type") == "fa-user-status-determination" &&
              bare_copy.service.at("resp-type") == "ad-hoc-emergency-alert-participant-criteria-modification",
          "bare-text <req-type>/<resp-type> not read");
  }
  const std::string wrapped_trigger =
      "<?xml version=\"1.0\"?><mcpttinfo xmlns=\"urn:3gpp:ns:mcpttInfo:1.0\"><mcptt-Params><anyExt>"
      "<req-type type=\"Normal\"><mcpttString>emergency-remote-floor-request-trigger</mcpttString></req-type>"
      "<resp-type><mcpttString>ad-hoc-emergency-alert-participant-criteria-modification</mcpttString></resp-type>"
      "</anyExt></mcptt-Params></mcpttinfo>";
  check(parse_mcptt_info(wrapped_trigger).service.at("req-type") == "emergency-remote-floor-request-trigger",
        "<req-type> in <mcpttString> not read");
  check(parse_mcptt_info(wrapped_trigger).service.at("resp-type") ==
            "ad-hoc-emergency-alert-participant-criteria-modification",
        "<resp-type> in <mcpttString> not read");
  // TS 24.379 annex F.1.3 w) and ah), clause 11.1.9.2.1 1A) and 2) d) i) D): <forwarding-other-list> entries read,
  // <forwarded-by-functional-alias> written and read.
  {
    McpttInfo forwarding;
    forwarding.service = {{"request-type", "forward-private-call-request"},
                          {"forwarded-by-functional-alias", "sip:fa@example.com"}};
    auto xml = mcptt_info_xml(forwarding);
    const auto end = xml.find("</anyExt>");
    check(end != std::string::npos, "forwarding anyExt written");
    xml.insert(end, "<forwarding-other-list><entry><uri-entry>sip:b@example.com</uri-entry></entry>"
                    "</forwarding-other-list>");
    const auto parsed = parse_mcptt_info(xml);
    check(parsed.forwarding_other_list == std::vector<ForwardingEntry>{{"sip:b@example.com", "", {}}} &&
              !parsed.forwarding_immediate_list &&
              parsed.service.at("forwarded-by-functional-alias") == "sip:fa@example.com",
          "forwarding-other-list / forwarded-by-functional-alias");
  }
  // TS 24.379 clause 11.1.1.2.1.1 14C) c), e) ii) C), D) and annex F.1.3 w): the forwarding lists of a forwarded call
  // are written back as read: each <entry> with its <uri-entry>, <display-name> and <anyExt> elements, an empty
  // <forwarding-immediate-list> kept as present.
  {
    McpttInfo forwarded;
    forwarded.session_type = "private";
    forwarded.service = {{"call-forwarding-ind", "true"}, {"forwarding-sequence-number", "1"}};
    forwarded.forwarding_immediate_list = std::vector<ForwardingEntry>{};
    forwarded.forwarding_other_list = std::vector<ForwardingEntry>{
        {"sip:d@example.com",
         "D",
         {{"forwarding-sequence-number", "1"},
          {"forwarded-by-mcptt-id", "sip:d@example.com"},
          {"forwarding-target-orig-id", "sip:alice@example.com"},
          {"forwarding-target-is-functional-alias", "false"},
          {"forwarding-target-id", "sip:alice@example.com"},
          {"forwarding-reason", "no-answer"}}}};
    const auto xml = mcptt_info_xml(forwarded);
    check(xml.find("<forwarding-immediate-list></forwarding-immediate-list><forwarding-other-list><entry>"
                   "<uri-entry>sip:d@example.com</uri-entry><display-name>D</display-name><anyExt>"
                   "<forwarding-sequence-number>1</forwarding-sequence-number>") != std::string::npos,
          ("forwarding lists written: " + xml).c_str());
    const auto parsed = parse_mcptt_info(xml);
    check(parsed.forwarding_immediate_list == forwarded.forwarding_immediate_list &&
              parsed.forwarding_other_list == forwarded.forwarding_other_list,
          "forwarding lists round trip");
    // Entries of other namespaces are skipped; bad values of the entry's <anyExt> are refused.
    auto foreign = xml;
    foreign.insert(foreign.find("</anyExt></entry>"), "<x:other xmlns:x=\"urn:example\">1</x:other>");
    check(parse_mcptt_info(foreign).forwarding_other_list == forwarded.forwarding_other_list,
          "foreign element of a forwarding entry not skipped");
    for (const auto &[from, to] : std::vector<std::pair<std::string, std::string>>{
             {"<forwarding-reason>no-answer<", "<forwarding-reason>later<"},
             {"<forwarding-sequence-number>1</forwarding-sequence-number><forwarded-by",
              "<forwarding-sequence-number>-1</forwarding-sequence-number><forwarded-by"},
             {"<forwarding-target-is-functional-alias>false<", "<forwarding-target-is-functional-alias>no<"},
             {"<uri-entry>sip:d@example.com<", "<uri-entry>not a uri<"}}) {
      auto bad = xml;
      const auto at = bad.find(from);
      check(at != std::string::npos, ("forwarding entry fixture: " + from).c_str());
      bad.replace(at, from.size(), to);
      bool refused = false;
      try {
        (void)parse_mcptt_info(bad);
      } catch (const std::exception &) {
        refused = true;
      }
      check(refused, ("bad forwarding entry accepted: " + to).c_str());
    }
  }
  // TS 24.379 clause 6.3.3.1.26 5) c): the ad hoc group call redirection, <partner-mcptt-id> and <primary-mcptt-id>.
  McpttInfo migrated_call;
  migrated_call.calling_group = "sip:adhoc-1@example.com";
  migrated_call.service = {{"forwarding-reason", "migrated"}};
  migrated_call.partner_mcvideo_id = "sip:partner@example.net";
  migrated_call.primary_mcvideo_id = "sip:primary@example.com";
  const auto migrated_xml = mcptt_info_xml(migrated_call);
  check(migrated_xml.find("<partner-mcptt-id ") != std::string::npos &&
            migrated_xml.find("<primary-mcptt-id ") != std::string::npos,
        "MCPTT redirection IDs written as <partner-mcptt-id>, <primary-mcptt-id>");
  const auto redirected = parse_mcptt_info(migrated_xml);
  check(redirected.partner_mcvideo_id == migrated_call.partner_mcvideo_id &&
            redirected.primary_mcvideo_id == migrated_call.primary_mcvideo_id,
        "MCPTT redirection IDs lost");
  // TS 24.379 clause 17.2.2.1.1 10) c) iii) and 17.4.2.2 11): <end-to-end-security>, then <preconfigured-group-id>.
  McpttInfo secured_adhoc;
  secured_adhoc.session_type = "adhoc";
  secured_adhoc.end_to_end_security = true;
  secured_adhoc.preconfigured_group_id = "sip:adhoc-config@example.com";
  const auto secured = parse_mcptt_info(mcptt_info_xml(secured_adhoc));
  check(secured.end_to_end_security == true && secured.preconfigured_group_id == secured_adhoc.preconfigured_group_id,
        "end-to-end-security or preconfigured-group-id lost");
  // TS 24.379 clauses 10.1.1.2.1.1 14) f), 10.1.2.2.2.1 3) c) ii) E), 17.2.2.2.1 12) c) ii): <user-requested-priority>;
  // clause 17.4.2.1.1 4) f): <used-priority>; annex F.1.2: global elements of type xs:nonNegativeInteger in <anyExt>.
  McpttInfo prioritised;
  prioritised.session_type = "adhoc";
  prioritised.user_requested_priority = 12;
  const auto prioritised_xml = mcptt_info_xml(prioritised);
  check(prioritised_xml.find("<anyExt><user-requested-priority>12</user-requested-priority></anyExt>") !=
            std::string::npos,
        "<user-requested-priority> not written in <anyExt>");
  const auto prioritised_back = parse_mcptt_info(prioritised_xml);
  check(prioritised_back.user_requested_priority == 12u && !prioritised_back.used_priority,
        "<user-requested-priority> lost");
  McpttInfo used;
  used.used_priority = 0;
  check(parse_mcptt_info(mcptt_info_xml(used)).used_priority == 0u, "<used-priority> 0 lost");
  check(!parse_mcptt_info(mcptt_info_xml(McpttInfo{})).user_requested_priority, "no priority read as one");
  const auto with_priority = [](const std::string &value) {
    return "<?xml version=\"1.0\"?><mcpttinfo xmlns=\"urn:3gpp:ns:mcpttInfo:1.0\"><mcptt-Params><anyExt>"
           "<user-requested-priority>" + value + "</user-requested-priority></anyExt></mcptt-Params></mcpttinfo>";
  };
  check(parse_mcptt_info(with_priority(" +007 ")).user_requested_priority == 7u,
        "xs:nonNegativeInteger with sign, leading zeros and whitespace refused");
  for (const auto *bad : {"-1", "", "1.5", "x", "12345678901"})
    rejects([&] { (void)parse_mcptt_info(with_priority(bad)); });
  // TS 24.379 clause 10.1.1.2.1.1 14) g): <remotely-initiated-call-request-ind> (contentType, <mcpttBoolean>).
  McpttInfo remote_call;
  remote_call.remotely_initiated_call_request = true;
  const auto remote_call_xml = mcptt_info_xml(remote_call);
  check(remote_call_xml.find("<remotely-initiated-call-request-ind type=\"Normal\"><mcpttBoolean>true</mcpttBoolean>") !=
                std::string::npos &&
            parse_mcptt_info(remote_call_xml).remotely_initiated_call_request == true,
        "remotely-initiated-call-request-ind lost");
  // TS 24.379 clauses 11.1.8.2.3 and 11.1.8.2.1: announced transfer, <transfer-announced-ind> and
  // <replaces-header-value>.
  McpttInfo announced;
  announced.service = {{"transfer-announced-ind", "true"}};
  check(parse_mcptt_info(mcptt_info_xml(announced)).service == announced.service, "transfer-announced-ind lost");
  announced.service = {{"request-type", "transfer-private-call-request"},
                       {"replaces-header-value", "abc@h;to-tag=1;from-tag=2"}};
  check(parse_mcptt_info(mcptt_info_xml(announced)).service == announced.service, "replaces-header-value lost");
  // TS 24.379 clause 6.2.3.1.1 step 7a: the core's "Call-ID;from-tag;to-tag".
  announced.service["replaces-header-value"] = "abc@h;2;1";
  check(parse_mcptt_info(mcptt_info_xml(announced)).service == announced.service, "core replaces-header-value lost");
  for (const auto *bad : {"abc@h", ";to-tag=1;from-tag=2", "abc@h;2", ";2;1", "abc@h;to-tag=1", "abc@h;to-tag=1;from-tag=2\r\nX: y"}) {
    announced.service["replaces-header-value"] = bad;
    rejects([&] { (void)mcptt_info_xml(announced); });
  }
  // TS 24.379 clause 11.1.1.2.1.1 14B), 14C) a1), annex F.1.3 af): <forwarding-sequence-number>.
  McpttInfo counted;
  counted.service = {{"call-forwarding-ind", "true"}, {"forwarding-sequence-number", "1"}};
  check(parse_mcptt_info(mcptt_info_xml(counted)).service == counted.service, "forwarding-sequence-number lost");
  for (const auto *bad : {"", "-1", "x", "1234567890"}) {
    counted.service["forwarding-sequence-number"] = bad;
    rejects([&] { (void)mcptt_info_xml(counted); });
  }
  // TS 24.379 clause 11.1.1.3.2 step 4a b iii: <PrivateCallKMSURI> of a forwarding.
  McpttInfo moved;
  moved.service = {{"request-type", "forward-private-call-request"}, {"forwarding-reason", "manual-input"}};
  moved.private_call_kms_uri = "https://kms.other.example";
  const auto moved_xml = mcptt_info_xml(moved);
  check(moved_xml.find("<PrivateCallKMSURI><PrivateCallKMSURI><uri-entry>https://kms.other.example</uri-entry>") !=
            std::string::npos,
        "PrivateCallKMSURI not nested");
  check(parse_mcptt_info(moved_xml).private_call_kms_uri == moved.private_call_kms_uri, "PrivateCallKMSURI lost");
  moved.private_call_kms_uri = "not a uri";
  rejects([&] { (void)mcptt_info_xml(moved); });
  // TS 24.281 clause 6.2.0.1 and annex F.1.3 ah) (TS 24.379 forwardingReasonType): the notification of ad hoc group call
  // redirection carries <forwarding-reason> "migrated".
  {
    const auto redirected = parse_service_info(
        "<mcvideoinfo xmlns=\"urn:3gpp:ns:mcvideoInfo:1.0\"><mcvideo-Params><anyExt><forwarding-reason>migrated"
        "</forwarding-reason></anyExt></mcvideo-Params></mcvideoinfo>",
        mcvideo_service);
    check(redirected.service.contains("forwarding-reason") && redirected.service.at("forwarding-reason") == "migrated",
          "forwarding-reason migrated (ad hoc group call redirection)");
    rejects([] {
      (void)parse_service_info("<mcvideoinfo xmlns=\"urn:3gpp:ns:mcvideoInfo:1.0\"><mcvideo-Params><anyExt>"
                               "<forwarding-reason></forwarding-reason></anyExt></mcvideo-Params></mcvideoinfo>",
                               mcvideo_service);
    });
  }
  // RFC 2046 section 5.1.1: the CRLF PJSIP writes before the first delimiter.
  check(parse_body_parts("multipart/mixed; boundary=b", "\r\n--b\r\nContent-Type: text/plain\r\n\r\nx\r\n--b--\r\n")
                .size() == 1,
        "multipart body with a leading CRLF");
  // TS 24.379 annex F.1: the functional alias elements of <mcpttinfo>.
  McpttInfo aliased;
  aliased.session_type = "private";
  aliased.functional_alias = "sip:dispatcher@mcx.test";
  aliased.call_to_functional_alias = true;
  aliased.called_functional_alias = "sip:medic@mcx.test";
  const auto aliased_copy = parse_mcptt_info(mcptt_info_xml(aliased));
  check(aliased_copy.functional_alias == "sip:dispatcher@mcx.test" && aliased_copy.call_to_functional_alias == true &&
            aliased_copy.called_functional_alias == "sip:medic@mcx.test",
        "functional alias elements lost");
  // Both are contentType (TS 24.379 annex F.1.2): the URI in <mcpttURI>, or <mcvideoURI> for MCVideo. A bare
  // URI, as this codec sent before, still parses.
  const auto aliased_xml = mcptt_info_xml(aliased);
  const std::string wrapped_alias =
      "<functional-alias-URI type=\"Normal\"><mcpttURI>sip:dispatcher@mcx.test</mcpttURI></functional-alias-URI>";
  check(aliased_xml.find(wrapped_alias) != std::string::npos &&
            aliased_xml.find("<called-functional-alias-URI type=\"Normal\"><mcpttURI>sip:medic@mcx.test</mcpttURI>") !=
                std::string::npos,
        "functional alias URIs not in contentType form");
  check(service_info_xml(aliased, mcvideo_service)
                .find("<called-functional-alias-URI type=\"Normal\"><mcvideoURI>sip:medic@mcx.test") !=
            std::string::npos,
        "MCVideo functional alias URI not in contentType form");
  auto bare_alias = aliased_xml;
  bare_alias.replace(bare_alias.find(wrapped_alias), wrapped_alias.size(),
                     "<functional-alias-URI>sip:dispatcher@mcx.test</functional-alias-URI>");
  check(parse_mcptt_info(bare_alias).functional_alias == "sip:dispatcher@mcx.test",
        "bare functional alias URI refused");
  aliased.functional_alias = "sip:a\"b@mcx.test";
  rejects([&] { (void)mcptt_info_xml(aliased); });
  // TS 24.379 clause 9A.3.1.2: the functional alias PIDF request.
  FunctionalAliasRequest fa{
      "sip:alice@mcx.test", "urn:uuid:1", "p1", {"sip:dispatcher@mcx.test", "sip:medic@mcx.test"}, true};
  const auto fa_xml = functional_alias_xml(fa);
  check(is_functional_alias_pidf(fa_xml) &&
            !is_functional_alias_pidf(affiliation_xml({"sip:alice@mcx.test", "c", "p", {}, {}}, false)),
        "functional alias PIDF not recognised");
  const auto fa_copy = parse_functional_alias(fa_xml);
  check(fa_copy.user_id == fa.user_id && fa_copy.client_id == fa.client_id && fa_copy.publish_id == "p1" &&
            fa_copy.aliases == fa.aliases && fa_copy.take_over,
        "functional alias request lost");
  // RFC 3863 sections 4.1.1 and 4.4: <p-id-fa>, an extension element of <presence>, follows the <tuple>; a request
  // from an older peer with <p-id-fa> before the <tuple> is still read.
  check(fa_xml.find("</tuple><fa:p-id-fa>p1</fa:p-id-fa></presence>") != std::string::npos,
        "<p-id-fa> does not follow the <tuple>");
  {
    auto old_order = fa_xml;
    const std::string element = "<fa:p-id-fa>p1</fa:p-id-fa>";
    old_order.erase(old_order.find(element), element.size());
    old_order.insert(old_order.find("<tuple"), element);
    const auto old_copy = parse_functional_alias(old_order);
    check(old_copy.publish_id == "p1" && old_copy.aliases == fa.aliases && old_copy.take_over,
          "a request with <p-id-fa> before the <tuple> not read");
  }
  {
    // The namespaces are read from the parsed document: a namespace URI in a comment or an attribute value is not a
    // namespace of the document.
    auto affiliation = affiliation_xml({"sip:alice@mcx.test", "c", "p", {}, {}}, false);
    affiliation.insert(affiliation.find("<presence"), "<!-- urn:3gpp:ns:mcpttPresInfoFA:1.0 -->");
    check(!is_functional_alias_pidf(affiliation), "a namespace URI in a comment taken for a functional alias PIDF");
    auto mentioned = fa_xml;
    mentioned.replace(mentioned.find("urn:uuid:1"), 10, "urn:3gpp:ns:mcdataPresInfoFA:1.0");
    const auto mentioned_copy = parse_functional_alias(mentioned);
    check(!mentioned_copy.mcdata && !mentioned_copy.mcvideo, "a namespace URI in an attribute value counted");
    // A request without aliases declares its namespace on the root and has no element in it.
    FunctionalAliasRequest empty{"sip:alice@mcx.test", "urn:uuid:1", {}, {}, false};
    empty.mcdata = true;
    const auto empty_xml = functional_alias_xml(empty);
    check(is_functional_alias_pidf(empty_xml) && parse_functional_alias(empty_xml).mcdata,
          "declared functional alias namespace not recognised");
  }
  auto bad_fa = fa_xml;
  bad_fa.replace(bad_fa.find(">true<"), 6, ">maybe<");
  rejects([&] { (void)parse_functional_alias(bad_fa); });
  // TS 24.281 clause 20.3.1.2: the MCVideo request in its own namespace, which excludes the others.
  auto video_fa = fa;
  video_fa.mcvideo = true;
  const auto video_fa_xml = functional_alias_xml(video_fa);
  check(video_fa_xml.find("urn:3gpp:ns:mcvideoPresInfoFA:1.0") != std::string::npos &&
            is_functional_alias_pidf(video_fa_xml),
        "MCVideo functional alias namespace missing");
  const auto video_fa_copy = parse_functional_alias(video_fa_xml);
  check(video_fa_copy.mcvideo && !video_fa_copy.mcdata && video_fa_copy.aliases == fa.aliases &&
            video_fa_copy.take_over,
        "MCVideo functional alias request lost");
  auto mixed_fa = video_fa_xml;
  mixed_fa.replace(mixed_fa.find("<tuple"), 0, "<x xmlns=\"urn:3gpp:ns:mcpttPresInfoFA:1.0\"/>");
  rejects([&] { (void)parse_functional_alias(mixed_fa); });
  video_fa.mcdata = true;
  rejects([&] { (void)functional_alias_xml(video_fa); });
  // TS 24.379 clause 9A.3.1.2 and TS 24.281 clause 20.3.1.2: the per-user and per-functional alias status of a
  // NOTIFY.
  FunctionalAliasStatus per_user{
      "sip:alice@mcx.test",
      "urn:uuid:1",
      "p1",
      false,
      {{"sip:dispatcher@mcx.test", "", "activated", ""}, {"sip:medic@mcx.test", "", "take-over-possible", ""}}};
  per_user.mcvideo = true;
  const auto per_user_copy = parse_functional_alias_status(functional_alias_status_xml(per_user));
  check(per_user_copy.mcvideo && !per_user_copy.per_alias && per_user_copy.entity == per_user.entity &&
            per_user_copy.tuple_id == "urn:uuid:1" && per_user_copy.publish_id == "p1" &&
            per_user_copy.entries.size() == 2 && per_user_copy.entries[1].alias == "sip:medic@mcx.test" &&
            per_user_copy.entries[1].status == "take-over-possible",
        "per-user functional alias status lost");
  {
    // RFC 3863 sections 4.1.1 and 4.4: <p-id-fa> after the <tuple> in a NOTIFY too; the old order is still read.
    const auto per_user_xml = functional_alias_status_xml(per_user);
    check(per_user_xml.find("</tuple><fa:p-id-fa>p1</fa:p-id-fa></presence>") != std::string::npos,
          "status: <p-id-fa> does not follow the <tuple>");
    auto old_order = per_user_xml;
    const std::string element = "<fa:p-id-fa>p1</fa:p-id-fa>";
    old_order.erase(old_order.find(element), element.size());
    old_order.insert(old_order.find("<tuple"), element);
    const auto old_copy = parse_functional_alias_status(old_order);
    check(old_copy.publish_id == "p1" && old_copy.entries.size() == 2, "status with <p-id-fa> before <tuple> not read");
  }
  FunctionalAliasStatus per_alias{"sip:dispatcher@mcx.test",
                                  "sip:dispatcher@mcx.test",
                                  {},
                                  true,
                                  {{"", "sip:alice@mcx.test", "", ""}, {"", "sip:bob@mcx.test", "", ""}}};
  const auto per_alias_xml = functional_alias_status_xml(per_alias);
  const auto per_alias_copy = parse_functional_alias_status(per_alias_xml);
  check(!per_alias_copy.mcvideo && per_alias_copy.per_alias && per_alias_copy.entries.size() == 2 &&
            per_alias_copy.entries[1].user == "sip:bob@mcx.test" && is_functional_alias_pidf(per_alias_xml),
        "per-functional alias status lost");
  auto bad_status = per_user;
  bad_status.entries[0].status = "held";
  rejects([&] { (void)functional_alias_status_xml(bad_status); });
  auto mixed_status = per_alias_xml;
  mixed_status.replace(mixed_status.find("</status>"), 0, "<fa:functionalAlias functionalAliasID=\"sip:x@mcx.test\"/>");
  rejects([&] { (void)parse_functional_alias_status(mixed_status); });
  // TS 24.379 clauses 9A.2.2.2.6 and 9A.2.2.3.5 between MCPTT servers: the user in the tuple id, the take-over
  // request and the "expires" of an activation; a user no longer active is a document without a tuple.
  FunctionalAliasStatus onward;
  onward.entity = "sip:dispatcher@mcx.test";
  onward.tuple_id = "sip:alice@mcx.test";
  onward.per_alias = true;
  onward.publish_id = "p9";
  onward.take_over = true;
  onward.entries.push_back({"", "sip:alice@mcx.test", "activating", "2106-02-07T06:28:15Z"});
  const auto onward_copy = parse_functional_alias_status(functional_alias_status_xml(onward));
  check(onward_copy.per_alias && onward_copy.take_over && onward_copy.tuple_id == "sip:alice@mcx.test" &&
            onward_copy.entries.size() == 1 && onward_copy.entries[0].status == "activating" &&
            onward_copy.entries[0].expires == "2106-02-07T06:28:15Z",
        "functional alias status between servers lost");
  FunctionalAliasStatus inactive;
  inactive.entity = "sip:dispatcher@mcx.test";
  inactive.publish_id = "p10";
  const auto inactive_xml = functional_alias_status_xml(inactive);
  const auto inactive_copy = parse_functional_alias_status(inactive_xml);
  check(inactive_xml.find("<tuple") == std::string::npos && inactive_copy.tuple_id.empty() &&
            inactive_copy.entries.empty() && inactive_copy.publish_id == "p10",
        "functional alias status without a tuple lost");
  auto stray = inactive;
  stray.entries.push_back({"", "sip:alice@mcx.test", "", ""});
  rejects([&] { (void)functional_alias_status_xml(stray); });
  // TS 24.379 clause 9A.3.2.2: the per-user filter of a functional alias status subscription.
  const auto filter = functional_alias_filter_xml("sip:alice@mcx.test");
  check(parse_functional_alias_filter(filter) == "sip:alice@mcx.test" &&
            filter.find("urn:3gpp:ns:mcpttPresInfoFA:1.0") != std::string::npos,
        "functional alias filter lost");
  check(parse_functional_alias_filter(functional_alias_filter_xml("sip:bob@mcx.test", false, true)) ==
            "sip:bob@mcx.test",
        "MCVideo functional alias filter lost");
  rejects([&] { (void)functional_alias_filter_xml("sip:a\"@mcx.test"); });
  check(parse_functional_alias_filter("<filter-set xmlns=\"urn:ietf:params:xml:ns:simple-filter\"/>").empty(),
        "an empty filter names a user");
  // TS 24.379 clause 16 and annex F.7: group and user regroups, and a removal naming neither list.
  Regroup users_regroup{
      "create", "sip:regroup-1@mcx.test", "sip:preconf@mcx.test", {}, {"sip:alice@mcx.test", "sip:bob@mcx.test"}};
  const auto users_copy = parse_regroup(regroup_xml(users_regroup));
  check(users_copy.action == "create" && users_copy.regroup_uri == users_regroup.regroup_uri &&
            users_copy.preconfigured_group == users_regroup.preconfigured_group && users_copy.groups.empty() &&
            users_copy.users == users_regroup.users,
        "user regroup lost");
  Regroup groups_regroup{"create", "sip:regroup-2@mcx.test", "sip:preconf@mcx.test", {"sip:north@mcx.test"}, {}};
  check(parse_regroup(regroup_xml(groups_regroup)).groups == groups_regroup.groups, "group regroup lost");
  const Regroup removal{"remove", "sip:regroup-1@mcx.test", {}, {}, {}};
  const auto removal_copy = parse_regroup(regroup_xml(removal));
  check(removal_copy.action == "remove" && removal_copy.preconfigured_group.empty() && removal_copy.groups.empty() &&
            removal_copy.users.empty(),
        "bare regroup removal lost");
  rejects([&] { (void)regroup_xml({"create", "sip:regroup-3@mcx.test", "sip:preconf@mcx.test", {}, {}}); });
  rejects([&] { (void)regroup_xml({"create", "sip:regroup-3@mcx.test", {}, {}, {"sip:alice@mcx.test"}}); });
  rejects([&] {
    (void)regroup_xml(
        {"create", "sip:regroup-3@mcx.test", "sip:preconf@mcx.test", {"sip:north@mcx.test"}, {"sip:alice@mcx.test"}});
  });
  // TS 24.379 annex F.7.2: every identity of a regroup is a URI, and the document is bounded.
  rejects([&] { (void)regroup_xml({"create", "regroup 3", "sip:preconf@mcx.test", {"sip:north@mcx.test"}, {}}); });
  rejects([&] { (void)regroup_xml({"create", "sip:regroup-3@mcx.test", "sip:pre<conf", {"sip:north@mcx.test"}, {}}); });
  rejects([&] { (void)regroup_xml({"create", "sip:regroup-3@mcx.test", "sip:preconf@mcx.test", {"north"}, {}}); });
  rejects([&] { (void)regroup_xml({"create", "sip:regroup-3@mcx.test", "sip:preconf@mcx.test", {}, {"sip:a\"b"}}); });
  {
    Regroup large{"create", "sip:regroup-4@mcx.test", "sip:preconf@mcx.test", {}, {}};
    for (int index = 0; index < 20; ++index)
      large.users.push_back("sip:" + std::to_string(index) + std::string(4000, 'u') + "@mcx.test");
    rejects([&] { (void)regroup_xml(large); });
  }
  auto duplicate_user = regroup_xml(users_regroup);
  duplicate_user.replace(duplicate_user.find("sip:bob@mcx.test"), 16, "sip:alice@mcx.test");
  rejects([&] { (void)parse_regroup(duplicate_user); });
  auto bare_create = regroup_xml(removal);
  bare_create.replace(bare_create.find(">remove<"), 8, ">create<");
  rejects([&] { (void)parse_regroup(bare_create); });
  {
    // TS 24.379 clauses 6.3.2.4.1, 6.3.2.4.2 and 13.3.3.2: location elements of <anyExt>.
    McpttInfo area;
    area.request_uri = "sip:alice@example.org";
    area.associated_group = "sip:group@example.org";
    area.group_geo_area = false;
    area.emergency_alert_area = true;
    area.location_of_functional_alias = "sip:medic@example.org";
    const auto xml = mcptt_info_xml(area);
    const auto back = parse_mcptt_info(xml);
    check(back.group_geo_area == false && back.emergency_alert_area == true &&
              back.location_of_functional_alias == "sip:medic@example.org" &&
              back.associated_group == area.associated_group,
          "location indications round trip");
    check(xml.find("<location-of-functional-alias-URI type=\"Normal\"><mcpttURI>") != std::string::npos,
          "location-of-functional-alias-URI is a contentType");
  }
  {
    // TS 24.484 clause 9.3.2.1: the MCVideo user profile's identity, targets, groups and rights.
    const std::string video_profile =
        "<mcvideo-user-profile xmlns=\"urn:3gpp:ns:mcvideo:user-profile:1.0\" XUI-URI=\"sip:v@x\" "
        "user-profile-index=\"2\">"
        "<Status>true</Status><Common "
        "index=\"0\"><MCVideoUserID><uri-entry>sip:v@x</uri-entry></MCVideoUserID><PrivateCall>"
        "<PrivateCallList><PrivateCallOnNetwork><PrivateCallURI><uri-entry>sip:w@x</uri-entry></"
        "PrivateCallURI><PrivateCallKMSURI>"
        "<PrivateCallKMSURI><uri-entry>https://kms.x</uri-entry></PrivateCallKMSURI></PrivateCallKMSURI></"
        "PrivateCallOnNetwork>"
        "</PrivateCallList></PrivateCall></Common><OnNetwork "
        "index=\"0\"><MCVideoGroupInfo><MCVideo-Group-ID><uri-entry>sip:g@x"
        "</uri-entry></MCVideo-Group-ID></MCVideoGroupInfo></OnNetwork><cp:ruleset "
        "xmlns:cp=\"urn:ietf:params:xml:ns:common-policy\">"
        "<cp:rule "
        "id=\"r\"><cp:actions><allow-private-call>true</allow-private-call><anyExt><allow-adhoc-group-call>true"
        "</allow-adhoc-group-call></anyExt><allow-video-push-to-server xmlns=\"urn:openmcx:ns:userProfile:1.0\">true"
        "</allow-video-push-to-server><allow-transmit-data "
        "xmlns=\"urn:3gpp:ns:mcdata:user-profile:1.0\">true</allow-transmit-data>"
        "<allow-regroup "
        "xmlns=\"urn:3gpp:mcptt:user-profile:1.0\">true</allow-regroup></cp:actions></cp:rule></cp:ruleset>"
        "</mcvideo-user-profile>";
    const auto read = parse_mcvideo_profile(video_profile);
    check(read.user_id == "sip:v@x" && read.profile_index == 2 &&
              read.private_call_targets == std::vector<std::string>{"sip:w@x"} &&
              read.groups == std::vector<std::string>{"sip:g@x"} &&
              read.actions ==
                  std::set<std::string>({"allow-private-call", "allow-adhoc-group-call", "allow-video-push-to-server"}),
          "MCVideo user profile");
    check(!read.emergency_group_initiation.present && !read.imminent_group_initiation.present &&
              !read.group_emergency_alert.present && !read.emergency_private_recipient.present &&
              !read.private_emergency_alert.present,
          "MCVideo profile target entries absent");
    // TS 24.484 clause 9.3.2.1 items 8 d) ii), 8 e) and 9 f): the target entries of the priority requests that
    // TS 24.281 clauses 6.2.8.1.6, 6.2.8.1.8, 6.2.8.3.1.1 and 6.2.8.3.1.3 check.
    {
      auto targets = video_profile;
      targets.replace(targets.find("</PrivateCallList></PrivateCall>"), 32,
                      "</PrivateCallList><EmergencyCall><MCVideoPrivateRecipient><entry entry-info=\"UsePreConfigured\">"
                      "<uri-entry>sip:w@x</uri-entry></entry><ProSeUserID-entry><User-Info-ID>00</User-Info-ID>"
                      "</ProSeUserID-entry></MCVideoPrivateRecipient></EmergencyCall></PrivateCall>"
                      "<MCVideo-group-call><MaxSimultaneousCallsN6>1</MaxSimultaneousCallsN6><EmergencyCall>"
                      "<MCVideoGroupInitiation><entry entry-info=\"DedicatedGroup\"><uri-entry>sip:g@x</uri-entry>"
                      "</entry></MCVideoGroupInitiation></EmergencyCall><ImminentPerilCall><MCVideoGroupInitiation>"
                      "<entry entry-info=\"UseCurrentlySelectedGroup\"><uri-entry/></entry></MCVideoGroupInitiation>"
                      "</ImminentPerilCall><EmergencyAlert><entry entry-info=\"DedicatedGroup\"><uri-entry>sip:h@x"
                      "</uri-entry></entry></EmergencyAlert><Priority>1</Priority></MCVideo-group-call>");
      targets.replace(targets.find("</OnNetwork>"), 12,
                      "<PrivateEmergencyAlert><entry entry-info=\"LocallyDetermined\"><uri-entry/></entry>"
                      "</PrivateEmergencyAlert></OnNetwork>");
      const auto entries = parse_mcvideo_profile(targets);
      check(entries.emergency_group_initiation.present &&
                entries.emergency_group_initiation.entry_info == "DedicatedGroup" &&
                entries.emergency_group_initiation.uri == "sip:g@x",
            "MCVideoGroupInitiation of EmergencyCall");
      check(entries.imminent_group_initiation.present &&
                entries.imminent_group_initiation.entry_info == "UseCurrentlySelectedGroup" &&
                entries.imminent_group_initiation.uri.empty(),
            "MCVideoGroupInitiation of ImminentPerilCall");
      check(entries.group_emergency_alert.present && entries.group_emergency_alert.entry_info == "DedicatedGroup" &&
                entries.group_emergency_alert.uri == "sip:h@x",
            "EmergencyAlert of MCVideo-group-call");
      check(entries.emergency_private_recipient.present &&
                entries.emergency_private_recipient.entry_info == "UsePreConfigured" &&
                entries.emergency_private_recipient.uri == "sip:w@x",
            "MCVideoPrivateRecipient of PrivateCall EmergencyCall");
      check(entries.private_emergency_alert.present &&
                entries.private_emergency_alert.entry_info == "LocallyDetermined",
            "PrivateEmergencyAlert of OnNetwork");
      check(entries.actions == read.actions && entries.groups == read.groups, "target entries leave the rest");
      // TS 24.484 clause 9.3.2.1 item 8 e) v): <Priority> of <MCVideo-group-call>; absent, the default 0.
      check(entries.group_call_priority == 1 && read.group_call_priority == 0, "MCVideo group call Priority");
      auto high = targets;
      high.replace(high.find("<Priority>1</Priority>"), 22, "<Priority>255</Priority>");
      check(parse_mcvideo_profile(high).group_call_priority == 255, "MCVideo group call Priority 255");
      auto over = targets;
      over.replace(over.find("<Priority>1</Priority>"), 22, "<Priority>256</Priority>");
      rejects([&] { (void)parse_mcvideo_profile(over); });
    }
    auto other = video_profile;
    other.replace(other.find("XUI-URI=\"sip:v@x\""), 17, "XUI-URI=\"sip:o@x\"");
    rejects([&] { (void)parse_mcvideo_profile(other); });
    rejects([&] {
      (void)parse_mcvideo_profile("<mcptt-user-profile xmlns=\"urn:3gpp:mcptt:user-profile:1.0\" XUI-URI=\"sip:a@x\" "
                                  "user-profile-index=\"3\"><Status>true</Status></mcptt-user-profile>");
    });
    // TS 24.484 clause 9.3.2.1 item 10: functional aliases with their location criteria (TS 24.281 clause 20.2.1.4).
    {
      const auto at = [](double lat, double lon) {
        return "<Corner><Longitude>" + std::to_string(location::encode_longitude(lon)) + "</Longitude><Latitude>" +
               std::to_string(location::encode_latitude(lat)) + "</Latitude></Corner>";
      };
      const auto polygon = "<PolygonArea>" + at(45.0005, 9.999) + at(45.0005, 10.001) + at(45.0013, 10.001) +
                           at(45.0013, 9.999) + "</PolygonArea>";
      auto with_aliases = video_profile;
      with_aliases.replace(
          with_aliases.find("</OnNetwork>"), 12,
          "<anyExt><FunctionalAliasList><entry index=\"1\"><uri-entry>sip:fa1@x</uri-entry><anyExt>"
          "<LocationCriteriaForActivation><EnterSpecificArea>" +
              polygon +
              "</EnterSpecificArea></LocationCriteriaForActivation><LocationCriteriaForDeactivation>"
              "<ExitSpecificArea>" +
              polygon +
              "</ExitSpecificArea><ExitSpecificArea><EllipsoidArcArea><Center><Longitude>1</Longitude><Latitude>2"
              "</Latitude></Center><Radius>500</Radius><OffsetAngle>0</OffsetAngle><IncludedAngle>179"
              "</IncludedAngle></EllipsoidArcArea></ExitSpecificArea></LocationCriteriaForDeactivation>"
              "<manual-deactivation-not-allowed-if-location-criteria-met>true"
              "</manual-deactivation-not-allowed-if-location-criteria-met></anyExt></entry>"
              "<entry index=\"2\"><uri-entry>sip:fa2@x</uri-entry></entry></FunctionalAliasList></anyExt>"
              "</OnNetwork>");
      const auto read_aliases = parse_mcvideo_profile(with_aliases);
      check(read_aliases.functional_aliases.size() == 2, "MCVideo profile functional aliases");
      const auto &first = read_aliases.functional_aliases.front();
      check(first.alias == "sip:fa1@x" && first.activate_on_entry.size() == 1 && first.activate_on_exit.empty() &&
                first.deactivate_on_entry.empty() && first.deactivate_on_exit.size() == 2 &&
                first.manual_deactivation_locked && first.has_location_criteria(),
            "functional alias location criteria");
      check(first.activate_on_entry.front().polygon.size() == 4 &&
                location::inside(first.activate_on_entry.front(), 45.0009, 10.0) &&
                !location::inside(first.activate_on_entry.front(), 45.0018, 10.0),
            "functional alias area coordinates (TS 23.032 codes)");
      const auto &arc = first.deactivate_on_exit.back();
      check(arc.center && arc.center->longitude == 1 && arc.center->latitude == 2 && arc.radius == 500 &&
                arc.included_angle == 179,
            "functional alias ellipsoid arc");
      check(read_aliases.functional_aliases.back().alias == "sip:fa2@x" &&
                !read_aliases.functional_aliases.back().has_location_criteria(),
            "functional alias without criteria");
      auto two_corners = with_aliases;
      for (const auto &corner : {at(45.0013, 10.001), at(45.0013, 9.999)})
        two_corners.replace(two_corners.find(corner), corner.size(), "");
      rejects([&] { (void)parse_mcvideo_profile(two_corners); });
      // TS 24.484 clause 8.3.2.1 item 10 with TS 24.379 clauses 9A.2.1.4 and 9.2.1.7.2: the MCPTT profile's location rules:
      // functional alias criteria, the affiliation rules of an <MCPTTGroupInfo> entry (a <Speed>-constrained area only
      // counted) and the manual de-affiliation lock.
      const std::string mcptt_rules =
          "<mcptt-user-profile xmlns=\"urn:3gpp:mcptt:user-profile:1.0\" XUI-URI=\"sip:a@x\" user-profile-index=\"1\">"
          "<OnNetwork index=\"1\"><MCPTTGroupInfo><entry index=\"1\"><uri-entry>sip:ga@x</uri-entry><anyExt>"
          "<RulesForAffiliation><ListOfLocationCriteria><ExitSpecificArea>" +
          polygon +
          "</ExitSpecificArea></ListOfLocationCriteria><ListOfActiveFunctionalAliasCriteria><entry index=\"1\">"
          "<uri-entry>sip:fa1@x</uri-entry></entry></ListOfActiveFunctionalAliasCriteria></RulesForAffiliation>"
          "<RulesForDeaffiliation><ListOfLocationCriteria><EnterSpecificArea>" +
          polygon + "</EnterSpecificArea><EnterSpecificArea>" + polygon +
          "<anyExt><Speed><MinimumSpeed>5</MinimumSpeed><MaximumSpeed>9</MaximumSpeed></Speed></anyExt>"
          "</EnterSpecificArea></ListOfLocationCriteria></RulesForDeaffiliation>"
          "<manual-deaffiliation-not-allowed-if-affiliation-rules-are-met>true"
          "</manual-deaffiliation-not-allowed-if-affiliation-rules-are-met></anyExt></entry>"
          "<entry index=\"2\"><uri-entry>sip:gb@x</uri-entry></entry></MCPTTGroupInfo>"
          "<anyExt><FunctionalAliasList><entry index=\"1\"><uri-entry>sip:fa1@x</uri-entry><anyExt>"
          "<LocationCriteriaForActivation><EnterSpecificArea>" +
          polygon +
          "</EnterSpecificArea></LocationCriteriaForActivation></anyExt></entry></FunctionalAliasList>"
          "</anyExt></OnNetwork></mcptt-user-profile>";
      const auto rules = parse_mcptt_profile_rules(mcptt_rules);
      check(rules.functional_aliases.size() == 1 && rules.functional_aliases.front().alias == "sip:fa1@x" &&
                rules.functional_aliases.front().activate_on_entry.size() == 1,
            "MCPTT profile functional alias location criteria");
      check(rules.affiliation_rules.size() == 2, "MCPTT profile affiliation rules");
      const auto &join = rules.affiliation_rules.front(), &leave = rules.affiliation_rules.back();
      check(join.group == "sip:ga@x" && join.affiliate && join.location.exit.size() == 1 &&
                join.location.enter.empty() && join.aliases == std::vector<std::string>{"sip:fa1@x"},
            "RulesForAffiliation: exit area and functional alias criterion");
      check(leave.group == "sip:ga@x" && !leave.affiliate && leave.location.enter.size() == 1 &&
                leave.location.constrained == 1 && leave.aliases.empty(),
            "RulesForDeaffiliation: the speed-constrained area left out");
      check(rules.manual_deaffiliation_locked == std::set<std::string>{"sip:ga@x"}, "manual de-affiliation lock");
      check(parse_mcptt_profile_rules("<mcptt-user-profile xmlns=\"urn:3gpp:mcptt:user-profile:1.0\" "
                                      "XUI-URI=\"sip:a@x\"><OnNetwork/></mcptt-user-profile>")
                .affiliation_rules.empty(),
            "MCPTT profile without rules");
      rejects([&] { (void)parse_mcptt_profile_rules(with_aliases); }); // an MCVideo profile
      // TS 24.484 clause 10.3.2.1 items 9 b vii and 9 i ii with TS 24.282 clauses 22.2.1.4 and 8.2.6.2: the MCData
      // profile's location rules: the affiliation rules in the <anyExt> of an <MCDataGroupInfo>, the functional alias
      // criteria of its <FunctionalAliasList>.
      const std::string mcdata_rules =
          "<mcdata-user-profile xmlns=\"urn:3gpp:ns:mcdata:user-profile:1.0\" XUI-URI=\"sip:a@x\" "
          "user-profile-index=\"1\"><OnNetwork index=\"0\"><MCDataGroupInfo><MCData-Group-ID><uri-entry>sip:ga@x"
          "</uri-entry></MCData-Group-ID><anyExt><allow-store-group-comm-in-msgstore>true"
          "</allow-store-group-comm-in-msgstore><RulesForAffiliation><ListOfLocationCriteria><ExitSpecificArea>" +
          polygon +
          "</ExitSpecificArea></ListOfLocationCriteria></RulesForAffiliation><RulesForDeaffiliation>"
          "<ListOfLocationCriteria><EnterSpecificArea>" +
          polygon +
          "</EnterSpecificArea></ListOfLocationCriteria></RulesForDeaffiliation>"
          "<manual-deaffiliation-not-allowed-if-affiliation-rules-are-met>true"
          "</manual-deaffiliation-not-allowed-if-affiliation-rules-are-met></anyExt></MCDataGroupInfo>"
          "<MCDataGroupInfo><MCData-Group-ID><uri-entry>sip:gb@x</uri-entry></MCData-Group-ID></MCDataGroupInfo>"
          "<anyExt><FunctionalAliasList><entry index=\"1\"><uri-entry>sip:fa1@x</uri-entry><anyExt>"
          "<LocationCriteriaForActivation><EnterSpecificArea>" +
          polygon +
          "</EnterSpecificArea></LocationCriteriaForActivation></anyExt></entry></FunctionalAliasList>"
          "</anyExt></OnNetwork></mcdata-user-profile>";
      const auto data_rules = parse_mcdata_profile_rules(mcdata_rules);
      check(data_rules.functional_aliases.size() == 1 && data_rules.functional_aliases.front().alias == "sip:fa1@x" &&
                data_rules.functional_aliases.front().activate_on_entry.size() == 1,
            "MCData profile functional alias location criteria");
      check(data_rules.affiliation_rules.size() == 2 && data_rules.affiliation_rules.front().group == "sip:ga@x" &&
                data_rules.affiliation_rules.front().affiliate &&
                data_rules.affiliation_rules.front().location.exit.size() == 1 &&
                !data_rules.affiliation_rules.back().affiliate &&
                data_rules.affiliation_rules.back().location.enter.size() == 1,
            "MCData profile affiliation rules");
      check(data_rules.manual_deaffiliation_locked == std::set<std::string>{"sip:ga@x"},
            "MCData manual de-affiliation lock");
      rejects([&] { (void)parse_mcdata_profile_rules(mcptt_rules); }); // an MCPTT profile
      // TS 24.484 clause 9.3.2.1 item 9 b vi with TS 24.281 clauses 8.2.1.7.2 and 8.2.1.2: the MCVideo profile's
      // affiliation rules in the <anyExt> of an <MCVideoGroupInfo> (a functional alias criterion and an area).
      const std::string mcvideo_rules =
          "<mcvideo-user-profile xmlns=\"urn:3gpp:ns:mcvideo:user-profile:1.0\" XUI-URI=\"sip:a@x\" "
          "user-profile-index=\"1\"><OnNetwork index=\"0\"><MCVideoGroupInfo><MCVideo-Group-ID><uri-entry>sip:ga@x"
          "</uri-entry></MCVideo-Group-ID><anyExt><RulesForAffiliation><ListOfActiveFunctionalAliasCriteria>"
          "<entry index=\"1\"><uri-entry>sip:fa1@x</uri-entry></entry></ListOfActiveFunctionalAliasCriteria>"
          "</RulesForAffiliation><RulesForDeaffiliation><ListOfLocationCriteria><ExitSpecificArea>" +
          polygon +
          "</ExitSpecificArea></ListOfLocationCriteria></RulesForDeaffiliation>"
          "<manual-deaffiliation-not-allowed-if-affiliation-rules-are-met>true"
          "</manual-deaffiliation-not-allowed-if-affiliation-rules-are-met></anyExt></MCVideoGroupInfo>"
          "<MCVideoGroupInfo><MCVideo-Group-ID><uri-entry>sip:gb@x</uri-entry></MCVideo-Group-ID></MCVideoGroupInfo>"
          "</OnNetwork></mcvideo-user-profile>";
      const auto video_rules = parse_mcvideo_profile_rules(mcvideo_rules);
      check(video_rules.affiliation_rules.size() == 2 && video_rules.affiliation_rules.front().group == "sip:ga@x" &&
                video_rules.affiliation_rules.front().affiliate &&
                video_rules.affiliation_rules.front().aliases == std::vector<std::string>{"sip:fa1@x"} &&
                video_rules.affiliation_rules.front().location.empty() &&
                !video_rules.affiliation_rules.back().affiliate &&
                video_rules.affiliation_rules.back().location.exit.size() == 1,
            "MCVideo profile affiliation rules");
      check(video_rules.manual_deaffiliation_locked == std::set<std::string>{"sip:ga@x"},
            "MCVideo manual de-affiliation lock");
      rejects([&] { (void)parse_mcvideo_profile_rules(mcdata_rules); }); // an MCData profile
      // TS 24.481 clause 7.2.4.2 with TS 24.379 clause 9.2.1.7.3: a group document's geographic areas.
      const auto group_doc = [](const std::string &list_service_extra) {
        return "<group xmlns=\"urn:oma:xml:poc:list-service\" xmlns:gi=\"urn:3gpp:ns:mcpttGroupInfo:1.0\">"
               "<list-service uri=\"sip:ga@x\">" +
               list_service_extra + "</list-service></group>";
      };
      auto gi = polygon;
      for (const auto &[from, to] : {std::pair<std::string, std::string>{"<PolygonArea>", "<gi:PolygonArea>"},
                                     {"</PolygonArea>", "</gi:PolygonArea>"},
                                     {"<Corner>", "<gi:Corner>"},
                                     {"</Corner>", "</gi:Corner>"},
                                     {"<Longitude>", "<gi:Longitude>"},
                                     {"</Longitude>", "</gi:Longitude>"},
                                     {"<Latitude>", "<gi:Latitude>"},
                                     {"</Latitude>", "</gi:Latitude>"}})
        for (auto at_pos = gi.find(from); at_pos != std::string::npos; at_pos = gi.find(from, at_pos + to.size()))
          gi.replace(at_pos, from.size(), to);
      const auto areas = parse_group_geographic_areas(
          group_doc("<gi:mandatory-geographic-area>" + gi + gi + "</gi:mandatory-geographic-area>"));
      check(areas.mandatory.size() == 2 && areas.permitted.empty() &&
                location::inside(areas.mandatory.front(), 45.0009, 10.0),
            "group mandatory geographic area");
      check(parse_group_geographic_areas(group_doc("")).mandatory.empty(), "group without geographic areas");
      rejects([&] { (void)parse_group_geographic_areas(group_doc("<gi:permitted-geographic-area/>")); });
    }
    // TS 24.484 clause 10.3.2.1: the MCData user profile: identity, index and the MCData rights only.
    const std::string data_profile =
        "<mcdata-user-profile xmlns=\"urn:3gpp:ns:mcdata:user-profile:1.0\" XUI-URI=\"sip:d@x\" "
        "user-profile-index=\"2\"><Status>true</Status><Common index=\"0\"><MCDataUserID><uri-entry>sip:d@x"
        "</uri-entry></MCDataUserID></Common><cp:ruleset xmlns:cp=\"urn:ietf:params:xml:ns:common-policy\"><cp:rule "
        "id=\"r\"><cp:actions><allow-transmit-data>true</allow-transmit-data><allow-activate-emergency-alert>false"
        "</allow-activate-emergency-alert><anyExt><allow-takeover-functional-alias-other-user>true"
        "</allow-takeover-functional-alias-other-user></anyExt><allow-private-call "
        "xmlns=\"urn:3gpp:mcptt:user-profile:1.0\">true</allow-private-call></cp:actions></cp:rule></cp:ruleset>"
        "</mcdata-user-profile>";
    const auto data = parse_mcdata_profile(data_profile);
    check(data.user_id == "sip:d@x" && data.profile_index == 2 &&
              data.actions ==
                  std::set<std::string>({"allow-transmit-data", "allow-takeover-functional-alias-other-user"}),
          "MCData user profile");
    check(data.group_alert_entry_info.empty() && data.group_alert_uri.empty(), "no GroupEmergencyAlert entry");
    auto alerting = data_profile;
    alerting.replace(alerting.find("</MCDataUserID>") + 15, 0,
                     "<GroupEmergencyAlert><entry entry-info=\"DedicatedGroup\"><uri-entry>sip:g@x</uri-entry></entry>"
                     "</GroupEmergencyAlert>");
    const auto alert = parse_mcdata_profile(alerting);
    check(alert.group_alert_entry_info == "DedicatedGroup" && alert.group_alert_uri == "sip:g@x",
          "the <GroupEmergencyAlert> entry (TS 24.282 clause 6.2.8.1.6)");
    // TS 24.484 clause 10.3.2.1 item 11 b xx H): <MCData-group-call> in the actions' <anyExt> (TS 24.282 clause
    // 6.2.8.1.8 1)a), 1)b)); absent, empty.
    check(data.emergency_group_entry_info.empty() && data.imminent_group_entry_info.empty(), "no MCData-group-call");
    auto initiating = data_profile;
    initiating.replace(initiating.find("</anyExt><allow-private-call"), 0,
                       "<MCData-group-call><EmergencyCall><MCDataGroupInitiation><entry entry-info=\"DedicatedGroup\">"
                       "<uri-entry>sip:g@x</uri-entry></entry></MCDataGroupInitiation></EmergencyCall><ImminentPerilCall>"
                       "<MCDataGroupInitiation><entry entry-info=\"UseCurrentlySelectedGroup\"><uri-entry/></entry>"
                       "</MCDataGroupInitiation></ImminentPerilCall></MCData-group-call>");
    const auto initiation = parse_mcdata_profile(initiating);
    check(initiation.emergency_group_entry_info == "DedicatedGroup" && initiation.emergency_group_uri == "sip:g@x" &&
              initiation.imminent_group_entry_info == "UseCurrentlySelectedGroup" &&
              initiation.imminent_group_uri.empty(),
          "the <MCDataGroupInitiation> entries of <MCData-group-call> (TS 24.282 clause 6.2.8.1.8)");
    // TS 24.484 clause 10.3.2.1 item 9 i (TS 24.282 clause 10.2.2.1 p2): <MCDataContentServerURI> of <OnNetwork>'s
    // <anyExt>; absent, empty.
    check(data.content_server_uri.empty(), "no MCDataContentServerURI");
    {
      auto one = data_profile;
      one.replace(one.find("</Common>") + 9, 0,
                  "<OnNetwork index=\"0\"><One-To-One-EmergencyAlert><entry entry-info=\"UsePreConfigured\">"
                  "<uri-entry>sip:b@x</uri-entry></entry></One-To-One-EmergencyAlert></OnNetwork>");
      const auto parsed = parse_mcdata_profile(one);
      check(parsed.one_to_one_alert_entry_info == "UsePreConfigured" && parsed.one_to_one_alert_uri == "sip:b@x" &&
                data.one_to_one_alert_entry_info.empty(),
            "the <One-To-One-EmergencyAlert> entry (TS 24.282 clause 6.2.8.3.1.3 2))");
    }
    auto content = data_profile;
    content.replace(content.find("</Common>") + 9, 0,
                    "<OnNetwork index=\"0\"><anyExt><MCDataContentServerURI>https://msf.x:8443</MCDataContentServerURI>"
                    "</anyExt></OnNetwork>");
    check(parse_mcdata_profile(content).content_server_uri == "https://msf.x:8443",
          "the <MCDataContentServerURI> of the MCData user profile (TS 24.282 clause 10.2.2.1 p2)");
    auto stranger = data_profile;
    stranger.replace(stranger.find("XUI-URI=\"sip:d@x\""), 17, "XUI-URI=\"sip:o@x\"");
    rejects([&] { (void)parse_mcdata_profile(stranger); });
    rejects([&] { (void)parse_mcdata_profile(video_profile); });
    // TS 24.484 clause 10.3.2.1 item 8 j i: the one-to-one list and each target's KMS.
    auto listed = data_profile;
    listed.replace(listed.find("</MCDataUserID>"), 15,
                   "</MCDataUserID><One-to-One-Communication><One-to-One-CommunicationListEntry><MCData-ID><uri-entry>"
                   "sip:b@x</uri-entry></MCData-ID><MCData-ID-KMSURI><uri-entry>https://kms2.x</uri-entry>"
                   "</MCData-ID-KMSURI></One-to-One-CommunicationListEntry><One-to-One-CommunicationListEntry>"
                   "<MCData-ID><uri-entry>sip:c@x</uri-entry></MCData-ID></One-to-One-CommunicationListEntry>"
                   "</One-to-One-Communication>");
    const auto targets = parse_mcdata_profile(listed).one_to_one_kms;
    check(targets.size() == 2 && targets.at("sip:b@x") == "https://kms2.x" && targets.at("sip:c@x").empty(),
          "MCData one-to-one targets and their KMS");
  }
  {
    // RFC 3680 section 5: the registration information of the reg event package (TS 24.229 clause 5.1.1.5A).
    const auto info = parse_reginfo(
        "<?xml version=\"1.0\"?><reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" xmlns:x=\"urn:example\" "
        "version=\"2\" state=\"full\"><registration aor=\"sip:alice@mcx.test\" id=\"a1\" state=\"active\">"
        "<contact id=\"c1\" state=\"active\" event=\"shortened\" expires=\"60\" x:other=\"1\">"
        "<uri> sip:alice@192.0.2.1:5064;transport=tcp </uri><x:extension/></contact>"
        "<contact id=\"c2\" state=\"terminated\" event=\"deactivated\" callid=\" 3f7a@192.0.2.2 \" cseq=\"+012\">"
        "<uri>sip:alice@192.0.2.2</uri></contact>"
        "</registration><x:other/></reginfo>");
    check(info.version == "2" && info.full && info.registrations.size() == 1 &&
              info.registrations[0].aor == "sip:alice@mcx.test" && info.registrations[0].state == "active" &&
              info.registrations[0].contacts.size() == 2,
          "reginfo registration");
    const auto &shortened = info.registrations[0].contacts[0];
    check(shortened.state == "active" && shortened.event == "shortened" && shortened.expires == 60u &&
              shortened.uri == "sip:alice@192.0.2.1:5064;transport=tcp",
          "reginfo contact");
    check(!info.registrations[0].contacts[1].expires && info.registrations[0].contacts[1].event == "deactivated",
          "reginfo contact without expires");
    // RFC 3680 section 5.1: the contact's id, and the Call-ID and CSeq of the REGISTER behind the binding (TS 24.229
    // clause 5.1.1.7: the contact "belonging to this UE"); absent ones stay empty.
    check(shortened.id == "c1" && shortened.callid.empty() && !shortened.cseq, "reginfo contact without callid");
    check(info.registrations[0].contacts[1].id == "c2" && info.registrations[0].contacts[1].callid == "3f7a@192.0.2.2" &&
              info.registrations[0].contacts[1].cseq == 12u,
          "reginfo contact callid and cseq");
    rejects([] {
      (void)parse_reginfo("<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"0\" state=\"full\">"
                          "<registration aor=\"sip:a@x\" id=\"r\" state=\"active\"><contact id=\"c\" state=\"active\" "
                          "event=\"registered\" cseq=\"-1\"><uri>sip:a@h</uri></contact></registration></reginfo>");
    });
    check(!parse_reginfo("<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"0\" state=\"partial\"/>").full,
          "reginfo partial state");
    rejects([] { (void)parse_reginfo("<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" state=\"full\"/>"); });
    // RFC 3680 section 5.4: version is an xs:nonNegativeInteger (no upper bound), expires an xs:unsignedLong; the XML
    // Schema lexical forms ("+", "-" for zero only, leading zeros, collapsed white space).
    const auto numbers = [](std::string_view version, std::string_view expires) {
      return parse_reginfo("<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"" + std::string(version) +
                           "\" state=\"full\"><registration aor=\"sip:a@x\" id=\"r\" state=\"active\"><contact id=\"c\" "
                           "state=\"active\" event=\"registered\" expires=\"" + std::string(expires) +
                           "\"><uri>sip:a@h</uri></contact></registration></reginfo>");
    };
    const auto big = numbers("18446744073709551616", "18446744073709551615");
    check(big.version == "18446744073709551616" && big.registrations[0].contacts[0].expires == 18446744073709551615ull,
          "reginfo numbers beyond 32 bits");
    check(numbers(" +007 ", "+0060").version == "7" && numbers("-0", "0").version == "0" &&
              numbers("+007", "+0060").registrations[0].contacts[0].expires == 60u,
          "reginfo XML Schema integer forms");
    rejects([&] { (void)numbers("-1", "0"); });
    rejects([&] { (void)numbers("1", "18446744073709551616"); });
    rejects([&] { (void)numbers("1x", "0"); });
    // RFC 3680 section 5.2: version order and gaps on any number of digits.
    check(compare_reginfo_version("9", "10") < 0 && compare_reginfo_version("10", "9") > 0 &&
              compare_reginfo_version("4294967296", "4294967296") == 0,
          "reginfo version order");
    // TS 24.229 clause 5.4.1.7: a network-initiated deregistration (third-party REGISTER, Expires 0) names the
    // registrations it ends by the callid of the terminated contacts of the reg event document in its message/sip
    // body. The binding of a newer registration (another Call-ID: the UE registered again on a new flow before the
    // server got the deregistration) stays; a deregistration that names none (the UE's own REGISTER) ends any.
    const std::string network =
        "REGISTER sip:mcx.test SIP/2.0\r\nFrom: <sip:bob@mcx.test>\r\nTo: <sip:bob@mcx.test>\r\nCall-ID: pub-1\r\n"
        "Contact: *\r\nExpires: 0\r\nContent-Type: application/reginfo+xml\r\n\r\n"
        "<?xml version=\"1.0\"?><reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"0\" state=\"full\">"
        "<registration aor=\"sip:bob@mcx.test\" id=\"r1\" state=\"terminated\"><contact id=\"c1\" state=\"terminated\" "
        "event=\"deactivated\" callid=\"old-flow@10.0.0.2\" cseq=\"4\"><uri>sip:bob@10.0.0.2:40001;ob</uri></contact>"
        "</registration></reginfo>";
    const auto ended = deregistered_call_ids(network);
    check(ended.size() == 1 && ended.front() == "old-flow@10.0.0.2", "deregistration names the ended registration");
    check(deregistration_ends_binding(ended, "old-flow@10.0.0.2"), "deregistration ends its own binding");
    check(!deregistration_ends_binding(ended, "new-flow@10.0.0.2"), "deregistration keeps a newer binding");
    check(deregistration_ends_binding(ended, ""), "deregistration ends a binding of unknown registration");
    const std::string user_initiated = "REGISTER sip:mcx.test SIP/2.0\r\nFrom: <sip:bob@mcx.test>\r\n"
                                       "To: <sip:bob@mcx.test>\r\nCall-ID: new-flow@10.0.0.2\r\nContact: *\r\n"
                                       "Expires: 0\r\n\r\n";
    check(deregistered_call_ids(user_initiated).empty() &&
              deregistration_ends_binding(deregistered_call_ids(user_initiated), "new-flow@10.0.0.2"),
          "a user-initiated deregistration ends the binding");
    check(deregistered_call_ids("not a fragment").empty(), "an unreadable fragment names no registration");
    check(sip_fragment_header(user_initiated, "call-id") == "new-flow@10.0.0.2" &&
              sip_fragment_header(user_initiated, "Resource-Share").empty(),
          "fragment header field");
    check(!reginfo_version_gap("2", "3") && reginfo_version_gap("2", "4") && !reginfo_version_gap("99", "100") &&
              reginfo_version_gap("99", "101") && !reginfo_version_gap("18446744073709551615", "18446744073709551616"),
          "reginfo version gap");
    rejects([] { (void)parse_reginfo("<reginfo xmlns=\"urn:other\" version=\"0\" state=\"full\"/>"); });
    rejects([] {
      (void)parse_reginfo("<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"0\" state=\"full\">"
                          "<registration aor=\"sip:a@x\" id=\"r\" state=\"active\"><contact id=\"c\" "
                          "state=\"active\" event=\"registered\"/></registration></reginfo>");
    });
  }
  std::cout << "MCPTT XML, PIDF, multipart and SDP tests passed\n";
}
