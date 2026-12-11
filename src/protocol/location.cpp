//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Emergency location documents: the <location-info> Report of type Emergency with the current coordinate, for
// MCPTT, MCData and MCVideo.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.282 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), RFC 2046.

#include "protocol_internal.hpp"

namespace mcx {

namespace {
// TS 24.379 annex F.3, TS 24.282 annex D.4 and TS 24.281 annex F.3: the location-info namespaces of the services.
constexpr const char *mcptt_location_ns = "urn:3gpp:ns:mcpttLocationInfo:1.0";
constexpr const char *mcdata_location_ns = "urn:3gpp:ns:mcdataLocationInfo:1.0";
constexpr const char *mcvideo_location_ns = "urn:3gpp:ns:mcvideoLocationInfo:1.0";

//------------------------------------------------------------------------------
// TS 24.379 annex F.3.2, TS 24.282 annex D.4, TS 24.281 annex F.3: reads an Emergency <Report> that carries a
// <CurrentCoordinate>, in the expected namespace or, with none expected, in that of any MC service. With
// emergency_only, a well-formed <Report> of another ReportType (annex F.3.3: "NonEmergency") is no emergency
// location: none is returned instead of the refusal.
std::optional<EmergencyLocation> parse_location_in(std::string_view xml, const char *expected_ns,
                                                   bool emergency_only = false);
} // namespace

//------------------------------------------------------------------------------
// TS 24.379 annex F.3, TS 24.281 annex F.3 and TS 24.282 annex D.4: the emergency location document of the service;
// MCVideo's differs from MCPTT's in its namespace only, MCData's is emergency_location_xml(location, true).
std::string service_location_xml(const EmergencyLocation &location, const ServiceProfile &service) {
  if (location.current && service.service == Service::mcvideo) {
    location::Report report;
    report.emergency = true;
    report.location = *location.current;
    return location::to_xml(report, location::Service::Mcvideo);
  }
  if (service.service == Service::mcptt) return emergency_location_xml(location);
  if (service.service == Service::mcdata) return emergency_location_xml(location, true);
  auto xml = emergency_location_xml(location);
  const std::string from = mcptt_location_ns;
  return xml.replace(xml.find(from), from.size(), mcvideo_location_ns);
}

//------------------------------------------------------------------------------
// TS 24.379 annex F.3.2 (TS 24.282 annex D.4 with mcdata): writes an Emergency <Report> with the <CurrentCoordinate>
// longitude and latitude, each three bytes, unprotected ("Normal").
std::string emergency_location_xml(const EmergencyLocation &location, bool mcdata) {
  // TS 24.379 clause 6.3.3.1.12 step 4: a <CurrentLocation> without coordinate, written back as received.
  if (location.current) {
    location::Report report;
    report.emergency = true;
    report.location = *location.current;
    return location::to_xml(report, mcdata ? location::Service::Mcdata : location::Service::Mcptt);
  }
  if (location.latitude > 0xffffff || location.longitude > 0xffffff) invalid("emergency coordinate exceeds 24 bits");
  return std::string("<?xml version=\"1.0\"?><location-info xmlns=\"") +
         (mcdata ? mcdata_location_ns : mcptt_location_ns) +
         "\"><Report ReportType=\"Emergency\"><CurrentLocation><CurrentCoordinate>"
         "<longitude type=\"Normal\"><threebytes>" +
         std::to_string(location.longitude) +
         "</threebytes></longitude>"
         "<latitude type=\"Normal\"><threebytes>" +
         std::to_string(location.latitude) +
         "</threebytes></latitude>"
         "</CurrentCoordinate></CurrentLocation></Report></location-info>";
}

//------------------------------------------------------------------------------
// TS 24.379 annex F.3.2, TS 24.282 annex D.4, TS 24.281 annex F.3: reads an Emergency <Report>, in the namespace of
// any MC service: its <CurrentCoordinate>, or a <CurrentLocation> without one whole (EmergencyLocation::current).
EmergencyLocation parse_emergency_location(std::string_view xml) { return *parse_location_in(xml, nullptr); }

namespace {
//------------------------------------------------------------------------------
// TS 24.379 annex F.3.2, TS 24.282 annex D.4, TS 24.281 annex F.3: reads an Emergency <Report> that carries exactly
// a <CurrentCoordinate>, in the expected namespace or, with none expected, in that of any MC service; protected
// coordinates are read in the clear: "Normal", or "Encrypted" once the server decrypted them (TS 24.379 clause
// 6.6.2.4.2), which leaves a plain <threebytes>; still encrypted content is refused.
std::optional<EmergencyLocation> parse_location_in(std::string_view xml, const char *expected_ns,
                                                   bool emergency_only) {
  auto doc = document(xml);
  auto root = xmlDocGetRootElement(doc.get());
  // The MCPTT, MCData and MCVideo documents differ in namespace only (TS 24.379 annex F.3,
  // TS 24.282 annex D.4, TS 24.281 annex F.3).
  const char *ns = expected_ns != nullptr                           ? expected_ns
                   : is(root, "location-info", mcdata_location_ns)  ? mcdata_location_ns
                   : is(root, "location-info", mcvideo_location_ns) ? mcvideo_location_ns
                                                                    : mcptt_location_ns;
  if (!is(root, "location-info", ns)) invalid("invalid emergency location namespace or root");
  const auto children = [&](xmlNode *parent, std::initializer_list<const char *> names) {
    auto expected = names.begin();
    for (auto child = parent->children; child; child = child->next) {
      if (child->type == XML_ELEMENT_NODE) {
        if (expected == names.end() || !is(child, *expected++, ns))
          invalid("unsupported or duplicate emergency location element");
      } else if (child->type != XML_COMMENT_NODE && !trim(text(child)).empty())
        invalid("unexpected emergency location text");
    }
    if (expected != names.end()) invalid("missing emergency location element");
  };
  // Annex F.3.2: the elements a schema sequence allows after the ones read (other namespaces, <anyExt>, e.g. the
  // <locTimestamp> of <CurrentLocation>), skipped.
  const auto skip_tail = [&](xmlNode *child) {
    for (; child; child = child->next)
      if (child->type == XML_ELEMENT_NODE && !is(child, "anyExt", ns) &&
          (child->ns && child->ns->href && std::string_view(reinterpret_cast<const char *>(child->ns->href)) == ns))
        invalid("unsupported or duplicate emergency location element");
  };
  const auto element_after = [](xmlNode *child) {
    for (child = child ? child->next : nullptr; child && child->type != XML_ELEMENT_NODE; child = child->next) {
    }
    return child;
  };
  children(root, {"Report"});
  auto report = unique_child(root, "Report", ns);
  const auto report_type = attr(report, "ReportType");
  // Annex F.3.3: "The <ReportType> attribute has two values "Emergency" and "NonEmergency"".
  if (report_type != "Emergency" && report_type != "NonEmergency") invalid("unknown location ReportType");
  // tReportType: <TriggerId>*, <mcptt-reporting-uri>?, <CurrentLocation>, then extensions.
  auto current = unique_child(report, "CurrentLocation", ns);
  for (auto child = report->children; child && child != current; child = child->next)
    if (child->type == XML_ELEMENT_NODE && !is(child, "TriggerId", ns) && !is(child, "mcptt-reporting-uri", ns))
      invalid("unsupported or duplicate emergency location element");
  skip_tail(element_after(current));
  if (report_type != "Emergency") {
    if (emergency_only) return std::nullopt;
    invalid("location report must be Emergency");
  }
  // TS 24.379 clause 6.2.9.1 step 2)c)i): a <CurrentLocation> populated as a configured
  // <EmergencyLocationInformation> asks may carry no <CurrentCoordinate> (annex F.3.3: every element of
  // tCurrentLocationType is optional); it is read whole, with the location reporting parser (which refuses
  // still encrypted content), and kept as received.
  if (!unique_child(current, "CurrentCoordinate", ns, false)) {
    const auto content = location::parse(xml);
    const auto *report = std::get_if<location::Report>(&content);
    if (!report || !report->emergency) invalid("location report must be Emergency");
    return EmergencyLocation{0, 0, report->location};
  }
  // tCurrentLocationType: the cell and area elements, then <CurrentCoordinate>, then extensions.
  auto coordinate = unique_child(current, "CurrentCoordinate", ns);
  for (auto child = current->children; child && child != coordinate; child = child->next)
    if (child->type == XML_ELEMENT_NODE && !is(child, "CurrentServingEcgi", ns) &&
        !is(child, "NeighbouringEcgi", ns) && !is(child, "MbmsSaId", ns) && !is(child, "MbsfnArea", ns))
      invalid("unsupported or duplicate emergency location element");
  skip_tail(element_after(coordinate));
  // tPointCoordinate: <longitude>, <latitude>, then extensions (<altitude>, accuracies).
  {
    auto first = coordinate->children;
    while (first && first->type != XML_ELEMENT_NODE) first = first->next;
    if (!first || !is(first, "longitude", ns)) invalid("missing emergency location element");
    auto second = element_after(first);
    if (!second || !is(second, "latitude", ns)) invalid("missing emergency location element");
    skip_tail(element_after(second));
  }
  const auto value = [&](const char *name) {
    auto element = unique_child(coordinate, name, ns);
    const auto protection = attr(element, "type");
    if (!protection.empty() && protection != "Normal" && protection != "Encrypted")
      invalid("unsupported emergency location protection");
    children(element, {"threebytes"});
    auto bytes = unique_child(element, "threebytes", ns);
    return number(scalar(bytes), 0xffffff);
  };

  return EmergencyLocation{value("latitude"), value("longitude"), std::nullopt};
}
} // namespace

//------------------------------------------------------------------------------
// TS 24.379 annex F.3, TS 24.282 annex D.4, TS 24.281 annex F.3: the emergency location of a multipart body (the
// MCPTT, MCData or MCVideo location-info MIME part, whose document must be in that service's namespace), if any;
// more than one is refused. A "NonEmergency" <Report> (annex F.3.3) is no emergency location: none.
std::optional<EmergencyLocation> parse_emergency_location_parts(const std::vector<BodyPart> &parts) {
  static const std::pair<std::string_view, const char *> location_types[]{
      {mcptt_location_mime, mcptt_location_ns},
      {"application/vnd.3gpp.mcdata-location-info+xml", mcdata_location_ns},
      {mcvideo_service.location_mime, mcvideo_location_ns}};
  std::optional<EmergencyLocation> location;
  bool seen = false;
  for (const auto &part : parts)
    for (const auto &[type, ns] : location_types)
      if (part.content_type == type) {
        if (seen) invalid("duplicate emergency location MIME part");
        seen = true;
        // TS 24.379 clauses 6.3.2.1.3 step 9 and 10.1.1.3.1.1 steps 7 and 9: a call request may carry a location
        // <Report> of any ReportType, which the participating function copies on; only an Emergency one is the
        // emergency location.
        location = parse_location_in(part.body, ns, true);
      }
  return location;
}

} // namespace mcx
