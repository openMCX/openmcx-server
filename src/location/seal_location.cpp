//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// SEAL location management documents: the location-info XML (application/vnd.3gpp.seal-location-info+xml) that
// a location management client and an MC service server exchange with the location management server over HTTP.
//
// Specifications: TS 24.545 (clauses 6.2 and 7), TS 23.032, RFC 3339.

#include "mcx/seal_location.hpp"

#include "mcx/protocol.hpp"

#include <libxml/parser.h>
#include <libxml/tree.h>

#include <charconv>
#include <memory>
#include <stdexcept>

namespace mcx::seal {
namespace {

constexpr const char *ns = "urn:3gpp:ns:sealLocationInfo:1.0";
constexpr const char *ext_ns = "urn:openmcx:ns:sealLocation:1.0";
constexpr std::size_t max_body = 256 * 1024;

//------------------------------------------------------------------------------
// Helper: refuses a location-info document.
[[noreturn]] void invalid(const std::string &why) { throw std::runtime_error("seal location-info: " + why); }

//------------------------------------------------------------------------------
// Helper: an XML element with its content (already escaped) and attributes.
std::string element(const std::string &name, const std::string &inner, const std::string &attrs = {}) {
  return "<" + name + attrs + ">" + inner + "</" + name + ">";
}

//------------------------------------------------------------------------------
// TS 24.545 clause 7: the <location-info> root element of a document.
std::string root(const std::string &inner) {
  return std::string("<?xml version=\"1.0\" encoding=\"UTF-8\"?><location-info xmlns=\"") + ns + "\">" + inner +
         "</location-info>";
}

//------------------------------------------------------------------------------
// TS 24.545 clause 7: a <VAL-user-id> with a <sealURI>.
std::string user_id(const std::string &id) { return element("VAL-user-id", element("sealURI", xml_escape(id))); }

//------------------------------------------------------------------------------
// TS 24.545 clause 7: the <identity> of the sender.
std::string identity(const std::string &id) { return element("identity", user_id(id)); }

//------------------------------------------------------------------------------
// TS 24.545 clause 7: an <identities-list> of the users concerned.
std::string identities(const std::vector<std::string> &ids) {
  std::string out;
  for (const auto &id : ids) out += user_id(id);
  return element("identities-list", out);
}

//------------------------------------------------------------------------------
// TS 23.032 clause 6.1: a point as longitude and latitude, each coded in three bytes (<threebytes>).
std::string point(const char *name, const Fix &fix) {
  return element(name, element("longitude", element("threebytes", std::to_string(fix.longitude))) +
                           element("latitude", element("threebytes", std::to_string(fix.latitude))));
}

using Doc = std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)>;

//------------------------------------------------------------------------------
// TS 24.545 clause 7: parses a location-info document; bodies with a DTD, entities, NUL bytes or over 256 KiB
// are refused.
Doc document(std::string_view body) {
  if (body.empty() || body.size() > max_body || body.find('\0') != body.npos)
    invalid("empty, oversized or binary body");
  if (body.find("<!DOCTYPE") != body.npos || body.find("<!ENTITY") != body.npos)
    invalid("DTD and entities are unsupported");
  Doc doc(xmlReadMemory(body.data(), static_cast<int>(body.size()), "seal.xml", nullptr,
                        XML_PARSE_NONET | XML_PARSE_NOBLANKS | XML_PARSE_NOERROR | XML_PARSE_NOWARNING),
          xmlFreeDoc);
  if (!doc || doc->intSubset || doc->extSubset) invalid("invalid XML document");
  auto *top = xmlDocGetRootElement(doc.get());
  if (!top || !xmlStrEqual(top->name, BAD_CAST "location-info") || !top->ns || !xmlStrEqual(top->ns->href, BAD_CAST ns))
    invalid("not a location-info document");
  return doc;
}

//------------------------------------------------------------------------------
// Helper: whether the node is the element `name` in the namespace `space`.
bool is(xmlNode *node, const char *name, const char *space = ns) {
  return node && node->type == XML_ELEMENT_NODE && xmlStrEqual(node->name, BAD_CAST name) && node->ns &&
         xmlStrEqual(node->ns->href, BAD_CAST space);
}

//------------------------------------------------------------------------------
// Helper: the child elements `name` of the parent.
std::vector<xmlNode *> all(xmlNode *parent, const char *name, const char *space = ns) {
  std::vector<xmlNode *> out;
  if (parent)
    for (auto *child = parent->children; child; child = child->next)
      if (is(child, name, space)) out.push_back(child);
  return out;
}

//------------------------------------------------------------------------------
// Helper: the first child element `name` of the parent, or null.
xmlNode *one(xmlNode *parent, const char *name, const char *space = ns) {
  const auto found = all(parent, name, space);
  return found.empty() ? nullptr : found.front();
}

//------------------------------------------------------------------------------
// Helper: an element directly in the parent or in its <anyExt>.
xmlNode *one_ext(xmlNode *parent, const char *name, const char *space = ns) {
  if (auto *found = one(parent, name, space)) return found;
  for (auto *ext : all(parent, "anyExt"))
    if (auto *found = one(ext, name, space)) return found;
  return nullptr;
}

//------------------------------------------------------------------------------
// Helper: the text content of an element without leading and trailing white space; empty for null.
std::string text(xmlNode *node) {
  if (!node) return {};
  xmlChar *value = xmlNodeGetContent(node);
  std::string out = value ? reinterpret_cast<char *>(value) : "";
  xmlFree(value);
  const auto first = out.find_first_not_of(" \t\r\n"), last = out.find_last_not_of(" \t\r\n");
  return first == std::string::npos ? std::string{} : out.substr(first, last - first + 1);
}

//------------------------------------------------------------------------------
// Helper: the value of an attribute, empty when absent.
std::string attr(xmlNode *node, const char *key) {
  xmlChar *value = xmlGetProp(node, BAD_CAST key);
  std::string out = value ? reinterpret_cast<char *>(value) : "";
  xmlFree(value);
  return out;
}

//------------------------------------------------------------------------------
// Helper: the integer content of an element, refused outside [min, max].
std::int64_t integer(xmlNode *node, std::int64_t min, std::int64_t max) {
  const auto digits = text(node);
  std::int64_t value = 0;
  const auto [end, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), value);
  if (ec != std::errc{} || end != digits.data() + digits.size() || value < min || value > max)
    invalid("invalid number '" + digits + "'");
  return value;
}

//------------------------------------------------------------------------------
// TS 24.545 clause 7: the value of a contentType element: its <sealURI> or <sealString>, else its text.
std::string content(xmlNode *node) {
  if (auto *uri = one(node, "sealURI")) return text(uri);
  if (auto *str = one(node, "sealString")) return text(str);
  return text(node);
}

//------------------------------------------------------------------------------
// TS 24.545 clause 7: the <VAL-user-id> values of an <identities-list>.
std::vector<std::string> ids(xmlNode *list) {
  std::vector<std::string> out;
  for (auto *entry : all(list, "VAL-user-id")) out.push_back(content(entry));
  return out;
}

//------------------------------------------------------------------------------
// TS 23.032 clause 6.1: a tPointCoordinate element as a point.
location::Point coordinate(xmlNode *node) {
  location::Point out;
  out.longitude = static_cast<std::uint32_t>(integer(one(one(node, "longitude"), "threebytes"), 0, 0xffffff));
  out.latitude = static_cast<std::uint32_t>(integer(one(one(node, "latitude"), "threebytes"), 0, 0xffffff));
  return out;
}

//------------------------------------------------------------------------------
// TS 23.032 clause 6.1: a point as a tPointCoordinate element `name`.
std::string coordinate_xml(const char *name, const location::Point &at) {
  return point(name, Fix{at.latitude, at.longitude, {}, false, {}});
}

//------------------------------------------------------------------------------
// TS 24.545 clause 7.4 (tPolygonAreaType, tEllipsoidArcType): the area of a <polygon-area> and of an arc element.
location::Area area_of(xmlNode *polygon, xmlNode *arc) {
  location::Area out;
  if (polygon) {
    for (auto *corner : all(polygon, "Corner")) out.polygon.push_back(coordinate(corner));
    if (out.polygon.size() < 3 || out.polygon.size() > 15) invalid("a polygon has 3 to 15 corners");
  } else if (arc) {
    out.center = coordinate(one(arc, "Center"));
    out.radius = static_cast<std::uint32_t>(integer(one(arc, "Radius"), 0, 0xffffffffll));
    out.offset_angle = static_cast<std::uint8_t>(integer(one(arc, "OffsetAngle"), 0, 255));
    out.included_angle = static_cast<std::uint8_t>(integer(one(arc, "IncludedAngle"), 0, 255));
  } else
    invalid("an area without a polygon or an arc");
  return out;
}

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.2.3.1 c) 3): the trigger-id of a trigger criterion; one without is refused (a report could
// not name it).
std::string trigger_id(xmlNode *node) {
  auto id = attr(node, "trigger-id");
  if (id.empty()) invalid(std::string("<") + reinterpret_cast<const char *>(node->name) + "> without a trigger-id");
  return id;
}

//------------------------------------------------------------------------------
// TS 24.545 clause 7.4 (tCellChange, tTrackingAreaChangeType): the any-change, enter and exit triggers of a radio
// identity; `any`, `enter` and `exit` name the child elements.
void identity_triggers(xmlNode *change, location::Dimension dimension, const char *any, const char *enter,
                       const char *exit, std::vector<location::Trigger> &out) {
  using Kind = location::Trigger::Kind;
  const auto add = [&](xmlNode *node, Kind kind, std::string value) {
    location::Trigger trigger;
    trigger.kind = kind;
    trigger.id = trigger_id(node);
    trigger.dimension = dimension;
    trigger.value = std::move(value);
    out.push_back(std::move(trigger));
  };
  if (auto *node = one(change, any)) add(node, Kind::AnyChange, {});
  for (auto *node : all(change, enter)) add(node, Kind::Enter, text(node));
  for (auto *node : all(change, exit)) add(node, Kind::Exit, text(node));
}

//------------------------------------------------------------------------------
// TS 24.545 clause 7.4 (TriggeringCriteriaType): the triggers this implementation follows: <cell-change>,
// <tracking-area-change>, <periodic-report>, <travelled-distance>, <vertical-application-event> (initial log-on,
// location configuration received) and <geographical-area-change>. The others (<plmn-change>, <mbms-sa-change>,
// <mbsfn-area-change>, <valid-period>, <any-other-event>) are not followed.
std::vector<location::Trigger> triggers(xmlNode *criteria) {
  using Kind = location::Trigger::Kind;
  std::vector<location::Trigger> out;
  const auto add = [&](xmlNode *node, Kind kind) -> location::Trigger & {
    location::Trigger trigger;
    trigger.kind = kind;
    trigger.id = trigger_id(node);
    out.push_back(std::move(trigger));
    return out.back();
  };
  if (auto *change = one(criteria, "cell-change"))
    identity_triggers(change, location::Dimension::NrCell, "any-cell-change", "enter-specific-cell",
                      "exit-specific-cell", out);
  if (auto *change = one(criteria, "tracking-area-change"))
    identity_triggers(change, location::Dimension::TrackingArea5G, "any-tracking-area-change",
                      "enter-specific-tracking-area", "exit-specific-tracking-area", out);
  if (auto *periodic = one(criteria, "periodic-report"))
    add(periodic, Kind::Periodic).amount = static_cast<std::uint64_t>(integer(periodic, 1, 86400));
  if (auto *distance = one(criteria, "travelled-distance"))
    add(distance, Kind::Distance).amount = static_cast<std::uint64_t>(integer(distance, 1, 40000000));
  if (auto *events = one(criteria, "vertical-application-event")) {
    if (auto *node = one(events, "initial-log-on")) add(node, Kind::Signalling).event = location::Event::InitialLogOn;
    if (auto *node = one(events, "location-configuration-received"))
      add(node, Kind::Signalling).event = location::Event::LocationConfigurationReceived;
  }
  if (auto *change = one(criteria, "geographical-area-change")) {
    if (auto *node = one(change, "any-area-change")) add(node, Kind::AnyArea);
    const auto area = [&](const char *name, Kind kind) {
      auto *node = one(change, name);
      if (!node) return;
      auto *def = one(node, "geographical-area");
      // tGeographicalAreaDef names the arc <ellipsoid-area>; <ellipsoid-arc-area>, the name of the location-based
      // query, is read too.
      auto *arc = one(def, "ellipsoid-area");
      add(node, kind).area = area_of(one(def, "polygon-area"), arc ? arc : one(def, "ellipsoid-arc-area"));
    };
    area("enter-specific-area", Kind::EnterArea);
    area("exit-specific-area", Kind::ExitArea);
  }
  return out;
}
} // namespace

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.2.3.1: reads the location reporting configuration a client receives (the location elements
// requested, <triggering-criteria>, <minimum-interval-length>) and, in the OpenMCX <anyExt> extension, where it
// reports and polls for requests.
Configuration parse_configuration(std::string_view xml) {
  const auto doc = document(xml);
  auto *top = xmlDocGetRootElement(doc.get());
  auto *config = one(top, "configuration");
  if (!config) invalid("missing <configuration>");
  Configuration out;
  auto *wanted = one(config, "location-information");
  auto *criteria = one(config, "triggering-criteria");
  auto *minimum = one(config, "minimum-interval-length");
  if (minimum) out.minimum_interval = static_cast<unsigned>(integer(minimum, 1, 86400));
  if (wanted || criteria || minimum) {
    location::Requested requested;
    // Without <location-information> the coordinate is reported.
    requested.coordinate = !wanted || one(wanted, "current-geographical-coordinate");
    requested.serving_ncgi = wanted && one(wanted, "current-serving-NCGI");
    requested.minimum_interval = out.minimum_interval;
    out.reporting.non_emergency = requested;
    if (criteria) out.reporting.triggers = triggers(criteria);
    for (const auto &trigger : out.reporting.triggers)
      if (trigger.kind == location::Trigger::Kind::Periodic) out.periodic = static_cast<unsigned>(trigger.amount);
  }
  out.report_uri = text(one_ext(top, "report-uri", ext_ns));
  out.history_uri = text(one_ext(top, "history-uri", ext_ns));
  out.request_uri = text(one_ext(top, "request-uri", ext_ns));
  return out;
}

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.2.2.2: a client's location report, with the trigger that caused it.
std::string report_xml(const std::string &user, const std::string &trigger, const Fix &fix) {
  return report_xml(user, trigger.empty() ? std::vector<std::string>{} : std::vector<std::string>{trigger}, fix);
}

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.2.2.2 c) 2): a client's location report: the <trigger-id> of each trigger met, the serving
// cell when known, the coordinate and the timestamp; report-id names the request it answers, if any.
std::string report_xml(const std::string &user, const std::vector<std::string> &triggers, const Fix &fix,
                       const std::string &report_id) {
  std::string report;
  for (const auto &trigger : triggers) report += element("trigger-id", xml_escape(trigger));
  std::string current;
  if (!fix.ncgi.empty()) current += element("current-serving-NCGI", element("Ncgi", xml_escape(fix.ncgi)));
  report += element("current-location", current + point("current-geographical-coordinate", fix));
  if (!fix.timestamp.empty()) report += element("anyExt", element("timestamp", xml_escape(fix.timestamp)));
  return root(
      identity(user) +
      element("report", report, report_id.empty() ? std::string{} : " report-id=\"" + xml_escape(report_id) + "\""));
}

//------------------------------------------------------------------------------
// TS 24.545 clauses 6.2.3.1 and 6.2.5.1: a document the SLM-S sent a client: a <request> with its request-id and
// the <requested-identity>, or a <configuration> without child elements, which cancels the triggers of the
// <identity>.
Demand parse_demand(std::string_view xml) {
  const auto doc = document(xml);
  auto *top = xmlDocGetRootElement(doc.get());
  Demand out;
  if (auto *request = one(top, "request")) {
    out.request_id = attr(request, "request-id");
    if (out.request_id.empty()) invalid("<request> without a request-id");
    out.user = content(one(one(top, "requested-identity"), "VAL-user-id"));
    return out;
  }
  auto *config = one(top, "configuration");
  if (!config || xmlFirstElementChild(config)) invalid("neither a <request> nor an empty <configuration>");
  out.kind = Demand::Kind::Cancel;
  out.user = content(one(one(top, "identity"), "VAL-user-id"));
  return out;
}

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.4.1 c): an authorised user's request for the location of another user: <identity>,
// <requested-identity> and a <report-request> with an <immediate-report-indicator> (item 3) i) A)). The schema's
// mandatory <current-location> and <triggering-criteria> of tReportRequestType are left out: the procedure needs
// "at least one of" the children.
std::string report_request_xml(const std::string &user, const std::string &target) {
  return root(identity(user) + element("requested-identity", user_id(target)) +
              element("report-request", element("immediate-report-indicator", "true"), " trigger-id=\"request\""));
}

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.9.1 c): the query of the users in an area: <identity> and a <location-based-query> with a
// <polygon-area> or an <ellipsoid-arc-area>.
std::string area_query_xml(const std::string &server, const location::Area &area) {
  std::string inner;
  if (area.center)
    inner = element("ellipsoid-arc-area", coordinate_xml("Center", *area.center) +
                                              element("Radius", std::to_string(area.radius)) +
                                              element("OffsetAngle", std::to_string(area.offset_angle)) +
                                              element("IncludedAngle", std::to_string(area.included_angle)));
  else {
    if (area.polygon.size() < 3 || area.polygon.size() > 15) invalid("a polygon has 3 to 15 corners");
    for (const auto &corner : area.polygon) inner += coordinate_xml("Corner", corner);
    inner = element("polygon-area", inner);
  }
  return root(identity(server) + element("location-based-query", inner));
}

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.5.3 c): the cancellation of a user's location reporting triggers: the user in a
// <VAL-user-id> and a <configuration> without child elements. <location-info> has no <VAL-user-id> child in the
// schema; the element is declared for an <anyExt>, where it is put, and the server names itself in <identity> as
// in its other requests.
std::string cancel_xml(const std::string &server, const std::string &user) {
  return root(identity(server) + element("anyExt", user_id(user)) + "<configuration/>");
}

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.20.2: the positions a client stored while it could not report.
std::string history_xml(const std::string &subscription, const std::vector<Fix> &fixes) {
  std::string inner = element("subscription-identifier", xml_escape(subscription));
  for (const auto &fix : fixes)
    inner += element("reports", element("current-location", point("current-geographical-coordinate", fix)) +
                                    element("anyExt", element("timestamp", xml_escape(fix.timestamp))));
  // <history-loc-result-report> is an element of <anyExt> in the schema (TS 24.545 clause 7.4.2).
  return root(element("anyExt", element("history-loc-result-report", inner)));
}

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.6.1.2: an MC service server's location reporting subscription for users.
std::string subscription_xml(const std::string &server, const std::vector<std::string> &users, unsigned interval,
                             unsigned expiry) {
  // TS 24.545 clause 7.5: <expiry-time> is the subscription's expiry in seconds (0 deletes it). The schema types it
  // xs:nonPositiveInteger by mistake; the clause 7.5 meaning, positive seconds, is followed.
  return root(identity(server) +
              element("subscription", identities(users) + element("time-interval-length", std::to_string(interval)) +
                                          element("expiry-time", std::to_string(expiry))));
}

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.6.1.2: deletes a subscription (expiry time 0).
std::string unsubscription_xml(const std::string &server, const std::string &subscription) {
  return root(identity(server) + element("subscription-identifier", xml_escape(subscription)) +
              element("expiry-time", "0"));
}

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.6.2.1.1 a): the identity a document was sent for: the <VAL-user-id> of its <identity>.
std::string sender(std::string_view xml) {
  const auto doc = document(xml);
  return content(one(one(xmlDocGetRootElement(doc.get()), "identity"), "VAL-user-id"));
}

//------------------------------------------------------------------------------
// TS 24.545 clauses 6.2.6.2.1.1 p) and 6.2.6.2.1.2 d): the <subscription> the SLM-S sends the VAL server in a SIP
// MESSAGE request: the users kept (when not all), the <subscription-identifier> and the accepted <expiry-time>; the
// identifier alone for a deletion. The schema's mandatory <time-interval-length> is not among the elements of the
// procedure and is left out.
std::string subscription_answer_xml(const std::string &subscription, std::optional<int> expiry,
                                    const std::vector<std::string> &users) {
  std::string inner = users.empty() ? std::string{} : identities(users);
  inner += element("subscription-identifier", xml_escape(subscription));
  if (expiry) inner += element("expiry-time", std::to_string(*expiry));
  return root(element("subscription", inner));
}

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.8.1: an on-demand location request; with history, the stored positions too.
std::string request_xml(const std::string &server, const std::vector<std::string> &users, bool history) {
  std::string inner = identity(server) + identities(users);
  if (history) inner += element("anyExt", std::string("<history xmlns=\"") + ext_ns + "\"/>");
  return root(inner);
}

//------------------------------------------------------------------------------
// TS 24.545 clause 7: reads an answer or notification of the location management server: subscription,
// expiry, users and their latest positions.
Answer parse_answer(std::string_view xml) {
  const auto doc = document(xml);
  auto *top = xmlDocGetRootElement(doc.get());
  Answer out;
  auto *holder = top;
  if (auto *notification = one(top, "notification")) {
    out.notification = true;
    out.trigger = attr(notification, "trigger-id");
    holder = notification;
  }

  if (auto *sub = one(holder, "subscription-identifier")) out.subscription = text(sub);
  auto *expiry = one(top, "expiry-time");
  // TS 24.545 clause 6.2.6.2.1.1 p): the answer to a subscription over SIP carries them in a <subscription>.
  if (auto *sub = one(top, "subscription")) {
    if (auto *id = one(sub, "subscription-identifier")) out.subscription = text(id);
    if (!expiry) expiry = one(sub, "expiry-time");
    if (!out.notification && one(sub, "identities-list")) holder = sub;
  }
  if (expiry) out.expiry = static_cast<int>(integer(expiry, -31536000, 31536000));
  if (auto *list = one(holder, "identities-list")) out.users = ids(list);
  // TS 24.545 clause 6.2.9.2 c) 1) ii): the users in the area asked about.
  if (auto *response = one(top, "location-based-response")) {
    out.area_response = true;
    out.area_users = ids(one(response, "identities-list"));
  }

  for (auto *reports : all(holder, "reports"))
    for (auto *report : all(reports, "loc-info-report")) {
      UserFix entry;
      if (auto *id = one(report, "VAL-user-id")) entry.user = content(id);
      auto *latest = one(report, "latest-location");
      auto *at = one(latest, "latest-coordinate");
      if (!at) continue;
      const auto position = coordinate(at);
      entry.fix.longitude = position.longitude;
      entry.fix.latitude = position.latitude;
      entry.fix.ncgi = text(one(one(latest, "latest-serving-NCGI"), "Ncgi"));
      entry.fix.timestamp = text(one_ext(report, "timestamp"));
      entry.fix.history = one_ext(report, "history", ext_ns) != nullptr;
      out.reports.push_back(std::move(entry));
    }
  return out;
}

} // namespace mcx::seal
