//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The location-info documents of the SEAL location management protocol over HTTP (TS 24.545 clause 7,
// application/vnd.3gpp.seal-location-info+xml), as the location management client (SLM-C) of a user and an MC service
// server (the VAL server) exchange them with the location management server (SLM-S).
//
// Specifications: TS 24.545 V19.4.0 (Rel-19) clauses 6.2 and 7, TS 23.032, RFC 3339.
#pragma once

#include "mcx/location.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace mcx::seal {

// TS 24.545 clause 6.2.7.2 c): an MC service server without an HTTP listener takes its location notifications from
// the location management server's long-poll channel (services/internal/common/seal_location.go), which holds a poll
// up to wait seconds (at most 10) and hands over the queued notifications once, removing them. The poll's HTTP
// timeout must outlast that wait: a request given up earlier can still be answered with notifications that are then
// lost (seen as a missing history notification, SL-05 of the location lab).
inline constexpr unsigned notification_wait_s = 8;
inline constexpr long notification_poll_total_ms = (notification_wait_s + 4) * 1000L;
static_assert(notification_wait_s <= 10 && notification_poll_total_ms > notification_wait_s * 1000L);

//------------------------------------------------------------------------------
// TS 24.545 clause 7: the content type of a location-info document.
inline constexpr const char *location_mime = "application/vnd.3gpp.seal-location-info+xml";
//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.6.1.1.1 b): the ICSI of the SEAL service, in the P-Preferred-Service (RFC 6050) of a SIP
// MESSAGE request to the SLM-S.
inline constexpr const char *icsi = "urn:urn-7:3gpp-service.ims.icsi.seal";

//------------------------------------------------------------------------------
// TS 23.032 clause 6.1: a position, as <threebytes> codes, and when it was taken.
struct Fix {
  std::uint32_t latitude = 0, longitude = 0;
  std::string timestamp; // RFC 3339
  bool history = false;  // reported in a history location result report
  std::string ncgi;      // the serving NR cell (<current-serving-NCGI>, <latest-serving-NCGI>), when known
};

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.2.3.1: the configuration a client reads, and where it reports.
struct Configuration {
  unsigned periodic = 0;         // <periodic-report>, seconds
  unsigned minimum_interval = 0; // <minimum-interval-length>, seconds
  std::string report_uri, history_uri;
  // OpenMCS <anyExt> extension: where the client polls for the SLM-S's requests (TS 24.545 clauses 6.2.3.2, 6.2.5.2).
  std::string request_uri;
  // The <location-information> requested and the <triggering-criteria> (TriggeringCriteriaType, TS 24.545 clause
  // 7.4), in the model of the MC location reporting (TS 24.379 annex F.3.3), whose triggers they mirror:
  // <cell-change> is the NR cell, <tracking-area-change> the 5G tracking area. A configuration without child
  // elements (TS 24.545 clause 6.2.5.1) cancels.
  location::Configuration reporting;
};

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.2.3.1: reads the location reporting configuration a client receives and, in the OpenMCS
// <anyExt> extension, where it reports.
Configuration parse_configuration(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.2.2.2: a client's report.
std::string report_xml(const std::string &user, const std::string &trigger, const Fix &fix);
//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.2.2.2 c) 2): a client's report with the <trigger-id> of each trigger met and, when it answers
// a request (TS 24.545 clause 6.2.3.1 c)), that request's request-id as report-id.
std::string report_xml(const std::string &user, const std::vector<std::string> &triggers, const Fix &fix,
                       const std::string &report_id = {});

//------------------------------------------------------------------------------
// What the SLM-S sends a client: an on-demand <request> (TS 24.545 clause 6.2.3.2) or the cancellation of its
// triggers, a <configuration> without child elements (TS 24.545 clause 6.2.5.2).
struct Demand {
  enum class Kind { Request, Cancel };
  Kind kind = Kind::Request;
  std::string request_id; // <request request-id>
  std::string user;       // <requested-identity> or <identity>
};

//------------------------------------------------------------------------------
// TS 24.545 clauses 6.2.3.1 and 6.2.5.1: reads a document the SLM-S sent a client; refused when it is neither.
Demand parse_demand(std::string_view xml);
//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.4.1: an authorised user's request for the location of another user, with an
// <immediate-report-indicator>.
std::string report_request_xml(const std::string &user, const std::string &target);
//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.9.1: the query of the users in an area, a polygon or an ellipsoid arc.
std::string area_query_xml(const std::string &server, const location::Area &area);
//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.5.3: a VAL server cancels the location reporting triggers of a user.
std::string cancel_xml(const std::string &server, const std::string &user);

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.20.2: the positions a client stored while it could not report.
std::string history_xml(const std::string &subscription, const std::vector<Fix> &fixes);

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.6.1.2: an MC service server's subscription.
std::string subscription_xml(const std::string &server, const std::vector<std::string> &users, unsigned interval,
                             unsigned expiry);

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.6.1.2: the deletion of a subscription (expiry time 0).
std::string unsubscription_xml(const std::string &server, const std::string &subscription);
//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.6.2.1.1 a): the <VAL-user-id> in the <identity> of a document, empty when absent.
std::string sender(std::string_view xml);
//------------------------------------------------------------------------------
// TS 24.545 clauses 6.2.6.2.1.1 p) and 6.2.6.2.1.2 d): what the SLM-S sends the VAL server in a SIP MESSAGE request
// about a subscription: a <subscription> with the <subscription-identifier> and, for one created, the accepted
// <expiry-time> and, when it kept only some of the users, their <identities-list>; without an expiry, the deletion.
std::string subscription_answer_xml(const std::string &subscription, std::optional<int> expiry,
                                    const std::vector<std::string> &users);

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.8.1: an on-demand request; with history, the stored positions too.
std::string request_xml(const std::string &server, const std::vector<std::string> &users, bool history = false);

//------------------------------------------------------------------------------
// TS 24.545 clause 7: a position of a user in a notification or an answer.
struct UserFix {
  std::string user;
  Fix fix;
};

//------------------------------------------------------------------------------
// TS 24.545 clause 7: any answer or notification of the SLM-S.
struct Answer {
  std::string subscription;       // <subscription-identifier>
  std::optional<int> expiry;      // <expiry-time>, of <location-info> or of its <subscription>; 0 when it ended
  std::vector<std::string> users; // <identities-list>
  std::string trigger;            // a notification's trigger-id
  bool notification = false;
  std::vector<UserFix> reports;        // <loc-info-report>s
  bool area_response = false;          // a <location-based-response> (TS 24.545 clause 6.2.9.2)
  std::vector<std::string> area_users; // its <identities-list>
};

//------------------------------------------------------------------------------
// TS 24.545 clause 7: reads an answer or notification of the SLM-S.
Answer parse_answer(std::string_view xml);

} // namespace mcx::seal
