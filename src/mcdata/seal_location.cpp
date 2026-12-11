//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Location information from the SEAL location management server over SIP: the MCData server, a VAL server, subscribes
// to the location of users with SIP MESSAGE requests and receives the answers and the notifications in SIP MESSAGE
// requests (member functions of DataServer).
//
// Specifications: TS 24.545 V19.4.0 (Rel-19) clauses 6.2.6.1.1 and 6.2.7.1.
#include "data_server.hpp"

#include "mcx/seal_location.hpp"

namespace mcx {

//------------------------------------------------------------------------------
// Helper: the location-info body of a SIP request, or null.
static const std::string *seal_body(const SipMessage &message) {
  for (const auto &part : message.parts)
    if (part.content_type == seal::location_mime) return &part.body;
  return message.content_type == seal::location_mime ? &message.body : nullptr;
}

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.6.1.1.1 a): the public service identity of the SLM-S serving this server: mcdata.seal_lm_psi
// (the PSI of the MCPTT server of this system, the SIP front of the location management server); empty when this
// server does not use it.
std::string DataServer::seal_psi() const { return cfg_.at("mcdata").value("seal_lm_psi", std::string{}); }

//------------------------------------------------------------------------------
// TS 24.545 clauses 6.2.6.1.1.1 a) to d) and 6.2.6.1.1.2: a SIP MESSAGE request to the SLM-S with the SEAL ICSI in
// P-Preferred-Service and a location-info body.
void DataServer::seal_send(const std::string &document) {
  if (seal_psi().empty()) throw std::runtime_error("no SEAL location management server is configured");
  sip_.request("MESSAGE", seal_psi(), seal::location_mime, document, {{"P-Preferred-Service", seal::icsi}},
               [this](const SipResponse &response) {
                 seal_status_["last_status"] = response.status_code;
                 if (response.status_code >= 300) event("seal_message_failed", {{"status", response.status_code}});
               });
}

//------------------------------------------------------------------------------
// TS 24.545 clauses 6.2.6.1.1.1 and 6.2.6.1.1.2: subscribe to the location of users, or delete the subscription.
// seal-subscribe <MCData ID>[,...] [interval] [expiry] | seal-unsubscribe
void DataServer::seal_command(const std::string &command) {
  std::istringstream in(command);
  std::string verb, first, second, third;
  in >> verb >> first >> second >> third;
  if (verb == "seal-subscribe" && !first.empty()) {
    std::vector<std::string> users;
    for (std::size_t start = 0; start <= first.size();) {
      const auto end = std::min(first.find(',', start), first.size());
      if (end > start) users.push_back(first.substr(start, end - start));
      start = end + 1;
    }
    seal_send(seal::subscription_xml(service_uri_, users,
                                     second.empty() ? 1u : static_cast<unsigned>(std::stoul(second)),
                                     third.empty() ? 300u : static_cast<unsigned>(std::stoul(third))));
    seal_status_["requested"] = users;
    event("seal_subscribe_sent", {{"users", users}});
  } else if (verb == "seal-unsubscribe") {
    if (seal_subscription_.empty()) throw std::runtime_error("no SEAL location subscription");
    seal_send(seal::unsubscription_xml(service_uri_, seal_subscription_));
    event("seal_unsubscribe_sent", {{"subscription", seal_subscription_}});
  } else
    throw std::runtime_error("seal-subscribe <ids> [interval] [expiry] | seal-unsubscribe");
}

//------------------------------------------------------------------------------
// TS 24.545 clauses 6.2.6.1.1.1 (last paragraph), 6.2.6.1.1.2 (last paragraph) and 6.2.7.1: a SIP MESSAGE request
// from the SLM-S with a location-info body: the answer to a subscription (its identifier and expiry are stored), the
// end of a subscription (<expiry-time> zero, or the identifier alone after a deletion: its data are deleted), or a
// notification (the positions are stored). Nothing when the request is not from the SLM-S or has no such body.
std::optional<SipResponse> DataServer::seal_message(const SipMessage &request, const std::string &sender) {
  if (request.method != "MESSAGE" || seal_psi().empty() || sender != seal_psi()) return std::nullopt;
  const auto *body = seal_body(request);
  if (!body) return std::nullopt;
  SipResponse response;
  response.status_code = 200;
  seal::Answer answer;
  try {
    answer = seal::parse_answer(*body);
  } catch (const std::exception &error) {
    event("seal_message_rejected", {{"reason", error.what()}});
    response.status_code = 400;
    return response;
  }
  if (answer.notification) {
    if (answer.subscription != seal_subscription_) return response;
    for (const auto &report : answer.reports) {
      Json entry = {{"latitude", location::decode_latitude(report.fix.latitude)},
                    {"longitude", location::decode_longitude(report.fix.longitude)},
                    {"timestamp", report.fix.timestamp}};
      if (!report.fix.ncgi.empty()) entry["ncgi"] = report.fix.ncgi;
      seal_status_[report.fix.history ? "history" : "positions"][report.user] = entry;
    }
    seal_status_["notifications"] = seal_status_.value("notifications", 0u) + 1;
    event("seal_location_notification",
          {{"trigger", answer.trigger}, {"reports", answer.reports.size()}, {"users", answer.users}});
  } else if (answer.expiry && *answer.expiry != 0) {
    // The subscription expiry value is stored; refreshing the subscription before it is left to the operator
    // (clause 6.2.6.1.1.1 NOTE).
    seal_subscription_ = answer.subscription;
    seal_status_["subscription"] = seal_subscription_;
    seal_status_["expiry"] = *answer.expiry;
    seal_status_["users"] = answer.users.empty() ? seal_status_.value("requested", Json::array()) : Json(answer.users);
    seal_status_["ended"] = false;
    event("seal_subscribed", {{"subscription", seal_subscription_}, {"expiry", *answer.expiry}});
  } else if (answer.subscription == seal_subscription_ && !seal_subscription_.empty()) {
    seal_subscription_.clear();
    seal_status_["subscription"] = "";
    seal_status_["ended"] = true;
    event("seal_subscription_ended", {{"subscription", answer.subscription}, {"expired", answer.expiry.has_value()}});
  }
  return response;
}

} // namespace mcx
