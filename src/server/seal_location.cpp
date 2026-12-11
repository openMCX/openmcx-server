//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Location information from the SEAL location management server: the server as location management client
// subscribes to, requests and receives location reports; and, as the SIP front of the location management server,
// passes on the subscriptions of the other MC service servers of its system (member functions of McServer).
//
// Specifications: TS 24.545 V19.4.0 (Rel-19), TS 23.434.

#include "server.hpp"

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.545: the root URL of the location management server's HTTP resources.
std::string McServer::seal_root() const {
  const auto &common = cfg_.at("common");
  if (!common.contains("lms")) throw std::runtime_error("no location management server is configured");
  return common.at("lms").get<std::string>() + "/seal-lm/v1";
}

//------------------------------------------------------------------------------
// TS 24.545: POST a location management document to a resource of the location management server.
HttpResponse McServer::seal_post(const std::string &path, const std::string &body) {
  const auto &common = cfg_.at("common");
  return http_.request("POST", seal_root() + path, body,
                       {{"Content-Type", seal::location_mime}, {"Accept", seal::location_mime}}, common.at("client_id"),
                       common.at("secret"));
}

//------------------------------------------------------------------------------
// Helper: the non-empty items of a comma-separated list.
std::vector<std::string> McServer::comma_list(const std::string &text) {
  std::vector<std::string> out;
  for (std::size_t start = 0; start <= text.size();) {
    const auto end = std::min(text.find(',', start), text.size());
    if (end > start) out.push_back(text.substr(start, end - start));
    start = end + 1;
  }
  return out;
}

//------------------------------------------------------------------------------
// Helper: record the location reports of an answer or notification in the status, as the current position or
// in the history of each user; `how` names the way they came (request or notification).
void McServer::seal_record(const seal::Answer &answer, const char *how) {
  for (const auto &report : answer.reports) {
    Json entry = {{"latitude", location::decode_latitude(report.fix.latitude)},
                  {"longitude", location::decode_longitude(report.fix.longitude)},
                  {"encoded", {{"latitude", report.fix.latitude}, {"longitude", report.fix.longitude}}},
                  {"timestamp", report.fix.timestamp},
                  {"via", how}};
    if (!report.fix.ncgi.empty()) entry["ncgi"] = report.fix.ncgi;
    if (report.fix.history) {
      auto &list = seal_status_["history"][report.user];
      if (!list.is_array()) list = Json::array();
      list.push_back(entry);
    } else {
      seal_status_["positions"][report.user] = entry;
    }
  }
}

//------------------------------------------------------------------------------
// TS 24.545: subscribe to the location of users at the location management server and start the thread that
// polls the notification channel.
// seal-subscribe <MCPTT ID>[,...] <interval> [<expiry>]
void McServer::seal_subscribe(const std::string &users, unsigned interval, unsigned expiry) {
  if (!seal_subscription_.empty()) seal_unsubscribe();
  const auto response =
      seal_post("/subscriptions", seal::subscription_xml(own_service_uri(), comma_list(users), interval, expiry));
  if (response.status != 200)
    throw std::runtime_error("SEAL location subscription: " + std::to_string(response.status));
  const auto answer = seal::parse_answer(response.body);
  seal_subscription_ = answer.subscription;
  seal_status_["subscription"] = seal_subscription_;
  seal_status_["expiry"] = answer.expiry.value_or(0);
  seal_status_["users"] = answer.users.empty() ? comma_list(users) : answer.users;
  seal_status_["ended"] = false;
  event("seal_subscribed",
        {{"subscription", seal_subscription_}, {"users", seal_status_["users"]}, {"expiry", seal_status_["expiry"]}});
  if (!seal_channel_) seal_channel_ = seal_open_channel(own_service_uri());
}

//------------------------------------------------------------------------------
// Helper: starts the thread that polls the notification channel of a VAL server (this server, or one whose SIP
// front it is) at the location management server; seal_tick handles what it received.
std::shared_ptr<McServer::SealChannel> McServer::seal_open_channel(const std::string &val) {
  auto opened = std::make_shared<SealChannel>();
  const auto &common = cfg_.at("common");
  const auto url = seal_root() + "/notifications?val=" + url_encode(val) +
                   "&wait=" + std::to_string(seal::notification_wait_s);
  std::thread([channel = opened, url, ca = cfg_.at("tls").at("ca_file").get<std::string>(),
               user = common.at("client_id").get<std::string>(), secret = common.at("secret").get<std::string>()] {
    // The HTTP timeout outlasts the poll's wait, so that no answer is given up (seal::notification_wait_s).
    HttpClient client(ca, HttpTimeouts{.connect_ms = 2000, .total_ms = seal::notification_poll_total_ms});
    while (channel->running) {
      try {
        const auto response = client.request("POST", url, {}, {}, user, secret);
        if (response.status == 200) {
          std::lock_guard lock(channel->mutex);
          for (const auto &notification : response.json().value("notifications", Json::array()))
            channel->received.push_back(notification.get<std::string>());
        } else
          std::this_thread::sleep_for(std::chrono::seconds(1));
      } catch (const std::exception &) {
        std::this_thread::sleep_for(std::chrono::seconds(1));
      }
    }
  }).detach();
  return opened;
}

//------------------------------------------------------------------------------
// TS 24.545: end the location subscription at the location management server.
void McServer::seal_unsubscribe() {
  if (seal_subscription_.empty()) return;
  const auto response = seal_post("/subscriptions", seal::unsubscription_xml(own_service_uri(), seal_subscription_));
  event("seal_unsubscribed", {{"subscription", seal_subscription_}, {"status", response.status}});
  seal_subscription_.clear();
  seal_status_["subscription"] = "";
  seal_stop_channel();
}

//------------------------------------------------------------------------------
// Helper: with no subscription left, the polling thread ends after its current long poll (it holds the channel
// until then); a later subscription starts a new one.
void McServer::seal_stop_channel() {
  if (!seal_channel_) return;
  seal_channel_->running = false;
  seal_channel_.reset();
}

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.8.1: request the current (or historical) location of users on demand.
// seal-locate [history] <MCPTT ID>[,...]
void McServer::seal_locate(const std::string &users, bool history) {
  const auto response =
      seal_post("/location-requests", seal::request_xml(own_service_uri(), comma_list(users), history));
  seal_status_["last_request"] = {{"users", comma_list(users)}, {"status", response.status}, {"history", history}};
  if (response.status != 200) throw std::runtime_error("SEAL location request: " + std::to_string(response.status));
  const auto answer = seal::parse_answer(response.body);
  seal_record(answer, "request");
  seal_status_["last_request"]["reports"] = answer.reports.size();
  event("seal_location_answer", {{"users", comma_list(users)}, {"reports", answer.reports.size()}});
}

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.9.1: ask the location management server which users are in an area.
// seal-query {"polygon": [[lat, lon], ...]} | {"arc": {"center": [lat, lon], "radius": metres, ...}}
void McServer::seal_query(const std::string &area) {
  const auto response = seal_post("/location-queries",
                                  seal::area_query_xml(own_service_uri(), location::area_from_json(Json::parse(area))));
  seal_status_["last_query"] = {{"status", response.status}};
  if (response.status != 200) throw std::runtime_error("SEAL location-based query: " + std::to_string(response.status));
  const auto answer = seal::parse_answer(response.body);
  if (!answer.area_response) throw std::runtime_error("SEAL location-based query: no <location-based-response>");
  seal_status_["last_query"]["users"] = answer.area_users;
  event("seal_query_answer", {{"users", answer.area_users}});
}

//------------------------------------------------------------------------------
// TS 24.545 clause 6.2.5.3: cancel the location reporting triggers of a user's client.
// seal-cancel <MCPTT ID>
void McServer::seal_cancel(const std::string &user) {
  const auto response = seal_post("/configurations", seal::cancel_xml(own_service_uri(), user));
  seal_status_["last_cancel"] = {{"user", user}, {"status", response.status}};
  event("seal_cancel_answer", {{"user", user}, {"status", response.status}});
  if (response.status != 200) throw std::runtime_error("SEAL trigger cancellation: " + std::to_string(response.status));
}

//------------------------------------------------------------------------------
// Helper: run a seal-subscribe, seal-unsubscribe, seal-locate, seal-query or seal-cancel command of the control
// interface.
void McServer::seal_command(const std::string &command) {
  std::istringstream in(command);
  std::string verb, first, second, third;
  in >> verb >> first >> second >> third;
  if (verb == "seal-subscribe" && !first.empty())
    seal_subscribe(first, second.empty() ? 1u : static_cast<unsigned>(std::stoul(second)),
                   third.empty() ? 300u : static_cast<unsigned>(std::stoul(third)));
  else if (verb == "seal-unsubscribe")
    seal_unsubscribe();
  else if (verb == "seal-locate" && first == "history" && !second.empty())
    seal_locate(second, true);
  else if (verb == "seal-locate" && !first.empty())
    seal_locate(first, false);
  else if (verb == "seal-query" && !first.empty())
    seal_query(command.substr(command.find(first))); // the area's JSON, with its spaces
  else if (verb == "seal-cancel" && !first.empty())
    seal_cancel(first);
  else
    throw std::runtime_error("seal-subscribe <ids> [interval] [expiry] | seal-unsubscribe | seal-locate [history] "
                             "<ids> | seal-query <area JSON> | seal-cancel <id>");
}

//------------------------------------------------------------------------------
// TS 24.545: handle the location notifications the polling thread received: record the reports of the current
// subscription, and note a subscription the location management server ended.
void McServer::seal_tick() {
  seal_front_tick();
  if (!seal_channel_) return;
  std::deque<std::string> received;
  {
    std::lock_guard lock(seal_channel_->mutex);
    received.swap(seal_channel_->received);
  }
  for (const auto &doc : received) {
    seal::Answer answer;
    try {
      answer = seal::parse_answer(doc);
    } catch (const std::exception &error) {
      event("seal_notification_rejected", {{"reason", error.what()}});
      continue;
    }
    // TLM-1: the subscription ended at the location management server.
    if (!answer.notification && answer.expiry == 0) {
      if (answer.subscription == seal_subscription_) {
        seal_subscription_.clear();
        seal_status_["subscription"] = "";
        seal_status_["ended"] = true;
      }
      continue;
    }
    if (answer.subscription != seal_subscription_) continue;
    seal_record(answer, "notification");
    seal_status_["notifications"] = seal_status_.value("notifications", 0u) + 1;
    // TS 24.545 clause 6.2.7.2 a) 2) ii): the trigger IDs met, as the location management server lists them.
    if (!answer.trigger.empty()) {
      std::istringstream ids(answer.trigger);
      for (std::string id; ids >> id;) {
        auto &seen = seal_status_["triggers"];
        if (!seen.is_array()) seen = Json::array();
        if (std::find(seen.begin(), seen.end(), Json(id)) == seen.end()) seen.push_back(id);
      }
    }
    event("seal_location_notification",
          {{"trigger", answer.trigger}, {"reports", answer.reports.size()}, {"users", answer.users}});
  }
  // TLM-1 ended the subscription: nothing more to poll for.
  if (seal_subscription_.empty()) seal_stop_channel();
}

// ---- The SIP front of the location management server (TS 24.545 clauses 6.2.6.2.1 and 6.2.7.2) ----
// The location management server is an HTTP service without a SIP user agent. An MC service server of this system
// that subscribes over SIP (TS 24.545 clause 6.2.6.1.1) sends its SIP MESSAGE requests to this server's public
// service identity, as it does for the group and configuration management servers; this server passes each to the
// location management server over HTTP (clause 6.2.6.2.2, whose steps are those of clause 6.2.6.2.1) and sends the
// answers and the notifications to the subscriber in SIP MESSAGE requests.

//------------------------------------------------------------------------------
// Helper: the location-info body of a SIP request, or null.
static const std::string *seal_body(const SipMessage &message) {
  for (const auto &part : message.parts)
    if (part.content_type == seal::location_mime) return &part.body;
  return message.content_type == seal::location_mime ? &message.body : nullptr;
}

//------------------------------------------------------------------------------
// TS 24.545 clauses 6.2.6.2.1.1 and 6.2.6.2.1.2: a SIP MESSAGE request with the SEAL ICSI and a location-info body
// from an MC service server of this system: a subscription or its deletion. The originator (the asserted identity)
// must be the one the body names (steps a) to c)); the 200 (OK) of step d) is sent, then the request is passed on.
// Returns false when the request is not one of these.
bool McServer::seal_front_request(const SipMessage &message, SipResponse &response) {
  if (message.method != "MESSAGE" || !cfg_.at("common").contains("lms")) return false;
  const auto *body = seal_body(message);
  // RFC 6050: the SIP core may leave the originator's P-Preferred-Service in place of a P-Asserted-Service.
  const bool service = get_header(message.headers, "P-Asserted-Service").find(seal::icsi) != std::string_view::npos ||
                       get_header(message.headers, "P-Preferred-Service").find(seal::icsi) != std::string_view::npos;
  const auto server = asserted_identity(message);
  if (!body || !service || !is_mcs_server(server)) return false;
  std::string served;
  try {
    served = seal::sender(*body);
  } catch (const std::exception &) {
    response.status_code = 400;
    return true;
  }
  if (served != server) {
    event("seal_front_refused", {{"server", server}, {"identity", served}});
    response.status_code = 403;
    return true;
  }
  schedule([this, server, document = *body] { seal_front_forward(server, document); });
  return true;
}

//------------------------------------------------------------------------------
// TS 24.545 clauses 6.2.6.2.1.1 steps e) to t) and 6.2.6.2.1.2 steps b) to f): the location management server stores
// or deletes the subscription (over HTTP); its answer goes to the VAL server in a SIP MESSAGE request with a
// <subscription> element, and the notifications of a stored subscription are fetched for the VAL server from then
// on.
void McServer::seal_front_forward(const std::string &server, const std::string &document) {
  seal::Answer answer;
  try {
    const auto response = seal_post("/subscriptions", document);
    if (response.status != 200) {
      event("seal_front_failed", {{"server", server}, {"status", response.status}});
      return;
    }
    answer = seal::parse_answer(response.body);
  } catch (const std::exception &error) {
    event("seal_front_failed", {{"server", server}, {"reason", error.what()}});
    return;
  }
  auto &front = seal_front_[server];
  if (answer.expiry) {
    front.subscriptions.insert(answer.subscription);
    if (!front.channel) front.channel = seal_open_channel(server);
  } else {
    front.subscriptions.erase(answer.subscription);
  }
  event("seal_front_subscription",
        {{"server", server}, {"subscription", answer.subscription}, {"expiry", answer.expiry.value_or(0)}});
  seal_front_send(server, seal::subscription_answer_xml(answer.subscription, answer.expiry, answer.users));
  seal_front_status();
}

//------------------------------------------------------------------------------
// TS 24.545 clauses 6.2.6.2.1.1 r), 6.2.6.2.1.3 c) and 6.2.7.2 b): a SIP MESSAGE request with a location-info body
// to a VAL server of this system.
void McServer::seal_front_send(const std::string &server, const std::string &document) {
  sip_.request("MESSAGE", server, seal::location_mime, document, {{"P-Asserted-Service", seal::icsi}},
               [this, server](const SipResponse &response) {
                 if (response.status_code >= 300)
                   event("seal_front_message_failed", {{"server", server}, {"status", response.status_code}});
               });
}

//------------------------------------------------------------------------------
// TS 24.545 clauses 6.2.7.2 and 6.2.6.2.1.3: what the location management server queued for the VAL servers that
// subscribed over SIP: each notification, and the end of a subscription at TLM-1, is sent on unchanged.
void McServer::seal_front_tick() {
  bool changed = false;
  for (auto &[server, front] : seal_front_) {
    std::deque<std::string> received;
    if (front.channel) {
      std::lock_guard lock(front.channel->mutex);
      received.swap(front.channel->received);
    }
    for (const auto &doc : received) {
      try {
        // TLM-1: the subscription ended at the location management server.
        if (const auto answer = seal::parse_answer(doc); !answer.notification && answer.expiry == 0)
          front.subscriptions.erase(answer.subscription);
      } catch (const std::exception &) {
        continue;
      }
      seal_front_send(server, doc);
      ++front.sent;
      changed = true;
    }
    // The channel of a server stays open once it has subscribed: a poll in progress when its last subscription ends
    // would otherwise take, and lose, the first documents of its next one.
  }
  if (changed) seal_front_status();
}

//------------------------------------------------------------------------------
// Helper: publish the SIP front's subscriptions in the status.
void McServer::seal_front_status() {
  Json servers = Json::object();
  unsigned sent = 0;
  for (const auto &[server, front] : seal_front_) {
    if (!front.subscriptions.empty()) servers[server] = {{"subscriptions", front.subscriptions}, {"sent", front.sent}};
    sent += front.sent;
  }
  seal_status_["front"] = {{"servers", servers}, {"sent", sent}};
}

} // namespace mcx
