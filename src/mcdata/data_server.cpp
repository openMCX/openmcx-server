//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The MCData server: construction, the run loop with its operator commands and the periodic tick that runs
// the timers (TDC1, TDC2, TDC3) and writes the status (member functions of DataServer, declared in data_server.hpp).
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19).

#include "data_server.hpp"

#include "transfer_record.hpp"

namespace mcx {

//------------------------------------------------------------------------------
// Helper: the periodic tick: runs the location, media and IP connectivity timers, TDC1 (disposition
// aggregation), TDC2 (file availability) and TDC3 (request for extension, TS 24.282 clause 13.2.4.5.4.1),
// expires users and writes the status file.
void DataServer::tick() {
  const auto now = monotonic_ms();
  service_config_client_.tick(now);
  location_.tick(now);
  settings_subscription_tick(now);
  affiliation_subscription_tick(now);
  gdd_tick(now);     // TS 24.282 clause 8.3.3.10
  conference_tick(); // TS 24.282 clause 25.4.2
  for (auto &[group, sub] : group_subscriptions_)
    if (sub.active && now >= sub.refresh) {
      sub.refresh = now + 3000000;
      pending_.push_back([this, group] { subscribe_group_document(group); });
    }
  for (auto &[message, sent] : dispatched_)
    if (sent.tdc1 && (sent.tdc1 <= now || sent.deadline <= now)) send_aggregate(message, sent); // TDC1 expiry
  std::erase_if(dispatched_, [now](const auto &entry) { return entry.second.deadline <= now; });
  std::erase_if(adhoc_groups_, [now](const auto &entry) { return entry.second.deadline <= now; });
  for (auto &[key, held] : held_)
    if (held.redeliver_at && held.redeliver_at <= now) redeliver(key, held);
  const auto indication = file_distribution().value("intent_before_release_ms", 0u);
  media_tick();
  pre_session_tick();
  ipcon_tick();
  file_transfer_timers(now, indication);
  std::erase_if(transfers_, [](const auto &entry) { return !entry.second.expires; });
  std::erase_if(held_, [now](const auto &entry) { return entry.second.retain_until <= now; });
  if (held_order_.size() != held_.size())
    std::erase_if(held_order_, [this](const auto &key) { return !held_.contains(key); });
  std::vector<std::string> ended;
  for (const auto &[sip, user] : users_)
    if (user.expires <= std::time(nullptr)) ended.push_back(sip);
  for (const auto &sip : ended) remove_binding(users_.find(sip), "service authorisation ended");
  // TS 24.282 clause 8.3.2.6: the affiliation changes of the served users to the servers owning the groups.
  publish_affiliations();
  peer_registration_.refresh(now);
  if (now - last_save_ < 200) return;
  last_save_ = now;
  save_status();
}

//------------------------------------------------------------------------------
// Helper: the timers of the file transfers in transfers_: TDC1 (disposition aggregation), TDC2 (file availability)
// and TDC3 with the release intent before it (TS 24.282 clause 13.2.4.5.4.1).
void DataServer::file_transfer_timers(std::uint64_t now, unsigned indication) {
  for (auto &[message, transfer] : transfers_) {
    if (transfer.tdc1 && transfer.tdc1 <= now) send_file_aggregate(message, transfer); // TDC1
    if (transfer.media_plane) {
      // TS 24.282 clause 12.2: the record only correlates the disposition notifications; once every recipient has
      // reported a final one, or the time for them has passed, what TDC1 still holds is sent and the record is
      // forgotten (removed in tick()).
      if (transfer.expires &&
          media_transfer_finished(transfer.recipients, transfer.downloaded, transfer.rejected, transfer.expires, now)) {
        if (transfer.tdc1) send_file_aggregate(message, transfer);
        event("mcdata_media_file_transfer_closed",
              {{"message_id", message},
               {"downloaded", transfer.downloaded.size()},
               {"rejected", transfer.rejected.size()},
               {"recipients", transfer.recipients.size()},
               {"reason", transfer.expires <= now ? "notification time passed" : "every recipient reported"}});
        transfer.expires = 0;
      }
      continue;
    }
    // TS 24.282 clause 13.2.4.5.4.1: announce the intent to release before TDC2 expires, then TDC3.
    if (indication && !transfer.intent_sent && transfer.expires && transfer.expires <= now + indication)
      release_intent(message, transfer);
    if (transfer.tdc3 && transfer.tdc3 <= now) {
      transfer.tdc3 = 0;
      if (!transfer.extended) {
        const auto initiator = transfer.release_initiator;
        mcdata::FdHttpTermination outcome;
        outcome.conversation = mcdata::parse_uuid(transfer.conversation);
        outcome.message = mcdata::parse_uuid(message);
        outcome.type = mcdata::TerminationType::Response;
        outcome.release = mcdata::ReleaseResponse::Success;
        outcome.file_url = transfer.file_url;
        stop_transmission(message, "no extension was requested");
        if (!initiator.empty()) send_termination(initiator, outcome); // TS 24.282 clause 13.2.6.3.4.3
      }
    }
    if (transfer.expires && transfer.expires <= now) file_expired(message, transfer); // TDC2
  }
}

//------------------------------------------------------------------------------
// Helper: the status file: the users, counters and protection figures, then the communications and procedures in
// progress.
void DataServer::save_status() {
  status_["ready"] = true;
  status_["users"] = Json::object();
  for (const auto &[sip, user] : users_) {
    status_["users"][user.id] = {{"client_id", user.client},
                                 {"groups", user.groups},
                                 {"csk_id", user.csk ? Json(user.csk->csb_id) : Json(nullptr)}};
    if (!user.peer.empty()) status_["users"][user.id]["server"] = user.peer; // served by a participating peer
  }
  status_["dialog_relays"] = dialog_relays_.size() / 2;
  // TS 24.282 clause 8.3.2.4: the subscriptions of authorised users to other users' affiliation status.
  status_["affiliation_subscriptions"] = Json::array();
  for (const auto &[sip, user] : users_)
    for (const auto &dialog : other_affiliation_subscriptions_.of_served(user.id, std::time(nullptr)))
      if (const auto *held = other_affiliation_subscriptions_.find(dialog))
        status_["affiliation_subscriptions"].push_back(
            {{"served", held->served}, {"subscriber", held->subscriber}, {"expires", held->expires}});
  // TS 24.282 clause 8.3.2.10: those forwarded to the server of the target.
  status_["affiliation_subscription_relays"] = Json::array();
  for (const auto &[dialog, relay] : subscription_relays_)
    if (dialog == relay->downstream_dialog)
      status_["affiliation_subscription_relays"].push_back(
          {{"target", relay->target}, {"subscriber", relay->originator}, {"server", relay->peer}});
  status_["counters"] = counters_.json();
  Json subscriptions = Json::object();
  for (const auto &[group, sub] : group_subscriptions_) subscriptions[group] = sub.active;
  status_["group_documents"] = {
      {"subscriptions", subscriptions}, {"kept", group_cache_.size()}, {"counters", group_docs_}};
  status_["location"] = location_.status();
  status_["seal"] = seal_status_;
  status_["msgstore"] = {{"counters", msgstore_counters_.json()}, {"users", storage_.size()}};
  status_["xml_protection"] = {{"enabled", protects_xml()},
                               {"encrypted", xml_encrypted_},
                               {"decrypted", xml_decrypted_},
                               {"refused", xml_refused_},
                               {"integrity", integrity_protection()},
                               {"signed", xml_signed_},
                               {"verified", xml_verified_}};
  // TS 24.282 clauses 6.5.2.3.2, 6.5.3.3.2 and 6.6.3.3: the protection towards the other MCData servers (SPK).
  const auto between = between_servers_protection();
  status_["protection_between_servers"] = {{"enabled", between ? Json(*between) : Json(nullptr)},
                                           {"peers", peers_.size()},
                                           {"encrypted", peer_protection_counts_.encrypted},
                                           {"decrypted", peer_protection_counts_.decrypted},
                                           {"signed", peer_protection_counts_.signed_bodies},
                                           {"verified", peer_protection_counts_.verified},
                                           {"sealed", peer_protection_counts_.sealed},
                                           {"opened", peer_protection_counts_.opened},
                                           {"refused", peer_refused_}};
  status_["signalling_protection"] = {{"enabled", protect_signalling()},
                                      {"opened", signalling_opened_},
                                      {"sealed", signalling_sealed_},
                                      {"refused", signalling_refused_}};
  status_["pending_dispositions"] = dispatched_.size();
  status_["pre_sessions"] = pre_session_status(); // TS 24.282 clause 18.3
  status_["service_configuration"] = service_config_client_.status();
  status_["lab_hooks"] = {{"enabled", lab_.enabled()}, {"armed", lab_.armed_count()}};
  status_communications();
  status_procedures();
  write_status(cfg_, status_);
}

//------------------------------------------------------------------------------
// Helper: the status of the media plane sessions, the group priority states (TS 24.282 clause 6.3.7.1), the file
// transfers and the messages stored for redelivery.
void DataServer::status_communications() {
  status_["media_sessions"] = Json::array();
  for (const auto &[dialog, session] : media_)
    status_["media_sessions"].push_back({{"originator", session->originator},
                                         {"target", session->target},
                                         {"owner", session->owner},
                                         {"session", session->session},
                                         {"key", session->key},
                                         {"emergency", session->emergency},
                                         {"imminent", session->imminent},
                                         {"file", session->file},
                                         {"group", session->group},
                                         {"recipients", session->recipients},
                                         {"message_id", session->message_id},
                                         {"originating", session->originating},
                                         {"relayed_bytes", session->relayed_bytes},
                                         {"dialog", dialog},
                                         {"connected", session->endpoint && session->endpoint->connected()}});

  // The in-progress priority states of the groups (TS 24.282 clause 6.3.7.1), which persist until
  // an authorised user cancels them.
  status_["group_priority"] = Json::object();
  for (const auto &[group, state] : group_priority_)
    status_["group_priority"][group] = {
        {"emergency", state.emergency}, {"imminent", state.imminent}, {"originator", state.originator}};
  status_["file_transfers"] = Json::object();
  for (const auto &[message, transfer] : transfers_)
    status_["file_transfers"][message] = {{"originator", transfer.originator},      {"group", transfer.group},
                                          {"file_url", transfer.file_url},          {"recipients", transfer.recipients},
                                          {"downloaded", transfer.downloaded},      {"rejected", transfer.rejected},
                                          {"release_intent", transfer.intent_sent}, {"extended", transfer.extended}};
  status_["stored_for_redelivery"] = Json::array();
  for (const auto &[key, held] : held_)
    if (held.redeliver_at)
      status_["stored_for_redelivery"].push_back(
          {{"user_id", key.first}, {"message_id", key.second}, {"attempts", held.attempts}});
}

//------------------------------------------------------------------------------
// Helper: the status of the functional aliases, the emergency alerts, the IP connectivity sessions, the release
// processes (TS 24.282 clause 13.2.6) and the ad hoc groups.
void DataServer::status_procedures() {
  status_["functional_aliases"] = functional_aliases_.activations();
  // A participating function (TS 24.282 clause 22.2.2.2.2): its served users' functional alias information entries.
  if (aliases_owned_elsewhere()) {
    status_["served_functional_aliases"] = Json::object();
    for (const auto &[id, entries] : served_aliases_)
      for (const auto &[alias, entry] : entries) status_["served_functional_aliases"][id][alias] = entry.status;
  }
  status_["emergency_alerts"] = Json::object();
  for (const auto &[group, alerts] : emergency_alerts_)
    for (const auto &[originator, alert] : alerts) status_["emergency_alerts"][group].push_back(originator);
  status_["ipconn_sessions"] = Json::array();
  std::set<std::shared_ptr<IpconSession>> listed_tunnels;
  for (const auto &[dialog, tunnel] : ipcons_)
    if (listed_tunnels.insert(tunnel).second)
      status_["ipconn_sessions"].push_back({{"originator", tunnel->originator},
                                            {"target", tunnel->target},
                                            {"dialog", tunnel->origin_dialog},
                                            {"established", tunnel->established},
                                            {"origin_port", tunnel->origin_socket->port()},
                                            {"target_port", tunnel->target_socket->port()},
                                            {"to_target", tunnel->to_target},
                                            {"to_origin", tunnel->to_origin},
                                            {"bytes", tunnel->bytes},
                                            {"dropped", tunnel->dropped}});
  status_["pending_releases"] = Json::object();
  for (const auto &[key, process] : releases_)
    status_["pending_releases"][key] = {{"initiator", process.initiator},
                                        {"reason", process.reason},
                                        {"tdc3_running", process.tdc3 != 0},
                                        {"extension_requested", process.extension_requested},
                                        {"remaining", process.remaining}};
  status_["adhoc_groups"] = Json::object();
  for (const auto &[id, group] : adhoc_groups_) status_["adhoc_groups"][id] = group.members;
  // The preconfigured group of each end-to-end protected ad hoc group (TS 24.282 clause 24.4.2.2 step 14).
  status_["adhoc_security_groups"] = Json::object();
  for (const auto &[id, group] : adhoc_groups_)
    if (!group.security_group.empty()) status_["adhoc_security_groups"][id] = group.security_group;
}

//------------------------------------------------------------------------------
// Helper: construct the server from its configuration: the SIP stack.
DataServer::DataServer(Json cfg, bool disable_tls)
    : cfg_(std::move(cfg)), http_(cfg_.at("tls").at("ca_file")), tokens_(cfg_.at("tls").at("ca_file"), cfg_.value("common", Json::object())),
      control_(cfg_.at("control_fifo")),
      sip_(
          [&] {
            // TS 24.282 clause 6.3.7.1.23 step 4: the 200 (OK) to an INVITE asserts the service's identity.
            auto config = sip_config(cfg_, disable_tls);
            // TS 24.282 annex C.2: the Contact of this server's own dialogs carries the MCData feature tag and ICSI.
            config.service = &mcdata_service;
            config.invite_success_headers = {
                {"P-Asserted-Identity", "<" + cfg_.at("mcdata").at("service_uri").get<std::string>() + ">"}};
            return config;
          }(),
          {[this](const SipMessage &received) { return incoming(received); },
           [this](std::string_view dialog, SipCallState state, int) {
             if (state == SipCallState::disconnected) {
               relay_ended(std::string(dialog)); // split.cpp; first: it passes the BYE's Reason on
               pre_relay_ended(std::string(dialog)); // pre_session_split.cpp
               media_released(std::string(dialog));
               ipcon_released(std::string(dialog));
             }
             pre_session_state(std::string(dialog), state); // TS 24.282 clauses 18.3.2.2 and 18.3.3.2
           },
           {},
           {},
           [](std::string_view error) { event("sip_error", {{"reason", error}}); },
           {},
           [this](std::string_view dialog, int status) {
             pending_.push_back([this, id = std::string(dialog), status] { subscription_ended(id, status); });
           }}),
      core_address_(resolve_ipv4(cfg_.at("trusted_core"))) {
  service_uri_ = cfg_.at("mcdata").at("service_uri").get<std::string>();
  session_service_ = service_uri_;
  // TS 23.282 clause 6.4.3.1.2: the participating and controlling functions together or apart (split.cpp), with the
  // other MCData servers of the system and the SPKs provisioned with them (configured_peer, as the MCPTT server's;
  // TS 33.180 clause 5.5).
  const auto &mcdata = cfg_.at("mcdata");
  role_ = mcdata.value("role", "both");
  if (role_ != "both" && role_ != "participating" && role_ != "controlling")
    throw std::runtime_error("mcdata.role must be both, participating or controlling");
  const auto servers = mcdata.value("servers", Json::object());
  for (const auto &[name, entry] : servers.items()) peers_[name] = configured_peer(name, entry, disable_tls);
  controller_ = mcdata.value("controller", "");
  if (role_ == "participating" && controller_.empty())
    throw std::runtime_error("a participating MCData server needs mcdata.controller");
  if (!controller_.empty() && (!peers_.contains(controller_) || !peers_.at(controller_).controlling))
    throw std::runtime_error("mcdata.controller is not a configured controlling server");
  status_ = {{"sip_transport", disable_tls ? "tcp" : "tls"},
             {"instance_id", random_id()},
             {"role", "mcdata-server"},
             {"function", role_}};
  // Lab-only reactions (lab_hooks.hpp): off unless the configuration of a conformance lab enables them.
  lab_ = LabHooks(mcdata.value("lab_hooks", false));
  if (lab_.enabled()) event("mcdata_lab_hooks_enabled");
}

//------------------------------------------------------------------------------
// Helper: the run loop: provisions the server's keys, polls SIP, runs the queued tasks and the operator
// commands of the control FIFO, and ticks.
void DataServer::run() {
  if (cfg_.contains("security")) {
    keys_ = std::make_unique<KeyClient>(http_, cfg_.at("security"), service_uri_);
    keys_->set_warning_handler([](std::string_view text) { event("key_warning", {{"reason", text}}); });
    provision_server_keys(*keys_, cfg_);
  }
  // TS 24.282 clauses 6.5.1.3 and 6.5.1.4: XML integrity protection just before sending and before any other
  // procedure on receipt.
  sip_.set_body_filters(
      [this](const SipTransmission &transmission, std::vector<BodyPart> parts) {
        return sign_outgoing(transmission, std::move(parts));
      },
      [this](const SipTransmission &transmission, std::vector<BodyPart> parts) {
        return verify_incoming(transmission, std::move(parts));
      });
  sip_.start();
  event("mcdata_server_started");
  while (!stopping) {
    sip_.poll(std::chrono::milliseconds(5));
    pending_.run();
    for (auto &command : control_.read()) {
      if (command == "quit") stopping = 1;
      // TS 24.282 clause 13.2.4.5.4.1: an operator announces the intent to release a transmission.
      else if (command.starts_with("release-intent ")) {
        const auto id = command.substr(15);
        if (const auto found = transfers_.find(id); found != transfers_.end() && !found->second.intent_sent)
          release_intent(id, found->second);
        else
          event("mcdata_file_stop_unknown", {{"message_id", id}});
      }
      // TS 24.282 clauses 13.2.3.2.4 and 13.2.4.4.1 over the media plane: an operator releases a
      // communication, named by its key or by a dialog of one of its legs, at once
      // or after announcing it to the originator ("query" asks for the remaining data).
      else if (command.starts_with("release-session ") || command.starts_with("release-session-intent ")) {
        const bool intent = command.starts_with("release-session-intent ");
        std::istringstream words(command.substr(intent ? 23 : 16));
        std::string id, word, reason;
        bool query = false;
        words >> id;
        while (words >> word) {
          if (word == "query" && reason.empty())
            query = true;
          else
            reason += (reason.empty() ? "" : " ") + word;
        }
        if (reason.empty()) reason = "released by the MCData server";
        std::string key = id;
        if (const auto leg = media_session(id)) key = leg->key;
        if (const auto tunnel = ipcons_.find(id); tunnel != ipcons_.end()) {
          release_tunnel(tunnel->second, reason, "releases_server");
        } else if (intent ? !release_intent_media(key, {}, reason, query) : !originating_leg(key)) {
          event("mcdata_release_unknown", {{"id", id}});
        } else if (!intent) {
          release_communication(key, reason, "releases_server");
        }
      }
      // TS 24.545 clause 6.2.6.1.1: an operator subscribes to users' location at the location management server.
      else if (command.starts_with("seal-")) {
        try {
          seal_command(command);
        } catch (const std::exception &error) {
          event("seal_command_failed", {{"command", command}, {"reason", error.what()}});
        }
      }
      // Lab-only reactions and actions (lab_hooks.hpp): refused unless mcdata.lab_hooks is set.
      else if (command.starts_with("lab ")) {
        lab_command(command.substr(4));
      }
      // TS 24.282 clauses 18.3.3.2.2 and 18.3.4: an operator releases or modifies pre-established sessions.
      else if (command.starts_with("pre-session-")) {
        pre_session_command(command);
      }
      // TS 24.282 clause 13.2.3.3.4: an operator releases a file transmission by policy.
      else if (command.starts_with("release ")) {
        const auto rest = command.substr(8);
        const auto space = rest.find(' ');
        if (!stop_transmission(rest.substr(0, space),
                               space == std::string::npos ? std::string{} : rest.substr(space + 1)))
          event("mcdata_file_stop_unknown", {{"message_id", rest.substr(0, space)}});
      }
    }
    tick();
  }
  for (int index = 0; index < 20; index++) sip_.poll(std::chrono::milliseconds(10));
  sip_.stop();
}

//------------------------------------------------------------------------------
// TS 24.282 clause 6.3.7.1.23 step 5: an MCData session identity at this controlling function: the service URI with
// the session's id (a fresh id without one), so that the SIP core routes the session's requests here.
std::string DataServer::session_identity(const std::string &id) const {
  return session_service_ + ";mcdata-session=" + (id.empty() ? random_id() : id);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 6.3.7.1.23 step 6 (clauses 9.2.3.4.3, 9.2.4.4.3, 10.2.5.4.3 and 20.4.1 step 7): the media feature
// tag and g.3gpp.icsi-ref of an MCData subservice ("sds", "fd" or "ipconn") for a Contact header field.
std::string DataServer::subservice_tags(const char *subservice) {
  const std::string name(subservice);
  return ";+g.3gpp.mcdata." + name + ";+g.3gpp.icsi-ref=\"" +
         url_encode("urn:urn-7:3gpp-service.ims.icsi.mcdata." + name) + "\"";
}

//------------------------------------------------------------------------------
// TS 24.282 clause 6.3.7.1.23 steps 5 and 6: the Contact of the controlling function's answer: the MCData session
// identity with the subservice's media feature tags and isfocus.
void DataServer::session_contact(SipResponse &response, const std::string &identity, const char *subservice) {
  response.contact_uri = identity;
  response.contact_tags = subservice_tags(subservice);
  response.focus = true;
}

} // namespace mcx
