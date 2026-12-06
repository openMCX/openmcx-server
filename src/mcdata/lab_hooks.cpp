//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The lab-only reactions and actions of the MCData server (lab_hooks.hpp): the control FIFO's "lab" commands and the
// refusals, forms and actions they bring about. Off unless the configuration sets mcdata.lab_hooks and a command arms
// them; the conformant procedures call in here only through LabHooks::take, which finds nothing otherwise.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.582 V19.0.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19), RFC 4975.

#include "data_server.hpp"

namespace mcx {

//------------------------------------------------------------------------------
// The control FIFO's "lab <verb> [arguments]" (LabHooks::command): a reaction is armed; an action is done now.
void DataServer::lab_command(const std::string &text) {
  const auto parsed = lab_.command(text);
  if (parsed.kind == LabHooks::Parsed::Kind::refused) {
    event("mcdata_lab_refused", {{"command", text}, {"reason", parsed.reason}});
    return;
  }
  event("mcdata_lab_command",
        {{"command", text}, {"kind", parsed.kind == LabHooks::Parsed::Kind::armed ? "armed" : "action"}});
  if (parsed.kind == LabHooks::Parsed::Kind::armed) return;
  const auto &args = parsed.args;
  if (parsed.verb == "release-bye")
    lab_release_bye(args.front(), LabHooks::rest_of(args, 1));
  else if (parsed.verb == "group-state")
    lab_group_state(args);
  else if (parsed.verb == "cancel-leg")
    lab_cancel_leg(args.front());
  else if (parsed.verb == "file-unavailable")
    lab_file_unavailable(args.front(), args.back() == "deleted");
  else if (parsed.verb == "csk-download")
    send_csk_download(args.front());
}

//------------------------------------------------------------------------------
// refuse-priority (TS 24.282 clauses 6.3.7.2.4, 6.3.7.2.6 and 6.3.7.2.7, as a server refuses an unauthorised priority
// request): the status armed (403 by default) with the refused indication in an MCData-Info body of the request's
// <request-type>, or the <emergency-ind> value armed (a refused cancellation keeps the emergency: clause 6.2.7.2).
std::optional<SipResponse> DataServer::lab_priority_refusal(const std::string &user, bool emergency,
                                                            const std::string &request_type) {
  const auto args = lab_.take("refuse-priority");
  if (!args) return std::nullopt;
  auto response = reject_priority(user, emergency, request_type);
  response.status_code = static_cast<int>(LabHooks::status_of(*args));
  if (args->size() > 1) {
    mcdata::Info refused;
    refused.request_type = request_type;
    refused.emergency = (*args)[1] == "emergency-ind=true";
    response.body = mcdata::info_xml(refused);
  }
  event("mcdata_lab_reaction", {{"reaction", "refuse-priority"}, {"user_id", user}, {"status", response.status_code}});
  return response;
}

//------------------------------------------------------------------------------
// refuse-adhoc (TS 24.282 clause 24.4.2.2 refusals, e.g. 403 with warning 188): the status and warning armed.
std::optional<SipResponse> DataServer::lab_adhoc_refusal(const std::string &user) {
  const auto args = lab_.take("refuse-adhoc");
  if (!args) return std::nullopt;
  event("mcdata_lab_reaction", {{"reaction", "refuse-adhoc"}, {"user_id", user}});
  return reject(static_cast<int>(LabHooks::status_of(*args)), LabHooks::rest_of(*args, args->empty() ? 0 : 1), user,
                "media-adhoc");
}

//------------------------------------------------------------------------------
// msrp-send (RFC 4975 section 7.1.2, TS 24.582 clause 6.4.1): the form of the next SDS SEND to the user.
msrp::SendForm DataServer::lab_send_form(const std::string &owner) {
  msrp::SendForm form;
  const auto args = lab_.take("msrp-send", owner);
  if (!args) return form;
  form.success_report = LabHooks::has(*args, "success-report");
  form.reverse_parts = LabHooks::has(*args, "payload-first");
  form.quoted_boundary = LabHooks::has(*args, "quoted-boundary");
  event("mcdata_lab_reaction", {{"reaction", "msrp-send"}, {"user_id", owner}});
  return form;
}

//------------------------------------------------------------------------------
// group-cancel: the client's out-of-dialog SIP MESSAGE cancelling a group's in-progress emergency state (TS 24.282
// clause 6.2.7.5: <mcdata-request-uri> the group, <emergency-ind> "false", optionally <alert-ind> "false") acted on
// as an authorised in-session cancellation would be (clauses 6.3.7.2.3 and 6.3.7.1.2: the state ends and the
// affiliated members are told), and receipted with the elements the client's clause 6.2.7.5 waits for:
// <emergency-ind-rcvd> "true", <emergency-ind> "false", its <mcdata-client-id> (and <alert-ind> "false" for a cancelled
// alert). TS 24.282 gives the server no procedure for this request, so it is a lab reaction only.
std::optional<SipResponse> DataServer::lab_group_cancel(const User &user, const mcdata::Info &info) {
  if (info.emergency != false || info.request_uri.empty()) return std::nullopt;
  const auto state = group_priority_.find(info.request_uri);
  if (state == group_priority_.end() || !state->second.emergency || !lab_.take("group-cancel")) return std::nullopt;
  const auto group = info.request_uri;
  if (!priority_authorised(user.id, group, true, false)) return reject(403, "", user.id, "lab-group-cancel");
  state->second.emergency = false;
  if (!state->second.imminent) group_priority_.erase(state);
  if (info.alert == false)
    if (const auto alerts = emergency_alerts_.find(group); alerts != emergency_alerts_.end())
      alerts->second.erase(info.originated_by.empty() ? user.id : info.originated_by);
  notify_in_progress_state(group, user.id, {}, false, false);
  mcdata::Info receipt;
  receipt.calling_group = group;
  receipt.emergency = false;
  receipt.emergency_received = true;
  receipt.client_id = user.client;
  if (info.alert == false) receipt.alert = false;
  schedule_receipt(user, receipt);
  event("mcdata_lab_reaction", {{"reaction", "group-cancel"}, {"user_id", user.id}, {"group_id", group}});
  SipResponse response;
  response.status_code = 200;
  return response;
}

//------------------------------------------------------------------------------
// release-bye (TS 24.282 clause 13.2.3.2.4): the communication named by a leg's dialog or its key is released, with
// BYE carrying the Reason given, or none.
void DataServer::lab_release_bye(const std::string &id, const std::string &reason) {
  std::string key = id;
  if (const auto leg = media_session(id)) key = leg->key;
  const bool known =
      std::any_of(media_.begin(), media_.end(), [&](const auto &entry) { return entry.second->key == key; });
  if (key.empty() || !known) {
    event("mcdata_release_unknown", {{"id", id}});
    return;
  }
  release_communication(key, reason, "releases_server");
}

//------------------------------------------------------------------------------
// group-state <group> <originator> <emergency|imminent|none> [alert] [quiet]: the group's in-progress state as the
// originator's communication would set or cancel it (TS 24.282 clauses 6.3.7.1.1, 6.3.7.1.8), the affiliated
// members told with the SIP MESSAGE of clause 6.3.7.1.2 unless quiet (only the controlling function knows it).
void DataServer::lab_group_state(const std::vector<std::string> &args) {
  const auto &group = args[0], &originator = args[1], &level = args[2];
  const bool alert = LabHooks::has(args, "alert"), quiet = LabHooks::has(args, "quiet");
  auto &state = group_priority_[group];
  if (level == "emergency") {
    state.emergency = true;
    state.imminent = false;
    state.originator = originator;
    if (alert) emergency_alerts_[group][originator] = EmergencyAlert{};
  } else if (level == "imminent") {
    if (!state.emergency) state.imminent = true;
    state.originator = originator;
  } else {
    state.emergency = state.imminent = false;
    if (const auto alerts = emergency_alerts_.find(group); alerts != emergency_alerts_.end())
      alerts->second.erase(originator);
  }
  const bool emergency = state.emergency, imminent = state.imminent;
  if (!emergency && !imminent) group_priority_.erase(group);
  if (!quiet)
    notify_in_progress_state(group, originator, {}, emergency, imminent, {},
                             level == "emergency"       ? std::optional<bool>(alert)
                             : level == "none" && alert ? std::optional<bool>(false)
                                                        : std::nullopt);
  event("mcdata_lab_group_state", {{"group_id", group},
                                   {"originator", originator},
                                   {"emergency", emergency},
                                   {"imminent", imminent},
                                   {"quiet", quiet}});
}

//------------------------------------------------------------------------------
// cancel-leg <MCData ID>: the server's invitation of that user is withdrawn: CANCEL while it is unanswered (BYE once
// answered; RFC 3261 section 9.1), the leg gone from the communication.
void DataServer::lab_cancel_leg(const std::string &user_id) {
  for (auto entry = media_.begin(); entry != media_.end(); ++entry) {
    if (entry->second->owner != user_id || entry->second->originating) continue;
    const auto dialog = entry->first;
    media_.erase(entry);
    pending_.push_back([this, dialog] { end_media_leg(dialog); });
    event("mcdata_lab_leg_cancelled", {{"user_id", user_id}, {"dialog", dialog}});
    return;
  }
  event("mcdata_lab_leg_unknown", {{"user_id", user_id}});
}

//------------------------------------------------------------------------------
// file-unavailable <message ID|latest> <expired|deleted> (TS 24.282 clause 12.4.4 at the client): the stored file of an
// FD over HTTP is gone; its recipients that did not download it get the FD NETWORK NOTIFICATION (file_expired).
void DataServer::lab_file_unavailable(const std::string &which, bool deleted) {
  const auto id = which == "latest" ? last_transfer_ : which;
  const auto found = transfers_.find(id);
  if (found == transfers_.end()) {
    event("mcdata_file_stop_unknown", {{"message_id", id}});
    return;
  }
  file_expired(id, found->second,
               deleted ? mcdata::FdNetworkNotificationType::Deleted : mcdata::FdNetworkNotificationType::Expired);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 7.2.5 at the client and TS 33.180 clause 5.8 (as TS 24.379 clause 7.3.7 for MCPTT, McServer::
// send_csk_download): a SIP MESSAGE to the user's public user identity with the MCData ICSI in Accept-Contact and
// P-Asserted-Service and the new CSK in a MIKEY-SAKKE I_MESSAGE from this function to the user's MCData ID. TS 33.180
// clause 5.8.2 step 2: the new CSK is used once the client answers 200 (OK); until then, or after another answer, the
// CSK held stays.
void DataServer::send_csk_download(const std::string &user_id) {
  const auto found =
      std::find_if(users_.begin(), users_.end(), [&user_id](const auto &entry) { return entry.second.id == user_id; });
  if (!keys_ || found == users_.end() || !found->second.csk) {
    event("csk_download_refused", {{"user_id", user_id}});
    return;
  }
  keying::KeyMessage csk;
  std::string mikey;
  try {
    std::tie(csk, mikey) = keys_->make_csk(user_id);
  } catch (const std::exception &error) {
    event("csk_download_refused", {{"user_id", user_id}, {"reason", error.what()}});
    return;
  }
  const auto sip = found->first;
  sip_.request("MESSAGE", sip, "application/mikey", mikey,
               {{"Accept-Contact", "*;+g.3gpp.icsi-ref=\"" + url_encode(mcdata::icsi) + "\";require;explicit"},
                {"P-Asserted-Service", std::string(mcdata::icsi)}},
               [this, sip, user_id, csk](const SipResponse &response) {
                 if (response.status_code < 200) return;
                 const auto user = users_.find(sip);
                 if (response.status_code != 200 || user == users_.end() || user->second.id != user_id) {
                   event("csk_download_failed", {{"user_id", user_id}, {"status", response.status_code}});
                   return;
                 }
                 user->second.csk = csk;
                 event("csk_downloaded", {{"user_id", user_id}, {"csk_id", csk.csb_id}});
               });
  event("csk_download_sent", {{"user_id", user_id}, {"csk_id", csk.csb_id}});
}

} // namespace mcx
