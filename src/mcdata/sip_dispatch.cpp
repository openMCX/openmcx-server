//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// Incoming SIP requests: the signalling and XML protection is removed and the request dispatched to its procedure.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 23.282 V19.10.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19), RFC 4354.

#include "data_server.hpp"

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.282 clauses 6.6.3.3 and 6.5.2.4 (TS 33.180 clause 9.5): a SIP request as received: the MCData signalling of a
// client is opened with its CSK, the protected XML is decrypted, and the XML of the answer is protected the same way.
SipResponse DataServer::incoming(const SipMessage &request) {
  // TS 24.282 clauses 6.5.3.4.2 steps 3 and 5 and 6.5.2.4.2 steps 1 and 3 between MCData servers: content from a
  // peer that cannot be verified or decrypted under the SPK (unprotect_from_peer); a protected MCData Data signalling
  // body that cannot be opened is refused without a warning (TS 24.282 gives none, as from a client).
  if (!request.protection_error.empty() && request.source_address != core_address_ &&
      !peer_at(peers_, request.source_address).empty()) {
    ++peer_refused_;
    const auto &error = request.protection_error;
    event("mcdata_peer_protection_refused",
          {{"method", request.method}, {"peer", peer_at(peers_, request.source_address)}, {"reason", error}});
    const char *warning = error.starts_with("139 ")   ? "139 integrity protection check failed"
                          : error.starts_with("140 ") ? "140 unable to decrypt XML content"
                                                      : "";
    return reject(403, warning, {}, "protection between servers");
  }
  // TS 24.282 clause 6.5.3.4.2 steps 3 and 5: signatures that do not verify (verify_incoming).
  if (!request.protection_error.empty()) {
    ++xml_refused_;
    event("mcdata_xml_refused", {{"method", request.method}, {"reason", request.protection_error}});
    return reject(403, "139 integrity protection check failed", asserted_identity(request), "integrity");
  }
  // TS 23.282 clause 6.4.3.1.2: a request of another MCData function of this system comes from it directly
  // (split.cpp).
  if (const auto peer = peer_of(request); !peer.empty()) try {
      return peer_request(request, peer);
    } catch (const std::exception &error) {
      event("mcdata_request_rejected", {{"method", request.method}, {"peer", peer}, {"reason", error.what()}});
      SipResponse response;
      response.status_code = 400;
      return response;
    }
  // Only the SIP core is a trusted source (dispatch refuses any other).
  if (request.source_address != core_address_) return dispatch(request);
  // TS 24.282 clause 7.3.2: the SIP core's third-party REGISTER asserts no identity; third_party_register opens the
  // client's REGISTER it carries.
  if (request.method == "REGISTER") return dispatch(request);
  const auto sip = asserted_identity(request);
  // TS 24.545 clauses 6.2.6.1.1 and 6.2.7.1: a SIP MESSAGE request of the SEAL location management server.
  if (auto handled = seal_message(request, sip)) return *handled;
  auto opened = request;
  if (auto refused = open_signalling(sip, opened)) return *refused;
  auto response = dispatch(opened);

  // The XML of the answer is protected like any other sent to this client, with the CSK it holds once the request
  // has been processed: a service authorisation that uploaded a new CSK (TS 24.282 clause 7.3.3) is answered under
  // it. TS 33.180 annex E.6.10: with its CSK past its Expiry time the answer cannot be: CskExpired refuses the
  // request (500 by the SIP engine), with no XML sent.
  const auto xml = users_.contains(sip) ? xml_key(sip) : std::nullopt;
  if (users_.contains(sip))
    require_csk_in_use(sip, !response.parts.empty() ? response.parts
                                                    : std::vector<BodyPart>{{response.content_type, response.body}});
  if (xml && !response.parts.empty())
    response.parts = encrypt_xml(xml, std::move(response.parts));
  else if (xml && response.content_type == mcdata::info_mime && !response.body.empty())
    response.body = encrypt_xml(xml, {{std::string(mcdata::info_mime), response.body}}).front().body;
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 6.5.2 and 6.6.3: open the bodies of a request of the user sip, signed with its signalling key
// and with XML encrypted with its CSK, in place. A request of a user without keys is left as it is; one that cannot
// be opened is refused (403, with warning 140 for XML that cannot be decrypted). A service authorisation that uploads
// a CSK is left as it is too: it is opened with the CSK it uploads (authorise_csk, TS 24.282 clause 7.3.3 steps 2 and
// 3), not with the CSK of an earlier binding of the identity (a client that restarted without logging off).
std::optional<SipResponse> DataServer::open_signalling(const std::string &sip, SipMessage &message) {
  const auto found = users_.find(sip);
  const auto *key = found != users_.end() ? signalling_key(found->first) : nullptr;
  const auto xml = found != users_.end() ? xml_key(found->first) : std::nullopt;
  if (!key && !xml) return std::nullopt;
  try {
    const bool whole = message.parts.empty();
    auto parts = whole && !message.body.empty() ? parse_body_parts(message.content_type, message.body) : message.parts;
    std::vector<std::string_view> types;
    for (const auto &body : parts) types.emplace_back(body.content_type);
    if (uploads_csk(message.method, get_header(message.headers, "Event"), types)) {
      event("mcdata_csk_upload_opened_later", {{"user_id", found->second.id}, {"method", message.method}});
      return std::nullopt;
    }
    if (key) parts = open_from(found->second, std::move(parts));
    try {
      parts = decrypt_xml(xml, std::move(parts), &found->second);
    } catch (const std::exception &error) {
      // TS 24.282 clause 6.5.2.4.2 steps 1 and 3.
      ++xml_refused_;
      event("mcdata_xml_refused",
            {{"user_id", found->second.id}, {"method", message.method}, {"reason", error.what()}});
      SipResponse response;
      response.status_code = 403;
      response.headers = {{"Warning", warning_value("140 unable to decrypt XML content")}};
      return response;
    }
    message.parts = std::move(parts);
    if (whole && message.parts.size() == 1) message.body = message.parts.front().body;
  } catch (const std::exception &error) {
    ++signalling_refused_;
    event("mcdata_signalling_refused",
          {{"user_id", found->second.id}, {"method", message.method}, {"reason", error.what()}});
    SipResponse response;
    response.status_code = 403;
    return response;
  }
  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 6.3.1: a request, once opened, goes to the procedure its method, event package and target
// select.
SipResponse DataServer::dispatch(const SipMessage &request) {
  SipResponse response;
  response.status_code = 200;
  try {
    if (request.source_address != core_address_ && peer_of(request).empty()) {
      response.status_code = 403;
      return response;
    }
    if (request.method == "OPTIONS") return response;
    // A request within a dialog of a communication this participating function relays (split.cpp).
    if (auto relayed = relay_in_dialog(request)) return *relayed;
    // A request of the controlling function within a communication passed on from a pre-established session.
    if (auto relayed = pre_relay_in_dialog(request)) return *relayed;
    if (request.method == "NOTIFY" && get_header(request.headers, "Event") == "xcap-diff") {
      if (auto notified = group_documents_notified(request)) return *notified;
      // TS 24.484 clause 6.3.13.2.3: a NOTIFY of the subscription to the MCData service configuration document.
      if (auto notified = service_config_client_.notified(request)) return *notified;
    }
    // TS 24.282 clause 22.2.2.2.7: the NOTIFY of the server owning an alias, on this serving server's subscription.
    if (request.method == "NOTIFY" && alias_upstream_.contains(request.dialog_id)) return owner_alias_notify(request);
    // TS 24.282 clause 8.3.2.10: a NOTIFY on a subscription to another user's affiliation status forwarded from here.
    if (request.method == "NOTIFY")
      if (const auto relay = subscription_relays_.find(request.dialog_id);
          relay != subscription_relays_.end() && relay->second->upstream_dialog == request.dialog_id)
        return relayed_affiliation_notify(request, relay->second);
    const auto event_name = std::string(get_header(request.headers, "Event"));
    if (request.method == "PUBLISH" && event_name == "poc-settings") return authorise(request);
    // TS 24.282 clause 7.3.2: the SIP core's third-party REGISTER.
    if (request.method == "REGISTER") return third_party_register(request);
    // TS 24.282 clause 18.3.4.2.1: a re-INVITE or UPDATE in a pre-established session's dialog.
    if (request.method == "INVITE" || request.method == "UPDATE")
      if (auto handled = pre_session_in_dialog(request)) return *handled;
    if (request.method == "INVITE") return media_invite(request); // TS 24.282 clauses 9.2.3 and 9.2.4: the media plane
    // TS 24.282 clauses 9.2.5.2.2.1, 9.2.5.3.2.1 and 9.2.5.4.2.1: a REFER to a pre-established session.
    if (request.method == "REFER") return pre_session_refer(request);
    if (request.method == "BYE") {
      // Read before the disconnect is reported (TS 24.282 clause 13.2.2.2.4.3 step 3A).
      if (const auto reason = get_header(request.headers, "Reason"); !reason.empty())
        bye_reasons_[request.dialog_id] = std::string(reason);
      return response;
    }
    if (request.method == "INFO" && get_header(request.headers, "Info-Package") == mcdata::com_release_package)
      return com_release_info(request);
    if (request.method == "MESSAGE") {
      // TS 24.282 clause 8.3.2.8: an affiliation status change request in negotiated mode.
      if (is_affiliation_command(request)) return negotiated_affiliation(request);
      if (auto handled = location_.from_client(request)) return *handled;
      return message(request);
    }
    // A SUBSCRIBE or PUBLISH comes from a service authorised user, its asserted identity that of the request.
    const auto asserted = asserted_identity(request);
    const auto sender = [&]() -> User * {
      const auto found = users_.find(asserted);
      if (asserted != request.from_uri || found == users_.end() || found->second.expires <= std::time(nullptr))
        return nullptr;
      return &found->second;
    };
    if (request.method == "SUBSCRIBE") {
      auto *user = sender();
      if (!user)
        return reject(404, "141 user unknown to the participating function", asserted, "affiliation-subscription");
      // TS 24.282 clause 7.3.6.1: subscription to the user's service settings, new or in its dialog.
      if (event_name == poc_settings_event) return settings_subscribe(request, *user);
      // TS 24.282 clauses 25.3 and 25.4.1: the conference event package of an MCData group session.
      if (event_name == "conference") return conference_subscribe(request, *user);
      if (event_name != "presence") {
        response.status_code = 489;
        return response;
      }
      // TS 24.282 clause 22.2.2.2.4: a subscription to the user's functional alias status (<request-type>
      // "functional-alias-status-determination"), initial or in its dialog.
      if (alias_subscriptions_.contains(request.dialog_id)) return alias_status_subscribe(request, *user);
      if (const auto *info_part = part(request, mcdata::info_mime); info_part && request.request_uri == service_uri_)
        if (mcdata::parse_info(info_part->body).request_type == "functional-alias-status-determination")
          return alias_status_subscribe(request, *user);
      // TS 24.282 clause 8.3.3.9: a subscription to group dynamic data, initial or in its dialog.
      if (is_gdd_subscribe(request)) return gdd_subscribe(request, *user);
      // An initial SUBSCRIBE targets the PSI; an in-dialog one the server's contact.
      if (request.request_uri != service_uri_ && request.dialog_id != user->subscription &&
          !other_affiliation_subscriptions_.find(request.dialog_id) &&
          !subscription_relays_.contains(request.dialog_id))
        return reject(404, "", asserted, "affiliation-subscription");
      return affiliation_subscribe(request, *user);
    }
    if (request.method == "PUBLISH" && event_name == "presence") {
      auto *user = sender();
      if (!user) return reject(403, "", asserted, "affiliation");
      // A functional alias status change (TS 24.282 clause 22.2.2.2.3) or an affiliation (clause 8.3.2.3: the
      // sender's own, or another user's in mandatory mode).
      for (const auto &body : request.parts)
        if (body.content_type == "application/pidf+xml" && is_functional_alias_pidf(body.body))
          return functional_alias_publish(request, *user, body);
      return affiliate(request, *user);
    }
    response.status_code = 405;
    return response;
  } catch (const std::exception &error) {
    event("mcdata_request_rejected", {{"method", request.method}, {"reason", error.what()}});
    response.status_code = 400;
    return response;
  }
}

} // namespace mcx
