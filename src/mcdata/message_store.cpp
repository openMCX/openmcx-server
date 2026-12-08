//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The MCData message store: control of the storage of communications and the deposit of stored communications.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 23.282 V19.10.0 (Rel-19).

#include "data_server.hpp"

namespace mcx {

//------------------------------------------------------------------------------
// Helper: the MCData part of a user's profile, which holds its storage rights (TS 24.282 clause 21.3.1 item 1);
// empty when the profile cannot be read.
Json DataServer::storage_rights(const std::string &id) {
  try {
    return profile(id).value("mcdata", Json::object());
  } catch (const std::exception &) {
    return Json::object();
  }
}

//------------------------------------------------------------------------------
// Helper: whether the user's rights allow the storage of the communications of a group (TS 24.282 clause 21.3.3.2
// steps 4c and 4e).
bool DataServer::group_storage_allowed(const Json &rights, const std::string &group) {
  return rights.value("store_comms", false) && listed(rights.value("store_group_comms", Json::array()), group);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 21.3.1: whether a communication is to be stored for the user: its profile allows it, and the
// user enabled it for this group or this private partner.
bool DataServer::stores(const std::string &user, const std::string &other, const std::string &group) {
  const auto found = storage_.find(user);
  if (found == storage_.end()) return false;
  const auto &prefs = found->second;
  const auto rights = storage_rights(user);
  if (!rights.value("store_comms", false)) return false;
  if (!group.empty())
    return group_storage_allowed(rights, group) &&
           ((prefs.all_group && !prefs.group_off.contains(group)) || prefs.group_on.contains(group));
  return rights.value("store_private_comms", false) &&
         ((prefs.all_private && !prefs.private_off.contains(other)) || prefs.private_on.contains(other));
}

//------------------------------------------------------------------------------
// Helper: a refused request for control of the storage of communications, counted.
SipResponse DataServer::msgstore_refusal(int status, const std::string &warning, const std::string &user) {
  msgstore_count("refused");
  return reject(status, warning, user, "msgstore-ctrl");
}

//------------------------------------------------------------------------------
// TS 24.282 clause 21.3.3.2: a "SIP MESSAGE request for controlling the storage of the MCData
// communications into MCData message store".
SipResponse DataServer::msgstore_control(const SipMessage &request, const User &user, const mcdata::Info &info) {
  static const std::string unauthorised = "234 user not authorized to enable or disable the storage of MCData "
                                          "communications into the MCData message store";
  static const std::string no_target = "235 unable to determine target user or group for enabling or disabling the "
                                       "storage of MCData communications into the MCData message store";
  const auto rights = storage_rights(user.id);

  // Step 4a.
  if (!rights.value("store_comms", false)) return msgstore_refusal(403, unauthorised, user.id);
  // Step 4b.
  if (info.store_all_private && !rights.value("store_private_comms", false))
    return msgstore_refusal(403, unauthorised, user.id);

  // Step 4c: at least one group must allow the storage of its communications.
  if (info.store_all_group && rights.value("store_group_comms", Json::array()).empty())
    return msgstore_refusal(403, unauthorised, user.id);
  const auto *list_part = part(request, mcdata::msgstore_ctrl_mime);
  // Step 4d.
  if (!list_part && !info.store_all_private && !info.store_all_group) return msgstore_refusal(403, no_target, user.id);
  mcdata::MsgStoreControl control;
  if (list_part) {
    try {
      control = mcdata::parse_msgstore_control(list_part->body);
    } catch (const std::exception &) {
      return msgstore_refusal(403, no_target, user.id);
    }
  }

  // Step 4e: every group named must allow the storage of its communications.
  if (!info.store_all_group)
    for (const auto *groups : {&control.enable_groups, &control.disable_groups})
      for (const auto &group : *groups)
        if (!group_storage_allowed(rights, group)) return msgstore_refusal(403, unauthorised, user.id);

  // Step 4f names a resource-lists body, but the client procedure (TS 24.282 clause 21.3.2.2 step 6)
  // sends the users and groups in the annex D.7 body: either is accepted.
  if ((!info.store_specific_private.empty() || !info.store_specific_group.empty()) && !list_part &&
      !part(request, resource_lists_mime))
    return msgstore_refusal(403, no_target, user.id);
  auto &prefs = storage_[user.id];

  // Step 5.
  if (info.store_all_private) {
    prefs.all_private = *info.store_all_private;
    prefs.private_on.clear();
    prefs.private_off.clear();
  } else if (info.store_specific_private == "enable") {
    for (const auto &id : control.enable_private) {
      prefs.private_on.insert(id);
      prefs.private_off.erase(id);
    }
  } else if (info.store_specific_private == "disable") {
    for (const auto &id : control.disable_private) {
      prefs.private_on.erase(id);
      prefs.private_off.insert(id);
    }
  }
  if (info.store_all_group) {
    prefs.all_group = *info.store_all_group;
    prefs.group_on.clear();
    prefs.group_off.clear();
  } else if (info.store_specific_group == "enable") {
    for (const auto &group : control.enable_groups) {
      prefs.group_on.insert(group);
      prefs.group_off.erase(group);
    }
  } else if (info.store_specific_group == "disable") {
    for (const auto &group : control.disable_groups) {
      prefs.group_on.erase(group);
      prefs.group_off.insert(group);
    }
  }
  msgstore_count("controls");
  event("mcdata_msgstore_control", {{"user_id", user.id},
                                    {"all_private", prefs.all_private},
                                    {"all_group", prefs.all_group},
                                    {"private", prefs.private_on},
                                    {"groups", prefs.group_on},
                                    {"private_off", prefs.private_off},
                                    {"groups_off", prefs.group_off}});

  // Step 6: 200, asserting the participating function's identity.
  SipResponse response;
  response.status_code = 200;
  response.headers = {{"P-Asserted-Identity", "<" + service_uri_ + ">"}};
  return response;
}

//------------------------------------------------------------------------------
// Helper: the current UTC time in ISO 8601 form, for the Date attribute of a deposited object.
std::string DataServer::iso_now() {
  const auto now = std::time(nullptr);
  std::tm tm{};
  gmtime_r(&now, &tm);
  char text[32];
  std::strftime(text, sizeof text, "%Y-%m-%dT%H:%M:%SZ", &tm);
  return text;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 21.2.5A.1 (TS 23.282 clause 7.13.3.8): deposit an object of an MCData user in the MCData
// message store with an HTTP POST request of the NMS REST API: the attributes of the communication, and its bodies
// (a file sent over the media plane among them, with its name) or the URL of its file.
void DataServer::deposit(Deposit entry) {
  const auto settings = msgstore_settings();
  if (!settings.contains("uri")) return;
  Json attributes = Json::array();
  const auto attribute = [&](const char *name, const std::vector<std::string> &values) {
    if (!values.empty() && !values.front().empty()) attributes.push_back({{"name", name}, {"value", values}});
  };
  attribute("Date", {iso_now()});
  attribute("Direction", {entry.direction});
  attribute("Request-Type", {entry.request_type});
  attribute("From", {entry.from});
  attribute("To", entry.to);
  attribute("Group-Id", {entry.group});
  attribute("Message-Id", {entry.message_id});
  attribute("Conversation-Id", {entry.conversation_id});
  attribute("Text", {entry.text});
  Json object = {{"attributes", {{"attribute", attributes}}},
                 {"flags", {{"flag", {"\\Recent"}}}},
                 {"correlationId", entry.message_id}};
  const auto url = settings.at("uri").get<std::string>() + "/nms/v1/" + url_encode(settings.value("store", "mcdata")) +
                   "/" + url_encode(entry.user) + "/objects";
  std::string content_type, body;
  if (!entry.file_url.empty()) {
    object["payloadPart"] = Json::array({{{"contentType", "application/octet-stream"}, {"href", entry.file_url}}});
    content_type = "application/json";
    body = Json{{"object", object}}.dump();
  } else {
    const auto boundary = "nms-" + random_id();
    body = "--" + boundary +
           "\r\nContent-Disposition: form-data; name=\"root-fields\"\r\nContent-Type: application/json\r\n\r\n" +
           Json{{"object", object}}.dump() + "\r\n";
    for (const auto &attachment : entry.parts)
      body += "--" + boundary + "\r\nContent-Disposition: " + attachment_disposition(attachment.content_disposition) +
              "\r\nContent-Type: " + attachment.content_type + "\r\n\r\n" + attachment.body + "\r\n";
    body += "--" + boundary + "--\r\n";
    content_type = "multipart/form-data; boundary=" + boundary;
  }
  const auto &common = cfg_.at("common");
  try {
    const auto reply =
        http_.request("POST", url, body, {{"Content-Type", content_type}}, common.at("client_id"), common.at("secret"));
    if (reply.status != 201) throw std::runtime_error("message store answered " + std::to_string(reply.status));
    msgstore_count("deposited");
    event("mcdata_msgstore_deposit", {{"user_id", entry.user},
                                      {"direction", entry.direction},
                                      {"request_type", entry.request_type},
                                      {"message_id", entry.message_id},
                                      {"file", !entry.file_url.empty()},
                                      {"parts", entry.parts.size()}});
  } catch (const std::exception &error) {
    msgstore_count("deposit_failures");
    event("mcdata_msgstore_deposit_failed", {{"user_id", entry.user}, {"reason", error.what()}});
  }
}

//------------------------------------------------------------------------------
// TS 24.282 clause 21.3.1: after an SDS or FD request has been passed on, the communication is stored for each user
// who enabled it: the originator's copy, if it is served here, and each recipient's served here (the storage
// preferences, storage_, are those of the users served here). With separate functions each participating function
// stores its own users' copies (copies: the originator's at the originating one, the recipient's at the terminating
// one; split.cpp). A communication over the media plane (media_plane) reaches only the controlling function, which
// holds its MSRP media: it hands the copies of the users its peers serve to their participating functions
// (hand_over_copy), which decide and deposit as for their own (peer_store_copy). A file sent over the media plane has
// no URL: its content is deposited as a payload part.
void DataServer::store_communication(const std::string &originator, const std::vector<std::string> &targets,
                                     const mcdata::Info &info, const std::vector<BodyPart> &binary,
                                     const std::string &message_id, const std::string &conversation_id,
                                     const std::string &file_url, Copies copies, const StoredFile *file,
                                     bool media_plane) {
  const bool stores_here = msgstore_settings().contains("uri") && !storage_.empty();
  const bool hands_over = media_plane && !peers_.empty() && !participating_only();
  if (!stores_here && !hands_over) return;
  std::string text;
  for (const auto &body : binary)
    if (body.content_type == mcdata::payload_mime && !body.body.empty() &&
        (static_cast<std::uint8_t>(body.body[0]) & 0x40) == 0) {
      try {
        for (const auto &payload : mcdata::decode_data_payload(body.body).payloads)
          if (payload.type == mcdata::ContentType::Text) text += payload.data;
      } catch (const std::exception &) {
        // An undecodable payload adds no text to the stored copy.
      }
    }
  const auto &to = targets;
  const auto group = info.calling_group;
  std::vector<BodyPart> parts;
  for (const auto &body : binary)
    if (body.content_type == mcdata::signalling_mime || body.content_type == mcdata::payload_mime)
      parts.push_back({body.content_type, body.body});
  // The file's part carries its name as its Content-Disposition (deposit, hand_over_copy).
  if (file) parts.push_back({file->type, file->content, {}, file->name.empty() ? "file" : file->name});
  const auto partner = to.size() == 1 && group.empty() ? to.front() : std::string{};
  std::vector<Deposit> deposits;
  // TS 24.282 clause 21.3.1: each user's copies are kept by the participating function serving it; a controlling
  // function keeps none for the users its peers serve.
  const auto copy_for = [&](const std::string &id, bool outgoing) {
    if (const auto *user = by_id(id); user && !user->peer.empty()) {
      if (hands_over)
        pending_.push_back([this, id, peer = user->peer, outgoing, originator, partner, info, parts] {
          hand_over_copy(id, peer, outgoing, originator, partner, info, parts);
        });
      return;
    }
    if (!stores_here || !stores(id, outgoing ? partner : originator, group)) return;
    deposits.push_back({id, outgoing ? "Out" : "In", info.request_type, originator, message_id, conversation_id, group,
                        file_url, text, outgoing ? to : std::vector<std::string>{id}, parts});
  };
  if (copies != Copies::incoming) copy_for(originator, true);
  if (copies != Copies::outgoing)
    for (const auto &target : targets) copy_for(target, false);
  for (auto &entry : deposits) pending_.push_back([this, entry] { deposit(entry); });
}

//------------------------------------------------------------------------------
// TS 24.282 clause 21.3.1 for an SDS over the media plane (clauses 9.2.3 and 9.2.4, TS 24.582 clauses 6.3.1.3 and
// 6.3.2.3): the SDS SIGNALLING PAYLOAD and DATA PAYLOAD of an MSRP SEND request that was relayed are kept as those
// of an SDS over the signalling plane: a standalone SDS for its originator and its recipients, a message of an SDS
// session for the participant that sent it and those it was relayed to.
void DataServer::store_media_sds(const MediaSession &session, const std::map<std::string, std::string> &bodies) {
  std::vector<BodyPart> binary;
  std::string message_id, conversation_id;
  for (const auto *type : {mcdata::signalling_mime, mcdata::payload_mime})
    if (const auto body = bodies.find(type); body != bodies.end()) binary.push_back({type, body->second});
  try {
    const auto sds = mcdata::decode_sds_signalling(bodies.at(mcdata::signalling_mime));
    message_id = mcdata::uuid_text(sds.message);
    conversation_id = mcdata::uuid_text(sds.conversation);
  } catch (const std::exception &) {
    return;
  }
  mcdata::Info info;
  info.calling_group = session.group;
  if (!session.session) {
    if (!session.originating) return;
    info.request_type = session.request_type;
    store_communication(session.originator, session.recipients, info, binary, message_id, conversation_id, {},
                        Copies::both, nullptr, true);
    return;
  }
  std::vector<std::string> others;
  for (const auto &[dialog, other] : media_)
    if (other->key == session.key && dialog != session.dialog) others.push_back(other->owner);
  const auto origin = originating_leg(session.key);
  info.request_type = origin && !origin->request_type.empty() ? origin->request_type
                      : session.group.empty()                 ? "one-to-one-sds-session"
                                                              : "group-sds-session";
  store_communication(session.owner, others, info, binary, message_id, conversation_id, {}, Copies::both, nullptr,
                      true);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 21.3.1 for a file sent over the media plane (clause 10.2.5, TS 24.582 clause 7.3.3): the file
// relayed is kept with the FD SIGNALLING PAYLOAD of its request, for its originator and the recipients whose legs
// it was relayed to (those that accepted the transfer), under the name and type of its file-selector. A file
// protected end to end is kept as it was sent.
void DataServer::store_media_file(const MediaSession &session, const std::string &content) {
  if (!session.originating || !session.file) return;
  std::string message_id, conversation_id;
  try {
    const auto fd = mcdata::decode_fd_signalling(session.file_signalling);
    message_id = mcdata::uuid_text(fd.message);
    conversation_id = mcdata::uuid_text(fd.conversation);
  } catch (const std::exception &) {
    return;
  }
  std::vector<std::string> recipients;
  for (const auto &[dialog, other] : media_)
    if (other->key == session.key && dialog != session.dialog) recipients.push_back(other->owner);
  mcdata::Info info;
  info.request_type = session.request_type;
  info.calling_group = session.group;
  const StoredFile file{mcdata::metadata_name("file-selector:" + session.file_selector),
                        file_selector_type(session.file_selector), content};
  store_communication(session.originator, recipients, info,
                      {{std::string(mcdata::signalling_mime), session.file_signalling}}, message_id, conversation_id,
                      {}, Copies::both, &file, true);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 21.3.1 with separate functions, at the controlling function: the copy of a communication over the
// media plane for a user a peer serves goes to that participating function, which holds the user's storage choices
// (clause 21.3.3.2) and deposits (clause 21.2.5A.1). TS 24.282 has no procedure for this (its participating functions
// see the media, TS 24.582 clauses 6.3 and 7.3; here the MSRP media go to the controlling function, split.cpp): a SIP
// MESSAGE request to the PSI of the participating function with the mcdata-info of the communication (the user in
// <mcdata-request-uri>, the originator in <mcdata-calling-user-id>, the one-to-one partner of an outgoing copy in
// <mcdata-called-party-id>), its MCData bodies, the file if there was one, and an OpenMCX body that marks the request
// as a copy to store (store_copy_mime: the direction and the file's name), protected between the servers as every
// request. A copy above max_store_copy_bytes is not handed over.
void DataServer::hand_over_copy(const std::string &user, const std::string &peer, bool outgoing,
                                const std::string &originator, const std::string &partner, const mcdata::Info &info,
                                const std::vector<BodyPart> &parts) {
  if (!peers_.contains(peer)) return;
  std::uint64_t bytes = 0;
  std::string file_name, file_type;
  for (const auto &body : parts) {
    bytes += body.body.size();
    if (body.content_disposition.empty()) continue;
    file_name = body.content_disposition;
    file_type = body.content_type;
  }
  if (!store_copy_fits(bytes)) {
    msgstore_count("copies_too_large");
    event("mcdata_msgstore_copy_not_handed_over",
          {{"user_id", user}, {"server", peer}, {"bytes", bytes}, {"limit", max_store_copy_bytes}});
    return;
  }
  mcdata::Info copy;
  copy.request_type = info.request_type;
  copy.request_uri = user;
  copy.calling_user = originator;
  copy.calling_group = info.calling_group;
  if (outgoing) copy.called_party = partner;
  std::vector<BodyPart> bodies{
      {mcdata::info_mime, mcdata::info_xml(copy)},
      {store_copy_mime,
       Json{{"direction", outgoing ? "Out" : "In"}, {"file_name", file_name}, {"file_type", file_type}}.dump()}};
  for (const auto &body : parts)
    bodies.push_back(
        {body.content_disposition.empty() ? body.content_type : std::string(mcdata::file_mime), body.body});
  const auto [content_type, body] = message_body(bodies, "mcdata-" + random_id());
  const bool fd = info.request_type.find("-fd") != std::string::npos;
  sip_.request("MESSAGE", peers_.at(peer).service_uri, content_type, body,
               towards_peer(peer, {{"P-Asserted-Service", fd ? mcdata::fd_icsi : mcdata::sds_icsi}}),
               [this, user, peer](const SipResponse &response) {
                 if (response.status_code < 200 || response.status_code / 100 == 2) return;
                 pending_.push_back([this, user, peer, status = response.status_code] {
                   msgstore_count("copies_refused");
                   event("mcdata_msgstore_copy_refused", {{"user_id", user}, {"server", peer}, {"status", status}});
                 });
               });
  msgstore_count("copies_handed_over");
  event("mcdata_msgstore_copy_handed_over", {{"user_id", user},
                                             {"server", peer},
                                             {"direction", outgoing ? "Out" : "In"},
                                             {"request_type", info.request_type},
                                             {"bytes", bytes}});
}

//------------------------------------------------------------------------------
// TS 24.282 clause 21.3.1 with separate functions, at the participating function: the copy of a communication over
// the media plane of a user served here, handed over by the controlling function (hand_over_copy): stored if the
// user chose to store this communication (clause 21.3.3.2), like the copies of the requests this function passes on
// (store_relayed, peer_terminating). 404 for a user not served here (as clause 9.2.2.3.2 step 3), 403 for a copy
// that cannot be read.
SipResponse DataServer::peer_store_copy(const SipMessage &request, const std::string &peer, const BodyPart &marker) {
  const auto *info_part = part(request, mcdata::info_mime);
  const auto details = Json::parse(marker.body, nullptr, false);
  if (!info_part || !details.is_object())
    return reject(403, "199 expected MIME bodies not in the request", {}, "msgstore-copy");
  const auto info = mcdata::parse_info(info_part->body);
  const auto *user = by_id(info.request_uri);
  if (!user || !user->peer.empty()) return reject(404, "", info.request_uri, "msgstore-copy");
  const bool outgoing = details.value("direction", std::string{}) == "Out";
  if (outgoing && info.calling_user != user->id) return reject(403, "", user->id, "msgstore-copy");
  std::vector<BodyPart> binary;
  std::optional<StoredFile> file;
  std::string message_id, conversation_id;
  for (const auto &body : request.parts) {
    if (body.content_type == mcdata::file_mime)
      file = StoredFile{details.value("file_name", std::string{}),
                        file_selector_type("type:" + details.value("file_type", std::string{})), body.body};
    if (body.content_type == mcdata::payload_mime) binary.push_back(body);
    if (body.content_type != mcdata::signalling_mime || body.body.empty()) continue;
    binary.push_back(body);
    try {
      if (mcdata::message_type(body.body) == mcdata::MessageType::SdsSignalling) {
        const auto sds = mcdata::decode_sds_signalling(body.body);
        message_id = mcdata::uuid_text(sds.message);
        conversation_id = mcdata::uuid_text(sds.conversation);
      } else {
        const auto fd = mcdata::decode_fd_signalling(body.body);
        message_id = mcdata::uuid_text(fd.message);
        conversation_id = mcdata::uuid_text(fd.conversation);
      }
    } catch (const std::exception &) {
      return reject(403, "199 expected MIME bodies not in the request", user->id, "msgstore-copy");
    }
  }
  std::vector<std::string> targets;
  if (!outgoing)
    targets.push_back(user->id);
  else if (!info.called_party.empty())
    targets.push_back(info.called_party);
  msgstore_count("copies_received");
  event("mcdata_msgstore_copy_received", {{"user_id", user->id},
                                          {"server", peer},
                                          {"direction", outgoing ? "Out" : "In"},
                                          {"request_type", info.request_type},
                                          {"message_id", message_id}});
  store_communication(info.calling_user, targets, info, binary, message_id, conversation_id, {},
                      outgoing ? Copies::outgoing : Copies::incoming, file ? &*file : nullptr);
  SipResponse response;
  response.status_code = 200;
  return response;
}

} // namespace mcx
