//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The list of deferred data group communications at the participating MCData function (member functions of DataServer,
// declared in data_server.hpp): TS 24.282 clause 11.3.3, with the DEFERRED DATA REQUEST and DEFERRED DATA RESPONSE of
// clauses 15.1.11 and 15.1.12.
//
// Where the specification leaves a point open, this coding takes:
//   - the stored deferred group communications of clause 11.3.3.2 are those the requesting user deferred (clause
//     15.1.11.1: "the list of group communications which was deferred by the MCData user"): each FD request (over HTTP
//     or the media plane) to which the user answered FILE DOWNLOAD DEFERRED, until the user accepts, rejects or
//     completes it, or the file is no longer available;
//   - the response uses step 2) (a Deferred FD signalling payload and the MCData group ID per communication); a
//     one-to-one FD the user deferred is listed without a group ID;
//   - an empty list is coded with Number of payloads 0 (spec defect D-89 of the suite's SPEC_DEFECTS_24282.md).
//
// Specifications: TS 24.282 V19.7.0 (Rel-19).

#include "data_server.hpp"

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.282 clause 11.3.3.2 (the stored deferred group communications): a recipient's FD NOTIFICATION records or
// clears its deferral of the transfer `message_id` (clause 12.2.3).
void DataServer::record_deferral(const std::string &user, const std::string &message_id, const FileTransfer &transfer,
                                 mcdata::FdNotificationType type) {
  auto &list = deferred_[user];
  features::record_deferral(list, {message_id, transfer.group, transfer.signalling},
                            type == mcdata::FdNotificationType::Deferred);
  if (list.empty()) deferred_.erase(user);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 11.3.3.1: the "SIP MESSAGE request for the list of deferred group communications" (a DEFERRED DATA
// REQUEST in the MCData signalling body, clause 11.3.2.1) is answered 200 (OK) (steps 1 and 2), then the list is sent
// (step 3, clause 11.3.3.2): a SIP MESSAGE built as clause 6.3.2.1 says with a DEFERRED DATA RESPONSE whose Number of
// payloads is the number of deferred communications, each with its Deferred FD signalling payload (2) a)) and its
// MCData group ID (2) b)). A communication whose transfer has ended (file no longer available) is not listed.
SipResponse DataServer::deferred_list(const User &user) {
  mcdata::DeferredListResponse list;
  if (auto found = deferred_.find(user.id); found != deferred_.end()) {
    auto payloads = features::deferred_payloads(
        found->second, [this](const std::string &message_id) { return transfers_.contains(message_id); });
    list.fd_payloads = std::move(payloads.fd_payloads);
    list.groups = std::move(payloads.groups);
    if (found->second.empty()) deferred_.erase(found);
  }
  list.count = static_cast<std::uint8_t>(list.fd_payloads.size());
  event("mcdata_deferred_list_requested", {{"user_id", user.id}, {"count", list.count}});
  pending_.push_back([this, id = user.id, body = mcdata::encode(list), count = list.count] {
    const auto *target = by_id(id);
    if (!target) return;
    mcdata::Info info;
    deliver(*target, info, {{mcdata::signalling_mime, body}}, "fd-deferred-list");
    event("mcdata_deferred_list_sent", {{"user_id", id}, {"count", count}});
  });
  SipResponse response;
  response.status_code = 200;
  return response;
}

} // namespace mcx
