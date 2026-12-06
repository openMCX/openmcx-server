//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The ad hoc group emergency alert at the combined participating and controlling MCData function (member functions of
// DataServer, declared in data_server.hpp): TS 24.282 clauses 16.2A.2.1 (participating: passed on internally), 16.2A.3.1
// (the alert), 16.2A.3.2 (its cancellation), 16.2A.3.3 (the members newly meeting, or no longer meeting, the criteria)
// and 16.2A.3.5 (the change of its participant criteria), with the receipts of clause 6.3.7.1.5 and the notifications of
// clauses 6.3.7.1.2 and 6.3.7.1.3.
//
// Where the specification leaves a point open, this coding takes:
//   - the participants (clause 24.4.6.1, determined from <comn-participants-criteria>): the criteria vocabulary of the
//     ad hoc group data communication (adhoc_criteria_members: "affiliated:<group>", "member:<group>"), resolved by this
//     combined server without asking other participating functions; the originator is not one of them;
//   - clause 16.2A.3.1 3) b) i): an ad hoc group identity named in <mcdata-request-uri> is not taken; a new one is
//     generated, unless an alert with the same criteria is ongoing (its group is then used); with such an alert
//     ongoing, the local policy of step 3) b) is taken: the participants are determined and told of the new request's
//     alert all the same (a second initiator's alert, or the same initiator's again, reaches every participant);
//   - clause 16.2A.3.2 4) d) "for each members of the adhoc group": the members and the alert's originator, except the
//     sender of the cancellation, which the receipt of step 4) g) answers; the cancellation of an ad hoc group with no
//     ongoing alert is refused 404 (the specification gives no answer for it);
//   - clause 16.2A.3.5: the changed criteria give a new ad hoc group identity (the alert's group then names the new
//     participants); the members newly meeting them are told of the alert, those no longer meeting them of its end
//     (clause 16.2A.3.3);
//   - the participant information of clause 6.3.7.1.25 (to users authorised by clause 6.3.7.2.10) is not sent: no
//     user profile element of the CMS grants it.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19).

#include "data_server.hpp"

namespace mcx {

namespace {
constexpr const char *criteria_modification = "ad-hoc-emergency-alert-participant-criteria-modification";
} // namespace

//------------------------------------------------------------------------------
// TS 24.282 clauses 16.2A.3.1, 16.2A.3.2 and 16.2A.3.5: a "SIP MESSAGE request for adhoc emergency notification" (an
// <adhoc-alert-ind> in the MCData info body; clause 16.2A.2.1 passes it on unchanged with <mcdata-calling-user-id> the
// sender). Step 2 of each: 403 without the MCData ICSI in Accept-Contact.
SipResponse DataServer::adhoc_alert(const SipMessage &request, const User &user, mcdata::Info info) {
  const char *what = info.request_type == criteria_modification ? "adhoc-alert-modify"
                     : *info.adhoc_alert                        ? "adhoc-alert"
                                                                : "adhoc-alert-cancel";
  if (!accepts(request, mcdata::icsi)) return reject(403, "", user.id, what);
  if (info.client_id.empty() || info.client_id != user.client) return reject(403, "", user.id, what);
  std::string location;
  if (const auto *body = part(request, mcdata::location_mime)) location = body->body;
  Json policy;
  try {
    policy = profile(user.id);
  } catch (const std::exception &) {
    policy = Json::object();
  }
  // TS 24.282 clauses 16.2A.3.1 3) a) and 16.2A.3.2 3): the refusal carries <adhoc-alert-ind> with the state the
  // requester stays in (false: no alert; true: the alert goes on).
  const auto refuse = [&](int status, bool state) {
    auto rejected = reject(status, "", user.id, what);
    mcdata::Info body;
    body.adhoc_alert = state;
    rejected.content_type = mcdata::info_mime;
    rejected.body = mcdata::info_xml(body);
    return rejected;
  };
  if (info.request_type == criteria_modification) return adhoc_alert_modify(user, info, policy, location);
  if (!*info.adhoc_alert) {
    // TS 24.282 clause 16.2A.3.2 step 3 (6.3.7.2.9) and, lab only, a refusal armed by "lab refuse-priority".
    if (!features::may_cancel_adhoc_alert(policy)) return refuse(403, true);
    if (auto armed = lab_.take("refuse-priority")) return refuse(static_cast<int>(LabHooks::status_of(*armed)), true);
    return adhoc_alert_cancel(user, info);
  }
  // TS 24.282 clause 16.2A.3.1 step 3 a) (6.3.7.2.8).
  if (!features::may_activate_adhoc_alert(policy)) return refuse(403, false);
  if (info.participant_criteria.empty())
    return reject(403, "240 Can't determine the adhoc group participants", user.id, what);
  std::vector<std::string> requested;
  if (auto refused = adhoc_criteria_members(user, info, requested)) return *refused;
  // Step 3 b): the ongoing alert with the same criteria, else a new ad hoc group (i)), its participants (ii)) and the
  // initiator cached (iii)).
  std::string group;
  for (const auto &[id, alert] : adhoc_alerts_)
    if (alert.criteria == info.participant_criteria) group = id;
  auto &alert = group.empty() ? adhoc_alerts_[group = new_adhoc_group()] : adhoc_alerts_[group];
  const auto was = alert.members;
  std::set<std::string> now;
  for (const auto &id : requested)
    if (id != user.id) now.insert(id);
  if (alert.originator.empty()) alert.originator = user.id;
  alert.initiators.insert(user.id);
  alert.criteria = info.participant_criteria;
  alert.members = now;
  alert.organization = policy.value("mcdata", Json::object()).value("organization", std::string{});
  alert.text = info.adhoc_additional_information;
  alert.location = location;
  event("mcdata_adhoc_alert_started",
        {{"user_id", user.id}, {"group_id", group}, {"criteria", alert.criteria}, {"members", alert.members}});
  // Step 3 b) ii) (done also for an alert with the same criteria ongoing: the local policy step 3 b) allows) and step 4
  // with clause 16.2A.3.3: every participant is told of this initiator's alert, a user no longer meeting the criteria
  // of its end.
  adhoc_alert_notify(group, user.id, features::adhoc_alert_recipients(was, now));
  // Steps 3 c) to f): 200 (OK), then the receipt (clause 6.3.7.1.5) to the initiator.
  mcdata::Info receipt;
  receipt.client_id = info.client_id;
  receipt.calling_group = group;
  receipt.adhoc_alert = true;
  receipt.adhoc_alert_received = true;
  receipt.participant_criteria = alert.criteria;
  pending_.push_back([this, id = user.id, receipt] {
    if (const auto *target = by_id(id)) alert_message(*target, receipt, {});
  });
  SipResponse response;
  response.status_code = 200;
  return response;
}

//------------------------------------------------------------------------------
// Helper: a new ad hoc group identity of the server's domain (clause 16.2A.3.1 step 3 b) i)).
std::string DataServer::new_adhoc_group() const {
  const auto service_uri = cfg_.at("mcdata").at("service_uri").get<std::string>();
  return "sip:adhoc-" + random_id() + service_uri.substr(service_uri.find('@'));
}

//------------------------------------------------------------------------------
// TS 24.282 clause 16.2A.3.3 steps 1 and 2 with clauses 6.3.7.1.2 and 6.3.7.1.3: the alert's notification to each user
// newly meeting the criteria (<alert-ind> and <adhoc-alert-ind> true, <mcdata-calling-user-id> the initiator, <mc-org>,
// the criteria, the additional information and the location information of the request), and the end of it to each user
// no longer meeting them (<adhoc-alert-ind> false).
void DataServer::adhoc_alert_notify(const std::string &group, const std::string &initiator,
                                    const std::pair<std::vector<std::string>, std::vector<std::string>> &changes) {
  const auto found = adhoc_alerts_.find(group);
  if (found == adhoc_alerts_.end()) return;
  const auto &alert = found->second;
  for (const auto &[ids, on] : {std::pair{changes.first, true}, std::pair{changes.second, false}})
    for (const auto &id : ids) {
      const auto *target = by_id(id);
      if (!target) continue;
      mcdata::Info info;
      info.calling_user = initiator;
      info.calling_group = group;
      info.alert = true;
      info.adhoc_alert = on;
      info.organization = alert.organization;
      info.participant_criteria = alert.criteria;
      info.adhoc_additional_information = alert.text;
      alert_message(*target, info, alert.location);
      event("mcdata_adhoc_alert_notified", {{"user_id", id}, {"group_id", group}, {"alert", on}});
    }
}

//------------------------------------------------------------------------------
// TS 24.282 clause 16.2A.3.2 step 4 (an authorised cancellation of the ad hoc group of <mcdata-request-uri>): a) the
// participants no longer determined; b) and c) the originator's (<originated-by>, else the sender's) alert cleared;
// d) each member told (<mcdata-calling-user-id> the sender, <originated-by> copied, <adhoc-alert-ind> false); e) and f)
// 200 (OK); g) the receipt (clause 6.3.7.1.5: <adhoc-alert-ind> false, <adhoc-alert-ind-rcvd> true, the client ID and the
// ad hoc group); h) the ad hoc group cleared, no data communication being in progress on it.
SipResponse DataServer::adhoc_alert_cancel(const User &user, const mcdata::Info &info) {
  const auto found = adhoc_alerts_.find(info.request_uri);
  if (info.request_uri.empty() || found == adhoc_alerts_.end()) return reject(404, "", user.id, "adhoc-alert-cancel");
  const auto group = found->first;
  auto &alert = found->second;
  const auto cleared = info.originated_by.empty() ? user.id : info.originated_by;
  alert.initiators.erase(cleared);
  for (const auto &id : features::adhoc_cancel_recipients(alert.members, alert.originator, user.id)) {
    const auto *target = by_id(id);
    if (!target) continue;
    mcdata::Info notice;
    notice.calling_user = user.id;
    notice.calling_group = group;
    notice.originated_by = info.originated_by;
    notice.adhoc_alert = false;
    alert_message(*target, notice, {});
  }
  event("mcdata_adhoc_alert_cancelled",
        {{"user_id", user.id}, {"group_id", group}, {"originated_by", info.originated_by}});
  adhoc_alerts_.erase(found);
  mcdata::Info receipt;
  receipt.client_id = info.client_id;
  receipt.calling_group = group;
  receipt.adhoc_alert = false;
  receipt.adhoc_alert_received = true;
  pending_.push_back([this, id = user.id, receipt] {
    if (const auto *target = by_id(id)) alert_message(*target, receipt, {});
  });
  SipResponse response;
  response.status_code = 200;
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 16.2A.3.5 (the request of clause 16.2A.2.5: <request-type>
// "ad-hoc-emergency-alert-participant-criteria-modification", the ongoing alert's ad hoc group in <mcdata-request-uri>):
// step 3, the users meeting the new criteria; a) the participants determined and told (clause 16.2A.3.3); b) and c)
// 200 (OK); d) the initiator cached; e) and 4) the response MESSAGE (clause 6.3.7.1.5: the client ID, the ad hoc group,
// <response-type> the modification, <adhoc-alert-ind-rcvd> true and the criteria). An initiator without an ongoing alert
// on that group: 404; without the right to raise one (clause 6.3.7.2.8): 403.
SipResponse DataServer::adhoc_alert_modify(const User &user, const mcdata::Info &info, const Json &policy,
                                           const std::string &location) {
  const auto found = adhoc_alerts_.find(info.request_uri);
  if (info.request_uri.empty() || found == adhoc_alerts_.end() || !found->second.initiators.contains(user.id))
    return reject(404, "", user.id, "adhoc-alert-modify");
  if (!features::may_activate_adhoc_alert(policy)) return reject(403, "", user.id, "adhoc-alert-modify");
  if (info.participant_criteria.empty())
    return reject(403, "240 Can't determine the adhoc group participants", user.id, "adhoc-alert-modify");
  std::vector<std::string> requested;
  if (auto refused = adhoc_criteria_members(user, info, requested)) return *refused;
  auto alert = found->second;
  adhoc_alerts_.erase(found);
  const auto group = new_adhoc_group();
  const auto was = alert.members;
  std::set<std::string> now;
  for (const auto &id : requested)
    if (id != user.id) now.insert(id);
  alert.members = now;
  alert.criteria = info.participant_criteria;
  if (!info.adhoc_additional_information.empty()) alert.text = info.adhoc_additional_information;
  if (!location.empty()) alert.location = location;
  adhoc_alerts_[group] = alert;
  event("mcdata_adhoc_alert_modified", {{"user_id", user.id},
                                        {"group_id", group},
                                        {"previous_group", info.request_uri},
                                        {"criteria", alert.criteria},
                                        {"members", alert.members}});
  adhoc_alert_notify(group, user.id, features::adhoc_member_changes(was, now));
  mcdata::Info answer;
  answer.client_id = info.client_id;
  answer.calling_group = group;
  answer.response_type = criteria_modification;
  answer.adhoc_alert_received = true;
  answer.participant_criteria = alert.criteria;
  pending_.push_back([this, id = user.id, answer] {
    if (const auto *target = by_id(id)) alert_message(*target, answer, {});
  });
  SipResponse response;
  response.status_code = 200;
  return response;
}

} // namespace mcx
