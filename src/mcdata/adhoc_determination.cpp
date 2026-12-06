//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// Ad hoc group determination at the combined participating and controlling MCData function (member functions of
// DataServer, declared in data_server.hpp): TS 24.282 clauses 24.3.7.2 (participating; the forwarding to the
// controlling function is internal to this server) and 24.4.7.2 (controlling).
//
// Where the specification leaves a point open, this coding takes:
//   - "if the end-to-end encryption is required" (clause 24.4.7.2 step 6 ii)): the server configuration names the
//     preconfigured MCData group whose keys protect the ad hoc group communications (mcdata.adhoc.preconfigured_group);
//     without one no <preconfigured-group> is given;
//   - the ad hoc group identity of step 3 is a new one of the server's ad hoc groups (the identity an ad hoc group SDS
//     to it then reuses), lasting as long as they do.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19).

#include "data_server.hpp"

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.282 clause 24.3.7.2 steps 2 to 5 (the calling user from the asserted identity, 404 with warning 141 when not
// bound, done by message(); 403 with warning 238 without <allow-adhoc-group-data-comn>) and clause 24.4.7.2: step 2,
// the users meeting the criteria of <comn-participants-criteria> (as for an ad hoc group data communication, clause
// 24.4.6), or step 3 ii) those of the resource list; step 3, an ad hoc group identity selected for them; steps 4 to 7,
// the 200 (OK) with P-Asserted-Identity the controlling function's PSI and an MCData info body with
// <mcdata-calling-group-id> the ad hoc group (6 i)), the preconfigured group when end-to-end encryption is required
// (6 ii)) and the criteria when the request gave them (6 iii)). A request whose users cannot be determined is refused
// as an ad hoc group data communication's (403, warning 240).
SipResponse DataServer::adhoc_determination(const SipMessage &request, const User &user, const mcdata::Info &info) {
  Json policy;
  try {
    policy = profile(user.id).value("mcdata", Json::object());
  } catch (const std::exception &) {
    policy = Json::object();
  }
  auto determined = info;
  determined.request_uri.clear(); // a determination makes a new ad hoc group (no follow-up of an existing one)
  std::vector<const User *> targets;
  std::map<std::string, std::string> called;
  if (auto refused = adhoc_recipients(request, user, determined, policy, targets, called)) return *refused;
  mcdata::Info answer;
  answer.calling_group = determined.calling_group;
  const auto preconfigured = cfg_.at("mcdata").value("adhoc", Json::object()).value("preconfigured_group", "");
  if (!preconfigured.empty()) answer.preconfigured_group = preconfigured;
  answer.participant_criteria = info.participant_criteria;
  SipResponse response;
  response.status_code = 200;
  response.headers = {{"P-Asserted-Identity", "<" + service_uri_ + ">"}};
  response.content_type = mcdata::info_mime;
  response.body = mcdata::info_xml(answer);
  event("mcdata_adhoc_group_determined",
        {{"user_id", user.id}, {"group_id", answer.calling_group}, {"preconfigured_group", preconfigured}});
  return response;
}

} // namespace mcx
