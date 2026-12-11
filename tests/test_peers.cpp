//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The peers of an MC server and their registration (src/server/parts/peers.hpp, peer_registration.hpp): the peer
// configuration, the SPK, the source address match, the routes, and the affiliations between servers both ways
// against a fake host.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.282 V19.7.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19), RFC 3261.
#ifdef NDEBUG
#undef NDEBUG
#endif
#include "parts/peer_registration.hpp"
#include "parts/peers.hpp"

#include <cassert>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
using namespace mcx;

namespace {
//------------------------------------------------------------------------------
// Helper: whether the call throws std::runtime_error with the text.
template <typename Call> bool refuses(Call call, const std::string &text) {
  try {
    call();
  } catch (const std::runtime_error &error) {
    return error.what() == text;
  }
  return false;
}

// An SPK with purpose tag 3, its key and RAND (TS 33.180 clause 5.5).
const Json spk = {{"id", 0x30000001U}, {"key", std::string(32, 'a')}, {"rand", std::string(32, 'b')}};

//------------------------------------------------------------------------------
// TS 23.379 clause 7.5.2.4: a peer from the configuration: route and hosts, the media host, the controlling role and
// the floor-control SPK with its RAND.
void Clause_7_5_2_4_ConfiguredPeer() {
  const Json entry = {{"host", "10.0.0.2"}, {"service_uri", "sip:mcx@b.example"}, {"media_host", "10.0.1.2"},
                      {"controlling", true}, {"spk", spk}};
  const auto peer = configured_peer("b", entry, false);
  assert(peer.route == "sip:10.0.0.2:5061;transport=tls" && peer.host == "10.0.0.2");
  assert(peer.media_host == "10.0.1.2" && peer.controlling && peer.spk && peer.spk_key);
  assert(peer.spk_key->random[0] == 0xbb && peer.spk_key->properties);
  const auto plain = configured_peer("b", {{"host", "10.0.0.2"}, {"service_uri", "sip:mcx@b.example"}}, true);
  assert(plain.route == "sip:10.0.0.2:5060;transport=tcp" && plain.media_host == "10.0.0.2" && !plain.controlling);
  assert(!plain.spk && !plain.spk_key);
}

//------------------------------------------------------------------------------
// TS 33.180 clause 5.5: an SPK-ID has purpose tag 3, and the SPK and its RAND 128 bits.
void Clause_5_5_ConfiguredSpk() {
  assert(refuses([] { (void)configured_spk({{"id", 0x10000001U}, {"key", ""}}, "b"); }, "an SPK-ID has purpose tag 3"));
  assert(refuses([] { (void)configured_spk({{"id", 0x30000001U}, {"key", "ab"}, {"rand", "ab"}}, "b"); },
                 "an SPK and its RAND are 128 bits"));
  assert(refuses(
      [] { (void)configured_spk({{"id", 0x30000001U}, {"key", std::string(32, 'a')}, {"rand", "ab"}}, "b"); },
      "an SPK and its RAND are 128 bits"));
  assert(configured_spk(spk, "b").properties->text == "SPK b");
}

//------------------------------------------------------------------------------
// Helpers: the peer of a source address (by its SIP host or its media host, and an unresolved host matching an empty
// address) and the loose Route.
void PeerLookups() {
  PeerMap peers;
  peers["one"].host = "127.0.0.2";
  peers["one"].media_host = "127.0.0.3";
  peers["one"].service_uri = "sip:mcx@one.example";
  peers["one"].route = "sip:127.0.0.2:5061;transport=tls";
  peers["two"].host = "";
  peers["two"].media_host = "";
  peers["two"].service_uri = "sip:mcx2@one.example";
  peers["two"].controlling = true;
  assert(peer_at(peers, "127.0.0.2") == "one");
  assert(peer_at(peers, "127.0.0.3") == "one");
  assert(peer_at(peers, "") == "two");
  assert(peer_media(peers.at("one"), "127.0.0.3") && !peer_media(peers.at("one"), "127.0.0.2"));
  const auto headers = peer_route(peers, "one", {{"Event", "presence"}});
  assert(headers.size() == 2 && headers.back().value == "<sip:127.0.0.2:5061;transport=tls;lr>");
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.4.1.1 NOTE 4: the participating servers of users from the configuration; a name that is not
// a configured peer, or an entry that is not an object, is refused.
void Clause_10_1_1_4_1_1_ConfiguredPeerUsers() {
  PeerMap peers;
  peers["part-2"].service_uri = "sip:mcx@one.example";
  const auto users = configured_peer_users({{"sip:b@one.example", "part-2"}}, peers);
  assert(users.size() == 1 && users.at("sip:b@one.example") == "part-2");
  assert(configured_peer_users(Json::object(), peers).empty());
  assert(refuses([&] { (void)configured_peer_users({{"sip:b@one.example", "part-9"}}, peers); },
                 "the participating server of sip:b@one.example is not a configured server"));
  assert(refuses([&] { (void)configured_peer_users({{"sip:b@one.example", 2}}, peers); },
                 "the participating server of sip:b@one.example is not a configured server"));
  assert(refuses([&] { (void)configured_peer_users(Json::array(), peers); }, "participating_servers is an object"));
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 10.1.1.4.1.1 step 2, 6.3.3.1.7 step 2 and 6.3.3.1.11 step 4: an INVITE (with a focus Contact,
// clause 6.3.3.1.2 step 1) or MESSAGE of a peer's controlling function to this function's PSI is for the user in
// <mcptt-request-uri>; a participating-only peer's request, another Request-URI, an INVITE without the focus Contact,
// another method, and, at a server that controls calls too, a MESSAGE of a user the peer serves (clause 6.3.2.1.3) are
// not.
void Clause_10_1_1_4_1_1_PsiRequestUser() {
  ServicePeer controlling, participating;
  controlling.controlling = true;
  const std::string psi = "sip:mcptt@one.example";
  McpttInfo info;
  info.request_uri = "sip:b@one.example";
  SipMessage invite;
  invite.method = "INVITE";
  invite.request_uri = psi;
  invite.headers = {{"Contact", "<sip:mcptt@one.example;mcptt-session=1>;isfocus"}};
  assert(psi_request_user(invite, info, "<" + psi + ">", controlling, false, false) == "sip:b@one.example");
  assert(psi_request_user(invite, info, psi, controlling, true, true) == "sip:b@one.example");
  assert(psi_request_user(invite, info, psi, participating, false, false).empty());
  auto other = invite;
  other.request_uri = "sip:b@one.example";
  assert(psi_request_user(other, info, psi, controlling, false, false).empty());
  other = invite;
  other.headers = {{"Contact", "<sip:mcptt@one.example>"}};
  assert(psi_request_user(other, info, psi, controlling, false, false).empty());
  auto message = invite;
  message.method = "MESSAGE";
  message.headers.clear();
  assert(psi_request_user(message, info, psi, controlling, false, true) == "sip:b@one.example");
  assert(psi_request_user(message, info, psi, controlling, true, false) == "sip:b@one.example");
  assert(psi_request_user(message, info, psi, controlling, true, true).empty());
  message.method = "SUBSCRIBE";
  assert(psi_request_user(message, info, psi, controlling, false, false).empty());
}

//------------------------------------------------------------------------------
// A request the service published.
struct Published {
  std::string uri, type, body;
  std::vector<SipHeader> headers;
  SipResponseHandler handler;

  // The service information and the PIDF of the PUBLISH.
  [[nodiscard]] McpttInfo info() const {
    for (const auto &part : parse_body_parts(type, body))
      if (part.content_type == mcptt_service.info_mime) return parse_mcptt_info(part.body);
    return {};
  }

  [[nodiscard]] GroupAffiliation pidf() const {
    for (const auto &part : parse_body_parts(type, body))
      if (part.content_type == "application/pidf+xml") return parse_group_affiliation(part.body);
    throw std::runtime_error("no PIDF");
  }

  [[nodiscard]] std::string header(std::string_view name) const { return std::string(get_header(headers, name)); }
};

//------------------------------------------------------------------------------
// The fake server: peers, users and group rules set by the test; what it publishes and what the hooks were asked is
// recorded.
class FakeHost final : public PeerRegistrationHost {
public:
  PeerMap peers;
  std::map<std::string, PeerUser> users; // by MC service ID
  std::map<std::string, std::string> controllers;
  std::set<std::string> allowed_groups, forbidden_deaffiliations;
  std::vector<Published> published;
  std::vector<std::string> calls;
  bool publish_fails = false;
  bool accepts = true;
  std::uint64_t refresh_ms = 0;

  std::vector<BodyPart> seal_for_client(const std::string & /*sip*/, std::vector<BodyPart> parts) override {
    return parts;
  }

  std::vector<BodyPart> seal_for_peer(const std::string &peer, std::vector<BodyPart> parts) override {
    calls.push_back("seal " + peer);
    return parts;
  }

  [[nodiscard]] bool peer_known(const std::string &peer) const override { return peers.contains(peer); }

  [[nodiscard]] std::string peer_uri(const std::string &peer) const override { return peers.at(peer).service_uri; }

  [[nodiscard]] std::vector<SipHeader> route_to(const std::string &peer,
                                                std::vector<SipHeader> headers) const override {
    return peer_route(peers, peer, std::move(headers));
  }

  [[nodiscard]] std::string service_uri() const override { return "sip:mcx@home.example"; }

  Json common_document(const std::string & /*role*/, const std::string & /*path*/) override { return {}; }

  void send_message(const std::string & /*uri*/, const std::string & /*type*/, const std::string & /*body*/,
                    const std::vector<SipHeader> & /*headers*/, SipResponseHandler /*handler*/) override {}

  void publish(const std::string &uri, const std::string &type, const std::string &body,
               const std::vector<SipHeader> &headers, SipResponseHandler handler) override {
    if (publish_fails) throw std::runtime_error("no route");
    published.push_back({uri, type, body, headers, std::move(handler)});
  }

  void respond(const std::string & /*transaction*/, const SipResponse & /*response*/) override {}

  void schedule(std::function<void()> task) override { task(); }

  [[nodiscard]] const PeerMap &peer_table() const override { return peers; }

  std::string registration_group_controller(const std::string &group) override {
    const auto found = controllers.find(group);
    return found == controllers.end() ? std::string{} : found->second;
  }

  [[nodiscard]] std::uint64_t registration_refresh_ms() const override { return refresh_ms; }

  void each_registration_user(const std::function<void(const PeerUser &)> &visit) override {
    for (const auto &[id, user] : users) visit(user);
  }

  void registration_refused(const std::string &id, const std::string &group, bool deaffiliation) override {
    calls.push_back((deaffiliation ? "kept " : "removed ") + id + " " + group);
  }

  [[nodiscard]] bool registration_accepted() const override { return accepts; }

  std::optional<PeerUser> registration_user_by_id(const std::string &id) override {
    const auto found = users.find(id);
    return found == users.end() ? std::nullopt : std::optional(found->second);
  }

  bool registration_group_allowed(const std::string &group, const std::string & /*id*/,
                                  const std::string & /*peer*/) override {
    return allowed_groups.contains(group);
  }

  bool deaffiliation_refused(const std::string & /*id*/, const std::string &group) override {
    return forbidden_deaffiliations.contains(group);
  }

  void peer_affiliation(const std::string &id, const std::string &client, const std::string &peer,
                        const std::string &group, bool affiliated) override {
    auto &user = users[id];
    user.id = id;
    user.client = client;
    user.peer = peer;
    if (affiliated)
      user.groups.insert(group);
    else
      user.groups.erase(group);
    calls.push_back((affiliated ? "affiliated " : "deaffiliated ") + id + " " + group);
  }
};

//------------------------------------------------------------------------------
// The event lines written to stdout while it lives.
class EventLog {
public:
  EventLog() : previous_(std::cout.rdbuf(lines_.rdbuf())) {}

  ~EventLog() { std::cout.rdbuf(previous_); }

  EventLog(const EventLog &) = delete;
  EventLog &operator=(const EventLog &) = delete;

  // The last event of the kind, or null; and how many there were.
  Json last(const std::string &kind) const {
    Json found;
    std::istringstream input(lines_.str());
    for (std::string line; std::getline(input, line);)
      if (const auto event = Json::parse(line, nullptr, false); event.is_object() && event.value("event", "") == kind)
        found = event;
    return found;
  }

private:
  std::ostringstream lines_;
  std::streambuf *previous_;
};

//------------------------------------------------------------------------------
// The service under test with its fake host: MCPTT on the core.
struct Fixture {
  explicit Fixture(const ServiceProfile &service_profile = mcptt_service)
      : profile(service_profile), service(host, profile) {
    host.peers["ctl"].service_uri = "sip:ctl@b.example";
    host.peers["ctl"].route = "sip:10.0.0.2:5061;transport=tls";
    host.peers["ctl"].controlling = true;
    host.peers["part"].service_uri = "sip:part@c.example";
    host.peers["part"].route = "sip:10.0.0.3:5061;transport=tls";
    host.controllers = {{"group-b", "ctl"}, {"group-c", "ctl"}};
    alice = {"sip:alice@mcx.example", "client-a", "", std::time(nullptr) + 600, {"group-b", "group-here"}, true};
  }

  [[nodiscard]] std::string event(const std::string &suffix) const { return profile.event_prefix + suffix; }

  const ServiceProfile &profile;
  FakeHost host;
  PeerRegistration service;
  PeerUser alice;
};

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.6: one PUBLISH per user and group, to the peer owning the group: its PSI, the group and the
// user in the service information, this server's PSI asserted, the ICSI, Expires 4294967295 and the per-group PIDF
// with the client; a group no longer affiliated is de-affiliated (Expires 0, no client); nothing for an unchanged
// group; a refusal removes the affiliation, or keeps a refused de-affiliation; a final answer is reported unless it
// answers a refresh that succeeded.
void Clause_9_2_2_2_6_Publish() {
  Fixture fixture;
  EventLog events;
  fixture.service.publish(fixture.alice);
  assert(fixture.host.published.size() == 1U);
  const auto to_controller = fixture.host.published.front();
  assert(to_controller.uri == "sip:ctl@b.example");
  assert(to_controller.header("P-Asserted-Identity") == "<sip:mcx@home.example>");
  assert(to_controller.header("P-Asserted-Service") == mcptt_service.icsi);
  assert(to_controller.header("Expires") == "4294967295" && to_controller.header("Event") == "presence");
  const auto info = to_controller.info();
  assert(info.request_uri == "group-b" && info.calling_user == "sip:alice@mcx.example");
  const auto pidf = to_controller.pidf();
  assert(pidf.group_id == "group-b" && pidf.user_id == "sip:alice@mcx.example" &&
         pidf.clients == std::vector<std::string>{"client-a"} && !pidf.publication_id.empty());
  SipResponse ok;
  ok.status_code = 200;
  to_controller.handler(ok);
  assert(events.last(fixture.event("peer_affiliation_published")).at("group_id") == "group-b");
  // Unchanged: nothing; one more group: one PUBLISH for it alone.
  fixture.service.publish(fixture.alice);
  assert(fixture.host.published.size() == 1U);
  fixture.alice.groups.insert("group-c");
  fixture.service.publish(fixture.alice);
  assert(fixture.host.published.size() == 2U && fixture.host.published.back().info().request_uri == "group-c");
  // A refused affiliation is removed from the user (last paragraph).
  SipResponse forbidden;
  forbidden.status_code = 403;
  fixture.host.published.back().handler(forbidden);
  assert(fixture.host.calls.back() == "removed sip:alice@mcx.example group-c");
  // A user whose affiliations are not current is de-affiliated: Expires 0 without client.
  fixture.alice.groups.erase("group-c");
  fixture.alice.affiliations_current = false;
  fixture.service.publish(fixture.alice);
  assert(fixture.host.published.size() == 3U);
  const auto removal = fixture.host.published.back();
  assert(removal.header("Expires") == "0" && removal.pidf().clients.empty() && removal.info().request_uri == "group-b");
  // Step 10 a0 at the controlling server: the refused de-affiliation keeps the user affiliated.
  removal.handler(forbidden);
  assert(fixture.host.calls.back() == "kept sip:alice@mcx.example group-b");
  fixture.alice.affiliations_current = true;
  fixture.service.publish(fixture.alice);
  assert(fixture.host.published.size() == 3U);
  // Withdrawn: every group de-affiliated.
  fixture.service.publish(fixture.alice, true);
  assert(fixture.host.published.size() == 4U && fixture.host.published.back().header("Expires") == "0");
  fixture.host.publish_fails = true;
  fixture.service.publish(fixture.alice);
  assert(events.last(fixture.event("peer_affiliation_failed")).at("reason") == "no route");
  fixture.alice.peer = "ctl";
  const auto before = fixture.host.published.size();
  fixture.host.publish_fails = false;
  fixture.service.publish(fixture.alice);
  assert(fixture.host.published.size() == before);
}

//------------------------------------------------------------------------------
// Helper: the affiliations are published again every registration_refresh_ms for the live users served here only.
void RegistrationRefresh() {
  Fixture fixture;
  fixture.host.users[fixture.alice.id] = fixture.alice;
  auto remote = fixture.alice;
  remote.id = "sip:bob@mcx.example";
  remote.peer = "ctl";
  fixture.host.users[remote.id] = remote;
  fixture.service.refresh(1000000);
  assert(fixture.host.published.empty());
  fixture.host.refresh_ms = 60000;
  fixture.service.refresh(1000000);
  const auto first = fixture.host.published.size();
  assert(first == 1U);
  fixture.service.refresh(1030000);
  assert(fixture.host.published.size() == first);
  fixture.service.refresh(1060000);
  assert(fixture.host.published.size() == 2 * first);
}

//------------------------------------------------------------------------------
// Helper: a PUBLISH of clause 9.2.2.2.6 as a peer sends it, for the user to the group.
SipMessage peer_publish(const std::string &group, const std::string &id, const std::string &expires,
                        std::vector<std::string> clients) {
  McpttInfo info;
  info.request_uri = group;
  info.calling_user = id;
  SipMessage message;
  message.method = "PUBLISH";
  message.headers = {{"P-Asserted-Identity", "<sip:part@c.example>"}, {"Event", "presence"}};
  if (!expires.empty()) message.headers.push_back({"Expires", expires});
  message.parts = {{mcptt_service.info_mime, mcptt_info_xml(info)},
                   {"application/pidf+xml", group_affiliation_xml({group, id, "p-1", std::move(clients)})}};
  return message;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.3.3: a peer's affiliation of one user to one group: 423 with Min-Expires for no or a short
// Expires (step 3); 403 for a group not allowed (steps 4 and 5), a user served here, or a participating-only server;
// 200 with the Expires (step 6) and the user's entry set with its client and peer (step 11); a document about another
// user changes nothing (step 8); a de-affiliation removes the entry (step 10 a)), or is refused with 403 when the group
// document forbids it (step 10 a0).
void Clause_9_2_2_3_3_Receive() {
  Fixture fixture;
  EventLog events;
  const std::string bob = "sip:bob@mcx.example";
  auto response = fixture.service.receive(peer_publish("group-1", bob, "", {"client-b"}), "part");
  assert(response.status_code == 423 && std::string(get_header(response.headers, "Min-Expires")) == "4294967295");
  assert(fixture.service.receive(peer_publish("group-1", bob, "3600", {"client-b"}), "part").status_code == 423);
  assert(fixture.service.receive(peer_publish("group-1", bob, "4294967295", {"client-b"}), "part").status_code == 403);
  fixture.host.allowed_groups = {"group-1"};
  response = fixture.service.receive(peer_publish("group-1", bob, "4294967295", {"client-b"}), "part");
  assert(response.status_code == 200 && std::string(get_header(response.headers, "Expires")) == "4294967295");
  assert(fixture.host.calls == std::vector<std::string>({"affiliated " + bob + " group-1"}));
  assert(fixture.host.users.at(bob).client == "client-b" && fixture.host.users.at(bob).peer == "part");
  assert(events.last(fixture.event("peer_affiliation")).at("affiliated") == true);
  // Step 8: a tuple of another user changes nothing.
  auto other = peer_publish("group-1", bob, "4294967295", {"client-b"});
  other.parts.back().body = group_affiliation_xml({"group-1", "sip:carol@mcx.example", "p-2", {"client-c"}});
  fixture.host.calls.clear();
  assert(fixture.service.receive(other, "part").status_code == 200 && fixture.host.calls.empty());
  // A user served here is refused.
  fixture.host.users["sip:carol@mcx.example"] = {"sip:carol@mcx.example", "c", "", std::time(nullptr) + 600, {}, true};
  assert(fixture.service.receive(peer_publish("group-1", "sip:carol@mcx.example", "4294967295", {"c"}), "part")
             .status_code == 403);
  // Step 10 a0, then step 10 a).
  fixture.host.forbidden_deaffiliations = {"group-1"};
  assert(fixture.service.receive(peer_publish("group-1", bob, "0", {}), "part").status_code == 403);
  assert(events.last(fixture.event("peer_affiliation_refused")).at("reason") == "de-affiliation forbidden");
  fixture.host.forbidden_deaffiliations.clear();
  response = fixture.service.receive(peer_publish("group-1", bob, "0", {}), "part");
  assert(response.status_code == 200 && std::string(get_header(response.headers, "Expires")) == "0");
  assert(fixture.host.calls.back() == "deaffiliated " + bob + " group-1" && fixture.host.users.at(bob).groups.empty());
  fixture.host.accepts = false;
  assert(fixture.service.receive(peer_publish("group-1", bob, "4294967295", {"client-b"}), "part").status_code == 403);
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 8.3.2.6 and 8.3.3.3: MCData peer registration: the MCData service information (annex D.1: the
// group in <mcdata-request-uri>, the user in <mcdata-calling-user-id>), the MCData ICSI and the PIDF in the MCData
// namespace (clause 8.4.1); received the same way, and a document of another service changes nothing (as step 8).
void Clause_8_3_2_6_McdataPublish() {
  Fixture fixture(mcdata_service);
  EventLog events;
  fixture.service.publish(fixture.alice);
  assert(fixture.host.published.size() == 1U);
  const auto sent = fixture.host.published.front();
  assert(sent.uri == "sip:ctl@b.example" && sent.header("P-Asserted-Service") == mcdata::icsi);
  assert(sent.header("P-Asserted-Identity") == "<sip:mcx@home.example>" && sent.header("Expires") == "4294967295");
  std::optional<mcdata::Info> info;
  for (const auto &part : parse_body_parts(sent.type, sent.body))
    if (part.content_type == mcdata::info_mime) info = mcdata::parse_info(part.body);
  assert(info && info->request_uri == "group-b" && info->calling_user == "sip:alice@mcx.example");
  const auto pidf = sent.pidf();
  assert(pidf.mcdata && !pidf.mcvideo && pidf.clients == std::vector<std::string>{"client-a"});

  // The controlling side.
  const std::string bob = "sip:bob@mcx.example";
  mcdata::Info request;
  request.request_uri = "group-1";
  request.calling_user = bob;
  GroupAffiliation document{"group-1", bob, "p-1", {"client-b"}};
  document.mcdata = true;
  SipMessage message;
  message.method = "PUBLISH";
  message.headers = {{"Event", "presence"}, {"Expires", "4294967295"}};
  message.parts = {{mcdata::info_mime, mcdata::info_xml(request)},
                   {"application/pidf+xml", group_affiliation_xml(document)}};
  fixture.host.allowed_groups = {"group-1"};
  assert(fixture.service.receive(message, "part").status_code == 200);
  assert(fixture.host.users.at(bob).groups.contains("group-1") && fixture.host.users.at(bob).peer == "part");
  assert(events.last("mcdata_peer_affiliation").at("affiliated") == true);
  // An MCPTT document in an MCData registration: answered (step 6), nothing changed.
  document.mcdata = false;
  message.parts.back().body = group_affiliation_xml(document);
  message.headers.back().value = "0";
  fixture.host.calls.clear();
  assert(fixture.service.receive(message, "part").status_code == 200 && fixture.host.calls.empty());
  // The MCPTT service information is not the MCData one: refused as malformed.
  McpttInfo mcptt;
  mcptt.request_uri = "group-1";
  mcptt.calling_user = bob;
  message.parts.front() = {mcptt_service.info_mime, mcptt_info_xml(mcptt)};
  assert(fixture.service.receive(message, "part").status_code == 400);
}
} // namespace

//------------------------------------------------------------------------------
int main() {
  Clause_7_5_2_4_ConfiguredPeer();
  Clause_5_5_ConfiguredSpk();
  PeerLookups();
  Clause_10_1_1_4_1_1_ConfiguredPeerUsers();
  Clause_10_1_1_4_1_1_PsiRequestUser();
  Clause_9_2_2_2_6_Publish();
  RegistrationRefresh();
  Clause_9_2_2_3_3_Receive();
  Clause_8_3_2_6_McdataPublish();
  std::cout << "peers: all checks passed\n";
}
