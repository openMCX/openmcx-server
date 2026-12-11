//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The SIP REFER of a call over a pre-established session (include/mcx/refer.hpp): the escaping of the headers portion
// of a SIP URI, the resource list entry with its hname "body" as TS 37.579-1 table 5.5.2.12-2 lays it out, the
// Refer-To, Target-Dialog and Replaces values, and what a participating function reads from a received REFER.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 37.579-1 V18.1.0 (Rel-18), RFC 3261, RFC 3515, RFC 4488,
// RFC 4538, RFC 2392, RFC 5366, RFC 3891.

#include "mcx/refer.hpp"
#include "mcx/xml_security.hpp"

#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

//------------------------------------------------------------------------------
// Checks that the operation throws; what names what would have been wrongly accepted.
static void rejects(const std::function<void()> &operation, const std::string &what) {
  try {
    operation();
  } catch (const std::exception &) {
    return;
  }
  throw std::runtime_error(what + " accepted");
}

static void expect(bool condition, const std::string &what) {
  if (!condition) throw std::runtime_error(what);
}

static const std::string kInfo = "<?xml version=\"1.0\"?><mcpttinfo xmlns=\"urn:3gpp:ns:mcpttInfo:1.0\"><mcptt-Params>"
                                 "<session-type>chat</session-type></mcptt-Params></mcpttinfo>";

//------------------------------------------------------------------------------
// Helper: the entry of a chat group call REFER with its MCPTT-Info and an SDP offer.
static mcx::ReferEntry chat_entry() {
  mcx::ReferEntry entry;
  entry.target = "sip:chat-1@mcptt.example";
  entry.headers = mcx::refer_accept_contacts();
  entry.body = {{mcx::mcptt_mime, kInfo, "info1@ue"}, {"application/sdp", "v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\n"}};
  return entry;
}

//------------------------------------------------------------------------------
// RFC 3261 sections 19.1.1 and 25.1: unreserved and hnv-unreserved characters stay; everything else is %HH; the
// escapes decode back and malformed ones are refused.
static void Rfc3261_25_1_HeaderEscaping() {
  expect(mcx::escape_uri_header("a b;c=d&e%\"<>\r\n") == "a%20b%3Bc%3Dd%26e%25%22%3C%3E%0D%0A", "escaped");
  expect(mcx::escape_uri_header("Az09-_.!~*'()[]/?:+$") == "Az09-_.!~*'()[]/?:+$", "unescaped characters");
  expect(mcx::unescape_uri_header("a%20b%3bc") == "a b;c", "lower-case escapes decode");
  rejects([] { (void)mcx::unescape_uri_header("a%4"); }, "truncated escape");
  rejects([] { (void)mcx::unescape_uri_header("a%zz"); }, "non-hexadecimal escape");
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.2.2.2.1 step 3 a and b, TS 37.579-1 table 5.5.2.12-2: the two Accept-Contact header fields in
// the headers portion, escaped (the ICSI's own %3A becomes %253A).
static void Clause_10_1_2_2_2_1_EntryHeaders() {
  mcx::ReferEntry entry;
  entry.target = "sip:chat-1@mcptt.example";
  entry.headers = mcx::refer_accept_contacts();
  expect(mcx::refer_entry_uri(entry, "b1") ==
             "sip:chat-1@mcptt.example?Accept-Contact=*%3B+g.3gpp.mcptt%3Brequire%3Bexplicit&Accept-Contact=*%3B+g."
             "3gpp.icsi-ref%3D%22urn%253Aurn-7%253A3gpp-service.ims.icsi.mcptt%22%3Brequire%3Bexplicit",
         "entry URI with the Accept-Contact header fields");
  const auto parsed = mcx::parse_refer_entry_uri(mcx::refer_entry_uri(entry, "b1"));
  expect(parsed.target == entry.target && parsed.body.empty(), "target without body");
  expect(parsed.headers.size() == 2 && parsed.headers[1].value == mcx::icsi_accept(mcx::mcptt_service),
         "Accept-Contact decoded");
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.2.2.2.1 step 3 c, TS 37.579-1 table 5.5.2.12-2: the hname "body" carries a multipart/mixed body
// (its Content-Type also in the headers portion) with the MCPTT-Info and the SDP offer, Content-IDs kept.
static void Clause_10_1_2_2_2_1_EntryBody() {
  const auto uri = mcx::refer_entry_uri(chat_entry(), "inner-b");
  expect(uri.find("&Content-Type=multipart/mixed%3Bboundary%3Dinner-b&body=--inner-b%0D%0AContent-Type:%20") !=
             std::string::npos,
         "Content-Type then the escaped multipart body");
  expect(uri.find_first_of(" \r\n<>\"") == std::string::npos, "nothing unescaped that a URI cannot hold");
  const auto parsed = mcx::parse_refer_entry_uri(uri);
  expect(parsed.headers.size() == 2, "Content-Type and body are not left among the header fields");
  expect(parsed.body.size() == 2 && parsed.body[0].body == kInfo && parsed.body[0].content_id == "info1@ue",
         "MCPTT-Info with its Content-ID");
  expect(parsed.body[1].content_type == "application/sdp", "SDP offer");
  rejects([] { (void)mcx::parse_refer_entry_uri("sip:g@x?body=abc"); }, "body without Content-Type");
  rejects([] { (void)mcx::parse_refer_entry_uri("sip:g@x?Content-Type=a/b&body=1&body=2"); }, "two bodies");
  auto entry = chat_entry();
  entry.target = "sip:g@x?Subject=x";
  rejects([&] { (void)mcx::refer_entry_uri(entry, "b"); }, "target with a headers portion");
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 10.1.1.3.1.2 conditions 1 to 3 and step 9: the participating function finds the resource list
// part by the Refer-To's cid URL and reads its single entry, the "&" of the URI escaped as "&amp;" in the XML.
static void Clause_10_1_1_3_1_2_ReadRefer() {
  const auto part = mcx::refer_resource_list_part(chat_entry(), "list@ue", "inner-b");
  expect(part.content_id == "list@ue" && part.content_type == mcx::resource_lists_mime, "resource list part");
  expect(part.body.find("&amp;Accept-Contact=") != std::string::npos, "& escaped in the attribute");
  const auto headers =
      mcx::pre_established_refer_headers(mcx::cid_refer_to("list@ue"), {"pre-call@ue", "ue-tag", "server-tag"});
  const auto request = mcx::parse_pre_established_refer(headers, {{mcx::mcptt_mime, kInfo, "other"}, part});
  expect(!request.leave && request.entry_uris.size() == 1, "a call with one entry");
  expect(request.entry.target == "sip:chat-1@mcptt.example" && request.entry.body.size() == 2, "entry read");

  rejects([&] { (void)mcx::parse_pre_established_refer(headers, {{"application/sdp", "v=0\r\n", "list@ue"}}); },
          "cid naming a body that is neither a resource list nor MC service information");
  rejects([&] { (void)mcx::parse_pre_established_refer(headers, {{mcx::mcptt_mime, kInfo, "other@ue"}}); },
          "cid naming no body");
  rejects([&] { (void)mcx::parse_pre_established_refer({}, {part}); }, "REFER without Refer-To");
  rejects([&] { (void)mcx::parse_pre_established_refer({{"Refer-To", "<sip:s@x;method=INVITE>"}}, {}); },
          "method other than BYE");
  rejects([] { (void)mcx::parse_refer_resource_list(mcx::refer_resource_list_of({"sip:a@x", "sip:b@x"})); },
          "two entries where one is expected");
  expect(mcx::refer_resource_list_entries(mcx::refer_resource_list_of({"sip:a@x", "sip:b@x"})).size() == 2,
         "first-to-answer entries (TS 24.379 clause 11.1.1.2.2.1 step 8)");
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.2.4.2 steps 6 and 7, 6.2.5.2 steps 6 and 7, clause 11.1.3.2.1.2: the Refer-To of a REFER "BYE"
// and its reading; RFC 3515 section 2.1 with RFC 2392: the cid URL, compact form "r", other URI parameters kept.
static void Clause_6_2_4_2_ReferBye() {
  expect(mcx::bye_refer_to("sip:call-9@mcptt.example") == "<sip:call-9@mcptt.example;method=BYE>", "BYE Refer-To");
  const auto leave = mcx::parse_pre_established_refer({{"r", "<sip:call-9@mcptt.example;method=BYE>"}}, {});
  expect(leave.leave && leave.session_identity == "sip:call-9@mcptt.example", "leave with the session identity");
  const auto kept = mcx::parse_refer_to("<sip:call-9@x;lr;method=bye>;extra=1");
  expect(kept.uri == "sip:call-9@x;lr" && kept.method == "bye", "other URI parameters and the method");
  expect(mcx::cid_refer_to("info1@ue") == "<cid:info1@ue>", "cid URL");
  rejects([] { (void)mcx::cid_refer_to("a b@ue"); }, "Content-ID with a space (RFC 2045 msg-id)");
  expect(mcx::parse_refer_to("<cid:a%2Bb@ue>").content_id == "a+b@ue", "cid URL decoded");
  expect(mcx::parse_refer_to("cid:x@y").content_id == "x@y", "addr-spec form");
  const auto headers = mcx::pre_established_refer_headers(mcx::bye_refer_to("sip:c@x"), {"c", "l", "r"});
  for (const auto &header : headers) expect(header.name != "Require", "no multiple-refer for a REFER BYE");
}

//------------------------------------------------------------------------------
// RFC 4538 section 7 and RFC 3891 section 6.1: Target-Dialog and Replaces values; a missing tag is refused.
static void Rfc4538_7_TargetDialogAndReplaces() {
  const mcx::DialogIdentifiers dialog{"abc@10.0.0.1", "ue1", "srv2"};
  expect(mcx::target_dialog_value(dialog) == "abc@10.0.0.1;local-tag=ue1;remote-tag=srv2", "Target-Dialog");
  expect(mcx::parse_target_dialog(" abc@10.0.0.1 ; remote-tag=srv2;local-tag=ue1;x=1") == dialog, "parsed");
  rejects([] { (void)mcx::parse_target_dialog("abc;local-tag=1"); }, "Target-Dialog without remote-tag");
  const mcx::ReplacesValue replaces{"pre@x", "t1", "f1", true};
  expect(mcx::replaces_value(replaces) == "pre@x;to-tag=t1;from-tag=f1;early-only", "Replaces");
  expect(mcx::parse_replaces("pre@x;from-tag=f1;to-tag=t1;early-only") == replaces, "Replaces parsed");
  rejects([] { (void)mcx::parse_replaces("pre@x;to-tag=t1"); }, "Replaces without from-tag");
  rejects([] { (void)mcx::target_dialog_value({"a b", "l", "r"}); }, "Call-ID with a space");
  // TS 24.379 clause 6.2.3.1.1 step 7a, annex F.1.3: <replaces-header-value> "Call-ID;from-tag;to-tag", or RFC 3891.
  expect(mcx::parse_replaces_header_value("c@h;f1;t1") == mcx::ReplacesValue{"c@h", "t1", "f1", false},
         "core replaces-header-value");
  expect(mcx::replaces_value(mcx::parse_replaces_header_value("c@h;f1;t1")) == "c@h;to-tag=t1;from-tag=f1",
         "core form into a Replaces header");
  expect(mcx::parse_replaces_header_value("c@h;to-tag=t1;from-tag=f1") == mcx::ReplacesValue{"c@h", "t1", "f1", false},
         "RFC 3891 replaces-header-value");
  rejects([] { (void)mcx::parse_replaces_header_value("c@h;f1"); }, "replaces-header-value without to-tag");
  rejects([] { (void)mcx::parse_replaces_header_value("c@h;f1;t1;x"); }, "replaces-header-value with four items");
  rejects([] { (void)mcx::parse_replaces_header_value("c@h;;t1"); }, "replaces-header-value with an empty tag");
  // RFC 3891 section 3: the participating function (server tag "srv2") names the session to the client ("ue1").
  const auto sent = mcx::replaces_for({"abc@10.0.0.1", "srv2", "ue1"});
  expect(sent.to_tag == "ue1" && sent.from_tag == "srv2", "to-tag is the recipient's tag");
  expect(mcx::replaces_names(mcx::parse_replaces(mcx::replaces_value(sent)), dialog), "client matches its session");
  expect(!mcx::replaces_names(sent, {"abc@10.0.0.1", "srv2", "ue1"}), "the sender's own view does not match");
  // TS 24.379 annex F.1.3 ad): the participating function names a target's session in a <replaces-header-value> (the
  // client's own of clause 6.2.3.1.1 step 7a): from-tag the function's, to-tag the client's; read back as sent.
  expect(mcx::replaces_header_value(sent) == "abc@10.0.0.1;srv2;ue1", "replaces-header-value of a session");
  expect(mcx::parse_replaces_header_value(mcx::replaces_header_value(sent)) == sent, "replaces-header-value read back");
  expect(mcx::replaces_names(mcx::parse_replaces_header_value(mcx::replaces_header_value(sent)), dialog),
         "the client matches the Replaces made of it");
}

//------------------------------------------------------------------------------
// RFC 4488 section 4, TS 24.379 clause 10.1.1.3.1.2 step 6, TS 37.579-1 table 5.5.2.12-1: the REFER's header fields
// and the no-subscription test.
static void Clause_10_1_1_3_1_2_NoSubscription() {
  const auto headers = mcx::pre_established_refer_headers(mcx::cid_refer_to("l@ue"), {"c", "l", "r"});
  expect(mcx::refer_without_subscription(headers), "Refer-Sub false and norefersub");
  bool multiple = false;
  for (const auto &header : headers) multiple |= header.name == "Require" && header.value == "multiple-refer";
  expect(multiple, "Require: multiple-refer with a cid Refer-To");
  expect(mcx::refer_without_subscription({{"refer-sub", "False"}, {"k", "timer, norefersub"}}), "compact Supported");
  expect(!mcx::refer_without_subscription({{"Refer-Sub", "false"}}), "without norefersub");
  expect(!mcx::refer_without_subscription({{"Supported", "norefersub"}}), "without Refer-Sub");
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.6.2.1 (both items) with TS 33.180 clauses 9.3.4.2 and 9.3.4.3: the MCPTT-Info in the entry's
// hname "body" is encrypted first; the resource list holding it escaped is not "protected" for that (its own uri
// attribute still is to be encrypted), and once the uri is encrypted the whole opens back to the clear entry.
static void Clause_6_6_2_1_NestedProtection() {
  mcx::xmlsec::Key key;
  key.xpk.fill(7);
  key.id = 0x12345678;
  key.user = "sip:alice@mcptt.example";
  const mcx::xmlsec::Profile info_profile{{"mcptt-client-id"}, {}};
  const std::string info = "<?xml version=\"1.0\"?><mcpttinfo xmlns=\"urn:3gpp:ns:mcpttInfo:1.0\"><mcptt-Params>"
                           "<session-type>chat</session-type><mcptt-client-id type=\"Normal\">"
                           "<mcpttURI>urn:uuid:0c3b5d4e-1111-2222-3333-444455556666</mcpttURI></mcptt-client-id>"
                           "</mcptt-Params></mcpttinfo>";
  auto entry = chat_entry();
  entry.body[0].body = mcx::xmlsec::encrypt(info, key, info_profile);
  expect(mcx::xmlsec::is_protected(entry.body[0].body), "the inner MCPTT-Info is protected");
  const auto list = mcx::refer_resource_list(mcx::refer_entry_uri(entry, "inner-b"));
  expect(!mcx::xmlsec::is_protected(list), "an escaped protected body does not make the list protected");
  expect(!mcx::xmlsec::key_id(list), "and gives it no key ID");
  const mcx::xmlsec::Profile list_profile{{}, {{"entry", "uri"}}};
  const auto encrypted = mcx::xmlsec::encrypt(list, key, list_profile);
  expect(mcx::xmlsec::is_protected(encrypted) && mcx::xmlsec::key_id(encrypted) == key.id, "the uri encrypted");
  const auto opened = mcx::parse_refer_entry_uri(mcx::parse_refer_resource_list(mcx::xmlsec::decrypt(encrypted, key)));
  expect(opened.body.size() == 2 && mcx::xmlsec::decrypt(opened.body[0].body, key).find("urn:uuid:0c3b5d4e") != std::string::npos,
         "the entry and its MCPTT-Info open again");
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.3.2.2.1 condition 1 b): the Refer-To's cid URL names the MCPTT-Info (an ad hoc group call by
// criteria, client clause 17.2.2.2.1 step 8 a)) or a multipart/mixed body holding it; the REFER is read as such
// (criteria, the named body in referred_parts) and has no resource list.
static void Clause_17_3_2_2_1_CriteriaRefer() {
  const auto headers =
      mcx::pre_established_refer_headers(mcx::cid_refer_to("crit@ue"), {"pre-call@ue", "ue-tag", "server-tag"});
  const auto request =
      mcx::parse_pre_established_refer(headers, {{"application/sdp", "v=0\r\n"}, {mcx::mcptt_mime, kInfo, "crit@ue"}});
  expect(request.criteria && !request.leave && !request.rejoin, "criteria REFER");
  expect(request.entry_uris.empty() && request.referred_parts.size() == 1 &&
             request.referred_parts.front().content_type == mcx::mcptt_mime,
         "the MCPTT-Info the cid names");
  const auto nested = mcx::multipart_body({{mcx::mcptt_mime, kInfo}}, "in-b");
  const auto multipart =
      mcx::parse_pre_established_refer(headers, {{"multipart/mixed;boundary=in-b", nested, "crit@ue"}});
  expect(multipart.criteria && multipart.referred_parts.size() == 1 && multipart.referred_parts.front().body == kInfo,
         "a multipart/mixed body section split (condition 1 b))");
  // TS 24.281 clause 22.3.2.2.1: MCVideo's own service information.
  expect(
      mcx::parse_pre_established_refer(headers, {{"application/vnd.3gpp.mcvideo-info+xml", kInfo, "crit@ue"}}).criteria,
      "MCVideo-Info");
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.3.4.2.1 (client clause 17.2.5.2.1 1) and 2)): the rejoin Refer-To is the MCPTT session identity
// with a Content-Type and the hname "body" holding the MCPTT-Info in the headers portion of its SIP URI; RFC 3515
// section 2.1: parse_refer_to keeps that headers portion apart. A URI with neither "BYE" nor a body is refused.
static void Clause_17_3_4_2_1_RejoinRefer() {
  const std::string identity = "sip:mcptt@mcx.test;mcptt-session=abc";
  const auto value = "<" + identity + "?Accept-Contact=" + mcx::escape_uri_header("*;+g.3gpp.mcptt;require;explicit") +
                     "&Content-Type=" + mcx::escape_uri_header(mcx::mcptt_mime) +
                     "&body=" + mcx::escape_uri_header(kInfo) + ">";
  const auto refer_to = mcx::parse_refer_to(value);
  expect(refer_to.uri == identity && refer_to.method.empty() && !refer_to.headers.empty(),
         "headers portion kept apart");
  const auto request = mcx::parse_pre_established_refer({{"Refer-To", value}}, {});
  expect(request.rejoin && !request.leave && request.session_identity == identity, "rejoin of the session identity");
  expect(request.entry.body.size() == 1 && request.entry.body.front().content_type == mcx::mcptt_mime &&
             request.entry.body.front().body == kInfo,
         "the MCPTT-Info of the hname body");
  expect(request.entry.headers.size() == 1 && request.entry.headers.front().name == "Accept-Contact",
         "the other header fields");
  rejects([&] { (void)mcx::parse_pre_established_refer({{"Refer-To", "<" + identity + ">"}}, {}); },
          "a session identity without method or body");
  rejects([&] { (void)mcx::parse_pre_established_refer({{"Refer-To", "<" + identity + "?Subject=x>"}}, {}); },
          "a headers portion without a body");
  // A REFER "BYE" with a headers portion is still a leave.
  expect(mcx::parse_pre_established_refer({{"Refer-To", "<" + identity + ";method=BYE?Reason=x>"}}, {}).leave,
         "BYE with headers");
}

int main() {
  const std::vector<std::pair<const char *, void (*)()>> tests = {
      {"Rfc3261_25_1_HeaderEscaping", Rfc3261_25_1_HeaderEscaping},
      {"Clause_10_1_2_2_2_1_EntryHeaders", Clause_10_1_2_2_2_1_EntryHeaders},
      {"Clause_10_1_2_2_2_1_EntryBody", Clause_10_1_2_2_2_1_EntryBody},
      {"Clause_10_1_1_3_1_2_ReadRefer", Clause_10_1_1_3_1_2_ReadRefer},
      {"Clause_6_2_4_2_ReferBye", Clause_6_2_4_2_ReferBye},
      {"Rfc4538_7_TargetDialogAndReplaces", Rfc4538_7_TargetDialogAndReplaces},
      {"Clause_10_1_1_3_1_2_NoSubscription", Clause_10_1_1_3_1_2_NoSubscription},
      {"Clause_6_6_2_1_NestedProtection", Clause_6_6_2_1_NestedProtection},
      {"Clause_17_3_2_2_1_CriteriaRefer", Clause_17_3_2_2_1_CriteriaRefer},
      {"Clause_17_3_4_2_1_RejoinRefer", Clause_17_3_4_2_1_RejoinRefer},
  };
  int failures = 0;
  for (const auto &[name, test] : tests) {
    try {
      test();
    } catch (const std::exception &error) {
      std::cerr << name << ": " << error.what() << '\n';
      ++failures;
    }
  }
  if (failures == 0) std::cout << tests.size() << " REFER tests passed\n";
  return failures == 0 ? 0 : 1;
}
