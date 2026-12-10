//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// SIP engine (reSIProcate): configuration checks, header lookup, and the transaction, dialog, subscription and INVITE
// session behaviour seen by the application, in one process and as separate server and client processes.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), RFC 3515, RFC 4488, RFC 4538.
#include "mcx/refer.hpp"
#include "mcx/runtime.hpp"
#include "mcx/sip.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>

namespace {

int failures = 0;
volatile std::sig_atomic_t poll_signal_received = 0;

//------------------------------------------------------------------------------
// Test helper: SIGUSR1 handler that records the signal interrupting SipEngine::poll().
void handle_poll_signal(int) { poll_signal_received = 1; }

//------------------------------------------------------------------------------
// Test helper: report a failure and count it when the condition is false.
void check(bool condition, const std::string &message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

//------------------------------------------------------------------------------
// Test helper: the function must throw std::invalid_argument (configuration refused).
template <typename Function> void rejects(Function &&function, const std::string &message) {
  try {
    function();
    check(false, message);
  } catch (const std::invalid_argument &) {
    // The expected refusal.
  }
}

//------------------------------------------------------------------------------
// Test helper: an environment variable a multi-process role needs; its absence fails the role.
std::string required_environment(const char *name) {
  const char *value = std::getenv(name);
  if (value == nullptr || *value == '\0') throw std::runtime_error(std::string(name) + " is not set");
  return value;
}

//------------------------------------------------------------------------------
// RFC 3261 section 7.3.1: header field names are case-insensitive; a missing header field reads as empty.
void test_case_insensitive_header_lookup() {
  const std::vector<mcx::SipHeader> headers{{"P-Asserted-Identity", "<sip:mcptt-1@example.test>"},
                                            {"Event", "presence"}};
  check(mcx::get_header(headers, "p-asserted-identity") == "<sip:mcptt-1@example.test>",
        "SIP header lookup is ASCII case-insensitive");
  check(mcx::get_header(headers, "missing").empty(), "missing SIP header lookup is empty");
}

//------------------------------------------------------------------------------
// RFC 6665 section 4.2.2: the responses to a NOTIFY that remove the subscription (404, 405, 410, 416, 480-485, 489,
// 501, 604, and 408 as a transaction timeout); 2xx, provisional and transaction-only failures (RFC 5057 section 5.1)
// leave it.
void test_notify_failure_ends_subscription() {
  for (const int status : {404, 405, 408, 410, 416, 480, 481, 482, 483, 484, 485, 489, 501, 604})
    check(mcx::notify_failure_ends_subscription(status),
          "a NOTIFY answered " + std::to_string(status) + " removes the subscription");
  for (const int status : {100, 180, 200, 202, 204, 300, 400, 401, 403, 407, 415, 486, 488, 491, 500, 503, 504, 603})
    check(!mcx::notify_failure_ends_subscription(status),
          "a NOTIFY answered " + std::to_string(status) + " keeps the subscription");
}

//------------------------------------------------------------------------------
// SipEngine configuration: TLS with peer certificate verification is required (a debug-only TCP configuration
// with plain sip: core URI is still accepted), a runtime identity is required, and digest credentials are either
// both set or both absent (trusted server).
void test_tls_and_identity_configuration_are_required() {
  mcx::SipConfig config;
  config.listen_address = "127.0.0.1";
  config.advertise_address = "client.example.test";
  config.listen_port = 5061;
  config.core_uri = "sips:core.example.test:5061;transport=tls";
  config.identity = "sip:mcptt-1@example.test";
  config.username = "mcptt-1";
  config.password = "secret";
  config.tls.ca_file = "/tmp/ca.pem";
  config.tls.cert_file = "/tmp/client.pem";
  config.tls.key_file = "/tmp/client.key";

  auto insecure = config;
  insecure.tls.enabled = false;
  rejects([&] { mcx::SipEngine engine(insecure, {}); }, "SIP engine rejects insecure transport fallback");

  auto debug = config;
  debug.tls.enabled = false;
  debug.core_uri = "sip:core.example.test:5060;transport=tcp";
  debug.listen_port = 5060;
  debug.tls.ca_file.clear();
  debug.tls.cert_file.clear();
  debug.tls.key_file.clear();
  mcx::SipEngine debug_engine(debug, {});
  check(debug_engine.contact_target() == "sip:mcptt-1@client.example.test:5060;transport=tcp",
        "debug TCP engine advertises a sip: TCP Contact");

  auto unverified = config;
  unverified.tls.verify_server = false;
  rejects([&] { mcx::SipEngine engine(unverified, {}); }, "SIP engine rejects disabled peer certificate verification");

  auto missing_identity = config;
  missing_identity.identity.clear();
  rejects([&] { mcx::SipEngine engine(missing_identity, {}); }, "SIP engine rejects missing runtime identity");

  auto trusted_server = config;
  trusted_server.username.clear();
  trusted_server.password.clear();
  mcx::SipEngine server_engine(trusted_server, {});
  check(server_engine.contact_target() == "sip:mcptt-1@client.example.test:5061;transport=tls" &&
            !server_engine.running(),
        "trusted server engine without digest credentials is accepted, with a sip: TLS Contact (no SIPS, TS 24.229)");

  auto missing_password = config;
  missing_password.password.clear();
  rejects([&] { mcx::SipEngine engine(missing_password, {}); },
          "SIP engine rejects half-configured digest credentials");

  auto missing_username = config;
  missing_username.username.clear();
  rejects([&] { mcx::SipEngine engine(missing_username, {}); },
          "SIP engine rejects half-configured digest credentials");

  auto explicit_tls_transport = config;
  explicit_tls_transport.core_uri = "sip:core.example.test:5061;transport=tls";
  mcx::SipEngine explicit_tls_engine(explicit_tls_transport, {});

  auto insecure_core_uri = config;
  insecure_core_uri.core_uri = "sip:core.example.test";
  rejects([&] { mcx::SipEngine engine(insecure_core_uri, {}); }, "SIP engine rejects a core URI without TLS transport");
}

//------------------------------------------------------------------------------
// One process over mutual TLS (runs only with OPENMCX_SIP_TEST_CERT_DIR): REGISTER refused without digest
// credentials; a multipart PUBLISH like the one of TS 24.379 clause 7.2.2 (application/vnd.3gpp.mcptt-info+xml
// and application/poc-settings+xml) reaches the application with its parts, also with leading MIME framing
// (RFC 2046 section 5.1.1); a self-routed SUBSCRIBE and INVITE get 482 (RFC 3261 section 8.2.2.2, merged
// requests); an INVITE with an unsupported Require option tag is refused before the application (RFC 3261 section
// 8.2.2.3); a signal interrupting poll() returns normally.
void test_native_mutual_tls_request_callbacks_when_configured() {
  const char *certificate_directory = std::getenv("OPENMCX_SIP_TEST_CERT_DIR");
  if (certificate_directory == nullptr) {
    std::cout << "mutual TLS self-loop skipped: OPENMCX_SIP_TEST_CERT_DIR not set (run_sip_tls.py runs it)\n";
    return;
  }

  const std::string directory(certificate_directory);
  mcx::SipConfig config;
  config.listen_address = "127.0.0.1";
  config.advertise_address = "127.0.0.1";
  config.listen_port = 15061;
  config.core_uri = "sip:127.0.0.1:15061;transport=tls";
  config.identity = "sip:trusted-as@openmcx.test";
  config.tls.ca_file = directory + "/cert.pem";
  config.tls.cert_file = directory + "/cert.pem";
  config.tls.key_file = directory + "/key.pem";

  bool request_received = false;
  bool response_received = false;
  int final_status = 0;
  std::string observed_error;
  std::string observed_content_type;
  std::size_t observed_part_count = 0;
  int invite_application_calls = 0;
  bool invite_disconnected = false;
  mcx::MediaDescription media;
  media.address = "127.0.0.1";
  media.floor_address = "127.0.0.1";
  media.audio_port = 41000;
  media.rtcp_port = 41001;
  media.floor_port = 41002;
  media.payload_type = 96;
  media.floor_ssrc = 1001;
  media.audio_ssrc = 1002;
  const std::vector<mcx::BodyPart> published_parts{{"application/vnd.3gpp.mcptt-info+xml", "<mcptt-info/>"},
                                                   {"application/poc-settings+xml", "<poc-settings/>"}};
  const std::string boundary = "publish-boundary";
  const std::string published_body = mcx::multipart_body(published_parts, boundary);
  mcx::SipCallbacks callbacks;
  callbacks.on_request = [&](const mcx::SipMessage &message) {
    mcx::SipResponse response;
    response.status_code = 200;
    response.reason = "OK";
    if (message.method == "INVITE") {
      ++invite_application_calls;
      response.local_media = media;
      // An answer whose header the engine refuses (CR/LF injection) once the INVITE session exists.
      if (!mcx::get_header(message.headers, "X-Unsafe-Answer").empty())
        response.headers.push_back({"X-Answer", "broken\r\nInjected: header"});
      return response;
    }
    observed_content_type = message.content_type;
    observed_part_count = message.parts.size();
    request_received =
        message.method == "PUBLISH" && message.content_type.find("boundary=publish-boundary") != std::string::npos &&
        message.parts.size() == published_parts.size() &&
        message.parts[0].content_type == published_parts[0].content_type &&
        message.parts[0].body == published_parts[0].body &&
        message.parts[1].content_type == published_parts[1].content_type &&
        message.parts[1].body == published_parts[1].body && !message.source_address.empty() && !message.call_id.empty();
    return response;
  };
  callbacks.on_error = [&](std::string_view error) { observed_error = error; };
  callbacks.on_call_state = [&](std::string_view, mcx::SipCallState state, int) {
    if (state == mcx::SipCallState::disconnected) {
      invite_disconnected = true;
    }
  };

  mcx::SipEngine engine(config, std::move(callbacks));
  engine.start();
  rejects([&] { engine.register_account(300); }, "trusted SIP server without digest credentials cannot REGISTER");
  engine.publish("sips:service@openmcx.test", "multipart/mixed; boundary=" + boundary, published_body, {},
                 [&](const mcx::SipResponse &response) {
                   final_status = response.status_code;
                   response_received = response.status_code == 200;
                 });
  for (int iteration = 0; iteration < 200 && !response_received; ++iteration) {
    engine.poll(std::chrono::milliseconds(10));
  }
  check(request_received, "TLS listener delivers incoming request metadata and body");
  check(response_received, "transaction delivers final response callback");
  if (!request_received || !response_received) {
    std::cerr << "multipart diagnostic: status=" << final_status << " content-type='" << observed_content_type
              << "' parts=" << observed_part_count << " error='" << observed_error << "'\n";
  }

  request_received = false;
  response_received = false;
  final_status = 0;
  engine.publish("sips:service@openmcx.test", "multipart/mixed; boundary=" + boundary, "\r\n" + published_body, {},
                 [&](const mcx::SipResponse &response) {
                   final_status = response.status_code;
                   response_received = response.status_code == 200;
                 });
  for (int iteration = 0; iteration < 200 && !response_received; ++iteration) {
    engine.poll(std::chrono::milliseconds(10));
  }
  check(request_received && response_received, "a CRLF before the first MIME delimiter (RFC 2046 preamble) is normalized before strict parsing");

  // A request answered from the callback and its response leave within the polls that see them: no poll waits out
  // its timeout with a message for the application or the wire in hand (each step ends the wait by its own I/O).
  request_received = false;
  response_received = false;
  engine.publish("sips:service@openmcx.test", "multipart/mixed; boundary=" + boundary, published_body, {},
                 [&](const mcx::SipResponse &response) { response_received = response.status_code == 200; });
  const auto exchange_start = std::chrono::steady_clock::now();
  for (int iteration = 0; iteration < 20 && !response_received; ++iteration) {
    engine.poll(std::chrono::milliseconds(200));
  }
  const auto exchange_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() -
                                                                                 exchange_start)
                               .count();
  check(request_received && response_received && exchange_ms < 150,
        "a request and its answer cross without waiting out a poll timeout");
  if (exchange_ms >= 150) std::cerr << "exchange diagnostic: " << exchange_ms << " ms with 200 ms polls\n";

  // RFC 3261 section 20.15 and RFC 6665 section 4.1.2.3: a Content-Type with Content-Length 0 is no body; the request
  // reaches the application without a content type (a final NOTIFY without state is not an empty document).
  observed_content_type = "unset";
  int empty_body_status = 0;
  engine.request("MESSAGE", "sips:service@openmcx.test", "application/pidf+xml", "", {},
                 [&](const mcx::SipResponse &response) { empty_body_status = response.status_code; });
  for (int iteration = 0; iteration < 200 && empty_body_status == 0; ++iteration) {
    engine.poll(std::chrono::milliseconds(10));
  }
  check(empty_body_status == 200 && observed_content_type.empty(),
        "a Content-Type without a body reaches the application as no body");
  if (!observed_content_type.empty())
    std::cerr << "empty body diagnostic: content type '" << observed_content_type << "'\n";

  int unsupported_invite_status = 0;
  engine.request("INVITE", "sips:service@openmcx.test", "application/sdp", mcx::make_sdp(media, 9),
                 {{"Require", "x-unsupported"}},
                 [&](const mcx::SipResponse &response) { unsupported_invite_status = response.status_code; });
  for (int iteration = 0; iteration < 200 && unsupported_invite_status == 0; ++iteration) {
    engine.poll(std::chrono::milliseconds(10));
  }
  check(unsupported_invite_status == 420,
        "unsupported INVITE extension receives 420 Bad Extension (RFC 3261 section 8.2.2.3)");
  check(invite_application_calls == 0, "unsupported INVITE is rejected before the application commits call state");

  int subscription_status = 0;
  const std::string subscription_dialog =
      engine.subscribe("sips:service@openmcx.test", "presence", 3600, {},
                       [&](const mcx::SipResponse &response) { subscription_status = response.status_code; });
  check(!subscription_dialog.empty(), "outgoing SUBSCRIBE retains its dialog while usage is attached");
  for (int iteration = 0; iteration < 200 && subscription_status == 0; ++iteration) {
    engine.poll(std::chrono::milliseconds(10));
  }
  check(subscription_status == 482, "self-routed SUBSCRIBE collision receives a final response");

  int colliding_invite_status = 0;
  const std::string colliding_dialog =
      engine.invite("sips:service@openmcx.test", media, {},
                    [&](const mcx::SipResponse &response) { colliding_invite_status = response.status_code; });
  check(!colliding_dialog.empty(), "outgoing INVITE returns a dialog identifier");
  for (int iteration = 0; iteration < 200 && (colliding_invite_status == 0 || !invite_disconnected); ++iteration) {
    engine.poll(std::chrono::milliseconds(10));
  }
  check(colliding_invite_status == 482, "an initial request colliding with a live Call-ID is rejected");
  check(invite_application_calls == 0, "Call-ID collision is rejected before the application callback");
  check(invite_disconnected, "rejected outgoing INVITE retires through the disconnected callback");
  if (colliding_invite_status != 482 || invite_application_calls != 0 || !invite_disconnected) {
    std::cerr << "collision diagnostic: status=" << colliding_invite_status << " app-calls=" << invite_application_calls
              << " disconnected=" << invite_disconnected << " error='" << observed_error << "'\n";
  }

  // RFC 3261 section 13.3.1: an answer that fails after the INVITE session was created is replaced by a 500 sent in
  // that session, which then ends without leaving its dialog behind.
  int failed_answer_status = 0;
  invite_disconnected = false;
  engine.request("INVITE", "sips:service@openmcx.test", "application/sdp", mcx::make_sdp(media, 10),
                 {{"X-Unsafe-Answer", "1"}},
                 [&](const mcx::SipResponse &response) { failed_answer_status = response.status_code; });
  for (int iteration = 0; iteration < 200 && (failed_answer_status == 0 || !invite_disconnected); ++iteration) {
    engine.poll(std::chrono::milliseconds(10));
  }
  check(failed_answer_status == 500, "an INVITE whose answer cannot be built is answered 500 in its session");
  check(invite_disconnected, "an INVITE whose answer failed is reported disconnected");
  check(engine.subscription_count() == 0, "no subscription dialog is left behind");


  struct sigaction signal_action{};
  struct sigaction previous_action{};
  signal_action.sa_handler = handle_poll_signal;
  sigemptyset(&signal_action.sa_mask);
  sigaction(SIGUSR1, &signal_action, &previous_action);
  const pthread_t polling_thread = pthread_self();
  std::thread interrupter([polling_thread] {
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    pthread_kill(polling_thread, SIGUSR1);
  });
  bool interrupted_poll_returned = true;
  try {
    engine.poll(std::chrono::milliseconds(500));
  } catch (...) {
    interrupted_poll_returned = false;
  }
  interrupter.join();
  sigaction(SIGUSR1, &previous_action, nullptr);
  check(poll_signal_received != 0 && interrupted_poll_returned,
        "interrupted SIP polling returns normally for graceful shutdown");

  engine.stop();
  check(!engine.running(), "SIP TLS endpoint stops cleanly");
}

//------------------------------------------------------------------------------
// Test helper: the configuration of one of the separate test processes (TLS, or TCP with OPENMCX_SIP_TEST_TCP).
mcx::SipConfig process_config(const std::string &directory, std::uint16_t port, std::string identity,
                              std::string core_uri) {
  mcx::SipConfig config;
  config.listen_address = "127.0.0.1";
  config.advertise_address = "127.0.0.1";
  config.listen_port = port;
  config.core_uri = std::move(core_uri);
  if (std::getenv("OPENMCX_SIP_TEST_TCP")) {
    config.tls.enabled = false;
    config.core_uri = "sip:127.0.0.1:15061;transport=tcp";
  }
  config.identity = std::move(identity);
  config.tls.ca_file = directory + "/cert.pem";
  config.tls.cert_file = directory + "/cert.pem";
  config.tls.key_file = directory + "/key.pem";
  return config;
}

//------------------------------------------------------------------------------
// Role "server" (RFC 6665 section 4.2, notifier): three rounds of SUBSCRIBE, two active NOTIFY requests and a
// terminated one each, the dialog released after the terminating NOTIFY; then three invalid SUBSCRIBE requests
// refused with 400, keeping no dialog.
void run_subscribe_server(const std::string &directory) {
  bool received = false;
  std::vector<std::string> subscriptions;
  int rejected = 0;
  std::vector<std::pair<std::string, int>> ended;
  mcx::SipCallbacks callbacks;
  callbacks.on_subscription_ended = [&](std::string_view dialog, int status) { ended.emplace_back(dialog, status); };
  callbacks.on_request = [&](const mcx::SipMessage &message) {
    received = message.method == "SUBSCRIBE" && mcx::get_header(message.headers, "Event") == "presence" &&
               message.content_type == "application/vnd.3gpp.mcptt-info+xml" && message.body == "<mcptt-info/>" &&
               !message.dialog_id.empty();
    if (received) {
      subscriptions.push_back(message.dialog_id);
    } else if (message.method == "SUBSCRIBE") {
      ++rejected;
    }
    mcx::SipResponse response;
    response.status_code = received ? 200 : 400;
    response.reason = received ? "OK" : "Bad Request";
    // The second subscription is accepted under a public URI, as a conference event subscription under its session
    // identity (TS 24.379 clause 10.1.3.3 item 2): it, not this endpoint's address, is the 200's Contact.
    if (received && subscriptions.size() == 2) response.contact_uri = "sip:conference-2@openmcx.test";
    return response;
  };
  mcx::SipEngine engine(
      process_config(directory, 15061, "sip:service@openmcx.test", "sip:127.0.0.1:15061;transport=tls"),
      std::move(callbacks));
  engine.start();
  std::ofstream(required_environment("OPENMCX_SIP_TEST_READY_FILE")) << "ready\n";
  for (int round = 0; round < 3; ++round) {
    for (int iteration = 0; iteration < 500 && subscriptions.size() <= static_cast<std::size_t>(round); ++iteration) {
      engine.poll(std::chrono::milliseconds(10));
    }
    check(subscriptions.size() > static_cast<std::size_t>(round), "server receives fresh SUBSCRIBE dialog request");
    if (subscriptions.size() <= static_cast<std::size_t>(round)) break;
    const auto dialog = subscriptions[round];

    int first_notify_status = 0;
    engine.notify(dialog, "presence", "active;expires=3600", "application/pidf+xml", "<presence version=\"1\"/>", {},
                  [&](const mcx::SipResponse &response) { first_notify_status = response.status_code; });
    for (int iteration = 0; iteration < 500 && first_notify_status == 0; ++iteration) {
      engine.poll(std::chrono::milliseconds(10));
    }
    check(first_notify_status == 200, "separate TLS server receives first NOTIFY 200 response");

    int second_notify_status = 0;
    engine.notify(dialog, "presence", "active;expires=3600", "application/pidf+xml", "<presence version=\"2\"/>", {},
                  [&](const mcx::SipResponse &response) { second_notify_status = response.status_code; });
    for (int iteration = 0; iteration < 500 && second_notify_status == 0; ++iteration) {
      engine.poll(std::chrono::milliseconds(10));
    }
    check(second_notify_status == 200, "separate TLS server receives second NOTIFY 200 response");
    check(engine.subscription_count() == 1, "active subscription remains retained");
    int terminated_status = 0;
    engine.notify(dialog, "presence", "terminated;reason=noresource", "application/pidf+xml",
                  "<presence version=\"3\"/>", {},
                  [&](const mcx::SipResponse &response) { terminated_status = response.status_code; });
    for (int iteration = 0; iteration < 500 && terminated_status == 0; ++iteration)
      engine.poll(std::chrono::milliseconds(10));
    check(terminated_status == 200, "terminated NOTIFY receives final response before cleanup");
    check(engine.subscription_count() == subscriptions.size() - static_cast<std::size_t>(round) - 1,
          "terminated notifier releases only its retained dialog");
  }
  for (int iteration = 0; iteration < 500 && rejected < 3; ++iteration) engine.poll(std::chrono::milliseconds(10));
  check(rejected == 3, "server rejects repeated invalid subscriptions");
  check(engine.subscription_count() == 0, "rejected subscriptions retain no server dialog");
  check(ended.empty(), "answered and terminating NOTIFYs report no failed subscription");
  // RFC 6665 section 4.2.2 (RFC 6665 section 4.1.3 on the subscriber's side): a subscriber that no longer knows the
  // subscription (a restarted client) answers 481; the notifier removes it, and no further NOTIFY goes on it.
  for (int iteration = 0; iteration < 500 && subscriptions.size() < 4; ++iteration)
    engine.poll(std::chrono::milliseconds(10));
  check(subscriptions.size() == 4, "server receives the subscription its subscriber then forgets");
  if (subscriptions.size() == 4) {
    const auto dialog = subscriptions[3];
    check(engine.subscription_count() == 1, "the forgotten subscription is held until a NOTIFY fails");
    int refused_status = 0;
    engine.notify(dialog, "presence", "active;expires=3600", "application/pidf+xml", "<presence version=\"4\"/>", {},
                  [&](const mcx::SipResponse &response) { refused_status = response.status_code; });
    for (int iteration = 0; iteration < 500 && refused_status == 0; ++iteration)
      engine.poll(std::chrono::milliseconds(10));
    check(refused_status == 481, "the NOTIFY of a forgotten subscription is answered 481");
    check(engine.subscription_count() == 0, "a NOTIFY answered 481 removes the subscription dialog");
    check(ended.size() == 1 && ended[0].first == dialog && ended[0].second == 481,
          "the application is told the subscription ended with 481");
    bool refused_again = false;
    try {
      engine.notify(dialog, "presence", "active;expires=3600", "application/pidf+xml", "<presence version=\"5\"/>");
    } catch (const std::invalid_argument &) {
      refused_again = true;
    }
    check(refused_again, "no NOTIFY is sent on a subscription removed after 481");
  }
  // The subscriber's last check: no further NOTIFY reaches it.
  for (int iteration = 0; iteration < 150; ++iteration) engine.poll(std::chrono::milliseconds(10));
  engine.stop();
}

//------------------------------------------------------------------------------
// Role "client" (RFC 6665 section 4.1, subscriber): SUBSCRIBE with an application/vnd.3gpp.mcptt-info+xml body,
// the NOTIFY requests answered in order and the dialog released after "terminated"; a refused initial SUBSCRIBE
// is reported to the caller and keeps no dialog.
void run_subscribe_client(const std::string &directory) {
  int final_status = 0;
  std::string final_contact;
  int notify_count = 0;
  int forgotten_notifies = 0;
  bool forgotten = false;
  std::string expected_dialog;
  mcx::SipCallbacks callbacks;
  callbacks.on_request = [&](const mcx::SipMessage &message) {
    if (forgotten && message.method == "NOTIFY") {
      // As a restarted client (RFC 6665 section 4.1.3): no subscription matches, 481.
      ++forgotten_notifies;
      mcx::SipResponse response;
      response.status_code = 481;
      response.reason = "Subscription does not exist";
      return response;
    }
    const int expected_version = notify_count + 1;
    const bool valid = message.method == "NOTIFY" && message.dialog_id == expected_dialog &&
                       mcx::get_header(message.headers, "Event") == "presence" &&
                       mcx::get_header(message.headers, "Subscription-State") ==
                           (expected_version == 3 ? "terminated;reason=noresource" : "active;expires=3600") &&
                       message.content_type == "application/pidf+xml" &&
                       message.body == "<presence version=\"" + std::to_string(expected_version) + "\"/>";
    if (valid) {
      ++notify_count;
    }
    mcx::SipResponse response;
    response.status_code = valid ? 200 : 400;
    response.reason = valid ? "OK" : "Bad Request";
    return response;
  };
  mcx::SipEngine engine(
      process_config(directory, 15062, "sip:client@openmcx.test", "sip:127.0.0.1:15061;transport=tls"),
      std::move(callbacks));
  engine.start();
  for (int round = 0; round < 3; ++round) {
    notify_count = 0;
    final_status = 0;
    final_contact.clear();
    const std::string dialog = engine.subscribe(
        (std::getenv("OPENMCX_SIP_TEST_TCP") ? "sip:service@127.0.0.1:15061;transport=tcp"
                                             : "sips:service@127.0.0.1:15061"),
        "presence", 3600, {},
        [&](const mcx::SipResponse &response) {
          final_status = response.status_code;
          final_contact = std::string(mcx::get_header(response.headers, "Contact"));
        },
        "application/vnd.3gpp.mcptt-info+xml", "<mcptt-info/>");
    expected_dialog = dialog;
    check(!dialog.empty(), "separate TLS client creates SUBSCRIBE dialog");
    for (int iteration = 0; iteration < 500 && final_status == 0; ++iteration) {
      engine.poll(std::chrono::milliseconds(10));
    }
    check(final_status == 200, "separate TLS client receives SUBSCRIBE 200 response");
    check((final_contact.find("conference-2@openmcx.test>") != std::string::npos) == (round == 1),
          "the SUBSCRIBE 200's Contact is the notifier's public URI where it gives one, else its address");
    for (int iteration = 0; iteration < 1000 && notify_count < 3; ++iteration) {
      engine.poll(std::chrono::milliseconds(10));
    }
    check(notify_count == 3, "client answers active and terminated in-dialog NOTIFY requests");
    check(engine.subscription_count() == 0, "terminated subscriber releases dialog after response flush");
  }
  for (int round = 0; round < 3; ++round) {
    final_status = 0;
    (void)engine.subscribe((std::getenv("OPENMCX_SIP_TEST_TCP") ? "sip:service@127.0.0.1:15061;transport=tcp"
                                                                : "sips:service@127.0.0.1:15061"),
                           "unsupported", 60, {},
                           [&](const mcx::SipResponse &response) { final_status = response.status_code; });
    for (int iteration = 0; iteration < 500 && final_status == 0; ++iteration)
      engine.poll(std::chrono::milliseconds(10));
    check(final_status == 400, "initial SUBSCRIBE rejection delivered to caller");
    check(engine.subscription_count() == 0, "failed initial SUBSCRIBE releases client dialog");
  }
  // A subscription this side then forgets: its NOTIFYs are answered 481, and the notifier sends no second one.
  final_status = 0;
  forgotten = true;
  (void)engine.subscribe((std::getenv("OPENMCX_SIP_TEST_TCP") ? "sip:service@127.0.0.1:15061;transport=tcp"
                                                              : "sips:service@127.0.0.1:15061"),
                         "presence", 3600, {}, [&](const mcx::SipResponse &response) { final_status = response.status_code; },
                         "application/vnd.3gpp.mcptt-info+xml", "<mcptt-info/>");
  for (int iteration = 0; iteration < 500 && (final_status == 0 || forgotten_notifies == 0); ++iteration)
    engine.poll(std::chrono::milliseconds(10));
  check(final_status == 200 && forgotten_notifies == 1, "the forgotten subscription's NOTIFY is answered 481");
  for (int iteration = 0; iteration < 100; ++iteration) engine.poll(std::chrono::milliseconds(10));
  check(forgotten_notifies == 1, "the notifier sends no NOTIFY after the 481");
  engine.stop();
}

//------------------------------------------------------------------------------
// Test helper: media description with audio, RTCP and floor control ports from the given base port.
mcx::MediaDescription call_media(std::uint16_t port) {
  mcx::MediaDescription media;
  media.address = media.floor_address = "127.0.0.1";
  media.audio_port = port;
  media.rtcp_port = port + 1;
  media.floor_port = port + 2;
  media.floor_ssrc = port;
  return media;
}

//------------------------------------------------------------------------------
// Role "call-server": answers the INVITE of the call client like a controlling MCPTT function (TS 24.379 clause
// 6.3.3.2.3.2: a deferred 200 (OK) with a session Contact and the isfocus media feature tag), accepts, refuses
// or defers INFO, MESSAGE and re-INVITE, sends reverse INFO, MESSAGE and re-INVITE after the update ACK, and
// ends the "reject" call before answering it.
void run_call_server(const std::string &directory) {
  int confirmed = 0, disconnected = 0;
  int update_ack = 0, reverse_result = 0;
  int info_received = 0, message_received = 0, reverse_info = 0, reverse_message = 0;
  int deferred_requests = 0;
  std::vector<std::pair<std::string, bool>> deferred; // transaction, re-INVITE
  std::chrono::steady_clock::time_point deferred_at;
  std::string reverse_dialog;
  bool reverse_sent = false;
  std::string pending;
  bool reject_pending = false;
  std::chrono::steady_clock::time_point answer_at;
  mcx::SipCallbacks callbacks;
  // RFC 3261 section 14.1: the client's re-INVITE without an offer, answered with one; its ACK carries the answer.
  bool offerless_pending = false;
  int offerless_acked = 0, offerless_media = 0;
  callbacks.on_media = [&](std::string_view, const mcx::MediaDescription &) {
    if (offerless_pending) ++offerless_media;
  };
  callbacks.on_ack = [&](std::string_view id) {
    if (offerless_pending) {
      offerless_pending = false;
      ++offerless_acked;
      return;
    }
    ++update_ack;
    // The first ACK completes initial admission; reverse only the update.
    if (update_ack == 2) reverse_dialog = id;
  };
  mcx::SipEngine *server_engine = nullptr;
  int refer_received = 0;
  std::string update_dialog;
  int update_result = 0;
  bool update_answer_sdp = false;
  callbacks.on_request = [&](const mcx::SipMessage &message) {
    mcx::SipResponse response;
    response.status_code = 200;
    if (message.method == "REFER") {
      // TS 24.379 clause 10.1.1.3.1.2 and TS 37.579-1 table 5.5.2.12-1: an out-of-dialog REFER to the session,
      // its To the URI that created it, its Target-Dialog the INVITE dialog from the sender's side, its resource
      // list named by the Refer-To's cid URL; 202 (Accepted) without a subscription (RFC 4488).
      check(message.to_uri == "sip:pre-psi@openmcx.test", "REFER To names the URI of the session's INVITE");
      check(mcx::refer_without_subscription(message.headers), "REFER asks for no implicit subscription");
      const auto request = mcx::parse_pre_established_refer(message.headers, message.parts);
      check(!request.leave && request.entry.target == "sip:group@openmcx.test" && request.entry.body.size() == 1 &&
                request.entry.body.front().body == "<info/>",
            "REFER carries its resource list entry with the hname body");
      const auto target = mcx::parse_target_dialog(mcx::get_header(message.headers, "Target-Dialog"));
      const auto own = server_engine->dialog_identifiers(target.call_id);
      check(own && own->local_tag == target.remote_tag && own->remote_tag == target.local_tag,
            "Target-Dialog identifies the INVITE dialog (RFC 4538 section 7)");
      ++refer_received;
      response.status_code = 202;
      return response;
    }
    if (message.method == "INFO" && mcx::get_header(message.headers, "X-Test-Update") == "status") {
      // The UPDATE's 200 (OK) and the client's next requests travel on different connections: the client asks
      // before it ends the dialog.
      response.status_code = update_result == 200 && update_answer_sdp ? 200 : 480;
      return response;
    }
    if (message.method == "INFO" && mcx::get_header(message.headers, "X-Test-Update") == "1") {
      update_dialog = message.dialog_id; // answered at once; the UPDATE follows from the poll loop
      return response;
    }
    if (message.method == "INFO" || message.method == "MESSAGE") {
      if (mcx::get_header(message.headers, "X-Test-Fail") == "yes") {
        response.status_code = 500;
        return response;
      }
      check(message.body == "<client/>" && message.content_type == "application/test+xml",
            "established request preserves client MIME body");
      if (mcx::get_header(message.headers, "X-Test-Defer") == "now") {
        // RFC 3261 section 8.2.6: the application answers the request it defers while still handling it (as the
        // participating function answers a REFER whose INVITE is refused at once, TS 24.379 clause 17.3.2.2.1).
        mcx::SipResponse now;
        now.status_code = 404;
        now.body = "<deferred/>";
        now.content_type = "application/test+xml";
        now.headers = {{"X-Test-Deferred", "yes"}};
        server_engine->respond(message.transaction_id, now);
        response.deferred = true;
        return response;
      }
      if (!mcx::get_header(message.headers, "X-Test-Defer").empty()) {
        check(!message.transaction_id.empty(), "request carries a deferral handle");
        ++deferred_requests;
        deferred.emplace_back(message.transaction_id, false);
        deferred_at = std::chrono::steady_clock::now() + std::chrono::milliseconds(50);
        response.deferred = true;
        return response;
      }
      if (message.method == "INFO")
        ++info_received;
      else
        ++message_received;
    }
    if (message.method == "INVITE" && mcx::get_header(message.headers, "X-Test-Change") == "deferred") {
      ++deferred_requests;
      deferred.emplace_back(message.transaction_id, true);
      deferred_at = std::chrono::steady_clock::now() + std::chrono::milliseconds(50);
      response.deferred = true;
      return response;
    }
    if (message.method == "INVITE") {
      if (mcx::get_header(message.headers, "X-Test-Change") == "reject") {
        response.status_code = 488;
        return response;
      }
      if (mcx::get_header(message.headers, "X-Test-Change") == "offerless") {
        // RFC 3261 section 13.3.1: a re-INVITE without an offer is answered with one in the 2xx.
        check(!message.remote_media && message.body == "<offerless/>" &&
                  message.content_type == "application/test+xml",
              "a re-INVITE without an offer carries only its application body");
        offerless_pending = true;
        response.local_media = call_media(42000);
        return response;
      }
      if (mcx::get_header(message.headers, "X-Test-Change") == "emergency") {
        check(message.parts.size() == 2, "re-INVITE retains SDP and application MIME parts");
        // RFC 3261 section 7.3.1 (TS 24.379 clause 6.3.2.2.10 step 1): the application's "tdialog" joins the
        // engine's Supported header field of the re-INVITE rather than adding a second one.
        const auto supported = std::count_if(message.headers.begin(), message.headers.end(), [](const auto &header) {
          return header.name == "Supported";
        });
        const auto tags = mcx::get_header(message.headers, "Supported");
        check(supported == 1 && tags.find("tdialog") != std::string_view::npos &&
                  tags.find("timer") != std::string_view::npos,
              "re-INVITE option tags merged into one Supported header field: " + std::string(tags));
        response.local_media = call_media(42000);
        response.headers.push_back({"X-Test-Change", "accepted"});
        return response;
      }
      // TS 24.229 clause 5.1.3.1: the client's initial INVITEs carry its configured Accept (SipConfig::invite_accept),
      // the one to "reject" its own instead.
      check(mcx::get_header(message.headers, "Accept") == (message.request_uri.find("reject") != std::string::npos
                                                               ? "application/sdp"
                                                               : "application/sdp, application/3gpp-ims+xml"),
            "an initial INVITE carries the UE's Accept, or the one its caller names");
      response.status_code = 180;
      response.local_media = call_media(42000);
      if (message.request_uri.find("service") != std::string::npos) {
        // The main call gives its SDP answer only with the final answer,
        // and its requests toward the caller take a pinned route.
        response.local_media.reset();
        response.deferred = true;
        response.peer_route = std::getenv("OPENMCX_SIP_TEST_TCP") ? "<sip:127.0.0.1:15062;transport=tcp;lr>"
                                                                  : "<sip:127.0.0.1:15062;transport=tls;lr>";
      }
      if (message.request_uri.find("cancel") == std::string::npos) {
        pending = message.dialog_id;
        reject_pending = message.request_uri.find("reject") != std::string::npos;
        answer_at = std::chrono::steady_clock::now() + std::chrono::milliseconds(80);
      }
    }
    return response;
  };
  callbacks.on_call_state = [&](std::string_view, mcx::SipCallState state, int) {
    if (state == mcx::SipCallState::confirmed) ++confirmed;
    if (state == mcx::SipCallState::disconnected) ++disconnected;
  };
  mcx::SipEngine engine(
      process_config(directory, 15061, "sip:service@openmcx.test", "sip:127.0.0.1:15061;transport=tls"), callbacks);
  server_engine = &engine;
  engine.start();
  std::ofstream(required_environment("OPENMCX_SIP_TEST_READY_FILE")) << "ready\n";
  for (int iteration = 0; iteration < 1500 && disconnected < 4; ++iteration) {
    engine.poll(std::chrono::milliseconds(10));
    if (!reverse_dialog.empty() && !reverse_sent) {
      reverse_sent = true;
      engine.request_in_dialog(reverse_dialog, "INFO", "application/test+xml", "<server/>", {},
                               [&](const mcx::SipResponse &response) { reverse_info = response.status_code; });
      engine.request_in_dialog(reverse_dialog, "MESSAGE", "application/test+xml", "<server/>", {},
                               [&](const mcx::SipResponse &response) { reverse_message = response.status_code; });
      engine.reinvite(reverse_dialog, call_media(42000), {},
                      [&](const mcx::SipResponse &response) { reverse_result = response.status_code; },
                      {{"X-Test-Change", "reverse"}});
    }
    if (!update_dialog.empty()) {
      // RFC 3311 section 5.1 (TS 24.379 clause 8.3.2.2): the server modifies the session with an UPDATE; the
      // client's engine answers it from its local SDP (clause 8.3.1.2).
      auto media = call_media(42000);
      media.floor_priority = 2;
      try {
        engine.update(update_dialog, media, [&](const mcx::SipResponse &response) {
          update_result = response.status_code;
          update_answer_sdp = response.body.find("m=audio") != std::string::npos;
        });
      } catch (const std::exception &error) {
        check(false, std::string("UPDATE not sent: ") + error.what());
      }
      update_dialog.clear();
    }
    if (!deferred.empty() && std::chrono::steady_clock::now() >= deferred_at) {
      for (const auto &[id, reinvite] : deferred) {
        mcx::SipResponse later;
        if (reinvite) {
          later.status_code = 200;
          later.local_media = call_media(42000);
          later.parts = {{"application/test+xml", "<deferred/>"}};
          later.headers = {{"X-Test-Change", "deferred-accepted"}};
        } else {
          later.status_code = 202;
          later.content_type = "application/test+xml";
          later.body = "<deferred/>";
          later.headers = {{"X-Test-Deferred", "yes"}};
        }
        engine.respond(id, later);
        engine.respond(id, later); // a repeated response is ignored
      }
      deferred.clear();
    }
    if (!pending.empty() && std::chrono::steady_clock::now() >= answer_at) {
      if (reject_pending) {
        engine.bye(pending);
        engine.bye(pending);
        pending.clear();
        continue;
      }
      mcx::SipResponse answer;
      answer.status_code = 200;
      answer.local_media = call_media(42000);
      answer.contact_uri = std::getenv("OPENMCX_SIP_TEST_TCP") ? "sip:session@127.0.0.1:15061;transport=tcp"
                                                               : "sip:session@127.0.0.1:15061;transport=tls";
      answer.focus = true;
      answer.parts = {{"application/test+xml", "<normal/>"}};
      engine.answer(pending, answer);
      pending.clear();
    }
  }
  check(confirmed == 1 && disconnected == 4,
        "normal release, two early CANCEL paths and local early rejection each disconnect once");
  check(update_ack == 4, "application observes deferred initial, two accepted and one deferred update ACK only");
  check(deferred_requests == 3, "out-of-dialog MESSAGE, in-dialog INFO and re-INVITE were deferred");
  check(reverse_result == 200, "reverse re-INVITE succeeds after receiving ACK");
  check(offerless_acked == 1 && offerless_media == 1,
        "the ACK of the 2xx to a re-INVITE without an offer carries the SDP answer (RFC 3264 section 4)");
  check(refer_received == 1, "the out-of-dialog REFER reached the application");
  check(update_result == 200 && update_answer_sdp, "the UPDATE is answered 200 (OK) with an SDP answer (RFC 3311)");
  // Two INFO requests are accepted; a third carries X-Test-Fail and is refused.
  check(info_received == 2 && message_received == 1, "INVITE UAS delivers established INFO and MESSAGE to application");
  check(reverse_info == 200 && reverse_message == 200,
        "INVITE UAC answers reverse INFO and MESSAGE through application");
  engine.stop();
}

//------------------------------------------------------------------------------
// Role "call-client": an INVITE session against "call-server". TS 24.379 clause 6.3.3.2.3.2 steps 2, 3, 5 and 6:
// the final answer requires "timer", sets refresher "uac" and has one Contact with the session URI and isfocus;
// in-dialog INFO and MESSAGE, a refused INFO leaving the dialog usable, re-INVITE accepted and refused (the
// session stays, RFC 3261 section 14.1), deferred responses, idempotent BYE, CANCEL of early calls (RFC 3261
// section 9.1) and 487 (Request Terminated) for an unanswered INVITE that its server ends.
void run_call_client(const std::string &directory) {
  int confirmed = 0, disconnected = 0, early = 0;
  std::string contact;
  int reverse_received = 0, reverse_acked = 0, info_received = 0, message_received = 0;
  mcx::SipCallbacks callbacks;
  callbacks.on_ack = [&](std::string_view) { ++reverse_acked; };
  int media_updates = 0;
  std::optional<std::uint8_t> updated_priority;
  callbacks.on_error = [](std::string_view error) { std::cerr << "client engine error: " << error << '\n'; };
  callbacks.on_media = [&](std::string_view, const mcx::MediaDescription &remote) {
    ++media_updates;
    updated_priority = remote.floor_priority;
  };
  callbacks.on_request = [&](const mcx::SipMessage &request) {
    mcx::SipResponse response;
    response.status_code = 200;
    if (request.method == "INFO" || request.method == "MESSAGE") {
      check(request.body == "<server/>" && request.content_type == "application/test+xml",
            "established request preserves server MIME body");
      if (request.method == "INFO")
        ++info_received;
      else
        ++message_received;
    }
    if (request.method == "UPDATE") {
      // RFC 3311 section 5.2: the answer to the server's UPDATE (TS 24.379 clause 8.3.1.2 step 2).
      check(request.remote_media && request.remote_media->floor_priority == 2, "UPDATE offer reaches the application");
      response.local_media = call_media(43000);
      return response;
    }
    if (request.method == "INVITE") {
      check(mcx::get_header(request.headers, "X-Test-Change") == "reverse",
            "server can reverse re-INVITE direction on existing dialog");
      check(request.content_type == "application/sdp" && request.remote_media,
            "a re-INVITE with SDP only has a plain application/sdp body");
      ++reverse_received;
      response.local_media = call_media(43000);
    }
    return response;
  };
  callbacks.on_call_state = [&](std::string_view, mcx::SipCallState state, int) {
    if (state == mcx::SipCallState::confirmed) ++confirmed;
    if (state == mcx::SipCallState::disconnected) ++disconnected;
    if (state == mcx::SipCallState::early) ++early;
  };
  // Nothing listens on the core port: every request below takes an explicit Route.
  auto client_config = process_config(directory, 15062, "sip:client@openmcx.test", "sip:127.0.0.1:15099;transport=tls");
  client_config.invite_accept = "application/sdp, application/3gpp-ims+xml";
  mcx::SipEngine engine(client_config, callbacks);
  engine.start();
  const std::vector<mcx::SipHeader> route{{"Route", std::getenv("OPENMCX_SIP_TEST_TCP")
                                                        ? "<sip:127.0.0.1:15061;transport=tcp;lr>"
                                                        : "<sip:127.0.0.1:15061;transport=tls;lr>"}};
  const auto target = std::getenv("OPENMCX_SIP_TEST_TCP") ? "sip:service@127.0.0.1:15061;transport=tcp"
                                                          : "sips:service@127.0.0.1:15061";
  const auto dialog = engine.invite(
      target, call_media(43000), {},
      [&](const mcx::SipResponse &response) {
        if (response.status_code == 200) {
          check(response.parts.size() == 2 && response.parts.back().body == "<normal/>",
                "multipart response preserves original MIME boundary and application body");
          contact = mcx::get_header(response.headers, "Contact");
          check(mcx::get_header(response.headers, "Require").find("timer") != std::string_view::npos,
                "MCPTT final answer requires session timer");
          check(mcx::get_header(response.headers, "Session-Expires").find("refresher=uac") != std::string_view::npos,
                "MCPTT session timer negotiates UAC refresher");
          int count = 0;
          for (const auto &header : response.headers)
            if (header.name == "Contact") ++count;
          check(count == 1, "final answer contains one Contact header");
        }
      },
      route);
  for (int iteration = 0; iteration < 500 && !confirmed; ++iteration) engine.poll(std::chrono::milliseconds(10));
  check(confirmed == 1, "outgoing call is confirmed before release");
  check(contact.find("session@") != std::string::npos && contact.find("isfocus") != std::string::npos,
        "deferred final answer advertises the public session Contact and focus role");
  check(std::getenv("OPENMCX_SIP_TEST_TCP") ? contact.starts_with("<sip:") : contact.starts_with("<sips:"),
        "the answer to a dialog started with a SIPS Request-URI has a SIPS Contact (RFC 3261 section 12.1.1)");
  // RFC 3515 with RFC 4488 and RFC 4538: an out-of-dialog REFER naming this dialog in Target-Dialog, as an MCPTT
  // client starts a call over its pre-established session (TS 24.379 clause 10.1.2.2.2.1).
  const auto identifiers = engine.dialog_identifiers(dialog);
  check(identifiers && identifiers->call_id == dialog && !identifiers->local_tag.empty() &&
            !identifiers->remote_tag.empty(),
        "the confirmed dialog has a Call-ID and both tags");
  check(!engine.dialog_identifiers("no-such-dialog"), "no identifiers for an unknown dialog");
  int refer_result = 0;
  if (identifiers) {
    mcx::ReferEntry entry{"sip:group@openmcx.test", mcx::refer_accept_contacts(), {{mcx::mcptt_mime, "<info/>"}}};
    auto headers = mcx::pre_established_refer_headers(mcx::cid_refer_to("list@client"), *identifiers);
    headers.insert(headers.end(), route.begin(), route.end());
    headers.push_back({"To", "<sip:pre-psi@openmcx.test>"});
    engine.refer(std::getenv("OPENMCX_SIP_TEST_TCP") ? "sip:pre-session@127.0.0.1:15061;transport=tcp"
                                                     : "sips:pre-session@127.0.0.1:15061",
                 {mcx::refer_resource_list_part(entry, "list@client", "inner")}, headers,
                 [&](const mcx::SipResponse &response) { refer_result = response.status_code; });
  }
  for (int iteration = 0; iteration < 500 && !refer_result; ++iteration) engine.poll(std::chrono::milliseconds(10));
  check(refer_result == 202, "the REFER is accepted (202), status=" + std::to_string(refer_result));
  int info_result = 0, message_result = 0;
  engine.request_in_dialog(dialog, "INFO", "application/test+xml", "<client/>", {},
                           [&](const mcx::SipResponse &response) { info_result = response.status_code; });
  engine.request_in_dialog(dialog, "MESSAGE", "application/test+xml", "<client/>", {},
                           [&](const mcx::SipResponse &response) { message_result = response.status_code; });
  for (int iteration = 0; iteration < 500 && (!info_result || !message_result); ++iteration)
    engine.poll(std::chrono::milliseconds(10));
  check(info_result == 200 && message_result == 200, "established INFO and MESSAGE receive application responses");
  // A failed in-dialog request must not disturb the dialog or the engine: the
  // MCData server sends SIP INFO requests inside media plane dialogs.
  int refused = 0, after_refusal = 0;
  engine.request_in_dialog(dialog, "INFO", "application/test+xml", "<client/>", {{"X-Test-Fail", "yes"}},
                           [&](const mcx::SipResponse &response) { refused = response.status_code; });
  for (int iteration = 0; iteration < 500 && !refused; ++iteration) engine.poll(std::chrono::milliseconds(10));
  engine.request_in_dialog(dialog, "INFO", "application/test+xml", "<client/>", {},
                           [&](const mcx::SipResponse &response) { after_refusal = response.status_code; });
  for (int iteration = 0; iteration < 500 && !after_refusal; ++iteration) engine.poll(std::chrono::milliseconds(10));
  check(refused == 500 && after_refusal == 200, "a refused in-dialog request is reported and the dialog stays usable");
  int changed = 0;
  engine.reinvite(
      dialog, call_media(43000), {{"application/test+xml", "<change/>"}},
      [&](const mcx::SipResponse &response) {
        changed = response.status_code;
        check(mcx::get_header(response.headers, "X-Test-Change") == "accepted", "re-INVITE reaches application");
        check(response.content_type == "application/sdp" && response.body.find("m=audio") != std::string::npos,
              "an answer with SDP only has a plain application/sdp body");
      },
      {{"X-Test-Change", "emergency"}, {"Supported", "tdialog"}});
  for (int iteration = 0; iteration < 500 && changed == 0; ++iteration) engine.poll(std::chrono::milliseconds(10));
  check(changed == 200 && disconnected == 0 && confirmed == 1,
        "re-INVITE changes existing session without duplicate confirmation or teardown");
  for (int iteration = 0; iteration < 500 && !reverse_acked; ++iteration) engine.poll(std::chrono::milliseconds(10));
  check(reverse_received == 1 && reverse_acked == 1, "reverse re-INVITE completes through ACK");
  check(info_received == 1 && message_received == 1, "INVITE UAC delivers reverse INFO and MESSAGE to application");
  int rejected_update = 0;
  engine.reinvite(dialog, call_media(43000), {},
                  [&](const mcx::SipResponse &response) { rejected_update = response.status_code; },
                  {{"X-Test-Change", "reject"}});
  for (int iteration = 0; iteration < 500 && !rejected_update; ++iteration) engine.poll(std::chrono::milliseconds(10));
  check(rejected_update == 488 && disconnected == 0, "rejected re-INVITE preserves existing dialog");
  int retried = 0;
  engine.reinvite(dialog, call_media(43000), {{"application/test+xml", "<change/>"}},
                  [&](const mcx::SipResponse &response) { retried = response.status_code; },
                  {{"X-Test-Change", "emergency"}, {"Supported", "tdialog"}});
  for (int iteration = 0; iteration < 500 && !retried; ++iteration) engine.poll(std::chrono::milliseconds(10));
  check(retried == 200,
        "accepted re-INVITE after rejection clears pending transaction state, status=" + std::to_string(retried));
  int offerless = 0;
  engine.reinvite_without_offer(
      dialog, mcx::make_sdp(call_media(43000), 7, 2), {{"application/test+xml", "<offerless/>"}},
      [&](const mcx::SipResponse &response) {
        offerless = response.status_code;
        check(response.body.find("m=audio") != std::string::npos, "the 2xx to a re-INVITE without an offer offers");
      },
      {{"X-Test-Change", "offerless"}});
  for (int iteration = 0; iteration < 500 && !offerless; ++iteration) engine.poll(std::chrono::milliseconds(10));
  check(offerless == 200 && disconnected == 0, "a re-INVITE without an offer completes");
  int deferred_message = 0, deferred_info = 0, deferred_change = 0;
  auto deferred_reply = [](int &status) {
    return [&status](const mcx::SipResponse &response) {
      status = response.status_code;
      check(response.body == "<deferred/>" && mcx::get_header(response.headers, "X-Test-Deferred") == "yes",
            "deferred response carries the application body and headers");
    };
  };
  auto message_headers = route;
  message_headers.push_back({"X-Test-Defer", "1"});
  engine.request("MESSAGE", target, "application/test+xml", "<client/>", message_headers,
                 deferred_reply(deferred_message));
  engine.request_in_dialog(dialog, "INFO", "application/test+xml", "<client/>", {{"X-Test-Defer", "1"}},
                           deferred_reply(deferred_info));
  engine.reinvite(dialog, call_media(43000), {{"application/test+xml", "<change/>"}},
                  [&](const mcx::SipResponse &response) {
                    deferred_change = response.status_code;
                    check(mcx::get_header(response.headers, "X-Test-Change") == "deferred-accepted" &&
                              response.parts.size() == 2 && response.parts.back().body == "<deferred/>",
                          "deferred re-INVITE answer carries SDP, application body and headers");
                  },
                  {{"X-Test-Change", "deferred"}});
  for (int iteration = 0; iteration < 500 && (!deferred_message || !deferred_info || !deferred_change); ++iteration)
    engine.poll(std::chrono::milliseconds(10));
  check(deferred_message == 202 && deferred_info == 202 && deferred_change == 200,
        "explicitly routed MESSAGE, INFO and re-INVITE receive deferred responses");
  int answered_while_handled = 0;
  auto now_headers = route;
  now_headers.push_back({"X-Test-Defer", "now"});
  engine.request("MESSAGE", target, "application/test+xml", "<client/>", now_headers,
                 deferred_reply(answered_while_handled));
  for (int iteration = 0; iteration < 500 && !answered_while_handled; ++iteration)
    engine.poll(std::chrono::milliseconds(10));
  check(answered_while_handled == 404,
        "a deferred request answered while its handler runs gets that response, status=" +
            std::to_string(answered_while_handled));
  // RFC 3311: the server's UPDATE, answered by the engine; the application sees the new remote media.
  const int media_before = media_updates;
  int update_request = 0;
  engine.request_in_dialog(dialog, "INFO", "application/test+xml", "<client/>", {{"X-Test-Update", "1"}},
                           [&](const mcx::SipResponse &response) { update_request = response.status_code; });
  for (int iteration = 0; iteration < 500 && media_updates == media_before; ++iteration)
    engine.poll(std::chrono::milliseconds(10));
  int update_status = 0;
  for (int attempt = 0; attempt < 50 && update_status != 200; ++attempt) {
    update_status = 0;
    engine.request_in_dialog(dialog, "INFO", "application/test+xml", "<client/>", {{"X-Test-Update", "status"}},
                             [&](const mcx::SipResponse &response) { update_status = response.status_code; });
    for (int iteration = 0; iteration < 100 && !update_status; ++iteration) engine.poll(std::chrono::milliseconds(10));
  }
  check(update_status == 200, "the server saw its UPDATE answered");
  check(update_request == 200 && media_updates > media_before && updated_priority == 2,
        "the server's UPDATE reaches on_media with its offer (mc_priority 2): updates " +
            std::to_string(media_updates - media_before) + ", request " + std::to_string(update_request) +
            ", priority " + (updated_priority ? std::to_string(*updated_priority) : std::string("none")));
  engine.bye(dialog);
  try {
    engine.bye(dialog);
  } catch (const std::exception &error) {
    check(false, std::string("repeated release must be idempotent: ") + error.what());
  }
  for (int iteration = 0; iteration < 500 && !disconnected; ++iteration) engine.poll(std::chrono::milliseconds(10));
  check(disconnected == 1, "outgoing release notifies disconnected exactly once");
  try {
    engine.bye(dialog);
  } catch (const std::exception &error) {
    check(false, std::string("release of retired call must be harmless: ") + error.what());
  }
  early = 0;
  const auto cancel_target =
      std::getenv("OPENMCX_SIP_TEST_TCP") ? "sip:cancel@127.0.0.1:15061;transport=tcp" : "sips:cancel@127.0.0.1:15061";
  int canceled_status = 0;
  const auto canceled = engine.invite(
      cancel_target, call_media(43000), {},
      [&](const mcx::SipResponse &response) { canceled_status = response.status_code; }, route);
  for (int iteration = 0; iteration < 500 && !early; ++iteration) engine.poll(std::chrono::milliseconds(10));
  check(early > 0, "pending call receives provisional response before cancellation");
  engine.bye(canceled);
  engine.bye(canceled);
  for (int iteration = 0; iteration < 500 && disconnected < 2; ++iteration) engine.poll(std::chrono::milliseconds(10));
  check(disconnected == 2 && confirmed == 1, "early call is canceled without a confirmed dialog or duplicate teardown");
  // RFC 3261 section 9.1: the 200 to the CANCEL is not the INVITE's answer; the INVITE ends with 487.
  check(canceled_status == 487, "a canceled INVITE ends with its 487, got " + std::to_string(canceled_status));
  engine.bye(canceled);
  const auto immediate = engine.invite(cancel_target, call_media(43000), {}, {}, route);
  engine.bye(immediate);
  engine.bye(immediate);
  for (int iteration = 0; iteration < 500 && disconnected < 3; ++iteration) engine.poll(std::chrono::milliseconds(10));
  check(disconnected == 3 && confirmed == 1,
        "cancellation before provisional response is sent when provisional response arrives");
  int reject_status = 0;
  const auto reject_target =
      std::getenv("OPENMCX_SIP_TEST_TCP") ? "sip:reject@127.0.0.1:15061;transport=tcp" : "sips:reject@127.0.0.1:15061";
  auto reject_headers = route;
  reject_headers.push_back({"Accept", "application/sdp"});
  const auto rejected = engine.invite(
      reject_target, call_media(43000), {},
      [&](const mcx::SipResponse &response) { reject_status = response.status_code; }, reject_headers);
  for (int iteration = 0; iteration < 500 && disconnected < 4; ++iteration) engine.poll(std::chrono::milliseconds(10));
  check(disconnected == 4 && confirmed == 1 && reject_status == 487,
        "ending an unanswered incoming INVITE rejects with 487 instead of confirming it");
  engine.bye(rejected);
  engine.stop();
}

//------------------------------------------------------------------------------
// Role "bye-auth-server": the UAS of a confirmed dialog sends BYE and retries it after 407 with proxy digest
// credentials (RFC 3261 section 22.3); the wire peer proves the retry by writing the ".verified" file.
void run_bye_auth_server(const std::string &directory) {
  int confirmed = 0, disconnected = 0, initial_ack = 0;
  std::string dialog;
  std::string error;
  mcx::SipCallbacks callbacks;
  callbacks.on_ack = [&](std::string_view) { ++initial_ack; };
  callbacks.on_request = [&](const mcx::SipMessage &message) {
    mcx::SipResponse response;
    response.status_code = message.method == "INVITE" ? 200 : 405;
    if (message.method == "INVITE") {
      dialog = message.dialog_id;
      response.local_media = call_media(42000);
    }
    return response;
  };
  callbacks.on_call_state = [&](std::string_view, mcx::SipCallState state, int) {
    if (state == mcx::SipCallState::confirmed) ++confirmed;
    if (state == mcx::SipCallState::disconnected) ++disconnected;
  };
  callbacks.on_error = [&](std::string_view text) { error = text; };
  auto config = process_config(directory, 15061, "sip:uas@openmcx.test", "sip:127.0.0.1:15062;transport=tls");
  if (std::getenv("OPENMCX_SIP_TEST_TCP")) config.core_uri = "sip:127.0.0.1:15062;transport=tcp";
  config.username = "incoming-dialog-user";
  config.password = "incoming-dialog-test-password";
  mcx::SipEngine engine(config, callbacks);
  engine.start();
  const auto ready_file = required_environment("OPENMCX_SIP_TEST_READY_FILE");
  std::ofstream(ready_file) << "ready\n";
  const std::string verified_file = ready_file + ".verified";
  bool sent_bye = false, verified = false;
  for (int iteration = 0; iteration < 1200 && !verified; ++iteration) {
    engine.poll(std::chrono::milliseconds(10));
    if (confirmed && !sent_bye) {
      sent_bye = true;
      engine.bye(dialog);
    }
    verified = std::ifstream(verified_file).good();
  }
  // Sending BYE itself can emit disconnected, so only the independent wire
  // peer's authenticated-retry verification proves this regression passed.
  for (int iteration = 0; iteration < 20; ++iteration) engine.poll(std::chrono::milliseconds(10));
  check(confirmed == 1 && sent_bye, "incoming INVITE creates a confirmed UAS dialog that originates BYE");
  check(verified, "UAS BYE retries 407 with a correct proxy digest from configured credentials");
  check(disconnected == 1, "authenticated UAS release retires once");
  check(initial_ack == 1, "immediate initial successful answer notifies ACK exactly once");
  if (!verified) std::cerr << "UAS BYE authentication diagnostic: " << error << '\n';
  engine.stop();
}

//------------------------------------------------------------------------------
// Role "register-digest", against the raw registrar of run_sip_tls.py (RFC 3261 sections 10.2 and 22.2): registers
// with digest credentials (the registrar challenges with 401), keeps the registration refreshed (granted 4 s: the
// refresh comes half way, TS 24.229 clause 5.1.1.4.1), sends a MESSAGE that the registrar challenges with 407, and
// removes the registration.
void run_register_digest(const std::string &directory) {
  auto config = process_config(directory, 15062, "sip:registering@openmcx.test", "sip:127.0.0.1:15063;transport=tls");
  if (std::getenv("OPENMCX_SIP_TEST_TCP")) config.core_uri = "sip:127.0.0.1:15063;transport=tcp";
  config.username = "registering-user";
  config.password = "registering-test-password";
  // The advertised address may be a host name: the Via sent-by names it (checked by the registrar).
  config.advertise_address = "localhost";
  std::string error;
  mcx::SipCallbacks callbacks;
  callbacks.on_error = [&](std::string_view text) { error = text; };
  mcx::SipEngine engine(config, callbacks);
  engine.start();
  int registered = 0, message_status = 0, removed_status = 0;
  bool message_sent = false, removing = false;
  engine.register_account(4, [&](const mcx::SipResponse &response) {
    if (response.status_code == 200) ++registered;
    else error = "REGISTER answered " + std::to_string(response.status_code);
  });
  // Bounded by time, not by polls: a poll returns early when the stack has work, and the refresh is due after 2 s.
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  while (removed_status == 0 && std::chrono::steady_clock::now() < deadline) {
    engine.poll(std::chrono::milliseconds(10));
    if (registered >= 2 && !message_sent) {
      message_sent = true;
      engine.request("MESSAGE", "sip:peer@openmcx.test", "text/plain", "hello", {},
                     [&](const mcx::SipResponse &response) { message_status = response.status_code; });
    }
    if (message_status != 0 && !removing) {
      removing = true;
      engine.unregister_account([&](const mcx::SipResponse &response) { removed_status = response.status_code; });
    }
  }
  check(registered >= 2, "digest REGISTER is retried with credentials and refreshed before it expires");
  check(message_status == 200, "a MESSAGE challenged with 407 is retried with Proxy-Authorization");
  check(removed_status == 200, "the registration is removed with Expires 0");
  if (removed_status != 200) std::cerr << "registration diagnostic: registered=" << registered << " message="
                                       << message_status << " error='" << error << "'\n";
  engine.stop();
}

//------------------------------------------------------------------------------
// Role "register-network-auth", against the raw registrar of run_sip_tls.py (TS 33.203 clauses N.2.1.1 SM12 and
// N.2.2.2): the registrar accepts the digest response but its 200 (OK) carries a wrong response digest, or none; the
// registration fails ("the UE shall consider registration as failed") and is not refreshed.
void run_register_network_auth(const std::string &directory) {
  auto config = process_config(directory, 15062, "sip:registering@openmcx.test", "sip:127.0.0.1:15063;transport=tls");
  if (std::getenv("OPENMCX_SIP_TEST_TCP")) config.core_uri = "sip:127.0.0.1:15063;transport=tcp";
  config.username = "registering-user";
  config.password = "registering-test-password";
  std::string error;
  mcx::SipCallbacks callbacks;
  callbacks.on_error = [&](std::string_view text) { error = text; };
  mcx::SipEngine engine(config, callbacks);
  engine.start();
  int status = 0, answers = 0;
  engine.register_account(4, [&](const mcx::SipResponse &response) {
    status = response.status_code;
    ++answers;
  });
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (answers == 0 && std::chrono::steady_clock::now() < deadline) engine.poll(std::chrono::milliseconds(10));
  check(answers == 1 && status == 403, "a 2xx that does not authenticate the network fails the registration");
  check(error.find("does not authenticate the network") != std::string::npos, "the failure is reported");
  if (status != 403) std::cerr << "network authentication diagnostic: status=" << status << " error='" << error << "'\n";
  engine.stop();
}

//------------------------------------------------------------------------------
// Role "notify-first", against the raw notifier of run_sip_tls.py (RFC 6665 section 4.1.2.4: "the subscriber MUST be
// prepared to receive NOTIFY requests before the SUBSCRIBE transaction has completed"): the NOTIFY comes on a
// connection of the notifier's before the 200 to the SUBSCRIBE; it reaches the application in the subscription's
// dialog, the 200 then completes the SUBSCRIBE, and a terminating NOTIFY ends the dialog.
void run_notify_first(const std::string &directory) {
  auto config = process_config(directory, 15062, "sip:client@openmcx.test", "sip:127.0.0.1:15063;transport=tls");
  if (std::getenv("OPENMCX_SIP_TEST_TCP")) config.core_uri = "sip:127.0.0.1:15063;transport=tcp";
  std::string dialog;
  std::vector<std::string> states;
  bool in_dialog = true;
  mcx::SipCallbacks callbacks;
  callbacks.on_request = [&](const mcx::SipMessage &message) {
    in_dialog = in_dialog && message.method == "NOTIFY" && message.dialog_id == dialog;
    states.push_back(std::string(mcx::get_header(message.headers, "Subscription-State")));
    mcx::SipResponse response;
    response.status_code = 200;
    response.reason = "OK";
    return response;
  };
  mcx::SipEngine engine(config, callbacks);
  engine.start();
  int status = 0;
  std::size_t notifies_before_200 = 0;
  dialog = engine.subscribe(config.core_uri, "presence", 600, {}, [&](const mcx::SipResponse &response) {
    status = response.status_code;
    notifies_before_200 = states.size();
  });
  for (int iteration = 0; iteration < 1000 && (status == 0 || states.size() < 2); ++iteration)
    engine.poll(std::chrono::milliseconds(10));
  check(notifies_before_200 == 1 && status == 200, "a NOTIFY before the 200 of its SUBSCRIBE is taken, then the 200");
  if (notifies_before_200 != 1 || status != 200)
    std::cerr << "NOTIFY-first diagnostic: status=" << status << " notifies before it=" << notifies_before_200
              << " notifies=" << states.size() << "\n";
  check(in_dialog && states.size() == 2 && states[0].starts_with("active") && states[1].starts_with("terminated"),
        "both NOTIFY requests reach the application in the subscription's dialog");
  check(engine.subscription_count() == 0, "the terminating NOTIFY ends the subscription dialog");
  engine.stop();
}

//------------------------------------------------------------------------------
// Role "transaction-failure": a SUBSCRIBE towards a port where nothing listens fails at the transport and invokes
// its response callback exactly once with an error status.
void run_transaction_failure(const std::string &directory) {
  auto config = process_config(directory, 15062, "sip:client@openmcx.test", "sip:127.0.0.1:15063;transport=tls");
  if (std::getenv("OPENMCX_SIP_TEST_TCP")) config.core_uri = "sip:127.0.0.1:15063;transport=tcp";
  mcx::SipEngine engine(config, {});
  engine.start();
  int responses = 0, status = 0;
  const auto dialog = engine.subscribe(config.core_uri, "presence", 60, {}, [&](const mcx::SipResponse &response) {
    ++responses;
    status = response.status_code;
  });
  check(!dialog.empty(), "transport-failing request still has a tracked subscription identifier");
  for (int iteration = 0; iteration < 500 && !responses; ++iteration) engine.poll(std::chrono::milliseconds(10));
  check(responses == 1 && status >= 400, "terminated in-dialog transaction invokes failure callback exactly once");
  engine.stop();
}

} // namespace

//------------------------------------------------------------------------------
// RFC 3261 section 18.1.1: a request is on the wire when the call that sends it returns, so it
// goes before what the application does next: TS 24.282 clause 10.2.1.2.2, the FD NOTIFICATION "accepted" before
// the HTTP GET of the file. Against a plain TCP listener (debug TCP configuration): once the connection stands, a
// second request is readable from the socket without any poll of the engine.
void test_request_on_wire_at_return() {
  const int listener = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  const int yes = 1;
  (void)::setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_port = htons(15072);
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (listener < 0 || ::bind(listener, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 ||
      ::listen(listener, 1) != 0) {
    check(false, "test listener on 127.0.0.1:15072");
    if (listener >= 0) ::close(listener);
    return;
  }
  mcx::SipConfig config;
  config.listen_address = "127.0.0.1";
  config.advertise_address = "127.0.0.1";
  config.listen_port = 15071;
  config.core_uri = "sip:127.0.0.1:15072;transport=tcp";
  config.identity = "sip:wire@openmcx.test";
  config.tls.enabled = false;
  config.tls.ca_file.clear();
  config.tls.cert_file.clear();
  config.tls.key_file.clear();
  mcx::SipEngine engine(config, {});
  engine.start();
  // Reads what the connection holds within the wait, appended to received.
  std::string received;
  int connection = -1;
  const auto read_for = [&](int wait_ms) {
    pollfd item{connection, POLLIN, 0};
    while (::poll(&item, 1, wait_ms) > 0) {
      char buffer[4096];
      const auto count = ::recv(connection, buffer, sizeof(buffer), 0);
      if (count <= 0) break;
      received.append(buffer, static_cast<std::size_t>(count));
      wait_ms = 0;
    }
  };
  engine.request("MESSAGE", "sip:peer@openmcx.test", "text/plain", "first", {}, [](const mcx::SipResponse &) {});
  for (int iteration = 0; iteration < 200 && connection < 0; ++iteration) {
    engine.poll(std::chrono::milliseconds(10));
    pollfd item{listener, POLLIN, 0};
    if (::poll(&item, 1, 0) > 0) connection = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
  }
  check(connection >= 0, "the engine connects to the TCP listener");
  if (connection >= 0) {
    for (int iteration = 0; iteration < 200 && received.find("first") == std::string::npos; ++iteration) {
      engine.poll(std::chrono::milliseconds(10));
      read_for(0);
    }
    check(received.find("first") != std::string::npos, "the first request reaches the listener");
    received.clear();
    engine.request("MESSAGE", "sip:peer@openmcx.test", "text/plain", "second", {}, [](const mcx::SipResponse &) {});
    read_for(500);
    check(received.find("second") != std::string::npos,
          "a request is on the wire when the call that sends it returns (no poll in between)");
    ::close(connection);
  }
  ::close(listener);
}

//------------------------------------------------------------------------------
// The SIP message log of log level debug (src/sip/lifecycle.cpp, docs/USAGE.md section 7): a MESSAGE to the engine
// itself over debug TCP gives a "SIP ->" and a "SIP <-" line for the request and for its 200, each with the method or
// status, From, To, Call-ID, CSeq, the peer, the transport and the size; the body is never written.
void test_sip_message_log() {
  mcx::SipConfig config;
  config.listen_address = "127.0.0.1";
  config.advertise_address = "127.0.0.1";
  config.listen_port = 15073;
  config.core_uri = "sip:127.0.0.1:15073;transport=tcp";
  config.identity = "sip:trace@openmcx.test";
  config.tls.enabled = false;
  config.tls.ca_file.clear();
  config.tls.cert_file.clear();
  config.tls.key_file.clear();
  mcx::SipCallbacks callbacks;
  callbacks.on_request = [](const mcx::SipMessage &) {
    mcx::SipResponse response;
    response.status_code = 200;
    return response;
  };
  char path[] = "/tmp/openmcx-sip-log-XXXXXX";
  const int file = ::mkstemp(path);
  const int saved = ::dup(2);
  check(file >= 0 && saved >= 0, "a file for stderr");
  if (file < 0 || saved < 0) return;
  std::cerr.flush();
  ::dup2(file, 2);
  const auto level = mcx::log_level();
  mcx::set_log_level(mcx::LogLevel::debug);
  bool answered = false;
  {
    mcx::SipEngine engine(config, callbacks);
    engine.start();
    engine.request("MESSAGE", "sip:trace@127.0.0.1:15073;transport=tcp", "text/plain", "secret-body-text", {},
                   [&](const mcx::SipResponse &response) { answered = response.status_code == 200; });
    for (int iteration = 0; iteration < 200 && !answered; ++iteration) engine.poll(std::chrono::milliseconds(10));
  }
  mcx::set_log_level(level);
  std::cerr.flush();
  ::dup2(saved, 2);
  ::close(saved);
  std::ifstream input(path);
  const std::string log((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
  ::close(file);
  ::unlink(path);
  check(answered, "the MESSAGE to the engine itself is answered 200");
  const auto has = [&log](std::string_view text) { return log.find(text) != std::string::npos; };
  check(has("SIP -> MESSAGE sip:trace@127.0.0.1:15073;transport=tcp | from <sip:trace@openmcx.test> | to "
            "<sip:trace@127.0.0.1:15073;transport=tcp> | call-id "),
        "the sent request is logged with its Request-URI, From and To");
  check(has("SIP <- MESSAGE sip:trace@127.0.0.1:15073;transport=tcp"), "the received request is logged");
  check(has("SIP -> 200 | from <sip:trace@openmcx.test>") && has("SIP <- 200 | from <sip:trace@openmcx.test>"),
        "the 200 is logged sent and received");
  check(has("| cseq 1 MESSAGE | 127.0.0.1:15073 TCP | ") && has(" bytes"), "CSeq, peer, transport and size");
  check(!has("secret-body-text"), "the body is never logged");
}

//------------------------------------------------------------------------------
// Runs one role of a multi-process test (OPENMCX_SIP_TEST_ROLE) or the single-process tests.
int main() {
  // The SIP message log of both processes (src/sip/lifecycle.cpp), for a failing exchange.
  if (std::getenv("OPENMCX_SIP_TEST_DEBUG")) mcx::set_log_level(mcx::LogLevel::debug);
  if (const char *role = std::getenv("OPENMCX_SIP_TEST_ROLE")) {
    const char *certificate_directory = std::getenv("OPENMCX_SIP_TEST_CERT_DIR");
    if (certificate_directory == nullptr) {
      return 2;
    }
    try {
      if (std::string_view(role) == "notify-first") {
        run_notify_first(certificate_directory);
      } else if (std::string_view(role) == "register-digest") {
        run_register_digest(certificate_directory);
      } else if (std::string_view(role) == "register-network-auth") {
        run_register_network_auth(certificate_directory);
      } else if (std::string_view(role) == "bye-auth-server") {
        run_bye_auth_server(certificate_directory);
      } else if (std::string_view(role) == "transaction-failure") {
        run_transaction_failure(certificate_directory);
      } else if (std::string_view(role) == "call-server") {
        run_call_server(certificate_directory);
      } else if (std::string_view(role) == "call-client") {
        run_call_client(certificate_directory);
      } else if (std::string_view(role) == "server") {
        run_subscribe_server(certificate_directory);
      } else if (std::string_view(role) == "client") {
        run_subscribe_client(certificate_directory);
      } else {
        return 2;
      }
    } catch (const std::exception &error) {
      check(false, std::string(role) + ": " + error.what());
    }
    return failures == 0 ? 0 : 1;
  }
  test_case_insensitive_header_lookup();
  test_notify_failure_ends_subscription();
  test_tls_and_identity_configuration_are_required();
  test_native_mutual_tls_request_callbacks_when_configured();
  test_request_on_wire_at_return();
  test_sip_message_log();
  if (failures != 0) {
    return 1;
  }
  std::cout << "SIP API validation tests passed\n";
  return 0;
}
