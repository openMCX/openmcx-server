//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The MC server as a client of its service configuration document (MCPTT: TS 24.484 clause 8.4, MCVideo: clause 9.4,
// MCData: clause 10.4): the subscription to its changes (TS 24.484 clause 6.3.13.2.3, RFC 5875) and its retrieval
// over XCAP (clause 6.3.3.2.3, RFC 4825), the values the server applies (Resource-Priority, signalling protection and,
// for MCPTT, the floor control values; for MCData, the file availability), the last known values kept while the CMS
// cannot be reached. Shared by the MCPTT and MCVideo servers (McServer) and the MCData server (DataServer).
//
// Specifications: TS 24.484 V19.6.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19),
// TS 24.282 V19.7.0 (Rel-19), RFC 5875, RFC 6665, RFC 4825.
#pragma once

#include "mcx/http.hpp"
#include "mcx/protocol.hpp"
#include "mcx/runtime.hpp"
#include "mcx/service.hpp"
#include "mcx/sip.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace mcx {
//------------------------------------------------------------------------------
// TS 24.484 clauses 8.4.2.2, 9.4.2.2 and 10.4.2.2: the AUID of the service's service configuration document, and
// clause 8.4.2.8 (9.4.2.8, 10.4.2.8): its name in the global tree of the XCAP root.
std::string service_config_auid(const ServiceProfile &svc);
inline constexpr const char *service_config_document_name = "service-config.xml";

//------------------------------------------------------------------------------
// The values of a service configuration document of the service that the server applies, as JSON:
// "resource_priority" (by level: "emergency", "imminent" and "imminent_peril", "normal"), "signalling_protection"
// ("confidentiality", "integrity") and "protection_between_servers" ("allow_signalling"; MCPTT
// "allow_floor_control", MCVideo "allow_transmission_control"), each true when its element is "true" or absent; for
// MCPTT "transmit_time_limit_ms", "floor_queue", "floor_queue_depth", "fc_timers_counters" and
// "max_immediate_forwardings"; for MCData "default_file_availability_s" and "max_file_availability_s" (4294967295
// when the document sets no limit). Throws on a document that is not the service's or not valid.
Json service_config_values(std::string_view xml, const ServiceProfile &svc);

//------------------------------------------------------------------------------
// TS 24.484 clause 6.3.13.2.3 a): the Request-URI of the initial SUBSCRIBE: the PSI of the CMS configured in the MCS
// server, with the "auid" parameter of the service configuration document.
std::string service_config_subscription_uri(const std::string &cms_psi, const ServiceProfile &svc);

//------------------------------------------------------------------------------
// RFC 5875 section 4: whether an xcap-diff document names the service's configuration document (a <document> whose
// "sel" is <auid>/global/service-config.xml).
bool xcap_diff_names_service_config(std::string_view body, const ServiceProfile &svc);

//------------------------------------------------------------------------------
// The server's service configuration document. With <service>.cms_psi (the PSI of the CMS, TS 24.484 clause
// 6.3.13.2.3 a) 1)) the server subscribes to it (Event xcap-diff, its PSI asserted by the SIP core, the MCPTT ICSI in
// P-Asserted-Service and in the Contact's g.3gpp.icsi-ref), refreshes the subscription in its dialog and retrieves the
// document when a NOTIFY names it; without, or while no subscription stands, it retrieves the document every
// <service>.configuration_poll_ms (5 s). Each retrieval is an XCAP GET of <common.cms>/xcap-root/<auid>/global/
// service-config.xml with the server's credentials, conditional on the entity tag of the last one (RFC 4825 section
// 7.11). Until the first document, the retrieval and the subscription are retried every 2 s; a failed one keeps the
// last known values and is retried.
class ServiceConfigClient {
public:
  struct Callbacks {
    // A task for the run loop (the SIP response handlers run there).
    std::function<void(std::function<void()>)> defer;
    // An event line of the server.
    std::function<void(const std::string &, const Json &)> event;
    // The new values of the document (service_config_values) and their signalling protection.
    std::function<void(Json, const ServiceProtection &)> apply;
  };

  ServiceConfigClient(SipEngine &sip, const HttpClient &http, const Json &cfg, const ServiceProfile &svc,
                      Callbacks callbacks);

  // The subscription, its refresh and the retrievals that are due.
  void tick(std::uint64_t now);
  // RFC 6665 section 4.1.3: a NOTIFY of the subscription (the response), or none when it is another dialog's.
  std::optional<SipResponse> notified(const SipMessage &notify);
  // The status file's view: the subscription's state and the counters.
  [[nodiscard]] Json status() const;

private:
  void subscribe(std::uint64_t now);
  void retrieve(std::uint64_t now);

  SipEngine &sip_;
  const HttpClient &http_;
  const Json &cfg_;
  const ServiceProfile &svc_;
  Callbacks callbacks_;
  std::string cms_psi_;
  std::uint64_t poll_ms_ = 5000;
  // The subscription: its dialog, whether a SUBSCRIBE awaits its final response, whether it stands, and when it is
  // sent or refreshed next.
  std::string dialog_;
  bool pending_ = false, active_ = false;
  std::uint64_t subscribe_at_ = 0, refresh_at_ = 0;
  // The retrieval: whether a NOTIFY asked for one, when the next is due, the entity tag and the values of the last.
  bool stale_ = true, failing_ = false;
  std::uint64_t retrieve_at_ = 0;
  std::string etag_;
  Json values_;
  std::uint64_t subscribes_ = 0, notifies_ = 0, retrievals_ = 0, changes_ = 0, failures_ = 0;
};
} // namespace mcx
