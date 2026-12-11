//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The SIP bodies of the MC services: the MCPTT and MCVideo service information (mcptt-info, mcvideo-info), location,
// functional alias and affiliation PIDF, conference event, regroup, resource-lists and multipart bodies, the user
// profile and group document fields the clients read, and the SDP of the audio, video, floor or transmission
// control and MSRP media.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), TS 24.282 V19.7.0 (Rel-19),
// TS 24.380 V19.2.0 (Rel-19), TS 24.581 V19.2.0 (Rel-19), TS 24.582 V19.0.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19),
// TS 24.484 V19.6.0 (Rel-19), TS 26.281 V19.0.0 (Rel-19), TS 24.229, TS 23.032, RFC 2045, RFC 2046, RFC 3420,
// RFC 4566, RFC 4567, RFC 4575, RFC 4826, RFC 5366, RFC 5547, RFC 5875, RFC 6184.

#pragma once
#include "mcx/location.hpp"
#include "mcx/service.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mcx {
// TS 24.379 annex E.2, annex F.1 and annex F.3: the MCPTT ICSI and the MIME types of the mcptt-info and
// location-info bodies.
inline constexpr const char *mcptt_icsi = mcptt_service.icsi;
inline constexpr const char *mcptt_mime = mcptt_service.info_mime;
inline constexpr const char *mcptt_location_mime = mcptt_service.location_mime;

//------------------------------------------------------------------------------
// TS 24.379 annex F.3.3: the <CurrentCoordinate> of an emergency location <Report>, or, for a <CurrentLocation>
// without one, its content as received.
struct EmergencyLocation {
  // Unsigned decimal representation of each TS 23.032 clause 6.1 encoded 24-bit field.
  std::uint32_t latitude = 0, longitude = 0;
  // TS 24.379 clause 6.2.9.1 step 2)c)i): a client configured with an <EmergencyLocationInformation> populates the
  // <CurrentLocation> as that element asks, which need not include a <CurrentCoordinate> (e.g. <ServingEcgi> only).
  // Such a location is kept here whole (the coordinate fields above unused) and written back as received: clause
  // 6.3.3.1.12 step 4 copies the location-info contents of the request.
  std::optional<location::Current> current;
};

//------------------------------------------------------------------------------
// TS 24.379 annex F.3.2: the MCPTT location-info body, or with mcdata the MCData one (TS 24.282 annex D.4,
// urn:3gpp:ns:mcdataLocationInfo:1.0); the parser accepts either namespace.
std::string emergency_location_xml(const EmergencyLocation &location, bool mcdata = false);
//------------------------------------------------------------------------------
// TS 24.379 annex F.3, TS 24.281 annex F.3, TS 24.282 annex D.4: the same document in the service's namespace
// (urn:3gpp:ns:mcvideoLocationInfo:1.0 for MCVideo, that of emergency_location_xml(location, true) for MCData).
std::string service_location_xml(const EmergencyLocation &location, const ServiceProfile &service);
//------------------------------------------------------------------------------
// TS 24.379 annex F.3.2, TS 24.282 annex D.4, TS 24.281 annex F.3: reads an Emergency <Report>: its
// <CurrentCoordinate> (the schema's optional elements and extensions around it skipped) or, when the
// <CurrentLocation> has none, the whole <CurrentLocation> (EmergencyLocation::current).
EmergencyLocation parse_emergency_location(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.379 annex F.1.2 (mcpttIdListType, EntryType) and clause 11.1.1.2.1.1 14C) b), c): one <entry> of a
// <forwarding-immediate-list> or <forwarding-other-list>: the MCPTT ID of the forwarded user (<uri-entry>), an optional
// <display-name>, and the elements of its <anyExt> (<forwarding-sequence-number>, <forwarded-by-mcptt-id>,
// <forwarded-by-functional-alias>, <forwarding-target-orig-id>, <forwarding-target-is-functional-alias>,
// <forwarding-target-id>, <forwarding-reason>), in received order.
struct ForwardingEntry {
  std::string uri, display_name;
  std::vector<std::pair<std::string, std::string>> ext;
  bool operator==(const ForwardingEntry &) const = default;
};

//------------------------------------------------------------------------------
// TS 24.379 annex F.1 and TS 24.281 annex F.1: the <mcptt-Params> (or <mcvideo-Params>) of the MC service
// information document, with their <anyExt> extensions.
struct McpttInfo {
  std::string access_token, session_type, request_uri, calling_user, client_id;
  std::string calling_group;
  // TS 24.379 annex F.1.2 and F.1.3 7) (TS 24.281 annex F.1.2): <required> "true", in the SIP 183 (Session Progress)
  // of a non-controlling function whose group document has <on-network-required> members (TS 24.379 clause
  // 10.1.1.5.2.2 step 10) and in its INVITE to the controlling function (clause 6.3.4.1.4 step 4 f)).
  std::optional<bool> required;
  std::optional<bool> emergency, imminent_peril, alert, broadcast;
  // <mc-org> (an xs:string after <broadcast-ind>): the mission critical organisation of an emergency alert's originator
  // (TS 24.379 clause 6.3.3.1.12 steps 2 and 3, TS 24.281 the same).
  std::string organization;
  // TS 24.379 annex F.1.2 and F.1.3 13): <floor-state> ("floor-idle" or "floor-taken"), the state of the floor in a
  // non-controlling MCPTT function, in its 200 (OK) to the controlling MCPTT function (clause 6.3.4.2.2.2 step 8).
  // MCVideo: the <transmission-state> of TS 24.281 clause 6.3.4.2.2.2 step 9 ("transmit-idle" or "transmit-taken",
  // values of this implementation), in <anyExt>.
  std::string floor_state;
  std::string originated_by;
  std::optional<bool> alert_received;
  std::optional<bool> emergency_received;
  // First-to-answer call (TS 24.379 clause 11.1.1): the answering MCPTT ID in the 200
  // OK, and the <anyExt> <release-reason> of a BYE ("not selected for call").
  std::string called_party, release_reason;
  // Ambient listening call (TS 24.379 clause 11.1.6, <anyExt>): "remote-init" when the
  // listening user initiates the call, "local-init" when the listened-to user does.
  std::string ambient_listening_type;
  // MCVideo (TS 24.281 annex F.1): <video-pull-url>, the recording a one-from-server
  // video pull asks for (a contentType in <mcvideo-Params>), and <video-push-url>, where
  // the server records a one-to-server video push (an <anyExt> anyURI, sent in INFO).
  std::string video_pull_url, video_push_url;
  // TS 24.281 clauses 7.2.1 and 7.2.2 (annex F.1.2, <mcvideo-Params>): <gw-mcvideo-usage> "true" when the MCVideo
  // client reaches the MCVideo system through an MCVideo gateway UE; TS 24.379 clauses 7.2.1 and 7.2.2 (annex F.1.2,
  // <mcptt-Params>): <gw-mcptt-usage>, the same for MCPTT (clause 5.6).
  std::optional<bool> gateway_usage;
  // <associated-group-id>: for a user- or group-broadcast group call, the group
  // through which the invited user is affiliated (project profile; TS 24.379
  // clause 4.12 defines no stage-3 procedure for broadcast group hierarchies).
  std::string associated_group;
  // Ad hoc group call priority (TS 24.379 clause 17, <anyExt> booleans):
  // <adhoc-emergency-ind>, <adhoc-alert-ind>, <adhoc-grp-emg-alert-grp-ind>.
  std::optional<bool> adhoc_emergency, adhoc_alert, adhoc_emergency_alert_group, adhoc_alert_received;
  // TS 24.379 annex F.1.3 al) and clause 17.2.2.1.1 10) c) iii) (TS 24.281 annex F.1.3): <end-to-end-security>, the
  // originator's request that the controlling function determine the preconfigured group whose security related
  // information protects the ad hoc group call (clause 17.4.2.2 11)).
  std::optional<bool> end_to_end_security;
  // TS 24.379 clauses 10.1.1.2.1.1 14) g) and 11.1.1.2.1.1 14A) D) (annex F.1.3, contentType with <mcpttBoolean>):
  // <remotely-initiated-call-request-ind>, a call placed for a remotely initiated call request.
  std::optional<bool> remotely_initiated_call_request;
  // TS 24.281 annex F.1.3 (<anyExt>): <preconfigured-group-id> (xs:anyURI), the preconfigured group whose security
  // information an end-to-end protected ad hoc group call uses (TS 24.281 clauses 22.2.2.1.2 step 8 and 22.4.2.1.1
  // step 4 c)); <partner-mcvideo-id> and <primary-mcvideo-id> (contentType), the MCVideo IDs of a migrating user in the
  // partner and primary MCVideo systems (e.g. TS 24.281 clause 6.3.3.1.25 step 5 c), ad hoc group call redirection);
  // for MCPTT <partner-mcptt-id> and <primary-mcptt-id> (TS 24.379 clause 6.3.3.1.26 5) c)).
  std::string preconfigured_group_id, partner_mcvideo_id, primary_mcvideo_id;
  // <anyExt><call-participants-criterias>: comma-separated ad hoc participant criteria.
  std::string participant_criteria;
  // TS 24.379 annex F.1.2 and F.1.3 (TS 24.281 annex F.1.2, <anyExt>, xs:nonNegativeInteger):
  // <user-requested-priority>, the application priority the MCPTT user requested (e.g. clauses 10.1.1.2.1.1 14) f),
  // 10.1.2.2.2.1 3) c) ii) E), 17.2.2.2.1 12) c) ii)), and <used-priority>, the one the controlling function uses
  // (clause 17.4.2.1.1 4) f), clause 17.4.2.2 2xx step 4 d)).
  std::optional<unsigned> user_requested_priority, used_priority;
  // Functional aliases (TS 24.379 clause 9A, <anyExt>): the caller's <functional-alias-URI>,
  // the <called-functional-alias-URI> and <call-to-functional-alias-ind>.
  std::string functional_alias, called_functional_alias;
  std::optional<bool> call_to_functional_alias;
  // Location (TS 24.379 clauses 6.3.2.4.1, 6.3.2.4.2 and 13.3.3.2, <anyExt>): <emergency-alert-area-ind>,
  // <group-geo-area-ind> (with <associated-group-id>), and the functional alias
  // whose users' location is requested (<location-of-functional-alias-URI>).
  std::optional<bool> emergency_alert_area, group_geo_area;
  std::string location_of_functional_alias;
  // <PrivateCallKMSURI> with its <uri-entry>: the KMS URI of the MCPTT ID (TS 24.379 clause 11.1.1.3.2 step 4a b iii).
  std::string private_call_kms_uri;
  // TS 24.379 annex F.1.3 w) and clause 11.1.1.2.1.1 14C) b) to e): the <forwarding-immediate-list> and
  // <forwarding-other-list> of a forwarded call (the immediate forwardings, and those on "no-answer" or
  // "manual-input", of the call so far), absent or as received (an empty list is kept as present). The controlling
  // function copies them into the INVITE to the called user (clause 6.3.3.1.2 step 11), whose client checks them
  // (clauses 11.1.1.2.1.2, 11.1.9.2.1 1A)).
  std::optional<std::vector<ForwardingEntry>> forwarding_immediate_list, forwarding_other_list;
  // TS 24.379 clause 6.3.3.1.24 5) c) i), ii) (TS 24.281 annex F.1.2, mcvideoIdListType): the
  // <adhoc-alert-participant-list> (every user of the ad hoc group emergency alert) and the
  // <adhoc-alert-participant-not-ack-list> (those that have not acknowledged it), mcpttIdListType: the MCPTT IDs
  // (<uri-entry>) of their <entry> elements, absent or as received.
  std::optional<std::vector<std::string>> adhoc_alert_participants, adhoc_alert_not_acknowledged;
  // TS 24.379 clause 6.3.3.3 and annex F.1.3 n) (TS 24.281 annex F.1.2): the <non-acknowledged-user> elements of the
  // SIP INFO request to the originator of an acknowledged group call that went ahead without all required members:
  // "the MCPTT IDs of invited members to a group call that have not sent a SIP 200 (OK) response", each a contentType
  // (<mcpttURI>).
  std::vector<std::string> non_acknowledged_users;
  // Plain-text <anyExt> elements of the private call services (TS 24.379
  // clauses 11.1.5 to 11.1.9), keyed by element name: request-type, response-type,
  // urgency-ind, time-of-request, notify-remote-user, ric-app-level-priority,
  // ric-commencement-mode, remotely-initiated-call-outcome, call-transfer-ind, transfer-call-outcome,
  // transfer-announced-ind, replaces-header-value,
  // call-forwarding-ind, forwarding-reason, forwarded-by-mcptt-id,
  // forwarding-target-id, forwarding-target-orig-id, forwarding-call-outcome.
  std::map<std::string, std::string> service;
};

//------------------------------------------------------------------------------
// TS 24.379 clause 9A.3.1.2: per-user functional alias information: the aliases a
// client requests to activate, refresh or deactivate, and the take-over flag.
struct FunctionalAliasRequest {
  std::string user_id, client_id, publish_id;
  std::vector<std::string> aliases;
  bool take_over = false;
  // MCData (TS 24.282 clause 22.3.1, urn:3gpp:ns:mcdataPresInfoFA:1.0) or MCVideo
  // (TS 24.281 clause 20.3.1, urn:3gpp:ns:mcvideoPresInfoFA:1.0) instead of MCPTT.
  bool mcdata = false, mcvideo = false;
};

//------------------------------------------------------------------------------
// TS 24.379 clause 9A.2.1.2 with the syntax of clause 9A.3.1.2 (TS 24.282 clause 22.3.1, TS 24.281 clause
// 20.3.1): writes a functional alias status change request.
std::string functional_alias_xml(const FunctionalAliasRequest &request);
//------------------------------------------------------------------------------
// TS 24.379 clause 9A.2.2.2.3 with the syntax of clause 9A.3.1.2: reads a functional alias status change request.
FunctionalAliasRequest parse_functional_alias(std::string_view xml);
//------------------------------------------------------------------------------
// Helper: true when a PIDF document carries the functional alias extension namespace.
bool is_functional_alias_pidf(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.379 clause 9A.3.1.2, TS 24.281 clause 20.3.1.2: the functional alias status in a NOTIFY:
// per-user information (entity the user, tuple id the client ID, one <functionalAlias
// functionalAliasID status> per alias) or per-functional alias information (entity the alias, one <functionalAlias
// user> per user that activated it). Between MCPTT servers (TS 24.379 clauses 9A.2.2.2.6, 9A.2.2.2.7 and
// 9A.2.2.3.3) the per-functional alias tuple id is the MCPTT ID it is about, and a user no longer active is a document
// without a tuple (an empty tuple id and no entries).
struct FunctionalAliasStatus {
  struct Entry {
    std::string alias, user, status; // status: activating, activated, deactivating, take-over-possible
    std::string expires;             // "expires" (xs:dateTime): the end of the activation (clause 9A.2.2.3.5 step 3a)
  };

  std::string entity, tuple_id, publish_id;
  bool per_alias = false;
  std::vector<Entry> entries;
  bool mcdata = false, mcvideo = false;
  // <take-over> in the <status> element: a take-over request (TS 24.379 clause 9A.2.2.2.6 NOTE 8).
  bool take_over = false;
};

//------------------------------------------------------------------------------
// TS 24.379 clause 9A.2.2.3.5 and clause 9A.2.1.3 with the syntax of clause 9A.3.1.2: writes a functional alias
// status notification or determination.
std::string functional_alias_status_xml(const FunctionalAliasStatus &status);
//------------------------------------------------------------------------------
// TS 24.379 clause 9A.3.1.2: reads a functional alias status notification or determination.
FunctionalAliasStatus parse_functional_alias_status(std::string_view xml);
//------------------------------------------------------------------------------
// TS 24.379 clause 9A.3.2.2 (RFC 4661): the application/simple-filter+xml body restricting a functional alias status
// subscription to one MCPTT ID (TS 24.379 clause 9A.2.2.2.7 step 8), and the MCPTT ID it names.
inline constexpr std::string_view simple_filter_mime = "application/simple-filter+xml";
std::string functional_alias_filter_xml(const std::string &user, bool mcdata = false, bool mcvideo = false);
std::string parse_functional_alias_filter(std::string_view xml);
//------------------------------------------------------------------------------
// TS 24.484 clause 8.3.2.1 item 11: granted rights of an MCPTT user profile document (TS 24.484 clause 8.3), or of
// an MCVideo or MCData one (TS 24.484 clauses 9.3 and 10.3): the names of the boolean elements set to true in
// the actions of its <cp:ruleset>, directly or in their <anyExt>, for client-side
// authorisation checks.
std::set<std::string> parse_profile_actions(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.484 clause 8.3.2.1 item 8 d) i) and clause 8.3.2.7 with TS 24.379 clause 6.2.8.3.9 1): the KMS URI of each
// private call target of an MCPTT user profile, by the <uri-entry> of its <PrivateCallURI> in <Common>/<PrivateCall>/
// <PrivateCallList>: the <PrivateCallKMSURI> in the <anyExt> of the target's <PrivateCallURI> when not empty, else
// the <PrivateCallKMSURI> in the <anyExt> of the <PrivateCallList>; empty when neither gives one (then the KMS of the
// initial configuration, clause 6.2.8.3.9 1)b)).
std::map<std::string, std::string> parse_profile_private_call_kms(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.484 clause 9.3: the MCVideo user profile document as the MCVideo client
// reads it: its identity and index, private call targets, groups and granted rights.
struct McvideoProfile {
  std::string user_id;
  unsigned profile_index = 1;
  std::vector<std::string> private_call_targets, groups;
  // TS 24.484 clause 9.3.2.1 item 8 d) and TS 24.281 clause 6.2.8.3.9: the <uri-entry> of the <PrivateCallKMSURI> of
  // each <PrivateCallOnNetwork> entry, by its <PrivateCallURI> (empty when the entry is empty or absent).
  std::map<std::string, std::string> private_call_kms;
  std::set<std::string> actions;
  // TS 24.484 clause 9.3.2.1 item 10 (the <FunctionalAliasList> of <OnNetwork>): a functional alias the user may
  // activate, with the location criteria of its <anyExt> (<LocationCriteriaForActivation>,
  // <LocationCriteriaForDeactivation>: areas whose entry or exit triggers the change, TS 24.281 clause 20.2.1.4) and
  // <manual-deactivation-not-allowed-if-location-criteria-met> (TS 24.281 clause 20.2.1.2).
  struct FunctionalAlias {
    std::string alias;
    std::vector<location::Area> activate_on_entry, activate_on_exit, deactivate_on_entry, deactivate_on_exit;
    bool manual_deactivation_locked = false;
    bool has_location_criteria() const {
      return !activate_on_entry.empty() || !activate_on_exit.empty() || !deactivate_on_entry.empty() ||
             !deactivate_on_exit.empty();
    }
  };
  std::vector<FunctionalAlias> functional_aliases;
  // TS 24.484 clause 9.3.2.3 (EntryType): an <entry> naming the target of a priority request, with its "entry-info"
  // (UseCurrentlySelectedGroup, DedicatedGroup, UsePreConfigured or LocallyDetermined) and its <uri-entry>; present is
  // false when the profile has no such element.
  struct TargetEntry {
    bool present = false;
    std::string entry_info, uri;
  };
  // TS 24.484 clause 9.3.2.1 item 8 e) with TS 24.281 clauses 6.2.8.1.6 and 6.2.8.1.8: the <entry> of
  // <MCVideo-group-call>/<EmergencyCall>/<MCVideoGroupInitiation>, of <MCVideo-group-call>/<ImminentPerilCall>/
  // <MCVideoGroupInitiation> and of <MCVideo-group-call>/<EmergencyAlert>.
  TargetEntry emergency_group_initiation, imminent_group_initiation, group_emergency_alert;
  // TS 24.484 clause 9.3.2.1 item 8 d) ii) and item 9 f) with TS 24.281 clauses 6.2.8.3.1.1 and 6.2.8.3.1.3: the
  // <entry> of <PrivateCall>/<EmergencyCall>/<MCVideoPrivateRecipient> and of <OnNetwork>/<PrivateEmergencyAlert>.
  TargetEntry emergency_private_recipient, private_emergency_alert;
  // TS 24.484 clause 9.3.2.1 item 8 e) v): the <Priority> of <MCVideo-group-call> (0 to 255, schema PriorityType;
  // TS 24.483 clause 13.2.38G6), the user's configured priority that TS 24.581 clauses 14.2.3 and 14.2.6 base the
  // "mc_priority" and "mc_reception_priority" of the client's offers on; 0 (the default priority, TS 24.581 clauses
  // 9.2.3.2 and 9.2.3.19) when absent.
  unsigned group_call_priority = 0;
};

//------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.1: reads an MCVideo user profile.
McvideoProfile parse_mcvideo_profile(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.484 clause 8.3.2.3: a GeographicalAreaChangeType: the areas whose entry or exit meets a criterion. An area
// whose <anyExt> carries a <Speed> or a <Heading> condition is counted in `constrained` and left out: the client has
// no speed or heading to evaluate it with, so such a criterion is never met.
struct ProfileAreaChange {
  std::vector<location::Area> enter, exit;
  unsigned constrained = 0;

  bool empty() const { return enter.empty() && exit.empty(); }
};

//------------------------------------------------------------------------------
// TS 24.484 clause 8.3.2.1 item 10 e) and f) and clause 8.3.2.7 with TS 24.379 clause 9.2.1.7.2: a <RulesForAffiliation>
// (affiliate) or <RulesForDeaffiliation> rule of an <MCPTTGroupInfo> <entry>: its <ListOfLocationCriteria> and the
// functional aliases of its <ListOfActiveFunctionalAliasCriteria>.
struct McpttAffiliationRule {
  std::string group;
  bool affiliate = true;
  ProfileAreaChange location;
  std::vector<std::string> aliases;
};

//------------------------------------------------------------------------------
// TS 24.484 clause 8.3.2.1 item 10 with TS 24.379 clauses 9A.2.1.4, 9.2.1.7.2 and 9.2.1.2: the location and affiliation
// rules of an MCPTT user profile: the functional aliases of <FunctionalAliasList> with their location criteria, the
// affiliation rules of the <MCPTTGroupInfo> entries, and the groups whose entry sets
// <manual-deaffiliation-not-allowed-if-affiliation-rules-are-met>.
struct McpttProfileRules {
  std::vector<McvideoProfile::FunctionalAlias> functional_aliases;
  std::vector<McpttAffiliationRule> affiliation_rules;
  std::set<std::string> manual_deaffiliation_locked;
};

McpttProfileRules parse_mcptt_profile_rules(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.484 clause 10.3.2.1 items 9 b vii and 9 i ii with TS 24.282 clauses 22.2.1.4, 8.2.6.2 and 8.2.2: the same rules
// of an MCData user profile (the functional aliases of its <FunctionalAliasList>, the affiliation rules of its
// <MCDataGroupInfo> elements).
McpttProfileRules parse_mcdata_profile_rules(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.1 items 9 b vi and 9 h i with TS 24.281 clauses 20.2.1.4, 8.2.1.7.2 and 8.2.1.2: the same
// rules of an MCVideo user profile (the functional aliases of its <FunctionalAliasList>, the affiliation rules of its
// <MCVideoGroupInfo> elements).
McpttProfileRules parse_mcvideo_profile_rules(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.481 clauses 7.2.4.2 and 7.2.8 with TS 24.379 clause 9.2.1.7.3: the <permitted-geographic-area> and the
// <mandatory-geographic-area> of a group document's <list-service> (each a union of polygons and ellipsoid arcs; empty
// when absent).
struct GroupGeographicAreas {
  std::vector<location::Area> permitted, mandatory;
};

GroupGeographicAreas parse_group_geographic_areas(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.484 clause 10.3: the MCData user profile document as the MCData client
// reads it: its identity and index and its granted rights.
struct McdataProfile {
  std::string user_id;
  unsigned profile_index = 1;
  std::set<std::string> actions;
  // TS 24.484 clause 10.3.2.1 item 8 j i (TS 24.282 clauses 6.2.8.3.9 and 11.1 1A)): the <MCData-ID> of each
  // <One-to-One-CommunicationListEntry> of <Common>/<One-to-One-Communication>, with its <MCData-ID-KMSURI> ("" when
  // empty or absent).
  std::map<std::string, std::string> one_to_one_kms;
  // TS 24.484 clause 10.3.2.1 (EntryType of clause 9.3.2.3): the <entry> of <Common>/<GroupEmergencyAlert>: its
  // "entry-info" ("DedicatedGroup", "UseCurrentlySelectedGroup") and <uri-entry> (TS 24.282 clause 6.2.8.1.6).
  std::string group_alert_entry_info, group_alert_uri;
  // TS 24.484 clause 10.3.2.1 item 11 b xx H) (schema MCDataGroupCallType of clause 10.3.2.3): the <entry> of
  // <MCDataGroupInitiation> of the <EmergencyCall> and of the <ImminentPerilCall> of the <MCData-group-call> in the
  // <anyExt> of the ruleset's <actions>: "entry-info" and <uri-entry> (TS 24.282 clause 6.2.8.1.8 1)a), 1)b));
  // "" when absent.
  // TS 24.484 clause 10.3.2.1 item 9 h: the <entry> of <OnNetwork>/<One-To-One-EmergencyAlert> (TS 24.282 clause
  // 6.2.8.3.1.3 2)): "entry-info" ("UsePreConfigured", "LocallyDetermined") and <uri-entry>; "" when absent.
  std::string one_to_one_alert_entry_info, one_to_one_alert_uri;
  std::string emergency_group_entry_info, emergency_group_uri;
  std::string imminent_group_entry_info, imminent_group_uri;
  // TS 24.484 clause 10.3.2.1 item 9 i: <MCDataContentServerURI> of <OnNetwork> (its <anyExt>), the absolute URI of the
  // media storage function of the MCData content server (TS 24.282 clause 10.2.2.1); "" when absent.
  std::string content_server_uri;
};

//------------------------------------------------------------------------------
// TS 24.484 clause 10.3.2.1: reads an MCData user profile.
McdataProfile parse_mcdata_profile(std::string_view xml);
//------------------------------------------------------------------------------
// TS 24.484 clause 8.3.2.1 item 4 and clause 9.3.2.1 item 4: the "user-profile-index" of an MCPTT or MCVideo user
// profile; 1 when absent.
unsigned parse_profile_index(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.484 clauses 8.4.2.1 items 9 to 11, 9.4.2.1 and 10.4.2.1 item 4 (in the <anyExt> of <on-network>): the
// Resource-Priority header field values of an MCPTT, MCVideo or MCData service configuration document, by level
// ("emergency", "imminent", "normal"), each "<namespace>.<priority>" (RFC 4412 with RFC 8101).
std::map<std::string, std::string> parse_service_resource_priorities(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.484 clauses 8.4.2.1, 9.4.2.1 and 10.4.2.1: the signalling protection of a service configuration document,
// each true when its element is "true" or absent (TS 24.379 clauses 6.6.2.3 and 6.6.3.3): confidentiality and
// integrity protection between the clients and the server (<signalling-protection>), protection of the signalling
// between servers (<allow-signalling-protection>) and of the floor or transmission control signalling between
// servers (<allow-floor-control-protection>, <allow-transmission-control-protection>; MCData has none: true).
struct ServiceProtection {
  bool confidentiality = true, integrity = true, between_servers = true, between_servers_control = true;
};

ServiceProtection parse_service_protection(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.484 clauses 8.4.2.1 (MCPTT) and 9.4.2.1 item c (MCVideo): the <adhoc-group-call> of the <anyExt> of
// <on-network>: whether the system supports ad hoc group calls (<allow-adhoc-group-call-support>; the element absent,
// it does not, clause 9.4.2.6) and <max-no-participants>; for MCData clause 10.4.2.1, <adhoc-group-data-comn> with
// <allow-adhoc-group-data-comn-support> (TS 24.282 clause 24.2.2.1.1).
struct ServiceAdhoc {
  bool supported = false;
  unsigned max_participants = 0;
};

ServiceAdhoc parse_service_adhoc(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.484 clause 10.4.2.1 item 2 (MCData): the <tx-and-rx-control> of <on-network>: <max-data-size-sds-bytes>,
// <max-payload-size-sds-cplane-bytes>, <max-data-size-fd-bytes> and <max-data-size-auto-recv-bytes>; an absent element
// is no limit (TS 24.282 clause 9.2.1.1 2): without <max-payload-size-sds-cplane-bytes> a standalone SDS goes over
// the signalling plane).
struct McDataTxRxLimits {
  std::optional<std::uint64_t> max_data_size_sds, max_payload_size_sds_cplane, max_data_size_fd,
      max_data_size_auto_recv;
  // TS 24.484 clause 10.4.2.1: <file-availability> of <on-network>: <default-file-availability> and
  // <max-file-availability>, in seconds (TS 24.282 clause 10.2.4.4.2 step 9); absent when the document has none.
  std::optional<std::uint64_t> default_file_availability, max_file_availability;
};

McDataTxRxLimits parse_mcdata_tx_limits(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.484 clause 8.4.2.1 (MCPTT) with the semantics of clause 8.4.2.7: the floor control values of <on-network>:
// <transmit-time>/<time-limit> (T2, 30 s when absent), <floor-control-queue> (queueing when present) and its
// <depth> (1 when absent), the timers and counters of <fc-timers-counters> by their TS 24.380 names ("t1", ...,
// "c56"; timers in milliseconds), and <max-immediate-forwardings> of the <anyExt> (item 46; 1 when absent).
struct ServiceFloorControl {
  std::uint64_t time_limit_ms = 30000;
  bool queue = false;
  unsigned queue_depth = 1;
  std::map<std::string, std::uint64_t> timers_counters;
  unsigned max_immediate_forwardings = 1;
};

ServiceFloorControl parse_service_floor_control(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.484 clause 10.4.2.1 items e) and f) (MCData) with clause 10.4.2.6: <file-availability>, in seconds; without
// <max-file-availability> "there is no limit imposed on file availability time" (no value).
struct McDataFileAvailability {
  std::uint64_t default_s = 0;
  std::optional<std::uint64_t> max_s;
};

McDataFileAvailability parse_mcdata_file_availability(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.484 clause 7.2.2.1 item 4 and clause 7.2.2.7 item 5 (TS 24.483 clause 8.2.9 GMSURI): the <GMS-URI> of the
// <on-network> element of an MCS UE initial configuration document, "the public service identity for performing
// subscription proxy function of the GMS".
std::string parse_initial_gms_uri(std::string_view xml);

// RFC 3680 section 5: a registration information document (application/reginfo+xml) of the reg event package (TS
// 24.229 clauses 5.1.1.3, 5.1.1.5A and 5.1.1.7): its version, whether it is the full state, and per registration its
// address-of-record and state with its contacts (state, event, expires when given, URI, and the id, callid and cseq
// that identify the registration of the binding). RFC 3680 section 5.4: the version is an xs:nonNegativeInteger,
// without an upper bound, held as its canonical decimal digits (no leading zeros); expires and cseq are
// xs:unsignedLong. RFC 3680 section 5.1: the contact's id identifies the binding across notifications; callid, when
// present, "contains the current Call-ID which the UA used to register this contact", and cseq "the last CSeq value
// used to register this contact", which tells a UE's own binding from an earlier one at the same contact address (TS 24.229 clauses 5.1.1.5A and 5.1.1.7:
// the contact "that the UE registered", "belonging to this UE"). Empty and absent when the document has none.
struct RegInfo {
  struct Contact {
    std::string uri, state, event, id, callid;
    std::optional<std::uint64_t> expires, cseq;
  };
  struct Registration {
    std::string aor, state;
    std::vector<Contact> contacts;
  };
  std::string version = "0";
  bool full = true;
  std::vector<Registration> registrations;
};
RegInfo parse_reginfo(std::string_view xml);
// RFC 3680 section 5.2: the order of two reginfo versions (canonical decimal digits, RegInfo::version): negative when
// a comes before b, 0 when equal, positive when after.
int compare_reginfo_version(std::string_view a, std::string_view b);
// RFC 3680 section 5.2: whether received is "more than one higher than the local version".
bool reginfo_version_gap(std::string_view local, std::string_view received);
//------------------------------------------------------------------------------
// TS 24.229 clause 5.4.1.7: the registrations a third-party REGISTER with Expires 0 (a deregistration) ends, from its
// message/sip body (the fragment of the REGISTER it reports). A network-initiated deregistration (clause 5.4.1.5)
// carries the SIP core's reg event document (application/reginfo+xml, RFC 3680) with the ended contacts: the Call-IDs
// of the REGISTERs behind them (the callid of each terminated <contact>, RFC 3680 section 5.1). A user-initiated one
// carries the UE's REGISTER, which names no ended registration: empty, as for a fragment that cannot be read.
std::vector<std::string> deregistered_call_ids(std::string_view fragment);
// TS 24.379, TS 24.281 and TS 24.282 clause 7.3.2 with TS 24.229 clause 5.4.1.7: whether a deregistration that ends
// the registrations ended_call_ids (deregistered_call_ids) ends the binding made from the REGISTER with the Call-ID
// registration_call_id: the binding of a registration the deregistration does not name is a newer one (the UE
// registered again before the server got the deregistration of its old registration) and stays. A deregistration
// that names none, or a binding whose registration is not known, ends it.
bool deregistration_ends_binding(const std::vector<std::string> &ended_call_ids, std::string_view registration_call_id);
//------------------------------------------------------------------------------
// TS 24.484 clause 7.2.2.1 item 3 and clause 7.2.2.7 item 4 c), g) (TS 24.483 clauses 8.2.41B, 8.2.44B): the home HTTP
// proxy of <App-Server-Info> (<http-proxy>, empty when the document names none) and whether its TLS tunnel uses
// mutual authentication (<tls-tunnel-auth-method>/<mutual-authentication>; false: one-way, based on the proxy's
// certificate).
struct InitialHttpProxy {
  std::string uri;
  bool mutual = false;
};
InitialHttpProxy parse_initial_http_proxy(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.484 clause 7.2.2.1 item 3 f) (TS 24.483 clause 8.2.44 KMS): the <kms> of <App-Server-Info>, "the URI used to
// contact the key management server"; the element is mandatory, its value empty when the document names none.
std::string parse_initial_kms(std::string_view xml);
//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.4.2: <preconfigured-group-use-only> of a group document (<list-service>): calls on
// the group are not allowed (TS 24.379 clause 10.1.5.2.1 step 1A, warning 167 of TS 24.379 table 4.4.2-2).
bool group_preconfigured_use_only(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.4.2: the floor control settings of an MCPTT group document's <list-service>:
// <mcptt-on-network-audio-cut-in> (false when absent), <multi-talker-control> (false when absent),
// <max-number-simultaneous-talkers> (1 when absent), <audio-mixing-entity> ("UE" or "NW"; absent, or another value:
// "NW", table 7.2.2-1), and the <entry> URIs of the members with <multi-talker-allowed>.
struct GroupFloorSettings {
  bool audio_cut_in = false;
  bool multi_talker = false;
  std::uint64_t max_talkers = 1;
  std::string mixing_entity = "NW";
  std::vector<std::string> multi_talker_allowed;
};

GroupFloorSettings parse_group_floor_settings(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2 with TS 24.282 clause 11.1 5), 10) and 9.2.2.2.1 3)a): the SDS elements of an MCData group
// document's <list-service>: <mcdata-allow-short-data-service> (false when absent), <mcdata-on-network-max-data-size-
// for-SDS> (no limit when absent) and <preconfigured-group-use-only>.
struct McdataGroupSds {
  bool allow_sds = false;
  std::optional<std::uint64_t> max_sds_bytes;
  bool preconfigured_use_only = false;
  // FD (TS 24.282 clause 10.1, 11.1 step 6): <mcdata-allow-file-distribution> (an absent element allows, as TS 24.282
  // clauses 10.2.1.3.4 and 10.2.4.4.2 test it "set to "false""), <mcdata-on-network-max-data-size-for-FD>
  bool allow_fd = true;
  std::optional<std::uint64_t> max_fd_bytes;
};

McdataGroupSds parse_mcdata_group_sds(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.4.2: the <constituent-MCPTT-group-ID>s of a temporary group's <on-network-temporary> (empty
// for another group), and the "temporary-MCPTT-group-ID" of each <on-network-regrouped> of a constituent group.
std::vector<std::string> group_temporary_constituents(std::string_view xml);
std::vector<std::string> group_regrouped_tgis(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.481 clauses 7.2.2 and 7.2.12.1 with RFC 4745 sections 7 and 10: whether a group document grants a boolean
// action of its <ruleset> (an element of mcpttGroupInfo, e.g. "mcvideo-allow-emergency-alert") to a user, one of whose
// identities is given: true when a rule whose conditions match the user (no conditions, an <identity> <one> of the
// user, or <is-list-member> with the user an <entry> of the <list>, by its "uri" or its <mcvideo-mcvideo-id> or
// <mcdata-mcdata-id>) has the action "true" (boolean permissions combine by OR, RFC 4745 section 10.2).
bool group_document_allows(std::string_view xml, std::string_view action, const std::vector<std::string> &identities);

//------------------------------------------------------------------------------
// TS 24.282 clause 14.2.1 with TS 24.481 clause 7.2.4.2: <mcdata-allow-enhanced-status> and the operational values of
// <mcdata-enhanced-status-operational-values> in a group document, by "id".
struct EnhancedStatusValues {
  bool allowed = false;
  std::vector<std::pair<std::string, std::string>> values; // id, operational value
};

//------------------------------------------------------------------------------
// TS 24.282 clause 14.2.1: reads the enhanced status values of a group document.
EnhancedStatusValues group_enhanced_status(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.379 clause 9.3.1.2: the affiliation PIDF of one client, its groups and their status.
struct Affiliation {
  std::string user_id, client_id, publication_id;
  std::vector<std::string> groups;
  std::vector<std::string> statuses;
  // MCData affiliation (TS 24.282 clause 8.4.1, urn:3gpp:ns:mcdataPresInfo:1.0) or
  // MCVideo affiliation (TS 24.281 clause 8.3.1, urn:3gpp:ns:mcvideoPresInfo:1.0)
  // instead of MCPTT (urn:3gpp:ns:mcpttPresInfo:1.0); at most one is set.
  bool mcdata = false;
  bool mcvideo = false;
};

//------------------------------------------------------------------------------
// TS 24.379 clause 9.3.1.2 (TS 24.281 clause 8.3.1.2): the PIDF indicating per-group affiliation information of one
// user, as an MC server sends it to the server owning the group (TS 24.379 clause 9.2.2.2.6): the group, the user,
// the clients at which the user is interested in the group and the p-id of the publication.
struct GroupAffiliation {
  std::string group_id, user_id, publication_id;
  std::vector<std::string> clients;
  // MCVideo (urn:3gpp:ns:mcvideoPresInfo:1.0) or MCData (TS 24.282 clause 8.4.1, urn:3gpp:ns:mcdataPresInfo:1.0)
  // instead of MCPTT (urn:3gpp:ns:mcpttPresInfo:1.0).
  bool mcvideo = false, mcdata = false;
};

//------------------------------------------------------------------------------
// RFC 2046 section 5.1: one part of a multipart body, its content type, body and Content-ID.
struct BodyPart {
  std::string content_type, body;
  // The Content-ID of the part (RFC 2045), without angle brackets: the target of a
  // cid URL, such as a signature's reference (TS 24.379 clause 6.6.3.1).
  std::string content_id = {};
  // The Content-Disposition of the part (RFC 3261 section 20.11), such as "render" for the SDP of an MBMS bearer
  // announcement (TS 24.379 clause 14.2.2.2 step 5 a).
  std::string content_disposition = {};
};

//------------------------------------------------------------------------------
// RFC 4575 with TS 24.379 clause 10.1.3.6.1.2: a <user> of a conference-info document, its endpoint, status and
// functional alias.
struct ConferenceUser {
  std::string user_id, endpoint_uri, status = "connected", functional_alias;
  // RFC 4575 section 5.6: the user's "state" in a partial notification ("full", "partial" or "deleted"); a deleted
  // user may carry no <endpoint>.
  std::string state;
};

//------------------------------------------------------------------------------
// RFC 4575 with TS 24.379 clause 10.1.3.6.1.2 (TS 24.281 clause 9.2.3.6.1): a conference-info document.
struct ConferenceInfo {
  // TS 24.379 uses group_id as conference-info@entity. session_uri is the
  // optional RFC 4575 conf-uris participation URI, not the entity attribute.
  std::string session_uri, group_id;
  std::uint32_t version = 0;
  bool full = true, deleted = false;
  // An MCVideo document: its <functional-alias> is in the MCVideo extension namespace (TS 24.281 clause 9.2.3.6.1.2).
  bool mcvideo = false;
  std::vector<ConferenceUser> users;
};

//------------------------------------------------------------------------------
// RFC 4575 with TS 24.379 clause 10.1.3.6.1.2: writes a conference-info document (full, partial or deleted).
std::string conference_info_xml(const ConferenceInfo &info);
//------------------------------------------------------------------------------
// RFC 4575 with TS 24.379 clause 10.1.3.6.1.2: reads a conference-info document.
ConferenceInfo parse_conference_info(std::string_view xml);
//------------------------------------------------------------------------------
// TS 24.380 clause 14 and TS 24.581 clauses 12 and 14: the media plane control channel of a call's "m=application"
// section: MCPTT floor control ("udp MCPTT") or MCVideo transmission control ("udp MCVideo"); or none, for an MCVideo
// private call without transmission control (TS 24.281 clause 10.2.3), which has audio
// and video only, or an MCPTT private call without floor control (TS 24.379
// clause 11.1.2), which has audio only.
enum class MediaControl { floor, transmission, none };

//------------------------------------------------------------------------------
// TS 24.281 clause 6.2.1 step 3: the "m=video" section of an MCVideo call: H.264 of
// TS 26.281 clause 4, RTP payload format of IETF RFC 6184.
struct VideoMedia {
  std::uint16_t port = 0, rtcp_port = 0;
  std::uint8_t payload_type = 97;
  std::uint32_t ssrc = 0;
  // RFC 6184 section 8.1: profile_idc, constraint flags and level_idc in hex. The default
  // is Constrained Baseline Profile Level 3.1, what the OpenH264 encoder sends
  // (include/mcx/video.hpp); TS 26.281 clause 4.1.1 recommends Constrained High Profile.
  std::string profile_level_id = "42e01f";
  unsigned packetization_mode = 1;
  std::string direction = "sendrecv";
};

//------------------------------------------------------------------------------
// RFC 8839 section 5.1 (RFC 8445 section 5.1): one ICE candidate of an SDP media section, its "a=candidate" line.
struct IceCandidate {
  std::string foundation;    // 1 to 32 ice-char
  unsigned component = 1;    // 1 to 256: RTP 1 and RTCP 2 for the audio, 1 for the media plane control channel
  std::string transport = "UDP";
  std::uint32_t priority = 0;
  std::string address;       // connection-address: IPv4, IPv6 or FQDN
  std::uint16_t port = 0;
  std::string type = "host"; // "host", "srflx", "prflx", "relay" or an extension
  std::string related_address;
  std::uint16_t related_port = 0;

  bool operator==(const IceCandidate &) const = default;
};

//------------------------------------------------------------------------------
// RFC 8839 sections 5.1 and 5.3 to 5.6 with TS 24.379 clauses 8.2.1 step 9 and 8.2.2 step 9 e: the ICE attributes of
// the SDP of a pre-established session: one set of credentials (written at session level; a media-level set must be
// the same for both sections here), "ice-lite", the "ice-options" tags (RFC 8445 agents give "ice2", RFC 8839
// section 5.6), and the candidates of the "m=audio" and "m=application" sections (TS 37.579-1 table 5.5.3.1.1-1,
// condition PRE_ESTABLISHED_SESSION).
struct IceDescription {
  std::string ufrag, pwd;
  bool lite = false;
  std::vector<std::string> options;
  std::vector<IceCandidate> audio, control;

  bool operator==(const IceDescription &) const = default;
};

//------------------------------------------------------------------------------
// RFC 8839 section 5.1: writes the value of an "a=candidate" attribute (without "candidate:"); throws on a field
// outside the grammar.
std::string ice_candidate_value(const IceCandidate &candidate);
//------------------------------------------------------------------------------
// RFC 8839 section 5.1: reads the value of an "a=candidate" attribute (without "candidate:"); extension attributes
// are ignored; throws on a malformed candidate.
IceCandidate parse_ice_candidate(std::string_view value);

//------------------------------------------------------------------------------
// TS 24.379 clause 6.2.1 and clause 6.2.2, TS 24.380 clause 14 (MCPTT), TS 24.281 clause 6.2.1 and TS 24.581
// clause 14 (MCVideo): the media of an SDP offer or answer: audio, video, and the floor or transmission control
// channel.
struct MediaDescription {
  MediaControl control = MediaControl::floor;
  std::optional<VideoMedia> video; // MCVideo only
  // MCVideo transmission control (TS 24.581 clause 12.1.2): mc_granted, and the
  // mc_audio_ssrc and mc_video_ssrc an answer grants to the offerer. MCPTT floor control (TS 24.380 clauses 14.3.6
  // and 14.4): granted_audio_ssrc is the "mc_ssrc" an answer returns for an implicit floor request.
  bool granted = false;
  std::uint32_t granted_audio_ssrc = 0, granted_video_ssrc = 0;
  std::string address, floor_address;
  std::uint16_t audio_port = 0, rtcp_port = 0, floor_port = 0;
  std::uint8_t payload_type = 96;
  std::uint32_t floor_ssrc = 0, audio_ssrc = 0;
  bool octet_aligned = false, protected_media = false, queueing = false;
  bool implicit_request = false;
  // RFC 4867 section 8.1 "mode-set" of the AMR-WB format: the codec modes (0 to 8) the peer accepts; empty when the
  // peer gives none (every mode). TS 26.179 clause 4.1.3: support all modes, offer no particular mode set.
  std::vector<std::uint8_t> mode_set;
  // Audio direction attribute (RFC 4566): "sendrecv", or "sendonly"/"recvonly"
  // in an ambient listening call (TS 24.379 clause 6.2.1 step 2c).
  std::string direction = "sendrecv";
  // TS 24.380 clause 14 / TS 24.581 clause 14: "mc_priority" of the media plane control channel.
  std::optional<std::uint8_t> floor_priority;
  // TS 24.581 clauses 12.1.2.2, 14.2.6 and 14.3.6: "mc_reception_priority" of the MCVideo transmission control
  // channel, the maximum reception priority of the offerer's Receive Media Requests (MCVideo only).
  std::optional<std::uint8_t> reception_priority;
  // RFC 4567 "a=key-mgmt:mikey": the base64 MIKEY-SAKKE I_MESSAGE carrying a PCK
  // (TS 24.379 clause 11.1.1.2.1.1 step 11; in the answer of a first-to-answer call).
  std::string key_mgmt;
  // TS 24.379 clauses 4.9, 8.2.1 step 9 and 8.2.2 step 9 e: the ICE attributes of a pre-established session's SDP
  // (RFC 8839); absent elsewhere. MCPTT only.
  std::optional<IceDescription> ice;
  // RFC 3264 section 8.2: with control none, an "m=application 0 udp MCPTT" line keeps the place of the media-floor
  // control stream a pre-established session negotiated, for a call over it without floor control (TS 24.379 clause
  // 11.1.3.1.2, TS 24.380 clause 9.3.2.3.3 NOTE 1): the stream removed for the call, not the session.
  bool control_removed = false;
  // TS 24.380 clauses 14.2.6 and 14.3.7 (TS 24.379 clause 11.1.2): "mc_no_floor_ctrl" of the media plane control
  // channel: a private or first-to-answer call (or a pre-established session for one) without floor control. With it
  // the floor control related fmtp attributes are neither written nor kept from a received SDP (14.3.7: "Shall
  // discard"); "mc_floor_ssrc" identifies the channel and stays. MCPTT only.
  bool no_floor_control = false;
};

//------------------------------------------------------------------------------
// A pre-established session's negotiated media after an offer or answer that removed its media-floor control stream
// for a call without floor control (MediaDescription::control_removed): the session keeps the control channel it had
// (`previous`), which carries the pre-established session call control (TS 24.380 clause 8.3) and the next call's
// floor control.
MediaDescription session_media_keeping_control(const MediaDescription &negotiated,
                                               const std::optional<MediaDescription> &previous);

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.2.1.4 step 8 with clause 6.3.2.1.1.2: the SDP offer of the INVITE the participating function
// sends on a "SIP REFER request for a pre-established session" of a private (or first-to-answer, ambient listening)
// call: the session's negotiated media (`session`, 8 a)) with the offer of the REFER entry's hname "body" (`entry`,
// 8 b)), the implicit floor request of clause 6.4 (steps 9 and 10: the entry offer's, without one the session's,
// `session_implicit`), no ICE attributes. Clause 11.1.2.3.1: an entry offer without a media-level section for media
// plane control, or with "mc_no_floor_ctrl" (TS 24.380 clause 14), asks for a call without floor control; the INVITE's
// offer then has no media-floor control section (clause 11.1.2.4.2: how the controlling function knows the call), so
// none of the floor control fmtp attributes the session negotiated (clause 6.3.2.1.1.2 4): only "if any media plane
// control channel is offered"), and the entry's speech SSRC (clause 11.1.3.1.2).
MediaDescription pre_session_call_offer(const MediaDescription &session, const std::optional<MediaDescription> &entry,
                                        bool session_implicit);

//------------------------------------------------------------------------------
// TS 24.380 clause 14.2.7: this endpoint's media for an SDP offer: "mc_floor_ssrc" (floor_ssrc) of the MCPTT media
// plane control channel only "if multiplexing is supported" ([multiplexing]); a channel without it is written without
// the parameter (floor_ssrc 0). MCVideo transmission control (TS 24.581 clause 14.2.7) and media without a control
// channel are left as they are.
MediaDescription floor_offer_media(MediaDescription local, bool multiplexing);

//------------------------------------------------------------------------------
// TS 24.380 clause 14.3.8: this endpoint's media for the SDP answer to [offer]: "mc_floor_ssrc" only "if [...] the
// "mc_floor_ssrc" fmtp attribute was received in the SDP offer"; otherwise the MCPTT media plane control channel is
// answered without it (floor_ssrc 0).
MediaDescription floor_answer_media(MediaDescription local, const MediaDescription &offer);

//------------------------------------------------------------------------------
// TS 24.380 clause 14.4: the SDP answer to an offer of this endpoint ([offered]) as it is processed: a "mc_floor_ssrc"
// in the answer to an offer without one is a parameter "not present in the associated offer", discarded (floor_ssrc
// 0).
MediaDescription floor_answer_received(MediaDescription answer, const MediaDescription &offered);

//------------------------------------------------------------------------------
// TS 24.282 clause 9.2.3.2 and clause 10.2.5.2, TS 24.582: the MCData media plane offers and answers an
// "m=message" section carrying MSRP. The MCPTT MediaDescription above
// describes audio and floor control, so file and short data streams have their own.
struct MsrpMedia {
  std::string address, path;     // "a=path" holds one MSRP URI
  std::string setup = "actpass"; // "actpass" in an offer, "active" or "passive" in an answer
  std::string direction = "sendonly";
  std::uint16_t port = 0;
  std::vector<std::string> accept_types;
  bool secure = false; // "TCP/TLS/MSRP"
  // RFC 8122 section 5 (RFC 4975 section 14.4): "a=fingerprint", the certificate of a "TCP/TLS/MSRP" endpoint
  // ("sha-256 AB:CD:..."), at the session or the media level.
  std::string fingerprint;
  // RFC 5547 attributes of a file transfer (TS 24.282 clause 10.2.5.2.1 step 1g).
  std::string file_selector, file_date, file_description;
  // RFC 5547 clause 8.2.1: the offerer's "a=file-transfer-id" (the answer repeats it, clause 8.2.2).
  std::string file_transfer_id;
  // RFC 4567 "a=key-mgmt:mikey": the PCK of a one-to-one communication
  // (TS 24.282 clause 9.2.3.2.1 step 2, clause 9.2.4.2.1 step 2, clause 10.2.5.2.1 step 2).
  std::string key_mgmt;
};

//------------------------------------------------------------------------------
// TS 24.282 clause 9.2.3.2.1 and clause 10.2.5.2.1 with TS 24.582: writes the MCData SDP, an "m=message" section
// carrying MSRP.
std::string msrp_sdp(const MsrpMedia &media, std::uint64_t session_id);
//------------------------------------------------------------------------------
// TS 24.282 clause 9.2.3.2.1 and clause 10.2.5.2.1 with TS 24.582: reads the MCData SDP.
MsrpMedia parse_msrp_sdp(std::string_view sdp);

//------------------------------------------------------------------------------
// Helper: escapes text for an XML attribute or element.
std::string xml_escape(std::string_view value);
//------------------------------------------------------------------------------
// TS 24.379 annex F.1.2 and TS 24.281 annex F.1.2: the MC service information document of a service:
// <mcpttinfo> or <mcvideoinfo>, carried in McpttInfo for either.
std::string service_info_xml(const McpttInfo &info, const ServiceProfile &service);
//------------------------------------------------------------------------------
// TS 24.379 annex F.1.2 and TS 24.281 annex F.1.2: reads an <mcpttinfo> or <mcvideoinfo> document.
McpttInfo parse_service_info(std::string_view xml, const ServiceProfile &service);
//------------------------------------------------------------------------------
// TS 24.379 annex F.1.2: writes the <mcpttinfo> document.
std::string mcptt_info_xml(const McpttInfo &info);
//------------------------------------------------------------------------------
// TS 24.379 clauses 6.3.2.1.3, 10.1.1.3.1.1 step 5 and 10.1.3.3 step 5 (TS 24.281 likewise): the <mcptt-Params> (or
// <mcvideo-Params>) of a service information document with its <mcptt-calling-user-id> set to the MC service ID, the
// other elements as they are.
std::string service_info_with_calling_user(std::string_view xml, const std::string &id, const ServiceProfile &service);
//------------------------------------------------------------------------------
// TS 24.379 annex F.1.2: reads an <mcpttinfo> document.
McpttInfo parse_mcptt_info(std::string_view xml);
//------------------------------------------------------------------------------
// TS 24.379 clauses 7.3.3 and 7.3.4 (TS 24.281, TS 24.282 likewise): the names of the elements of the <prefix>-Params
// of a service information document of the service, protected or not (e.g. "mcptt-access-token").
std::set<std::string> service_info_params(std::string_view xml, const ServiceProfile &service);
// RFC 4826: the MIME type of a resource list.
inline constexpr const char *resource_lists_mime = "application/resource-lists+xml";
//------------------------------------------------------------------------------
// TS 24.379 clause 11.1.1.2.1.1 step 8 with RFC 5366: the list naming the single called MCPTT ID of a private call.
std::string private_call_resource_list(std::string_view target);
//------------------------------------------------------------------------------
// TS 24.379 clause 11.1.1.3.1.1 step 9: the called party of a private call. Rejects anything but exactly one SIP
// entry (warning 145 of TS 24.379 table 4.4.2-2).
std::string parse_private_call_target(std::string_view xml);
//------------------------------------------------------------------------------
// TS 24.379 clause 17.2.2.1.1 step 11 with RFC 5366: the list of invited MCPTT IDs for an ad hoc group call.
std::string resource_list_xml(const std::vector<std::string> &targets);
//------------------------------------------------------------------------------
// RFC 4826 with RFC 5366: all entries across every list, duplicates removed in order; at most 64 entries.
std::vector<std::string> parse_resource_list_targets(std::string_view xml);
//------------------------------------------------------------------------------
// TS 24.481 clause 6.3.13 with RFC 5875: resource lists of relative XCAP references.
std::string xcap_resource_list(const std::vector<std::string> &references);
//------------------------------------------------------------------------------
// RFC 5875 with RFC 4826: reads the XCAP references of a resource list (at most 64).
std::vector<std::string> parse_xcap_resource_list(std::string_view xml);

//------------------------------------------------------------------------------
// TS 24.379 clause 16 with annex F.7: a regroup using a preconfigured group. The
// regroup takes its whole configuration from the preconfigured group and is
// addressed by a temporary group identity of its own.
struct Regroup {
  std::string action;      // "create" or "remove"
  std::string regroup_uri; // the temporary group identity
  std::string preconfigured_group;
  std::vector<std::string> groups; // the constituent groups of a group regroup (clause 16.2)
  std::vector<std::string> users;  // the constituent users of a user regroup (clause 16.3)
};

// TS 24.379 annex F.7.4: the MCPTT regroup MIME type.
inline constexpr const char *regroup_mime = "application/vnd.3gpp.mcptt-regroup+xml";
//------------------------------------------------------------------------------
// TS 24.379 annex F.7.4, TS 24.281 clause 21 with annex F.6 (annex F.6.4): the MCVideo regroup body is the same with
// the service's prefix, application/vnd.3gpp.mcvideo-regroup+xml, <mcvideoregroup>, <mcvideoregroup-Params> and
// <mcvideo-regroup-uri>, in the same namespace.
std::string regroup_mime_of(const ServiceProfile &service);
//------------------------------------------------------------------------------
// TS 24.379 annex F.7.2 (TS 24.281 annex F.6.2, TS 24.282 annex D.6.2): writes a regroup document.
std::string regroup_xml(const Regroup &regroup, const ServiceProfile &service = mcptt_service);
//------------------------------------------------------------------------------
// TS 24.379 annex F.7.2 and annex F.7.3 (TS 24.281 annex F.6, TS 24.282 annex D.6): reads a regroup document.
Regroup parse_regroup(std::string_view xml, const ServiceProfile &service = mcptt_service);
//------------------------------------------------------------------------------
// TS 24.379 clause 9.3.1.2 (TS 24.282 clause 8.4.1, TS 24.281 clause 8.3.1): writes the affiliation PIDF of one
// client, as a request (TS 24.379 clause 9.2.1.2) or, with notification set, as in a notification (TS 24.379
// clause 9.2.2.2.5).
std::string affiliation_xml(const Affiliation &affiliation, bool notification);
//------------------------------------------------------------------------------
// TS 24.379 clause 9.3.1.2 (TS 24.282 clause 8.4.1, TS 24.281 clause 8.3.1): reads an affiliation PIDF: a request
// (its one tuple), or with `client` a notification, of whose tuples that client's is read (none: no group).
Affiliation parse_affiliation(std::string_view xml, std::string_view client = {});
//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.6 step 10 with the per-group syntax of clause 9.3.1.2 (TS 24.281 clauses 8.2.2.2.6 and
// 8.3.1.2): writes the per-group affiliation PIDF, its <p-id> set and no "expires" attribute.
std::string group_affiliation_xml(const GroupAffiliation &affiliation);
//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.3.3 steps 7, 8, 11 c) i) and 12 (TS 24.281 clause 8.2.2.3.3): reads a per-group affiliation
// PIDF: its "entity", its one <tuple> with its "id" and the "client" of each <affiliation>, and its <p-id>. A per-user
// document (an <affiliation> with no "client") is refused.
GroupAffiliation parse_group_affiliation(std::string_view xml);
//------------------------------------------------------------------------------
// TS 24.379 clause 7.2.3 with clause 7.4.1.2.2: writes the application/poc-settings+xml of a client.
std::string poc_settings_xml(std::string_view client_id, unsigned profile_index = 0);
//------------------------------------------------------------------------------
// TS 24.281 clauses 7.2.2 6), 7.2.3 4) with clause 7.4.1.2.2 (RFC 4354): the same with the client's current answer
// mode (<answer-mode> "manual" when manual_answer, else "automatic") and, with TS 24.379 clauses 6.2.10 and 7.2.2 6) c),
// whether the client supports multiplexing (<multiplex-support>). multiplex_support defaults to false, what every
// caller announced before it was a parameter, so that nothing changes until a client passes its own setting.
std::string poc_settings_xml(std::string_view client_id, unsigned profile_index, bool manual_answer,
                             bool multiplex_support = false);
//------------------------------------------------------------------------------
// RFC 4354 with TS 24.281 clause 7.4.1.2.2: the settings of one <entity> (one MC client) of a poc-settings document:
// its "id", the <answer-mode> of <am-settings> (empty when absent), the <user-profile-index> of
// <selected-user-profile-index> and <multiplex-support>, when present.
struct PocSettingsEntity {
  std::string id, answer_mode;
  std::optional<unsigned> profile_index;
  std::optional<bool> multiplex_support;
};
//------------------------------------------------------------------------------
// RFC 4354 with TS 24.281 clause 7.4.1.2.2: reads an application/poc-settings+xml document (one entry per <entity>).
std::vector<PocSettingsEntity> parse_poc_settings(std::string_view xml);
//------------------------------------------------------------------------------
// RFC 4354 section 5.1 with TS 24.379 clause 7.4.1.2.2: writes an application/poc-settings+xml document of the
// entities given, as a notifier does (TS 24.379 clause 7.3.6.2 step 1): one <entity> per client, with <am-settings>
// only when its answer mode ("automatic" or "manual") is set, <selected-user-profile-index> and <multiplex-support>
// only when present.
std::string poc_settings_xml(const std::vector<PocSettingsEntity> &entities);
//------------------------------------------------------------------------------
// Helper: the emergency location of a multipart body (the location-info MIME part), if any.
std::optional<EmergencyLocation> parse_emergency_location_parts(const std::vector<BodyPart> &parts);
//------------------------------------------------------------------------------
// RFC 2046 section 5.1.1 with RFC 5621: writes a multipart body with the given boundary.
std::string multipart_body(const std::vector<BodyPart> &parts, std::string_view boundary);
//------------------------------------------------------------------------------
// RFC 3261 section 7.4 with RFC 5621: the Content-Type and body of a request carrying the parts: one part as it is,
// several as a multipart/mixed body with the given boundary.
std::pair<std::string, std::string> message_body(const std::vector<BodyPart> &parts, std::string_view boundary);
//------------------------------------------------------------------------------
// RFC 2046 section 5.1.1 with RFC 5621: splits a multipart body into its parts; any other type is a single part.
std::vector<BodyPart> parse_body_parts(std::string_view type, std::string_view body);

//------------------------------------------------------------------------------
// RFC 2046 section 5.1.1 (with RFC 2045 section 5.1 quoting): the "boundary" parameter of a multipart Content-Type,
// without its quotes; throws when it is missing, duplicated or invalid.
std::string multipart_boundary(std::string_view type);
//------------------------------------------------------------------------------
// RFC 3420: the body parts of a SIP request carried in a message/sip body (TS 24.229: the
// REGISTER request sent by the UE, inside a third-party REGISTER).
std::vector<BodyPart> parse_sip_fragment_parts(std::string_view message);
// RFC 3420: the value of a header field (name compared case-insensitively) of a SIP message fragment (the client's
// REGISTER in the message/sip body of a third-party REGISTER, TS 24.229 clause 5.4.1.7), or empty.
std::string sip_fragment_header(std::string_view fragment, std::string_view name);
//------------------------------------------------------------------------------
// TS 24.379 clause 6.2.1 and clause 6.2.2 with TS 24.380 clause 14.2 and clause 14.3 (MCPTT), TS 24.281 clause
// 6.2.1 and clause 6.2.2 with TS 24.581 clause 12.1.2 (MCVideo): writes the SDP offer or answer. RFC 4566 section 5.2
// and RFC 3264 section 8: session_id and session_version are the <sess-id> and <sess-version> of the "o=" line; a
// later SDP of the same session keeps the <sess-id> and increments the <sess-version> (see SdpOrigin in src/sip_common/sip_common.hpp).
std::string make_sdp(const MediaDescription &media, std::uint64_t session_id, std::uint64_t session_version = 1);
//------------------------------------------------------------------------------
// TS 24.379 clause 6.2.1 and clause 6.2.2 with TS 24.380 clause 14.2 and clause 14.3 (MCPTT), TS 24.281 clause
// 6.2.1 with TS 24.581 clause 12.1.2 (MCVideo): reads an SDP offer or answer.
MediaDescription parse_sdp(std::string_view sdp);

//------------------------------------------------------------------------------
// TS 26.179 clause 4.1.3 with RFC 4867 section 8.1: the AMR-WB mode to send with when the client would use `wanted`:
// `wanted` if the peer's mode-set allows it (or gives none), else the highest allowed mode below it, else the lowest
// allowed mode.
int amr_wb_send_mode(int wanted, const std::vector<std::uint8_t> &mode_set);
} // namespace mcx
