# The OpenMCX features

Project OpenMCX is a working implementation of **3GPP Release 19 mission-critical services (MCX)** for an IP network: the
common service core, **MCPTT** (mission-critical push to talk), **MCData** (mission-critical data) and **MCVideo**
(mission-critical video), within one MC system. It runs as a set
of containers — a SIP core, application servers, common services and clients — and every feature listed here is
exercised by an automated scenario in a fresh lab, with the SIP and media captured and checked against the
specifications by decoders written independently of the implementation.

This page is the map of what the implementation supports. It is not a conformance claim: see the
[limitations](LIMITATIONS.md) and the per-feature coverage gaps linked from each test document.

- **Acceptance matrices** (clause-by-clause, with evidence): [MCPTT](architecture/mcptt-standards-and-acceptance.md),
  [MCData](architecture/mcdata-standards-and-acceptance.md), [MCVideo](architecture/mcvideo-standards-and-acceptance.md).
- **Test index**: [MCPTT](../tests/README.md), [MCData](../tests/MCDATA_TEST.md), [MCVideo](../tests/MCVIDEO_TEST.md).
- **What is not supported, and the limits of what is**: [limitations](LIMITATIONS.md).

## Mission-critical services in Release 19

A mission-critical system gives emergency services and other critical users communication that ordinary telephony does
not: group calls that start in under a second, floor control so one person speaks at a time, emergency and
imminent-peril priority that pre-empts other traffic, and data services for messages, files and telemetry. 3GPP
specifies it as an IMS application: clients register with a SIP core and talk to application servers that hold the
group, floor and priority state.

| Layer | What it does | Specifications |
|---|---|---|
| Common services | Identity (IdMS), group management (GMS), configuration management (CMS), location (LMS), key management (KMS); group documents of TS 24.481 addressed by group ID, with the member-list authorisation of §7.2.12 and retrieval without members (§6.3.16) | TS 23.280, TS 24.481, TS 24.482, TS 24.484 |
| MCPTT | Group, private, broadcast, chat and ad hoc voice calls with floor control and priority | TS 23.379, TS 24.379, TS 24.380 |
| MCData | Short data (SDS), file distribution (FD), communication release, enhanced status, IP connectivity | TS 23.282, TS 24.282, TS 24.582 |
| Security | Identity binding, key distribution, protected media, end-to-end protected MCData payloads, and for MCData, CSK-protected signalling and encrypted sensitive XML content | TS 33.180 |

The three services share one architecture: the same clients, the same SIP core, the same identity and group management,
the same affiliation model, and the same split of **participating** (serving a user) and **controlling** (owning a
call or a group) functions.

## Common service core

| Feature | Detail |
|---|---|
| Identity | OIDC authorisation code with PKCE and RS256, SIP digest registration, and the binding of access token, SIP identity and client identity; the servers check access tokens against the IdMS's keys (TS 33.180 annex B.11.2), so the tokens of an external IdMS such as Keycloak, with the claims of annex B.2, are accepted (Keycloak lab: [usage](USAGE.md#keycloak-as-idms)); log-off (PUBLISH with Expires 0) removes the binding and the affiliations, as does the end of the service authorisation, and a user is authorised on one client at a time (486, `<max-simultaneous-authorizations>` 1) (TS 24.379, TS 24.281 and TS 24.282 §7.3.3, §7.3.5); service authorisation by the SIP core's third-party REGISTER with the client's REGISTER as body, and its de-registration (§7.3.2, TS 24.229 §5.4.1.7; [tests](../tests/mcptt/REGISTER_AUTHORISATION_TEST.md)) |
| Group management | Group documents over XCAP: membership, group type, priority policy, call policy, per-service flags for MCPTT and MCData. They are created, changed and deleted with XCAP under the §7.2.12 authorisations, and their changes are notified to subscribers: clients and the MCPTT and MCData servers as MCS servers. A GMC has the GMS form temporary groups (TS 24.481 §6.3.2 to §6.3.15; [tests](../tests/mcptt/GROUP_MANAGEMENT_TEST.md), [temporary groups](../tests/mcptt/TEMPORARY_GROUP_TEST.md)) |
| Configuration management | User profile documents: the TS 24.484 `<ruleset>` actions each service enforces, target lists and limits. An administrator replaces a profile (TS 24.484 V19.4.0 §6.3.4), and the client and the servers subscribe to its changes (§6.3.13). Service configuration documents (§8.4, §9.4, §10.4): an administrator replaces them (§6.3.4.3); the MCVideo and MCData servers subscribe to their documents at the PSI of the CMS (§6.3.13.2.3; the MCPTT server, the CMS's SIP front, accepts them from its authorized MCS server list, §6.3.13.3.2.4) and retrieve them over XCAP (§6.3.3.2.3); the MCPTT server retrieves its own; each server applies a change while it runs and keeps the last known values while the CMS cannot be reached ([tests](../tests/mcptt/GROUP_MANAGEMENT_TEST.md#service-configuration-sc-01-to-sc-05)) |
| Key management | KMS identity provisioning, ECCSI/SAKKE MIKEY, group key transport (GKTP), AES-GCM SRTP/SRTCP for protected media |
| Location and user database | Location reporting through the participating functions (TS 24.379 clause 13, TS 24.282 clause 17); the SEAL location management server of TS 24.545 over HTTP in the LMS: configuration, periodic and history reports, subscriptions and notifications for the MCPTT server and on-demand requests ([tests](../tests/mcptt/LOCATION_TEST.md#seal-location-management-server-sl-01-to-sl-06-isl-01-to-isl-06)); MCPTT-2 user-profile pull over freeDiameter (application 16777351) with SCTP CER/CEA and DPR/DPA, protected with TLS on the RFC 6733 secure port and mutual certificate authentication (TS 33.210) |
| Transport | Mutual TLS for SIP and HTTPS for the services; a debug profile with clear SIP for capture-based testing |
| Certificate revocation | CRLs (TS 33.310 clauses 6.1.1 and 6.1a: version 2, full, not signed with MD2, MD5 or SHA-1) check every TLS peer certificate that names a CRL distribution point, in the C++ programs (SIP TLS, client and server side, and HTTPS) and the Go services' TLS clients: the CRL is fetched over plain HTTP from the http URI the certificate names (clauses 6.3.1 and 7.1, RFC 5280 section 4.2.1.13, DER or PEM), cached until its nextUpdate and fetched again after an hour; a certificate it lists, or no valid CRL to be had, fails the handshake (clause 7.6). The Linux client's `tls.crl_file` (a PEM file of CRLs, read per request) still checks every certificate of the HTTPS peer's chain, a current CRL in it sparing the fetch. The SIP core checks device certificates against the Credential Service's CRL file (`credentials.crl_file`). Lab `crl-distribution-point` | TS 33.310, TS 33.180 clause 6.1.1 |
| QoS for call media | The MCPTT and MCVideo servers as AF: N5 to a PCF for 5G UEs (TS 29.514) and Rx to a PCRF for EPS UEs (TS 29.214, MCPTT-5), chosen by the UE's address; no request for a UE on WLAN (TS 24.379 clause 4.13). Best effort unless required ([how](POLICY.md)) |

## MCPTT

Voice services over a floor-controlled session. Every call type below works with a combined server and with separate
participating and controlling servers.

| Call type | Supported | Reference |
|---|---|---|
| Prearranged group call | On-demand setup, explicit affiliation, floor-gated media, late entry, leave and rejoin, conference rosters, simultaneous groups, session refresh | TS 24.379 §10.1.1 |
| Private call | Automatic, manual and forced commencement; decline, CANCEL and timeout; caller and called-party rulesets (107/124/125/126/143/144/145); call-back; transfer, unannounced and announced (the target's `<replaces-header-value>` passed on, a re-INVITE with `<transfer-announced-ind>` passed on to a party already in a call with the requester, a target's pre-established session named and replaced); forwarding by hand, and immediately or on no answer (TNP1; an unregistered user at once) from the call forwarding settings of the called user's profile (TS 24.484 §8.3.2.7), also to a functional alias, refused with warning 174 once the call's forwarding lists reach `<max-immediate-forwardings>` or already hold a forwarding on no answer (the target is told of a transferred or forwarded call by `<call-transfer-ind>` or `<call-forwarding-ind>`, and a forwarded manual call rings); with or without floor control (an offer without `m=application`: both parties speak at once and only the clients end the call) | §11.1.1, §11.1.2, §11.1.7, §11.1.8 |
| Broadcast group call | `broadcast-ind` fan-out, initiator-only transmission, receive-only Floor Deny cause 5, B-bit coding, release at the end of the transmission, group-broadcast and user-broadcast groups, override | §10.1.3, TS 24.380 §8.2.3.15 |
| Chat group call | Join-based sessions with no fan-out, call-type checks (117/118), capacity (122/486), rosters, release on inactivity, implicit affiliation | §10.1.2 |
| Ad hoc group call | Participant lists and criteria-based participants, generated ad hoc group identity, participant modification, rejoin (188), warnings 185–189; each invitee's Answer-Mode from its Answer-Mode Indication, or `Auto` for all by the local policy `mcptt.adhoc_call.auto_commencement` (§17.3.2.1.2 steps 7 and 8); floor control under each user's CSK when the server's `security.protect_floor` is set (TS 33.180 §9.4.2); end-to-end protected media on `<end-to-end-security>`: the preconfigured group whose GMK keys the call (`adhoc_call.security_groups`) named in `<preconfigured-group-id>` to the initiator, rejoining and joining users and every invitee, the protected offer passed on (§17.4.2.2 step 11, §17.4.2.1.1 step 4 d), TS 33.180 §5.7, §7.3); the initiator's application priority (`<user-requested-priority>`) returned unmodified as `<used-priority>` to the initiator and every invitee (§17.4.2.2 step 14C and 2xx step 4 d), §17.4.2.1.1 step 4 f)), and with an ad hoc group emergency alert to its originator and recipients (§12.1A.3.1 3) e) iii) D), §12.1A.3.3 1) d)) | §17 |
| First-to-answer call | Several invitees ring, the first answer wins, the rest are cancelled or released as "not selected"; emergency variant with MEPP save and restore | §11.1.4 |
| Remotely initiated call | One user asks another user's device to place a group or private call, with requester authorisation (157/158) and outcome reporting | §10.1.5, §11.1.7 |
| Ambient listening call | Remote-init and local-init: no indication at the listened-to device, `recvonly`/`sendonly` offers, automatic answer, ruleset checks (154/107/144/127) | §11.1.6 |
| Calls over a pre-established session | Combined server only. The session set up ahead of a call (with ICE, behind `mcptt.resource_sharing`), modified and released by either side; prearranged, broadcast and chat group calls, emergency and imminent peril, functional aliases, private calls with and without floor control and with a PCK, first-to-answer, remotely initiated private and ambient listening calls over it by REFER; the rejoin of a prearranged group call by a REFER whose Refer-To is its MCPTT session identity with the MCPTT-Info (`<session-type>` "prearranged") in the headers portion (client §10.1.1.2.4.2), relayed as an INVITE to that session identity; the Connect, Disconnect and Acknowledge of the media plane; automatic commencement, manual commencement by re-INVITE, INVITE with Replaces | §8, §10.1.1.2.2, §10.1.2.2.2, §11.1.1.2.2, §11.1.6.2.2; TS 24.380 §9 |

| Service | Supported |
|---|---|
| Emergency and imminent peril | Group emergency and imminent-peril calls with authorisation, in-progress group state, cancellation, floor precedence and pre-emption (D and E bits), emergency alerts with encoded location; emergency private call (MEPP); emergency and imminent-peril chat, broadcast and ad hoc calls |
| Floor control | RTCP APP floor messages, one talker at a time, ACK and retry timers, T3 grace, queueing with position reports, floor confirmation, priority pre-emption; 'G: Initialising' for a call on a temporary group formed by the GMS: no grant, Floor Idle or floor timer until the initiator's leg and every constituent group have answered, then the initiator's implicit floor request granted or the floor idle (TS 24.380 §6.3.4.8); the implicit floor request of an initial INVITE granted by Floor Granted, or by `mc_granted` in the 200 (OK) when the floor is free and `mcptt.implicit_grant_in_answer` is set (TS 24.380 §14.3.4, §6.3.4.2.2 step 3b; never in a temporary group session, an ambient listening call or over a pre-established session) |
| Speech | AMR-WB modes 0–8, bandwidth-efficient and octet-aligned payloads, RTP, and decoding to WAV for verification |
| MBMS delivery of group media | Pre-activated MBMS bearers (`mcptt.mbms`, emulated on the IP network): bearer announcement to served users, listening status reports on the general purpose subchannel and per session, Map/Unmap Group To Bearer with T15, T16, T17 and C17, the media once over the conversation's subchannel for listening Linux clients and by unicast to the others; MCPTT and MCVideo (`mcvideo.mbms`) group calls, over MBMS bearers or 5G MBS sessions (TS 24.379 §14B), with MSCCK/MuSiK protection, suspension and group dynamic data, with floor or transmission control on a server in the `both` role (TS 24.379 §14, TS 24.380 §10, TS 24.281 §16, TS 24.581 §10; [tests](../tests/mcptt/MULTICAST_TEST.md)) |
| Service settings | The PUBLISH of the service settings (answer mode, selected user profile, multiplexing; TS 24.379 §7.3.4) and the subscription to them with their notification at once and on every change, refresh, end by Expires 0, expiry and the end of the service authorisation (§7.3.6); shared with MCVideo (TS 24.281 §7.3.6) and MCData (TS 24.282 §7.3.6) |
| Affiliation | Explicit affiliation and de-affiliation, implicit affiliation for chat and ad hoc calls, `<MaxAffiliationsN2>` limits; several subscriptions to a user's affiliation status, its own clients' and those of users authorised to determine it (`<allow-request-affiliated-groups>`), passed on to the server of a user served elsewhere (§9.2.2.2.4, §9.2.2.2.5, §9.2.2.2.10); the affiliation status change request in negotiated mode relayed to the target's client for a user with `<allow-request-to-affiliate-other-users>` (§9.2.1.4, §9.2.2.2.8), and, for that user too, the change of another user's affiliations in mandatory mode, done by the target's server or passed on to it (§9.2.2.2.3, §9.2.2.2.9), shared with MCVideo; the subscription to group dynamic data (per-group dynamic data filter and PIDF of §9.3.1.2 and §9.3.2.2: group status, call ongoing, regroup alias, affiliated members and their functional aliases), at the controlling function (§9.2.2.3.9, §9.2.2.3.10) or passed on to it by the participating function (§9.2.2.2.16), shared with MCVideo; the server side of the remote change of a user's selected group (TS 24.379 10.1.4), shared with MCVideo and exercised with the MCVideo client ([MCVideo tests](../tests/mcvideo/MCVIDEO_GROUP_SELECTION_TEST.md)) |
| Regroup | A regroup using a preconfigured group. In a group regroup an authorised user combines groups into a temporary group that takes its configuration from a preconfigured group and its members from the constituents, which are refused calls of their own (148) until it is removed. In a user regroup the members are named users, whose participating functions notify them and consider them affiliated, so they take its calls without selecting it |
| Functional aliases | Activation, activation limits, take-over and deactivation; aliases used in private, first-to-answer and ad hoc calls; the alias-to-alias call policy of private and first-to-answer calls, `<ListOfAllowedFAsToCall>` and `<ListOfAllowedFAsToBeCalledFrom>` (`functional_aliases[].allowed_to_call`, `allowed_called_from`; warnings 171 and 172, §11.1.1.3.1.1 step 13, §11.1.1.3.2 step 10); the server side of status subscriptions (a user's aliases and an alias's users, TS 24.379 9A.2.2.2.4), an alias's users only with `<allow-query-functional-alias-other-user>` (`functional_alias_query`, 9A.2.2.2.10 step 1), and of binding an alias to groups (9A.4); on separate participating and controlling servers each change goes on to the server owning the alias, which decides it (9A.2.2.2.6, 9A.2.2.2.7, 9A.2.2.3.3), and so does a subscription to the users of an alias, whose answer and NOTIFYs come back (9A.2.2.2.10, 9A.2.2.3.4); shared with MCVideo and exercised with the MCVideo client ([MCVideo tests](../tests/mcvideo/MCVIDEO_FUNCTIONAL_ALIAS_TEST.md)) |
| Location | The participating function configures each client's reporting at log-on, receives its reports, and answers authorised users' requests (refresh, area filters, sharing rights), also for users of another participating function. Authorised users can change others' reporting. Emergency alert areas raise an alert, and group geographic areas drive affiliation. The clients evaluate every Annex F.3 trigger against a simulated position and radio (TS 24.379 clause 13, §6.3.2.4; [tests](../tests/mcptt/LOCATION_TEST.md)) |
| Protected media | Group key distribution (GMK), a group-broadcast group's GMK also to the members of its subordinate groups (TS 33.180 §7.3.1, §7.3.5), and end-to-end private call keys (PCK) for private, first-to-answer, ambient listening and emergency private calls, on one server, and across separate participating and controlling servers (SPK); encrypted speech and floor control; replay and tamper rejection, including 488 with warning 136 for an I_MESSAGE that fails authentication |
| XML protection | The sensitive XML content of MCPTT signalling (identities, access token, client ID, indicators, location) encrypted hop by hop under each client's CSK or the SPK between servers, including at service authorisation, the CSK renewed before its Expiry time by the server's key download (TS 24.379 §7.3.7, TS 33.180 §9.2.1.4) or by a new CSK in the client's service authorisation (TS 24.379 §7.2.2 step 3), and every XML body signed (xmldsig, HMAC-SHA256); 403 with warning 140 or 139 for content that cannot be decrypted or verified (TS 24.379 §6.6.2, §6.6.3; [tests](../tests/mcptt/XML_PROTECTION_TEST.md)) |
| Split servers | Server roles `both`, `participating` and `controlling` within one system; participating servers publish each served user's affiliation to the server owning the group, one PUBLISH per user and group (§9.2.2.2.6), which takes it, refuses a de-affiliation the group document forbids for an activated functional alias (§9.2.2.3.3 step 10 a0) and learns which peer serves the user; they relay calls, messages, regroup requests and conference subscriptions asserting their own PSI with the user in `<mcptt-calling-user-id>` (§6.3.2.1.3, §10.1.1.3.1.1, §10.1.3.3, §16.2.2.2), and pass speech and floor packets unchanged |

## MCData

Data services over the signalling control plane and over an MSRP media plane.

| Feature | Supported | Reference |
|---|---|---|
| Service authorisation and affiliation | Authorisation by PUBLISH with the access token and client ID, the MCData ID binding, the service settings and the subscription to them (§7.3.4, §7.3.6), affiliation and de-affiliation, affiliation status subscription and fetch, implicit affiliation; the affiliation of other users: the subscription to another user's affiliation status for a user with `<allow-request-affiliated-groups>` or `<allow-request-to-affiliate-other-users>` (§8.3.2.4, §8.3.2.5), and, for a user with `<allow-request-to-affiliate-other-users>` (TS 24.484 tables 10.3.2.7-5 and 10.3.2.7-6), the change of another user's affiliations in mandatory mode (§8.3.2.3) and the affiliation status change request in negotiated mode passed on to the target's client (§8.3.2.8); lab affiliation-other-mcdata | TS 24.282 §7.3, §8.3, §8.4 |
| Standalone SDS | One-to-one and group short data over the signalling plane, with the full transmission control (200, 202, 203, 204, 206, 207, 208, 217, 218, 229, 230) and the group checks (116, 120, 148, 163, 167, 198, 201) | §9.2.2 |
| Conversations and applications | Conversation and message identifiers, replies (InReplyTo), application-ID payloads, application priority (`<user-requested-priority>` returned as `<used-priority>`) | §9.2.1, §9.2.2 |
| Payload, signalling and XML protection | Signalling bodies in SIP and MSRP protected hop by hop with a CSK each client uploads at service authorisation (§9.5), and the sensitive XML content of TS 24.282 §4.6 encrypted with it (§9.3: xmlenc elements and encrypted URIs, including the access token). Optionally each DATA PAYLOAD is signed with its sender's ECCSI key (§8.5.5). End-to-end protection of SDS on both planes, SDS sessions, files over the media plane and one-to-one files over HTTP: one-to-one with a PCK (in an application/mikey body or the SDP a=key-mgmt), group with the group's GMK; 606 or 488 with warning 136 for an I_MESSAGE that fails authentication | TS 33.180 §8; TS 24.282 §6.6, §9.2, §10.2 |
| Disposition notifications | Delivery, read and delivered-and-read notifications, aggregation of a group's notifications with TDC1, and UNDELIVERED storage with re-delivery (TDP1) | §12.2 |
| SDS over the media plane | Standalone SDS in MSRP (its disposition notifications by SIP MESSAGE relayed or aggregated to the originator, a one-to-one SDS above `<max-data-size-sds-bytes>` and a group SDS above the group's limit refused with MSRP 403 (TS 24.582 §6.3.1.3), a one-to-one SDS to a functional alias redirected with 300), SDS sessions that stay open with in-band notifications, and ad hoc group sessions; over a pre-established session (combined server, behind `mcdata.resource_sharing`): the session set up, modified and released by either side, one-to-one and group standalone SDS and SDS sessions started over it by REFER and left by REFER "BYE", communications offered over it, emergency one-to-one, emergency group and imminent peril group communications over it with their Resource-Priority, upgrade and cancellation by re-INVITE in the session, its MSRP media kept for the session (TS 24.282 §18.3, §9.2.5, §6.3.7.1.17, §6.3.7.1.18; TS 24.582 §12) | §9.2.3, §9.2.4, TS 24.582 §6 |
| Priority communications | Emergency one-to-one communications (MDEPC), emergency and imminent-peril group communications (MDEGC, MDEG, MDIGC, MDIG) with the in-progress group state, the three Resource-Priority levels, an emergency alert sent with the request, and the notification of affiliated non-participants | §6.2.8, §6.3.7 |
| Group emergency alert | Activation with location, receipts, late alerts, cancellation of one's own and of another user's alert | §16.2 |
| File distribution over HTTP | Upload to and download from the media storage function, the FD request with a FILEURL payload, one-to-one and group distribution, accept/reject/defer/complete notifications, the file availability timer TDC2, mandatory download and auto-receive, discovery of the media storage function | §10.2.1–§10.2.4, §12.4 |
| File distribution over the media plane | The RFC 5547 file attributes in SDP, the file itself in MSRP, acceptance or a 480/110 decline (passed on to the originator with its warning), size and hash verification, the completion notification, and a one-to-one file to a functional alias redirected with 300 | §10.2.5, TS 24.582 §7 |
| Communication release | Release of a file distribution (FD HTTP TERMINATION, the FILE DELETED notification, 223/224), server-initiated release with prior indication (TDC3) and extension requests, and release over the media plane | §13 |
| Enhanced status | The group's operational values from the group document, published as a group standalone SDS and rendered by every affiliated member | §14 |
| IP connectivity | One-to-one sessions carrying IP packets through a GRE-in-UDP tunnel with the server in the path, transmission control and the release procedures | §20, TS 24.582 §13 |
| Functional aliases | Status change, SDS to an alias with 300 (Multiple Choices), presentation of the sender's alias, aliases in ad hoc lists | §22 |
| Message store | The users' storage areas (objects, flags, folders, search, synchronisation, subscriptions and notification channels), deposit of the communications each user chose to store, and upload by reference of a stored file ([tests](../tests/mcdata/MCDATA_MESSAGE_STORE_TEST.md)) | §21, §10.2.2 |
| Location | The MCPTT procedures for MCData, with the location XML encrypted under the CSK when confidentiality protection is on ([tests](../tests/mcdata/MCDATA_LOCATION_TEST.md)) | §17, §6.3.7.1.6–7 |

## MCVideo

Video services of TS 24.281 and TS 24.581 within one MC system, on the same core as MCPTT
(`mcvideo-server` runs it with the MCVideo service profile). H.264 video is checked picture by picture at every receiver.

| Feature | Supported | Reference |
|---|---|---|
| Service authorisation and affiliation | Authorisation by PUBLISH with the MCVideo access token and the CSK, the service settings and the subscription to them (§7.3.4, §7.3.6), affiliation and its status subscriptions (also other users', §8.2.2.2.4), the affiliation status change request in negotiated mode (§8.2.2.2.8), the subscription to group dynamic data (§8.2.2.2.16, §8.2.2.3.9, §8.2.2.3.10) | TS 24.281 clauses 7, 8 |
| Group calls | Prearranged and chat group calls, conference events, transmission control with queueing, revocation, implicit request and end of transmission, reception control | §9.2.1-9.2.3; TS 24.581 |
| Private calls | With and without transmission control, the commencement modes, the private call ruleset; calls to a functional alias | §10.2 |
| Priority | Emergency and imminent peril group calls, emergency private call, emergency alert, ad hoc group emergency alert | §6.2.8, §11.2, §12.1A |
| Video pull and push | One-to-one and to or from the server with its recording, remote transmission request and cancel | §12.2, §13.2 |
| Ambient viewing | Remotely and locally initiated, with the release capability | clause 15 |
| Ad hoc group calls | By list and by criteria; end-to-end protected media under the GMK of the preconfigured group named in `<preconfigured-group-id>` (§22.4.2.2, §22.4.2.1.1 step 4 c)) | clause 22 |
| Regroup | Group and user regroups using a preconfigured group | clause 21 |
| Functional aliases | Activation, limits, take-over, status subscriptions (an alias's users with `<allow-query-functional-alias-other-user>`, passed on to the server owning the alias on split servers, §20.2.2.2.10), binding to groups, aliases in calls, the alias-to-alias call policy of private calls (warnings 171 and 172, §10.2.2.3.1.1 step 11A, §10.2.2.3.2 step 6B) | clause 20 |
| Remote group selection | Remote change of a user's selected group | §9.2.4 |
| Location | Configuration, reports, requests, configuration changes, group and emergency alert areas | clause 18 |
| Security | MCVideo CS-IDs; GMK-protected group calls and PCK-protected private and ambient viewing calls (SRTP), SRTCP transmission control under the CSK, renewed before its Expiry time by the server's key download (§7.3.7); XML confidentiality and integrity of MCVideo signalling | §4.7, §4.8, §6.6; TS 33.180 |
| Split servers | Participating and controlling MCVideo functions on different servers, affiliation published per user and group, relayed requests asserting the participating server's PSI with the user in `<mcvideo-calling-user-id>`, video and transmission control relayed, SPK-protected between them | §6.3.2-6.3.4, §8.2.2.2.6, §8.2.2.3.3; TS 24.581 §6.4 |

The CMS serves the MCVideo user profile document (TS 24.484 §9.3), which the MCVideo client reads.

The tests are indexed in the [MCVideo test index](../tests/MCVIDEO_TEST.md); what MCVideo does not support is in the
[limitations](LIMITATIONS.md).

## Verification

Every feature is backed by evidence that is regenerated on each build:

- **Unit tests** for the codecs and the protocol machinery, including byte-exact fixtures for the MCData clause 15
  messages and the MCPTT floor control messages.
- **Scenario tests** that drive real clients in a fresh Docker lab and assert on the state each side reports.
- **Wire verification**: the SIP, RTCP floor, MSRP and MCData bodies are decoded from the capture by independent
  Python decoders and checked against the clause they come from.
- **Regression**: `tools/regress.py` runs the whole lab matrix (every MCPTT call type on combined and split servers,
  the MCData suites clear and protected) in parallel on one
  image before each increment is accepted; see [using the lab](USAGE.md).

## Limitations

What is not in the present edition and the known limits of what is implemented are listed, checked against the code, in
[LIMITATIONS.md](LIMITATIONS.md).
