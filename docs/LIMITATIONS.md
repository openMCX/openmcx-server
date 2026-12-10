# The OpenMCX limitations

What the present standalone edition of OpenMCX does not do, and the limits of what it does. What it supports is in the
[feature list](FEATURES.md). Each item was checked against the code of release 1.0.0.

## Not in present edition

| Area | Status |
|---|---|
| Off-network (ProSe/PC5), relays, isolated operation (IOPS) | Not in present edition: the procedures need direct radio (MCPTT §10.2, §10.3, §11.2; MCData §9.3) |
| Interconnection, MC gateways and migration | Not in present edition |
| Separate participating and controlling servers of different vendors | Not tested against another vendor's server. The link follows TS 24.379 (TS 24.281 for MCVideo, TS 24.282 for MCData, whose controlling server does address the participating server's PSI) for affiliation, one PUBLISH per user and group (§9.2.2.2.6, §9.2.2.3.3, step 10 a0 included), and for the requests the participating server passes on, which assert its PSI with the user in `<mcptt-calling-user-id>` (§6.3.2.1.3). The MCPTT controlling server addresses its calls and notifications for a user served by a peer to the PSI of the participating server (§10.1.1.4.1.1 step 2, §6.3.3.1.7 step 2, §6.3.3.1.11 step 4). Deviations left: its regroup notices (§16) still go to the user's MC service ID as Request-URI, routed to the peer, and so do all those of the MCVideo controlling server (TS 24.281 §9.2.1.4.1.1 step 2 and the like); the participating server takes both forms. It knows which peer serves a user from `mcptt.participating_servers` (a static map: how is out of the scope of TS 24.379, §10.1.1.4.1.1 NOTE 4) and from that user's affiliations and requests it received, so without the map a user who has neither affiliated to a group it controls nor sent a request through it cannot be called from it; a user of the map is taken as reachable while it is not logged on (its participating server answers 480, so a private call to it is not forwarded at once as for an unregistered user, §11.1.1.3.2 step 6). A server that controls calls and serves users (`both`) takes a MESSAGE at its PSI from a controlling peer naming one of its users in `<mcptt-request-uri>` as that peer's controlling function's, unless the calling user is one that peer serves (then as a request the peer's participating function passes on); TS 24.379 gives no other mark between the two; a regroup request from a controlling peer counts as a function's (§16.2.3.1) unless it names in `<mcptt-calling-user-id>` a user that peer serves; the affiliation status subscription between servers (§9.2.2.2.7) is not used; a location request copied between participating servers (§13.2.2A step 7 b) keeps the user's identity |
| Interworking with LMR, GSM-R, PSTN and other non-3GPP systems | Not in present edition |
| FRMCS (railway) extensions | Not in present edition |
| MBS and eMBMS delivery | Over pre-activated MBMS bearers emulated on the IP network (no BM-SC, no MB2, no radio): bearer announcement, listening status reports and MBMS subchannel control (TS 24.379 clause 14, TS 24.380 clause 10) for MCPTT and MCVideo group calls with the Linux client, over EPS MBMS bearers and 5G MBS sessions (TS 24.379 clause 14B): floor and transmission control over the subchannel, MSCCK and MuSiK, suspension and de-announcement, group dynamic data. Not covered: MB2/BM-SC or 5G MBSF interfaces, ROHC, FEC, IPv6, split servers, eMBMS/MBS co-existence in one announcement ([tests](../tests/mcptt/MULTICAST_TEST.md)) |
| Pre-established sessions (TS 24.379 clause 8, TS 24.282 clause 18.3) | MCPTT on a combined server and with separate participating and controlling servers; MCData on a combined server and, for the communications the client starts over its session, with separate participating and controlling MCData servers (pre_session_split.cpp: TS 24.282 §18.3 with §9.2.5.1.1, §9.2.5.2.2.1 and §9.2.5.3.2.1 at the participating server). With separate MCData servers, deviations and gaps: a communication the controlling server offers to a client holding a free session is offered on demand, not over the session (§9.2.5.2.2.2 and §9.2.5.3.2.2 are not done there); the participating server passes the MSRP on between the client's connection to the session's media and its own connection to the controlling server, each side's SENDs answered by it (an MSRP back-to-back endpoint, not an RFC 4976 relay), so a refusal of the controlling server's media plane (a size limit, TS 24.582 §6.3.1.3) does not reach the client, and the client's leave waits until the SENDs passed on are answered (`mcdata.media.relay_drain_ms`, 5 s by default); CSK-protected MCData signalling over the media plane is not run across the servers (see split MCData servers below); ICE, file distribution and ad hoc groups are not done over a session there either. With separate MCPTT servers (pre_session_split.cpp), deviations and gaps: the first-to-answer call over the session whose answer carries the answering invitee's I_MESSAGE (§11.1.1.3.1.2 2xx step 3, a re-INVITE in the session before the Connect) is connected without that re-INVITE; a re-INVITE of the client modifying the session during a relayed call is not passed on (the relay keeps the media of the call's setup); the client's floor control on its session is passed on with the floor SSRC of the controlling server's SDP written into its RTCP header (TS 24.380 §4.3.3.1, §14.2.7: the session's answer gave the client another SSRC than the controlling server expects), which the floor control under the CSK allows since the relay re-protects it, and which clear floor control needs as well; a call offered over the session answers the controlling server with the session's speech SSRC and the floor SSRC the client offered for the session, so both servers' floor messages to the client keep the SSRC the client expects. An ad hoc group call is offered on demand also to a member holding a free session, on a combined server and with separate servers alike (the Connect has no session type for it, TS 24.380 §8.3.3.3). Resource sharing is declared by `mcptt.resource_sharing` and `mcdata.resource_sharing` (the cores of the tutorials, Open5GS and OAI, offer no PCRF or PCF resource sharing; `none` keeps the 403 with warning 100, MCData 226; MCData has no `sip-core` mode: it refuses as `none`). MCData: one-to-one and group standalone SDS over the media plane and SDS sessions over the session, both ways, emergency one-to-one, emergency group (with an alert) and imminent peril group communications among them, their refusal at the REFER, upgrade and cancellation by re-INVITE in the session (TS 24.282 §9.2.5, §9.2.5.2.2.3, §9.2.5.2.2.4, §6.3.7.1.17, §6.3.7.1.18); the correction of a priority request (warning 149 and the SIP INFO of §9.2.5.2.2.1, 2xx step 3) is carried in the re-INVITE "establish-success" itself (§6.2.8.1.16 2 b) on a combined server, and after the controlling server's SIP INFO with separate servers; a correction of a priority re-INVITE within the session goes by SIP INFO in the session's dialog, which the Linux client takes there (§6.2.8.1.13; a Linux client f587e53 or earlier answers it 405); the re-INVITEs "establish-success", "establish-fail", "terminated" and "terminate-request" carry no SDP (§9.2.5.1.2; the client offers in its 2xx and the server answers in the ACK with the session's SDP, RFC 3264 §4), "establish-request" and the server's modification and priority re-INVITEs offer the session's SDP; not done over an MCData session: ICE (the server's answer has no ICE attributes, which turns ICE off), file distribution, ad hoc groups. Not done: the SIP INFO with a release reason of an ambient listening call over a session (§11.1.6.2.2.4), and MCVideo over a session. A session is bound to the service authorisation and the registration it was set up under (TS 24.379 §8.2.2 steps 2 and 5, TS 24.282 §18.3.2.2): the participating function releases it (BYE, its resources at once, §8.4.2.2 / §18.3.3.2.2) when the binding ends (deregistration, log-off, end of the authorisation), when an initial service authorisation PUBLISH (no SIP-If-Match) replaces it, when a third-party REGISTER of the user carries another Call-ID, and when the client no longer answers on it (MCPTT: no Acknowledge to the C55 Connects, TS 24.380 §9.3.2.4.9; a 408 or 481 to a re-INVITE in it, RFC 3261 §14.1). The call that finds the session dead still fails (TS 24.380 §9.3.2.4.9: call release, no fallback to an on-demand INVITE for that call); the next calls are offered on demand. A client that sends an initial service authorisation PUBLISH again while keeping its session loses the session. Fixed: a session used to outlive the client that set it up, and calls were offered over it unanswered. MCPTT priority over a session: a re-INVITE in the session's dialog with MC service information during a call over it (TS 24.379 §10.1.1.2.1.4 and §10.1.1.2.1.5 "cover both on-demand session and pre-established sessions", §10.1.1.3.1.3, §11.1.1.3.1.3) goes to the controlling function as the call's re-INVITE (§10.1.1.4.7): the cancel of the group's in-progress emergency or imminent peril state clears it exactly as in an on-demand call, an upgrade sets it, and the 200 (OK) carries the session's SDP (with `mc_implicit_request` and `mc_ssrc` when the upgrade's implicit floor request is accepted, TS 24.379 §6.4, TS 24.380 §14.3.5; the floor is then granted as on demand); outside a call such a re-INVITE stays a modification of the session (§8.3.2.1; the client cancels by MESSAGE then, §12.1.1.5). A participant whose call came over its session (Connect) is told of the call's priority changes by re-INVITE in the session's dialog (§6.3.3.1.6, §10.1.1.3.6). Fixed: both used to be lost: the cancel was answered as a session modification, so the group stayed in the emergency state (the next normal call of the user was an emergency call, its members invited with Replaces), and the notification was sent in a dialog the client does not have and retried without end. The lab scenario pre-established PE-10 covers the notification and the client's own upgrade and cancel over its session (a Linux client 346cf34 or later sends the re-INVITE in the session's dialog), the upgrade with an implicit floor request that is granted; the Android client's S85 covers the cancel |
| QoS through N33 (NEF) and the SIP core as application function | Not in present edition |
| Several devices of one user | Not in present edition: a user is logged in on one device at a time. The service configuration documents set `<max-simultaneous-authorizations>` to 1, a user profile above 1 is refused, and a second client of a logged-on user is answered 486 with warning 164 (MCVideo 166, MCData 228) until the first one logs off or its authorisation ends (TS 24.379 clause 7.3.3 steps 3a and 3b; the second binding of step 5b is what is left out) |
| Group call options | Not in present edition: audio cut-in, multi-talker groups and override with simultaneous talkers. Acknowledged group calls (TS 24.379 §6.3.3.3, timer TNG1) are done at the controlling MCPTT function, with these gaps and deviations: through the non-controlling function of a constituent group (§10.1.1.5.2.2 step 10, §10.1.1.4.2 "indication of required group members"; see the [feature list](FEATURES.md)) the controlling function of the temporary group awaits that function's 200 (OK) only while its own TNG1 runs, as the clause says, so only when the temporary group's own policy has affiliated required members, and an indication that arrives after the originator was answered changes nothing; what the non-controlling function does when a required member of its group does not answer is left open (§10.1.1.5.2.2 NOTE 4): it runs TNG1 from its own group document and proceeds (200 with warning 111, which the controlling function passes on to the originator in its own 200) or abandons (480 with warning 112, which the controlling function takes as a required member's refusal); a required member's refusal with warning "196 user participates under another constituent group" counts as a refusal, not as an answer; the `<non-acknowledged-user>` list names no member of a group behind a non-controlling function; a call joined in progress (§10.1.1.5.2.3) gives no indication; the optional in-dialog SIP MESSAGE "group call proceeded without all required group members" when a member answers or leaves later (§6.3.3.3 steps 1 b) and c), "may") is not sent; an originator whose call came over its pre-established session gets warning 111 but no `<non-acknowledged-user>` list (it has no dialog of the call for the SIP INFO request); after the expiry of TNG1 with fewer answers than the minimum number to start the function waits for the minimum, as the clause says, but only until the setup timeout (`setup_timeout_ms`, then 408 with warning 112: the clause sets no end to that wait), and a call that fails for want of participants while a required member is missing carries warning 112 too (local policy); a required member that cannot be invited (not allowed to join, the participant limit, no media ports) counts as one that refused; without `acknowledgement_timeout_ms` TNG1 takes the setup timeout, and without `acknowledgement_action` the action is `abandon` (TS 24.481 §7.2.4.2 u) reads only an unknown value so); `call_policy.minimum_participants` counts the originator, so the group document's `<on-network-minimum-number-to-start>` is that value minus one. MCVideo: the same timer and warnings 111 and 112 apply to an MCVideo group's `call_policy` (TS 24.281 §6.3.3.3, the code is shared), without a lab scenario, and the MCVideo elements of the group document (`<mcvideo-on-network-required>`, `<mcvideo-on-network-minimum-number-to-start>`) are not written; TS 24.281 has no `<non-acknowledged-user>`. The Android client and the dispatcher do not show warning 111 or the list |
| MCVideo | Not in present edition: more than one transmitter at a time, video conferencing, video modes (urgent, non-urgent, non real time), remote camera control and multiplexing (optional in TS 24.281 §6.2.10) |
| Discreet listening, MC logging and recording, lawful interception, charging | Not in present edition (the MCVideo server's recording of pushed video is not MC logging) |
| Performance | Not in present edition: access time, mouth-to-ear latency and MOS have not been measured |

## Known limitations

### Security and keys

- **Registration.** The service authorisation by third-party REGISTER (TS 24.379, TS 24.281 and TS 24.282 clause
  7.3.2) is offered by the Linux client and the Android app (`mcptt.authorise_by_register`, off by default: they
  authorise by PUBLISH, clause 7.3.3); both send one REGISTER per service on the registration, not one REGISTER with
  every body, and the Android app does not use it with IMS AKA. A server that refuses an authorisation by third-party
  REGISTER cannot tell the client, which got its 200 (OK) from the SIP core's registrar.
- **Keys.** The MC servers and the GMS fetch their keys with the requests of TS 33.180 annex D.2, with an access token
  of their own (clause 5.3.3). TS 33.180 gives access tokens to MC users only (clause 5.1, annex B) and does not say how
  a server or the GMS obtains one or which identity it names; OpenMCX makes each a confidential OAuth client of the
  IdMS that obtains its token with the client credentials grant (RFC 6749 section 4.4), with its public service
  identity (the GMS URI) as subject. A KMS of another vendor serves them if it accepts such tokens of the IdMS.
- **KMS request security (TrK/InK).** The KMS and the key management clients use direct HTTPS (TS 33.180 clause 5.3.2,
  where the TrK and InK "may" be used). With a user's pre-provisioned TrK and InK (the Linux client's and the KMS's
  `security.transport_keys`; the Android client's from the `transport_keys` of its provisioning file, moved into the
  Android Keystore at import), KMS requests are signed and the KMS verifies them (annex D.2.2; the time window is the
  KMS's `security.kms_request_window_seconds`, which the clause leaves to the KMS), and KMS responses are signed and
  their key set wrapped under the TrK (annexes D.3.1 and D.3.3.2); the InK signs, else the TrK. Where the texts leave
  details open (reported):
  - the Signature-ID and TrK-ID elements are not sent and, when received, not read: annexes D.2.2 and D.3.1 say
    Signature-ID "shall be present" when a signature is applied (TrK-ID when confidentiality is required), but annex
    D.3.5.3 types them xsd:string and no clause gives their text form; the signing key is named by the KeyName (the
    base64 XPK-ID, clause 9.3.5);
  - the 257-octet SAKKE RSK and the 65-octet ECCSI PVT do not meet the input length of the AES-256 key wrap of
    RFC 3394 (clause 9.3, which says it "shall be supported"), and the text does not say which other wrap a KMS uses:
    the padding of the ETSI test suite for TS 37.579 is used (n - 1 zero octets and one octet n before RFC 3394), as
    that test system's reading, not a 3GPP rule;
  - the References of signed KMS messages point to the schema's Id attribute, which annex D.3.5.1 types xsd:string
    rather than xsd:ID: it is resolved as an ID, as the ETSI test suite does (that test system's reading);
  - AES-128-GCM "shall be supported" for an encrypted KmsResponse (annex D.3.1) under the 256-bit TrK, and the text
    does not say which 128-bit key it uses: not implemented, such a response is refused;
  - a Time without a time zone (xsd:dateTime allows it; the annex D examples use it) is refused: it names no instant
    and the text does not say which zone it is in;
  - the KMS URI the KMS's documents carry (clause 3.1, a security domain identifier) and the address the KMS is
    contacted at (TS 24.484 clause 7.2.2.7 `<kms>`) can differ, and no configuration item gives the first: the Linux
    and Android clients' `security.kms_id`, by default the address;
- **ECCSI and SAKKE implementation.** ECCSI (RFC 6507) and SAKKE (RFC 6508, parameter set 1 of RFC 6509) are
  OpenMCX's own, on OpenSSL (`src/security/eccsi.cpp`, `src/security/sakke.cpp`). They reproduce the test data of
  RFC 6507 and RFC 6508 appendix A, and refuse
  hostile inputs: points off the curve or outside E(F_p)[q] (Z_T and the RSK are checked to be of order q),
  Identifiers outside the range 2 to q - 1, KMS secrets that do not match their public keys (`tests/test_ibe.cpp`,
  `tests/test_ibe_hostile.cpp`). Secret intermediate octets are wiped. Secret values take OpenSSL's constant-time paths where it has them (scalar
  multiplication, the Fermat inversions, `BN_FLG_CONSTTIME`), the SAKKE pairing's loop depends on the public q only
  and g^r is a Montgomery ladder with constant-time swaps; but F_p subtraction and the modular reductions are
  OpenSSL's general big number code, which is not constant time. The implementation has had no independent
  cryptographic or side-channel review.
- **MIKEY-SAKKE UID form** (spec defect, reported). TS 33.180 annex F.2.1.1 says "The full 256-bit output shall be
  used as the identifier within MIKEY-SAKKE (referred to as 'ID' in IETF RFC 6507 [9] and 'a' or 'b' within IETF
  RFC 6508 [10]. The resulting UID shall be base64 encoded." It does not say whether ECCSI (RFC 6507) and SAKKE
  (RFC 6508) take the 32 octets of the SHA-256 output or their base64 text. The KMS, the MC servers and the clients
  use the base64 text, as the KMS key set's UserID carries it (annex D.3.3.2); the ETSI test suite for TS 37.579 uses
  the 32 octets. The KMS, the MC servers and the GMS therefore do not interwork with a KMS or peer that uses the 32
  octets. The Linux and Android clients find the form at key provisioning: they validate the key set (RFC 6507 clause
  5.1.2, RFC 6508 clause 6.1.2) for the 32 octets first, then for the text, and use the form that validates for every
  ECCSI and SAKKE operation under that KMS (the ETSI test suite's reading where the KMS's keys are for the 32 octets,
  not a 3GPP rule; the Linux client's status file shows it as `key_management.uid_form`).
- **Home HTTP proxy** (TS 24.482 annex A.2.1.2). With `<http-proxy>` configured, the Linux and Android clients send
  their HTTP requests over a TLS tunnel to the proxy in absolute-form, the IdMS's directly. Not implemented, as the
  texts leave them open (reported): mutual TLS tunnel authentication with a certificate (TS 24.484 clause 7.2.2.7 g)
  gives the `<x509>` certificate but no private key) or with a pre-shared key (no PSK identity); a configuration that
  asks for either is refused. The KMS requests stay direct: TS 24.482 A.2.1.2 sends every request but the IdMS's
  through the proxy, TS 33.180 clause 5.3.2 lets the KMS be used without it, and no configuration item tells the UE
  which applies (reported). The Linux and Android clients' `security.kms_via_proxy` (off by default) sends them through the proxy,
  as the ETSI test system for TS 37.579 expects (that test system's reading, not a 3GPP rule), and then requires a
  TrK for each MC service user (clause 5.3.2: "for public safety users the TrK shall be used"). The MC servers and the GMS reach the other servers directly, not through the proxy with
  X-3GPP-Asserted-Identity (TS 24.482 annex A.2.1.3).
- **CSK key download** (TS 24.379 and TS 24.281 clauses 7.3.7 and 7.2.5, TS 33.180 clauses 5.8 and 9.2.1.4). The
  MCPTT and MCVideo servers send it on the operator command `csk-download <MC service ID>` and to renew a CSK before
  its Expiry time (see "Key expiry and CSK renewal"); the MCData server does not send it, because TS 24.282 clause
  7.3.7 step 5 requires the MCData signalling algorithm in the MIKEY message and no specification defines where or how
  it is coded (spec defect, reported). The Linux client accepts it for all three services, but not with identity hiding
  (an IDRi of type UID, clause 7.2.5 step 1 b)), and keeps DP_AES_128_GCM for MCData signalling (step 1 f), same
  defect). The Android client accepts it for MCPTT and MCVideo, but not with identity hiding.
- **XML content under an unknown XPK-ID** (spec defects, reported). A received SIP request whose signatures or
  encrypted XML elements name an XPK-ID (ds:KeyName) the receiver does not hold is refused with 403 and warning 139 or
  140 by the MC servers and the Linux and Android clients: the XPK of TS 24.379 clause 6.6.3.4.2 step 4 cannot be
  obtained, so the signature validation fails (step 5), and the decryption of clause 6.6.2.4.2 fails (step 3), although
  neither clause names the case (TS 24.281 and TS 24.282 the same). Where the texts give no outcome, today's behaviour
  is kept: in a SIP response (the only failure action, a 403, cannot answer a response; this holds for every
  verification or decryption failure in a response) the signatures under an unknown XPK-ID are not verified and the
  content stays encrypted; encrypted URI attributes (clause 6.6.2.4.3 has no failure step, no clause of 6.6.1.4 calls
  it, and its step 1 writes the parameter as ";=key-id") are left as received; a body without a ds:KeyName, whose key
  TS 33.180 clauses 9.3.4.2 and 9.3.5 leave "known ... through other means", is handled as before.
- **Profile.** The default lab keeps media and floor protection off; the protected fixtures use an explicitly configured
  E.6 numeric wire profile that has not been qualified against an independent peer. TS 33.180 assigns no code to
  DP_AES_128_GCM or DP_AES_256_GCM (table 8.5.4.1-1, spec defect, reported): DP_AES_256_GCM, which OpenMCX accepts for
  MCData signalling under the CSK (annex F.1.5), is recognised only when the profile names its code
  (`key_parameter_profile.algorithm_256`), and OpenMCX sends DP_AES_128_GCM (the default of NOTE 6).
- **SSRCs under shared keys.** Each endpoint keeps the history of RFC 7714 section 8.4: an SSRC it issued, or one it
  holds a stream for under its keys, is not given out again. The MC client and the MC server both protect SRTCP under
  the client's CSK. The SSRC the other side allocates for an endpoint's floor or transmission control messages (TS
  24.380 and TS 24.581 clause 4.3.3.1) is refused for a new stream when it is the endpoint's own or one already used
  under the key for another stream (an offer with 488 before the request changes anything, an answer by ending the
  dialog); a call going on keeps its SSRC, and a re-INVITE changing it is refused with 488. An endpoint does not give
  out an SSRC the other side has allocated for a call under way, even before its first packet. TS 33.180 gives no
  SSRC partition between client and server (RFC 7714 sections 8.4 and 9.4 ask that no SSRC
  repeats under one key), so two allocations made at the same time by the two sides cannot be kept apart; a
  coordinated allocation between the two is not designed yet (open, not a proved spec defect).
- **Key expiry and CSK renewal.** A key past its Expiry time (TS 33.180 annex E.6.10, "shall no longer be used") is
  neither used to protect nor to unprotect: media and floor control packets under it are not sent or are dropped, and
  XML or MCData signalling under an expired CSK is refused, never sent in clear; where the MCData server's answer to a
  request would need the expired CSK, the SIP engine's local error handling answers 500 (no response is specified)
  and no XML goes out. Call handling is unchanged: a private
  call whose PCK expires stays up without media; what a call should do then is not defined by the specifications
  (reported). CSK renewal (TS 33.180 clauses 9.2.1.2 and 9.2.1.4; see the [feature list](FEATURES.md)) works for MCPTT,
  MCVideo and MCData, with these deviations: the specifications give no renewal time, so the server's lead
  (`security.csk_renewal_lead_s`, 600 s), the clients' own renewal 30 s before the Expiry time and a CSK's Expiry
  time at the end of its maker's identity key period (annex E.6.10 ties it to no period) are OpenMCX's choices; a CSK a
  key download replaces is kept, receive-only and within its Expiry time, for the server's requests already protected
  under it (clause 9.2.1.4 says to discard it); nothing orders a key download against an authorisation renewal the
  client sends at the same moment (each side takes the key it saw last; both end on the same key in practice); floor and
  transmission control packets in flight under the old CSK when the key changes are dropped. The MCData CSK is renewed
  by the client alone, with a new CSK in each MCData service authorisation (TS 24.282 clause 7.2.2 step 3) and its own
  renewal 30 s before the Expiry time: the MCData server sends no key download (above). For what is in flight when
  the MCData CSK changes (an MSRP SEND request is not ordered with the SIP PUBLISH), the CSK replaced is kept
  receive-only and within its Expiry time for 30 s, by the MCData server from the renewal and by the client from the
  server's 200 (OK) (OpenMCX's choice: no specification gives a grace period); a client restarted without logging off
  (a new publication) leaves no earlier CSK. Not done: a retry of an MCData message refused because the server did not
  hold the new CSK yet (it follows the PUBLISH on the same connection, so this needs the SIP core to reorder them).
- **MCData between servers.** The protection under the SPK towards the other MCData servers configured in
  `mcdata.servers` (see the [feature list](FEATURES.md)) applies to the requests and responses between separate
  participating and controlling MCData servers (lab mcdata-split-protected; not towards an interconnected MCData
  system, which OpenMCX does not have). Choices where the texts leave it open: TS 24.282 clause 6.6.3.3
  protects the MCData Data signalling between the functions "if protection is configured" without naming the
  configuration; it is taken to be `<allow-signalling-protection>`, which TS 24.484 clause 10.4.2.7 item 12 describes
  as the protection "of MCData signalling" between MCData servers. As the MCPTT and MCVideo servers do towards their
  peers, content a peer sends in the clear is accepted (TS 24.282 clause 6.5 gives a receiver no check that protection
  was applied), and the SPK is provisioned directly in the configuration (TS 33.180 clause 9.2.3), with no expiry.
- **CRLs.** CRLs are retrieved from the CRL distribution point a certificate names (TS 33.310 clauses 6.3.1, 7.1 and
  7.6; see the [feature list](FEATURES.md)), with these deviations and choices. Only http URIs are fetched: LDAP, "the
  primary method" of clause 6.1a, is not supported, so a certificate whose distribution points are all LDAP fails the
  handshake (no valid CRL can be had); OCSP (clause 6.1b, "should") is not supported either. A certificate without a
  distribution point is accepted unchecked unless a CRL file is configured (clause 6.1.3a makes the extension mandatory
  for TLS entity certificates; clause 6.3.1 refuses an empty one only for NEs and SEGs). The limits are OpenMCX's
  choices, fixed in the code (`mcx::CrlRetrievalLimits`, Go `DefaultCRLRetrievalLimits`), not configuration keys: a
  fetch is given 5 s in all, a CRL at most 1 MiB, the cache 32 distribution points (least recently used evicted); a
  CRL is used until its nextUpdate but fetched again after an hour, so a newly revoked certificate is refused within
  the hour, and a failed refetch keeps the cached CRL while it is valid; a CRL without nextUpdate is refused (RFC 5280
  section 5.1.2.5). A distribution point that cannot be reached, with no valid cached CRL, fails the handshake (clause
  7.6, "treat this as an error"); it is not asked again for 30 s. The fetch blocks the handshake (the SIP engine's
  thread for SIP TLS) for at most the 5 s. There is no switch to turn retrieval off. The SIP core (Kamailio) does not
  retrieve CRLs: it reads the Credential Service's CRL file on a shared volume (`crl` of its `tls.cfg`), and the Go
  services check only their TLS clients' peers (they ask for no client certificate); the MCPTT-2 Diameter TLS of freeDiameter (GnuTLS) does not check CRLs. The Linux client's `tls.crl_file`, with
  every certificate of the chain needing a current CRL of its issuer there (the CA's own certificate included, which
  names no distribution point), is read for each HTTPS request and at each SIP TLS handshake; a SIP flow already up is
  not closed when its peer is revoked later. MSRP over TLS (`msrps`, `mcx::msrp::TlsConfig`) checks the peer's chain
  the same way on both sides of the connection (and against an optional CRL file), but no C++ program offers or
  accepts `TCP/TLS/MSRP` yet: the MCData server and the Linux client use `TCP/MSRP` only, so this checking is covered
  by unit tests (`test_msrp_crl`) and by no lab. A refused handshake fails the MSRP connection like any other
  connection failure (`mcdata_media_failed`, its reason naming the verification error, e.g. "certificate revoked"):
  nothing is delivered, and the SIP session of the communication is not ended at once but by its media leg's
  time-out (`mcdata.media.session_ms` or `idle_ms`). The fetch of a CRL not yet cached blocks the poll of the endpoint
  (the MCData server's event loop) for at most the 5 s; a connection already up is not closed when its peer is revoked
  later. The Android
  client checks the certificates that name a distribution point, with the same limits (`CrlRevocation`), but has no
  CRL file; its fetch goes directly to the distribution point (through the provisioned address map, never through the
  home HTTP proxy), and an answer with a transfer coding (chunked) is refused.
- **Push and pull of video (protected).** The PCK of an MCVideo push or pull is encrypted to the MCVideo server's PSI:
  TS 33.180 clauses 7.2.7.2 and 7.2.8.2 name "the identity of the MCVideo server" without defining it (reported).
- **GMK of a broadcast hierarchy group (clients).** A client learns of a group-broadcast or user-broadcast group only
  from the hierarchy call's invitation (no client-side document names the hierarchies its groups belong to), so it
  subscribes to the broadcast group's GKTP then (TS 33.180 clauses 7.3.4 and 7.3.5): the first call on the group is
  answered after that subscription's NOTIFY (183 meanwhile), keeps the subscription for later calls, and is refused with
  488 when the GMS refuses it or no GMK comes within 10 s.
- **SIP core access.** TS 33.180 clause 6.2.1 requires IMS AKA (TS 33.203) for SIP core access, also with a SIP core
  that is not an IMS, and TS 33.203 annexes N.1 and O.1.1 exclude SIP digest and TLS access security on access networks
  defined by 3GPP. OpenMCX chooses the scheme per private user identity, as the HSS stores it (TS 29.228 clause 6.3.1
  step 4): an identity provisioned for IMS AKA registers through the P-CSCF with a software ISIM (K and OPc of its own,
  MILENAGE, or the test algorithm of TS 34.108 clause 8.1.2 for a conformance test system; see below), the security agreement and
  IPsec ESP security associations in transport mode, SIP over TCP or UDP inside them (UDP: requests of 1300 bytes or
  more over TCP, RFC 3261 section 18.1.1; no SIP outbound over UDP, which would need STUN keepalives); every other
  identity uses SIP digest over TLS. IMS AKA is used by the Linux client inside the UE of [tutorials
  8](../tutorials/end-to-end/08-ims-aka-over-oai-5g/README.md), 4,
  [5](../tutorials/end-to-end/05-mcx-over-srsran-5g/README.md) (5G, with the compose profile `ims-aka`) and
  [6](../tutorials/end-to-end/06-mcx-over-4g-open5gs-oai/README.md) (4G) and by the `aka` and `aka-udp`
  regression labs; the SIP core makes the vectors itself (Kamailio `ims_auth`, no HSS over Cx), offering AKAv2-SHA-256
  and then AKAv1-MD5. The UE and the P-CSCF offer and select the integrity and encryption algorithms of TS 33.203
  annexes H and I (AES-GCM, AES-GMAC, HMAC-SHA-256-128, HMAC-SHA-1-96, AES-CBC, NULL). After a re-registration
  the P-CSCF keeps sending over the old set until the UE's first message over the new one, and both ends delete the
  old set once its pending transactions are over; the new set of a failed authentication goes likewise (clause 7.4).
  A new challenge deletes the earlier incomplete registration SAs of the same UE, and a temporary set ends after
  reg-await-auth (clause 7.4.2a, TS 24.229 clause 5.2.2.2). The P-CSCF refuses a REGISTER that starts an
  authentication (400, over the set it came on) while three sets of its IMPI, six SAs per direction, would stay over
  all its contacts (clause 7.1 rule 3), counted and reserved in one step. Every refusal of a request received over a
  set goes back over that set, over UDP from port_pc to the UE's port_us (clause 7.1). The SIP core keeps the
  registrations and its SQN in memory and has no S-CSCF restoration: after its restart it answers each UE's next
  reregistration with 500 (TS 24.229 clause 5.4.1.2.3A), the UE registers anew (clause 5.1.1.4.1: initial
  registration after a 403, 408, 500 or 504 to a reregistration) and resynchronises once (AUTS). An AUTS over the set
  in use (a stale SQN at a reregistration the core still knows) cannot occur with this SIP core and is not tested. Not done yet: the P-CSCF's early switch to the new set when "the old
  SAs have only a short time left before expiring" (clause 7.4.2a, open implementation point: the text gives no value
  for it; the P-CSCF switches at the UE's next message over the new set or at the old set's expiry); emergency
  registration (TS 24.229 clause 5.1.6); IPv6 (the IMS AKA path is tested on IPv4 only); the discovery of the P-CSCF (TS 24.229 clause 9.2.1: its
  address is configured). The Credential Service issues digest credentials only (an identity provisioned for IMS AKA
  gets none), so the dispatcher inside the 5G or 4G UE of tutorials 3, 5 and 6 keeps SIP digest over TLS on 3GPP
  access: a deviation from TS 33.180 clause 6.2.1. The MCX Admin activation can offer IMS AKA to the Android app
  (`activation.ims_aka.pcscf`, the P-CSCF it registers through). The app registers with IMS AKA when the phone's card
  gives it carrier privileges, the card's ISIM holds its identities and the activation offers IMS AKA, on Wi-Fi as on
  mobile data: the AKA runs on the card, the security associations are the platform's (Android IpSecManager, one per
  socket). Without such a card it uses SIP digest over TLS on Wi-Fi and does not register on mobile data; it never
  falls back to digest after an IMS AKA failure (TS 33.203 clause O.1.1 NOTE 2). The card's public user identity is
  barred and its registration binds the MC user's identity, the default one of the subscription's implicit set (TS
  23.228 clauses 4.3.3.3 and 4.3.3.4); `tools/load-card-keys.py` puts the card's subscription and keys into the SIP
  core's database from an owner-only key file. Own deviation: Android's IPsec API (up to API level 37) has no
  AES-GMAC, which TS 33.210 clause 5.3.4 says "shall be supported" for the ESP profile of TS 33.203 annex H; the app
  offers the other algorithm pairs, the P-CSCF selects among them. Checked on one Android 16 phone with a
  sysmoISIM-SJA5 card over Wi-Fi (registration, reregistration on a new set after a network-initiated
  re-authentication, private call, SDS, MC log-off, de-REGISTER), not yet over a 4G or 5G radio. The carrier-privilege
  rule on that card (ARA-M) names the debug build's signing certificate: for the lab only; a release needs the
  operator's rule for the release certificate.
  The Linux client is a research and test client, not a client for operational use. It uses SIP digest over TLS for
  identities provisioned with a digest password, on non-3GPP access (the regression labs, tutorials 1 and 2, the
  unit-test tutorials), and IMS AKA for identities provisioned with an IMS AKA subscription, with its credentials held
  in software. On a terminal without 3GPP access (the `aka` labs,
  [tutorial 10](../tutorials/end-to-end/10-openmcx-ue-conformance-check/README.md), a PC, a VPN to a test system) and on a device behind
  an MC gateway UE that routes for it (TS 23.280 clause 11, TS 33.180 clause 5.12.1), these are the IM credentials that
  TS 33.180 clause 6.2.1 allows for "non-3GPP-only MC UEs not equipped with UICC" (TS 33.203 clause 9, TS 24.229
  clause 5.1.1.1B.1). **For testing and debugging only**, the client also runs inside the emulated UEs of tutorials 4,
  5, 6 and 8, which emulate their own USIM in software: there its software credentials are a deviation from TS 33.203
  clauses 4 ("IMS authentication keys and functions at the user side shall be stored on a UICC") and 9 ("The IMC
  shall not used if ISIM or USIM is present"), a deviation of these test beds, never a configuration for operational
  use.
  On non-3GPP access (Wi-Fi, a control room, the labs) TS 33.180 allows SIP digest with TLS (TS 33.203 annexes N and O;
  ETSI TS 103 765-2 clause 6.1.1 does the same for FRMCS on-board applications); what is done is in
  [FEATURES.md](FEATURES.md) (SIP digest). Where OpenMCX still departs from those annexes:
  - **Client certificates (annex O.2.1).** By default the SIP core asks every peer, the clients included, for a
    certificate of the system CA, which the annex forbids ("The P-CSCF shall not request a certificate in a Server
    Hello Message from the UE"). It is kept as the default because it is used: a client's device certificate comes
    from the Credential Service at activation, its revocation (CRL) closes SIP access for a revoked device, and the
    certificate's name binds a client's ACK and CANCEL to its dialogs and transactions. A site that follows the
    annex sets `"sip_core": {"client_certificates": "none", "access_name": ...}` ([usage](USAGE.md#sip-core-access-without-client-certificates)):
    the SIP core then asks no certificate of a peer that reaches it under the access name, and binds a client to
    its TLS connection (address and port, clause O.2.2) instead. It still asks one of a peer that names it
    `sip-core` (the servers, and a client configured with that name, such as the 1.0.0 clients). With `"none"`, a
    revoked device certificate no longer closes SIP access (suspend or retire the account's SIP credential instead),
    and the combination with the P-CSCF of IMS AKA is not tested in a lab.
  - **No security agreement and no TLS integrity protection indicator** (clauses O.1.4, O.2.2 and O.4.3): TLS is set
    up before the initial registration (clause O.2.3, where sip-sec-agree is not used), the SIP core is P-CSCF and
    S-CSCF in one, and it authenticates every request by digest instead of taking a registered TLS session as
    "authentication complete". TLS session identifiers are not kept or renegotiated (clause O.4.2).
  - **MD5 is still accepted** next to SHA-256, as annex N.2.1.1 allows ("still supported but not recommended"), for
    the 1.0.0 clients' sake where they answer it, and it is the only algorithm offered to an identity whose SHA-256
    hash is not stored (a subscriber table or Credential Service from before this change; the hash cannot be made
    from the MD5 one, so such an identity gets it at its next SIP credential).
  - **A client older than this change** (1.0.0) does not check the Authentication-Info of the 200 (OK); the current
    clients refuse a registration whose 200 (OK) to a response with qop "auth" lacks a valid one, and accept a
    registrar that offers no qop (an OpenMCX 1.0.0 SIP core) as before. The 1.0.0 Android app counts one nonce
    count for all its challenges, so the SIP core's nonce-count check (clause N.2.3) answers many of its requests
    with a new challenge (stale) first; it answers that and works, with more round trips.
  - **Not done:** the SIP digest proxy authentication's check that the asserted identity is in the implicit
    registration set (clause N.2.1.2: there are no implicit sets for digest identities), the dynamic password
    change with two stored H(A1) (clause N.2.5: a new SIP credential replaces the old at once), the IP address check
    table without TLS (clause N.2.1.1: digest is only used over TLS, or over TCP in the labs' debug mode), and
    auth-int.
- **Transport.** SIP of the digest identities uses TLS 1.2 or later, by default with client certificates (see SIP core access), not
  a qualified TS 33.203 Gm profile, and the servers' Diameter uses TLS rather than NDS/IP. The lab's common-service
  configuration shares client credentials between the services and needs further secret isolation for production. Every
  TLS client and server (HTTP, SIP, MSRP, the SIP core and P-CSCF, MCX Admin) follows the TLS profile of TS 33.210
  clause 6.2 that TS 33.180 clause 6.1 refers to: TLS 1.2 and 1.3, TLS 1.2 only with ECDHE and AEAD suites, no finite
  field Diffie-Hellman (include/mcx/tls_profile.hpp; checked by tests/integration/tls_profile_check.py). A test system whose
  PIXIT only allows TLS 1.2 RSA, PSK or NULL suites (TS 37.579-5 px_MCX_TLS_CipherSuite) is refused.

- **Reg event package** (RFC 3680; TS 24.229 clauses 5.1.1.3, 5.2.3 and 5.4.2.1) is served by the SIP core to the
  Linux client, the Android app and the P-CSCF; the operator starts a network-initiated deregistration or
  re-authentication of one private user identity (shortened registration, TS 33.203 clauses 5.1.2 and 6.1.4) with the
  commands in USAGE.md. The first NOTIFY of a subscription has the registrar's current contacts, and an ended
  registration is not kept for a later subscription (dependencies/kamailio patch 0009), also for a UE that registers
  again within milliseconds of a "deactivated" deregistration, while the ended document is still stored (patch 0010: the
  first NOTIFY is the registrar's whenever it has a contact). A network-initiated deregistration reaches the MC service
  servers after the PUBLISH of its document has been notified, so a UE that registered again at once can be authorised
  on its new registration first: its third-party REGISTER (Expires 0) carries that document, and the MCPTT, MCVideo and
  MCData servers end a binding only if it was made from one of the registrations it ends (the Call-ID of the client's
  REGISTER, `deregistration_ends_binding`; event `deregistration_of_older_registration` otherwise). A user-initiated
  deregistration names no registration and ends the binding (the SIP core sends it only once no contact is left).
  Fixed: the new binding was removed (calls 480, subscriptions to the user's affiliation 404). Own deviation not fixed yet: the
  P-Charging-Vector (charging correlation, TS 32.260) is carried only in the P-CSCF's reg event dialog (clauses 5.2.3, 5.2.4, 5.2.5.2, 5.4.2.1.1 and 5.4.2.1.2): the
  P-CSCF's REGISTER (clause 5.2.2.1 item 3) and the other requests and responses of the P-CSCF and the SIP core carry
  none, so neither do the UEs' own reg event dialogs.
- **sec-agree option-tag in Proxy-Require** (spec defect, to report). After the security agreement the Linux client
  sends Security-Verify and `Require: sec-agree` in every request (RFC 3329 section 2.3.1) but ACK and CANCEL (RFC 3329
  table 1, TS 24.229 tables A.7 and A.23, RFC 3261 sections 8.2.2.3 and 9.1) and PRACK, and `Proxy-Require: sec-agree`
  in INVITE and OPTIONS only: for the other methods TS 24.229 annex A gives Proxy-Require "n/a" for the UE, against
  the RFC 3329 MUST it imports, with no text for the weaker status (clause A.1.1); for PRACK RFC 3329 contradicts itself
  (section 2.3.1 "all the subsequent SIP requests", table 1 "-") and TS 24.229 table A.91 has no Security-Verify. The P-CSCF removes the sec-agree option-tags and Security-Verify before the
  SIP core (TS 24.229 annex A, proxy role: Security-Verify "x"), after checking that Security-Verify of every later
  request but ACK, CANCEL and PRACK mirrors the Security-Server of the agreement (RFC 3329 section 2.3.1); a missing
  or modified one is refused with 494 and the unmodified list.
- **P-Access-Network-Info** (TS 24.229 clauses 5.1.1.2.1 h) and 5.1.2A.1.1, "if available to the UE (as defined in the
  access technology specific annexes)"). The clients never send it: on 5GS and EPS (annexes U and L, "The UE shall
  always include the P-Access-Network-Info header field where indicated") it needs the serving cell, which the Linux
  client inside the UE of the tutorials cannot read from the modem (own deviation, tutorials 4, 5, 6 and 8); no
  annex defines it for plain IP or a VPN. For a test system, `sip.access_network_info` (off by default) gives the
  value the Linux client inserts in every request but CANCEL and ACK and every response but those to CANCEL, the
  initial REGISTER included as the ETSI test suite for TS 37.579 expects (its reading; TS 24.229 asks for it there
  only with a security association or TLS session).
- **Media feature tags of RFC 3840** (spec gaps, reported). TS 24.229 clauses 5.1.1.2.1 c), 5.1.3.1 and 5.1.4.1:
  "The UE shall include the media feature tags defined in RFC 3840 [62] and RFC 5688 [120] for all supported streaming
  media types" in the REGISTER Contact, the initial INVITE and the responses to it. RFC 3840 section 10 ties each tag
  to an SDP media type, so the Linux and Android clients send `audio`, `application` (the floor control,
  transmission control and IP connectivity streams are `m=application`) and, with MCVideo, `video`. Left open by the
  texts: MCData's MSRP stream (`m=message`) has its tag `+sip.message` in RFC 4569, which TS 24.229 does not cite, so
  it is not sent; and whether RFC 5688's `sip.app-subtype` applies to the `m=application ... udp MCPTT` and `MCVideo`
  formats, for which TS 24.380 clause 12.1.1 and TS 24.581 register no media type: it is not sent.

### Media and floor control

- **Media addresses.** By default the servers accept media only from the address and port in a client's SDP and send
  to them. `media.latching` (RFC 4961; docs/FEATURES.md, "Clients behind a NAT") makes the MCPTT and MCVideo servers
  learn them from the client's packets instead. Not done:
  - the relay of a participating function (separate participating and controlling servers), calls over a
    pre-established session (their addresses come from ICE), MCData IP connectivity and the MCData media plane
    (MSRP): these still use the SDP addresses only, and a participating server refuses an SDP address that is not
    the client's whatever the option says;
  - protected media in a call without media plane control: it has no channel the server can authenticate, so its
    stream does not latch;
  - a stream latches once per negotiated SDP and is not moved by later packets: a client whose NAT binding changes
    during a call must send a new SDP offer. In the clear, the SSRC is all that tells the client's first packet from
    a forged one, as for any clear floor control message; where the configuration names the client's host, only
    that address can latch;
  - a P-CSCF that checks the SDP address against the sender's (`sip.core_checks_media_address`, TS 24.229 clause
    5.2.7.2) refuses a client behind a NAT before the server sees it;
  - MCVideo transmission control messages are not repeated, so one sent before the client's channel latched is lost
    (MCPTT floor control repeats until the Floor Ack). The Linux client sends keepalives for MCPTT calls only
    (`media.nat_keepalive_s`); the lab covers MCPTT, with clear and with protected floor control and media.
- **Jitter.** The servers relay RTP as it arrives: no jitter buffer, no loss or reordering handling at the media
  distribution function (it does not decode what it relays). The Linux client reorders received speech and conceals
  its losses with silence (`media.reorder_ms`); it has no adaptive playout delay, no decoder-based concealment, and
  does neither for multi-talker mixing, live audio (`media.live`) or video.

### MCPTT

- **Affiliation of other users** (MCPTT and MCVideo: TS 24.379 clauses 9.2.2.2.3, 9.2.2.2.4, 9.2.2.2.8 to 9.2.2.2.10;
  MCData: TS 24.282 clauses 8.3.2.3, 8.3.2.4, 8.3.2.8 to 8.3.2.10). The authorisations are the user profile's
  `<allow-request-affiliated-groups>` or `<allow-request-to-affiliate-other-users>` for a subscription (clause
  9.2.2.2.4 step 4, TS 24.282 clause 8.3.2.4 step 4, names no element; own reading), and
  `<allow-request-to-affiliate-other-users>` for negotiated mode and for mandatory mode (clause 9.2.2.2.3 step 4, TS
  24.282 clause 8.3.2.3 step 4, names no element either; own reading; others get 403). MCData reads them from the
  MCData user profile (TS 24.484 tables 10.3.2.7-5 and 10.3.2.7-6; `request_affiliated_groups` and `affiliate_others`
  in the user's `mcdata` section of the site file), not from the MCPTT profile. In mandatory mode the PIDF must name
  the target and its client (else 403, where step 9 answers 200 and ignores it), and the target's entity tag is kept,
  so that its client's next PUBLISH with SIP-If-Match still matches (local choice). Lab affiliation-other-split checks
  the mandatory mode for MCPTT, on one server and passed on (MCVideo not in a lab); lab affiliation-other-mcdata the
  three MCData procedures (wire verifier over TCP). Neither TS 24.379 nor TS 24.282 has an originating procedure for
  the negotiated-mode MESSAGE, so it is passed on as clause 9.2.2.2.9 (TS 24.282 clause 8.3.2.9) passes on a PUBLISH.
  Its From header is the server's; the requester is in `<mcptt-calling-user-id>` (`<mcdata-calling-user-id>`).
  Another MCPTT or MCVideo server is found by peer registration, or else the controlling server of a
  participating-only server (clause 9.2.2.2.10 NOTE 4). An MCData server forwards these requests likewise (TS 24.282
  clauses 8.3.2.9 and 8.3.2.10, NOTE 4 of both; lab affiliation-other-mcdata-split, wire verifier at the controlling
  server over TCP): a participating-only server to its controlling server, which knows a user's participating server
  once the user has affiliated or sent a request through it and answers 404 for any other target, as an MCPTT
  target no server serves. A forwarded subscription is forwarded with its NOTIFY requests and the subscriber's
  requests in its dialog, each server between the two holding a dialog on either side; it ends with the subscriber's
  binding, but is not ended at the subscriber when a server on the way restarts (the subscriber's next refresh is
  answered 481). A subscription
  to another user's status is granted at most 3600 s. MCData: a user's own client keeps one affiliation status
  subscription (a new one replaces it, granted the 4294967295 s that clause 8.2.3 asks for); the subscriptions of other
  users are as many as are made.
- **Private calls.** Call forwarding follows the called user's profile settings (see the [feature list](FEATURES.md)),
  with these limits. `<max-immediate-forwardings>` is 1 when the site sets none (a local choice), and a call whose
  client sends no `<forwarding-immediate-list>` or `<forwarding-other-list>` is not limited. At TNP1 expiry with warning
  174 (§6.3.2.5 step 1, which skips the CANCEL of step 2) the invitation to the called user is cancelled all the same,
  as the call has ended. The forwarding SIP MESSAGE of §6.3.2.6 and the controlling function's handling of it
  (§11.1.9.4) are one step on this combined server; a functional alias target is resolved to a user of the server's
  choosing among those that have activated it, other than the caller and the called user (§11.1.9.4 8) b) iii)), and an
  alias nobody else has activated ends the forwarding after the 480/175 (8) b) i)). The forwarding decision is taken by
  the server that controls the call, from the called user's profile at the CMS, also when another server serves the
  called user. TS 24.379 has no procedure by which a client changes its forwarding settings: they change only through
  the CMS (an uploaded user profile document, TS 24.484 §6.3.4.3). The site file keys of before the profile settings,
  `forward_immediate` and `forward_no_answer`, are refused at start-up. A Priv-Answer-Mode "Manual" (the commencement
  mode a forwarded or transferred call carries on, TS 24.379 §11.1.1.2.1.1 steps 14A a) and 14C a)) is not passed on
  (§11.1.1.3.1.1 step 18 a)); without an Answer-Mode the INVITE to the called user then has Answer-Mode "Manual"
  instead, so that the called user's own automatic Answer-Mode Indication does not answer the call (§6.3.2.2.5.2 step
  5). This is the outcome the terminating procedure gives a Priv-Answer-Mode "Manual" (§11.1.1.3.2 step 13 c): manual
  commencement); step 18 a) alone would let the target's own Answer-Mode Indication decide (step 12 b)). A call
  forwarded or transferred from a manual call rings the target (tests/integration/private_services_scenario.py PS-08 and
  PS-11 answer it there). Of the caller's application/vnd.3gpp.mcptt-info+xml (§6.3.3.1.2 step 11) the INVITE to the
  called user carries the transfer and forwarding indications (`<call-transfer-ind>`, `<call-forwarding-ind>`,
  `<forwarding-sequence-number>` and the forwarding details) and the `<forwarding-immediate-list>` and
  `<forwarding-other-list>` (§11.1.1.2.1.1 14C) e) ii)).
- **Announced private call transfer over pre-established sessions** (spec gaps). TS 24.379 §11.1.8.2.3 step 2 b)
  reads the target's `<replaces-header-value>` from "the 200 (OK) response received for the MCPTT call", which over a
  pre-established session does not exist on either side. A target offered the call by Connect (§6.3.2.2.5.3) never
  sees the `<transfer-announced-ind>`, so this server, answering for it, names the session's dialog itself, as the
  client would by §6.2.3.1.1 step 7a) ("Call-ID;from-tag;to-tag", the from-tag this server's); a target offered it by
  re-INVITE in the session's dialog names that dialog in its own 200 (OK). A requester whose announcing call goes over
  its own session gets the value in the REFER's 200 (OK), which for a call with `<transfer-announced-ind>` waits for
  the controlling function's answer, as §11.1.1.3.1.2 step 15 has it only for a call to a functional alias; a target
  that answers that call after the REFER's transaction timeout (Timer F, 32 s) leaves the requester without it. A
  Replaces naming a target's session replaces the call over that session; the call with Replaces always reaches the
  target as an INVITE, never over another free session of the target. The Linux client, as a target, refuses such an
  INVITE (486, its session in use), so the lab coverage of a target's and of a transferred user's session is the
  Android app's (android/tests/scenarios.py S91); the requester's session is covered with the Linux client
  (tests/integration/private_services_scenario.py PS-18, its PS-18b and PS-18c holding two calls in turn over one
  session).
- **Group call being released.** A request for a group whose call this server is releasing (every remaining dialog
  ended by its BYE, the answers outstanding) creates a new call (TS 24.379 §10.1.1.4.2 steps 9 and 14); the new call
  invites the members still in the old one once they are out of it, or after 5 s, as a broadcast does for the calls it
  preempts.
- **Group call answer mode.** The INVITE of a prearranged, broadcast, emergency, imminent peril or ad hoc group call
  to a member (on demand, or the Connect or re-INVITE over a pre-established session) commences as the member's own
  Answer-Mode Indication of its last poc-settings PUBLISH says (TS 24.379 §10.1.1.3.2 and §17.3.2.1.2 steps 7 and 8,
  §6.3.2.2.5.2 step 8, §6.3.2.2.6.2 step 5), sent as an Answer-Mode header field. Only a member whose client has
  published no service settings (an authorisation by REGISTER) gets the call policy's `answer_mode` (default `Auto`)
  instead of the 480 with warning 146 of step 3. A member served by a peer server gets no Answer-Mode: that server's
  terminating function adds its own (§6.3.3.1.2 step 10).
- **Broadcast group calls.** Group-broadcast and user-broadcast hierarchies are a project profile, because TS 24.379
  §4.12 defines no procedure for them.
- **Ad hoc group calls.** End-to-end security (TS 24.379 §17.4.2.2 step 11, TS 24.281 §22.4.2.2) uses one of the
  preconfigured groups configured in `mcptt.adhoc_call.security_groups` (`mcvideo.adhoc_call.security_groups`), the
  local policy of step 11: the first one with `<preconfigured-group-use-only>` "true" (§17.1 NOTE 1) and protected
  media that lists the caller, one listing every invitee preferred; a listed group without that element is skipped.
  It is not derived from the participant criteria, and an invitee that is not a member of it is not invited (it holds
  no GMK of the group). Not done: end-to-end security for ad hoc calls whose participants are on
  separate servers was not exercised (`call-types-split` stays clear). Floor control is protected under each user's
  CSK (TS 33.180 §9.4.2) when the server's `security` block sets `protect_floor` (the setting its clients read; an ad
  hoc group has no group document with `<protect-floor-control-signalling>`), and a caller without a CSK is then
  refused with 488.
- **Functional aliases.** Activations last until the user deactivates them: TS 24.379 §9A.2.2.2.3 step 5 and
  §9A.2.2.3.3 step 3 fix their Expires at 4294967295 s, and the automatic deactivation of §9A.2.2.3.6 (by an
  administrator, or on expiry of the alias association) has triggers outside the standard, which the server does not
  provide. The lists of the alias-to-alias call policy (`<ListOfAllowedFAsToCall>`,
  `<ListOfAllowedFAsToBeCalledFrom>`, warnings 171 and 172) are configured per alias
  (`functional_aliases[].allowed_to_call`, `allowed_called_from`), the same for every user of the alias, where
  TS 24.484 allows them per user profile entry; both checks are made at the server of the caller, also the 172 that
  TS 24.379 §11.1.1.3.2 step 10 (TS 24.281 §10.2.2.3.2 step 6B) places at the terminating participating function.
  On separate servers the participating server's NOTIFY with the owning server's outcome of a PUBLISH (§9A.2.2.2.7)
  carries that PUBLISH's `<p-id-fa>` again, which §9A.2.2.2.5 step 2c names only for the first NOTIFY (still
  `activating`); the client learns which request the outcome answers (§9A.2.1.3).
  The subscription to the users of an alias is authorised at the server owning the alias by the local policy of
  TS 24.379 §9A.2.2.3.4 step 5: the users that may activate the alias; the application/simple-filter+xml body of the
  client's SUBSCRIBE (§9A.2.1.3 step 2b) is passed on but not required. TS 24.281 §20.2.2.2.10 step 3 names the users
  of the alias by the resolution procedure of §20.2.2.2.8 and gives no SUBSCRIBE to the owning server; the MCVideo
  server passes the subscription on as TS 24.379 §9A.2.2.2.10 does.
- **Temporary groups** formed by the GMS (TS 24.481 6.3.14) are applied as group regroups. A call on one reaches the
  constituent groups controlled by another MCPTT server through that server's non-controlling function (TS 24.379
  clauses 10.1.1.4.1.2 and 10.1.1.5, TS 24.380 clause 6.5; see the [feature list](FEATURES.md)); this server invites
  the members of the constituent groups it controls itself, as for a group regroup, so only the calls of those other
  servers' groups are joined to the temporary group session when in progress. A member of a constituent group
  controlled elsewhere places its call on the temporary group through that group's non-controlling function (TS
  24.379 clauses 10.1.1.3.1.1, 10.1.1.5.5 and 6.3.4.1.4), with these limits: MCPTT only; only when no call of the
  group is ongoing (the clause covers no other case; 486 otherwise); the caller's implicit floor request is not
  taken (it asks for the floor once answered); a request with an emergency, imminent peril or alert indication goes
  straight to the temporary group's controlling function as before, because clause 6.3.4.1.4 step 4 gives the
  non-controlling function's INVITE no such indication; the controlling function answers that INVITE at once (clause
  10.1.1.4.2 step 14 f)) and so starts no TNG1 for it; the call ends for the group when its initiator's release
  policy says so, the non-controlling function then ends its leg, and that ends the temporary group session by the
  release policy of the temporary group (the leg is the initiator's side there). TS 24.379 clause 6.3.1.1 lists no
  INVITE with the isfocus media feature tag towards a controlling function, while clause 6.3.4.1.4 step 1 sends one:
  it is taken by clause 10.1.1.4.2 step 14 f). Deviations: at the controlling function
  each non-controlling function is one floor participant (the constituent group's identity), its Floor Requests are
  ranked by the Floor Priority it relays capped by the negotiated `mc_priority`, without pre-emption, and not by the
  temporary group's policy (local policy, TS 24.380 clause 4.1.1.4); the non-controlling function acknowledges a
  client's Floor Release itself with Source 2 (TS 24.380 clause 8.2.3.11 has no value for a non-controlling function
  answering its clients); a constituent group is in one temporary group session at a time (486 otherwise); a
  participating server learns of a temporary group from the regroup notice of the function controlling the member's
  constituent group, so with constituent groups controlled elsewhere its `group_controllers` names the temporary
  group's controlling function (a configured controller takes precedence over a regroup record kept only to pass a
  notice on); a participating server sends a call on a group regroup based on a preconfigured group, and
  one on a temporary group whose constituent group has the same controlling function, straight to that function with
  `<mcptt-calling-group-id>` set from the client's `<associated-group-id>` (TS 24.379 clauses 10.1.1.3.1.1 and
  6.3.4.1.4); over an emergency or imminent peril temporary group session the INVITE to a non-controlling function
  carries the indication and the Resource-Priority header field of the state and that function's invitations copy
  them (clauses 6.3.3.1.2 step 11 and 6.3.4.1.2 step 6), but a change of the state during the call is not passed to
  the non-controlling function (no clause gives it a re-INVITE), the clients of a call joined in progress are not
  told the state, and the constituent group's own emergency state is not changed. Fixed: a participant's re-INVITE
  in a call on a group regroup or temporary group (the cancel of an emergency or imminent peril state, clause
  10.1.1.4.7) was refused 403 for want of the constituent group, which a client names only in its initial INVITE. The
  active floor request queue of a joined call is moved to the controlling function (TS 24.380 clause 6.5.2.3.3 steps 2
  and 3) only once that function has given the floor state over the link after the ACK, not at the ACK itself: it
  discards floor control messages in 'G: Initialising' (clause 6.3.4.1), which a new temporary group session is in
  until every constituent group answered; a request queued by an implicit floor request (no Floor Request message to
  copy, step 2a i) goes with only its Floor Priority. At the controlling function, while it holds the floor or a
  queued request for one client behind a non-controlling function, the Floor Requests of the other clients behind it
  wait on the link in arrival order (local policy; they are answered with Floor Queue Position Info, their place
  counted after the floor request queue, or with Floor Deny cause #1 without queueing) and go to the arbitration one
  at a time when a Floor Release or Floor Request over the link finds the group's request ended, not when the
  arbitration ends it on its own (a waiting request then waits for the next message over the link). TNG3 (TS 24.379
  clause 6.3.3.5) does not run at a non-controlling function while the group's call is part of the temporary group
  session, also for a call started for it (clause 10.1.1.5.2.2, which names no timer), and starts again with its full
  duration when the call is split (clause 10.1.1.5.2.4). Not done: chat temporary group sessions through a
  non-controlling function (TS 24.379 clause 10.1.2.4.1.1A; the members of a chat temporary group join at its
  controlling function as before); dual floor control (TS 24.380 clauses 6.3.6 and 6.5.4.2 step 3); protected floor control
  and media on the link between the functions (the lab runs it clear). Not run in a lab: the controlling function's refusal of the
  non-controlling function's INVITE
  (clause 10.1.1.5.5, "other final SIP responses": the call goes on with the group's own members).
- **MCVideo temporary group sessions through a non-controlling function** (TS 24.281 clauses 9.2.1.4.1.2, 9.2.1.5.2
  and 6.3.4.1.3, TS 24.581 clause 6.5; see the [feature list](FEATURES.md)) share the MCPTT design above and its
  deviations (the constituent group is one transmission participant at the controlling function; one temporary group
  session per constituent group; the routing by `group_controllers`). Where the MCVideo texts are silent or disagree,
  the server does this:
  - TS 24.581 has no 'G: Initialising' state (clause 6.3.4.2.2 step 3 covers only a session that is "not a temporary
    group session", and the NOTE of clause 6.3.5.2.2 says temporary group calls are not supported in the release),
    while TS 24.281 clause 9.2.1.5.2.3 has the non-controlling function report the current transmitter after the 200
    (OK). The controlling function applies TS 24.380 clauses 6.3.4.8.3 and 6.3.4.8.4 to MCVideo: it caches the
    reported transmission requests until the invited members answered, then grants the highest priority (the
    initiator's implicit request on equal priority) and revokes the others with cause #4.
  - That report is a SIP INFO request (TS 24.281 clause 6.3.4.1.3); the NOTE of TS 24.581 clause 6.5.2.3.2 speaks of
    a SIP MESSAGE. TS 24.281 annex F.5 has one `<ssrc>` for a service with an audio and a video SSRC: the audio SSRC
    is sent, and the controlling function assigns the video SSRC in the Transmission Granted.
  - `<transmission-state>` of the 200 (OK) (TS 24.281 clause 6.3.4.2.2.2 step 9) is not in the schema of annex F.1
    and its values are not defined: it is written in `<anyExt>` with the values "transmit-idle" and "transmit-taken".
  - TS 24.581 clause 6.5 has no procedure for Transmission End Request and Transmission End Response, with which a
    participant ends its transmission (clause 6.2.4.5.3). The non-controlling function relays the request with the
    Track Info of clause 6.5.4.3 and the response by its Track Info; the controlling function returns the Track Info
    in it.
  - Clause 6.5 has no procedure for reception control either. The non-controlling function sends the video of the
    temporary group session to every client of its group in the call, sets the Reception Mode of the Media
    Transmission Notifications it sends them to automatic, and discards their Receive Media Request and Media
    Reception End Request; the controlling function sends every transmission to the non-controlling function.
  - The active transmission request queue of a joined call moves to the controlling function (TS 24.581 clause
    6.5.2.3.3 steps 2 and 3) as the MCPTT floor request queue does, with the same deviations: once the controlling
    function has given the transmission state over the link after the ACK (it discards transmission control messages
    in 'G: Initialising'), and a request queued by an implicit transmission request goes with only its Transmission
    Priority. At the controlling function, while the group's participant transmits or has a request queued for one
    client, the Transmission Requests of the other clients behind the same function wait on the link in arrival order
    (local policy, as for MCPTT: the clause gives the group no more than what one participant has): answered with
    Transmission Queue Position Info (their place counted after the transmission request queue) when their Track Info
    and the link negotiated queueing, else rejected with cause #1; their Transmission End Request is answered with
    Transmission End Response and their Transmission Release unanswered (the non-controlling function acknowledged
    it), both taking the waiting request away. A waiting request goes to the arbitration when a release over the link
    leaves the group without a request, not when the arbitration ends that request on its own (it then waits for the
    next message over the link). Fixed: such a request used to be rejected with cause #255.
  - TS 24.281 clause 9.2.1.5.2.3 has no refusal of a constituent group in an emergency call state (TS 24.379 clause
    10.1.1.5.2.3 step 2A, warning 166, is MCPTT only): the MCVideo call is joined.

  Not done, besides the MCPTT list above where it applies (group call timer, protected link, emergency temporary
  group sessions): remote transmission requests (TS 24.581 clauses 9.2.22 to 9.2.25) and the transmission
  of audio through a non-controlling function; chat temporary group sessions (TS 24.281 clause 9.2.2); more than one
  transmitter. Not run in a lab: the Queue Position Request through a non-controlling function (unit tested).
- **Implicit floor request.** The MCPTT server accepts it in the answer to an initial INVITE that initiates a call (TS
  24.380 clause 14.3.5) and grants the floor with Floor Granted, or by `mc_granted` in the 200 (OK) (clause 14.3.4,
  `mcptt.implicit_grant_in_answer`, off by default). That grant is made as the 200 (OK) is sent, not when the session is
  established by the ACK (clause 6.3.5.2.2, own reading: the answer must say whether it grants), and only when the floor
  is free then; a request into a call with a talker is queued or answered with Floor Taken once the leg is active, as
  without the option. Not run in a lab: the grant by `mc_granted` through separate participating and controlling servers
  (the participating function passes the answer's SDP on unchanged). The re-INVITE of an upgrade to an emergency group
  or private call or to an imminent peril group call with `mc_implicit_request` (TS 24.379 clause 6.4), on demand or in
  a pre-established session's dialog, is answered with `mc_implicit_request` and `mc_ssrc` (TS 24.380 clauses 14.3.5 and
  14.3.6; over a session in the session's SDP) and processed once answered (clauses 6.3.4.3.6 and 6.3.4.4.12): Floor
  Deny cause #3 when the requester is alone with an idle floor, Floor Granted otherwise, and with another participant
  talking a Floor Revoke cause #4 and the request in front of the queue. That pre-emption follows the requester's
  emergency or imminent peril level (local policy, as for a Floor Request): a talker of the same or a higher level (an
  emergency talker against an imminent peril upgrade, or another emergency talker) is not revoked, and the request is
  queued or denied as a Floor Request would be. Fixed: such an upgrade used to be answered without `mc_implicit_request`
  and the floor was not granted (the client reported the implicit floor request not accepted).
- **'G: Initialising' of a temporary group session** (TS 24.380 clause 6.3.4.8; see the [feature list](FEATURES.md)).
  Deviations: for the constituent groups this server controls, it invites their members itself (see Temporary groups
  above), so such a group's "final SIP response" is the final response to every invitation sent for its members while
  the state lasts; a constituent group controlled elsewhere answers through its non-controlling function, whose floor
  request (the SIP INFO request of TS 24.379 clause 6.3.4.1.3, announced by `<floor-state>` "floor-taken" in its
  200 (OK)) is awaited before the state is left. A client's T101 (Floor Request) may run out while the state lasts (the
  state relies on the SIP timers, clause 6.3.4.8.1); its implicit floor request is then given up by the client and the
  grant is ignored. Not done: "dual" floor requests (no dual floor control, clause 6.3.6, step 2 of clause 6.3.4.8.4).

### MCData

- **Data streaming.** TS 24.282 defines no procedure for MCData data streaming, so there is nothing to implement yet.
- **Ad hoc group protection.** The end-to-end security of an ad hoc group (TS 24.282 §24.1, §24.4.2.2 step 14,
  §24.4.7.2) uses one of the preconfigured groups configured in `mcdata.adhoc.security_groups`, as an MCPTT ad hoc
  group call does (local policy): the first one with `<preconfigured-group-use-only>` "true" whose GMK the GMS issues
  and that lists the initiator among its MCData members, one listing every participant preferred. It is not derived
  from the participant criteria, and a participant that is not a member of it is left out (it holds no GMK of the
  group). An ad hoc group determination carries no indication that encryption is required (§24.4.7.2 step 6 ii) says
  only "if the end-to-end encryption is required"): the server answers the `<preconfigured-group>` whenever security
  groups are configured and one fits the initiator, and an ad hoc group without one stays in the clear. The element is
  written `<preconfigured-group-id>`, the one annex D.1 defines (the procedures of §9.2.2.2.1 and §24.4.7.2 name a
  `<preconfigured-group>` the schema does not have; it is read too); it is an xs:anyURI, so the identity of the
  preconfigured group stays in the clear under XML confidentiality protection. An ad hoc group keeps the protection it was
  created with; a request that asks for another, or security with no preconfigured group for the initiator, is refused
  with 403 without a warning text (TS 24.282 defines none for it). The server holds no GMK: it refuses a DATA PAYLOAD
  in the clear to a protected ad hoc group in an SDS over the signalling plane and in a standalone SDS over the media
  plane; it does not check the SENDs of an SDS session or of a file, nor under which key a payload is. The 202 to an ad
  hoc group SDS names the ad hoc group and its preconfigured group (project decision; TS 24.282 gives them only by the
  determination). Not done: with separate participating and controlling MCData servers the protected ad hoc group
  communications over the media plane were not exercised (the media plane is not run there with CSK-protected
  signalling, see below); end-to-end security towards participants of a partner MCData system.
- **Protected files.** A protected file carries a length prefix before its protected payload: TS 33.180 clause 8.5.1
  and TS 24.282 clause 10.2.2.1 define no framing for it (reported), so another implementation may frame it otherwise.
  The sizes the MCData server checks are those of the protected file, the only ones it sees: a one-to-one file over
  HTTP is auto-received (TS 24.282 clause 11.2) when its Protected Payload message, 51 octets more than the file for a
  file sent as one message, is within `<max-data-size-auto-recv>`; just above it, it waits for the recipient's user.
- **Protected SDS or file to a functional alias.** The first protected SDS or file to a functional alias that is not
  yet resolved to an MCData ID is refused locally: no PCK target exists before the resolution (reported); sending it in
  clear would break the protection rule.
- **Ad hoc priority over the media plane.** An emergency or imminent-peril ad hoc group communication over the media
  plane is refused with 403: TS 23.282 clause 7.17.2.1 names the indicators, but TS 24.282 defines no procedure for
  them (clause 24 and the upgrade clauses 9.2.4.4.5 and 9.2.4.4.6 cover none).
- **Priority FD over the media plane.** An emergency or imminent peril FD over the media plane, to a group or one-to-one,
  is authorised as an SDS session is (TS 24.282 §6.2.8.1.8, §6.3.7.2.4, §6.3.7.2.6; §10.2.5.4.3 steps 1A and 1B): an
  unauthorised one is refused with 403 and warning 233 or 236 and the MCData-Info of §6.3.7.2.7 (§10.2.5.3.3 steps 7A
  and 7B, §10.2.5.4.4 steps 3B and 3C). The group's in-progress state it raises outlives the transfer, as TS 24.282
  has it, and is cancelled on a group SDS session. An emergency one-to-one communication (on demand, upgraded by
  re-INVITE, or over a pre-established session) is authorised by `<allow-emergency-private-call>` with the target among
  the `<MCDataPrivateRecipient>` entries of §6.3.7.2.6 (`mcdata.emergency_private_recipients`) or any target
  (`mcdata.emergency_private_any`, "LocallyDetermined"); these are read from the user's record and not written into
  the MCData user profile document, whose `<EmergencyCall>` needs a ProSe entry. Fixed: such an FD used to be refused
  with 403 and no Warning, and the recipient list was not checked.
- **Size of a standalone SDS over the media plane.** A one-to-one SDS above `<max-data-size-sds-bytes>` of the
  service configuration, or a group or ad hoc group SDS above the group's limit (`<mcdata-max-data-in-single-request>`
  and `<mcdata-on-network-max-data-size-for-SDS>`), is refused by answering its MSRP SEND 403 and is not forwarded
  (TS 24.582 clause 6.3.1.3 steps 1 to 3); the leg then ends with the originator's BYE or its deadline. Fixed: the leg
  used to be torn down before the SEND was answered. `<max-data-size-sds-bytes>` is the server's
  `mcdata.max_data_size_sds_bytes`; the labs set it to 4096, above the 1000-byte signalling plane limit, so a one-to-one
  SDS over the signalling plane is refused with 203 (TS 24.282 clause 9.2.2.3.1 step 8, at the participating function)
  before the controlling function's 218 (clause 9.2.2.4.2 step 5a) could apply; 218 is answered only where the
  configured value is below the signalling plane limit.
- **One-to-one media-plane communications to a functional alias.** A one-to-one SDS (standalone or session) or FD over
  the media plane to a functional alias is redirected with 300 (Multiple Choices) to a user that activated it
  (TS 24.282 clauses 9.2.3.4.4 step 6a1, 9.2.4.4.4 and 10.2.5.4.4 step 8a1), or refused with 403 warning 145. As for
  IP connectivity, the alias is resolved before the originator's one-to-one list (warning 229, clause 11.1 step 1A) is
  checked: the list is applied to the selected user when the originator invites that user. An alias is recognised
  with or without `<call-to-functional-alias-ind>`. The `<called-functional-alias-URI>` of the originator's INVITE to
  the selected user (clauses 9.2.3.2.3, 9.2.4.2.3 and 10.2.5.2.3 step 3) is passed on to that user, as on the
  signalling plane (clause 9.2.2.4.2), so the recipient knows which alias was called (clauses 9.2.3.4.3, 9.2.4.4.3 and
  10.2.5.4.3 name no such element in the INVITE to the terminating client; it is copied as clause 24.4.2.2 step 15b-iv
  does for an ad hoc group). The server does not check that the selected user still holds the alias. Fixed: the alias
  used to be treated as a user (403 warning 229, or 404), and the recipient was not told the alias called.
- **Fixed (no longer limitations).** A client that restarts without logging off (a new registration, a new service
  authorisation and a new CSK) is opened with the CSK it uploads (TS 24.282 clause 7.3.3, TS 33.180 clause 9.2.1.3), and
  the answer's XML is protected with it; every request of such a client used to be refused with 403 warning 140. The
  disposition notifications of a standalone SDS sent over the media plane are correlated with it (TS 24.282 clause
  12.2.3 step 5) and relayed or aggregated to its originator; they used to be refused with 403 warning 216. A declined
  one-to-one FD over the media plane answers the originator's INVITE with the invited client's final response and its
  warning (480 with warning 110 or 231, TS 24.282 clause 10.2.5.4.4); it used to end with 487.
- **Split MCData servers** (TS 23.282 clause 6.4.3.1.2; [feature list](FEATURES.md)). Not done across the servers:
  communications offered over a pre-established session (above), and CSK-protected
  MCData signalling over the media plane (the MSRP goes from the client to the controlling server, which holds no CSK
  of a peer's user; signalling plane SDS and FD are protected towards each client by its participating server). The
  controlling server learns which participating server serves a user from the user's affiliations and requests only
  (TS 24.282 clause 9.2.2.4.1.1 NOTE 4 leaves it open), so a user who has done neither through it is answered 404. The
  servers of a lab share one MCData PSI, the SIP core routing a user's requests for it to the user's participating
  server; between the servers the requests go directly to the peer (a loose Route) and are trusted by its address.
  Within a media plane communication the participating server passes on INFO, UPDATE and re-INVITE requests and ends
  one dialog when the other ends, the BYE's Reason passed on.
  Functional aliases are owned by the controlling server (a participating server's `mcdata.controller`; TS 24.282
  clause 22.2.2.2.6 NOTE 5 leaves open how the owning server is found). Between the servers the per-functional alias
  PIDF names the user in the tuple id, as clauses 22.2.2.2.7 step 1 b) and 22.2.2.3.3 step 9 and the filter of clause
  22.3.2 read it. The participating server's NOTIFY with the owning server's outcome of a PUBLISH (clause 22.2.2.2.7)
  carries that PUBLISH's `<p-id-fa>` again, which clause 22.2.2.2.5 step 2 c names only for the first NOTIFY (still
  `activating`), so that the client learns which request the outcome answers; the owning server offers no take-over
  between servers, so the participating server offers `take-over-possible` for an activation refused while the alias
  and the user's profile allow a take-over. Not done: the republication before the "next publishing time" (clause
  22.2.2.2.2; activations last until deactivated, so a controlling server that restarts knows no activation until the
  users activate again, and a participating server that restarts leaves its users' activations at the controlling
  server until they are activated or taken over again), and the subscription to the users of an alias with its
  forwarding (clauses 22.2.2.2.8 to 22.2.2.2.10, 22.2.2.3.7 and 22.2.2.3.8: no MCData server takes
  "fa-user-status-determination"). An alias used for location (clause 6.3.7.1.7) is resolved by the server asked:
  a participating server knows the activations of its own users only.
- **Message store.** The object search and the content of a folder follow OMA NMS V1.0 (clauses 6.8 and 6.14.3,
  [specifications](SPECS.md)); the rest of the store is implemented from TS 24.282 clause 21, the notification
  channels without the OMA NotificationChannel specification. These deviations remain:
  - LongPolling notification channels only; requests and answers in JSON only (no XML).
  - Search: no `PresetSearch` and no `inlineImdn`; a Flag criterion the store cannot apply is answered with no object,
    not with a policy error. `WholeWord` reads the attributes and the `text/*` payload parts up to 1 MiB, not the
    MCData DATA PAYLOAD of an SDS (its clear text is in the `Text` attribute, which is searched). The cursor of a
    sorted search is a position in the result: objects stored or deleted between two batches move it. The earlier forms
    stay accepted: a Flag criterion naming its flag in `value`, a `Date` value that is a prefix of the Date attribute,
    and the types `PresentFlag`, `NotPresentFlag`, `TextContent` and `ModifiedSince`, which OMA NMS does not have.
  - The folder search (TS 24.282 clause 21.2.11) matches the name and the attributes only, without operators or sort
    criteria.
  - A folder is answered without its subfolders and objects unless `listFilter` asks for them, and without its path
    unless `path=Yes` (OMA NMS clause 6.14.3): a client written for the earlier answer (the Linux client up to 1.0.0)
    sees an empty folder.
  - Communications over the media plane: a standalone SDS, the messages of an SDS session and a file are deposited
    when the server relays them, for the originator and the recipients whose legs exist then, whether or not a
    recipient completes the reception. Disposition notifications, IP connectivity data and the communications of ad
    hoc groups (no storage right names them) are not deposited. A file is deposited as it was sent (one protected
    end to end stays encrypted), under the name of its file-selector and its `type` when the selector has one.
  - On split MCData servers the MSRP media go to the controlling server, so it hands each user's copy of a
    communication over the media plane to the participating server of that user in a SIP MESSAGE request with an
    OpenMCX body (`application/vnd.openmcx.mcdata-msgstore-copy+json`: the direction, the file's name and type), which
    is not a 3GPP procedure. Every such communication of a user a peer serves is handed over, the participating server
    deciding whether it is stored; a copy above 4 MiB is not handed over and so not stored; a hand-over that fails is
    not repeated; the OpenMCX body is not protected between the servers (the mcdata-info and the MCData signalling
    bodies are, as in every request between them).

### Documents and location

- **Documents.** The GMS and CMS validate every group and profile document they accept against the full 3GPP and OMA
  schemas, but enforce a documented subset: the `<ruleset>` actions and lists of the user profiles and the group
  elements the services act on.
- **Service configuration at the servers.** The MCVideo and MCData servers subscribe to their service configuration
  documents and retrieve them as TS 24.484 clauses 6.3.13.2.3 and 6.3.3.2.3 specify; these deviations remain:
  - The MCPTT server is the SIP front of the CMS (it answers the servers' subscriptions, clause 6.3.13.3.2.4), so it
    does not send itself a SUBSCRIBE (the SIP engine would hold both ends of one dialog): without `mcptt.cms_psi` it
    retrieves its document every `mcptt.configuration_poll_ms` (5 s), conditional on the entity tag of the last
    retrieval. A server without `<service>.cms_psi`, or whose subscription is refused or ended, does the same.
  - The SIP front learns of a change by polling the CMS's entity tag on the internal interface, as for the clients'
    subscriptions ([developer guide](DEVELOPER_GUIDE.md), "No push from the common services"); a change is notified
    within `mcptt.configuration_poll_ms`.
  - The CMS's authorized MCS server list (clause 6.2.4.1) is, for SIP, the MCPTT server's `mcptt.mcs_servers`, the
    list it also keeps as the GMS's SIP front (TS 24.481 clause 6.2.5.1); for HTTP, the holders of the servers' client
    credentials (HTTP Basic, as on the internal interface), not an identity of TS 24.482 annex A.
  - The re-SUBSCRIBE that refreshes the subscription goes in its dialog without a Contact of its own (the engine keeps
    the dialog's), so the g.3gpp.icsi-ref of clause 6.3.13.2.3 item b) is that of the initial SUBSCRIBE.
  - A change applies from the next request: Resource-Priority values, signalling protection and MCData file
    availability at once; the MCPTT floor control values (T1, T3, T7, T8, T20, C7, C20, T2 and the queue) to the calls
    set up after it, a call in progress keeping those it started with.
  - The `<mc-org>` of an emergency alert is the originator's `<MissionCriticalOrganization>` as the CMS's internal
    interface gives it with the user profile (it is no part of the service configuration document).
  - A replaced service configuration document (clause 6.3.4.3) is kept in the CMS's data directory and served until
    the directory is cleared; a later change of the site's `service_config` does not supersede it.
- **CMS subscription proxy PSI** (spec gap). TS 24.484 clause 6.3.13.2.2 step b) 2) sends the configuration management
  SUBSCRIBE to "the configured public service identity for performing subscription proxy function of the CMS", but no
  configuration item for that PSI is defined (TS 24.483 has no CMS counterpart of GMSURI; `<cms>` of TS 24.484 clause
  7.2.2.7 is "the URI used to contact the configuration management server"). The Linux and Android clients send it to
  the MCPTT PSI until the specification names the item, or to the PSI configured (Linux `cms.subscription_psi`,
  Android `mcptt.cms_subscription_psi`), as the ETSI test
  system for TS 37.579 names such a PSI (that test system's reading, not a 3GPP rule). The group document and group key subscriptions go to the configured
  GMS-URI (`gms.subscription_psi`).
- **Location report authorisation** (spec gap). On a location information report from a client, the participating
  function "shall authorise the location report based on the MCPTT ID received" (TS 24.379 clause 13.2.4.1; TS 24.281
  clause 18.2.4.1 and TS 24.282 clause 17.2.4.1 with the MCVideo and MCData ID), but no clause or user profile element
  says what authorises a user to send one (the allow-* elements of TS 24.484 clause 7.4 cover requests, sharing,
  subscriptions and configuration changes, `<allow-location-info-when-talking>` only the location in a floor request),
  and only the authorised case has steps: no response or warning text is given for a report that is not authorised,
  and nothing ties the location reporting configuration (clause 13.2.2 and its counterparts, a "may") to the right to
  report. The MCPTT, MCVideo and MCData servers authorise every report unless the user's location rights in the user
  profile set `report` to false, an OpenMCX setting with no 3GPP element; such a report is refused with 403 (warning
  100 "function not allowed" from the MCPTT and MCVideo servers, no Warning header field from the MCData server, whose
  table has no code for it), and the user is still sent the location reporting configuration.
- **Location in call requests** (spec defect). With an implicit floor request the Linux client includes its location
  when `<allow-location-info-when-talking>` is "true" in its MCPTT user profile (TS 24.379 clauses 10.1.1.2.1.1 step 16
  a), 10.1.2.2.1.1 step 15 a), 10.1.2.2.2.1 step 3 c) iii), 11.1.1.2.1.1 step 13 a), 11.1.6.2.2.1 step 8 f) ii),
  17.2.2.1.1 step 14a a)), and the participating MCPTT function passes a client's location to a separate controlling
  function only if the element is "true", or adds the location it holds when an implicit floor request carries none
  (clause 6.3.2.1.3 step 9 and the call types' steps; TS 24.484 clause 8.3.2.7: "false" = "not authorised to be sent
  to the MCPTT server performing the controlling MCPTT function"). The text is in conflict for on-demand group and
  chat calls and re-INVITEs: clauses 10.1.1.3.1.1 step 7, 10.1.2.3.1.1 step 6 b) and 6.3.2.1.9 step 3 copy the
  location with no condition, and the server passes it on there as before; the text does not say whether the element
  covers the emergency alert's location (clause 6.2.9.1) or the reports of clause 13.3.4.2 (they have TriggerIds),
  which pass on every call type. The client also includes it in the REFER of a private call over a pre-established
  session (clause 11.1.1.2.2.1 step 13) and in the re-INVITE of an upgrade to an emergency or imminent peril call
  with an implicit floor request (clauses 10.1.1.2.1.3 step 7, 10.1.2.2.1.4 step 7, 11.1.1.2.1.5 step 4), under
  the same element: step 13, unlike every other client step, does not name it (own reading). With one server for
  both functions there is no INVITE between them. TS 24.281 (MCVideo) is not covered:
  its relay passes every body on as before.
- **Location.** Positions and radio measurements are simulated. The SEAL location management server (TS 24.545
  V19.4.0) has no CoAP binding (the clauses 6.2.x.3 to 6.2.x.5 and annex B). It is an HTTP service without a SIP
  user agent: for the SIP-based subscription and notification (clauses 6.2.6.1.1, 6.2.6.2.1 and 6.2.7) the MCPTT
  server is its SIP front at the MCPTT public service identity, and passes the SIP MESSAGE requests of the MCData
  server (`mcdata.seal_lm_psi`) on over HTTP; only the subscription and its notifications go over SIP, the other
  procedures are HTTP only, the MCVideo server has no command for it, a participating server apart from the
  controlling one is not routed to it, and the MCData server does not refresh its subscription by itself. The
  notifications are sent in SIP MESSAGE requests (clause 6.2.7.1; clause 6.2.7.2 b) says SIP NOTIFY, for which the
  specification defines no subscription dialog). Its requests to a client (clauses 6.2.3.2 and 6.2.5.2) are the answers of a long poll the
  client opens, not HTTP POST requests to the client, so the client's own status code for a cancellation is not
  carried back, and a client that does not poll is not asked on demand. Of the triggers of clause 7.4,
  `<plmn-change>`, `<mbms-sa-change>`, `<mbsfn-area-change>`, `<valid-period>` and `<any-other-event>` are not
  configured or followed, and every client gets the same triggers (`seal_lm` in the site file). A
  `<report-request>` (clause 6.2.4) returns the position; it cannot set another user's triggers, and
  `<endpoint-info>`, `<adaptive-report>` and `<timestamp-indicator>` are not read. `<geofenc-based-query>` (clause
  6.2.9.1), velocity, location QoS, supplementary location information, location data statistics and the procedures
  of clauses 6.2.10 to 6.2.19 and 6.2.21 to 6.2.26 (area monitoring, profiling, registration, adaptive configuration,
  confirmation, reuse, positioning, sidelink and short-range positioning) and the off-network procedures of clause
  6.3 are not implemented.

## Clients

- **Linux client** (`mcx-client`). It reads and writes speech as WAV files, with no microphone or speaker interface;
  the Android app and the dispatcher position have one.
- **Android app.** A debug build, run on real phones over Wi-Fi (tutorials 1 and 2), not yet over a 4G or 5G radio.
  The app tracks the ad hoc states of TS 24.379 annex G per ad hoc
  group call (MEAG, MEAGC, MIAG and MIAGC, G.15, G.16, G.18 and G.19; G.14 and G.17 are the controlling function's
  in-progress states, of which MEAG and MIAG are the app's view) and the MCPTT ad hoc alert state AH-MEA (G.20); they
  drive the emergency and imminent peril INVITE and REFER contents, the release and the MCPTT emergency state. The
  call that follows an ad hoc group emergency alert (clause 17.2.2.1.1 step 10, `<adhoc-grp-emg-alert-grp-ind>`, an
  emergency ad hoc group call in the emergency state the alert set) is made on demand only, not by the REFER of clause
  17.2.2.2.1 over a pre-established session. No INVITE carries `<adhoc-alert-ind>` itself (the "emergency group call
  request with `<adhoc-alert-ind>`" of the G.20 table): no clause builds one, and the server refuses it. The app sends
  no MCData ad hoc group emergency alert and keeps no ad hoc alert state for MCData (TS 24.282 annex G.4.13); TS 24.281
  defines none for MCVideo. Its MCPTT conference event subscription (clause 10.1.3.2) is not made in a call over a
  pre-established session and does not show the participants' functional aliases. Supported, as in the Linux client: MCPTT and MCVideo media and transmission control protection (PCK, GMK, CSK), XML signalling protection (confidentiality
  and integrity under the CSK of each service, enabled by the service configuration document; an absent element
  enables it), and MCData signalling and payload protection (PCK one-to-one, GMK group, one-to-one files, signed
  payloads). The app does not start a service whose service configuration document it could not read, or that
  requires protection without a configured KMS, and shows why. At activation the app, as the Linux client, takes its
  KMS from the `<kms>` of MCX Admin's UE initial configuration (TS 24.484 clause 7.2.2.1); whether it protects MCPTT
  media and transmission control stays a setting of its provisioning, as for the Linux client.

## Deployment

MCX runs over 5G SA cores with QoS over N5 and over a 4G core with QoS over Rx in tutorials 3 to 7, with a simulated
RAN; it has not been run on a production network. The Helm chart is experimental: tutorial 7 installs it on a one-node
kind cluster; it has not been run on a cluster of several nodes or on OpenShift. It is not an interoperability-certified implementation: it has not yet been tested
against independent implementations.
