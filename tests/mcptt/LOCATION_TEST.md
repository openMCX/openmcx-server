# Location management tests

These tests cover **location management for MCPTT** (TS 23.280 §10.9; stage 3 in TS 24.379 V19.7.0 clause 13, §6.3.2.4, §12.1.1.4 and §12.1.1.6). The participating function configures each client's location reporting, receives its reports, answers authorised users' requests, and acts on emergency alert areas and group geographic areas. The [SEAL location management server](#seal-location-management-server-sl-01-to-sl-06) of TS 24.545 serves the MCPTT server. The same procedures for MCData are in [MCData location tests](../mcdata/MCDATA_LOCATION_TEST.md). What the tests do not cover is listed under [coverage gaps](#coverage-gaps).

Back to the [test index by call type](../MCPTT_TEST.md).

## Implemented profile

| Step | Behavior | Reference |
|---|---|---|
| Body | `application/vnd.3gpp.mcptt-location-info+xml`: `<Configuration>` (ConfigScope Full or Update, the requested location information, every triggering criterion of Annex F.3, and `<EmergencyTriggeringCriteria>` in its `<anyExt>`), `<Request>` (RequestId, refresh, `<LocationFilter>`) and `<Report>` (ReportID, ReportType, TriggerIds, `<mcptt-reporting-uri>`, `<CurrentLocation>`). Coordinates are coded as in TS 23.032 §6.1 to §6.4. Unknown elements are ignored. | 24.379 Annex F.3 |
| Configuration | Upon successful service authorisation, the participating function sends each client the configuration from its user profile (`location.configuration`) or the server's `mcptt.location.configuration`. The MESSAGE carries an mcptt-info naming the user, the icsi-ref Accept-Contact and P-Asserted-Service. TriggerIds are numbered in order, so a user authorised again keeps the same ones. The function stores what it sent. | §13.2.2 |
| Client triggers | The client applies Full and Update configurations and starts the minimumReportInterval timer. It evaluates cell, tracking area, PLMN, MBMS SA, MBSFN, 5G MBSFSA, 5G tracking area and RAT changes; periodic reports; travelled distance; the signalling events (log-on, non-emergency group and private calls, configuration received, functional alias activation and deactivation); geographical area entry and exit (polygons and ellipsoid arcs, with inner and outer border widths); and the adaptive time and distance trigger. In an emergency (emergency or imminent peril call, emergency private call, emergency alert) it switches to the emergency information and triggers. A configuration that requests nothing cancels reporting. | §13.3.2.1, §13.3.4.1, Annex F.3.3 |
| Reports | A single-bodied MESSAGE to the configuration's P-Asserted-Identity, with the g.3gpp.mcptt Accept-Contact. It carries the fired TriggerIds, a `locTimestamp` and the requested location. An emergency alert carries the current coordinate instead of a configured one. | §13.3.4.2, §6.2.9.1 |
| Reception | Reports are authorised against the profile (`location.report`); a refused one gets 403. The last report per user is stored. | §13.2.4.1 |
| Requests | An authorised user (`location.request`) names users in a resource-lists body, or a functional alias in `<location-of-functional-alias-URI>`. The participating function answers from the stored report, or first asks the client (§13.2.3.1) when nothing is stored, the report is older than `max_age_ms` or refresh is set. It waits `wait_ms` for the answer. A `<LocationFilter>` is evaluated against the area its TriggerId names in the target's configuration. A target that does not share its location with the requester (`location.share_with`) is silently ignored. The report goes to the requester with its RequestId as ReportID and `<mcptt-reporting-uri>`. | §13.2.3.2, §13.3.3.2 |
| Configuration changes | An authorised user (`location.configure`) sends a `<Configuration>` for listed users. Missing TriggerIds are assigned once for all of them. The new configuration is sent to each target, naming the requester in `<mcptt-calling-user-id>`. | §13.2.2A, §13.3.2.2 |
| Refusals | No resource list and no alias: 403 warning 192. Requesting without the right: 403 warning 193. Configuring without the right: 403 warning 194. A requester unknown to the participating function: 404 warning 141. | §13.2.3.2, §13.2.2A |
| Users of another participating function | A request or configuration for a user served by another participating function goes there as a copy, naming only that user and the requester. The other function answers to this function's PSI, and the report is passed on to the requester by its ReportID. The serving function is the peer the user is registered through, or `mcptt.location.peers` (by MCPTT ID or `@domain`). | §13.2.2A step 7b, §13.2.2B, §13.2.3.2 step 7A a, §13.2.3.3, §13.2.4.2 |
| Areas | `mcptt.location.emergency_alert_areas` and `mcptt.location.group_areas` (group ID → area, for members) are checked on every report. An entry or exit is notified with `<emergency-alert-area-ind>`, or with `<group-geo-area-ind>` and `<associated-group-id>`, and recorded on 200. The first position counts as an entry into the areas it is in. On an emergency alert area entry the client raises an emergency alert, unless already in the emergency state. On a group area entry or exit it affiliates or de-affiliates. | §6.3.2.4, §12.1.1.4, §12.1.1.6 |
| Relayed requests | A location request or configuration inside a request relayed to a client is removed. | §13.2.5 |

### Local choices

| Choice | Reason |
|---|---|
| Rights in the user profile's `location` object (`request`, `configure`, `report`, `share_with`) | TS 24.379 leaves the authorisation out of scope (§13.2.2A NOTE 2, §13.2.3.2 NOTES 2 and 4). |
| An arc's `<Radius>` in metres; its angles coded as in TS 23.032 (offset 2N°, included 2(N+1)°) | Annex F.3 names only the element types. |
| The first position fires no area trigger at the client; at the participating function it counts as an entry | The client's triggers fire on a change; the notifications of §6.3.2.4 tell a client it is in an area. |
| The log-on trigger fires when the configuration of that log-on arrives | The configuration follows service authorisation (§13.2.2). |
| The schema's `<AddaptiveTrigger>` is sent; `<AdaptiveTrigger>` is accepted too | The schema and the semantics spell it differently. |
| A report for a requester served by another participating function is addressed to that user's public user identity, not the PSI of its participating function | §13.2.3.3 step 4 v A names the PSI, but every participating function of a system shares it. The user's identity reaches the right function, which passes the report on by its ReportID (§13.2.4.2). |

### Client commands

```bash
mcx-client --config FILE --command 'location position 48.01 2.0 [altitude]'
mcx-client --config FILE --command 'location radio cell 208010000000000000000000000000000001'
mcx-client --config FILE --command 'location report'
mcx-client --config FILE --command 'location request [refresh] [filter <TriggerId> in|out] [fa <alias>] <MCPTT ID>...'
mcx-client --config FILE --command 'location configure <MCPTT ID>[,<MCPTT ID>] {"scope": "update", "triggers": [{"periodic": 2}]}'
```

The client status has `location` (configuration, pending triggers, sent and received reports, area notices), `location_last_request` and `location_last_result`. The server status has `location` (counters, and per user the stored configuration, last report and acknowledged areas).

## Call flows

### Configuration, reports and a request with refresh (LOC-01 to LOC-11)

SIP passes through the SIP core, which is omitted. The location body is `application/vnd.3gpp.mcptt-location-info+xml`.

```mermaid
sequenceDiagram
    participant A as client-a (target)
    participant S as mcptt-server (participating function)
    participant B as client-b (requester)
    A->>S: PUBLISH poc-settings (service authorisation)
    S-->>A: 200 OK
    S->>A: MESSAGE, Configuration Full, TriggerIds t1 to t7 (13.2.2)
    A-->>S: 200 OK
    A->>S: MESSAGE, Report, TriggerId of the log-on trigger, CurrentLocation (13.3.4.2)
    S-->>A: 200 OK
    Note over S: 13.2.4.1: reporting allowed, report stored
    Note over A: a trigger fires (distance, cell, area, call), after minimumReportInterval
    A->>S: MESSAGE, Report with the fired TriggerIds
    S-->>A: 200 OK
    B->>S: MESSAGE, Request RequestId r1 with refresh, resource-lists client-a
    Note over S: 13.2.3.2: requester authorised (else 193), target shares with it
    S-->>B: 200 OK
    S->>A: MESSAGE, Request (13.2.3.1)
    A-->>S: 200 OK
    A->>S: MESSAGE, Report
    S->>B: MESSAGE, Report ReportID r1, mcptt-reporting-uri client-a
    B-->>S: 200 OK
```

### An area notice (LOC-16 and LOC-17)

```mermaid
sequenceDiagram
    participant A as client-a
    participant S as mcptt-server
    A->>S: MESSAGE, Report inside the group geographic area
    S-->>A: 200 OK
    S->>A: MESSAGE, mcptt-info group-geo-area-ind true, associated-group-id (6.3.2.4)
    A-->>S: 200 OK
    A->>S: PUBLISH presence, affiliation to the group (12.1.1.6)
    A->>S: MESSAGE, Report inside an emergency alert area
    S->>A: MESSAGE, mcptt-info emergency-alert-area-ind true
    A->>S: MESSAGE, emergency alert with its location (12.1.1.4)
```

<a id="seal-location-management-server-sl-01-to-sl-06-isl-01-to-isl-06"></a>
<a id="seal-location-management-server-sl-01-to-sl-10"></a>

## SEAL location management server (SL-01 to SL-10)

The LMS role is also the **SEAL location management server** (SLM-S) of TS 24.545 V19.4.0 over HTTP (TS 23.280 §10.9.3, TS 23.434 §9.3). It works alongside the participating functions' location procedures above; it does not replace them. The body is `application/vnd.3gpp.seal-location-info+xml` (namespace `urn:3gpp:ns:sealLocationInfo:1.0`). A position is carried as `<threebytes>` values coded as in TS 23.032 §6.1.

| Step | Behavior | Reference |
|---|---|---|
| Configuration | A client reads its own location reporting configuration with its access token (`GET /seal-lm/v1/users/{MCPTT ID}/configuration`, through the HTTP proxy at `/lms`). The configuration requests the coordinate (and the serving NCGI when a cell trigger is set), gives the `<triggering-criteria>` and a `<minimum-interval-length>`, and the report, history and request URIs. The server builds these URIs from the proxy's host and removed prefix. Another user's configuration is refused 403. | 6.2.2.3.1 |
| Triggers | `<triggering-criteria>` carries a `<periodic-report>` (2 s in the labs) and the triggers configured in `seal_lm`: `<travelled-distance>`, `<cell-change>` and `<tracking-area-change>` (any change, entry, exit), `<geographical-area-change>` (any change, entry into and exit from a polygon or an ellipsoid arc) and the `<vertical-application-event>`s `<initial-log-on>` and `<location-configuration-received>`, each with its `trigger-id`. The Linux client follows them and waits for the minimum-report-interval timer. | 6.2.2.1, 6.2.2.3.1 c) 2) ii) B), 7.4 |
| Reports | The client reports when a trigger is met (`<report>` with the `<trigger-id>` of each trigger met, `<current-serving-NCGI>` when requested, `<current-geographical-coordinate>`, `<timestamp>`). A report for another user is refused 403. The server keeps the latest position and a history of each user (100 positions). | 6.2.2.2.2, 6.2.2.3.2 |
| History | While offline, the client stores the positions its triggers produce. Back online, it sends them in a `<history-loc-result-report>`. They go into the history without replacing the latest reported position, and the subscribers are notified of them with trigger-id `history`. | 6.2.20.2, 6.2.20.3; TS 23.280 §10.9.3.9 |
| Subscription | An MC service server of this system subscribes with its server credentials, naming itself in `<identity>`. It gives the users, `<time-interval-length>` and `<expiry-time>`. The answer carries `<subscription-identifier>`, the accepted expiry and, when some users were left out, the users kept. A server not in `seal_lm.val_servers` is refused 403. `<expiry-time>` 0 with the identifier deletes the subscription. | 6.2.6.2.2 |
| Notification | At most once per interval (TLM-2), the subscriber gets the positions reported since the last notification, each as a `<loc-info-report>` with its timestamp and, when reported, its `<latest-serving-NCGI>`; the notification's `trigger-id` lists the trigger IDs of those reports. The latest known position comes at once. At TLM-1 the subscriber is told the subscription ended (`<expiry-time>` 0). | 6.2.6.2.1.3, 6.2.6.2.1.4, 6.2.7.2 |
| On demand (server) | An MC service server asks for users' latest positions. With `<history/>` in `<anyExt>` (project extension), the stored history comes too. | 6.2.8.2; TS 23.280 §10.9.3.9 |
| On-demand report | When the stored position of a user asked about is no longer valid (`seal_lm.report_validity` seconds; 0, the default, keeps it valid), the SLM-S sends the user's client a `<request>` with a `request-id` and its `<requested-identity>`, and waits (`seal_lm.on_demand_wait`, 5 s) for the report that names it in `report-id`. | 6.2.3.1, 6.2.3.2 |
| Request by a user | A user posts `<requested-identity>` and a `<report-request>` with `<immediate-report-indicator>` to its report URI. The requester needs the right to request locations (`location.request`) and the target must share its location with the requester (`location.share_with`), else 403. The answer carries the stored position if valid, else the one reported on demand. | 6.2.4.1, 6.2.4.2 |
| Cancellation | An MC service server posts an empty `<configuration>` with the user in `<VAL-user-id>`; the SLM-S passes an empty `<configuration>` with the user's `<identity>` to the user's client, which deletes its configuration and stops reporting (it still answers on-demand requests). | 6.2.5.1, 6.2.5.2, 6.2.5.3 |
| Query by area | An MC service server posts a `<location-based-query>` with a `<polygon-area>` or an `<ellipsoid-arc-area>`; the answer's `<location-based-response>` lists the users whose latest valid position is inside. | 6.2.9.1, 6.2.9.2 |

### Local choices

| Choice | Reason |
|---|---|
| The Request-URIs are `/seal-lm/v1/…`. The report, history and request URIs go in `<anyExt>` of the configuration (project namespace `urn:openmcx:ns:sealLocation:1.0`). | TS 24.545 leaves the URIs to the vertical application's usage and gives no element for them. |
| The HTTP POST requests of 6.2.3.2 and 6.2.5.2 reach a client as the answers of a long poll it opens at its request URI (`POST /seal-lm/v1/users/{MCPTT ID}/requests?wait=8`, with its access token), each document unchanged. The client's own status code for a cancellation (6.2.5.2, last paragraph) is therefore not carried back: the server answers 200 when the cancellation was passed to a polling client, 404 when the client has no channel open. | A client has no HTTP listener; 6.2.3.2 NOTE leaves the push to the implementation. |
| A notification's `trigger-id` attribute holds the trigger IDs of its reports separated by spaces (`report` when they name none). | 6.2.7.2 a) 2) ii) asks for "each" trigger ID; the schema has one `xs:string` attribute. |
| A cancellation names the user in a `<VAL-user-id>` inside `<anyExt>`, and the server names itself in `<identity>`. A `<VAL-user-id>` directly in `<location-info>`, or a `<requested-identity>`, is read too. | 6.2.5.3 c) 1) puts `<VAL-user-id>` in `<location-info>`, whose schema has no such child; the element is declared for `<anyExt>`. |
| A `<report-request>` carries only `<immediate-report-indicator>` (and the schema's required `trigger-id`). A request that changes another user's triggers (6.2.4.1 c) 3) i) C)) is not supported: the answer is always the position. | The schema makes `<current-location>` and `<triggering-criteria>` mandatory where the procedure needs "at least one of". |
| Cell and tracking area identities are accepted with 28 or 36 bits, and 16 or 24 bits. | `tNcgi` and `tTrackingAreaIdentityFormat` have the E-UTRAN lengths; an NR cell identity has 36 bits and a 5GS TAC 24 (TS 23.003). |
| The same triggers go to every client (`seal_lm` in the site file). | TS 24.545 leaves the source of the configuration open. |
| The notifications of 6.2.7.2 c) reach the MCPTT server on a long-poll channel it opens at the SLM-S (`POST /seal-lm/v1/notifications?val=…&wait=8`), with each notification carried unchanged. | The MCPTT server has no HTTP listener, and the SLM-S no SIP; the MCData message store uses the same kind of channel. |
| An on-demand request is answered from the stored position while it is valid; the client is asked for a fresh report (6.2.3) only when `seal_lm.report_validity` is set and has passed, and only while the client polls its request URI. | TS 23.280 §10.9.3.6.2 step 3 allows either, depending on the configuration. |
| The MC service server is authenticated with its server credentials and trusted for any user of its system. | TS 23.280 §10.9.3.5 NOTE 2: the MC service server is implicitly trusted. |
| `<expiry-time>` in a request is read by its magnitude (the schema makes it non-positive); the answer gives the accepted number of seconds. | The schema and the procedure text disagree; the value is a duration either way. |

### Commands

```bash
mcx-client --config FILE --command 'seal start|request <MCPTT ID>|offline|online|stop'
openmcx-mcptt-server --config FILE --command 'seal-subscribe <MCPTT ID>[,...] [interval] [expiry]'
openmcx-mcptt-server --config FILE --command 'seal-unsubscribe'
openmcx-mcptt-server --config FILE --command 'seal-locate [history] <MCPTT ID>[,...]'
openmcx-mcptt-server --config FILE --command 'seal-query {"polygon": [[lat, lon], ...]}'
openmcx-mcptt-server --config FILE --command 'seal-query {"arc": {"center": [lat, lon], "radius": 500}}'
openmcx-mcptt-server --config FILE --command 'seal-cancel <MCPTT ID>'
```

The client records `seal` in its status (the configuration, the reports sent, by trigger, stored and sent as history, the requests answered and the answers to its own requests). The server records `seal` with the subscription, the latest position of each user (`via` notification or request), the trigger IDs notified, the history positions it was given, and the answers to its last query and cancellation.

The triggers are set in `seal_lm` of the site file, beside `periodic_seconds` and `minimum_interval`:

```json
"seal_lm": {
  "travelled_distance": 500,
  "cell_change": {"any": true, "enter": ["<NCGI>"], "exit": ["<NCGI>"]},
  "tracking_area_change": {"any": true, "enter": ["<TAI>"], "exit": ["<TAI>"]},
  "area_change": {"any": true, "enter": {"polygon": [[48.29, 2.29], [48.29, 2.31], [48.31, 2.31]]},
                  "exit": {"center": [48.3, 2.3], "radius": 800, "included_angle": 179}},
  "events": ["initial-log-on", "location-configuration-received"],
  "report_validity": 3,
  "on_demand_wait": 5
}
```

## Running the tests

The location scenario, with the SEAL checks, runs in the `location` lab of the regression:

```bash
tools/regress.py --images <tag> --client-image openmcx-client:<tag> --select =location
```

The lab uses `--priority --location`. Over debug TCP SIP the run also captures at the MCPTT server and checks the
capture with `tests/integration/verify_location.py` (W-00 to W-07): the configurations, requests and reports, with the
emergency alert's own location told apart.

`--location` sets up the following. It also configures the MCData server, for the [MCData location tests](../mcdata/MCDATA_LOCATION_TEST.md).

| Item | Setting |
|---|---|
| Reporting configuration | `t1` log-on, `t2` group call, `t3` 250 m, `t4` and `t5` entry into and exit from a zone north of the clients (borders 10 m), `t6` any cell change; the emergency trigger `t7` every 2 s; coordinates and the serving ECGI, at most one report a second |
| client-a | May request and change others' location reporting |
| client-b | Shares with anyone |
| client-c | Shares with client-b only |
| client-d | May not report |
| Areas | An emergency alert area and the group's geographic area, north-east of the clients |
| Positions | The clients start 750 m apart along 48° N |


## Checks

| ID | What is checked |
|---|---|
| LOC-01–LOC-02 | Configuration after service authorisation (TriggerIds t1 to t7); the log-on report of each client, stored with its coordinate |
| LOC-03 | A user whose profile denies reporting is refused 403 and nothing is stored |
| LOC-04–LOC-07 | Travelled distance, zone entry and exit with border widths, cell change with the serving ECGI, a group call |
| LOC-08–LOC-11 | A request answered with the RequestId and the reporting user; refresh through a request to the client; LocationFilter in and out; a user who does not share is not reported |
| LOC-12–LOC-14 | Refusals 193, 192 and 194 |
| LOC-15 | An authorised Update adds a periodic trigger; the target reports on it |
| LOC-16 | Group geographic area: entry recorded; exit de-affiliates the client; entry affiliates it again |
| LOC-17 | Emergency alert area: entry raises the client's alert; Emergency reports on the emergency trigger; exit recorded |
| SL-01–SL-06 | The SEAL location management server: bob's client reads its configuration and reports every 2 s; the MCPTT server subscribes to bob, carol and dave, and is notified of bob's positions, including after he moves; an on-demand request; offline, bob's client stores its positions and sends them as history, which reaches the server; on demand with history; unsubscription |
| SL-07–SL-10 | Run before the unsubscription of SL-06. SL-07: bob's configuration carries six triggers; his reports name `configuration-received`, `distance` (he travels more than 500 m), `cell-any` (his NR cell changes; the NCGI reaches the MCPTT server in the notification), `area-enter` and `area-exit`. SL-08: the MCPTT server asks which users are in the area (bob) and in an arc elsewhere (no one). SL-09: alice asks the SLM-S for bob's location and gets the stored position; bob, without the right, is refused 403. SL-10: the MCPTT server cancels bob's triggers and his client reports no more; once the stored position is no longer valid, alice's request makes the SLM-S ask bob's client on demand, and the answer is the position it then reports |

### Location with an implicit floor request (LWF-01 to LWF-06)

The `location-with-floor-request` lab (`--split --private-call --chat --adhoc --location-when-talking client-a
--location-when-talking-always client-c`, scenario `location_with_floor_scenario.py`) checks the location a client
sends with an implicit floor request and what the originating participating function passes to the separate
controlling function (TS 24.379 §6.3.2.1.3 step 9, §10.1.1.2.1.1 step 16 a), §11.1.1.2.1.1 step 13 a), §11.1.1.3.1.1
step 21, §17.3.2.1.1 step 17; TS 24.484 §8.3.2.7 `<allow-location-info-when-talking>`). client-a has the element
"true"; client-b and client-c "false", and client-c sends its location anyway (`mcptt.location_when_talking`
"always", a lab sender).

| ID | What is checked |
|---|---|
| LWF-01 | Private call, element "true": client-a sends its location and the participating function passes it on |
| LWF-02 | Private call, element "false": client-c's location is withheld |
| LWF-03 | Private call, element "false": client-b sends none, the function has none to add |
| LWF-04 | Ad hoc group call, element "false": withheld |
| LWF-05 | On-demand group call, element "false": passed on as before (§10.1.1.3.1.1 step 7 copies it with no condition, a conflict listed in Known limitations) |
| LWF-06 | A private call without an implicit floor request: no location |

The Go unit tests cover the SLM-S. The C++ unit tests cover the location-info documents, the client's location
without TriggerIds (`Reporter::current`) and the participating function's decision (`talking_location`).

## Coverage gaps

| Area | Gap |
|---|---|
| Location in XML protection | MCPTT location content is encrypted with the rest of the MCPTT XML when XML protection is on ([XML protection tests](XML_PROTECTION_TEST.md)); no location scenario runs with it. MCData location XML is encrypted when protection is on. |
| SEAL location management | The SLM-S is implemented over HTTP (see above), with the subscription of the MCData server over SIP ([MCData location tests](../mcdata/MCDATA_LOCATION_TEST.md)). Not implemented: CoAP (6.2.x.4, 6.2.x.5), the triggers `<plmn-change>`, `<mbms-sa-change>`, `<mbsfn-area-change>`, `<valid-period>` and `<any-other-event>`, a `<report-request>` that sets another user's triggers, `<geofenc-based-query>`, location area monitoring, registration, adaptive configuration and the other procedures of 6.2.10 to 6.2.19 and 6.2.21 to 6.2.26, the off-network procedures (6.3), and group-based subscriptions (TS 23.280 §10.9.3.5 step 3). The on-demand request to a client and the cancellation are tested with one client; a client that does not answer in time is not tested. The participating functions still configure the clients' clause 13 location reporting on their own. |
| Radio information | The UE's position and radio identities are simulated by commands. No real positioning, cell measurements or neighbour lists are available, and P-Access-Network-Info is not used. RRC_INACTIVE parameters of the adaptive trigger are not evaluated. |
| Group areas | The client affiliates to, or de-affiliates from, its configured group only. A notice for another group is recorded but not acted on. |
| Report in another request | A report always travels in its own MESSAGE (§13.3.4.2 allows adding it to a request the client sends anyway). |
| Functional alias target | A request naming `<location-of-functional-alias-URI>` covers the users who activated the alias at this server. The owning server's status determination (§9A.2.2.2.7) is not queried. |
| Off-network | Not applicable: TS 24.379 clause 13 has no off-network procedures, and TS 23.280 §10.9 is on-network. |
