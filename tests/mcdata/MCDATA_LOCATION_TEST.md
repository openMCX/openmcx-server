# MCData location tests

These tests cover **location management for MCData** (TS 24.282 V19.7.0 clause 17, §6.3.7.1.6 and §6.3.7.1.7, with the location-info body of Annex D.4). The procedures are those of MCPTT, described in the [MCPTT location tests](../mcptt/LOCATION_TEST.md). This page gives only what is specific to MCData and the results. What the tests do not cover is listed under [coverage gaps](#coverage-gaps).

Back to the [MCData test index](../MCDATA_TEST.md).

## What differs from MCPTT

| Item | MCData | Reference |
|---|---|---|
| Body | `application/vnd.3gpp.mcdata-location-info+xml`, namespace `urn:3gpp:ns:mcdataLocationInfo:1.0`, `<McdataSignallingEvent>` and `<mcdata-reporting-uri>` | 24.282 Annex D.4 |
| Headers | The MCData ICSI in P-Asserted-Service and the icsi-ref Accept-Contact; reports carry the g.3gpp.mcdata Accept-Contact | §17.2.2, §17.3.4.2 |
| Refusals | 244 invalid location request target client list, 245 not authorised to request location information, 246 not authorised to request location configuration changes | §17.2.2A, §17.2.3.2 |
| Area notices | `<emergency-alert-area-ind>`, `<group-geo-area-ind>` and `<associated-group-id>` in the mcdata-info `<anyExt>`. On entry into an emergency alert area the client starts an MCData emergency alert (§16.2.1.1), which carries its current coordinate. On a group area entry or exit it affiliates to, or de-affiliates from, its MCData group. | §6.3.7.1.6, §6.3.7.1.7 |
| Confidentiality | With confidentiality protection, the location XML sent between a client and the participating function is encrypted with the client's CSK like the rest of its XML (TS 33.180 §9.3). That covers the `<CurrentLocation>` sub-elements, the coordinates and the areas of a configuration. They become `type="Encrypted"` with an xmlenc EncryptedData, as Annex D.4 item 2 requires. | D.4, §6.5.2 |
| Configuration | `mcdata.location` on the MCData server, and the same `location` object of the user profile | §17.2.2 |

The client keeps one reporting configuration per service. Both share the simulated position and radio identities (`location position`, `location radio`). MCData requests and changes use `mcdata-location request|configure`, with the same arguments as `location request|configure`. The client status has `mcdata_location`, `mcdata_location_last_request` and `mcdata_location_last_result`. The server status has `location`.

## Location from the SEAL location management server over SIP (SLS-01 to SLS-04)

The MCData server is also a VAL server of TS 24.545 V19.4.0 that supports SIP. It subscribes to users' location at the SEAL location management server (SLM-S) with SIP MESSAGE requests (§6.2.6.1.1) and is answered and notified in SIP MESSAGE requests (§6.2.6.2.1, §6.2.7). The SLM-S of this system is the HTTP service described in the [MCPTT location tests](../mcptt/LOCATION_TEST.md#seal-location-management-server-sl-01-to-sl-10); it has no SIP user agent.

| Item | Behaviour | Reference |
|---|---|---|
| PSI of the SLM-S | `mcdata.seal_lm_psi`: the MCPTT public service identity. The MCPTT server is the SIP front of the SLM-S, as it is for the group and configuration management servers. The SIP core routes a SIP MESSAGE request with the SEAL ICSI from the MCData or MCVideo server to it, and asserts the service. | §6.2.6.1.1.1 a), b); RFC 6050 |
| Subscription | `seal-subscribe <MCPTT ID>[,...] [interval] [expiry]` at the MCData server sends `<identity>` (its PSI) and a `<subscription>` with `<identities-list>`, `<time-interval-length>` and `<expiry-time>`. The users are named by their MCPTT ID, the identity the SLM-S knows them by. | §6.2.6.1.1.1 |
| At the SIP front | The asserted identity must be an MC service server of the system (`mcptt.mcs_servers`) and the one named in `<identity>`, else 403. After the 200 (OK) the request is passed to the SLM-S over HTTP (§6.2.6.2.2, the same steps), and the answer is sent in a SIP MESSAGE request: a `<subscription>` with the `<subscription-identifier>`, the accepted `<expiry-time>` and, when some users were left out, the `<identities-list>` kept. | §6.2.6.2.1.1 |
| Notification | The SIP front fetches the notifications of the subscriber and sends each unchanged in a SIP MESSAGE request. | §6.2.7.1, §6.2.7.2 |
| Deletion and expiry | `seal-unsubscribe` sends the `<subscription-identifier>` with `<expiry-time>` 0; the confirmation carries the identifier alone. At TLM-1 the SLM-S sends the identifier with `<expiry-time>` 0. The MCData server then deletes the subscription data. | §6.2.6.1.1.2, §6.2.6.2.1.2, §6.2.6.2.1.3 |

Local choices: the notifications are SIP MESSAGE requests (§6.2.7.1; §6.2.7.2 b) says SIP NOTIFY, but no subscription dialog exists). The answer's `<subscription>` leaves out the `<time-interval-length>` the schema makes mandatory, since §6.2.6.2.1.1 p) does not list it. A request the SLM-S refuses after the 200 (OK) is logged at the SIP front (`seal_front_failed`) and not answered, as the specification gives no failure message. The MCData server does not refresh the subscription by itself.

## Call flow

The flows are those of the [MCPTT location tests](../mcptt/LOCATION_TEST.md#call-flows) with the MCData server, the MCData body (Annex D.4) and the MCData ICSI. With CSK confidentiality protection, the location XML is encrypted hop by hop.

```mermaid
sequenceDiagram
    participant A as client-a (target)
    participant D as mcdata-server (participating function)
    participant B as client-b (requester)
    A->>D: PUBLISH poc-settings with mcdata-info (service authorisation)
    D-->>A: 200 OK
    D->>A: MESSAGE, mcdata-location-info Configuration (17.2.2)
    A->>D: MESSAGE, Report (17.3.4.2)
    B->>D: MESSAGE, Request RequestId r1, resource-lists client-a
    Note over D: 17.2.3.2: requester authorised (else 245)
    D->>A: MESSAGE, Request
    A->>D: MESSAGE, Report
    D->>B: MESSAGE, Report ReportID r1, mcdata-reporting-uri client-a
```

## Run a separate lab

```bash
python3 tools/prepare-prearranged-test.py --directory artifacts/mcdata-location-lab --project openmcx-mcdata-location \
  --debug-sip --mcdata --location --image openmcx:<tag>          # add --protected --key-parameters-iei 0x79 for D.4 item 2
C=".cache/deps/docker-compose-linux-x86_64 -p openmcx-mcdata-location -f artifacts/mcdata-location-lab/compose.json"
$C up -d --wait mcdata-server        # then start a capture in its namespace, as for MCPTT
$C up -d --wait
python3 tests/integration/mcdata_location_scenario.py --compose artifacts/mcdata-location-lab/compose.json \
  --artifacts artifacts/mcdata-location-lab/artifacts --project openmcx-mcdata-location
python3 tests/integration/verify_location.py CAPTURE --service sip:mcdata@mcx.test --mcdata [--protected] --output RESULT
```

The fixture is the one of the MCPTT location tests. In the MCData lab, client-a is the user whose emergency alert area entry raises an alert, because it is the one allowed to alert on its MCData group.

## Performed tests

The regression runs the scenario in the `mcdata-location` lab, and with protected XML in `mcdata-location-protected`.

| ID | Checks | Evidence |
|---|---|---|
| MDL-01–MDL-03 | Configuration after MCData service authorisation (t1 to t7); log-on reports stored; a user denied reporting is refused 403 | Scenario report (`artifacts/mcdata-location.json`), clear and protected |
| MDL-04 | Travelled distance and zone entry | Same reports |
| MDL-05–MDL-08 | A request answered with the RequestId and the reporting MCData ID; refresh; LocationFilter; a user who does not share is not reported | Same reports |
| MDL-09 | Refusals 245, 244 and 246 | Same reports |
| MDL-10 | An authorised Update adds a periodic trigger; the target reports on it | Same reports |
| MDL-11 | Group geographic area: entry recorded, exit de-affiliates the client from its MCData group, entry affiliates it again | Same reports |
| MDL-12 | Emergency alert area: entry starts an MCData emergency alert with the current coordinate; Emergency reports on t7; exit recorded after the alert is cancelled | Same reports |
| MDL-13 | Protected only: the location XML encrypted and decrypted, none refused | Scenario report (`artifacts/mcdata-location.json`), protected |
| SLS-01 | The MCData server subscribes to bob's location at the SEAL location management server with a SIP MESSAGE request (SEAL ICSI in P-Preferred-Service, `<identity>`, `<subscription>` with `<identities-list>`, `<time-interval-length>` and `<expiry-time>`); the answer comes in a SIP MESSAGE request with the `<subscription-identifier>` and the accepted `<expiry-time>` | Scenario report; `verify_seal_subscription.py` (`artifacts/integration/mcdata-location-wire.json`) |
| SLS-02 | bob's position, and the next one after he moves, are notified to the MCData server in SIP MESSAGE requests | Same |
| SLS-03 | The MCData server deletes the subscription (`<expiry-time>` 0); the deletion is confirmed in a SIP MESSAGE request | Same |
| SLS-04 | A subscription of 4 s ends at TLM-1: the MCData server is told in a SIP MESSAGE request (`<expiry-time>` 0) | Same |

The scenario makes 35 checks clear and 36 protected. `verify_location.py --mcdata` makes 14 wire checks clear, and 16 with `--protected` (`artifacts/integration/mcdata-location-wire.json`), and `verify_seal_subscription.py` 8 on the SIP MESSAGE requests of the SEAL subscription (`mcdata-location-wire-1.json`); in the protected run every location body crosses with its location as `type="Encrypted"` EncryptedData, and no coordinate crosses in clear.

## Coverage gaps

The gaps of the [MCPTT location tests](../mcptt/LOCATION_TEST.md#coverage-gaps) apply, except XML protection, which MCData has. In addition:

| Area | Gap |
|---|---|
| Group areas | The client acts only on a notice for its configured MCData group. |
| Integrity | The location XML is encrypted but not signed. XML integrity protection is not implemented for any MCData XML. |
