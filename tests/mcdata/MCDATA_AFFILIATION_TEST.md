# MCData affiliation status tests

These tests cover **MCData affiliation status determination and implicit affiliation** (TS 24.282 V19.7.0 §8.2.3, §8.3.2.4, §8.3.2.5 and §8.3.2.15): the client subscribes to its own affiliation status and the server notifies it of every change, including the groups a user is affiliated to implicitly; and **the affiliation of other users** (§8.2.2 mandatory mode, §8.2.4, §8.2.5, §8.3.2.3, §8.3.2.4, §8.3.2.8): an authorised user subscribes to another user's status, changes its affiliations and asks it to change them.

Back to the [MCData test index](../MCDATA_TEST.md). The shared four-client fixture, the client status fields and the MCData deployment are described in the [standalone SDS tests](MCDATA_SDS_TEST.md), which also holds the shared coverage gaps. Acceptance: [MCData acceptance matrix](../../docs/architecture/mcdata-standards-and-acceptance.md).

## How it works

- **Subscription.** SUBSCRIBE `presence` at the MCData PSI naming the user's own MCData ID. A long Expires keeps the subscription, Expires 0 on a new dialog fetches the current state once, and Expires 0 in the dialog ends it.
- **Notification.** The server NOTIFYs the per-user affiliation information whenever it changes, echoing the `<p-id>` of the PUBLISH that caused the change. The client takes its affiliation status from the NOTIFY.

## Implemented profile

| Step | Behaviour | Reference |
|---|---|---|
| Affiliation | MCData PIDF; groups must list the user as an MCData member; Expires 0 de-affiliates, with or without a PIDF body | §8.2.2 (V19.7.0 NOTE 1), §8.3, §8.4.1 |
| Affiliation status determination | The client SUBSCRIBEs to `presence` at the MCData PSI with `mcdata-info` naming its own MCData ID, the MCData ICSI in P-Preferred-Service and `Accept: application/pidf+xml`. Expires 4294967295 keeps the subscription; Expires 0 on a new dialog fetches the current state once and Expires 0 in the dialog de-subscribes, each answered with one terminating NOTIFY. A subscription to another user's status is accepted for a user with `<allow-request-affiliated-groups>` or `<allow-request-to-affiliate-other-users>` in its MCData user profile (TS 24.484 tables 10.3.2.7-5 and 10.3.2.7-6), at most 3600 s, else rejected with 403. The server NOTIFYs the per-user affiliation information (one tuple for the client, one `<affiliation>` per group with `status="affiliated"`) whenever the status changes, echoing the `<p-id>` of the PUBLISH that caused it, and at log-off sends a terminating NOTIFY. The client takes its affiliation status from the NOTIFY, not from the PUBLISH response, and repeats the groups it learned in its own PUBLISH so that implicit affiliations survive. | V19.7.0 §8.2.3, §8.3.2.4, §8.3.2.5, §8.4.1 |
| Implicit affiliation | `<ImplicitAffiliations>` in the user profile (`implicit_affiliations`): after service authorisation the server affiliates the user to each listed group of which it is an MCData member, and NOTIFYs the client. A group emergency alert implicitly affiliates an eligible member the same way (§16.2.3.1 step 4b-i). The N2 limit and the "affiliating" state are not modelled: the combined server also owns the groups, so affiliation is immediate. | V19.7.0 §8.3.2.12, §8.3.2.15, §8.3.3.6–8.3.3.7 |

| Affiliation of other users | Mandatory mode: a PUBLISH naming another MCData ID changes that user's affiliations for a user with `<allow-request-to-affiliate-other-users>` (else 403); the PIDF must name the target and its client; the target's entity tag is kept. Negotiated mode: a MESSAGE with an `application/vnd.3gpp.mcdata-affiliation-command+xml` body goes on to the target's client with `<mcdata-calling-user-id>` the requester and an Accept-Contact requiring the MCData ICSI, and the client's answer comes back (else 403). A target that is not service authorised: 404 (one MCData server, no forwarding of §8.3.2.9–§8.3.2.10). | V19.7.0 §8.3.2.3, §8.3.2.4, §8.3.2.8 |

### Client commands

```bash
mcx-client --config FILE --command 'mcdata-affiliate'      # or mcdata-deaffiliate
mcx-client --config FILE --command 'mcdata-affiliation-status fetch [<MCData ID>] | unsubscribe | subscribe'
mcx-client --config FILE --command 'mcdata-affiliation-subscribe <MCData ID> [fetch]'   # or mcdata-affiliation-unsubscribe
mcx-client --config FILE --command 'mcdata-affiliate-remote <MCData ID> <group> affiliate|deaffiliate mandatory|negotiated'
mcx-client --config FILE --command 'mcdata-affiliation-accept [<group>...]'             # or mcdata-affiliation-decline
```

## Performed tests

The tests run in the SDS scenario (`mcdata_sds_scenario.py`, 163 assertions) and its wire verifier (`verify_mcdata_sds.py`, 64 checks), clear SIP (debug mode), on one MCData server instance; the regression runs them in the `mcdata` lab. The scenario and the wire report cover every MCData SDS feature, so the evidence below is shared with the other MCData SDS documents.

| ID | Scenario | Result evidence |
|---|---|---|
| AF-01 | Every client holds an affiliation status subscription whose NOTIFY matches the server; client-d is implicitly affiliated to its configured group and keeps it in its own PUBLISH | Scenario report (`artifacts/integration/mcdata-sds-results.json`), wire report (`artifacts/integration/mcdata-sds-sip-wire.json`), capture (`artifacts/integration/mcdata-sds.pcap`) |
| AF-02–AF-03 | A fetch (Expires 0) returns the current affiliations in one terminating NOTIFY; a fetch of another user's status is rejected with 403 | Scenario report (`artifacts/integration/mcdata-sds-results.json`), wire report (`artifacts/integration/mcdata-sds-sip-wire.json`), capture (`artifacts/integration/mcdata-sds.pcap`) |
| AF-04 | De-subscription ends with a terminating NOTIFY; a new subscription reports the unchanged affiliation | Scenario report (`artifacts/integration/mcdata-sds-results.json`), wire report (`artifacts/integration/mcdata-sds-sip-wire.json`), capture (`artifacts/integration/mcdata-sds.pcap`) |
| AF-05 | De-affiliation and re-affiliation are reported by NOTIFY, the second carrying the `<p-id>` of its PUBLISH | Scenario report (`artifacts/integration/mcdata-sds-results.json`), wire report (`artifacts/integration/mcdata-sds-sip-wire.json`), capture (`artifacts/integration/mcdata-sds.pcap`) |

The affiliation of other users runs in `affiliation_other_scenario.py` in the `affiliation-other-mcdata` lab (`--mcdata --remote-affiliation`: client-a holds both rights), with the wire verifier `verify_mcdata_affiliation_other.py` over TCP:

| ID | Scenario | Result evidence |
|---|---|---|
| MD-01 | client-a's subscription to client-c's status is accepted for at most 3600 s; its NOTIFY gives client-c's client and groups | Scenario report (`artifacts/integration/affiliation-other-results.json`), wire report (`artifacts/integration/affiliation-other-wire.json`) |
| MD-02–MD-03 | client-a affiliates client-c in mandatory mode; client-c's own client and client-a learn it by NOTIFY; client-c's own next PUBLISH with its entity tag is accepted | Same |
| MD-04 | 412 for a SIP-If-Match never issued; 403 for client-b's PUBLISH, SUBSCRIBE and negotiated-mode request naming client-c; 404 for an MCData ID not served; client-c unchanged | Same |
| MD-05 | client-a's negotiated-mode request reaches client-c's client with client-a as requester, the 200 comes back, and client-c's acceptance affiliates it | Same |
| MD-06 | client-a's de-subscription ends its subscription | Same |

The `affiliation-other-mcdata-split` lab (`--mcdata --split-mcdata --remote-affiliation`) runs the same checks on separate MCData servers, with client-d (served by `mcdata-part-2`) as the target and client-c as the user without the rights, so that every request is forwarded by `mcdata-part-1` and `mcdata-server` (TS 24.282 clauses 8.3.2.9 and 8.3.2.10); the wire verifier `verify_mcdata_affiliation_split.py` reads the capture of `mcdata-server` over TCP:

| ID | Scenario | Result evidence |
|---|---|---|
| MD-07 | Both forwarding servers forwarded the PUBLISH, the SUBSCRIBE and the negotiated-mode MESSAGE, their 200 and 403 responses and the NOTIFY requests; no forwarded subscription is left after its end; the 404 is decided by the controlling server | Scenario report (`artifacts/integration/affiliation-other-results.json`), wire report (`artifacts/integration/affiliation-other-wire.json`) |

## Coverage gaps

| Area | Gap |
|---|---|
| Affiliation status | Not implemented: rules based affiliation (§8.2.6), subscription to group dynamic data (§8.2.7), per-group affiliation information and the `simple-filter` body (§8.4.2), the "affiliating" and "deaffiliating" states with their expiry times and the N2 limit, and separate serving and owning servers (§8.3.2.6–8.3.2.7) or serving servers (no forwarding of §8.3.2.9–8.3.2.10 to another MCData server). |
