# Prearranged group call tests

These tests exercise **on-network, on-demand prearranged group calls**. A two-member group remains a group call, not a private call. They do not certify complete MCPTT or all prearranged-call variants; remaining scope is explicit.

## Running the tests

The lifecycle scenario runs in the `smoke` lab, the failure and refresh scenario in the `call-types` lab, and the queued
floor scenario in the `floor-queue` lab of the regression:

```bash
tools/regress.py --images <tag> --client-image openmcx-client:<tag> --select =smoke
tools/regress.py --images <tag> --client-image openmcx-client:<tag> --select =call-types
tools/regress.py --images <tag> --client-image openmcx-client:<tag> --select =floor-queue
```

| Scenario | What is checked |
|---|---|
| Lifecycle | Two-member setup, third-member late entry, participant leave, rejoin using the same session URI, exact conference rosters, initiator-policy teardown |
| Concurrent groups | Separate session identities and member sets, simultaneous floor owners and speech delivery, independent teardown |
| Failure and refresh | Manual rejection, caller CANCEL, unanswered setup timeout, cleanup, a pre-established session setup refused with 403 warning 100 (TS 24.379 §8.2.2 step 5), established call surviving its first 90-second SIP session timer refresh |
| Queued floor | Queue-position query, cancellation before release timeout, requeue, explicit queued-grant confirmation, speech, abandoned grant without transmitted RTP |

Each lab writes its JSON results under its `artifacts/integration/`. Speech packet counts alone do not exclude cross-group mixing; correlate captured RTP streams with source/destination endpoints for that assertion. A live call alone does not prove session refresh: the wire verifier checks the request and accepted response.

## Acknowledged group call

The `acknowledged-call` lab (`--acknowledged-groups`) adds two groups of the four clients whose required member
(`call_policy.required_members`, `<on-network-required>`) is client-b, with timer TNG1
(`acknowledgement_timeout_ms`) of 4 s and one member acknowledging enough to start; one proceeds at the expiry
(`acknowledgement_action` `proceed`), the other abandons. client-a's user profile has
`<allow-to-receive-non-acknowledged-users-information>` (`group_call.non_acknowledged_users`).

```bash
tools/regress.py --images <tag> --client-image openmcx-client:<tag> --select =acknowledged-call
```

| Case | What is checked (TS 24.379 §6.3.3.3) |
|---|---|
| AK-01 | Every required member answers: TNG1 is stopped, the 200 (OK) comes at once and carries no warning |
| AK-02 | `proceed`, the required member silent: the 200 (OK) waits for the expiry of TNG1 although the other members have answered, and carries warning 111; the SIP INFO request after the ACK names the member in `<non-acknowledged-user>`; answering later, the member joins the call |
| AK-03 | `proceed`, the required member declines (480, warning 110): once the others have answered, the 200 (OK) with warning 111 comes before TNG1 expires, and the SIP INFO request names the member |
| AK-04 | `abandon`, the required member silent: at the expiry the originator gets 480 with warning 112, the members that answered get BYE and the required member's INVITE is cancelled |
| AK-05 | `abandon`, the required member declines: its 480 is forwarded with warning 112 before TNG1 expires, the others get BYE |
| AK-06 | `proceed`, an originator without the profile element: warning 111 and no SIP INFO request |

Over debug TCP SIP `verify_acknowledged_call.py` checks the same on the wire: the Warning header fields, the time
between each INVITE and its final response against TNG1, the order of the members' and the originator's answers, the
SIP INFO request (Info-Package `g.3gpp.mcptt-info`, the `<non-acknowledged-user>` content, after the ACK, answered
200) and its absence in AK-01 and AK-06, and the BYE, CANCEL and 487 of an abandoned call. Not covered by the lab: a
minimum number to start above one, several required members, a required member that is not affiliated (it is not
waited for), calls over a pre-established session and with separate servers, and MCVideo; the decision table for
these is unit-tested (`tests/test_acknowledged_call.cpp`).

## High-level call flow

Registration, service authorization and affiliation precede this diagram. Each SIP arrow passes through Kamailio. Authentication challenges/retries and per-message TCP acknowledgements are omitted; floor ACKs are shown explicitly.

```mermaid
sequenceDiagram
    participant A as Originating client A
    participant S as MCPTT server
    participant B as Group member B
    A->>S: INVITE group and SDP
    S-->>A: 180 Ringing
    S->>B: INVITE target B, calling group, Answer-Mode, focus Contact
    B-->>S: 200 OK and SDP
    S->>B: ACK
    S-->>A: 200 OK, session URI, timer, SDP
    A->>S: ACK
    S->>A: Floor Idle
    A->>S: Floor ACK
    S->>B: Floor Idle
    B->>S: Floor ACK
    A->>S: SUBSCRIBE conference for session
    S-->>A: 200 OK
    S->>A: NOTIFY conference roster and MCPTT info
    A-->>S: 200 OK
    B->>S: SUBSCRIBE conference for session
    S-->>B: 200 OK
    S->>B: NOTIFY conference roster and MCPTT info
    B-->>S: 200 OK
    A->>S: Floor Request
    S->>A: Floor Granted
    A->>S: Floor ACK
    S->>B: Floor Taken
    B->>S: Floor ACK
    A->>S: AMR-WB RTP
    S->>B: AMR-WB RTP
    A->>S: Floor Release
    S->>A: Floor ACK
    S->>A: Floor Idle
    A->>S: Floor ACK
    S->>B: Floor Idle
    B->>S: Floor ACK
    A->>S: BYE
    S-->>A: 200 OK
    S->>B: BYE per configured initiator-leave policy
    B-->>S: 200 OK
    S->>A: NOTIFY conference terminated
    A-->>S: 200 OK
    S->>B: NOTIFY conference terminated
    B-->>S: 200 OK
```

Membership changes produce further conference notifications. The queue scenario adds Floor Queue Position Info, Floor Queue Position Request and queued Floor Granted; a client must confirm a queued grant before sending speech. The refresh scenario includes in-dialog UPDATE/200 transactions. Scheduling can interleave independent notifications and floor packets differently from this diagram.
