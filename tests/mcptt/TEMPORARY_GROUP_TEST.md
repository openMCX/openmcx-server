# Temporary groups formed by the GMS

These tests cover **temporary MCS groups formed by the group management server** (TS 24.481 V19.3.0 §6.3.14 and §6.3.15) and the group and chat calls on them (TS 24.379 V19.7.0 clause 16). A temporary group combines existing groups. Unlike the [regroup using a preconfigured group](REGROUP_TEST.md), it has a group document of its own, and the request goes to the GMS over XCAP, not to the MCPTT server over SIP.

Back to the [MCPTT test index](../MCPTT_TEST.md).

## How it works

- **Formation** (§6.3.14.2, §6.3.14.3.1). The GMC sends `POST` to its users tree, `org.openmobilealliance.groups/users/{XUI}/{document}`, with an `application/vnd.3gpp.GMOP+xml` group regroup creation request (§7.3.4.3). The request carries the temporary group's document, and that document's `<on-network-temporary>` lists the constituent groups.
- **Checks by the forming GMS.** The GMS refuses with 403 a user who may not form temporary groups (`group_management.temporary` in the user's configuration). It refuses with 409 `<uniqueness-failure>` a temporary group ID that is not free or not of its own domain, and proposes an `<alt-value>` instead.
- **Group regroup check** (§6.3.14.3.2). The GMS then checks each constituent group (§7.3.4.4): the target is the node selector `…/byGroupID/{group}/~~/group/list-service/mcpttgi:on-network-regrouped[@temporary-MCPTT-group-ID="…"]` of its document.
- **Group regroup notification.** When every check succeeds, a group regroup notification (§7.3.4.5) places the `<on-network-regrouped>` element in each constituent group's document. Only then is the temporary group's document created. The answer is 200 with a group regroup creation response carrying `<temporary-group-document-ETag>` (§7.3.4.6). If one constituent group refuses, the forming GMS answers 403 and removes the marks it already placed.
- **Protection of the documents** (§7.2.12). No one creates, changes or deletes `<on-network-temporary>` or `<on-network-regrouped>` by XCAP. A document holding `<on-network-regrouped>` cannot be deleted.
- **The MCPTT servers** read both kinds of document from their GMS every 2 seconds (`GET /internal/temporary-groups`) and apply each temporary group as a group regroup (clause 16):
  - the function controlling the temporary group holds it;
  - the function controlling each constituent group marks that group regrouped, and a call on it is refused with warning **148**;
  - each function tells the affiliated members of its own constituent groups with the regroup notice of §16.2.4.1.
- **Calls.** A call on the temporary group is a group regroup call (§10.1.2.4.1 steps 5 and 6b). Its members are those of the constituent groups, and its configuration comes from the temporary group's own document. A document typed chat carries a chat group call.
- **Floor control** (TS 24.380 V19.2.0 §6.3.4.8). The call is a temporary group session: its floor control is in 'G: Initialising' until the initiator's leg is active and every invitation the server sent for a constituent group's members has a final response. Then the initiator's implicit floor request is granted, or the floor goes idle. Every floor control message of the call carries the Floor Indicator bit H (§8.2.3.15). In the lab client-a's T101 is 2 s, so that its implicit floor request outlasts the wait.
- **Non-controlling functions** (TS 24.379 §10.1.1.4.1.2, §10.1.1.5; TS 24.380 §6.5). A constituent group controlled by another MCPTT server is reached through that server: the controlling function of the temporary group sends it one INVITE (`<mcptt-request-uri>` the constituent group, `<mcptt-calling-group-id>` the temporary group, Recv-Info `g.3gpp.mcptt-floor-request`) and invites none of that group's members itself. The other server is the group's non-controlling function: without a call of the group in progress it starts one for the temporary group session, inviting the group's affiliated members with `<associated-group-id>` the group (§10.1.1.5.2.2); with one in progress it joins it, answering at once with `<floor-state>` and reporting the current speaker in a SIP INFO request with an `application/vnd.3gpp.mcptt-floor-request+xml` body (§10.1.1.5.2.3, §6.3.4.1.3), which the controlling function caches in 'G: Initialising'. It then relays its clients' floor control messages with a Track Info field and their media. When the temporary group ends, a joined call goes on with its own floor control (TS 24.380 §6.5.4.16), and a call started for it is released.
- **Keys.** A protected temporary group is keyed by the GMS that formed it, with the constituent groups' members as its members (TS 33.180 §5.7).
- **Tear down** (§6.3.15). The requester or a manager sends `DELETE` of the temporary group's document. The GMS removes each constituent group's `<on-network-regrouped>` and then the document. The servers end any call on the temporary group, tell the members and free the constituent groups.

### Local choices

| Choice | Reason |
|---|---|
| The members learn of a temporary group through the regroup notice of TS 24.379 §16.2.4.1. The notice names the temporary group as its own preconfigured group. The client then reads the temporary group's document from the GMS. | TS 24.481 lets a GMC learn of it from its subscription to a constituent group's document. The notice reuses the path of the preconfigured regroup, which the client already follows. |
| A group is combined into one temporary group at a time. | The schema allows several `<on-network-regrouped>` elements, but TS 24.379 §16.2.4.1 step 2a refuses a group already regrouped. |
| A temporary group whose document names no priorities takes the priority policy of its first constituent group that has one. | `<on-network-group-priority>` is optional in the temporary group's document, and the members' clients send their provisioned Resource-Priority. |
| The node selector uses the `mcpttgi` prefix without an `xmlns()` query. | The HTTP proxies relay the path only. The owning GMS matches the selector by its element name and attribute. |

### Client commands

```bash
mcx-client --config FILE --command 'temporary-create <document> <temporary group ID> <group>,<group>... [chat] [protected]'
mcx-client --config FILE --command 'temporary-delete <document>'
mcx-client --config FILE --command 'group <temporary group ID>'   # use it, as a regroup
```

`status.json` records the last XCAP answer in `xcap_last`, with a `seq` number per answer, and the temporary groups the client has been told of in `regroups`. The server records each one in `regroups` with `"temporary": true`, and the groups it marked in `regrouped_groups`.

## Running the tests

`temporary_group_scenario.py` runs with the regroup scenario in the `regroup` lab of the regression. The lab's
`--regroup` option adds two constituent groups: `operations-north` with client-a and client-b, and `operations-south`
with client-c and client-d. Client-a may form temporary groups; client-b may not.

```bash
tools/regress.py --images <tag> --client-image openmcx-client:<tag> --select =regroup
```

`temporary_group_merge_scenario.py` runs in the `temporary-group-merge` lab (`--regroup --temporary-merge`), and in
`temporary-group-merge-split` with separate participating servers. `--temporary-merge` adds `mcptt-south`, a second
controlling server that controls `operations-south`; `mcptt-server` controls north and the temporary groups.

```bash
tools/regress.py --images <tag> --client-image openmcx-client:<tag> --select =temporary-group-merge --transport both
```

## Checks

| ID | Scenario | What is checked |
|---|---|---|
| TG-01 | Client-b, which may not form temporary groups, asks to form one | 403; nothing is formed |
| TG-02 | Client-a forms a temporary group of north and south | 200 with `<temporary-group-document-ETag>`; the server holds it as a controlling temporary group and marks both groups regrouped; all four members are told, with both constituents named |
| TG-03 | The same document again; a new temporary group with north | 409; 403 (north is already combined) |
| TG-04 | A call on north while it is combined | Refused with warning 148 |
| TG-05 | A group call on the temporary group, with an implicit floor request; the members of south answer by hand | Every member reads its document and uses it; alice's call reaches bob while client-c and client-d ring, and the call stays in 'G: Initialising' (TS 24.380 §6.3.4.8): no floor owner, alice not granted, bob's Floor Request discarded (§6.3.4.1). Once client-c answers and client-d refuses, alice's implicit floor request is granted (§6.3.4.8.4 step 3a); the server log shows the state entered, bob's message discarded and the state left after the last final response |
| TG-06 | Tear down by client-b, then by client-a | Client-b is refused; client-a is answered 200; the call is released, every member is told, and both groups are free |
| TG-07 | A call on north afterwards | Answered |
| TG-08 | A chat temporary group | Alice's chat call is accepted, and client-c joins the same session from south; tear down frees both groups |
| TM-01 | `temporary-group-merge` lab: the four clients log on | Each is affiliated to its own constituent group (south at mcptt-south) |
| TM-02 | A temporary group of north and south; alice calls it, then carol and alice talk | mcptt-server sends one INVITE for south to mcptt-south and invites no member of south; mcptt-south starts a call of south for it (§10.1.1.5.2.2) and all four are in the call. Carol's Floor Request reaches the floor control server through mcptt-south, which holds the floor for south with carol as talker; her speech reaches alice, bob and dave, and alice's reaches carol and dave. Tear down releases the call mcptt-south started |
| TM-03 | A call of south in progress with carol talking and dave's request queued (the lab queues floor requests); a temporary group of north and south is formed and alice calls it with an implicit floor request | The call of south goes on under its own floor control after the formation. Alice's call joins it (§10.1.1.5.2.3): mcptt-south answers `floor-taken`, reports carol in a SIP INFO request and stops TNG3 (§6.3.3.5); mcptt-server caches it in 'G: Initialising' and, on equal priority, grants alice (TS 24.380 §6.3.4.8.4 step 1); carol's floor is revoked through mcptt-south and carol and dave hear alice in the same session as before. Dave's queued request goes to mcptt-server as a Floor Request and waits in mcptt-south's passive queue (TS 24.380 §6.5.2.3.3 steps 2 and 3); mcptt-server queues it and dave is told his place. When alice releases, south is granted for dave, who confirms and is heard by north. Carol's request while dave talks waits behind his at mcptt-server, which tells her her place, and gets the floor when he releases |
| TM-04 | The temporary group is torn down | The call ends for north; the call of south goes on, split from it (TS 24.380 §6.5.4.16), mcptt-south starts TNG3 again (§6.3.3.5), and carol takes its floor again from mcptt-south |
| TM-05 | Acknowledged call: client-c is the required member of south (TNG1 8 s at mcptt-south, `proceed`), client-b that of the temporary group (TNG1 16 s at mcptt-server); both answer by hand. Alice calls twice | mcptt-south answers the INVITE for south with a 183 (Session Progress) carrying `<required>` (§10.1.1.5.2.2 step 10); mcptt-server, whose TNG1 runs, does not answer alice after bob's 200 (OK) but only after that of mcptt-south, which comes when carol answers (§10.1.1.4.2). In the second call carol does not answer: mcptt-south proceeds at the expiry of its TNG1 with warning 111, and alice's 200 (OK) carries warning 111 too |
| TM-06 | Carol selects a temporary group, stays affiliated to south and places the call | Her participating function sends the INVITE to mcptt-south (§10.1.1.3.1.1), which checks her and sends an INVITE with the isfocus tag, `<mcptt-calling-group-id>` south and `<required>` to mcptt-server (§10.1.1.5.5, §6.3.4.1.4); mcptt-server creates the temporary group session, answers at once, invites north and sends no INVITE for south (§10.1.1.4.2 step 14 f)); carol is answered with warning 148 and mcptt-south invites dave. Carol and alice talk through the relay. When carol and dave have left, mcptt-south ends its leg and the session ends for north |
| TM-07 | Carol holds an emergency call of south; a temporary group is formed and alice calls it. Then alice places an imminent peril and an emergency call on it | mcptt-south refuses the INVITE for south with 403 and warning 166 (§10.1.1.5.2.3 step 2A); the call on the temporary group joins north only and the emergency call of south goes on. The INVITEs of the imminent peril and the emergency call carry `<imminentperil-ind>` and `<emergency-ind>` with the Resource-Priority of the state (§10.1.1.4.1.2, §6.3.3.1.2); mcptt-south invites carol and dave with the same indication (§6.3.4.1.2 step 6), its call shows that priority and the state of south itself stays normal |

The Go unit tests cover formation and tear down (authorisation, an identity of another provider, a constituent already combined and the protected marks), and the GMOP and group document elements.

The wire verifier `verify_temporary_group_floor.py` (SIP over TCP only) reads the capture at the MCPTT server: the
initiator's 200 (OK) comes before the last final response of south's members, nobody gets a floor message until that
last final response although bob sent a Floor Request, alice then gets Floor Granted and the others Floor Taken, and
every floor message of the call has the Floor Indicator bit H.

The wire verifier `verify_temporary_group_merge.py` (SIP over TCP, combined server only) reads the capture at
mcptt-server: the INVITE for south to mcptt-south and its header fields, the 200 (OK) with `<mcptt-called-party-id>`
and `<floor-state>`, the SIP INFO request with the floor request body naming carol and its 200 (OK), the invitations
of south's members by mcptt-south with `<associated-group-id>`, none by mcptt-server's temporary group sessions, and
the Track Info fields on the floor control channel between the two functions. For TM-05 it checks the 183 (Session
Progress) with `<required>`, the order of the two 200 (OK) and warning 111; for TM-06 the INVITE from mcptt-south
(clause 6.3.4.1.4), its 200 (OK), no INVITE for south, and warning 148 in the caller's 200 (OK); for TM-07 the 403
with warning 166 and the indications and Resource-Priority header fields of the imminent peril and emergency calls.

## Coverage gaps

| Area | Gap |
|---|---|
| Emergency | A change of the temporary group's emergency or imminent peril state during the call does not reach a non-controlling function (no clause gives it a re-INVITE), and the clients of a call joined to the session are not told its state. An emergency or imminent peril call placed by a member of a constituent group goes straight to the temporary group's controlling function, not through the non-controlling function (§6.3.4.1.4 has no indication for it). |
| Call placed from a constituent group | Only when no call of the group is ongoing (§10.1.1.5.5); otherwise 486. The caller's implicit floor request is not taken. The refusal by the controlling function, after which the call goes on with the group's own members, is not run in a lab. MCPTT only. |
| Acknowledged call | The abandon action at the non-controlling function (480 with warning 112, passed on by the controlling function) is unit tested only; a refusal with warning 196 of a required member is counted as a refusal. |
| Same-server constituents | A constituent group controlled by the temporary group's own controlling function is not reached through a non-controlling function: its members are invited directly, so its call in progress is not joined. |
| Chat | A chat temporary group session does not use the non-controlling functions (§10.1.2.4.1.1A); its members join at the controlling function. |
| Floor requests of constituent groups | "Dual" floor requests (TS 24.380 §6.3.4.8.4 step 2) are not supported. The queue of a joined call moves once mcptt-server has given the floor state, not at the ACK (it discards floor control messages in 'G: Initialising'); requests of several clients behind one non-controlling function wait at mcptt-server one after another (local policy). TNG3 expiry itself is not run in a lab (the timer is an hour by default); its stop and start show in mcptt-south's log. |
| MCData | An MCData server does not apply temporary groups. |
| Several marks | A group in a temporary group cannot join another one at the same time. |
