# MCVideo temporary group call tests

Calls on a temporary group formed by the GMS (TS 24.481 clause 6.3.14) whose constituent groups are controlled by different MCVideo servers: the controlling MCVideo function of the temporary group reaches the other group through that group's non-controlling MCVideo function (TS 24.281 clauses 9.2.1.4.1.2 and 9.2.1.5; TS 24.581 clause 6.5).

Back to the [MCVideo test index](../MCVIDEO_TEST.md). The MCPTT counterpart is [temporary group tests](../mcptt/TEMPORARY_GROUP_TEST.md); the shared core carries both.

## How it works

- **Lab.** `mcvideo-server` controls `north` (client-a, client-b) and the temporary groups; `mcvideo-south` controls `south` (client-c, client-d). All four clients register through `mcvideo-server`, which is also their participating function. Transmission control and media run clear.
- **Controlling function** (§9.2.1.4.1.2). For a call on a temporary group, `mcvideo-server` invites the members of the groups it controls itself and sends one INVITE for `south` to `mcvideo-south`: `<mcvideo-request-uri>` south, `<mcvideo-calling-group-id>` the temporary group, the isfocus tag, Recv-Info `g.3gpp.mcvideo-transmission-request`. In its transmission control `south` is one transmission participant.
- **Non-controlling function** (§9.2.1.5.2). Without a call of `south` in progress `mcvideo-south` starts one for the temporary group session (§9.2.1.5.2.2). With one in progress it joins it (§9.2.1.5.2.3): it answers 200 at once with `<transmission-state>`, and after the ACK reports the current transmitter in a SIP INFO request with an `application/vnd.3gpp.mcvideo-transmission-request+xml` body (§6.3.4.1.3, annex F.5).
- **Session initialisation.** TS 24.581 has no 'G: Initialising' state; the controlling function applies that of TS 24.380 §6.3.4.8: the reported transmission request is cached until the invited members answered, then the highest priority is granted (the initiator's implicit request on equal priority) and the others are revoked through their non-controlling function.
- **Queue move** (TS 24.581 §6.5.2.3.3 steps 2 and 3). The Transmission Requests queued in a joined call go to the controlling function, each with the client's own fields and Track Info, once that function has given the transmission state over the link after the ACK; `mcvideo-south` keeps them in its passive transmission request queue. At the controlling function, the requests of other clients of `south` while one of them transmits or is queued wait on the link in arrival order, with Queue Position Info (or Transmission Rejected cause #1 without queueing), and go to the arbitration when that one ends.
- **Transmission control relay** (TS 24.581 §6.5.4, §6.5.5). `mcvideo-south` sends its clients' Transmission Requests on with their User ID and a Track Info field (§9.2.3.13) holding a temporary identifier of the client; the controlling function returns the Track Info in the answers to that client (Granted, Rejected, Revoked, Queue Position Info, End Response). Transmission Idle and Media Transmission Notification carry none and go to every client of the group. The members of the other groups are told the transmitting user's MCVideo ID.
- **Video.** `mcvideo-south` sends the video of its transmitting client to the controlling function and to the group's other clients, and the video from the controlling function to all its clients; a client without the permission gets Transmission Revoked with cause #3.
- **Split** (§9.2.1.5.2.4, TS 24.581 §6.5.2.3). When the temporary group is torn down, a call that was joined goes on at `mcvideo-south` with its own transmission control; a call started for the temporary group session is released.

Deviations and what is not done: [LIMITATIONS](../../docs/LIMITATIONS.md) ("MCVideo temporary group sessions through a non-controlling function").

## Running the tests

```bash
tools/regress.py --images <tag> --client-image openmcx-client:<tag> --select =mcvideo-temporary-group-merge
tools/regress.py --images <tag> --client-image openmcx-client:<tag> --select =mcvideo-temporary-group-merge-split
```

The second lab runs the same scenario with separate participating MCVideo servers (`mcvideo-part-1`, `mcvideo-part-2`), without the wire checks.

The scenario makes 42 checks and the wire verifier 18. Over TLS the wire checks (MV-TM-05) are skipped. Unit tests: `test_non_controlling` (the relay of TS 24.581 clause 6.5, the annex F.5 body) and `test_protocol`.

## Tests

| ID | What is checked |
|---|---|
| MV-TM-01 | The four clients are MCVideo authorised and affiliated to their constituent group at the server controlling it |
| MV-TM-02 | client-a forms a temporary group of north and south and calls it: north is invited directly, south by one INVITE to `mcvideo-south`, which starts the call of south. client-c is granted the transmission through `mcvideo-south`; its video reaches client-a, client-b and client-d, and north is told client-c transmits. client-a transmits and south receives it. Tearing the temporary group down ends the call everywhere |
| MV-TM-03 | With a call of south in progress, client-d transmitting and client-c's request queued, client-a calls a new temporary group with an implicit transmission request: `mcvideo-south` answers "transmit-taken", keeps client-c's queued request and reports client-d by SIP INFO; `mcvideo-server` caches the request, grants the initiator and revokes client-d through `mcvideo-south`, which then moves client-c's request to `mcvideo-server` (passive queue); client-c and client-d stay in the same call. When client-a ends, client-c is granted from the queue without asking again and north sees her video. A request of client-d (no queueing) meanwhile is rejected to it alone with cause #1; later, while client-d transmits, client-c's request waits at `mcvideo-server` with queue position 1 and is granted when client-d ends |
| MV-TM-04 | The temporary group is torn down: the call ends for north, the call of south goes on with its own transmission control |
| MV-TM-05 | Captured at `mcvideo-server` (`verify_mcvideo_temporary_group_merge.py`): the INVITEs to `mcvideo-south` and their answers, the SIP INFO request and its body, no INVITE from the controlling function to a member of south, and on the link Track Info in the Transmission Requests and in the Granted, Rejected, Revoked and Queue Position Info answering them, none in Transmission Idle and Media Transmission Notification; the moved request of client-c after the SIP INFO request, answered with Queue Position Info carrying its Track Info |

## Coverage gaps

| Area | Gap |
|---|---|
| Queueing through the non-controlling function | The Queue Position Request is unit tested only |
| Protection | The link between the functions runs clear |
| Emergency | Temporary group sessions with an emergency or imminent peril state are not exercised |
