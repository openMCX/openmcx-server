#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""Verify the 'G: Initialising' floor control state of temporary_group_scenario.py from a clear-SIP capture.

A group call on a temporary group formed by the GMS is a temporary group session (TS 24.380 clause 6.3.4.2.2 NOTE:
<on-network-temporary>). Its general floor control enters 'G: Initialising' (clause 6.3.4.2.2 step 4) and leaves it
only once every constituent group invited has given a final SIP response (clause 6.3.4.8.4); the MCPTT server invites
the constituent groups' members itself, so their final responses are those of its INVITEs for the session. In TG-05
the members of one constituent group answer by hand, after the call is answered. The checks:
  - the initiator's INVITE on the temporary group carries "mc_implicit_request" and is answered with 200 (OK) before
    the last final response to the server's INVITEs for the session (the state is observable);
  - no Floor Granted, Floor Taken, Floor Idle, Floor Deny or Floor Queue Position Info reaches a participant of the
    session between that 200 (OK) and the last final response (clause 6.3.4.8: nobody is granted; a Floor Request in
    the state is discarded, clause 6.3.4.1), although a participant sent a Floor Request meanwhile;
  - after it, the initiator gets a Floor Granted (clause 6.3.4.8.4 step 3a, its implicit floor request) and the other
    participants a Floor Taken naming it;
  - every Floor Granted, Taken, Idle, Deny, Revoke and Queue Position Info of the session carries the Floor Indicator
    with bit H, Temporary group call (clause 8.2.3.15).

Usage: verify_temporary_group_floor.py capture.pcap --service sip:mcptt@DOMAIN --group TGI --output result.json
Self-contained (no tshark); reuses the SIP reassembly of verify_private_call.py and the floor message decoding of
verify_implicit_floor.py.

Specifications: TS 24.380 V19.2.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19).
"""

import argparse
import collections
import json
from pathlib import Path
import re
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_implicit_floor import floor_endpoint, floor_fmtp, floor_packets  # noqa: E402
from verify_private_call import header, timed_messages  # noqa: E402

REQUEST, GRANTED, TAKEN, DENY, IDLE, REVOKE, QUEUE_INFO = 0, 1, 2, 3, 5, 6, 9
# What tells a participant the floor state or answers its request.
TOLD = {GRANTED, TAKEN, IDLE, DENY, QUEUE_INFO}
INDICATED = TOLD | {REVOKE}
GRANTED_PARTY, FLOOR_INDICATOR = 6, 13  # TS 24.380 table 8.2.3.1-2
TEMPORARY = 0x0100  # TS 24.380 table 8.2.3.15-2, bit H


# ------------------------------------------------------------------------------
def session_id(message):
    """The MCPTT session identity in the Contact header field of message, or an empty string."""
    match = re.search(r'mcptt-session=([^;>\s]+)', header(message, 'contact'))
    return match.group(1) if match else ''


# ------------------------------------------------------------------------------
def main():
    """Decode the capture, run the checks and write the result file; exit status 1 on any failure."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('--service', required=True)
    parser.add_argument('--group', required=True, help='the temporary group identity of the call of TG-05')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    messages, seen = [], set()
    for message in timed_messages(args.capture):
        key = (message['call_id'], header(message, 'cseq'), message['line'])
        if key not in seen:
            seen.add(key)
            messages.append(message)
    checks, failures, observations = [], [], {}

    # ------------------------------------------------------------------------------
    def check(label, condition):
        """Record label as passed or failed."""
        (checks if condition else failures).append(label)

    responses = collections.defaultdict(list)
    for message in messages:
        if not message['request']:
            responses[(message['call_id'], header(message, 'cseq'))].append(message)

    # ------------------------------------------------------------------------------
    def final(message):
        """The final response to the request message, or None."""
        found = [r for r in responses[(message['call_id'], header(message, 'cseq'))] if r['status'] >= 200]
        return found[0] if found else None

    initial = [m for m in messages if m['request'] and m['method'] == 'INVITE' and 'tag=' not in header(m, 'to')]
    origin = next(
        (
            m
            for m in initial
            if m['target'] == args.service
            and m['info'].get('mcptt-request-uri') == args.group
            and 'mc_implicit_request' in floor_fmtp(m)
        ),
        None,
    )
    answer = final(origin) if origin else None
    check(
        'the initiator calls the temporary group with an implicit floor request and is answered 200 (OK) with '
        'mc_implicit_request (TS 24.380 clause 14.3.5)',
        answer is not None and answer['status'] == 200 and 'mc_implicit_request' in floor_fmtp(answer),
    )
    session = session_id(answer) if answer else ''
    members = [m for m in initial if m is not origin and session and session_id(m) == session]
    finals = [(m, final(m)) for m in members]
    check(
        'the server invites the members of the constituent groups and each gives a final response',
        len(members) >= 2 and all(r is not None for _, r in finals),
    )
    last = max((r['time'] for _, r in finals if r is not None), default=None)
    check(
        "a final response of a constituent group member comes after the initiator's 200 (OK) (G: Initialising)",
        answer is not None and last is not None and last > answer['time'],
    )
    statuses = sorted(r['status'] for _, r in finals if r is not None)
    observations['member_final_responses'] = statuses
    check(
        'among them one refusal (a final SIP response that is no 2xx)',
        any(s >= 300 for s in statuses),
    )

    # The session's floor control channels: the initiator's (its offer) and each member's that answered (its answer).
    endpoints = {}
    if origin and floor_endpoint(origin):
        endpoints[floor_endpoint(origin)] = 'initiator'
    for m, r in finals:
        if r is not None and r['status'] == 200 and floor_endpoint(r):
            endpoints[floor_endpoint(r)] = m['info'].get('mcptt-request-uri', m['target'])
    dialogs = {m['call_id'] for m in members} | ({origin['call_id']} if origin else set())
    end = min(
        (m['time'] for m in messages if m['request'] and m['method'] == 'BYE' and m['call_id'] in dialogs),
        default=float('inf'),
    )
    start = answer['time'] if answer else float('inf')
    floor = [p for p in floor_packets(args.capture) if start <= p[0] <= end]
    to_session = [p for p in floor if p[2] in endpoints]
    from_session = [p for p in floor if p[1] in endpoints]
    early = [p for p in to_session if last is not None and p[0] < last and p[3] in TOLD]
    requests = [p for p in from_session if last is not None and p[0] < last and p[3] == REQUEST]
    observations['floor_requests_in_initialising'] = [endpoints[p[1]] for p in requests]
    observations['floor_messages_before_last_final'] = [[endpoints[p[2]], p[3]] for p in early]
    check(
        'a participant sends a Floor Request while the state lasts (TG-05: bob)',
        any(endpoints[p[1]] != 'initiator' for p in requests),
    )
    check(
        'no participant is granted, told the floor state or answered before the last final response '
        '(TS 24.380 clauses 6.3.4.8 and 6.3.4.1)',
        last is not None and not early,
    )
    initiator = floor_endpoint(origin) if origin else None
    grant = next((p for p in to_session if p[2] == initiator and p[3] == GRANTED), None)
    check(
        'the initiator is granted the floor after the last final response (TS 24.380 clause 6.3.4.8.4 step 3a)',
        grant is not None and last is not None and grant[0] >= last,
    )
    named = origin['info'].get('mcptt-calling-user-id', '') if origin else ''
    taken = [p for p in to_session if p[2] != initiator and p[3] == TAKEN and grant is not None and p[0] >= grant[0]]
    check(
        'the other participants get a Floor Taken naming the initiator',
        bool(taken)
        and all(
            not named or p[4].get(GRANTED_PARTY, b'').rstrip(b'\0').decode(errors='replace').endswith(named)
            for p in taken[:2]
        ),
    )
    indicated = [p for p in to_session if p[3] in INDICATED]
    check(
        'every floor control message of the session carries the Floor Indicator bit H, Temporary group call '
        '(TS 24.380 clause 8.2.3.15)',
        bool(indicated)
        and all(
            len(p[4].get(FLOOR_INDICATOR, b'')) >= 2 and struct.unpack('!H', p[4][FLOOR_INDICATOR][:2])[0] & TEMPORARY
            for p in indicated
        ),
    )
    if answer is not None and last is not None:
        observations['initialising_ms'] = round((last - answer['time']) * 1000)
    if grant is not None and last is not None:
        observations['grant_after_last_final_ms'] = round((grant[0] - last) * 1000)

    result = dict(
        verifier='temporary-group-floor',
        passed=not failures,
        checks=checks,
        failures=failures,
        observations=observations,
    )
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
