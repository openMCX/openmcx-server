#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""Verify the calls of temporary_group_merge_scenario.py through the non-controlling function from a clear-SIP capture
at the controlling MCPTT function of the temporary groups (mcptt-server).

The checks:
  - for each temporary group call, mcptt-server sends one INVITE for the constituent group south to the function
    controlling it (TS 24.379 clause 10.1.1.4.1.2): <mcptt-request-uri> south, <mcptt-calling-group-id> the temporary
    group (step 4), the isfocus media feature tag in the Contact header field, Recv-Info g.3gpp.mcptt-floor-request
    (step 5), the Accept-Contact header fields of g.3gpp.mcptt and the MCPTT ICSI, and an SDP offer with floor control;
  - its 200 (OK) carries <mcptt-called-party-id> south (clause 6.3.4.2.2.2 step 8) and <floor-state>: "floor-idle" for
    the new call, "floor-taken" for the call joined while carol talks (clause 10.1.1.5.2.3);
  - after the floor-taken answer, a SIP INFO request in that dialog with Info-Package g.3gpp.mcptt-floor-request and an
    application/vnd.3gpp.mcptt-floor-request+xml body (TS 24.379 annex F.5) naming carol, with a floor participant
    reference, answered 200 (OK) (clause 6.3.4.1.3);
  - no INVITE of the temporary group sessions goes from mcptt-server's controlling function to a member of south;
    the members of south are invited for the new call by mcptt-south with <mcptt-calling-group-id> the temporary group
    and <associated-group-id> south (clause 6.3.4.1.2 steps 6a and 6b; mcptt-server relays them as their
    participating function);
  - on the floor control channel of each link, the Floor Requests from mcptt-south carry a User ID and a Track Info
    field, and the Floor Granted and Floor Revoke answering them carry the Track Info back (TS 24.380 clauses 6.5.4.2,
    6.5.4.6 and 6.5.4.10, 8.2.3.13); the Floor Idle and Floor Taken to every client carry none.

Usage: verify_temporary_group_merge.py capture.pcap --service sip:mcptt@DOMAIN --south GROUP --new TGI --merge TGI
       --carol ID --south-members ID,ID --output result.json

Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19).
"""

import argparse
import collections
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_implicit_floor import floor_endpoint, floor_packets  # noqa: E402
from verify_private_call import header, timed_messages  # noqa: E402

REQUEST, GRANTED, TAKEN, IDLE, REVOKE = 0, 1, 2, 5, 6
USER_ID, TRACK_INFO = 6, 11  # TS 24.380 table 8.2.3.1-2
FLOOR_REQUEST_MIME = 'application/vnd.3gpp.mcptt-floor-request+xml'


# ------------------------------------------------------------------------------
def headers(message, name):
    """Every value of the header field name of message."""
    return message['headers'].get(name.lower(), [])


# ------------------------------------------------------------------------------
def element(body, name):
    """The text of the first XML element name (any prefix) in body, or an empty string."""
    match = re.search(rf'<(?:[\w.-]+:)?{name}\b[^>]*>(.*?)</(?:[\w.-]+:)?{name}\s*>', body, re.S)
    if not match:
        return ''
    inner = re.sub(r'<[^>]+>', '', match.group(1))
    return inner.strip()


# ------------------------------------------------------------------------------
def main():
    """Decode the capture, run the checks and write the result file; exit status 1 on any failure."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('--service', required=True)
    parser.add_argument('--south', required=True, help='the constituent group controlled by mcptt-south')
    parser.add_argument('--new', required=True, help='the temporary group of the new call (TM-02)')
    parser.add_argument('--merge', required=True, help='the temporary group of the joined call (TM-03)')
    parser.add_argument('--carol', required=True, help='the MCPTT ID of the member of south talking in TM-03')
    parser.add_argument('--south-members', required=True, type=lambda text: text.split(','), help='their MCPTT IDs')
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
    links = {}
    for tgi, state in ((args.new, 'floor-idle'), (args.merge, 'floor-taken')):
        found = [
            m
            for m in initial
            if m['info'].get('mcptt-request-uri') == args.south
            and m['info'].get('mcptt-calling-group-id') == tgi
            and 'isfocus' in header(m, 'contact')
        ]
        invite = found[0] if found else None
        check(f'{tgi}: one INVITE for south to its controlling function (TS 24.379 clause 10.1.1.4.1.2)', len(found) == 1)
        if not invite:
            continue
        accept = ','.join(headers(invite, 'accept-contact'))
        check(
            f'{tgi}: Recv-Info g.3gpp.mcptt-floor-request, Accept-Contact g.3gpp.mcptt and the MCPTT ICSI, an SDP offer '
            'with a floor control channel (steps 3 to 7)',
            'g.3gpp.mcptt-floor-request' in ','.join(headers(invite, 'recv-info'))
            and '+g.3gpp.mcptt' in accept
            and '3gpp-service.ims.icsi.mcptt' in accept
            and floor_endpoint(invite) is not None
            and invite['info'].get('mcptt-calling-user-id'),
        )
        answer = final(invite)
        observations[f'{tgi} answer'] = answer['status'] if answer else None
        check(
            f'{tgi}: 200 (OK) with <mcptt-called-party-id> south and <floor-state> {state} (clause 10.1.1.5.2)',
            answer is not None
            and answer['status'] == 200
            and answer['info'].get('mcptt-called-party-id') == args.south
            and answer['info'].get('floor-state') == state
            and floor_endpoint(answer) is not None,
        )
        links[tgi] = (invite, answer)

    # The SIP INFO request with the current speaker of the joined call.
    merge = links.get(args.merge)
    infos = [
        m
        for m in messages
        if merge and m['request'] and m['method'] == 'INFO' and m['call_id'] == merge[0]['call_id']
    ]
    info = infos[0] if infos else None
    body = info['body'] if info else ''
    observations['floor_request_info'] = body[-1200:]
    check(
        'a SIP INFO request in the dialog of the joined call with Info-Package g.3gpp.mcptt-floor-request '
        '(TS 24.379 clause 6.3.4.1.3)',
        info is not None and header(info, 'info-package') == 'g.3gpp.mcptt-floor-request',
    )
    check(
        'its application/vnd.3gpp.mcptt-floor-request+xml body names carol, a general floor, an SSRC and a floor '
        'participant reference (annex F.5); its MCPTT information names the temporary group and south',
        FLOOR_REQUEST_MIME in body
        and element(body, 'user-id') == args.carol
        and element(body, 'floor-type') == 'general'
        and element(body, 'ssrc').isdigit()
        and element(body, 'floor-participant-reference') != ''
        and info['info'].get('mcptt-request-uri') == args.merge
        and info['info'].get('mcptt-calling-group-id') == args.south,
    )
    info_answer = final(info) if info else None
    check('the SIP INFO request is answered 200 (OK)', info_answer is not None and info_answer['status'] == 200)
    check(
        'the INFO comes after the 200 (OK) of the joined call',
        info is not None and merge is not None and merge[1] is not None and info['time'] > merge[1]['time'],
    )

    # The members of south are invited by mcptt-south, never by the controlling function of the temporary groups.
    sessions = {
        re.search(r'mcptt-session=([^;>\s]+)', header(invite, 'contact')).group(1)
        for invite, _ in links.values()
        if re.search(r'mcptt-session=([^;>\s]+)', header(invite, 'contact'))
    }
    to_south = [
        m
        for m in initial
        if m['info'].get('mcptt-calling-group-id') in (args.new, args.merge)
        and m['info'].get('mcptt-request-uri', '').startswith('sip:')
        and m['info'].get('associated-group-id') == args.south
    ]
    observations['south_member_invites'] = len(to_south)
    check(
        'the members of south are invited for the new call by mcptt-south with <mcptt-calling-group-id> the temporary '
        'group and <associated-group-id> south (clause 6.3.4.1.2 steps 6a and 6b)',
        any(m['info'].get('mcptt-calling-group-id') == args.new for m in to_south),
    )
    # The temporary group sessions of mcptt-server: the session identity in the Contact of its INVITEs to mcptt-south.
    own = [m for m in initial if any(session in header(m, 'contact') for session in sessions)]
    check(
        'no INVITE of mcptt-server\'s temporary group sessions goes to a member of south',
        sessions and not any(m['info'].get('mcptt-request-uri') in args.south_members for m in own),
    )

    # The floor control channel of each link.
    endpoints = {}
    for tgi, (invite, answer) in links.items():
        if answer and floor_endpoint(answer):
            endpoints[floor_endpoint(answer)] = tgi
    packets = list(floor_packets(args.capture))
    upstream = [p for p in packets if p[1] in endpoints]
    downstream = [p for p in packets if p[2] in endpoints]
    observations['link_floor_messages'] = {
        'from_non_controlling': [p[3] for p in upstream],
        'to_non_controlling': [p[3] for p in downstream],
    }
    requests = [p for p in upstream if p[3] == REQUEST]
    check(
        'Floor Requests from mcptt-south carry the User ID and a Track Info field (TS 24.380 clause 6.5.4.2)',
        requests and all(USER_ID in p[4] and TRACK_INFO in p[4] for p in requests),
    )
    answers = [p for p in downstream if p[3] in (GRANTED, REVOKE)]
    check(
        'the Floor Granted and Floor Revoke to mcptt-south carry the Track Info back (clauses 6.5.4.6, 6.5.4.10)',
        any(p[3] == GRANTED for p in answers)
        and any(p[3] == REVOKE for p in answers)
        and all(TRACK_INFO in p[4] for p in answers),
    )
    broadcast = [p for p in downstream if p[3] in (TAKEN, IDLE)]
    check(
        'the Floor Taken and Floor Idle to mcptt-south carry no Track Info (to every client, clauses 6.5.4.8 and '
        '6.5.4.9)',
        broadcast and all(TRACK_INFO not in p[4] for p in broadcast),
    )

    result = dict(passed=not failures, checks=checks, failures=failures, observations=observations)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(passed=result['passed'], checks=len(checks), failures=failures)))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
