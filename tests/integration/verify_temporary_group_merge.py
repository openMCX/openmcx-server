#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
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
  - with --ack, the two acknowledged calls (TM-05): mcptt-south answers the INVITE for south with a SIP 183 (Session
    Progress) whose MCPTT information has <required> "true" (TS 24.379 clause 10.1.1.5.2.2 step 10), and the
    originator's 200 (OK) comes after that of mcptt-south (clause 10.1.1.4.2); in the second, mcptt-south proceeds
    without its required member and both 200 (OK) carry warning 111;
  - with --origin, the call a member of south placed on a temporary group (TM-06): one INVITE from mcptt-south with
    the isfocus media feature tag, <mcptt-request-uri> the temporary group, <mcptt-calling-group-id> south and
    <mcptt-calling-user-id> the caller (clause 6.3.4.1.4), answered 200 (OK); no INVITE for south from mcptt-server;
    where the caller's INVITE passes mcptt-server, its 200 (OK) carries warning 148 and comes afterwards (clause
    10.1.1.5.5);
  - with --peril (TM-07): the INVITE for south while it is in an emergency call state is answered 403 with warning 166
    (clause 10.1.1.5.2.3 step 2A); the INVITEs of the imminent peril and emergency calls carry <imminentperil-ind> and
    <emergency-ind> with the Resource-Priority header field of the state, and so do mcptt-south's invitations;
  - on the floor control channel of each link, the Floor Requests from mcptt-south carry a User ID and a Track Info
    field, and the Floor Granted and Floor Revoke answering them carry the Track Info back (TS 24.380 clauses 6.5.4.2,
    6.5.4.6 and 6.5.4.10, 8.2.3.13); the Floor Idle and Floor Taken to every client carry none (one that answers the
    Floor Release of a client does); each member of south has a Floor Request answered with Floor Queue Position Info
    (the queue of the joined call moved in TM-03, clause 6.5.2.3.3, and a request waiting behind another's).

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

REQUEST, GRANTED, TAKEN, RELEASE, IDLE, REVOKE, QUEUE_INFO = 0, 1, 2, 4, 5, 6, 9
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
    parser.add_argument('--ack', help='the temporary group of the acknowledged calls (TM-05)')
    parser.add_argument('--origin', help='the temporary group of the call placed from south (TM-06)')
    parser.add_argument('--peril', help='the temporary group of the emergency state checks (TM-07)')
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
    def reference(packet):
        """The last <Floor Participant Reference> of the packet's Track Info field (clause 8.2.3.13), or None."""
        track = packet[4].get(TRACK_INFO)
        return bytes(track[-4:]) if track and len(track) >= 6 else None

    # A Floor Taken or Floor Idle with a Track Info field goes to that client only (clause 6.5.4.9 step 1): it answers
    # the Floor Release of a client whose request waited behind another's at mcptt-server (local policy).
    released = [(p[0], reference(p)) for p in upstream if p[3] == RELEASE]
    broadcast = [p for p in downstream if p[3] in (TAKEN, IDLE)]
    check(
        'the Floor Taken and Floor Idle to mcptt-south carry no Track Info (to every client, clauses 6.5.4.8 and '
        '6.5.4.9), unless they answer the Floor Release of that client',
        broadcast
        and all(
            TRACK_INFO not in p[4] or any(ref == reference(p) and at <= p[0] for at, ref in released)
            for p in broadcast
        ),
    )
    # TS 24.380 clause 6.5.2.3.3 step 2 (the queued request of the joined call) and the request of another member
    # while south holds the floor: each is answered with Floor Queue Position Info carrying its Track Info back
    # (clause 6.5.4.11).
    infos = [p for p in downstream if p[3] == QUEUE_INFO]
    for member in args.south_members:
        asked = [p for p in requests if bytes(p[4].get(USER_ID, b'')).rstrip(b'\0').endswith(member.encode())]
        check(
            f'a Floor Request of {member} through mcptt-south is answered with Floor Queue Position Info for it',
            any(reference(info) == reference(ask) and info[0] >= ask[0] for ask in asked for info in infos),
        )

    # ------------------------------------------------------------------------------
    def provisional(message, status):
        """The provisional responses with status to the request message."""
        return [r for r in responses[(message['call_id'], header(message, 'cseq'))] if r['status'] == status]

    # ------------------------------------------------------------------------------
    def calls_on(tgi):
        """The INVITEs of the originators of the calls on tgi and those sent for south to mcptt-south, in time order."""
        origins = [
            m
            for m in initial
            if m['info'].get('mcptt-request-uri') == tgi
            and m['info'].get('session-type') == 'prearranged'
            and 'isfocus' not in header(m, 'contact')
        ]
        south = [
            m
            for m in initial
            if m['info'].get('mcptt-request-uri') == args.south
            and m['info'].get('mcptt-calling-group-id') == tgi
            and 'isfocus' in header(m, 'contact')
        ]
        return origins, south

    # The acknowledged calls (TM-05): the indication of required group members and the wait for mcptt-south.
    if args.ack:
        origins, south = calls_on(args.ack)
        observations['ack'] = dict(originator_invites=len(origins), south_invites=len(south))
        check(f'{args.ack}: two calls, each with one INVITE for south', len(origins) == 2 and len(south) == 2)
        if len(origins) == 2 and len(south) == 2:
            progress = [provisional(invite, 183) for invite in south]
            check(
                'mcptt-south answers each with a SIP 183 (Session Progress) whose MCPTT information has <required> '
                '"true" (TS 24.379 clause 10.1.1.5.2.2 step 10), its identity asserted (clause 6.3.4.2.2.1)',
                all(
                    found
                    and found[0]['info'].get('required') == 'true'
                    and header(found[0], 'p-asserted-identity')
                    and 'application/sdp' not in found[0]['body']
                    for found in progress
                ),
            )
            finals = [(final(origin), final(link)) for origin, link in zip(origins, south)]
            observations['ack_finals'] = [
                [answer and dict(status=answer['status'], warning=header(answer, 'warning')) for answer in pair]
                for pair in finals
            ]
            check(
                'the originator is answered 200 (OK) only after the 200 (OK) of mcptt-south (clause 10.1.1.4.2)',
                all(
                    origin and link and origin['status'] == 200 and link['status'] == 200 and origin['time'] > link['time']
                    for origin, link in finals
                ),
            )
            check(
                'first call: neither 200 (OK) carries warning 111',
                all(answer and '111 ' not in header(answer, 'warning') for answer in finals[0]),
            )
            check(
                'second call: mcptt-south proceeds without its required member and both 200 (OK) carry warning "111 '
                'group call proceeded without all required group members"',
                all(
                    answer and '111 group call proceeded without all required group members' in header(answer, 'warning')
                    for answer in finals[1]
                ),
            )

    # The call a member of south placed on a temporary group (TM-06), through mcptt-south.
    if args.origin:
        asked = [
            m
            for m in initial
            if m['info'].get('mcptt-request-uri') == args.origin
            and m['info'].get('mcptt-calling-group-id') == args.south
            and 'isfocus' in header(m, 'contact')
        ]
        observations['origin'] = dict(invites_from_south=len(asked))
        check(
            f'{args.origin}: one INVITE from mcptt-south to the controlling function with the isfocus media feature '
            'tag, <mcptt-request-uri> the temporary group, <mcptt-calling-group-id> south, <mcptt-calling-user-id> the '
            'caller, <session-type> prearranged and <required> (TS 24.379 clause 6.3.4.1.4)',
            len(asked) == 1
            and asked[0]['info'].get('mcptt-calling-user-id') == args.carol
            and asked[0]['info'].get('session-type') == 'prearranged'
            and asked[0]['info'].get('required') == 'true'
            and '+g.3gpp.mcptt' in header(asked[0], 'contact')
            and header(asked[0], 'p-asserted-identity') != ''
            and floor_endpoint(asked[0]) is not None,
        )
        accepted = final(asked[0]) if asked else None
        check(
            'mcptt-server answers it 200 (OK) with an SDP answer (clause 10.1.1.4.2 step 14 f))',
            accepted is not None and accepted['status'] == 200 and floor_endpoint(accepted) is not None,
        )
        check(
            'mcptt-server sends no INVITE for south in that session (step 14 f) i): "except for the calling MCPTT group")',
            not calls_on(args.origin)[1],
        )
        # The caller's own INVITE passes mcptt-server only where it is the caller's participating function.
        own = [
            m
            for m in initial
            if m['info'].get('mcptt-request-uri') == args.origin
            and m['info'].get('associated-group-id') == args.south
            and 'isfocus' not in header(m, 'contact')
        ]
        observations['origin']['caller_invites'] = len(own)
        answers = [final(m) for m in own]
        check(
            'the caller is answered 200 (OK) with warning "148 group is regrouped" after the controlling function\'s '
            '200 (OK) (clause 10.1.1.5.5, 2xx step 2); its INVITE carries no <mcptt-calling-group-id>',
            all(
                answer is not None
                and answer['status'] == 200
                and '148 group is regrouped' in header(answer, 'warning')
                and accepted is not None
                and answer['time'] > accepted['time']
                for answer in answers
            )
            and all('mcptt-calling-group-id' not in m['info'] for m in own),
        )

    # The constituent group in an emergency call state, and the imminent peril and emergency calls (TM-07).
    if args.peril:
        _, south = calls_on(args.peril)
        finals = [final(m) for m in south]
        observations['peril'] = [
            dict(
                status=answer and answer['status'],
                warning=answer and header(answer, 'warning'),
                emergency=m['info'].get('emergency-ind'),
                imminent=m['info'].get('imminentperil-ind'),
                resource_priority=header(m, 'resource-priority'),
            )
            for m, answer in zip(south, finals)
        ]
        check(f'{args.peril}: three INVITEs for south, one for each call', len(south) == 3)
        if len(south) == 3:
            check(
                'first call: south is in an emergency call state and mcptt-south answers 403 (Forbidden) with warning '
                '"166 constituent group is in an emergency call state" (TS 24.379 clause 10.1.1.5.2.3 step 2A)',
                finals[0] is not None
                and finals[0]['status'] == 403
                and '166 constituent group is in an emergency call state' in header(finals[0], 'warning')
                and 'emergency-ind' not in south[0]['info'],
            )
            check(
                'imminent peril call: the INVITE has <imminentperil-ind> "true" and the Resource-Priority of that state, '
                'answered 200 (OK)',
                south[1]['info'].get('imminentperil-ind') == 'true'
                and header(south[1], 'resource-priority') == 'mcpttp.10'
                and finals[1] is not None
                and finals[1]['status'] == 200,
            )
            check(
                'emergency call: the INVITE has <emergency-ind> "true", <alert-ind> and the Resource-Priority of that '
                'state, answered 200 (OK)',
                south[2]['info'].get('emergency-ind') == 'true'
                and 'alert-ind' in south[2]['info']
                and header(south[2], 'resource-priority') == 'mcpttp.15'
                and finals[2] is not None
                and finals[2]['status'] == 200,
            )
        members = [
            m
            for m in initial
            if m['info'].get('mcptt-calling-group-id') == args.peril and m['info'].get('associated-group-id') == args.south
        ]
        observations['peril_member_invites'] = len(members)
        check(
            'mcptt-south invites the members of south with the indication it was given: <imminentperil-ind> and '
            '<emergency-ind> "true" with the Resource-Priority of the state (clause 6.3.4.1.2 step 6)',
            any(
                m['info'].get('imminentperil-ind') == 'true' and header(m, 'resource-priority') == 'mcpttp.10'
                for m in members
            )
            and any(
                m['info'].get('emergency-ind') == 'true' and header(m, 'resource-priority') == 'mcpttp.15'
                for m in members
            ),
        )

    result = dict(passed=not failures, checks=checks, failures=failures, observations=observations)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(passed=result['passed'], checks=len(checks), failures=failures)))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
