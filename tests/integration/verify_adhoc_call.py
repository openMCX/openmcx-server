#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""Verify ad hoc group-call signaling and floor coding from a clear-SIP capture.

The ad hoc group call of TS 24.379 clause 17: originating INVITEs carry a participant list or criteria and no group
identity (clause 17.2.2.1.1; an emergency alert group call names the ad hoc group instead, clause 17.4.2.2 step 12 d));
the controlling function invites each participant with the generated ad hoc group identity (clause 17.4.2.1.1) and does
not forward Priv-Answer-Mode (clause 17.3.2.1.1 step 12 b)), answers the initiator with that identity, accepts a rejoin
(clause 17.4.4.1.1), rejects with warnings 185, 187, 189 and 190 (TS 24.379 table 4.4.2-2), uses Resource-Priority for
emergency and imminent peril ad hoc calls (clause 17.4.2.1.1 steps 6 and 7), accepts participant modifications (clause
17.2.6.1.1) and releases participants itself (clause 17.4.3.1). Floor messages carry the Floor Indicator 'A' bit, never
'B' (TS 24.380 table 8.2.3.15-2), and Floor Taken permits requests (TS 24.380 clause 8.2.3.7).

With an ad hoc group emergency alert in the capture, the alert follows the members of its ad hoc group call
(clauses 17.4.3.2 step 2A, 17.4.4.1.1 step 12A, 17.4.7.1.1 step 4A, with clause 12.1A.3.3): a member whose BYE ends
its leg gets an alert MESSAGE with <adhoc-alert-ind> "false" after the 200 (OK) to that BYE; a member rejoining the
call gets one with "true" after the 200 (OK) to the rejoin INVITE; a member joining it gets one with "true" before
the 200 (OK) to the join INVITE (the first INVITE naming the alert's ad hoc group sets the call up and is no join).
The participant lists of the alert (clause 12.1A.3.3, "Upon receipt of SIP 2xx responses", with clause 6.3.3.1.24) are
sent after a 2xx to an alert, once per user and alert, to the user named in <mcptt-request-uri>, with the controlling
function's identity, the MCPTT feature tags, every listed user alerted before and the not-acknowledged users among them
(the lab grants <allow-to-recv-adhoc-group-emergency-alert-participants-info> to one user, so a lab with an alert must
show them).

The Answer-Mode of each INVITE to an invitee (TS 24.379 clause 17.3.2.1.2 steps 7 and 8, RFC 5373): Auto or Manual,
the invitee's own Answer-Mode Indication (the scenario's AH-08 makes one invitee manual); with --auto-commencement (a
lab prepared with --adhoc-auto-commencement, the local policy of step 7 ii) every one is Auto. The Linux client
still rings under its own manual setting (step 9 b): it "allows" no automatic answer then.

Usage: verify_adhoc_call.py capture.pcap --service sip:mcptt@DOMAIN [--auto-commencement] --output result.json

Self-contained (no tshark); reuses the SIP reassembly of verify_private_call.py and the floor decoder of
verify_broadcast_call.py.

Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19).
"""

import argparse
import collections
import json
from pathlib import Path
import re
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_private_call import header, parse, sip_messages, tcp_streams, timed_messages  # noqa: E402
from verify_broadcast_call import floor_messages  # noqa: E402
from floor_causes import causes, summary  # noqa: E402

# TS 24.380 clause 8.2.3.15: the Floor Indicator bits A (normal call), B (broadcast group call), D (emergency call)
# and E (imminent peril call).
NORMAL_BIT, BROADCAST_BIT, EMERGENCY_BIT, IMMINENT_BIT = 0x8000, 0x4000, 0x1000, 0x0800


# ------------------------------------------------------------------------------
def main():
    """Decode the capture, run the checks and write the result file; exit status 1 on any failure."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('--service', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument(
        '--protected',
        action='store_true',
        help='a protected lab: the ad hoc calls are end-to-end protected (TS 24.379 clause 17.4.2.2 step 11)',
    )
    parser.add_argument(
        '--auto-commencement',
        action='store_true',
        help='the server commences ad hoc group calls automatically by local policy (clause 17.3.2.1.2 step 7 ii)',
    )
    args = parser.parse_args()
    messages, seen = [], set()
    for _, stream in tcp_streams(args.capture):
        for head, body in sip_messages(stream):
            message = parse(head, body)
            key = (message['call_id'], header(message, 'cseq'), message['line'])
            if key not in seen:
                seen.add(key)
                messages.append(message)
    checks, failures = [], []

    # ------------------------------------------------------------------------------
    def check(label, condition):
        """Record label as passed or failed."""
        (checks if condition else failures).append(label)

    responses = collections.defaultdict(list)
    for parsed in messages:
        if not parsed['request']:
            responses[(parsed['call_id'], parsed['method'], header(parsed, 'cseq').split()[0])].append(parsed)
    # Initial INVITEs only; re-INVITEs (To tag present) modify an established call.
    all_invites = [
        message
        for message in messages
        if message['request'] and message['method'] == 'INVITE' and message['info'].get('session-type') == 'adhoc'
    ]
    invites = [message for message in all_invites if not re.search(r';\s*tag=', header(message, 'to'), re.I)]
    modifications = [message for message in all_invites if message not in invites]
    originating = [message for message in invites if message['target'] == args.service]
    rejoins = [message for message in invites if ';mcptt-session=' in message['target']]
    terminating = [message for message in invites if 'mcptt-server' in header(message, 'via')]
    check(
        'originating ad hoc INVITEs carry a participant list or criteria (never both) and no group identity',
        bool(originating)
        and all(
            (
                bool(message['targets']) != bool(message['info'].get('call-participants-criterias'))
                # TS 24.379 clause 17.4.2.2 step 12 d): an alert-group call names the ad hoc group instead
                or (
                    message['info'].get('adhoc-grp-emg-alert-grp-ind') == 'true'
                    and not message['targets']
                    and message['info'].get('mcptt-request-uri', '').startswith('sip:adhoc-')
                )
            )
            and 'mcptt-calling-group-id' not in message['info']
            for message in originating
        ),
    )
    groups = [message['info'].get('mcptt-calling-group-id', '') for message in terminating]
    check(
        'terminating INVITEs address each invitee with the ad hoc group identity and initiator',
        bool(terminating)
        and all(
            message['info'].get('mcptt-request-uri')
            and message['info'].get('mcptt-calling-user-id')
            and group.startswith('sip:adhoc-')
            for message, group in zip(terminating, groups)
        ),
    )
    check(
        'terminating INVITEs carry no participant list and present an isfocus session Contact',
        all(
            message['targets'] is None
            and 'isfocus' in header(message, 'contact')
            and ';mcptt-session=' in header(message, 'contact')
            for message in terminating
        ),
    )
    check(
        'Priv-Answer-Mode is never forwarded to invitees (17.3.2.1.1 step 12)',
        not any(header(message, 'priv-answer-mode') for message in terminating),
    )
    answer_modes = collections.Counter(header(message, 'answer-mode').strip() for message in terminating)
    check(
        'every INVITE to an invitee carries Answer-Mode Auto or Manual (17.3.2.1.2 steps 7 and 8)',
        bool(terminating) and set(answer_modes) <= {'Auto', 'Manual'},
    )
    check(
        'Answer-Mode Auto by local policy for every invitee with --auto-commencement (17.3.2.1.2 step 7 ii), else '
        'Manual for the manual invitee',
        set(answer_modes) == {'Auto'} if args.auto_commencement else answer_modes['Manual'] >= 1,
    )
    outcomes = [
        (response['status'], header(response, 'warning'), response)
        for message in originating
        for response in responses[(message['call_id'], 'INVITE', header(message, 'cseq').split()[0])]
        if response['status'] >= 200
    ]
    accepted = [response for status_code, _, response in outcomes if status_code == 200]
    check(
        '200 OK to the initiator returns the ad hoc group identity with an isfocus Contact',
        bool(accepted)
        and all(
            response['info'].get('mcptt-calling-group-id', '').startswith('sip:adhoc-')
            and 'isfocus' in header(response, 'contact')
            for response in accepted
        ),
    )
    # TS 24.379 clause 17.4.2.2: the initiator gets no 180 (Ringing); clauses 6.3.2.1.5.2 and 6.3.3.2.3.2: the 200 (OK)
    # asserts the service's identity and supports tdialog, norefersub, explicitsub and nosub.
    check(
        'the initiator gets no 180 (Ringing)',
        not any(
            response['status'] == 180
            for message in originating
            for response in responses[(message['call_id'], 'INVITE', header(message, 'cseq').split()[0])]
        ),
    )
    check(
        '200 OK to the initiator asserts the service identity and supports tdialog, norefersub, explicitsub, nosub',
        bool(accepted)
        and all(
            args.service.replace('sips:', 'sip:') in header(response, 'p-asserted-identity').replace('sips:', 'sip:')
            and {'tdialog', 'norefersub', 'explicitsub', 'nosub'}
            <= {tag.strip().lower() for value in response['headers']['supported'] for tag in value.split(',')}
            for response in accepted
        ),
    )
    if args.protected:
        # TS 24.379 clause 17.2.2.1.1 step 10 c) iii): a protected call (RTP/SAVP, TS 33.180 clause 7.3) is requested
        # with <end-to-end-security> "true"; clause 17.4.2.2 (2xx step 4 b)): the 200 (OK) names the preconfigured
        # group in <preconfigured-group-id>; clause 17.4.2.1.1 steps 4 d) and 5: so does each invitation, whose offer
        # is protected as the caller's.
        def savp(message):
            return bool(re.search(r'^m=audio \d+ RTP/SAVP ', message['body'], re.M))

        new_calls = [message for message in originating if ';mcptt-session=' not in message['target']]
        check(
            'protected originating ad hoc INVITEs request end-to-end security',
            bool(new_calls)
            and all(savp(message) and message['info'].get('end-to-end-security') == 'true' for message in new_calls),
        )
        check(
            '200 OK to a protected ad hoc INVITE names the preconfigured group',
            bool(accepted)
            and all(response['info'].get('preconfigured-group-id', '').startswith('sip:') for response in accepted),
        )
        check(
            'invitations name the preconfigured group and offer protected media',
            bool(terminating)
            and all(
                savp(message) and message['info'].get('preconfigured-group-id', '').startswith('sip:')
                for message in terminating
            ),
        )
    # A join of an ongoing call (TS 24.379 clause 17.4.7.1.1 step 5: warning 123) names that call's group: only the
    # calls set up count.
    joins = [
        response for response in accepted if any(re.search(r'"123 ', value) for value in response['headers']['warning'])
    ]
    set_up = [response for response in accepted if response not in joins]
    identities = {response['info'].get('mcptt-calling-group-id') for response in set_up}
    check(
        'each ad hoc call gets a distinct generated group identity',
        len(identities) == len(set_up) and len(identities) >= 3,
    )
    if joins:
        check(
            'the 200 (OK) to a join carries "123 MCPTT session already exists" and the joined call\'s group '
            '(17.4.7.1.1 step 5)',
            all(
                response['info'].get('mcptt-calling-group-id')
                and any('"123 MCPTT session already exists"' in value for value in response['headers']['warning'])
                for response in joins
            ),
        )
    # A rejoin the SIP core challenges (407) is sent again with the next CSeq in the same Call-ID (RFC 3261
    # section 22.2): the rejoin is accepted when an INVITE of its Call-ID is.
    check(
        'rejoin by session identity is accepted with 200',
        bool(rejoins)
        and all(
            any(
                response['status'] == 200
                for (call_id, method, _), found in responses.items()
                if call_id == message['call_id'] and method == 'INVITE'
                for response in found
            )
            for message in rejoins
        ),
    )
    for code, warning in [
        (403, '185 user is not authorised to initiate the adhoc group call'),
        (403, '189 maximum number of allowed adhoc group participants exceeded'),
        (403, "187 can't determine the adhoc group participants"),
    ]:
        check(
            f'ad hoc request rejected with {code} warning {warning[:3]}',
            any(status_code == code and warning in warning_text for status_code, warning_text, _ in outcomes),
        )
    check('a list with no reachable invitee fails with 480', any(status_code == 480 for status_code, _, _ in outcomes))
    declined = [
        response
        for message in terminating
        for response in responses[(message['call_id'], 'INVITE', header(message, 'cseq').split()[0])]
        if response['status'] == 480 and '110 user declined' in header(response, 'warning')
    ]
    check('an invitee decline (480 + warning 110) does not fail the call', bool(declined))
    notifies = [
        message
        for message in messages
        if message['request']
        and message['method'] == 'NOTIFY'
        and 'conference' in header(message, 'event')
        and re.search(r'entity="sip:adhoc-', message['body'])
    ]
    check('conference NOTIFYs use the ad hoc group identity as entity', bool(notifies))
    adhoc_calls = {message['call_id'] for message in invites}
    server_byes = [
        message
        for message in messages
        if message['request']
        and message['method'] == 'BYE'
        and message['call_id'] in adhoc_calls
        and 'mcptt-server' in header(message, 'via')
    ]
    check('the server releases ad hoc participants itself (initiator leave, timer)', len(server_byes) >= 2)
    floor = collections.Counter()
    violations = []
    broadcast_calls = [message for message in originating if message['info'].get('broadcast-ind') == 'true']
    for subtype, fields in floor_messages(args.capture):
        if 13 not in fields:
            continue
        indicator = struct.unpack('!H', fields[13][:2])[0]
        floor[f'{subtype}:{indicator:#06x}'] += 1
        # A broadcast ad hoc call (<broadcast-ind>, TS 24.379 clause 17.2.1.1) carries the B-bit, and its Floor
        # Taken gives no permission to request the floor (TS 24.380 clause 6.3.4.4.2).
        broadcast = bool(indicator & BROADCAST_BIT)
        if broadcast and not broadcast_calls:
            violations.append('broadcast bit without a broadcast ad hoc call')
        # A normal call carries the A-bit, an emergency or imminent peril call the D- or E-bit instead.
        if bool(indicator & NORMAL_BIT) == bool(indicator & (EMERGENCY_BIT | IMMINENT_BIT)):
            violations.append(f'Floor Indicator {indicator:#06x}: not one of the A-bit and the D- or E-bit')
        if subtype == 2 and 5 in fields and struct.unpack('!H', fields[5][:2])[0] != 1 and not broadcast:
            violations.append('Taken without permission to request')
    # On a protected lab the floor control is SRTCP under each user's CSK (TS 33.180 clause 9.4.2): its fields are not
    # on the wire, so the floor checks are the scenario's (from the clients' status).
    reject_causes, cause_violations = collections.Counter(), []
    if not args.protected:
        check(
            'floor messages carry the A-bit or the D- or E-bit, the B-bit only in a broadcast call, and Floor Taken '
            'permits requests except in a broadcast call',
            bool(floor) and not violations,
        )
        reject_causes, cause_violations = causes(args.capture)
        check(
            'every Floor Deny and Floor Revoke carries a Reject Cause defined for it (TS 24.380 8.2.6.2, 8.2.10.2)',
            not cause_violations,
        )
        check(
            'a floor request while another participant has permission is denied with cause #1 (TS 24.380 6.3.5.4.4)',
            reject_causes[('Deny', 1)] > 0,
        )

    # Priority ad hoc calls (TS 24.379 clause 17.4.2.1.1 steps 6 and 7): invitees learn the state with
    # Resource-Priority.
    priority_invites = [
        message
        for message in terminating
        if message['info'].get('adhoc-emergency-ind') == 'true' or message['info'].get('imminentperil-ind') == 'true'
    ]
    if priority_invites:
        check(
            'priority ad hoc invitations carry the indicator and a Resource-Priority header',
            all(header(message, 'resource-priority') for message in priority_invites),
        )
        check(
            'an unauthorised emergency ad hoc request is rejected with 403',
            any(
                status_code == 403 and 'emergency adhoc group call not authorized' in warning_text
                for status_code, warning_text, _ in outcomes
            ),
        )
    # Participant modification (TS 24.379 clause 17.2.6.1.1) carries method-tagged entries or criteria.
    if modifications:
        check(
            'modification re-INVITEs carry INVITE/BYE method entries or new criteria',
            all(
                message['targets']
                and all(';method=' in target.lower() for target in message['targets'])
                or message['info'].get('call-participants-criterias')
                for message in modifications
            ),
        )
        modify_results = [
            response
            for message in modifications
            for response in responses[(message['call_id'], 'INVITE', header(message, 'cseq').split()[0])]
            if response['status'] >= 200
        ]
        check(
            'modification accepted with 200 and unauthorised modification rejected with 403 warning 190',
            any(response['status'] == 200 for response in modify_results)
            and any(response['status'] == 403 and '190 ' in header(response, 'warning') for response in modify_results),
        )
    result = dict(
        capture=str(args.capture),
        passed=not failures,
        checks=checks,
        failures=failures,
        violations=violations + cause_violations,
        counts=dict(
            floor_reject_causes=summary(reject_causes),
            sip_messages=len(messages),
            originating_invites=len(originating),
            terminating_invites=len(terminating),
            answer_modes=dict(answer_modes),
            rejoin_invites=len(rejoins),
            adhoc_group_identities=len(identities),
            conference_notifies=len(notifies),
            server_releases=len(server_byes),
            floor_messages=dict(floor),
            initiator_final_responses=dict(
                collections.Counter(
                    f'{status_code} {warning_text}'.strip() for status_code, warning_text, _ in outcomes
                )
            ),
        ),
    )
    alert_checks, alert_failures = alert_transitions(args.capture, args.service)
    list_checks, list_failures = alert_participant_lists(args.capture, args.service)
    result['checks'] += alert_checks + list_checks
    result['failures'] += alert_failures + list_failures
    result['passed'] = result['passed'] and not alert_failures and not list_failures
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
    return 0 if result['passed'] else 1


# ------------------------------------------------------------------------------
def alert_transitions(capture, service):
    """The checks of the alert MESSAGEs around the leave, rejoin and join of the alert's call members, in capture time
    order across connections: (passed labels, failed labels)."""
    messages = list(timed_messages(capture))
    checks, failures = [], []

    def user(value):
        value = value.split('<', 1)[-1].split('>', 1)[0] if '<' in value else value
        return value.split(';', 1)[0].strip()

    alerts = [
        message
        for message in messages
        if message['request']
        and message['method'] == 'MESSAGE'
        and 'adhoc-alert-ind' in message['info']
        and 'adhoc-alert-ind-rcvd' not in message['info']
    ]
    groups = {message['info'].get('mcptt-calling-group-id') for message in alerts} - {None, ''}
    if not groups:
        return checks, failures

    def alert_to(target, group, active, after=None, before=None):
        return any(
            user(header(message, 'to')) == target
            and message['info'].get('mcptt-calling-group-id') == group
            and message['info'].get('adhoc-alert-ind') == ('true' if active else 'false')
            and (after is None or message['time'] > after)
            and (before is None or message['time'] < before)
            for message in alerts
        )

    def final_ok(request):
        return next(
            (
                message
                for message in messages
                if not message['request']
                and message['status'] == 200
                and message['call_id'] == request['call_id']
                and header(message, 'cseq') == header(request, 'cseq')
            ),
            None,
        )

    # The alert calls: the sessions whose 200 (OK) to a client's INVITE names an alert group.
    sessions, seen_groups = {}, set()
    for message in messages:
        if not (message['request'] and message['method'] == 'INVITE') or re.search(r';\s*tag=', header(message, 'to')):
            continue
        answer = final_ok(message)
        if 'mcptt-server' in header(message, 'via'):
            # An invitation of the server: the invitee's leg of the alert call.
            if message['info'].get('mcptt-calling-group-id') in groups and answer:
                sessions[message['call_id']] = (message['info']['mcptt-calling-group-id'], user(header(message, 'to')))
            continue
        group = answer['info'].get('mcptt-calling-group-id') if answer else None
        if group not in groups:
            continue
        member = user(header(message, 'from'))
        kind = 'rejoin' if ';mcptt-session=' in message['target'] else 'join' if group in seen_groups else 'setup'
        seen_groups.add(group)
        if kind == 'rejoin':
            check_label = f'rejoin of {member}: "true" alert after the 200 (OK) (17.4.4.1.1 step 12A)'
            (checks if alert_to(member, group, True, after=answer['time']) else failures).append(check_label)
        elif kind == 'join':
            check_label = f'join of {member}: "true" alert before the 200 (OK) (17.4.7.1.1 step 4A)'
            (checks if alert_to(member, group, True, before=answer['time']) else failures).append(check_label)
        sessions[message['call_id']] = (group, member)
    for message in messages:
        if not (message['request'] and message['method'] == 'BYE') or message['call_id'] not in sessions:
            continue
        group, member = sessions[message['call_id']]
        if user(header(message, 'from')) != member:
            continue
        answer = final_ok(message)
        check_label = f'leave of {member}: "false" alert after the 200 (OK) to its BYE (17.4.3.2 step 2A)'
        (checks if answer and alert_to(member, group, False, after=answer['time']) else failures).append(check_label)
    return checks, failures


# ------------------------------------------------------------------------------
def alert_participant_lists(capture, service):
    """The checks of the SIP MESSAGEs with the participant lists of an ad hoc group emergency alert (TS 24.379 clause
    6.3.3.1.24, sent per clause 12.1A.3.3 "Upon receipt of SIP 2xx responses"): (passed labels, failed labels)."""
    messages, seen = [], set()
    for message in timed_messages(capture):
        key = (message['call_id'], header(message, 'cseq'), message['line'])
        if key not in seen:
            seen.add(key)
            messages.append(message)
    checks, failures = [], []

    def check(label, condition):
        (checks if condition else failures).append(label)

    def id_list(body, name):
        match = re.search(rf'<(?:[\w.-]+:)?{name}>(.*?)</(?:[\w.-]+:)?{name}>', body, re.S)
        if not match:
            return None
        return re.findall(r'<(?:[\w.-]+:)?uri-entry>\s*([^<]*?)\s*</(?:[\w.-]+:)?uri-entry>', match.group(1))

    alerts = [
        message
        for message in messages
        if message['request']
        and message['method'] == 'MESSAGE'
        and message['info'].get('adhoc-alert-ind') == 'true'
        and 'adhoc-alert-ind-rcvd' not in message['info']
    ]
    if not alerts:
        return checks, failures
    acks = [
        (alert, answer)
        for alert in alerts
        for answer in messages
        if not answer['request']
        and 200 <= answer['status'] < 300
        and answer['call_id'] == alert['call_id']
        and header(answer, 'cseq') == header(alert, 'cseq')
    ]
    lists = [
        message
        for message in messages
        if message['request']
        and message['method'] == 'MESSAGE'
        and id_list(message['body'], 'adhoc-alert-participant-list') is not None
    ]
    check('ad hoc group emergency alert participant lists sent to the user granted the right (6.3.3.1.24)', bool(lists))
    if not lists:
        return checks, failures
    service = service.replace('sips:', 'sip:')
    check(
        'participant lists: to the user of <mcptt-request-uri> (as its alerts), P-Asserted-Identity the controlling function, '
        'Accept-Contact +g.3gpp.mcptt and the MCPTT ICSI (6.3.3.1.24 steps 2 to 6)',
        all(
            any(
                alert['target'] == message['target']
                and alert['info'].get('mcptt-request-uri') == message['info'].get('mcptt-request-uri')
                for alert in alerts
            )
            and service in header(message, 'p-asserted-identity').replace('sips:', 'sip:')
            and any('+g.3gpp.mcptt' in value and 'require' in value for value in message['headers']['accept-contact'])
            and any('icsi-ref' in value and 'require' in value for value in message['headers']['accept-contact'])
            for message in lists
        ),
    )
    sent = collections.Counter(
        (message['info'].get('mcptt-request-uri'), message['info'].get('mcptt-calling-group-id')) for message in lists
    )
    check('participant lists: sent once per user and alert', all(count == 1 for count in sent.values()))
    same = ['mcptt-calling-group-id', 'call-participants-criterias']
    check(
        'participant lists: <mcptt-calling-group-id> the alert\'s ad hoc group, with its <call-participants-criterias>',
        all(
            message['info'].get('call-participants-criterias')
            and any(
                all(alert['info'].get(name) == message['info'].get(name) for name in same)
                for alert in alerts
            )
            for message in lists
        ),
    )
    check(
        'participant lists: sent after a 2xx to an alert of the group (12.1A.3.3)',
        all(
            any(
                alert['info'].get('mcptt-calling-group-id') == message['info'].get('mcptt-calling-group-id')
                and answer['time'] <= message['time']
                for alert, answer in acks
            )
            for message in lists
        ),
    )
    check(
        'participant lists: every listed user was alerted, the not-acknowledged users are among them and exclude a '
        'user that acknowledged before',
        all(
            (listed := id_list(message['body'], 'adhoc-alert-participant-list'))
            and set(id_list(message['body'], 'adhoc-alert-participant-not-ack-list') or []) < set(listed)
            and all(
                any(
                    alert['info'].get('mcptt-request-uri') == member
                    and alert['info'].get('mcptt-calling-group-id') == message['info'].get('mcptt-calling-group-id')
                    and alert['time'] <= message['time']
                    for alert in alerts
                )
                for member in listed
            )
            and any(
                alert['info'].get('mcptt-request-uri') in set(listed)
                - set(id_list(message['body'], 'adhoc-alert-participant-not-ack-list') or [])
                and alert['info'].get('mcptt-calling-group-id') == message['info'].get('mcptt-calling-group-id')
                and answer['time'] <= message['time']
                for alert, answer in acks
            )
            for message in lists
        ),
    )
    return checks, failures


if __name__ == '__main__':
    sys.exit(main())
