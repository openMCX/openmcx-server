#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Check a capture of the controlling MCData server against TS 24.282 clauses 8.3.2.9 and 8.3.2.10: the affiliation of
a user served by another MCData server.

Reads clear TCP/5060 SIP at mcdata-server (affiliation_other_scenario.py in a lab with --mcdata, --split-mcdata and
--remote-affiliation) independently of the C++ implementation. The requester is served by mcdata-part-1, the target by
mcdata-part-2; mcdata-server is between the two, so each forwarded request is seen twice: received from mcdata-part-1
("up": routed to mcdata-server) and sent on to mcdata-part-2 ("down": routed to it). The MCData IDs come from the
scenario's results (observations "mcdata_ids": the requester, the target, an MCData ID no server serves). Checks:
  - clause 8.3.2.9 step 3: the PUBLISH for the target goes on with the MCData PSI as Request-URI (3a) and in
    P-Asserted-Identity (3b), an mcdata-info with the target in <mcdata-request-uri> and the originating MCData ID in
    <mcdata-calling-user-id> (3c), and the PIDF, Event, Expires and SIP-If-Match of the received one (3d); last
    paragraph: its 200 (OK) comes back with the same SIP-ETag and Expires; the 403 (clause 8.3.2.3 step 4, decided by
    the target's server) and the 412 (RFC 3903 section 6) come back as well; a PUBLISH for an MCData ID no server
    serves is answered 404 and not sent on;
  - clause 8.3.2.10 step 3: the SUBSCRIBE for the target goes on likewise (3a to 3c; 3d: Event, Expires), its 200 (OK)
    comes back with the same Expires, at most 3600 s (a local choice of the target's server); last paragraph: the
    NOTIFY requests of the target's server go on in the dialog of the received SUBSCRIBE with the same per-user
    affiliation information (clause 8.4.1: the PIDF's entity the target) and Subscription-State, the last one
    "terminated", and each is answered 200 (OK); the 403 of an unauthorised subscription comes back;
  - clause 8.3.2.8 (no originating procedure in TS 24.282; forwarded as the PUBLISH): the MESSAGE with the affiliation
    command (annex D.3) goes on with the same command and service information, and its 200 (OK) and 403 come back.

Specifications: TS 24.282 V19.7.0 (Rel-19), RFC 3903, RFC 6665.
"""

import argparse
import collections
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_mcdata_affiliation_other import COMMAND, PIDF, pidf_value  # noqa: E402
from verify_mcdata_sds import header, parse, sip_messages, tcp_streams  # noqa: E402
from verify_mcdata_split import between_servers  # noqa: E402


# ------------------------------------------------------------------------------
def main():
    """Decode the capture, run the checks and write the report; exit status 1 on any failure."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('--service', required=True)
    parser.add_argument('--results', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    ids = json.loads(args.results.read_text()).get('observations', {}).get('mcdata_ids', {})
    requester, target, unknown = ids.get('requester', ''), ids.get('target', ''), ids.get('unknown', '')
    messages, seen = [], set()
    for _, stream in tcp_streams(args.capture):
        for head, body in sip_messages(stream):
            message = parse(head, body)
            key = (message['call_id'], header(message, 'cseq'), message['line'])
            if key not in seen:
                seen.add(key)
                messages.append(message)
    responses = collections.defaultdict(list)
    for message in messages:
        if not message['request']:
            responses[(message['call_id'], header(message, 'cseq'))].append(message)

    def answers(message):
        """The final responses to a request."""
        return [
            answer for answer in responses[(message['call_id'], header(message, 'cseq'))] if answer['status'] >= 200
        ]

    def statuses(message):
        return {answer['status'] for answer in answers(message)}

    def answer_header(message, status, name):
        return next((header(answer, name) for answer in answers(message) if answer['status'] == status), '')

    checks, failures = [], []

    def check(label, condition):
        """Record label as passed or failed."""
        (checks if condition else failures).append(label)

    requests = [message for message in messages if message['request']]

    def forwarded(method, about, extra=lambda message: True):
        """The initial requests of a method about an MCData ID between the servers, as (up, down)."""
        found = [
            message
            for message in requests
            if message['method'] == method
            and message['target'] == args.service
            and message['info'].get('mcdata-request-uri') == about
            and message['info'].get('mcdata-calling-user-id')
            and extra(message)
        ]
        return (
            [message for message in found if between_servers(message) == 'up'],
            [message for message in found if between_servers(message) == 'down'],
        )

    def asserted(message):
        return args.service in ' '.join(message['headers'].get('p-asserted-identity', []))

    def pairs(up, down, same):
        """Each request received paired with the one sent on for it (same originating user and same(...) values)."""
        result, left = [], list(down)
        for message in up:
            match = next(
                (
                    other
                    for other in left
                    if other['info'].get('mcdata-calling-user-id') == message['info'].get('mcdata-calling-user-id')
                    and same(message) == same(other)
                ),
                None,
            )
            if match:
                left.remove(match)
                result.append((message, match))
        return result, left

    # Clause 8.3.2.9: the PUBLISH of mandatory mode. Per-user affiliation information: the PIDF's entity the target
    # (the per-group PUBLISHes of clause 8.3.2.6 name the group there).
    def per_user(message):
        return header(message, 'event') == 'presence' and (
            PIDF not in message['parts'] or pidf_value(message, rb'entity="([^"]+)"') == target
        )

    up, down = forwarded('PUBLISH', target, per_user)
    publish_pairs, unmatched = pairs(
        up,
        down,
        lambda message: (
            message['parts'].get(PIDF),
            header(message, 'expires'),
            header(message, 'sip-if-match'),
        ),
    )
    check(
        'each PUBLISH for the target received from the requester\'s server is sent on once towards the target\'s, with '
        'the same PIDF, Expires and SIP-If-Match (8.3.2.9 step 3d)',
        bool(up) and len(publish_pairs) == len(up) and not unmatched,
    )
    check(
        'they carry the MCData PSI as Request-URI and in P-Asserted-Identity (8.3.2.9 steps 3a and 3b)',
        bool(up) and all(asserted(message) for message in up + down),
    )
    check(
        'the originating MCData ID of the requester\'s PUBLISHes is the requester (8.3.2.9 step 3c)',
        any(message['info'].get('mcdata-calling-user-id') == requester for message in down),
    )
    check(
        'no forwarded PUBLISH carries an access token or a client ID of the originating client',
        all('mcdata-access-token' not in message['info'] for message in up + down),
    )
    check(
        'the final response comes back: the same status, and for a 200 (OK) the same SIP-ETag and Expires (8.3.2.9, '
        'last paragraph)',
        bool(publish_pairs)
        and all(
            statuses(received) == statuses(sent)
            and len(statuses(sent)) == 1
            and answer_header(received, 200, 'sip-etag') == answer_header(sent, 200, 'sip-etag')
            and answer_header(received, 200, 'expires') == answer_header(sent, 200, 'expires')
            for received, sent in publish_pairs
        ),
    )
    accepted = [received for received, _ in publish_pairs if 200 in statuses(received)]
    check(
        'the requester\'s PUBLISH is answered 200 (OK) with a SIP-ETag and Expires 4294967295 (8.3.2.3 steps 5 and 8)',
        any(
            received['info'].get('mcdata-calling-user-id') == requester
            and answer_header(received, 200, 'sip-etag')
            and answer_header(received, 200, 'expires') == '4294967295'
            for received in accepted
        ),
    )
    check(
        'a PUBLISH of a user without the right is answered 403 by the target\'s server (8.3.2.3 step 4)',
        any(
            403 in statuses(received) and received['info'].get('mcdata-calling-user-id') != requester
            for received, _ in publish_pairs
        ),
    )
    check(
        'one with a SIP-If-Match never issued is answered 412 by the target\'s server (RFC 3903 section 6)',
        any(412 in statuses(received) for received, _ in publish_pairs),
    )
    unknown_up, unknown_down = forwarded('PUBLISH', unknown)
    check(
        'a PUBLISH for an MCData ID no server serves is answered 404 and not sent on (8.3.2.9 NOTE 4)',
        bool(unknown_up) and all(statuses(message) == {404} for message in unknown_up) and not unknown_down,
    )

    # Clause 8.3.2.10: the SUBSCRIBE and its NOTIFY requests.
    up, down = forwarded('SUBSCRIBE', target, lambda message: header(message, 'event') == 'presence')
    subscribe_pairs, unmatched = pairs(up, down, lambda message: header(message, 'expires'))
    check(
        'each SUBSCRIBE for the target\'s status is sent on once, with the same Expires (8.3.2.10 step 3d)',
        bool(up) and len(subscribe_pairs) == len(up) and not unmatched,
    )
    check(
        'they carry the MCData PSI as Request-URI and in P-Asserted-Identity (8.3.2.10 steps 3a and 3b)',
        bool(up) and all(asserted(message) for message in up + down),
    )
    held = [
        (received, sent)
        for received, sent in subscribe_pairs
        if 200 in statuses(received) and received['info'].get('mcdata-calling-user-id') == requester
    ]
    check(
        'the requester\'s SUBSCRIBE is answered 200 (OK) both ways with the same Expires, 1 to 3600 (8.3.2.4 step 5, '
        '8.3.2.10 last paragraph)',
        bool(held)
        and all(
            200 in statuses(sent)
            and answer_header(received, 200, 'expires') == answer_header(sent, 200, 'expires')
            and 0 < int(answer_header(sent, 200, 'expires') or 0) <= 3600
            for received, sent in held
        ),
    )
    check(
        'a subscription of a user without the right is answered 403 by the target\'s server and the 403 comes back '
        '(8.3.2.4 step 4)',
        any(403 in statuses(received) and 403 in statuses(sent) for received, sent in subscribe_pairs),
    )
    notifies = [
        message
        for message in requests
        if message['method'] == 'NOTIFY' and header(message, 'event').startswith('presence')
    ]

    def of_dialog(subscribe):
        return [message for message in notifies if message['call_id'] == subscribe['call_id']]

    def content(message):
        return (message['parts'].get(PIDF), header(message, 'subscription-state').split(';')[0])

    check(
        'each NOTIFY of the target\'s server is sent on in the dialog of the received SUBSCRIBE with the same '
        'affiliation information and state (8.3.2.10, last paragraph)',
        bool(held)
        and all(
            of_dialog(sent)
            and sorted(map(repr, map(content, of_dialog(sent)))) == sorted(map(repr, map(content, of_dialog(received))))
            for received, sent in held
        ),
    )
    relayed = [message for _, sent in held for message in of_dialog(sent)]
    check(
        'they carry the target\'s per-user affiliation information (8.3.2.5, 8.4.1)',
        bool(relayed)
        and all(pidf_value(message, rb'entity="([^"]+)"') == target for message in relayed if PIDF in message['parts']),
    )
    check(
        'each NOTIFY is answered 200 (OK) both ways',
        bool(relayed)
        and all(statuses(message) == {200} for received, sent in held for message in of_dialog(sent) + of_dialog(received)),
    )
    check(
        'the subscription ends with a "terminated" NOTIFY both ways (RFC 6665 section 4.2.1.2)',
        bool(held)
        and all(
            any(header(message, 'subscription-state').startswith('terminated') for message in of_dialog(dialog))
            for pair in held
            for dialog in pair
        ),
    )
    pids = {pidf_value(received, rb'<[^>]*p-id>([^<]+)<') for received in accepted} - {''}
    check(
        'a NOTIFY after the mandatory-mode PUBLISH carries its p-id to the requester\'s server (8.3.2.5 step 3d)',
        bool(pids) and any(pidf_value(message, rb'<[^>]*p-id>([^<]+)<') in pids for message in relayed),
    )

    # Clause 8.3.2.8.
    up, down = forwarded('MESSAGE', target, lambda message: COMMAND in message['parts'])
    command_pairs, unmatched = pairs(up, down, lambda message: message['parts'].get(COMMAND))
    check(
        'each request in negotiated mode is sent on once with the same affiliation command (annex D.3)',
        bool(up) and len(command_pairs) == len(up) and not unmatched,
    )
    check(
        'they carry the MCData PSI as Request-URI and in P-Asserted-Identity',
        bool(up) and all(asserted(message) for message in up + down),
    )
    check(
        'the requester\'s is answered 200 (OK) by the target and the 200 comes back (8.3.2.8 steps 4 and 5)',
        any(
            received['info'].get('mcdata-calling-user-id') == requester
            and statuses(received) == {200}
            and statuses(sent) == {200}
            for received, sent in command_pairs
        ),
    )
    check(
        'one of a user without the right is answered 403 by the target\'s server and the 403 comes back (8.3.2.8 step 3)',
        any(statuses(received) == {403} and statuses(sent) == {403} for received, sent in command_pairs),
    )

    report = dict(
        capture=str(args.capture),
        passed=not failures,
        checks=checks,
        failures=failures,
        observations=dict(
            publishes=len(publish_pairs),
            publish_statuses=sorted(set().union(*(statuses(received) for received, _ in publish_pairs)))
            if publish_pairs
            else [],
            subscriptions=len(subscribe_pairs),
            notifies_relayed=len(relayed),
            commands=len(command_pairs),
        ),
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
