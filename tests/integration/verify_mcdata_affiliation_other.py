#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Check a capture of the MCData server against TS 24.282 clause 8.3.2 for the affiliation of another user.

Reads clear TCP/5060 SIP at the MCData server (affiliation_other_scenario.py in a lab with --mcdata and
--remote-affiliation) independently of the C++ implementation. The MCData IDs come from the scenario's results
(observations "mcdata_ids": the requester client-a, with the rights of TS 24.484 tables 10.3.2.7-5 and 10.3.2.7-6, the
target client-c, an MCData ID no server serves). Checks:
  - clauses 8.2.3, 8.3.2.4 and 8.3.2.5: a SUBSCRIBE to the MCData PSI naming the target from another client than the
    target's (the From of its own PUBLISHes) is answered 200 (OK) with an Expires of at most 3600 s (a local
    choice), and the NOTIFYs of its dialog carry the target's per-user affiliation information (clause 8.4.1: the
    PIDF's entity the target);
  - clause 8.3.2.3: a PUBLISH naming the target sent by another client (its <mcdata-client-id> is not the PIDF's
    tuple) is answered 200 (OK) with the SIP-ETag of the target's own publication (RFC 3903 section 6, a local
    choice): the target's next own PUBLISH names it in SIP-If-Match and is answered 200 (OK);
  - clause 8.3.2.5 step 3d: the NOTIFYs that follow the mandatory-mode PUBLISH carry its <p-id>, on the requester's
    subscription and on another dialog (the target's own);
  - the refusals: another such PUBLISH answered 403 (step 4) and one with an unknown SIP-If-Match 412 (RFC 3903
    section 6), a fetch of the target's status answered 403 (clause 8.3.2.4 step 4), a PUBLISH naming the MCData ID no
    server serves answered 404 (clauses 8.3.2.9 and 8.3.2.10 have no other server to go to);
  - clause 8.3.2.8: of the MESSAGEs with an affiliation command (annex D.3) to the PSI naming the target, one is
    answered 403 (step 3) and one passed on to the target alone: Request-URI no longer the PSI (step 4), an
    Accept-Contact with the MCData ICSI, "require" and "explicit" (step 5), <mcdata-request-uri> the target and
    <mcdata-calling-user-id> the requester (clause 8.3.2.9 step 3c, as for the PUBLISH), the command unchanged; the
    target's 200 (OK) comes back as the answer to the requester's MESSAGE.

Specifications: TS 24.282 V19.7.0 (Rel-19), RFC 3903, RFC 6665.
"""

import argparse
import collections
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_mcdata_sds import header, parse, sip_messages, tcp_streams  # noqa: E402

PIDF = 'application/pidf+xml'
COMMAND = 'application/vnd.3gpp.mcdata-affiliation-command+xml'
ICSI = 'urn:urn-7:3gpp-service.ims.icsi.mcdata'


# ------------------------------------------------------------------------------
def pidf_value(message, pattern):
    """The first group of pattern (bytes) in the message's PIDF, or ''."""
    found = re.search(pattern, message['parts'].get(PIDF, b''))
    return found.group(1).decode() if found else ''


# ------------------------------------------------------------------------------
def sender(message):
    """The URI of the From header field of a request."""
    found = re.search(r'<([^>]+)>', header(message, 'from')) or re.search(r'([^;\s]+)', header(message, 'from'))
    return found.group(1) if found else ''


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

    checks, failures = [], []

    def check(label, condition):
        """Record label as passed or failed."""
        (checks if condition else failures).append(label)

    requests = [message for message in messages if message['request']]
    to_psi = [message for message in requests if message['target'] == args.service]

    # The target's own PUBLISHes: their <mcdata-client-id> (if any) is the PIDF's tuple; their From is the public user
    # identity of the target's client.
    publishes = [
        message
        for message in to_psi
        if message['method'] == 'PUBLISH'
        and header(message, 'event') == 'presence'
        and message['info'].get('mcdata-request-uri') == target
    ]
    own = [
        message
        for message in publishes
        if PIDF not in message['parts']
        or message['info'].get('mcdata-client-id', pidf_value(message, rb'<tuple id="([^"]+)"'))
        == pidf_value(message, rb'<tuple id="([^"]+)"')
    ]
    others = [message for message in publishes if message not in own]
    target_identities = {sender(message) for message in own}

    # Clauses 8.2.3, 8.3.2.4 and 8.3.2.5: the subscriptions to the target's status from another client.
    subscribes = [
        message
        for message in to_psi
        if message['method'] == 'SUBSCRIBE'
        and message['info'].get('mcdata-request-uri') == target
        and sender(message) not in target_identities
    ]
    held = [message for message in subscribes if header(message, 'expires') != '0' and 200 in statuses(message)]
    check(
        'a SUBSCRIBE naming another user is answered 200 with Expires 1 to 3600 (8.3.2.4 step 5)',
        bool(held)
        and all(
            0 < int(header(answer, 'expires') or 0) <= 3600
            for message in held
            for answer in answers(message)
            if answer['status'] == 200
        ),
    )
    dialogs = {message['call_id'] for message in held}
    notifies = [
        message
        for message in requests
        if message['method'] == 'NOTIFY' and header(message, 'event').startswith('presence')
    ]
    on_held = [message for message in notifies if message['call_id'] in dialogs]
    check(
        'its NOTIFYs carry the target\'s per-user affiliation information (8.3.2.5, 8.4.1)',
        bool(on_held) and all(pidf_value(message, rb'entity="([^"]+)"') == target for message in on_held),
    )
    fetches = [message for message in subscribes if header(message, 'expires') == '0']
    check(
        'an unauthorised fetch of the target\'s status is answered 403 (8.3.2.4 step 4)',
        any(403 in statuses(message) for message in fetches),
    )

    # Clause 8.3.2.3.
    accepted = [message for message in others if 200 in statuses(message)]
    check('a PUBLISH naming another user, from another client, is answered 200 (8.3.2.3 step 8)', bool(accepted))
    check(
        'it names the target as the PIDF\'s entity (8.3.2.3 step 9)',
        bool(accepted) and all(pidf_value(message, rb'entity="([^"]+)"') == target for message in accepted),
    )
    check('another one is answered 403 (8.3.2.3 step 4)', any(403 in statuses(message) for message in others))
    check(
        'one with a SIP-If-Match never issued is answered 412 (RFC 3903 section 6)',
        any(412 in statuses(message) for message in others),
    )
    unknown_publishes = [
        message
        for message in to_psi
        if message['method'] == 'PUBLISH' and message['info'].get('mcdata-request-uri') == unknown
    ]
    check(
        'a PUBLISH naming an MCData ID no server serves is answered 404 (8.3.2.9)',
        bool(unknown_publishes) and all(404 in statuses(message) for message in unknown_publishes),
    )

    # RFC 3903 section 6: the target's entity tag kept. (The capture's TCP streams are read one after the other, so the
    # order of messages across connections is not their order in time.)
    def etag(message):
        return next((header(answer, 'sip-etag') for answer in answers(message) if answer['status'] == 200), '')

    # The target's client knows only the entity tag of its own publication: its next PUBLISH naming the tag of the
    # mandatory-mode 200 shows that the tag was the target's, kept.
    kept = [
        message
        for message in accepted
        if etag(message)
        and any(header(other, 'sip-if-match') == etag(message) and 200 in statuses(other) for other in own)
    ]
    check(
        'the 200 keeps the target\'s own entity tag: a PUBLISH of the target names it and is answered 200',
        bool(kept) and len(kept) == len(accepted),
    )

    # Clause 8.3.2.5 step 3d.
    pids = {pidf_value(message, rb'<[^>]*p-id>([^<]+)<') for message in accepted} - {''}
    with_pid = [message for message in notifies if pidf_value(message, rb'<[^>]*p-id>([^<]+)<') in pids]
    check(
        'the NOTIFYs after it carry its p-id, to the requester and on the target\'s own dialog (8.3.2.5 step 3d)',
        bool(pids)
        and any(message['call_id'] in dialogs for message in with_pid)
        and any(message['call_id'] not in dialogs for message in with_pid),
    )

    # Clause 8.3.2.8.
    commands_in = [
        message
        for message in to_psi
        if message['method'] == 'MESSAGE'
        and COMMAND in message['parts']
        and message['info'].get('mcdata-request-uri') == target
    ]
    commands_out = [
        message
        for message in requests
        if message['method'] == 'MESSAGE' and COMMAND in message['parts'] and message['target'] != args.service
    ]
    check(
        'an unauthorised request in negotiated mode is answered 403 (8.3.2.8 step 3)',
        any(403 in statuses(message) for message in commands_in),
    )
    passed_on = [message for message in commands_in if 200 in statuses(message)]
    check(
        'one request in negotiated mode is passed on, once (8.3.2.8 steps 4 and 5)',
        len(passed_on) == 1 and len(commands_out) == 1,
    )
    out = commands_out[0] if commands_out else None
    check(
        'it goes to the target with Accept-Contact of the MCData ICSI, require and explicit (step 5)',
        bool(out)
        and any(
            ICSI.replace(':', '%3A') in contact.replace(':', '%3A') and 'require' in contact and 'explicit' in contact
            for contact in out['headers'].get('accept-contact', [])
        ),
    )
    check(
        'its service information names the target and the requester (steps 1 and 2)',
        bool(out)
        and out['info'].get('mcdata-request-uri') == target
        and out['info'].get('mcdata-calling-user-id') == requester,
    )
    check(
        'the affiliation command goes on unchanged (annex D.3)',
        bool(out) and bool(passed_on) and out['parts'].get(COMMAND) == passed_on[0]['parts'].get(COMMAND),
    )
    check(
        'the target\'s 200 (OK) comes back to the requester',
        bool(out) and 200 in statuses(out) and bool(passed_on) and 200 in statuses(passed_on[0]),
    )

    report = dict(
        capture=str(args.capture),
        passed=not failures,
        checks=checks,
        failures=failures,
        observations=dict(
            subscriptions=len(held),
            notifies=len(on_held),
            mandatory=len(accepted),
            refused_publishes=sorted(set().union(*(statuses(m) for m in others)) - {200}) if others else [],
            commands_in=len(commands_in),
            commands_out=len(commands_out),
        ),
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
