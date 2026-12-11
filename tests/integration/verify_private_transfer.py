#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Verify the announced private call transfer by re-INVITE from a clear-SIP capture at the MCPTT server.

TS 24.379 clause 11.1.8.2.3 step 3, the requesting user already in a call with the target (PS-17 and PS-18 of
private_services_scenario.py):

- 3) a), b): the requester's re-INVITE in its call with the target (in the dialog of its pre-established session for
  a call over it) carries <transfer-announced-ind> "true" and an SDP offer;
- clause 11.1.1.3.1.3 with clause 6.3.2.1.9: the server sends a re-INVITE with the indication on to the target, in the
  dialog of its own leg;
- clause 11.1.1.2.1.3 step 5A: the target's 200 (OK) names that dialog in <replaces-header-value> ("Call-ID;from-tag;
  to-tag", annex F.1.3 ad));
- 3) c): the 200 (OK) to the requester carries the same value, and the requester's transfer request (clause
  11.1.8.2.1 step 3 d) ii) C)) has it in its MCPTT-Info;
- clause 11.1.8.2.2 step 3, clause 11.1.1.2.1.1 step 14 b1): the transferred user's INVITE carries a Replaces header
  field naming that dialog, and so does the server's INVITE to the target (RFC 3891).

With --results, the numbers of announcements, of transfers completed and of announcing calls over the requester's
pre-established session (clause 11.1.8.2.3 step 2 b): the 2xx to the REFER carries the <replaces-header-value>) are
those the scenario recorded (observations.transfer); otherwise at least one announcement completed is required.

Usage: verify_private_transfer.py capture.pcap [--results results.json] --output report.json

Specifications: TS 24.379 V19.7.0 (Rel-19), RFC 3891.
"""

import argparse
import json
from pathlib import Path
import re
import sys
from urllib.parse import unquote

from verify_private_call import header, timed_messages


# ------------------------------------------------------------------------------
def to_tag(message):
    """The To header field's tag, or ''."""
    match = re.search(r';\s*tag=([^;>\s]+)', header(message, 'to'), re.I)
    return match.group(1) if match else ''


# ------------------------------------------------------------------------------
def answer(messages, request):
    """The 2xx to request (same Call-ID and CSeq), or None."""
    for message in messages:
        if (
            not message['request']
            and 200 <= message['status'] < 300
            and message['call_id'] == request['call_id']
            and header(message, 'cseq') == header(request, 'cseq')
        ):
            return message
    return None


# ------------------------------------------------------------------------------
def main():
    """Check the announcements by re-INVITE and what follows them; exit status 1 on any failure."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('--results', type=Path, help="The scenario's result file (observations.transfer)")
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    expected = dict(announced=1, completed=1, refer=0)
    if args.results and args.results.exists():
        expected.update(json.loads(args.results.read_text()).get('observations', {}).get('transfer', {}))
    messages, seen = [], set()
    for message in timed_messages(args.capture):
        key = (message['call_id'], header(message, 'cseq'), message['line'], header(message, 'via'))
        if key not in seen:
            seen.add(key)
            messages.append(message)
    failures, announcements = [], []
    reinvites = [
        m
        for m in messages
        if m['request'] and m['method'] == 'INVITE' and to_tag(m) and m['info'].get('transfer-announced-ind') == 'true'
    ]
    # In time order: the requester's re-INVITE, then the server's to the target, in another dialog.
    while reinvites:
        first = reinvites.pop(0)
        second = next((m for m in reinvites if m['call_id'] != first['call_id']), None)
        if second is None:
            failures.append(f'the re-INVITE in {first["call_id"]} is not passed on to the other party')
            break
        reinvites.remove(second)
        entry = dict(requester=first['call_id'], target=second['call_id'])
        announcements.append(entry)
        for name, request in (('requester', first), ('server', second)):
            if not re.search(r'(?m)^m=audio \d+', request['body']):
                failures.append(f"the {name}'s announcing re-INVITE in {request['call_id']} has no SDP offer")
        named = answer(messages, second)
        passed = answer(messages, first)
        value = (named or {}).get('info', {}).get('replaces-header-value', '')
        entry['replaces'] = value
        if not value:
            failures.append(f"the target's 200 (OK) in {second['call_id']} names no dialog (<replaces-header-value>)")
            continue
        if value.split(';')[0] != second['call_id'] or len(value.split(';')) != 3:
            failures.append(f'<replaces-header-value> {value!r} does not name the dialog {second["call_id"]}')
        if (passed or {}).get('info', {}).get('replaces-header-value', '') != value:
            failures.append(f'the 200 (OK) to the requester in {first["call_id"]} does not carry {value!r}')
        entry['requested'] = any(
            m['request']
            and m['method'] == 'MESSAGE'
            and m['info'].get('request-type') == 'transfer-private-call-request'
            and m['info'].get('replaces-header-value') == value
            for m in messages
        )
        replacing = [
            m
            for m in messages
            if m['request']
            and m['method'] == 'INVITE'
            and not to_tag(m)
            and header(m, 'replaces').split(';')[0].strip() == second['call_id']
        ]
        entry['replacing_invites'] = len(replacing)
        if entry['requested'] and len({m['call_id'] for m in replacing}) < 2:
            failures.append(
                f"the transfer request with {value!r} is not followed by the transferred user's INVITE and the "
                "server's INVITE to the target, both with that Replaces"
            )
    # Clause 11.1.8.2.3 step 2 b) over the requester's session: the REFER of the announcing call and its 2xx.
    refers = []
    for m in messages:
        if (
            m['request']
            and m['method'] == 'REFER'
            and 'transfer-announced-ind' in unquote(header(m, 'refer-to') + m['body'])
        ):
            reply = answer(messages, m)
            refers.append(
                dict(call_id=m['call_id'], replaces=(reply or {}).get('info', {}).get('replaces-header-value', ''))
            )
    completed = [entry for entry in announcements if entry.get('requested') and entry.get('replacing_invites', 0) >= 2]
    if len(announcements) < expected['announced']:
        failures.append(f'{len(announcements)} announcements by re-INVITE, {expected["announced"]} expected')
    if len(completed) < min(expected['completed'], 1 if expected['announced'] else 0):
        failures.append('no transfer announced by re-INVITE is completed with Replaces')
    if len([refer for refer in refers if refer['replaces']]) < expected['refer']:
        failures.append(
            f'{expected["refer"]} REFER(s) of an announcing call answered with a <replaces-header-value> expected: '
            f'{refers}'
        )
    report = dict(passed=not failures, expected=expected, announcements=announcements, refers=refers, failures=failures)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))
    return 0 if not failures else 1


if __name__ == '__main__':
    sys.exit(main())
