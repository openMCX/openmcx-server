#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Verify, in a clear-SIP capture at a VAL server (the MCData server), its location information subscription at the
SEAL location management server (SLM-S) over SIP.

Checks:
  - SIP MESSAGE requests from --server to --service (the PSI of the SLM-S) with the SEAL ICSI in a P-Preferred-Service
    header field and an application/vnd.3gpp.seal-location-info+xml body whose <identity> names --server and which
    holds a <subscription> with an <identities-list>, a <time-interval-length> and an <expiry-time> (TS 24.545 clause
    6.2.6.1.1.1), all answered 200 (OK) (clause 6.2.6.2.1.1 d));
  - one of them with a <subscription-identifier> and an <expiry-time> of zero: the deletion (clause 6.2.6.1.1.2);
  - SIP MESSAGE requests from --service to --server (its P-Asserted-Identity, the SEAL ICSI in P-Asserted-Service)
    with a location-info body holding a <subscription> with a
    <subscription-identifier> and an <expiry-time> (clause 6.2.6.2.1.1 p) to r)), all answered 200;
  - SIP MESSAGE requests from --service to --server with a <notification> holding a <subscription-identifier> and a
    <report> with a <latest-coordinate> (clause 6.2.7.2), at least --notifications of them, all answered 200;
  - one with a <subscription> holding the <subscription-identifier> alone: the deletion confirmed (clause 6.2.6.2.1.2
    d) to f));
  - one with the <subscription-identifier> and an <expiry-time> of zero: the end of the subscription at TLM-1 (clause
    6.2.6.2.1.3).

Self-contained (no tshark); reuses the SIP reassembly of verify_private_call.py.

Specifications: TS 24.545 V19.4.0 (Rel-19), RFC 3428, RFC 6050.
"""

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_private_call import header, timed_messages  # noqa: E402

SEAL_ICSI = 'urn:urn-7:3gpp-service.ims.icsi.seal'
MIME = 'application/vnd.3gpp.seal-location-info+xml'


# ------------------------------------------------------------------------------
def bare(uri):
    """The URI without angle brackets and parameters."""
    uri = uri.strip()
    if '<' in uri:
        uri = uri[uri.index('<') + 1 : uri.index('>')]
    return uri.split(';')[0]


# ------------------------------------------------------------------------------
def element(body, name):
    """The content of the first element of that name in the body, or None."""
    found = re.search(rf'<{name}(?:\s[^>]*)?>(.*?)</{name}>', body, re.S)
    return found.group(1) if found else None


# ------------------------------------------------------------------------------
def main():
    """Decode the capture, run the checks and write the result file; exit status 1 on any failure."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('--service', required=True, help='the PSI of the SLM-S, e.g. sip:mcptt@mcx.test')
    parser.add_argument('--server', required=True, help='the PSI of the VAL server, e.g. sip:mcdata@mcx.test')
    parser.add_argument('--notifications', type=int, default=1, help='the fewest notifications expected')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    messages, seen = [], set()
    for message in timed_messages(args.capture):
        key = (message['call_id'], header(message, 'cseq'), message['line'])
        if key not in seen:
            seen.add(key)
            messages.append(message)
    checks, failures = [], []

    def check(label, condition):
        (checks if condition else failures).append(label)

    def answered(message):
        """Whether the request was answered 200."""
        return any(
            not other['request']
            and other['status'] == 200
            and other['call_id'] == message['call_id']
            and header(other, 'cseq') == header(message, 'cseq')
            for other in messages
        )

    seal = [
        message
        for message in messages
        if message['request'] and message['method'] == 'MESSAGE' and MIME in header(message, 'content-type')
    ]
    sent = [m for m in seal if bare(header(m, 'from')) == args.server]
    received = [m for m in seal if bare(header(m, 'from')) == args.service]
    creations, deletions, faults, answer_faults = [], [], [], []
    for message in sent:
        body = message['body']
        subscription = element(body, 'subscription') or ''
        label = f'{message["line"]} (Call-ID {message["call_id"]})'
        if bare(message['line'].split()[1]) != args.service:
            faults.append('Request-URI of ' + label)
        if header(message, 'p-preferred-service').strip() != SEAL_ICSI:
            faults.append('P-Preferred-Service of ' + label)
        if args.server not in (element(body, 'identity') or ''):
            faults.append('<identity> of ' + label)
        if (element(body, 'expiry-time') or '').strip() == '0' and element(body, 'subscription-identifier'):
            deletions.append(message)
        elif (
            element(subscription, 'identities-list')
            and element(subscription, 'time-interval-length')
            and element(subscription, 'expiry-time')
        ):
            creations.append(message)
        else:
            faults.append('<subscription> of ' + label)
    answers, confirmations, notifications, ends = [], [], [], []
    for message in received:
        body = message['body']
        label = f'{message["line"]} (Call-ID {message["call_id"]})'
        if bare(header(message, 'p-asserted-identity')) != args.service:
            answer_faults.append('P-Asserted-Identity of ' + label)
        if header(message, 'p-asserted-service').strip() != SEAL_ICSI:
            answer_faults.append('P-Asserted-Service of ' + label)
        notification = element(body, 'notification')
        subscription = element(body, 'subscription')
        if notification is not None:
            if element(notification, 'subscription-identifier') and element(notification, 'latest-coordinate'):
                notifications.append(message)
        elif subscription is not None and element(subscription, 'expiry-time'):
            if element(subscription, 'subscription-identifier'):
                answers.append(message)
        elif subscription is not None and element(subscription, 'subscription-identifier'):
            confirmations.append(message)
        elif element(body, 'subscription-identifier') and (element(body, 'expiry-time') or '').strip() == '0':
            ends.append(message)
    check(
        f'SIP MESSAGE requests to {args.service} creating a subscription, with the SEAL ICSI in P-Preferred-Service '
        f'({len(creations)}; faults {faults[:5]})',
        bool(creations) and not faults,
    )
    check(f'a SIP MESSAGE request deleting the subscription ({len(deletions)})', bool(deletions))
    check('the requests of the VAL server answered 200', bool(sent) and all(answered(m) for m in sent))
    check(
        f'SIP MESSAGE requests from {args.service} with the <subscription-identifier> and the <expiry-time> '
        f'({len(answers)} for {len(creations)} subscriptions)',
        len(answers) >= len(creations) > 0,
    )
    check(
        f'notifications in SIP MESSAGE requests with a <subscription-identifier> and a <latest-coordinate> '
        f'({len(notifications)})',
        len(notifications) >= args.notifications,
    )
    check(
        f'the deletion confirmed in a SIP MESSAGE request with the <subscription-identifier> ({len(confirmations)})',
        len(confirmations) >= len(deletions) > 0,
    )
    check(f'the end of a subscription at TLM-1 in a SIP MESSAGE request ({len(ends)})', bool(ends))
    check(
        'the requests of the SLM-S assert its identity and the SEAL service, and are answered 200',
        bool(received) and all(answered(m) for m in received) and not answer_faults,
    )
    result = dict(
        passed=not failures,
        checks=checks,
        failures=failures,
        observations=dict(sent=len(sent), received=len(received), faults=(faults + answer_faults)[:10]),
    )
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
