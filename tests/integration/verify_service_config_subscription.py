#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""Verify, in a clear-SIP capture at the MCPTT server (the SIP front of the CMS), the MCS servers' subscriptions to
their service configuration documents.

Checks, for each --server PSI:
  - an initial SUBSCRIBE with Event xcap-diff whose Request-URI is --service (the PSI of the CMS) with the "auid"
    parameter of the server's service configuration document, org.3gpp.<service>.service-config (TS 24.484 clause
    6.3.13.2.3 a)); the server's PSI in the P-Asserted-Identity (item b); the MCPTT ICSI in a P-Asserted-Service header
    field (item c) and in the g.3gpp.icsi-ref media feature tag of the Contact (item d);
  - the SUBSCRIBE answered 200 (clause 6.3.13.3.2.4: the MCPTT server acts as notifier);
  - NOTIFYs of that subscription (RFC 5875) naming <auid>/global/service-config.xml, all answered 200; with
    --changes N, at least N + 1 distinct entity tags notified (the full state, then each change).

Self-contained (no tshark); reuses the SIP reassembly of verify_private_call.py.

Specifications: TS 24.484 V19.6.0 (Rel-19), RFC 5875, RFC 6665.
"""

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_private_call import header, timed_messages  # noqa: E402

MCPTT_ICSI = 'urn:urn-7:3gpp-service.ims.icsi.mcptt'
DOCUMENT = re.compile(r'<document\b[^>]*>')


# ------------------------------------------------------------------------------
def bare(uri):
    """The URI without angle brackets and parameters."""
    uri = uri.strip()
    if '<' in uri:
        uri = uri[uri.index('<') + 1 : uri.index('>')]
    return uri.split(';')[0]


# ------------------------------------------------------------------------------
def auid(uri):
    """The "auid" parameter of a Request-URI, or ''."""
    for parameter in uri.split('?')[0].split(';')[1:]:
        if parameter.startswith('auid='):
            return parameter[len('auid=') :]
    return ''


# ------------------------------------------------------------------------------
def main():
    """Decode the capture, run the checks and write the result file; exit status 1 on any failure."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('--service', required=True, help='the PSI of the CMS (the MCPTT PSI), e.g. sip:mcptt@mcx.test')
    parser.add_argument('--server', action='append', required=True, help='an MCS server PSI, e.g. sip:mcvideo@mcx.test')
    parser.add_argument('--changes', type=int, default=0, help='changes of each document notified after the first')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    messages, seen = [], set()
    for message in timed_messages(args.capture):
        key = (message['call_id'], header(message, 'cseq'), message['line'])
        if key not in seen:
            seen.add(key)
            messages.append(message)
    checks, failures, observations = [], [], {}

    def check(label, condition):
        (checks if condition else failures).append(label)

    for server in args.server:
        service = server.split(':', 1)[1].split('@')[0]
        wanted = f'org.3gpp.{service}.service-config'
        document = f'{wanted}/global/service-config.xml'
        subscriptions, faults = {}, []
        for message in messages:
            if not (
                message['request']
                and message['method'] == 'SUBSCRIBE'
                and header(message, 'event').split(';')[0].strip() == 'xcap-diff'
                and 'tag=' not in header(message, 'to')
                and bare(header(message, 'p-asserted-identity')) == server
                and auid(message['line'].split()[1]) == wanted
            ):
                continue
            label = f'{message["line"]} (Call-ID {message["call_id"]})'
            subscriptions[message['call_id']] = label
            contact = header(message, 'contact')
            if bare(message['line'].split()[1]) != args.service:
                faults.append('Request-URI of ' + label)
            if header(message, 'p-asserted-service').strip() != MCPTT_ICSI:
                faults.append('P-Asserted-Service of ' + label)
            if 'g.3gpp.icsi-ref' not in contact or not (
                MCPTT_ICSI in contact or MCPTT_ICSI.replace(':', '%3A') in contact
            ):
                faults.append('Contact g.3gpp.icsi-ref of ' + label)
        answered = {
            message['call_id']
            for message in messages
            if not message['request']
            and message['status'] == 200
            and message['call_id'] in subscriptions
            and header(message, 'cseq').split()[-1] == 'SUBSCRIBE'
        }
        notifies = [
            message
            for message in messages
            if message['request'] and message['method'] == 'NOTIFY' and message['call_id'] in subscriptions
        ]
        etags = set()
        for message in notifies:
            for element in DOCUMENT.findall(message['body']):
                tag = re.search(r'new-etag="([^"]*)"', element)
                if document in element and tag:
                    etags.add(tag.group(1))
        refused = [
            f'{message["line"]} (Call-ID {message["call_id"]})'
            for message in messages
            if not message['request']
            and message['call_id'] in subscriptions
            and header(message, 'cseq').split()[-1] == 'NOTIFY'
            and message['status'] != 200
        ]
        check(
            f'{server}: initial SUBSCRIBE to {args.service};auid={wanted} ({len(subscriptions)})', bool(subscriptions)
        )
        check(
            f'{server}: Request-URI, P-Asserted-Service and Contact g.3gpp.icsi-ref of TS 24.484 clause 6.3.13.2.3',
            subscriptions and not faults,
        )
        check(f'{server}: the subscription answered 200', bool(answered))
        check(
            f'{server}: NOTIFYs naming {document} ({len(notifies)} NOTIFYs, {len(etags)} entity tags), answered 200',
            bool(etags) and not refused and len(etags) >= args.changes + 1,
        )
        observations[server] = dict(
            subscriptions=list(subscriptions.values())[:5],
            faults=faults[:10],
            notifies=len(notifies),
            etags=sorted(etags),
            refused=refused[:10],
        )
    result = dict(passed=not failures, checks=checks, failures=failures, observations=observations)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
