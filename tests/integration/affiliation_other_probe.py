#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""One affiliation PUBLISH for another user (mandatory mode) on the wire, as the lab client of --config; run inside
its container.

The PUBLISH (Event: presence, Expires 4294967295) goes to the client's MCPTT server, digest-authenticated as the
client. Its mcptt-info names the target in <mcptt-request-uri> and this client in <mcptt-client-id>; its PIDF names
the target as entity and the target's client (--target-client) as tuple, with the groups of --groups (TS 24.379
clauses 9.2.1.2 and 9.3.1.2). Prints one JSON line [status, {"sip-etag": ..., "expires": ...}].

Specifications: TS 24.379 V19.7.0 (Rel-19), RFC 3903.
"""

import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from affiliation_probe import body  # noqa: E402
from sip_negative import SipProbe  # noqa: E402


# ------------------------------------------------------------------------------
def main():
    """Send the PUBLISH and print its final response."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True)
    parser.add_argument('--disable-tls', action='store_true')
    parser.add_argument('--target', required=True, help='the MCPTT ID whose affiliations change')
    parser.add_argument('--target-client', required=True, help="the target's MCPTT client ID (the PIDF's tuple)")
    parser.add_argument('--groups', default='', help='comma-separated groups the target is to be affiliated to')
    parser.add_argument('--if-match', help='a SIP-If-Match entity tag (RFC 3903 section 4.4)')
    args = parser.parse_args()
    cfg = json.loads(pathlib.Path(args.config).read_text())
    sip = SipProbe(cfg, args.disable_tls)
    uri = cfg['mcptt']['service_uri']
    groups = [group for group in args.groups.split(',') if group]
    kind, text = body('mcptt', args.target, args.target_client, groups, info_client=cfg['mcptt']['client_id'])
    fields = {'Event': 'presence', 'Expires': '4294967295', 'Content-Type': kind,
              'P-Preferred-Service': 'urn:urn-7:3gpp-service.ims.icsi.mcptt'}
    if args.if_match:
        fields['SIP-If-Match'] = args.if_match
    challenge = sip.request('PUBLISH', uri, fields, text)
    answer = (sip.request('PUBLISH', uri, fields, text, authorization=sip.digest('PUBLISH', uri, challenge))
              if challenge[0] in (401, 407) else challenge)
    sip.sock.close()
    print(json.dumps([answer[0], {key: value for key, value in answer[1].items() if key in ('sip-etag', 'expires')}]))


if __name__ == '__main__':
    main()
