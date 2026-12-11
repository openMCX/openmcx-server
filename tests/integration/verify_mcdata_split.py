#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Check a capture at the controlling MCData server of a split lab (mcdata_split_scenario.py) against TS 24.282.

Reads clear TCP/5060 SIP (debug SIP). The requests between the MCData servers are those routed to a server directly (a
loose Route naming mcdata-server or an mcdata-part-N, RFC 3261 section 8.1.2), not through the SIP core. Checked:
- the participating servers publish their users' affiliations to the controlling one, one PUBLISH per user and group
  (TS 24.282 clause 8.3.2.6): Event presence, Expires 4294967295 or 0, the group in <mcdata-request-uri>, the user in
  <mcdata-calling-user-id>, the PIDF of the MCData namespace (clause 8.4.1) naming that group and user;
- every request between the servers is addressed to the MCData PSI and asserts the PSI of the server sending it in
  P-Asserted-Identity (clauses 8.3.2.6 step 6, 9.2.2.3.1 step 14, 9.2.2.4.1.1 step 6 and 7);
- a request of a participating server names its user in <mcdata-calling-user-id> (clause 9.2.2.3.1 step 12) and the
  MCData subservice in P-Asserted-Service (step 13); a request of the controlling server names the terminating user in
  <mcdata-request-uri> (clause 9.2.2.4.1.1 step 6);
- the media plane INVITEs are passed on both ways (clauses 9.2.3.3.3 and 9.2.3.4.3);
- the controlling server hands the message store copies of the communications over the media plane to the
  participating servers (clause 21.3.1; MESSAGE requests marked by an OpenMCS body, docs/LIMITATIONS.md);
- the functional aliases: a participating server passes each status change of its user on with a PUBLISH for one
  alias and one user (clause 22.2.2.2.6: the alias in <mcdata-request-uri>, the user in <mcdata-calling-user-id>, the
  per-functional alias PIDF of clause 22.3.1.2 with a <p-id-fa>, <take-over> for a take-over, no entry for a
  deactivation), subscribes to its user's status for the alias with a per-user filter (clauses 22.2.2.2.7 and
  22.3.2), and the controlling server notifies the status with the "expires" of the activation, or with no tuple
  (clause 22.2.2.3.5).
With --protected (TS 24.282 clauses 6.5 and 6.6.3.3, TS 33.180 clauses 9.3 and 9.5 between servers): every XML body of
the MESSAGE and INVITE requests between the servers is protected: <mcdata-calling-user-id> and <mcdata-request-uri>
are not readable, the PUBLISH requests carry their elements encrypted too (the functional alias ones as well: the
alias of the "entity" attribute is not readable), and the MCData signalling is sealed. A
protected lab protects the MCData signalling with the clients' CSKs, so it has no media plane communication between
the servers to check (docs/LIMITATIONS.md).

Specifications: TS 24.282 V19.7.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19).
"""

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_mcdata_sds import header, parse, sip_messages, tcp_streams  # noqa: E402

INFO = 'application/vnd.3gpp.mcdata-info+xml'
SIGNALLING = 'application/vnd.3gpp.mcdata-signalling'
PIDF = 'application/pidf+xml'
STORE_COPY = 'application/vnd.openmcx.mcdata-msgstore-copy+json'
PRES_NS = 'urn:3gpp:ns:mcdataPresInfo:1.0'
ALIAS_NS = 'urn:3gpp:ns:mcdataPresInfoFA:1.0'
FILTER = 'application/simple-filter+xml'
PIDF_NS = '{urn:ietf:params:xml:ns:pidf}'
MCDATA_ICSIS = (
    'urn:urn-7:3gpp-service.ims.icsi.mcdata',
    'urn:urn-7:3gpp-service.ims.icsi.mcdata.sds',
    'urn:urn-7:3gpp-service.ims.icsi.mcdata.fd',
    'urn:urn-7:3gpp-service.ims.icsi.mcdata.ipconn',
)
ENCRYPTED = re.compile(r'EncryptedData|xmlenc')


# ------------------------------------------------------------------------------
def between_servers(message):
    """'up' for a request of a participating server to the controlling one, 'down' for the reverse, else ''."""
    routes = ' '.join(message['headers'].get('route', []))
    if 'mcdata-part-' in routes:
        return 'down'
    if 'mcdata-server' in routes:
        return 'up'
    return ''


# ------------------------------------------------------------------------------
def main():
    """Decode the capture, run the checks and write the report; exit status 1 on any failure."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('--service', required=True)
    parser.add_argument('--protected', action='store_true')
    parser.add_argument(
        '--adhoc-security',
        default='',
        help='the preconfigured group of the end-to-end protected ad hoc groups (a lab with --mcdata-adhoc-security)',
    )
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    requests, seen = [], set()
    for _, stream in tcp_streams(args.capture):
        for head, body in sip_messages(stream):
            try:
                message = parse(head, body)
            except (ET.ParseError, AttributeError):
                # Protected XML may not parse as the clear document: kept with its raw parts.
                message = parse(head, b'')
                message['raw'] = body
            key = (message['call_id'], header(message, 'cseq'), message['line'])
            if message['request'] and key not in seen:
                seen.add(key)
                message['direction'] = between_servers(message)
                message.setdefault('raw', body)
                requests.append(message)
    peer = [message for message in requests if message['direction']]
    initial = [
        message
        for message in peer
        if message['method'] in ('MESSAGE', 'INVITE') and ';tag=' not in header(message, 'to')
    ]
    # TS 24.282 clause 22.2.2.2.6: the functional alias status changes, told from the affiliations of clause 8.3.2.6
    # by the namespace of their PIDF (clause 22.3.1.2).
    alias_publishes = [
        message
        for message in peer
        if message['method'] == 'PUBLISH' and ALIAS_NS.encode() in message['parts'].get(PIDF, message['raw'])
    ]
    publishes = [message for message in peer if message['method'] == 'PUBLISH' and message not in alias_publishes]
    # Clause 22.2.2.2.7: the subscriptions to a served user's status for an alias, and the NOTIFY requests in their
    # dialogs (clause 22.2.2.3.5; in the dialog of the SUBSCRIBE, routed to the subscriber's contact).
    alias_subscribes = [
        message
        for message in peer
        if message['method'] == 'SUBSCRIBE' and ';tag=' not in header(message, 'to') and FILTER in message['parts']
    ]
    alias_dialogs = {message['call_id'] for message in alias_subscribes}
    alias_notifies = [
        message for message in requests if message['method'] == 'NOTIFY' and message['call_id'] in alias_dialogs
    ]
    checks, failures = [], []

    # ------------------------------------------------------------------------------
    def alias_document(message):
        """The per-functional alias PIDF of a message as (entity, tuple id, entries, take-over, p-id-fa), the entries
        the attributes of its <functionalAlias> elements; None when it does not parse."""
        try:
            root = ET.fromstring(message['parts'].get(PIDF, b''))
        except ET.ParseError:
            return None
        fa = '{' + ALIAS_NS + '}'
        tuples = root.findall(PIDF_NS + 'tuple')
        return (
            root.get('entity'),
            tuples[0].get('id') if tuples else None,
            [dict(entry.attrib) for entry in root.iter(fa + 'functionalAlias')],
            any((element.text or '').strip() == 'true' for element in root.iter(fa + 'take-over')),
            ''.join((element.text or '').strip() for element in root.iter(fa + 'p-id-fa')),
        )

    # ------------------------------------------------------------------------------
    def check(label, condition):
        """Record label as passed or failed."""
        (checks if condition else failures).append(label)

    psi = f'<{args.service}>'
    check(
        '8.3.2.6: the participating servers publish affiliations to the controlling server',
        any(message['direction'] == 'up' for message in publishes),
    )
    check(
        '8.3.2.6 steps 2 to 6: each PUBLISH is for one user and one group, Event presence, Expires 4294967295 or 0',
        bool(publishes)
        and all(
            header(message, 'event') == 'presence' and header(message, 'expires') in ('4294967295', '0')
            for message in publishes
        ),
    )
    if not args.protected:
        check(
            '8.3.2.6 step 2 and 8.4.1: the group in <mcdata-request-uri>, the user in <mcdata-calling-user-id>, the '
            'PIDF in the MCData namespace naming them',
            bool(publishes)
            and all(
                message['info'].get('mcdata-request-uri')
                and message['info'].get('mcdata-calling-user-id')
                and PRES_NS.encode() in message['parts'].get(PIDF, b'')
                and message['info']['mcdata-request-uri'].encode() in message['parts'].get(PIDF, b'')
                for message in publishes
            ),
        )
    check(
        'the requests between the servers are addressed to the MCData PSI and assert the PSI of the sending server',
        bool(peer)
        and all(
            header(message, 'p-asserted-identity') == psi
            for message in peer
            if message['method'] in ('MESSAGE', 'INVITE', 'PUBLISH') and ';tag=' not in header(message, 'to')
        )
        and all(message['target'] == args.service for message in initial + publishes),
    )
    check(
        '22.2.2.2.6 steps 1 and 3 to 6: a participating server passes its users\' functional alias status changes on '
        'to the controlling server: a PUBLISH to its PSI, Event presence, the MCData ICSI, Expires 4294967295 or 0, '
        'the PSI of the sending server asserted',
        bool(alias_publishes)
        and all(
            message['direction'] == 'up'
            and message['target'] == args.service
            and header(message, 'event') == 'presence'
            and header(message, 'expires') in ('4294967295', '0')
            and header(message, 'p-asserted-identity') == psi
            and MCDATA_ICSIS[0] in message['headers'].get('p-asserted-service', [])
            for message in alias_publishes
        )
        and {header(message, 'expires') for message in alias_publishes} == {'4294967295', '0'},
    )
    check(
        '22.2.2.2.7 steps 1, 3, 4, 6 and 8: it subscribes to its user\'s status for the alias at the controlling '
        'server: Event presence, Expires 4294967295, Accept application/pidf+xml, a simple-filter body',
        bool(alias_subscribes)
        and all(
            message['direction'] == 'up'
            and message['target'] == args.service
            and header(message, 'event') == 'presence'
            and header(message, 'expires') == '4294967295'
            and 'application/pidf+xml' in header(message, 'accept')
            and header(message, 'p-asserted-identity') == psi
            for message in alias_subscribes
        ),
    )
    check(
        '22.2.2.3.5: the controlling server notifies each subscription, the body a PIDF',
        alias_dialogs <= {message['call_id'] for message in alias_notifies}
        and all(PIDF in message['parts'] for message in alias_notifies),
    )
    if not args.protected:
        documents = [(message, alias_document(message)) for message in alias_publishes]
        check(
            '22.2.2.2.6 steps 2, 7 and 10: the alias in <mcdata-request-uri> and the "entity" of the per-functional '
            'alias PIDF, the user in <mcdata-calling-user-id> and its tuple, a <p-id-fa>; an activation lists the '
            'user without "expires", a deactivation lists none',
            bool(documents)
            and all(
                document
                and message['info'].get('mcdata-request-uri') == document[0]
                and message['info'].get('mcdata-calling-user-id') == document[1]
                and document[4]
                and (
                    not document[2]
                    if header(message, 'expires') == '0'
                    else [entry.get('user') for entry in document[2]] == [document[1]]
                    and 'expires' not in document[2][0]
                    and 'functionalAliasID' not in document[2][0]
                )
                for message, document in documents
            ),
        )
        check(
            '22.2.2.2.6 NOTE 8: a take-over request carries <take-over>',
            any(document and document[3] for _, document in documents),
        )
        filters = [message['parts'][FILTER].decode('utf-8', 'replace') for message in alias_subscribes]
        check(
            '22.2.2.2.7 steps 2 and 8, 22.3.2: the subscription names the alias in <mcdata-request-uri>, the user in '
            '<mcdata-calling-user-id> and the same user in its filter',
            bool(alias_subscribes)
            and all(
                message['info'].get('mcdata-request-uri', '').startswith('sip:')
                and message['info'].get('mcdata-calling-user-id', '').startswith('sip:')
                and f'tuple[@id="{message["info"]["mcdata-calling-user-id"]}"]' in text.replace('&quot;', '"')
                for message, text in zip(alias_subscribes, filters)
            ),
        )
        notified = [alias_document(message) for message in alias_notifies]
        check(
            '22.2.2.3.5 step 3: a NOTIFY lists the user with the "expires" of its activation while it is active, and '
            'has no tuple once it is not (a take-over, a deactivation)',
            bool(notified)
            and all(
                document and (document[1] is None or (len(document[2]) == 1 and document[2][0].get('expires')))
                for document in notified
            )
            and any(document and document[1] is None for document in notified)
            and any(document and document[1] for document in notified),
        )
    else:
        check(
            '6.5.2 between servers: no functional alias is readable in the "entity" of a functional alias PIDF',
            bool(alias_publishes + alias_notifies)
            and not any(
                re.search(rb'entity="sip:[^"@]*\.fa@', message['raw']) for message in alias_publishes + alias_notifies
            ),
        )
    up = [message for message in initial if message['direction'] == 'up']
    down = [message for message in initial if message['direction'] == 'down']
    check('9.2.2.3.1: participating servers pass requests on to the controlling server', bool(up))
    check('9.2.2.4.1.1 step 6: the controlling server sends to the terminating participating servers', bool(down))
    check(
        '9.2.2.3.1 step 13: a participating server asserts the MCData service in P-Asserted-Service',
        all(set(message['headers'].get('p-asserted-service', [])) & set(MCDATA_ICSIS) for message in up),
    )
    if not args.protected:
        check(
            '9.2.3.3.3 and 9.2.3.4.3: media plane INVITEs pass between the servers both ways',
            any(message['method'] == 'INVITE' for message in up)
            and any(message['method'] == 'INVITE' for message in down),
        )
        # TS 24.282 clause 21.3.1: the copies of the communications over the media plane, for the message store of the
        # users the participating servers serve (an OpenMCS body marks them: docs/LIMITATIONS.md).
        copies = [message for message in peer if STORE_COPY in message['parts']]
        directions = set()
        for message in copies:
            try:
                directions.add(json.loads(message['parts'][STORE_COPY]).get('direction'))
            except (ValueError, AttributeError):
                directions.add(None)
        check(
            '21.3.1: the controlling server hands the copies of the media plane communications to the participating '
            'servers: MESSAGE requests naming the user in <mcdata-request-uri> and the originator in '
            '<mcdata-calling-user-id>, outgoing and incoming, with the MCData signalling of the communication',
            bool(copies)
            and all(
                message['method'] == 'MESSAGE'
                and message['direction'] == 'down'
                and message['info'].get('mcdata-request-uri', '').startswith('sip:')
                and message['info'].get('mcdata-calling-user-id', '').startswith('sip:')
                and (message['signalling_bodies'] or message['parts'].get(SIGNALLING))
                for message in copies
            )
            and directions == {'In', 'Out'},
        )
        check(
            '21.3.1: an outgoing copy goes to the server of the originator, an incoming one names another user',
            all(
                (json.loads(message['parts'][STORE_COPY]).get('direction') == 'Out')
                == (message['info'].get('mcdata-request-uri') == message['info'].get('mcdata-calling-user-id'))
                for message in copies
            ),
        )
    if args.protected:
        check(
            '6.5 between servers: the mcdata-info of every request between the servers is protected',
            all(
                INFO.encode() not in message['raw'] or ENCRYPTED.search(message['raw'].decode('utf-8', 'replace'))
                for message in initial + publishes
            ),
        )
        signalling = [
            body
            for message in initial
            for body in message['signalling_bodies'] or [message['parts'].get(SIGNALLING, b'')]
            if body
        ]
        check(
            '6.6.3.3: the MCData signalling between the servers is sealed (TS 33.180 clause 8.5.1: the protected bit)',
            bool(signalling) and all(body[0] & 0x40 for body in signalling),
        )
        check(
            '6.5.2: no MCData ID of a user is readable in <mcdata-calling-user-id> or <mcdata-request-uri>',
            not any(
                re.search(rb'<mcdata-(calling-user-id|request-uri)[^>]*>\s*<mcdataURI>sip:', message['raw'])
                for message in initial + publishes
            ),
        )
    else:
        check(
            '9.2.2.3.1 step 12: a participating server names its user in <mcdata-calling-user-id>',
            bool(up) and all(message['info'].get('mcdata-calling-user-id', '').startswith('sip:') for message in up),
        )
        check(
            '9.2.2.4.1.1 step 6: the controlling server names the terminating user in <mcdata-request-uri>',
            bool(down)
            and all(
                message['info'].get('mcdata-request-uri', '').startswith('sip:')
                and message['info'].get('mcdata-request-uri') != args.service
                for message in down
            ),
        )
    if args.adhoc_security:
        # TS 24.282 clauses 24.3.7.2 and 24.4.7.2 (determination), 9.2.2.2.1 3A) a) iv) A) and 24.1 (TS 33.180 clause
        # 8.4): the end-to-end security of the ad hoc groups between the servers. Read from the raw bodies: the
        # elements concerned are plain text also under XML protection (annex D.1: xs:string and xs:anyURI).
        payload_type = b'application/vnd.3gpp.mcdata-payload'

        # ------------------------------------------------------------------------------
        def element(message, name):
            found = re.search(rb'<' + name + rb'>([^<]*)</' + name + rb'>', message['raw'])
            return found.group(1).decode().strip() if found else ''

        # ------------------------------------------------------------------------------
        def of_type(messages, request_type):
            return [message for message in messages if element(message, b'request-type') == request_type]

        # ------------------------------------------------------------------------------
        def payload_header(message):
            """The Protected Payload header of the message's DATA PAYLOAD (TS 33.180 table 8.5.4.1-1), inside the
            signature wrapper of clause 8.5.5 if it is signed: its first 32 octets."""
            at = message['raw'].find(payload_type)
            start = message['raw'].find(b'\r\n\r\n', at) + 4 if at >= 0 else -1
            if start < 4:
                return b''
            if message['raw'][start] & 0x80:
                start += 4
            return message['raw'][start : start + 32]

        determinations = of_type(up, 'ad-hoc-group-determination')
        check(
            '24.3.7.2: the participating servers pass the ad hoc group determinations on, without a payload',
            len(determinations) >= 2 and all(payload_type not in message['raw'] for message in determinations),
        )
        sent, delivered = of_type(up, 'ad-hoc-group-sds'), of_type(down, 'ad-hoc-group-sds')
        check(
            '9.2.2.2.1 3A) and 24.1: every ad hoc group SDS between the servers names the preconfigured group',
            len(sent) >= 2
            and len(delivered) >= 4
            and all(element(message, b'preconfigured-group-id') == args.adhoc_security for message in sent + delivered),
        )
        headers = [payload_header(message) for message in sent + delivered]
        check(
            'TS 33.180 8.5.1 and 8.4: every ad hoc group payload is a Protected Payload message (bit 7) under one '
            'GMK-ID (purpose tag 0), passed on with the header it was sent with',
            all(len(octets) == 32 and octets[0] & 0x40 and octets[28] >> 4 == 0 for octets in headers)
            and len({octets[28:32] for octets in headers}) == 1
            and all(headers.count(octets) >= 2 for octets in headers),
        )
    report = dict(
        capture=str(args.capture),
        passed=not failures,
        checks=checks,
        failures=failures,
        observations=dict(
            publishes=len(publishes),
            alias_publishes=len(alias_publishes),
            alias_subscriptions=len(alias_subscribes),
            alias_notifications=len(alias_notifies),
            up=len(up),
            down=len(down),
            in_dialog=len(peer) - len(initial) - len(publishes),
            methods=sorted({message['method'] for message in peer}),
        ),
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
