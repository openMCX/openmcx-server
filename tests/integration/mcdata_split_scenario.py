#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""Exercise MCData on separate participating and controlling servers (TS 23.282 clause 6.4.3.1.2): mcdata-server is
the controlling function, mcdata-part-1 serves client-a and client-c, mcdata-part-2 client-b and client-d.

The checks: the affiliations each participating function publishes to the controlling one (TS 24.282 clauses
8.3.2.6 and 8.3.3.3); one-to-one SDS within and across the participating functions with its disposition
notifications and a refusal passed back with its warning (clauses 9.2.2.3.1, 9.2.2.3.2, 9.2.2.4.1.1 step 6, 12.2);
group and ad hoc group SDS (clauses 9.2.2.4.2 and 24); FD over HTTP (clause 10.2.4); SDS and FD over the media plane
(clauses 9.2.3 and 10.2.5); the message store copies kept by each user's participating function (clause 21.3.1),
those of the communications over the media plane handed over by the controlling function; the requests between the
servers named in the servers' logs; the functional aliases, which the controlling function owns (clauses 22.2.2.2.6,
22.2.2.2.7 and 22.2.2.3): activation, refusal, take-over and deactivation through the participating functions, and
SDS, FD and IP connectivity to an alias.

Run against a fixture prepared with --mcdata --split-mcdata --msgstore (tools/regress.py lab mcdata-split). Check IDs
SP-01 to SP-18.

Specifications: TS 24.282 V19.7.0 (Rel-19), TS 23.282 V19.10.0 (Rel-19).
"""

import argparse
import json
import secrets
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DELIVERED = 2  # SDS disposition notification type (TS 24.282 clause 15.2.5)
ACCEPTED, COMPLETED = 1, 3  # FD disposition notification types (TS 24.282 clause 15.2.6)
SERVERS = ['mcdata-server', 'mcdata-part-1', 'mcdata-part-2']
SERVING = {
    'client-a': 'mcdata-part-1',
    'client-c': 'mcdata-part-1',
    'client-b': 'mcdata-part-2',
    'client-d': 'mcdata-part-2',
}


# ------------------------------------------------------------------------------
# Run the scenario: checks SP-01 to SP-18, then write the results file.
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--project', default='openmcx-mcdata-split')
    args = parser.parse_args()
    if args.project == 'openmcx':
        parser.error('this scenario requires a separate test project')
    cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', args.project, '-f', str(args.compose.resolve())]
    roles = ['client-a', 'client-b', 'client-c', 'client-d']
    generated = args.compose.resolve().parent / 'generated'
    configs = {role: json.loads((generated / f'{role}.json').read_text()) for role in roles}
    ids = {role: configs[role]['mcdata']['user_id'] for role in roles}
    group = configs['client-a']['mcdata']['group_id']
    sealed = bool(configs['client-a']['mcdata'].get('protect_signalling'))
    # With --mcdata-adhoc-security and protected payloads: the preconfigured group whose GMK protects the ad hoc groups.
    adhoc_key_group = (
        (configs['client-a']['mcdata'].get('adhoc_security_groups') or [''])[0]
        if configs['client-a']['mcdata'].get('protect_payload')
        else ''
    )
    checks, observations = [], {}
    result = dict(scenario='mcdata-split', passed=False, checks=checks, observations=observations)

    # ------------------------------------------------------------------------------
    # The status.json the container of a role writes, or {} while it is missing or partly written.
    def status(role):
        try:
            return json.loads((args.artifacts / role / 'status.json').read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    # ------------------------------------------------------------------------------
    # The status of every client and server, attached to a failure.
    def snapshot():
        return {role: status(role) for role in roles + SERVERS}

    # ------------------------------------------------------------------------------
    # Run one mcx-client command in the container of a role.
    def command(role, text):
        run = subprocess.run(
            cli + ['exec', '-T', role, 'mcx-client', '--config', f'/config/{role}.json', '--command', text],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if run.returncode:
            raise RuntimeError(f'{role} {text}: {run.stderr.strip() or run.stdout.strip()}')

    # ------------------------------------------------------------------------------
    # Run a shell command in the role's container; its output.
    def shell(role, text):
        run = subprocess.run(cli + ['exec', '-T', role, 'sh', '-c', text], capture_output=True, text=True, timeout=30)
        if run.returncode:
            raise RuntimeError(f'{role} {text}: {run.stderr.strip()}')
        return run.stdout

    # ------------------------------------------------------------------------------
    # Poll a predicate until it holds (the check passes) or the timeout expires (the scenario fails).
    def wait(label, predicate, timeout=20):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                checks.append(label)
                print(label, flush=True)
                return
            time.sleep(0.1)
        raise AssertionError(label + ' timed out: ' + json.dumps(snapshot())[:6000])

    # ------------------------------------------------------------------------------
    # Record a passed check, or fail the scenario with a snapshot.
    def check(label, condition):
        if not condition:
            raise AssertionError(label + ': ' + json.dumps(snapshot())[:6000])
        checks.append(label)
        print(label, flush=True)

    # ------------------------------------------------------------------------------
    # A text that no earlier message carried.
    def unique(label):
        return f'{label}-{secrets.token_hex(4)}'

    # ------------------------------------------------------------------------------
    # The SDS messages a client received with this text.
    def inbox(role, text):
        return [
            message
            for message in status(role).get('mcdata_inbox') or []
            if any(payload.get('text') == text for payload in message.get('payloads', []))
        ]

    # ------------------------------------------------------------------------------
    # The disposition notifications a client received for one message.
    def notifications(role, message_id, key='mcdata_notifications'):
        return [entry for entry in status(role).get(key) or [] if entry.get('message_id') == message_id]

    # ------------------------------------------------------------------------------
    # Send an SDS with a client command and wait for its answer; its Message ID.
    def send(role, text, expect=202, warning=None, label=None):
        before = [record['message_id'] for record in status(role).get('mcdata_sent') or []]
        command(role, text)

        def answered():
            sent = status(role).get('mcdata_sent') or []
            last = status(role).get('mcdata_last_result') or {}
            return (
                sent
                and sent[-1]['message_id'] not in before
                and last.get('message_id') == sent[-1]['message_id']
                and last.get('status') == expect
                and (warning is None or warning in last.get('warning', ''))
            )

        wait(label or f'{role}: {text[:40]} -> {expect}', answered)
        return (status(role).get('mcdata_sent') or [])[-1]['message_id']

    # ------------------------------------------------------------------------------
    # The JSON events of a server's log with one of the names.
    def server_events(role, names):
        run = subprocess.run(
            cli + ['logs', '--no-color', '--no-log-prefix', role], capture_output=True, text=True, timeout=30
        )
        found = []
        for line in run.stdout.splitlines():
            start = line.find('{"')
            try:
                entry = json.loads(line[start:]) if start >= 0 else {}
            except json.JSONDecodeError:
                continue
            if isinstance(entry, dict) and entry.get('event') in names:
                found.append(entry)
        return found

    # ------------------------------------------------------------------------------
    # The number of objects a server deposited in the message store.
    def deposited(role):
        return (status(role).get('msgstore') or {}).get('counters', {}).get('deposited', 0)

    # ------------------------------------------------------------------------------
    # The answer to a message store control request (TS 24.282 clause 21.3.2.2).
    def control(role, text):
        before = json.dumps((status(role).get('msgstore') or {}).get('control'))
        command(role, 'mcdata-msgstore-ctrl ' + text)
        wait(
            f'{role} storage control "{text}" answered',
            lambda: json.dumps((status(role).get('msgstore') or {}).get('control')) != before,
            10,
        )
        return status(role)['msgstore']['control']

    try:
        wait(
            'SP-01 four clients MCData-authorised and affiliated through their participating servers',
            lambda: all(
                status(role).get('mcdata_authorized') and status(role).get('mcdata_affiliated') for role in roles
            ),
            90,
        )
        check(
            'SP-01 the servers report their functions',
            status('mcdata-server').get('function') == 'controlling'
            and status('mcdata-part-1').get('function') == 'participating'
            and status('mcdata-part-2').get('function') == 'participating',
        )
        check(
            'SP-01 each client is served by its participating server',
            all(ids[role] in (status(SERVING[role]).get('users') or {}) for role in roles)
            and not any(
                ids[role] in (status(other).get('users') or {})
                for role in roles
                for other in ('mcdata-part-1', 'mcdata-part-2')
                if other != SERVING[role]
            ),
        )
        # SP-02 TS 24.282 clauses 8.3.2.6 and 8.3.3.3: one PUBLISH per user and group; the controlling server keeps
        # each user with the participating server that serves it and its affiliations.
        wait(
            'SP-02 the controlling server learns every user\'s affiliation from its participating server',
            lambda: all(
                (status('mcdata-server').get('users') or {}).get(ids[role], {}).get('server') == SERVING[role]
                and group in (status('mcdata-server').get('users') or {}).get(ids[role], {}).get('groups', [])
                for role in roles
            ),
            40,
        )
        published = server_events('mcdata-part-1', ['mcdata_peer_affiliation_published'])
        check(
            'SP-02 mcdata-part-1 published its users\' group affiliations to mcdata-server',
            any(entry.get('group_id') == group for entry in published),
        )
        command('client-d', 'mcdata-deaffiliate')
        wait(
            'SP-02 a de-affiliation reaches the controlling server',
            lambda: (
                group not in (status('mcdata-server').get('users') or {}).get(ids['client-d'], {}).get('groups', [])
            ),
        )
        command('client-d', 'mcdata-affiliate')
        wait(
            'SP-02 a new affiliation reaches the controlling server',
            lambda: group in (status('mcdata-server').get('users') or {}).get(ids['client-d'], {}).get('groups', []),
        )

        # SP-03 one-to-one SDS across the participating servers, with its notifications.
        text = unique('across')
        message = send(
            'client-a',
            f'sds delivery {ids["client-b"]} {text}',
            label='SP-03 a one-to-one SDS from mcdata-part-1 to mcdata-part-2 is accepted with 202',
        )
        wait('SP-03 client-b receives it', lambda: inbox('client-b', text))
        received = inbox('client-b', text)[0]
        check(
            'SP-03 the Message ID, the sender and the request type are kept',
            received['message_id'] == message
            and received['from'] == ids['client-a']
            and received['request_type'] == 'one-to-one-sds',
        )
        wait(
            'SP-03 the DELIVERED notification of client-b returns to client-a',
            lambda: any(
                entry['type'] == DELIVERED and entry['from'] == ids['client-b']
                for entry in notifications('client-a', message)
            ),
        )
        reply = unique('reply')
        command('client-b', f'sds-reply {message} {reply}')
        wait(
            'SP-03 the reply reaches client-a in the same conversation',
            lambda: (
                inbox('client-a', reply)
                and inbox('client-a', reply)[0]['conversation_id'] == received['conversation_id']
            ),
        )

        # SP-04 within one participating server: still through the controlling function (TS 24.282 clause 9.2.2.3.1).
        text = unique('within')
        send('client-a', f'sds {ids["client-c"]} {text}', label='SP-04 a one-to-one SDS within mcdata-part-1 is 202')
        wait('SP-04 client-c receives it', lambda: inbox('client-c', text))

        # SP-05 the controlling function's refusal goes back with its warning (TS 24.282 clause 9.2.2.3.1).
        send(
            'client-c',
            f'sds {ids["client-b"]} {unique("refused")}',
            expect=403,
            warning='230',
            label="SP-05 a sender outside the target's incoming list is refused with 230 through the relay",
        )

        # SP-06 group SDS: every affiliated member, on both participating servers.
        text = unique('group')
        send('client-b', f'sds-group {group} {text}', label='SP-06 a group SDS is accepted with 202')
        wait(
            'SP-06 the members on both participating servers receive it',
            lambda: all(inbox(role, text) for role in ['client-a', 'client-c', 'client-d']),
        )
        check(
            'SP-06 it names the group',
            all(inbox(role, text)[0]['group'] == group for role in ['client-a', 'client-c', 'client-d']),
        )

        # SP-07 ad hoc group SDS (TS 24.282 clause 24): the ad hoc group identity comes back in the 202.
        text = unique('adhoc')
        send(
            'client-a',
            f'sds-adhoc {ids["client-b"]},{ids["client-c"]} {text}',
            label='SP-07 an ad hoc group SDS is accepted with 202',
        )
        adhoc = (status('client-a').get('mcdata_last_result') or {}).get('group', '')
        check('SP-07 the 202 names the ad hoc group identity', adhoc.startswith('sip:adhoc-'))
        wait(
            'SP-07 both invited users receive it within the ad hoc group',
            lambda: all(
                inbox(role, text) and inbox(role, text)[0]['group'] == adhoc for role in ['client-b', 'client-c']
            ),
        )

        # SP-07A the end-to-end security of ad hoc groups on split servers (TS 24.282 clauses 24.1, 24.3.7.2 and
        # 24.4.7.2, TS 33.180 clause 8.4): the determination and the ad hoc group SDS pass through the participating
        # servers; the controlling server determines the preconfigured group, whose GMK protects the payload.
        observations['adhoc_key_group'] = adhoc_key_group
        if adhoc_key_group:
            # ------------------------------------------------------------------------------
            # The GMK-ID the client holds of the preconfigured group.
            def adhoc_key(role):
                return (status(role).get('mcdata_adhoc_key_ids') or {}).get(adhoc_key_group)

            wait('SP-07A every client holds the GMK of the preconfigured group', lambda: all(map(adhoc_key, roles)), 60)
            adhoc_gmk = adhoc_key('client-a')
            sent = (status('client-a').get('mcdata_sent') or [])[-1]
            check(
                'SP-07A the ad hoc SDS of SP-07 went to a determined ad hoc group under the GMK of the preconfigured '
                'group',
                sent.get('target') == f'group={adhoc}'
                and sent.get('key_group') == adhoc_key_group
                and sent.get('dppk_id') == adhoc_gmk
                and (status('client-a').get('mcdata_adhoc_determined') or {}).get('preconfigured_group')
                == adhoc_key_group,
            )
            check(
                'SP-07A both invited users were told the preconfigured group and decrypted the payload',
                all(
                    inbox(role, text)[0].get('protected')
                    and inbox(role, text)[0].get('dppk_id') == adhoc_gmk
                    and inbox(role, text)[0].get('key_group') == adhoc_key_group
                    for role in ['client-b', 'client-c']
                ),
            )
            wait(
                'SP-07A the controlling server keeps the preconfigured group of the ad hoc group',
                lambda: (status('mcdata-server').get('adhoc_security_groups') or {}).get(adhoc) == adhoc_key_group,
            )
            # A participant served by the other participating server determines a group and replies to the first.
            command('client-b', f'mcdata-adhoc-determine {ids["client-a"]},{ids["client-c"]}')
            wait(
                'SP-07A a determination through the other participating server is answered 200 with the '
                'preconfigured group',
                lambda: (
                    lambda determined: (
                        determined.get('status') == 200
                        and determined.get('group', '').startswith('sip:adhoc-')
                        and determined.get('group') != adhoc
                        and determined.get('preconfigured_group') == adhoc_key_group
                    )
                )(status('client-b').get('mcdata_adhoc_determined') or {}),
            )
            text = unique('adhoc-reply')
            send('client-b', f'sds-adhoc group={adhoc} {text}', label='SP-07A a reply to the ad hoc group is accepted')
            wait(
                'SP-07A the reply is decrypted by the members on both participating servers',
                lambda: all(
                    inbox(role, text)
                    and inbox(role, text)[0].get('dppk_id') == adhoc_gmk
                    and inbox(role, text)[0]['group'] == adhoc
                    for role in ['client-a', 'client-c']
                ),
            )
            observations['adhoc'] = dict(gmk_id=hex(adhoc_gmk), group=adhoc)

        # SP-08 FD over HTTP (TS 24.282 clause 10.2.4).
        name = f'split-{secrets.token_hex(3)}.txt'
        # Auto-received (TS 24.282 clause 11.2): the MCData server compares the size in the FD request with
        # max_data_size_auto_recv_bytes (64 in the fixture), and for a file protected end to end that is the size of
        # its Protected Payload message, 51 octets more than the file: with protected payloads a file of 8 octets.
        octets = 8 if configs['client-a']['mcdata'].get('protect_payload') else 40
        shell('client-a', f'head -c {octets} /dev/urandom | base64 | head -c {octets} > /tmp/{name}')
        digest = shell('client-a', f'sha256sum /tmp/{name}').split()[0]
        before = [entry['message_id'] for entry in status('client-a').get('mcdata_files_sent') or []]
        command('client-a', f'fd-send completed {ids["client-b"]} /tmp/{name}')
        wait(
            'SP-08 an FD request over HTTP is accepted with 202',
            lambda: (
                lambda sent, last: (
                    sent
                    and sent[-1]['message_id'] not in before
                    and last.get('message_id') == sent[-1]['message_id']
                    and last.get('status') == 202
                )
            )(status('client-a').get('mcdata_files_sent') or [], status('client-a').get('mcdata_fd_last_result') or {}),
        )
        file_message = status('client-a')['mcdata_files_sent'][-1]['message_id']
        wait(
            'SP-08 client-b downloads the file',
            lambda: any(
                entry.get('name') == name and entry.get('state') == 'downloaded'
                for entry in status('client-b').get('mcdata_files') or []
            ),
        )
        check(
            'SP-08 the file is identical',
            shell('client-b', f'sha256sum /artifacts/client-b/downloads/{name}').split()[0] == digest,
        )
        wait(
            'SP-08 the FD notifications return to client-a',
            lambda: (
                {
                    entry['type']
                    for entry in notifications('client-a', file_message, 'mcdata_file_notifications')
                    if 'type' in entry
                }
                >= {ACCEPTED, COMPLETED}
            ),
        )

        # The media plane MCData signalling goes from the client to the controlling server, which holds no CSK of a
        # peer's user: with CSK-protected signalling it is not exercised on split servers (docs/LIMITATIONS.md).
        if sealed:
            observations['media_plane'] = 'not run: CSK-protected MCData signalling on split servers'
        else:
            # SP-09 SDS over the media plane (TS 24.282 clause 9.2.3): the INVITE relayed by both participating servers.
            text = unique('media')
            earlier = (status('client-a').get('mcdata_media_result') or {}).get('message_id')
            command('client-a', f'sds-media {ids["client-b"]} {text}')
            wait(
                'SP-09 the media plane SDS session is accepted with 200 through the participating servers',
                lambda: (lambda media: media.get('message_id') not in (None, earlier) and media.get('status') == 200)(
                    status('client-a').get('mcdata_media_result') or {}
                ),
            )
            wait(
                'SP-09 client-b receives it over MSRP from client-a',
                lambda: any(
                    any(payload.get('text') == text for payload in entry.get('payloads', []))
                    and entry.get('from') == ids['client-a']
                    for entry in status('client-b').get('mcdata_media_received') or []
                ),
            )
            wait(
                'SP-09 the sessions end and the relayed dialogs with them',
                lambda: (
                    not status('client-a').get('mcdata_media_session')
                    and not status('client-b').get('mcdata_media_session')
                    and not status('mcdata-part-1').get('dialog_relays')
                    and not status('mcdata-part-2').get('dialog_relays')
                ),
                40,
            )

            # SP-10 FD over the media plane (TS 24.282 clause 10.2.5).
            shell('client-a', 'head -c 200 /dev/urandom | base64 | head -c 200 > /tmp/split-media.bin')
            command('client-a', f'fd-media mandatory completed {ids["client-b"]} /tmp/split-media.bin')
            wait(
                'SP-10 client-b receives the file over MSRP with its hash verified',
                lambda: any(
                    entry.get('name') == 'split-media.bin'
                    and entry.get('state') == 'received'
                    and entry.get('hash_verified')
                    for entry in status('client-b').get('mcdata_media_files') or []
                ),
                40,
            )

        # SP-11 TS 24.282 clause 21.3.1: each user's copies stay with its participating server.
        reply = control('client-a', 'enable all-private all-group')
        check('SP-11 client-a enables storage at its participating server', reply['status'] == 200)
        reply = control('client-b', f'enable private={ids["client-a"]}')
        check('SP-11 client-b enables storage of its communications with client-a', reply['status'] == 200)
        bases = {role: deposited(role) for role in SERVERS}
        send('client-a', f'sds {ids["client-b"]} {unique("stored")}', label='SP-11 a stored one-to-one SDS is 202')
        wait(
            'SP-11 the sender\'s copy is deposited by mcdata-part-1 and the recipient\'s by mcdata-part-2',
            lambda: (
                deposited('mcdata-part-1') >= bases['mcdata-part-1'] + 1
                and deposited('mcdata-part-2') >= bases['mcdata-part-2'] + 1
            ),
        )
        check('SP-11 the controlling server deposits nothing', deposited('mcdata-server') == bases['mcdata-server'])

        # SP-12 the requests between the servers, as each logs them.
        relayed = server_events('mcdata-part-1', ['mcdata_relayed_to_controller'])
        peer = server_events('mcdata-server', ['mcdata_peer_request'])
        terminating = server_events('mcdata-part-2', ['mcdata_relayed_to_client'])
        media = server_events('mcdata-part-1', ['mcdata_media_relayed'])
        observations['between_servers'] = dict(
            relayed=len(relayed), peer_requests=len(peer), terminating=len(terminating), media=len(media)
        )
        check(
            'SP-12 mcdata-part-1 passed its users\' requests to mcdata-server',
            any(
                entry.get('user_id') == ids['client-a'] and entry.get('server') == 'mcdata-server' for entry in relayed
            ),
        )
        check(
            'SP-12 mcdata-server took them as requests of mcdata-part-1\'s users',
            any(entry.get('user_id') == ids['client-a'] and entry.get('server') == 'mcdata-part-1' for entry in peer),
        )
        check(
            'SP-12 mcdata-part-2 delivered the controlling server\'s requests to client-b',
            any(entry.get('user_id') == ids['client-b'] for entry in terminating),
        )
        check(
            'SP-12 the media plane sessions were relayed by the participating server',
            sealed or any(entry.get('direction') == 'originating' for entry in media),
        )

        # SP-13 TS 24.282 clause 21.3.1 for the communications over the media plane, whose MSRP media go to the
        # controlling server: it hands each user's copy to the participating server of that user, which deposits it.
        if not sealed:
            bases = {role: deposited(role) for role in SERVERS}
            text = unique('stored-media')
            command('client-a', f'sds-media {ids["client-b"]} {text}')
            wait(
                'SP-13 an SDS over the media plane: the sender\'s copy is deposited by mcdata-part-1 and the '
                'recipient\'s by mcdata-part-2',
                lambda: (
                    deposited('mcdata-part-1') >= bases['mcdata-part-1'] + 1
                    and deposited('mcdata-part-2') >= bases['mcdata-part-2'] + 1
                ),
            )
            shell('client-a', 'head -c 300 /dev/urandom | base64 | head -c 300 > /tmp/split-stored.bin')
            command('client-a', f'fd-media mandatory {ids["client-b"]} /tmp/split-stored.bin')
            wait(
                'SP-13 a file over the media plane: both copies are deposited by the participating servers',
                lambda: (
                    deposited('mcdata-part-1') >= bases['mcdata-part-1'] + 2
                    and deposited('mcdata-part-2') >= bases['mcdata-part-2'] + 2
                ),
                40,
            )
            check('SP-13 the controlling server deposits nothing', deposited('mcdata-server') == bases['mcdata-server'])
            handed = server_events('mcdata-server', ['mcdata_msgstore_copy_handed_over'])
            taken = {
                role: server_events(role, ['mcdata_msgstore_copy_received'])
                for role in ('mcdata-part-1', 'mcdata-part-2')
            }
            stored = {
                role: server_events(role, ['mcdata_msgstore_deposit']) for role in ('mcdata-part-1', 'mcdata-part-2')
            }
            observations['media_plane_copies'] = dict(
                handed_over=len(handed), received={role: len(entries) for role, entries in taken.items()}
            )
            check(
                'SP-13 the controlling server handed the outgoing copies to mcdata-part-1 and the incoming ones to '
                'mcdata-part-2',
                all(
                    any(
                        entry.get('user_id') == ids[role]
                        and entry.get('server') == SERVING[role]
                        and entry.get('direction') == direction
                        and entry.get('request_type') == kind
                        for entry in handed
                    )
                    for role, direction in (('client-a', 'Out'), ('client-b', 'In'))
                    for kind in ('one-to-one-sds', 'one-to-one-fd')
                ),
            )
            check(
                'SP-13 each participating server took the copies of its own user and deposited them',
                all(
                    any(
                        entry.get('user_id') == ids[role] and entry.get('request_type') == kind
                        for entry in taken[SERVING[role]]
                    )
                    and any(
                        entry.get('user_id') == ids[role]
                        and entry.get('request_type') == kind
                        and entry.get('parts') == 2
                        for entry in stored[SERVING[role]]
                    )
                    for role in ('client-a', 'client-b')
                    for kind in ('one-to-one-sds', 'one-to-one-fd')
                ),
            )

        # SP-14 TS 24.282 clauses 22.2.2.2.3, 22.2.2.2.6, 22.2.2.2.7 and 22.2.2.3.3 to 22.2.2.3.5: a participating
        # server passes its user's functional alias status changes on to the controlling server, which owns the
        # aliases and decides; the client learns each outcome from its participating server's NOTIFY.
        domain = group.split('@', 1)[1]
        front_desk, patrol_car, incident_commander = (
            f'sip:{name}.fa@{domain}' for name in ('front-desk', 'patrol-car-12', 'incident-commander')
        )

        # ------------------------------------------------------------------------------
        # The functional aliases the controlling server holds, with the users that activated them.
        def aliases():
            return status('mcdata-server').get('functional_aliases') or {}

        # ------------------------------------------------------------------------------
        # The status of the role's entry for the alias at its participating server (clause 22.2.2.2.2), or None.
        def served(role, alias):
            entries = status(SERVING[role]).get('served_functional_aliases') or {}
            return (entries.get(ids[role]) or {}).get(alias)

        # ------------------------------------------------------------------------------
        # Run a functional alias command and wait for its answer and the outcome of the alias in the NOTIFY.
        def fa(role, text, outcome):
            command(role, text)
            alias = text.split()[2]
            wait(
                f'SP-14 {role}: {text} -> 200, {outcome}',
                lambda: (
                    (status(role).get('mcdata_fa_last_result') or {}).get('status') == 200
                    and (status(role).get('mcdata_fa_last_result') or {}).get('action') == text.split()[1]
                    and ((status(role).get('mcdata_fa_last_result') or {}).get('outcomes') or {}).get(alias) == outcome
                ),
            )

        fa('client-a', f'mcdata-fa activate {front_desk}', 'activated')
        wait(
            'SP-14 the controlling server holds the activation and the participating server\'s entry is activated',
            lambda: aliases().get(front_desk) == [ids['client-a']] and served('client-a', front_desk) == 'activated',
        )
        check(
            'SP-14 mcdata-part-1 passed the activation on and subscribed to its user\'s status for the alias',
            any(
                entry.get('user_id') == ids['client-a'] and entry.get('alias') == front_desk and entry.get('activation')
                for entry in server_events('mcdata-part-1', ['mcdata_functional_alias_onward_publish'])
            )
            and any(
                entry.get('user_id') == ids['client-a'] and entry.get('alias') == front_desk
                for entry in server_events('mcdata-part-1', ['mcdata_functional_alias_owner_subscribed'])
            ),
        )
        check(
            'SP-14 mcdata-server activated it for mcdata-part-1 and notified that server',
            any(
                entry.get('user_id') == ids['client-a'] and entry.get('server') == 'mcdata-part-1'
                for entry in server_events('mcdata-server', ['mcdata_functional_alias_activated'])
            )
            and any(
                entry.get('user_id') == ids['client-a'] and entry.get('alias') == front_desk and entry.get('active')
                for entry in server_events('mcdata-server', ['mcdata_functional_alias_peer_notified'])
            ),
        )
        # Clause 22.2.2.3.3 step 5 at the owning server (403), offered by the participating server (clause 3.1).
        fa('client-b', f'mcdata-fa activate {front_desk}', 'take-over-possible')
        # The servers' status files are written apart from the NOTIFY to the client: waited for, not read at once.
        wait(
            'SP-14 beyond the limit the owning server refuses and the other participating server offers the take-over',
            lambda: aliases().get(front_desk) == [ids['client-a']] and served('client-b', front_desk) is None,
        )
        fa('client-b', f'mcdata-fa takeover {front_desk}', 'activated')
        wait(
            'SP-14 a take-over through the other participating server replaces the holder at the owning server',
            lambda: aliases().get(front_desk) == [ids['client-b']] and served('client-b', front_desk) == 'activated',
        )
        wait(
            'SP-14 the previous holder is told by its participating server that it no longer holds the alias',
            lambda: (
                front_desk not in status('client-a').get('mcdata_functional_aliases', [front_desk])
                and served('client-a', front_desk) is None
            ),
        )
        fa('client-c', f'mcdata-fa activate {front_desk}', 'refused')  # step 4a: outside <mcdata-user-list>
        fa('client-c', f'mcdata-fa activate sip:nobody.fa@{domain}', 'refused')  # step 4: no such alias
        wait(
            'SP-14 a refused activation leaves no entry at either server',
            lambda: aliases().get(front_desk) == [ids['client-b']] and served('client-c', front_desk) is None,
        )
        fa('client-c', f'mcdata-fa activate {patrol_car}', 'activated')
        fa('client-d', f'mcdata-fa activate {patrol_car}', 'activated')
        wait(
            'SP-14 users of both participating servers hold patrol-car-12 at the owning server',
            lambda: aliases().get(patrol_car) == [ids['client-c'], ids['client-d']],
        )

        # SP-15 an SDS to a functional alias through the servers (TS 24.282 clause 9.2.2.4.2 step 5b-ii): the
        # controlling server knows the activations and answers 300; the new request reaches the selected user.
        # With payloads protected end to end the client refuses a first request to an alias itself: no PCK target
        # exists before the resolution (docs/LIMITATIONS.md).
        payload_protected = bool(configs['client-a']['mcdata'].get('protect_payload'))
        if payload_protected:
            observations['alias_targets'] = 'not run: payloads protected end to end'
        else:
            text = unique('to-patrol')
            before = [record['message_id'] for record in status('client-c').get('mcdata_sent') or []]
            command('client-c', f'sds-fa {patrol_car} {text}')
            wait(
                'SP-15 the SDS to the alias is redirected with 300 by the controlling server',
                lambda: any(
                    record['status'] == 300 and record['message_id'] not in before
                    for record in status('client-c').get('mcdata_sent') or []
                ),
            )
            wait(
                'SP-15 the user that activated the alias on the other participating server receives it, naming the alias',
                lambda: (
                    inbox('client-d', text)
                    and inbox('client-d', text)[0]['called_functional_alias'] == patrol_car
                    and inbox('client-d', text)[0]['from'] == ids['client-c']
                ),
            )
            send(
                'client-c',
                f'sds-fa {incident_commander} {unique("nobody")}',
                403,
                '145',
                'SP-15 an alias nobody has activated is still refused with 145',
            )
        # Clause 9.2.2.3.1 step 12A at the participating server: the sender's alias is presented only while activated.
        command('client-b', f'mcdata-fa use {front_desk}')
        text = unique('from-desk')
        send('client-b', f'sds {ids["client-a"]} {text}', label='SP-15 an SDS from the holder of front-desk is 202')
        wait(
            'SP-15 the recipient sees the sender\'s activated functional alias',
            lambda: inbox('client-a', text) and inbox('client-a', text)[0]['functional_alias'] == front_desk,
        )
        command('client-a', f'mcdata-fa use {front_desk}')  # client-a lost front-desk to client-b
        text = unique('stale-desk')
        send('client-a', f'sds {ids["client-b"]} {text}', label='SP-15 an SDS from the former holder is 202')
        wait(
            'SP-15 an alias the sender no longer holds is not presented',
            lambda: inbox('client-b', text) and inbox('client-b', text)[0]['functional_alias'] == '',
        )

        # SP-16 FD over HTTP to a functional alias (TS 24.282 clause 10.2.4.4.1).
        if not payload_protected:
            name = f'alias-{secrets.token_hex(3)}.txt'
            shell('client-c', f'head -c {octets} /dev/urandom | base64 | head -c {octets} > /tmp/{name}')
            digest = shell('client-c', f'sha256sum /tmp/{name}').split()[0]
            command('client-c', f'fd-send completed fa={patrol_car} /tmp/{name}')
            wait(
                'SP-16 the FD request to the alias is redirected with 300 and the file reaches the selected user',
                lambda: (
                    lambda sent: (
                        [entry['status'] for entry in sent][-2:] == [300, 202]
                        and sent[-1]['target'] == ids['client-d']
                        and any(
                            entry.get('name') == name and entry.get('state') == 'downloaded'
                            for entry in status('client-d').get('mcdata_files') or []
                        )
                    )
                )([entry for entry in status('client-c').get('mcdata_files_sent') or [] if entry.get('name') == name]),
                40,
            )
            check(
                'SP-16 the file delivered through the alias is identical',
                shell('client-d', f'sha256sum /artifacts/client-d/downloads/{name}').split()[0] == digest,
            )

        # SP-17 an IP connectivity session to a functional alias (TS 24.282 clause 20.4.2 step 5a1); not with
        # CSK-protected signalling, as the other communications over the media plane.
        if not sealed:
            command('client-a', f'ipcon fa={front_desk}')
            wait(
                'SP-17 the IP connectivity session to the alias reaches the user that activated it',
                lambda: (
                    (status('client-a').get('mcdata_ipconn') or {}).get('state') == 'open'
                    and (status('client-a').get('mcdata_ipconn') or {}).get('selected') == ids['client-b']
                    and (status('client-b').get('mcdata_ipconn') or {}).get('state') == 'open'
                ),
                40,
            )
            check(
                'SP-17 the called client learns the alias it was reached through',
                (status('client-b').get('mcdata_ipconn') or {}).get('called_alias') == front_desk,
            )
            command('client-b', 'ipcon close')
            wait(
                'SP-17 the session is released',
                lambda: all(
                    (status(role).get('mcdata_ipconn') or {}).get('state') != 'open'
                    for role in ('client-a', 'client-b')
                )
                and not status('mcdata-server').get('ipconn_sessions'),
                30,
            )

        # SP-18 deactivation (TS 24.282 clause 22.2.2.2.6 step 5, clause 22.2.2.3.3 step 11).
        fa('client-c', f'mcdata-fa deactivate {patrol_car}', 'deactivated')
        wait(
            'SP-18 a deactivation reaches the owning server and removes the participating server\'s entry',
            lambda: aliases().get(patrol_car) == [ids['client-d']] and served('client-c', patrol_car) is None,
        )
        fa('client-d', f'mcdata-fa deactivate {patrol_car}', 'deactivated')
        fa('client-b', f'mcdata-fa deactivate {front_desk}', 'deactivated')
        wait(
            'SP-18 no activation is left at the owning server and no entry at the participating servers',
            lambda: (
                not aliases()
                and not status('mcdata-part-1').get('served_functional_aliases')
                and not status('mcdata-part-2').get('served_functional_aliases')
            ),
        )
        observations['functional_aliases'] = dict(
            onward={
                role: len(server_events(role, ['mcdata_functional_alias_onward_publish']))
                for role in ('mcdata-part-1', 'mcdata-part-2')
            },
            refused=len(server_events('mcdata-server', ['mcdata_functional_alias_rejected'])),
            notified=len(server_events('mcdata-server', ['mcdata_functional_alias_peer_notified'])),
        )
        result['passed'] = True
    except (AssertionError, KeyError, IndexError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        result['error'] = f'{type(exc).__name__}: {exc}'
    result['status'] = snapshot()
    output = args.artifacts / 'integration/mcdata-split-results.json'
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({key: value for key, value in result.items() if key != 'status'}, indent=2))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
