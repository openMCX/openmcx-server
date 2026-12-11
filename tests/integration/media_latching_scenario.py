#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""A client whose SDP address cannot be reached, as behind a NAT, in a prearranged group call.

The lab is prepared with --unreachable-client: client-b offers and answers with the media address 192.0.2.10 (RFC
5737, routed nowhere) while its packets come from its own address, and sends keepalives (RFC 6263 sections 4.3 and
4.6). TS 24.380 sends media and floor control to the SDP address; the MCPTT server's option media.latching (RFC 4961,
symmetric RTP) has it learn the address from the client's packets instead.

With --media-latching (the server's media.latching true):
  - client-a calls the group; client-b and client-c join;
  - the server latches client-b's floor control channel and speech stream to client-b's own address (its
    media_latched events name the stream, the latched address and the SDP address), and client-c's, whose SDP address
    is its own, to that same address;
  - client-a talks: client-b receives the Floor Taken and the speech; then client-b talks: its Floor Request is taken
    from the latched address, it is granted, and client-a and client-c receive its speech;
  - a packet from another address does not move the latch: the server keeps the latched address to the end.
Without it (media.latching false, the default): the server refuses client-b's SDP answer, whose address is not the
authenticated client's (sdp_rejected), client-b is not in the call, and client-a and client-c go on without it: speech
from client-a reaches client-c, none reaches client-b, and the server sends nothing to 192.0.2.10.

The addresses of the roles go to the results file, for verify_media_latching.py (the capture at the server).

Specifications: RFC 4961, RFC 6263, RFC 5737, TS 24.380 V19.2.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19).
"""

import argparse
import json
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
UNREACHABLE = '192.0.2.10'


# ------------------------------------------------------------------------------
def main():
    """Run the case of the lab's media.latching setting; write the results."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--project', default='openmcx-prearranged')
    args = parser.parse_args()
    cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', args.project, '-f', str(args.compose.resolve())]
    roles = ['client-a', 'client-b', 'client-c', 'client-d']
    generated = args.compose.resolve().parent / 'generated'
    configs = {role: json.loads((generated / f'{role}.json').read_text()) for role in roles}
    server_config = json.loads((generated / 'mcptt-server.json').read_text())
    latching = server_config['media'].get('latching', False)
    users = {role: configs[role]['mcptt']['user_id'] for role in roles}
    checks = []

    # ------------------------------------------------------------------------------
    def status(role):
        """The status.json of a lab role, or {} while it has none."""
        try:
            return json.loads((args.artifacts / role / 'status.json').read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    # ------------------------------------------------------------------------------
    def command(role, text):
        """Send a command to a role's running mcx-client."""
        subprocess.run(
            cli + ['exec', '-T', role, 'mcx-client', '--config', f'/config/{role}.json', '--command', text],
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        )

    # ------------------------------------------------------------------------------
    def address(role):
        """The IPv4 address of a role's container in the lab network."""
        run = subprocess.run(
            cli
            + ['exec', '-T', role, 'python3', '-c', 'import socket; print(socket.gethostbyname(socket.gethostname()))'],
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        )
        return run.stdout.strip()

    # ------------------------------------------------------------------------------
    def events(role, name, *needles):
        """The JSON log lines of the role's container with the event name and every needle, decoded."""
        run = subprocess.run(cli + ['logs', '--no-color', role], capture_output=True, text=True, timeout=60)
        found = []
        for line in run.stdout.splitlines():
            if f'"{name}"' in line and all(needle in line for needle in needles) and '{' in line:
                try:
                    found.append(json.loads(line[line.index('{') :]))
                except json.JSONDecodeError:
                    pass
        return found

    # ------------------------------------------------------------------------------
    def wait(label, predicate, timeout=30):
        """Record label once predicate() holds; fail with every status on timeout."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                checks.append(label)
                return
            time.sleep(0.1)
        raise AssertionError(label + ': ' + json.dumps({role: status(role) for role in roles + ['mcptt-server']}))

    # ------------------------------------------------------------------------------
    def in_call(wanted):
        """Each wanted client is in an active call."""
        return all(status(role).get('call_state') == 'active' for role in wanted)

    # ------------------------------------------------------------------------------
    def received(role):
        """The speech packets a client has received."""
        return status(role).get('received_packets', 0)

    # ------------------------------------------------------------------------------
    def floor_owner():
        """The floor owner of the server's call, or None."""
        server = status('mcptt-server')
        sessions = server.get('sessions', [])
        sessions = list(sessions.values()) if isinstance(sessions, dict) else sessions
        owners = [session.get('floor_owner') for session in sessions if session.get('floor_owner')]
        return owners[0] if owners else server.get('floor_owner') or None

    # ------------------------------------------------------------------------------
    def latched(role, stream):
        """The server's media_latched events of a role's stream."""
        return [
            event
            for event in events('mcptt-server', 'media_latched', f'"{users[role]}"')
            if event.get('stream') == stream
        ]

    result = dict(scenario='media-latching', passed=False, checks=checks, latching=latching, unreachable=UNREACHABLE)
    try:
        assert configs['client-b']['media']['advertise'] == UNREACHABLE, 'lab not prepared with --unreachable-client'
        wait(
            'four clients authorized and affiliated',
            lambda: all(status(role).get('authorized') and status(role).get('affiliated') for role in roles),
            90,
        )
        result['addresses'] = {role: address(role) for role in ['mcptt-server', 'client-a', 'client-b', 'client-c']}
        own = result['addresses']['client-b']
        assert own != UNREACHABLE
        command('client-d', 'deaffiliate')
        wait('client-d deaffiliated', lambda: not status('client-d').get('affiliated'))
        for name in ['alpha.wav', 'bravo.wav']:
            assert (args.artifacts / 'speech' / name).is_file(), 'missing speech fixture ' + name
        command('client-a', 'call')
        if latching:
            wait(
                'call with the client at an unreachable SDP address',
                lambda: in_call(['client-a', 'client-b', 'client-c']),
            )
            # RFC 4961: the floor control channel latches on client-b's keepalive (RFC 6263 section 4.3), its speech
            # stream on its RTP keepalive (section 4.6), both to the address its packets come from.
            wait('floor control channel latched', lambda: latched('client-b', 'control'))
            wait(
                'speech stream latched by a keepalive, before the client has sent speech',
                lambda: latched('client-b', 'media'),
            )
            for stream in ['control', 'media']:
                event = latched('client-b', stream)[0]
                assert event['address'] == own and event['sdp_address'] == UNREACHABLE, f'{stream} latch: {event}'
            checks.append('latched to the address the packets come from, not to the SDP address')
            assert status('client-b').get('nat_keepalives_sent', 0) >= 1, 'client-b sent no keepalive'
            before = {role: received(role) for role in ['client-a', 'client-b', 'client-c']}
            command('client-a', 'ptt /artifacts/speech/alpha.wav')
            wait(
                'the client at the unreachable SDP address is told the talker (Floor Taken)',
                lambda: status('client-b').get('floor_owner') == users['client-a'],
            )
            wait(
                'speech reaches the client at the unreachable SDP address',
                lambda: all(received(role) >= before[role] + 50 for role in ['client-b', 'client-c']),
            )
            wait(
                'floor idle again',
                lambda: not status('client-a').get('talking') and not floor_owner(),
                60,
            )
            between = {role: received(role) for role in ['client-a', 'client-b', 'client-c']}
            result['received_from_client_a'] = {role: between[role] - before[role] for role in ['client-b', 'client-c']}
            assert (
                abs(result['received_from_client_a']['client-b'] - result['received_from_client_a']['client-c']) <= 5
            ), 'client-b did not receive the talk burst as client-c did: ' + json.dumps(
                result['received_from_client_a']
            )
            checks.append('it received the talk burst as the client at its own address did')
            command('client-b', 'ptt /artifacts/speech/bravo.wav')
            wait(
                'its Floor Request is taken from the latched address and granted',
                lambda: floor_owner() == users['client-b'] and status('client-b').get('talking'),
            )
            wait(
                'its speech reaches the other clients',
                lambda: all(received(role) >= between[role] + 50 for role in ['client-a', 'client-c']),
            )
            wait(
                'floor idle after its talk burst',
                lambda: not status('client-b').get('talking') and not floor_owner(),
                60,
            )
            result['received_from_client_b'] = {
                role: received(role) - between[role] for role in ['client-a', 'client-c']
            }
            # Once per negotiated SDP: one latch of each stream, to the same address, whatever came after.
            for stream in ['control', 'media']:
                found = latched('client-b', stream)
                assert len(found) == 1 and found[0]['address'] == own, f'{stream} latched again: {found}'
            checks.append('each stream latched once')
            # A client whose SDP address is its own latches to that address.
            reference = latched('client-c', 'control')
            assert (
                reference and reference[0]['address'] == reference[0]['sdp_address'] == result['addresses']['client-c']
            ), f'client-c latch: {reference}'
            checks.append('a client at its own SDP address latches to it')
            server = status('mcptt-server')
            result['server_counters'] = {
                key: server.get(key, 0)
                for key in [
                    'media_latched',
                    'media_keepalives',
                    'floor_keepalives',
                    'media_unlatched_dropped',
                    'media_forwarded',
                ]
            }
            assert server.get('media_latched', 0) >= 4 and server.get('floor_keepalives', 0) >= 1
        else:
            wait('call without the client at an unreachable SDP address', lambda: in_call(['client-a', 'client-c']))
            wait(
                'the server refuses the SDP whose address is not the authenticated client',
                lambda: (
                    events('mcptt-server', 'sdp_rejected') or events('mcptt-server', 'not the authenticated client')
                ),
            )
            wait('the refused client is not left in a call', lambda: status('client-b').get('call_state') != 'active')
            assert not events('mcptt-server', 'media_latched'), 'latched without media.latching'
            before = {role: received(role) for role in ['client-b', 'client-c']}
            command('client-a', 'ptt /artifacts/speech/alpha.wav')
            wait(
                'speech reaches the client at its own address', lambda: received('client-c') >= before['client-c'] + 50
            )
            wait(
                'floor idle again',
                lambda: not status('client-a').get('talking') and not floor_owner(),
                60,
            )
            assert received('client-b') == before['client-b'], 'client-b received speech without latching'
            assert users['client-b'] not in json.dumps(status('mcptt-server').get('participants', [])), (
                'client-b in the call'
            )
            checks.append('no speech to the refused client; the call goes on without it')
        command('client-a', 'hangup')
        wait('call released', lambda: all(status(role).get('call_state') == 'idle' for role in roles))
        result['passed'] = True
    except (AssertionError, KeyError, OSError, subprocess.SubprocessError) as exc:
        result['error'] = str(exc)[:4000]
    result['status'] = {role: status(role) for role in roles + ['mcptt-server']}
    output = args.artifacts / 'integration/media-latching-results.json'
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
