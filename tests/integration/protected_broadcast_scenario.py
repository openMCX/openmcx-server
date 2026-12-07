#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""Protected broadcast hierarchy calls (TS 33.180 clauses 7.3.4 and 7.3.5): the speech of a group-broadcast and of a
user-broadcast group call is SRTP under the GMK of the broadcast group itself, converted per clause 7.4.2. The
receivers are reached through their selected group (<associated-group-id>, TS 23.379 clause 10.6.2.5.2) and hold no
key of the broadcast group beforehand: each learns of the group from the invitation, subscribes to its <GKTPs> (TS
24.481 clause 6.3.13.2.1), answers once the GMK is installed and decrypts the speech. The GMS gives a group-broadcast
group's GMK to the members of its subordinate groups (TS 33.180 clause 7.3.1, TS 23.379 clause 10.6.2.5.2.1).

Run against a fixture prepared with --broadcast --protected. Check IDs PB-01 to PB-05 match
tests/mcptt/BROADCAST_CALL_TEST.md.

Specifications: TS 33.180 V19.4.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19), TS 23.379 V19.11.0 (Rel-19).
"""

import argparse
import json
from pathlib import Path
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]


# ------------------------------------------------------------------------------
def main():
    """Run the checks PB-01 to PB-05 and write integration/protected-broadcast-results.json."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--project', default='openmcx-protected-broadcast')
    args = parser.parse_args()
    cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', args.project, '-f', str(args.compose.resolve())]
    roles = ['client-a', 'client-b', 'client-c', 'client-d']
    generated = args.compose.resolve().parent / 'generated'
    ids = {client: json.loads((generated / f'{client}.json').read_text())['mcptt']['user_id'] for client in roles}
    site = json.loads((generated / 'site.json').read_text())
    groups = {item.get('type', 'prearranged'): item['id'] for item in site['groups']}
    first, second = site['groups'][0]['id'], site['groups'][1]['id']
    everyone, users = groups['group-broadcast'], groups['user-broadcast']
    checks, observations = [], {}
    result = dict(scenario='protected-broadcast', passed=False, checks=checks, observations=observations)

    # ------------------------------------------------------------------------------
    def status(role):
        """The role's status.json from the artifacts, or {} while it is missing or half written."""
        try:
            return json.loads((args.artifacts / role / 'status.json').read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    # ------------------------------------------------------------------------------
    def snapshot():
        """The call and key state of every client, for a timed-out check's message."""
        keys = (
            'group_id',
            'call_state',
            'call_type',
            'call_group',
            'broadcast_key_groups',
            'received_packets',
            'media_rejected_packets',
            'protected_ready',
            'last_error',
        )
        return {client: {key: status(client).get(key) for key in keys} for client in roles}

    # ------------------------------------------------------------------------------
    def command(role, text):
        """Run one mcx-client command in the role's container; a failure raises RuntimeError."""
        run = subprocess.run(
            cli + ['exec', '-T', role, 'mcx-client', '--config', f'/config/{role}.json', '--command', text],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if run.returncode:
            raise RuntimeError(f'{role} {text}: {run.stderr.strip() or run.stdout.strip()}')

    # ------------------------------------------------------------------------------
    def wait(label, predicate, timeout=15):
        """Poll the predicate until it holds, then record the label as a passed check; raise on timeout."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                checks.append(label)
                print(label, flush=True)
                return
            time.sleep(0.1)
        raise AssertionError(label + ' timed out: ' + json.dumps(snapshot()))

    # ------------------------------------------------------------------------------
    def check(label, condition, detail=None):
        """Record the label as passed if the condition holds, else fail with the detail."""
        if not condition:
            raise AssertionError(f'{label}: {detail if detail is not None else json.dumps(snapshot())}')
        checks.append(label)
        print(label, flush=True)

    # ------------------------------------------------------------------------------
    def events(role, name, *needles):
        """The log lines of the role's container with the event name and every needle."""
        run = subprocess.run(cli + ['logs', '--no-color', role], capture_output=True, text=True, timeout=60)
        return [
            line
            for line in run.stdout.splitlines()
            if f'"{name}"' in line and all(needle in line for needle in needles)
        ]

    # ------------------------------------------------------------------------------
    def sessions():
        """The server's call sessions as a list."""
        value = status('mcptt-server').get('sessions', [])
        return list(value.values()) if isinstance(value, dict) else value

    # ------------------------------------------------------------------------------
    def session_of(group):
        """The server's session of the group, or None."""
        return next((call for call in sessions() if call.get('group_id') == group), None)

    # ------------------------------------------------------------------------------
    def idle():
        """Every client idle and the server holding no session."""
        return all(status(client).get('call_state') == 'idle' for client in roles) and not sessions()

    # ------------------------------------------------------------------------------
    def select_all(assignment):
        """Move each role to its group of the assignment and wait until all are affiliated there with its GMK."""
        for client, group in assignment.items():
            if status(client).get('group_id') != group:
                command(client, 'group ' + group)
        wait(
            'affiliations for '
            + ', '.join(f'{client}={group.split("@")[0].split(":")[1]}' for client, group in assignment.items()),
            lambda: all(
                status(client).get('affiliated')
                and status(client).get('group_id') == group
                and status(client).get('protected_ready')
                for client, group in assignment.items()
            ),
            30,
        )

    # ------------------------------------------------------------------------------
    def hierarchy_active(group, initiator, wanted):
        """A protected broadcast session on the group, started by the initiator, whose participants are the wanted
        users, each active in a broadcast call on the group."""
        current = session_of(group)
        return (
            current is not None
            and current.get('call_type') == 'broadcast'
            and current.get('initiator') == ids[initiator]
            and set(current.get('participants', [])) == {ids[client] for client in wanted}
            and all(
                status(client).get('call_state') == 'active' and status(client).get('call_type') == 'broadcast'
                for client in wanted
            )
        )

    # ------------------------------------------------------------------------------
    def broadcast(label, group, initiator, receivers, speech):
        """The initiator's protected broadcast on the group reaches the receivers, none of which held the group's
        GMK; each obtains it, answers and decrypts the initiator's speech; the call ends with the transmission."""
        before = {client: status(client) for client in receivers}
        for client in receivers:
            check(
                f'{label} {client} holds no GMK of the broadcast group before the call',
                group not in (before[client].get('broadcast_key_groups') or [])
                and before[client].get('group_id') != group,
            )
        command(initiator, 'call broadcast')
        wait(
            f'{label} every receiver answers the protected broadcast once it holds the broadcast group\'s GMK',
            lambda: hierarchy_active(group, initiator, [initiator] + receivers),
            30,
        )
        for client in receivers:
            state = status(client)
            check(
                f'{label} {client} is in the call on the broadcast group, through its own group',
                state.get('call_group') == group and state.get('group_id') != group,
            )
            check(
                f'{label} {client} subscribed to the broadcast group\'s GMK on the invitation',
                group in (state.get('broadcast_key_groups') or []),
            )
        command(initiator, f'ptt /artifacts/speech/{speech}')
        wait(
            f'{label} every receiver decrypts the broadcast speech (SRTP under the broadcast group\'s GMK)',
            lambda: all(
                status(client).get('received_packets', 0) >= before[client].get('received_packets', 0) + 100
                for client in receivers
            ),
            25,
        )
        check(
            f'{label} no receiver rejected a media packet',
            all(
                status(client).get('media_rejected_packets', 0) == before[client].get('media_rejected_packets', 0)
                for client in receivers
            ),
        )
        wait(f'{label} broadcast released at the end of transmission', idle, 25)
        for client in receivers:
            waited = events(client, 'broadcast_call_waiting_for_key', group)
            installed = events(client, 'group_key_installed', group)
            ended = events(client, 'broadcast_call_key_wait_ended', group)
            observations[f'{label}_{client}'] = dict(waited=len(waited), installed=len(installed), ended=ended[-1:])
            check(
                f'{label} {client} logged the wait, the installed GMK of the broadcast group and the 200',
                waited and installed and ended and '"installed":true' in ended[-1] and '"status":200' in ended[-1],
                observations[f'{label}_{client}'],
            )

    try:
        # PB-01: the lab is protected; every client holds its selected group's GMK.
        wait(
            'PB-01 four clients authorised and affiliated with their group\'s GMK',
            lambda: all(
                status(client).get('authorized')
                and status(client).get('affiliated')
                and status(client).get('protected_media')
                and status(client).get('protected_ready')
                for client in roles
            ),
            120,
        )
        wait('PB-01 fixture initially idle', idle)
        for name in ['alpha.wav', 'bravo.wav']:
            assert (args.artifacts / 'speech' / name).is_file(), 'missing speech fixture ' + name

        # PB-02 TS 33.180 clause 7.3.5: a group-broadcast call; the subordinate groups' members get its GMK.
        select_all({'client-a': everyone, 'client-b': first, 'client-c': second, 'client-d': second})
        broadcast('PB-02', everyone, 'client-a', ['client-b', 'client-c', 'client-d'], 'alpha.wav')

        # PB-03: a later call on the same broadcast group is keyed with the GMK already held (the subscription kept).
        before = {client: len(events(client, 'broadcast_call_waiting_for_key', everyone)) for client in ['client-c']}
        command('client-a', 'call broadcast')
        wait(
            'PB-03 a second group-broadcast call reaches the receivers',
            lambda: hierarchy_active(everyone, 'client-a', roles),
            20,
        )
        check(
            'PB-03 client-c answered at once with the GMK it kept',
            len(events('client-c', 'broadcast_call_waiting_for_key', everyone)) == before['client-c'],
        )
        command('client-a', 'hangup')
        wait('PB-03 released', idle, 25)

        # PB-04 TS 33.180 clause 7.3.4: a user-broadcast call; its users get the GMK of the user-broadcast group.
        select_all({'client-a': first, 'client-b': users, 'client-c': second, 'client-d': second})
        broadcast('PB-04', users, 'client-b', ['client-c', 'client-d'], 'bravo.wav')

        # PB-05: the server ended no leg for want of a key.
        log = subprocess.run(cli + ['logs', '--no-color', 'mcptt-server'], capture_output=True, text=True).stdout
        check('PB-05 the server ended no protected leg', '"protected_leg_ended"' not in log)
        result['passed'] = True
    except (AssertionError, KeyError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        result['error'] = str(exc)
    result['status'] = snapshot()
    output = args.artifacts / 'integration/protected-broadcast-results.json'
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({field: content for field, content in result.items() if field != 'status'}, indent=2))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
