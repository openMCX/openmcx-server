#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""Exercise temporary group calls through the non-controlling MCPTT function of a constituent group.

The lab (prepare-prearranged-test.py --regroup --temporary-merge) has two controlling functions: mcptt-server controls
north (client-a, client-b) and the temporary groups; mcptt-south controls south (client-c, client-d). A call on a
temporary group of north and south is controlled by mcptt-server, which invites the members of north itself and sends
an INVITE to mcptt-south for south (TS 24.379 clause 10.1.1.4.1.2); mcptt-south acts as the non-controlling function
of south (clause 10.1.1.5): it starts a call of south for the temporary group session (clause 10.1.1.5.2.2), or joins
the call of south in progress to it (clause 10.1.1.5.2.3), reporting the current speaker in a SIP INFO request with an
application/vnd.3gpp.mcptt-floor-request+xml body (clause 6.3.4.1.3) that the controlling function caches in 'G:
Initialising' (TS 24.380 clause 6.3.4.8.3). It relays the floor control of south's clients with Track Info fields
(TS 24.380 clause 6.5) and their media. When the temporary group is torn down the joined call of south goes on with
its own floor control (TS 24.380 clause 6.5.4.16), and a call started for it is released.

Check IDs match tests/mcptt/TEMPORARY_GROUP_TEST.md.

Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19).
"""

import argparse
import json
from pathlib import Path
import subprocess
import time

from lab_wait import holds

ROOT = Path(__file__).resolve().parents[2]


# ------------------------------------------------------------------------------
def main():
    """Run the checks TM-01 to TM-04 and write integration/temporary-group-merge.json."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--project', default='openmcx-temporary-merge')
    args = parser.parse_args()
    if args.project == 'openmcx':
        parser.error('this scenario requires a separate test project')
    cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', args.project, '-f', str(args.compose.resolve())]
    roles = ['client-a', 'client-b', 'client-c', 'client-d']
    generated = args.compose.resolve().parent / 'generated'
    configs = {role: json.loads((generated / f'{role}.json').read_text()) for role in roles}
    ids = {role: configs[role]['mcptt']['user_id'] for role in roles}
    north = configs['client-a']['mcptt']['group_id']
    south = configs['client-c']['mcptt']['group_id']
    domain = north.split('@', 1)[1]
    group_user = north.split(':', 1)[1].split('-north@', 1)[0]
    new_tgi = f'sip:{group_user}-temp-new@{domain}'
    merge_tgi = f'sip:{group_user}-temp-merge@{domain}'
    # The controlling function of north and the temporary groups: mcptt-server, or the controlling server of a split
    # lab (the one that is not mcptt-south and does not only participate).
    controller = 'mcptt-server'
    checks, observations = [], {}
    result = dict(scenario='mcptt-temporary-group-merge', passed=False, checks=checks, observations=observations)

    # ------------------------------------------------------------------------------
    def status(role):
        """The role's status.json, or an empty dict while it is missing or half written."""
        try:
            return json.loads((args.artifacts / role / 'status.json').read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    # ------------------------------------------------------------------------------
    def call_on(server, group):
        """The server's call on group, or an empty dict."""
        value = status(server).get('sessions') or []
        calls = list(value.values()) if isinstance(value, dict) else value
        return next((call for call in calls if call.get('group_id') == group), {})

    # ------------------------------------------------------------------------------
    def snapshot():
        """The call fields of every client and the calls and regroups of both controlling servers."""
        keys = ('group_id', 'affiliated', 'call_state', 'session_uri', 'talking', 'floor_state', 'last_call_failure')
        found = {role: {key: status(role).get(key) for key in keys} for role in roles}
        for server in (controller, 'mcptt-south'):
            found[server] = {key: status(server).get(key) for key in ('sessions', 'regroups', 'regrouped_groups')}
        return found

    # ------------------------------------------------------------------------------
    def command(role, text):
        """Run one mcx-client command in the role's container and return its output."""
        run = subprocess.run(
            cli + ['exec', '-T', role, 'mcx-client', '--config', f'/config/{role}.json', '--command', text],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if run.returncode:
            raise RuntimeError(f'{role} {text}: {run.stderr.strip() or run.stdout.strip()}')
        return run.stdout

    # ------------------------------------------------------------------------------
    def wait(label, predicate, timeout=25):
        """Poll predicate every 50 ms until it holds (record label) or timeout seconds pass (raise)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                checks.append(label)
                print(label, flush=True)
                return
            time.sleep(0.05)
        raise AssertionError(label + ' timed out: ' + json.dumps(snapshot())[:6000])

    # ------------------------------------------------------------------------------
    def check(label, condition):
        """Record label if condition holds, else raise with a snapshot."""
        if not condition:
            raise AssertionError(label + ': ' + json.dumps(snapshot())[:6000])
        checks.append(label)
        print(label, flush=True)

    # ------------------------------------------------------------------------------
    def xcap(role, text):
        """Send an XCAP command from role and return the client's next XCAP answer (status and body)."""
        before = (status(role).get('xcap_last') or {}).get('seq', 0)
        command(role, text)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            last = status(role).get('xcap_last') or {}
            if last.get('seq', 0) > before:
                return last
            time.sleep(0.05)
        raise AssertionError(f'{role} {text}: no XCAP answer')

    # ------------------------------------------------------------------------------
    def events(server, names):
        """The server's JSON log entries whose 'event' is one of names, in log order."""
        run = subprocess.run(
            cli + ['logs', '--no-color', '--no-log-prefix', server], capture_output=True, text=True, timeout=30
        )
        found = []
        for line in run.stdout.splitlines():
            start = line.find('{"')
            try:
                entry = json.loads(line[start:]) if start >= 0 else {}
            except json.JSONDecodeError:
                continue
            if entry.get('event') in names:
                found.append(entry)
        return found

    # ------------------------------------------------------------------------------
    def formed(tgi):
        """Both functions hold the temporary group: mcptt-server as its controlling function, mcptt-south as the
        function of south, which it marks regrouped."""
        held = (status(controller).get('regroups') or {}).get(tgi) or {}
        south_held = (status('mcptt-south').get('regroups') or {}).get(tgi) or {}
        return (
            held.get('controlling')
            and held.get('temporary')
            and south_held.get('temporary')
            and not south_held.get('controlling')
            and (status('mcptt-south').get('regrouped_groups') or {}).get(south) == tgi
            and (status(controller).get('regrouped_groups') or {}).get(north) == tgi
        )

    # ------------------------------------------------------------------------------
    def received(role):
        """The RTP packets the role has received."""
        return status(role).get('received_packets', 0)

    # ------------------------------------------------------------------------------
    def nc_call():
        """mcptt-south's call on south as the non-controlling function, or an empty dict."""
        return call_on('mcptt-south', south).get('non_controlling') or {}

    # ------------------------------------------------------------------------------
    def link(tgi):
        """The controlling function's view of south in the call on tgi."""
        return (call_on(controller, tgi).get('non_controlling_groups') or {}).get(south) or {}

    try:
        wait(
            'TM-01 four clients authorised and affiliated to their own constituent group',
            lambda: all(status(role).get('authorized') and status(role).get('affiliated') for role in roles),
            90,
        )

        # TM-02 a new call on a temporary group reaches south through its non-controlling function.
        answer = xcap('client-a', f'temporary-create temp-new {new_tgi} {north},{south}')
        check('TM-02 the temporary group of north and south is formed', answer.get('status') == 200)
        wait('TM-02 mcptt-server controls it and mcptt-south holds south in it', lambda: formed(new_tgi), 30)
        # The members of south stay affiliated to south: the function controlling south invites its affiliated
        # members (TS 24.379 clause 10.1.1.5.2.2 step 9); its members' affiliations to the temporary group would be
        # known only at the controlling function of the temporary group.
        for role in ('client-a', 'client-b'):
            command(role, f'group {new_tgi}')
        wait(
            'TM-02 the members of north use the temporary group, those of south stay on south',
            lambda: all(
                status(role).get('group_id') == new_tgi and status(role).get('affiliated')
                for role in ('client-a', 'client-b')
            )
            and all(status(role).get('group_id') == south for role in ('client-c', 'client-d')),
            40,
        )
        command('client-a', 'call')
        wait(
            'TM-02 the call joins north directly and south through mcptt-south (TS 24.379 clause 10.1.1.4.1.2)',
            lambda: (
                all(status(role).get('call_state') == 'active' for role in roles)
                and link(new_tgi).get('active')
                and nc_call().get('temporary_group_id') == new_tgi
                and nc_call().get('merged') is False
            ),
            40,
        )
        invited = events(controller, ['non_controlling_invited', 'call_fanout'])
        check(
            'TM-02 mcptt-server sends one INVITE to mcptt-south for south and invites no member of south itself',
            any(entry.get('event') == 'non_controlling_invited' and entry.get('group_id') == south for entry in invited)
            and not any(
                entry.get('event') == 'call_fanout' and entry.get('user_id') in (ids['client-c'], ids['client-d'])
                for entry in invited
            ),
        )
        check(
            'TM-02 mcptt-south starts the call of south for it (TS 24.379 clause 10.1.1.5.2.2)',
            any(
                entry.get('temporary_group_id') == new_tgi
                for entry in events('mcptt-south', ['non_controlling_call_created'])
            ),
        )
        # TS 24.380 clause 6.5.4.2: carol's Floor Request reaches the floor control server through mcptt-south.
        before = {role: received(role) for role in ('client-a', 'client-b', 'client-d')}
        command('client-c', 'ptt /artifacts/speech/bravo.wav')
        wait(
            'TM-02 a member of south is granted the floor of the temporary group session through mcptt-south',
            lambda: (
                status('client-c').get('talking')
                and call_on(controller, new_tgi).get('floor_owner') == south
                and link(new_tgi).get('talker') == ids['client-c']
                and nc_call().get('talker') == ids['client-c']
            ),
            20,
        )
        wait(
            'TM-02 its speech reaches the members of north and the other member of south',
            lambda: all(received(role) >= before[role] + 50 for role in before),
            20,
        )
        wait(
            'TM-02 the floor is released',
            lambda: not status('client-c').get('talking') and not call_on(controller, new_tgi).get('floor_owner'),
            30,
        )
        before = {role: received(role) for role in ('client-b', 'client-c', 'client-d')}
        command('client-a', 'ptt /artifacts/speech/alpha.wav')
        wait(
            'TM-02 the initiator talks and the members of south hear it through mcptt-south',
            lambda: (
                call_on(controller, new_tgi).get('floor_owner') == ids['client-a']
                and all(received(role) >= before[role] + 50 for role in before)
            ),
            30,
        )
        wait('TM-02 released', lambda: not status('client-a').get('talking'), 30)
        answer = xcap('client-a', 'temporary-delete temp-new')
        check('TM-02 the temporary group is torn down', answer.get('status') == 200)
        wait(
            'TM-02 the call ends everywhere: the call mcptt-south started for it is released (clause 10.1.1.5.2.4)',
            lambda: (
                all(status(role).get('call_state') != 'active' for role in roles)
                and not call_on('mcptt-south', south)
                and not call_on(controller, new_tgi)
            ),
            40,
        )
        wait(
            'TM-02 the constituent groups are free',
            lambda: not (status('mcptt-south').get('regrouped_groups') or {})
            and not (status(controller).get('regrouped_groups') or {}),
            30,
        )

        # TM-03 a call of south in progress is joined to the temporary group session.
        for role in ('client-a', 'client-b'):
            command(role, f'group {north}')
        wait(
            'TM-03 the members of north select north again',
            lambda: all(status(role).get('affiliated') and status(role).get('group_id') == north for role in roles[:2]),
            40,
        )
        command('client-c', 'call')
        wait(
            'TM-03 a call of south is in progress at mcptt-south',
            lambda: status('client-c').get('call_state') == 'active'
            and status('client-d').get('call_state') == 'active'
            and call_on('mcptt-south', south),
            40,
        )
        south_session = status('client-c').get('session_uri')
        answer = xcap('client-a', f'temporary-create temp-merge {merge_tgi} {north},{south}')
        check('TM-03 a temporary group of north and south is formed meanwhile', answer.get('status') == 200)
        wait('TM-03 both functions hold it; the call of south goes on', lambda: formed(merge_tgi), 30)
        check(
            'TM-03 the call of south is still in progress, under its own floor control',
            status('client-c').get('call_state') == 'active'
            and call_on('mcptt-south', south).get('session_uri') == south_session
            and not nc_call(),
        )
        for role in ('client-a', 'client-b'):
            command(role, f'group {merge_tgi}')
        wait(
            'TM-03 the members of north use the temporary group',
            lambda: all(
                status(role).get('group_id') == merge_tgi and status(role).get('affiliated')
                for role in ('client-a', 'client-b')
            ),
            40,
        )
        command('client-c', 'ptt /artifacts/speech/bravo.wav')
        wait(
            'TM-03 carol talks in the call of south',
            lambda: status('client-c').get('talking')
            and call_on('mcptt-south', south).get('floor_owner') == ids['client-c'],
            20,
        )
        before = {role: received(role) for role in ('client-b', 'client-c', 'client-d')}
        command('client-a', 'call implicit=/artifacts/speech/alpha.wav')
        wait(
            'TM-03 the call of south is joined to the temporary group session (TS 24.379 clause 10.1.1.5.2.3)',
            lambda: (
                status('client-a').get('call_state') == 'active'
                and status('client-b').get('call_state') == 'active'
                and link(merge_tgi).get('active')
                and nc_call().get('temporary_group_id') == merge_tgi
                and nc_call().get('merged') is True
            ),
            40,
        )
        merged = events('mcptt-south', ['non_controlling_merged', 'constituent_floor_request_sent'])
        check(
            'TM-03 mcptt-south answers "floor-taken" and reports carol in a SIP INFO request (clause 6.3.4.1.3)',
            any(
                entry.get('event') == 'non_controlling_merged' and entry.get('floor_state') == 'floor-taken'
                for entry in merged
            )
            and any(
                entry.get('event') == 'constituent_floor_request_sent' and entry.get('user_id') == ids['client-c']
                for entry in merged
            ),
        )
        log = events(controller, ['constituent_floor_request', 'floor_initialised'])
        observations['controlling_floor_log'] = log
        cached = [entry for entry in log if entry.get('event') == 'constituent_floor_request']
        closed = [entry for entry in log if entry.get('event') == 'floor_initialised']
        check(
            'TM-03 mcptt-server caches the floor request of south in G: Initialising (TS 24.380 clause 6.3.4.8.3) and '
            'leaves it after with the initiator granted, on equal priority (clause 6.3.4.8.4 step 1)',
            any(entry.get('user_id') == ids['client-c'] and entry.get('initialising') is True for entry in cached)
            and closed
            and closed[-1].get('owner') == ids['client-a'],
        )
        wait(
            'TM-03 carol\'s floor is revoked through mcptt-south and the initiator talks to both groups',
            lambda: (
                not status('client-c').get('talking')
                and call_on(controller, merge_tgi).get('floor_owner') == ids['client-a']
                and all(received(role) >= before[role] + 50 for role in before)
            ),
            30,
        )
        check(
            'TM-03 carol and dave stay in the same call of south (no new INVITE)',
            status('client-c').get('session_uri') == south_session
            and status('client-d').get('session_uri') == south_session
            and status('client-c').get('call_state') == 'active',
        )
        wait('TM-03 the initiator releases the floor', lambda: not status('client-a').get('talking'), 30)
        before = {role: received(role) for role in ('client-a', 'client-b')}
        command('client-d', 'ptt /artifacts/speech/bravo.wav')
        wait(
            'TM-03 a member of the joined call takes the floor of the temporary group session and north hears it',
            lambda: (
                call_on(controller, merge_tgi).get('floor_owner') == south
                and link(merge_tgi).get('talker') == ids['client-d']
                and all(received(role) >= before[role] + 50 for role in before)
            ),
            30,
        )
        wait('TM-03 released', lambda: not call_on(controller, merge_tgi).get('floor_owner'), 30)

        # TM-04 the temporary group ends: the call of south goes on with its own floor control.
        answer = xcap('client-a', 'temporary-delete temp-merge')
        check('TM-04 the temporary group is torn down', answer.get('status') == 200)
        wait(
            'TM-04 the call on the temporary group ends for north, the call of south goes on (clause 10.1.1.5.2.4)',
            lambda: (
                status('client-a').get('call_state') != 'active'
                and status('client-b').get('call_state') != 'active'
                and status('client-c').get('call_state') == 'active'
                and status('client-d').get('call_state') == 'active'
                and call_on('mcptt-south', south)
                and not nc_call()
            ),
            40,
        )
        check(
            'TM-04 mcptt-south splits the call (non_controlling_split)',
            any(
                entry.get('temporary_group_id') == merge_tgi
                for entry in events('mcptt-south', ['non_controlling_split'])
            ),
        )
        command('client-c', 'ptt /artifacts/speech/bravo.wav')
        wait(
            'TM-04 the call of south has its own floor control again',
            lambda: call_on('mcptt-south', south).get('floor_owner') == ids['client-c'],
            30,
        )
        wait('TM-04 released', lambda: not status('client-c').get('talking'), 30)
        command('client-c', 'hangup')
        command('client-d', 'hangup')
        wait('TM-04 the call of south ends', lambda: not call_on('mcptt-south', south), 40)
        result['passed'] = True
    except (AssertionError, RuntimeError, subprocess.SubprocessError) as error:
        result['error'] = str(error)
        print(str(error)[:3000], flush=True)
    finally:
        out = args.artifacts / 'integration'
        out.mkdir(parents=True, exist_ok=True)
        (out / 'temporary-group-merge.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(scenario=result['scenario'], passed=result['passed'], checks=len(checks))))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
