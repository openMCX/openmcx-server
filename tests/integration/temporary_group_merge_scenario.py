#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Exercise temporary group calls through the non-controlling MCPTT function of a constituent group.

The lab (prepare-prearranged-test.py --regroup --temporary-merge --floor-queue) has two controlling functions:
mcptt-server controls north (client-a, client-b) and the temporary groups; mcptt-south controls south (client-c,
client-d). A call on a temporary group of north and south is controlled by mcptt-server, which invites the members of
north itself and sends an INVITE to mcptt-south for south (TS 24.379 clause 10.1.1.4.1.2); mcptt-south acts as the
non-controlling function of south (clause 10.1.1.5): it starts a call of south for the temporary group session (clause
10.1.1.5.2.2), or joins the call of south in progress to it (clause 10.1.1.5.2.3), reporting the current speaker in a
SIP INFO request with an application/vnd.3gpp.mcptt-floor-request+xml body (clause 6.3.4.1.3) that the controlling
function caches in 'G: Initialising' (TS 24.380 clause 6.3.4.8.3). It relays the floor control of south's clients with
Track Info fields (TS 24.380 clause 6.5) and their media; the floor requests queued in a joined call go to the
controlling function when the call is joined (clause 6.5.2.3.3). When the temporary group is torn down the joined call
of south goes on with its own floor control (TS 24.380 clause 6.5.4.16), and a call started for it is released.

Check IDs match tests/mcptt/TEMPORARY_GROUP_TEST.md.

Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19).
"""

import argparse
import json
from pathlib import Path
import subprocess
import time
import wave

from lab_wait import holds

ROOT = Path(__file__).resolve().parents[2]


# ------------------------------------------------------------------------------
def repeat_pcm(source, destination, seconds=60):
    """Extend a 16-kHz mono speech fixture to the given length, so that its talker holds the floor meanwhile."""
    with wave.open(str(source), 'rb') as audio:
        pcm = audio.readframes(audio.getnframes())
    required = seconds * 16000 * 2
    destination.parent.mkdir(parents=True, exist_ok=True)
    with wave.open(str(destination), 'wb') as audio:
        audio.setnchannels(1)
        audio.setsampwidth(2)
        audio.setframerate(16000)
        audio.writeframes((pcm * ((required + len(pcm) - 1) // len(pcm)))[:required])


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
    ack_tgi = f'sip:{group_user}-temp-ack@{domain}'
    south_tgi = f'sip:{group_user}-temp-south@{domain}'
    peril_tgi = f'sip:{group_user}-temp-peril@{domain}'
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
    def state(role):
        """The role's call state."""
        return status(role).get('call_state')

    # ------------------------------------------------------------------------------
    def call_on(server, group):
        """The server's call on group, or an empty dict."""
        value = status(server).get('sessions') or []
        calls = list(value.values()) if isinstance(value, dict) else value
        return next((call for call in calls if call.get('group_id') == group), {})

    # ------------------------------------------------------------------------------
    def affiliations(server, user):
        """The groups the server holds user affiliated to."""
        return (status(server).get('affiliations') or {}).get(user) or []

    # ------------------------------------------------------------------------------
    def snapshot():
        """The call fields of every client and the calls and regroups of both controlling servers."""
        keys = (
            'group_id',
            'affiliated',
            'call_state',
            'session_uri',
            'talking',
            'floor_state',
            'queue_position',
            'pending_floor_confirmation',
            'last_call_failure',
        )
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
    def reselect_north(step):
        """The members of north select north again (the regroup notice of a temporary group reaches the users
        affiliated to its constituent groups)."""
        for role in ('client-a', 'client-b'):
            command(role, f'group {north}')
        wait(
            f'{step} the members of north select north again',
            lambda: all(status(role).get('affiliated') and status(role).get('group_id') == north for role in roles[:2]),
            40,
        )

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
        # Carol holds the floor until it is revoked at the merge.
        repeat_pcm(args.artifacts / 'speech/bravo.wav', args.artifacts / 'speech/merge-hold.wav')
        command('client-c', 'ptt /artifacts/speech/merge-hold.wav')
        wait(
            'TM-03 carol talks in the call of south',
            lambda: status('client-c').get('talking')
            and call_on('mcptt-south', south).get('floor_owner') == ids['client-c'],
            20,
        )
        command('client-d', 'ptt /artifacts/speech/bravo.wav')
        wait(
            'TM-03 dave\'s Floor Request waits in the active floor request queue of the call of south',
            lambda: status('client-d').get('floor_state') == 'Queued'
            and status('client-d').get('queue_position') == 1
            and not status('client-d').get('talking'),
            20,
        )
        dave_queue_info = status('client-d').get('floor_queue_info_received', 0)
        before = {role: received(role) for role in ('client-b', 'client-c', 'client-d')}
        # The initiator holds the floor until released below, while the queue of south is moved.
        command('client-a', 'call implicit=/artifacts/speech/merge-hold.wav')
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
        # TS 24.380 clauses 6.5.2.3.2 and 6.5.2.3.3 steps 2 and 3: dave's queued request goes to mcptt-server as a Floor
        # Request through mcptt-south and waits in its passive floor request queue; mcptt-server queues it behind the
        # initiator and dave is told his place in the queue of the temporary group session.
        wait(
            'TM-03 mcptt-south moves the active floor request queue to the controlling function (TS 24.380 clause '
            '6.5.2.3.3 steps 2 and 3)',
            lambda: any(
                entry.get('users') == [ids['client-d']] and entry.get('floor_requests') == 1
                for entry in events('mcptt-south', ['non_controlling_queue_moved'])
            )
            and nc_call().get('passive_queue') == [ids['client-d']]
            and status('client-d').get('floor_queue_info_received', 0) > dave_queue_info
            and status('client-d').get('floor_state') == 'Queued'
            and status('client-d').get('queue_position') == 1,
            30,
        )
        merged = events('mcptt-south', ['non_controlling_merged'])
        observations['merged'] = merged
        check(
            'TM-03 mcptt-south kept dave\'s queued request at the switch and stopped TNG3 (TS 24.379 clause 6.3.3.5)',
            any(
                entry.get('active_queue') == [ids['client-d']] and entry.get('group_call_timer') == 'stopped'
                for entry in merged
            ),
        )
        command('client-a', 'release')
        wait('TM-03 the initiator releases the floor', lambda: not status('client-a').get('talking'), 30)
        wait(
            'TM-03 the floor goes to south for dave\'s moved request, which awaits his confirmation',
            lambda: call_on(controller, merge_tgi).get('floor_owner') == south
            and link(merge_tgi).get('talker') == ids['client-d']
            and status('client-d').get('pending_floor_confirmation'),
            20,
        )
        before = {role: received(role) for role in ('client-a', 'client-b')}
        command('client-d', 'floor-confirm')
        wait(
            'TM-03 a member of the joined call takes the floor of the temporary group session and north hears it',
            lambda: (
                call_on(controller, merge_tgi).get('floor_owner') == south
                and status('client-d').get('talking')
                and all(received(role) >= before[role] + 50 for role in before)
            ),
            30,
        )
        # Carol asks while dave talks: mcptt-server holds the floor for south already, so her request waits behind
        # dave's on the link (local policy) and is passed on when he releases.
        carol_queue_info = status('client-c').get('floor_queue_info_received', 0)
        command('client-c', 'ptt /artifacts/speech/bravo.wav')
        wait(
            'TM-03 carol\'s request waits behind dave\'s at mcptt-server, which tells her her place',
            lambda: status('client-c').get('floor_state') == 'Queued'
            and status('client-c').get('floor_queue_info_received', 0) > carol_queue_info
            and link(merge_tgi).get('waiting') == [ids['client-c']],
            20,
        )
        wait(
            'TM-03 once dave releases, the floor goes to south for carol',
            lambda: link(merge_tgi).get('talker') == ids['client-c']
            and not link(merge_tgi).get('waiting')
            and status('client-c').get('pending_floor_confirmation'),
            30,
        )
        command('client-c', 'floor-confirm')
        wait(
            'TM-03 carol talks to north',
            lambda: status('client-c').get('talking') and call_on(controller, merge_tgi).get('floor_owner') == south,
            20,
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
            'TM-04 mcptt-south splits the call (non_controlling_split) and starts TNG3 again (TS 24.379 clause 6.3.3.5)',
            any(
                entry.get('temporary_group_id') == merge_tgi and entry.get('group_call_timer') == 'started'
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

        # TM-05 the acknowledged call through the non-controlling function: client-c is the <on-network-required>
        # member of south, client-b that of the temporary group (TNG1 runs at mcptt-server).
        wait('TM-05 no client is in a call', lambda: all(state(role) == 'idle' for role in roles), 40)
        # The members of north still select the temporary group of TM-03, which is gone: they affiliate to north again,
        # so that the regroup notice of the next temporary group reaches them.
        reselect_north('TM-05')
        answer = xcap('client-a', f'temporary-create temp-ack {ack_tgi} {north},{south}')
        check('TM-05 a temporary group of north and south is formed', answer.get('status') == 200)
        wait('TM-05 both functions hold it', lambda: formed(ack_tgi), 30)
        for role in ('client-a', 'client-b'):
            command(role, f'group {ack_tgi}')
        wait(
            'TM-05 the members of north use the temporary group',
            lambda: all(
                status(role).get('group_id') == ack_tgi and status(role).get('affiliated')
                for role in ('client-a', 'client-b')
            ),
            40,
        )
        # Both required members answer by hand, so that the indication of mcptt-south is there before client-b's answer.
        for role in ('client-b', 'client-c'):
            command(role, 'answer-mode manual')
        time.sleep(1.5)  # their settings PUBLISH reaches the server
        indicated = len(events('mcptt-south', ['non_controlling_required_indicated']))
        started = time.monotonic()
        command('client-a', 'call')
        wait(
            'TM-05 client-d has answered, the required members client-b and client-c ring',
            lambda: state('client-d') == 'active' and state('client-b') == 'ringing' and state('client-c') == 'ringing',
            20,
        )
        wait(
            'TM-05 the indication of required group members has reached mcptt-server',
            lambda: any(
                entry.get('group_id') == south and entry.get('awaited') is True
                for entry in events(controller, ['non_controlling_required'])
            ),
            10,
        )
        command('client-b', 'answer')
        wait('TM-05 client-b has answered', lambda: state('client-b') == 'active', 10)
        time.sleep(1.0)
        check(
            'TM-05 mcptt-south sent a SIP 183 (Session Progress) with <required> (TS 24.379 clause 10.1.1.5.2.2 '
            'step 10) and mcptt-server awaits its 200 (OK) while TNG1 runs (clause 10.1.1.4.2)',
            len(events('mcptt-south', ['non_controlling_required_indicated'])) == indicated + 1
            and any(
                entry.get('group_id') == south and entry.get('awaited') is True
                for entry in events(controller, ['non_controlling_required'])
            ),
        )
        check(
            'TM-05 client-a is not answered although every client mcptt-server invited has answered',
            state('client-a') == 'calling' and not link(ack_tgi).get('active') and time.monotonic() - started < 7.5,  # TNG1 of mcptt-south, 8 s, has not expired
        )
        command('client-c', 'answer')
        wait('TM-05 client-a is answered once client-c has', lambda: all(state(role) == 'active' for role in roles), 20)
        elapsed = time.monotonic() - started
        observations['TM-05 acknowledged'] = dict(
            answer_after_s=round(elapsed, 2), acknowledged_call=status('client-a').get('acknowledged_call')
        )
        ended = events('mcptt-south', ['acknowledged_call_timer_ended'])
        check(
            'TM-05 mcptt-south answered when its required member did, before its TNG1 expired; no warning 111',
            elapsed < 8
            and bool(ended)
            and ended[-1].get('outcome') == 'acknowledged'
            and not (status('client-a').get('acknowledged_call') or {}).get('proceeded_without_required'),
        )
        command('client-a', 'hangup')
        wait(
            'TM-05 the call ends everywhere',
            lambda: all(state(role) == 'idle' for role in roles) and not call_on('mcptt-south', south),
            40,
        )
        # The required member of south does not answer: mcptt-south proceeds at the expiry of its TNG1 with warning
        # 111 (local policy, clause 10.1.1.5.2.2 NOTE 4), which mcptt-server passes on to the originator.
        started = time.monotonic()
        command('client-a', 'call')
        wait(
            'TM-05 client-c rings again and does not answer',
            lambda: state('client-c') == 'ringing' and state('client-b') == 'ringing',
            20,
        )
        wait(
            'TM-05 the indication of required group members has reached mcptt-server again',
            lambda: len(events(controller, ['non_controlling_required'])) >= 2,
            10,
        )
        command('client-b', 'answer')
        wait('TM-05 client-a is answered', lambda: state('client-a') == 'active', 20)
        elapsed = time.monotonic() - started
        observations['TM-05 proceeded'] = dict(answer_after_s=round(elapsed, 2))
        ended = events('mcptt-south', ['acknowledged_call_timer_ended'])
        check(
            'TM-05 mcptt-south answered at the expiry of its TNG1 (8 s), client-c missing',
            7.5 <= elapsed <= 12
            and ended[-1].get('outcome') == 'proceed'
            and ended[-1].get('expired') is True
            and ended[-1].get('missing') == [ids['client-c']],
        )
        wait(
            'TM-05 warning 111 reaches client-a: the call proceeded without all required group members',
            lambda: (status('client-a').get('acknowledged_call') or {}).get('proceeded_without_required'),
            10,
        )
        command('client-c', 'reject')
        command('client-a', 'hangup')
        wait(
            'TM-05 the call ends everywhere',
            lambda: all(state(role) == 'idle' for role in roles) and not call_on('mcptt-south', south),
            40,
        )
        for role in ('client-b', 'client-c'):
            command(role, 'answer-mode auto')
        time.sleep(1.5)
        answer = xcap('client-a', 'temporary-delete temp-ack')
        check('TM-05 the temporary group is torn down', answer.get('status') == 200)
        wait(
            'TM-05 the constituent groups are free',
            lambda: not (status('mcptt-south').get('regrouped_groups') or {})
            and not (status(controller).get('regrouped_groups') or {}),
            30,
        )

        reselect_north('TM-06')

        # TM-06 a member of south places the call on a temporary group: it goes through mcptt-south, the
        # non-controlling function of south (TS 24.379 clause 10.1.1.5.5), which asks mcptt-server.
        answer = xcap('client-a', f'temporary-create temp-south {south_tgi} {north},{south}')
        check('TM-06 a temporary group of north and south is formed', answer.get('status') == 200)
        wait('TM-06 both functions hold it', lambda: formed(south_tgi), 30)
        for role in ('client-a', 'client-b', 'client-c'):
            command(role, f'group {south_tgi}')
        # Client-c uses the temporary group and stays affiliated to south, the group it places the call from.
        command('client-c', f'monitor {south}')
        wait(
            'TM-06 the members of north and client-c use the temporary group',
            lambda: all(
                status(role).get('group_id') == south_tgi and status(role).get('affiliated')
                for role in ('client-a', 'client-b', 'client-c')
            ),
            40,
        )
        wait(
            'TM-06 client-c is still affiliated to south at mcptt-south',
            lambda: south in affiliations('mcptt-south', ids['client-c']),
            30,
        )
        fanned = len(events(controller, ['non_controlling_invited']))
        command('client-c', 'call')
        wait(
            'TM-06 the call of client-c joins south at mcptt-south and north at mcptt-server',
            lambda: (
                all(state(role) == 'active' for role in roles)
                and link(south_tgi).get('active')
                and nc_call().get('temporary_group_id') == south_tgi
                and nc_call().get('originated') is True
            ),
            40,
        )
        originated = events('mcptt-south', ['non_controlling_call_originated', 'non_controlling_origin_answered'])
        check(
            'TM-06 mcptt-south sends the INVITE to the controlling function and answers client-c after its 200 (OK) '
            '(TS 24.379 clause 10.1.1.5.5)',
            any(
                entry.get('event') == 'non_controlling_call_originated'
                and entry.get('user_id') == ids['client-c']
                and entry.get('temporary_group_id') == south_tgi
                and entry.get('required') is True
                for entry in originated
            )
            and any(entry.get('event') == 'non_controlling_origin_answered' for entry in originated),
        )
        created = events(controller, ['constituent_call_created'])
        check(
            'TM-06 mcptt-server creates the temporary group session for south and does not invite south back '
            '(clause 10.1.1.4.2 step 14 f))',
            any(
                entry.get('group_id') == south
                and entry.get('temporary_group_id') == south_tgi
                and entry.get('user_id') == ids['client-c']
                for entry in created
            )
            and len(events(controller, ['non_controlling_invited'])) == fanned
            and call_on(controller, south_tgi).get('initiator') == ids['client-c'],
        )
        before = {role: received(role) for role in ('client-a', 'client-b', 'client-d')}
        command('client-c', 'ptt /artifacts/speech/bravo.wav')
        wait(
            'TM-06 client-c is granted the floor of the temporary group session through mcptt-south and is heard',
            lambda: (
                call_on(controller, south_tgi).get('floor_owner') == south
                and link(south_tgi).get('talker') == ids['client-c']
                and all(received(role) >= before[role] + 50 for role in before)
            ),
            30,
        )
        wait('TM-06 released', lambda: not call_on(controller, south_tgi).get('floor_owner'), 30)
        before = {role: received(role) for role in ('client-b', 'client-c', 'client-d')}
        command('client-a', 'ptt /artifacts/speech/alpha.wav')
        wait(
            'TM-06 a member of north talks and south hears it',
            lambda: (
                call_on(controller, south_tgi).get('floor_owner') == ids['client-a']
                and all(received(role) >= before[role] + 50 for role in before)
            ),
            30,
        )
        wait('TM-06 released', lambda: not status('client-a').get('talking'), 30)
        # The clients of south leave: mcptt-south ends its leg, and with it the session it asked for.
        command('client-c', 'hangup')
        command('client-d', 'hangup')
        wait(
            'TM-06 the temporary group session ends when the clients of south have left it',
            lambda: (
                all(state(role) == 'idle' for role in roles)
                and not call_on('mcptt-south', south)
                and not call_on(controller, south_tgi)
            ),
            40,
        )
        answer = xcap('client-a', 'temporary-delete temp-south')
        check('TM-06 the temporary group is torn down', answer.get('status') == 200)
        wait(
            'TM-06 the constituent groups are free',
            lambda: not (status('mcptt-south').get('regrouped_groups') or {})
            and not (status(controller).get('regrouped_groups') or {}),
            30,
        )
        command('client-c', 'monitor none')
        for role in roles:
            command(role, f'group {north if role in ("client-a", "client-b") else south}')
        wait(
            'TM-06 every client selects its own group again',
            lambda: all(
                status(role).get('affiliated')
                and status(role).get('group_id') == (north if role in ('client-a', 'client-b') else south)
                for role in roles
            ),
            40,
        )

        # TM-07 a constituent group in an emergency call state is not joined (clause 10.1.1.5.2.3 step 2A).
        command('client-c', 'call emergency')
        wait(
            'TM-07 an emergency call of south is in progress at mcptt-south',
            lambda: state('client-c') == 'active'
            and state('client-d') == 'active'
            and call_on('mcptt-south', south).get('priority') == 'emergency',
            40,
        )
        south_session = status('client-c').get('session_uri')
        answer = xcap('client-a', f'temporary-create temp-peril {peril_tgi} {north},{south}')
        check('TM-07 a temporary group of north and south is formed meanwhile', answer.get('status') == 200)
        wait('TM-07 both functions hold it', lambda: formed(peril_tgi), 30)
        for role in ('client-a', 'client-b'):
            command(role, f'group {peril_tgi}')
        wait(
            'TM-07 the members of north use the temporary group',
            lambda: all(
                status(role).get('group_id') == peril_tgi and status(role).get('affiliated')
                for role in ('client-a', 'client-b')
            ),
            40,
        )
        refused = len(events('mcptt-south', ['non_controlling_refused']))
        command('client-a', 'call')
        wait(
            'TM-07 the call on the temporary group joins the members of north',
            lambda: state('client-a') == 'active' and state('client-b') == 'active',
            40,
        )
        wait(
            'TM-07 mcptt-south refuses to join the emergency call of south: 403 with warning 166',
            lambda: len(events('mcptt-south', ['non_controlling_refused'])) == refused + 1
            and any(
                entry.get('user_id') == south and entry.get('status') == 403
                for entry in events(controller, ['participant_left'])
            ),
            20,
        )
        check(
            'TM-07 the emergency call of south goes on by itself, under its own floor control',
            state('client-c') == 'active'
            and state('client-d') == 'active'
            and call_on('mcptt-south', south).get('session_uri') == south_session
            and call_on('mcptt-south', south).get('priority') == 'emergency'
            and not nc_call()
            and not link(peril_tgi),
        )
        command('client-a', 'hangup')
        command('client-c', 'hangup')
        wait(
            'TM-07 both calls end',
            lambda: all(state(role) == 'idle' for role in roles) and not call_on('mcptt-south', south),
            40,
        )
        command('client-c', 'emergency off')
        wait(
            'TM-07 south leaves the emergency state',
            lambda: ((status('mcptt-south').get('group_priority') or {}).get(south) or {}).get('priority', 'normal')
            == 'normal',
            30,
        )

        # TM-07 an imminent peril, then an emergency call on the temporary group reaches south with its indication.
        for kind in ('imminent', 'emergency'):
            command('client-a', f'call {kind}')
            wait(
                f'TM-07 the {kind} call joins north directly and south through mcptt-south',
                lambda: (
                    all(state(role) == 'active' for role in roles)
                    and link(peril_tgi).get('active')
                    and nc_call().get('temporary_group_id') == peril_tgi
                ),
                40,
            )
            wait(
                f'TM-07 the call is an {kind} call at both functions and at the clients of south (TS 24.379 clauses '
                '10.1.1.4.1.2 and 6.3.4.1.2 step 6)',
                lambda: (
                    call_on(controller, peril_tgi).get('priority') == kind
                    and call_on('mcptt-south', south).get('priority') == kind
                    and all(status(role).get('priority') == kind for role in ('client-c', 'client-d'))
                ),
                20,
            )
            check(
                f'TM-07 the INVITE to mcptt-south carried the {kind} state; south\'s own state is not changed',
                events(controller, ['non_controlling_invited'])[-1].get('priority') == kind
                and events('mcptt-south', ['non_controlling_call_created'])[-1].get('priority') == kind
                and ((status('mcptt-south').get('group_priority') or {}).get(south) or {}).get('priority', 'normal')
                == 'normal',
            )
            if kind == 'imminent':
                command('client-a', 'imminent off')
                wait(
                    'TM-07 the imminent peril state is cancelled at mcptt-server',
                    lambda: call_on(controller, peril_tgi).get('priority') == 'normal',
                    20,
                )
            command('client-a', 'hangup')
            wait(
                f'TM-07 the {kind} call ends everywhere',
                lambda: all(state(role) == 'idle' for role in roles) and not call_on('mcptt-south', south),
                40,
            )
            if kind == 'emergency':
                command('client-a', 'emergency off')
                wait(
                    'TM-07 the temporary group leaves the emergency state',
                    lambda: ((status(controller).get('group_priority') or {}).get(peril_tgi) or {}).get(
                        'priority', 'normal'
                    )
                    == 'normal',
                    30,
                )
        answer = xcap('client-a', 'temporary-delete temp-peril')
        check('TM-07 the temporary group is torn down', answer.get('status') == 200)
        wait(
            'TM-07 the constituent groups are free',
            lambda: not (status('mcptt-south').get('regrouped_groups') or {})
            and not (status(controller).get('regrouped_groups') or {}),
            30,
        )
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
