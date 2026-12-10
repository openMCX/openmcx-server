#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""Exercise MCVideo temporary group calls through the non-controlling MCVideo function of a constituent group.

The lab (prepare-prearranged-test.py --mcvideo --regroup --mcvideo-temporary-merge) has two controlling MCVideo
functions: mcvideo-server controls north (client-a, client-b) and the temporary groups; mcvideo-south controls south
(client-c, client-d). A call on a temporary group of north and south is controlled by mcvideo-server, which invites the
members of north itself and sends an INVITE to mcvideo-south for south (TS 24.281 clause 9.2.1.4.1.2); mcvideo-south
acts as the non-controlling function of south (clause 9.2.1.5): it starts a call of south for the temporary group
session (clause 9.2.1.5.2.2), or joins the call of south in progress to it (clause 9.2.1.5.2.3), reporting the current
transmitter in a SIP INFO request with an application/vnd.3gpp.mcvideo-transmission-request+xml body (clause
6.3.4.1.3) that the controlling function caches until the invited members answered (TS 24.380 clause 6.3.4.8.3 applied
to MCVideo: TS 24.581 has no such state). It relays the transmission control of south's clients with Track Info fields
(TS 24.581 clause 6.5) and their video; the Transmission Requests queued in a joined call move to the controlling
function (TS 24.581 clause 6.5.2.3.3), where the requests of other clients of south wait while one of them transmits or
is queued. When the temporary group is torn down the joined call of south goes on with
its own transmission control (TS 24.581 clause 6.5.2.3), and a call started for it is released.

Check IDs match tests/mcvideo/MCVIDEO_TEMPORARY_GROUP_TEST.md.

Specifications: TS 24.281 V19.6.0 (Rel-19), TS 24.581 V19.2.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19).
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
    """Run the checks MV-TM-01 to MV-TM-04 and write integration/mcvideo-temporary-group-merge.json."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--project', default='openmcx-mcvideo-temporary-merge')
    args = parser.parse_args()
    if args.project == 'openmcx':
        parser.error('this scenario requires a separate test project')
    cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', args.project, '-f', str(args.compose.resolve())]
    roles = ['client-a', 'client-b', 'client-c', 'client-d']
    generated = args.compose.resolve().parent / 'generated'
    configs = {role: json.loads((generated / f'{role}.json').read_text()) for role in roles}
    ids = {role: configs[role]['mcvideo']['user_id'] for role in roles}
    north = configs['client-a']['mcvideo']['group_id']
    south = configs['client-c']['mcvideo']['group_id']
    domain = north.split('@', 1)[1]
    group_user = north.split(':', 1)[1].split('-north@', 1)[0]
    new_tgi = f'sip:{group_user}-temp-new@{domain}'
    merge_tgi = f'sip:{group_user}-temp-merge@{domain}'
    # The controlling function of north and the temporary groups.
    controller = 'mcvideo-server'
    checks, observations = [], {}
    result = dict(scenario='mcvideo-temporary-group-merge', passed=False, checks=checks, observations=observations)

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
        keys = (
            'mcvideo_group',
            'mcvideo_affiliations',
            'mcvideo_call_state',
            'mcvideo_session_uri',
            'mcvideo_transmitting',
            'mcvideo_transmitter',
            'mcvideo_tc_state',
            'mcvideo_frames_received',
            'mcvideo_revocations',
            'mcvideo_reject_cause',
            'mcvideo_last_call',
        )
        found = {role: {key: status(role).get(key) for key in keys} for role in roles}
        for server in (controller, 'mcvideo-south'):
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
        """Both functions hold the temporary group: mcvideo-server as its controlling function, mcvideo-south as the
        function of south, which it marks
        regrouped."""
        held = (status(controller).get('regroups') or {}).get(tgi) or {}
        south_held = (status('mcvideo-south').get('regroups') or {}).get(tgi) or {}
        return (
            held.get('controlling')
            and held.get('temporary')
            and south_held.get('temporary')
            and not south_held.get('controlling')
            and (status('mcvideo-south').get('regrouped_groups') or {}).get(south) == tgi
            and (status(controller).get('regrouped_groups') or {}).get(north) == tgi
        )

    # ------------------------------------------------------------------------------
    def received(role):
        """The video frames the role has decoded."""
        return status(role).get('mcvideo_frames_received', 0)

    # ------------------------------------------------------------------------------
    def active(*names):
        """Every given role is in an active MCVideo call."""
        return all(status(role).get('mcvideo_call_state') == 'active' for role in names)

    # ------------------------------------------------------------------------------
    def idle(*names):
        """No given role is in an MCVideo call."""
        return all(status(role).get('mcvideo_call_state') == 'idle' for role in names)

    # ------------------------------------------------------------------------------
    def transmitting(role):
        """The role holds the permission to transmit."""
        return status(role).get('mcvideo_transmitting') is True

    # ------------------------------------------------------------------------------
    def affiliated(role, group):
        """The server controlling the group's affiliations holds the role's affiliation to it."""
        return any(
            group in ((status(server).get('affiliations') or {}).get(ids[role]) or [])
            for server in (controller, 'mcvideo-south')
        )

    # ------------------------------------------------------------------------------
    def nc_call():
        """mcvideo-south's call on south as the non-controlling function, or an empty dict."""
        return call_on('mcvideo-south', south).get('non_controlling') or {}

    # ------------------------------------------------------------------------------
    def link(tgi):
        """The controlling function's view of south in the call on tgi."""
        return (call_on(controller, tgi).get('non_controlling_groups') or {}).get(south) or {}

    try:
        wait(
            'MV-TM-01 four clients MCVideo authorised and affiliated to their own constituent group',
            lambda: (
                all(status(role).get('mcvideo_authorized') and status(role).get('mcvideo_affiliated') for role in roles)
                and all(affiliated(role, north) for role in roles[:2])
                and all(affiliated(role, south) for role in roles[2:])
            ),
            90,
        )

        # MV-TM-02 a new call on a temporary group reaches south through its non-controlling function.
        answer = xcap('client-a', f'temporary-create temp-new {new_tgi} {north},{south}')
        check('MV-TM-02 the temporary group of north and south is formed', answer.get('status') == 200)
        wait('MV-TM-02 mcvideo-server controls it and mcvideo-south holds south in it', lambda: formed(new_tgi), 30)
        # The members of south stay affiliated to south: the function controlling south invites its affiliated
        # members (TS 24.281 clause 9.2.1.5.2.2).
        for role in ('client-a', 'client-b'):
            command(role, f'mcvideo-affiliate {new_tgi}')
        wait(
            'MV-TM-02 the members of north are affiliated to the temporary group',
            lambda: all(affiliated(role, new_tgi) for role in ('client-a', 'client-b')),
            40,
        )
        command('client-a', f'mcvideo-call group={new_tgi}')
        wait(
            'MV-TM-02 the call joins north directly and south through mcvideo-south (TS 24.281 clause 9.2.1.4.1.2)',
            lambda: (
                active(*roles)
                and link(new_tgi).get('active')
                and nc_call().get('temporary_group_id') == new_tgi
                and nc_call().get('merged') is False
            ),
            40,
        )
        invited = events(controller, ['non_controlling_invited', 'call_fanout'])
        check(
            'MV-TM-02 mcvideo-server sends one INVITE to mcvideo-south for south and invites no member of south itself',
            any(entry.get('event') == 'non_controlling_invited' and entry.get('group_id') == south for entry in invited)
            and not any(
                entry.get('event') == 'call_fanout' and entry.get('user_id') in (ids['client-c'], ids['client-d'])
                for entry in invited
            ),
        )
        check(
            'MV-TM-02 mcvideo-south starts the call of south for it (TS 24.281 clause 9.2.1.5.2.2)',
            any(
                entry.get('temporary_group_id') == new_tgi
                for entry in events('mcvideo-south', ['non_controlling_call_created'])
            ),
        )
        # TS 24.581 clause 6.5.4.2: carol's Transmission Request reaches the transmission control server through
        # mcvideo-south.
        before = {role: received(role) for role in ('client-a', 'client-b', 'client-d')}
        command('client-c', 'mcvideo-transmit')
        wait(
            'MV-TM-02 a member of south is granted the transmission of the temporary group session through '
            'mcvideo-south',
            lambda: (
                transmitting('client-c')
                and call_on(controller, new_tgi).get('floor_owner') == south
                and link(new_tgi).get('talker') == ids['client-c']
                and nc_call().get('talker') == ids['client-c']
            ),
            20,
        )
        wait(
            'MV-TM-02 its video reaches the members of north and the other member of south',
            lambda: all(received(role) >= before[role] + 15 for role in before),
            40,
        )
        observations['north_names_transmitter'] = status('client-a').get('mcvideo_transmitter')
        check(
            'MV-TM-02 the members of north are told the transmitting user, not the group (TS 24.581 clause 6.5.4.2 '
            'step 1d)',
            ids['client-c'] in json.dumps(status('client-a').get('mcvideo_transmitter')),
        )
        command('client-c', 'mcvideo-end')
        wait(
            'MV-TM-02 the transmission is ended',
            lambda: not transmitting('client-c') and not call_on(controller, new_tgi).get('floor_owner'),
            30,
        )
        before = {role: received(role) for role in ('client-b', 'client-c', 'client-d')}
        command('client-a', 'mcvideo-transmit')
        wait(
            'MV-TM-02 the initiator transmits and the members of south see it through mcvideo-south',
            lambda: (
                call_on(controller, new_tgi).get('floor_owner') == ids['client-a']
                and all(received(role) >= before[role] + 15 for role in before)
            ),
            40,
        )
        command('client-a', 'mcvideo-end')
        wait('MV-TM-02 ended', lambda: not transmitting('client-a'), 30)
        answer = xcap('client-a', 'temporary-delete temp-new')
        check('MV-TM-02 the temporary group is torn down', answer.get('status') == 200)
        wait(
            'MV-TM-02 the call ends everywhere: the call mcvideo-south started for it is released (clause 9.2.1.5.2.4)',
            lambda: idle(*roles) and not call_on('mcvideo-south', south) and not call_on(controller, new_tgi),
            40,
        )
        wait(
            'MV-TM-02 the constituent groups are free',
            lambda: (
                not (status('mcvideo-south').get('regrouped_groups') or {})
                and not (status(controller).get('regrouped_groups') or {})
            ),
            30,
        )

        # MV-TM-03 a call of south in progress is joined to the temporary group session.
        command('client-c', 'mcvideo-call')
        wait(
            'MV-TM-03 a call of south is in progress at mcvideo-south',
            lambda: active('client-c', 'client-d') and call_on('mcvideo-south', south),
            40,
        )
        south_session = status('client-c').get('mcvideo_session_uri')
        answer = xcap('client-a', f'temporary-create temp-merge {merge_tgi} {north},{south}')
        check('MV-TM-03 a temporary group of north and south is formed meanwhile', answer.get('status') == 200)
        wait('MV-TM-03 both functions hold it; the call of south goes on', lambda: formed(merge_tgi), 30)
        check(
            'MV-TM-03 the call of south is still in progress, under its own transmission control',
            active('client-c')
            and call_on('mcvideo-south', south).get('session_uri') == south_session
            and not nc_call(),
        )
        for role in ('client-a', 'client-b'):
            command(role, f'mcvideo-affiliate {merge_tgi}')
        wait(
            'MV-TM-03 the members of north are affiliated to the temporary group',
            lambda: all(affiliated(role, merge_tgi) for role in ('client-a', 'client-b')),
            40,
        )
        # dave transmits in the call of south and carol's request is queued there (TS 24.581 clause 6.3.4.4: carol
        # negotiated queueing, dave did not).
        command('client-d', 'mcvideo-transmit')
        wait(
            'MV-TM-03 dave transmits in the call of south',
            lambda: transmitting('client-d') and call_on('mcvideo-south', south).get('floor_owner') == ids['client-d'],
            20,
        )
        command('client-c', 'mcvideo-transmit')
        wait(
            'MV-TM-03 carol\'s request is queued in the call of south (its active transmission request queue)',
            lambda: status('client-c').get('mcvideo_queue_position') == 1 and not transmitting('client-c'),
            20,
        )
        before = {role: received(role) for role in ('client-b', 'client-c', 'client-d')}
        command('client-a', f'mcvideo-call implicit group={merge_tgi}')
        wait(
            'MV-TM-03 the call of south is joined to the temporary group session (TS 24.281 clause 9.2.1.5.2.3)',
            lambda: (
                active('client-a', 'client-b')
                and link(merge_tgi).get('active')
                and nc_call().get('temporary_group_id') == merge_tgi
                and nc_call().get('merged') is True
            ),
            40,
        )
        merged = events('mcvideo-south', ['non_controlling_merged', 'constituent_floor_request_sent'])
        observations['merge_log'] = merged
        check(
            'MV-TM-03 mcvideo-south answers "transmit-taken", keeps carol\'s queued request (TS 24.581 clause '
            '6.5.2.3.2) and reports dave in a SIP INFO request (clause 6.3.4.1.3)',
            any(
                entry.get('event') == 'non_controlling_merged'
                and entry.get('floor_state') == 'transmit-taken'
                and entry.get('active_queue') == [ids['client-c']]
                for entry in merged
            )
            and any(
                entry.get('event') == 'constituent_floor_request_sent' and entry.get('user_id') == ids['client-d']
                for entry in merged
            ),
        )
        log = events(controller, ['constituent_floor_request', 'floor_initialised'])
        observations['controlling_transmission_log'] = log
        cached = [entry for entry in log if entry.get('event') == 'constituent_floor_request']
        closed = [entry for entry in log if entry.get('event') == 'floor_initialised']
        check(
            'MV-TM-03 mcvideo-server caches the transmission request of south while the session is initialised (TS '
            '24.380 clause 6.3.4.8.3 applied to MCVideo) and leaves that state with the initiator granted, on equal '
            'priority (clause 6.3.4.8.4 step 1)',
            any(entry.get('user_id') == ids['client-d'] and entry.get('initialising') is True for entry in cached)
            and closed
            and closed[-1].get('owner') == ids['client-a'],
        )
        wait(
            'MV-TM-03 dave\'s transmission is revoked through mcvideo-south and the initiator transmits to both groups',
            lambda: (
                not transmitting('client-d')
                and call_on(controller, merge_tgi).get('floor_owner') == ids['client-a']
                and all(received(role) >= before[role] + 15 for role in before)
            ),
            40,
        )
        # TS 24.581 clause 6.5.2.3.3 steps 2 and 3: carol's queued request goes to mcvideo-server as a Transmission
        # Request and waits in the passive transmission request queue of mcvideo-south.
        wait(
            'MV-TM-03 mcvideo-south moves carol\'s queued request to the controlling function (TS 24.581 clause '
            '6.5.2.3.3 steps 2 and 3)',
            lambda: (
                any(
                    entry.get('users') == [ids['client-c']] and entry.get('floor_requests') == 1
                    for entry in events('mcvideo-south', ['non_controlling_queue_moved'])
                )
                and nc_call().get('passive_queue') == [ids['client-c']]
            ),
            20,
        )
        observations['moved_queue'] = events('mcvideo-south', ['non_controlling_queue_moved'])
        check(
            'MV-TM-03 carol and dave stay in the same call of south (no new INVITE)',
            status('client-c').get('mcvideo_session_uri') == south_session
            and status('client-d').get('mcvideo_session_uri') == south_session
            and active('client-c'),
        )
        before = {role: received(role) for role in ('client-a', 'client-b')}
        command('client-a', 'mcvideo-end')
        wait(
            'MV-TM-03 the initiator ends its transmission and carol, queued at mcvideo-server, is granted without '
            'asking again; north sees her video',
            lambda: (
                not transmitting('client-a')
                and transmitting('client-c')
                and call_on(controller, merge_tgi).get('floor_owner') == south
                and link(merge_tgi).get('talker') == ids['client-c']
                and all(received(role) >= before[role] + 15 for role in before)
            ),
            40,
        )
        # The constituent group is one transmission participant (project rule): while carol transmits, dave's request
        # (no queueing) is rejected with cause #1, with his Track Info, to him alone.
        command('client-d', 'mcvideo-transmit')
        wait(
            'MV-TM-03 a request of another member of south without queueing meanwhile is rejected to it alone '
            '(cause #1)',
            lambda: (
                any(
                    entry.get('user_id') == ids['client-d']
                    for entry in events(controller, ['constituent_transmission_request_waiting'])
                )
                and status('client-d').get('mcvideo_reject_cause') == 1
                and transmitting('client-c')
            ),
            20,
        )
        command('client-c', 'mcvideo-end')
        wait(
            'MV-TM-03 carol ends',
            lambda: not transmitting('client-c') and not call_on(controller, merge_tgi).get('floor_owner'),
            30,
        )
        command('client-d', 'mcvideo-transmit')
        wait(
            'MV-TM-03 dave transmits to both groups',
            lambda: transmitting('client-d') and link(merge_tgi).get('talker') == ids['client-d'],
            20,
        )
        # carol, with queueing, waits behind dave at mcvideo-server with a Transmission Queue Position Info carrying
        # her Track Info, and asks when dave ends.
        command('client-c', 'mcvideo-transmit')
        wait(
            'MV-TM-03 a request of another member of south with queueing meanwhile waits, its queue position given to '
            'it alone',
            lambda: (
                any(
                    entry.get('user_id') == ids['client-c'] and entry.get('waiting') == 1
                    for entry in events(controller, ['constituent_transmission_request_waiting'])
                )
                and status('client-c').get('mcvideo_queue_position') == 1
                and status('client-d').get('mcvideo_queue_position') is None
                and transmitting('client-d')
            ),
            20,
        )
        command('client-d', 'mcvideo-end')
        wait(
            'MV-TM-03 dave ends and the waiting request of carol is granted',
            lambda: (
                not transmitting('client-d')
                and transmitting('client-c')
                and link(merge_tgi).get('talker') == ids['client-c']
                and any(
                    entry.get('user_id') == ids['client-c']
                    for entry in events(controller, ['constituent_transmission_request_resumed'])
                )
            ),
            30,
        )
        command('client-c', 'mcvideo-end')
        wait(
            'MV-TM-03 ended',
            lambda: not transmitting('client-c') and not call_on(controller, merge_tgi).get('floor_owner'),
            30,
        )

        # MV-TM-04 the temporary group ends: the call of south goes on with its own transmission control.
        answer = xcap('client-a', 'temporary-delete temp-merge')
        check('MV-TM-04 the temporary group is torn down', answer.get('status') == 200)
        wait(
            'MV-TM-04 the call on the temporary group ends for north, the call of south goes on (clause 9.2.1.5.2.4)',
            lambda: (
                idle('client-a', 'client-b')
                and active('client-c', 'client-d')
                and call_on('mcvideo-south', south)
                and not nc_call()
            ),
            40,
        )
        check(
            'MV-TM-04 mcvideo-south splits the call (non_controlling_split)',
            any(
                entry.get('temporary_group_id') == merge_tgi
                for entry in events('mcvideo-south', ['non_controlling_split'])
            ),
        )
        command('client-c', 'mcvideo-transmit')
        wait(
            'MV-TM-04 the call of south has its own transmission control again',
            lambda: call_on('mcvideo-south', south).get('floor_owner') == ids['client-c'] and transmitting('client-c'),
            30,
        )
        command('client-c', 'mcvideo-end')
        wait('MV-TM-04 ended', lambda: not transmitting('client-c'), 30)
        command('client-c', 'mcvideo-hangup')
        command('client-d', 'mcvideo-hangup')
        wait('MV-TM-04 the call of south ends', lambda: not call_on('mcvideo-south', south), 40)
        result['passed'] = True
    except (AssertionError, RuntimeError, subprocess.SubprocessError) as error:
        result['error'] = str(error)
        print(str(error)[:3000], flush=True)
    finally:
        out = args.artifacts / 'integration'
        out.mkdir(parents=True, exist_ok=True)
        (out / 'mcvideo-temporary-group-merge.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(scenario=result['scenario'], passed=result['passed'], checks=len(checks))))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
