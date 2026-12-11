#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""MCVideo functional aliases (TS 24.281 clause 20): status determination subscriptions to a
user's aliases and to an alias's users (clause 20.2.1.3), activation (clause 20.2.1.2) answered
200 (clause 20.2.2.2.3 step 8) with the outcome in the status NOTIFY (clause 20.2.2.2.5), the
refusals of a user outside the alias's user list and beyond its activation limit (clause
20.2.2.3.3), the "take-over-possible" offer and the take-over after it (clause 20.2.1.2 step 6
d)), the alias presented in a group call and left out when no longer held (clause 10.2.2.3.1.1
step 17a), the binding of an alias to a group (clause 20.4) with refusals
176 (clause 20.4.2.2.2, the request sent raw by refusal_probe.py: the client itself does not send it
without the right, clause 20.4.2.1.3 p1) and 178 (clause 20.4.2.3.2), a private call to an alias redirected with
300 (clause 10.2.2.2.1), deactivation, the functional alias call policy with warnings 171 and 172
(clauses 10.2.2.3.1.1 step 11A and 10.2.2.3.2 step 6B), and the wire format (clause 20.3.1, annex F.1).
A subscription to the users of an alias needs <allow-query-functional-alias-other-user> (clause
20.2.2.2.10 step 1); on split servers (--split) the serving server passes it on to mcvideo-server, which
owns the aliases (clause 20.2.2.2.10), and relays its answer and NOTIFYs.

Run against a fixture prepared with --mcvideo (add_mcvideo_policy in
tools/prepare-prearranged-test.py): control-room for client-a and client-b with one
activation and take-over allowed, of which only client-b has the right; patrol-car-12-camera for
client-b and client-c with two activations; incident-camera for client-a and client-d with one; only
client-b may bind; client-b and client-d may follow the users of an alias. incident-camera may call
control-room only; control-room and patrol-car-12-camera may be called from incident-camera only. Check
IDs match tests/mcvideo/MCVIDEO_FUNCTIONAL_ALIAS_TEST.md.

Specifications: TS 24.281 V19.6.0 (Rel-19).
"""

import argparse
import json
from pathlib import Path
import re
import subprocess
import time

import capture
import refusal_probe


def req_type(value):
    """A <req-type> with the value: in <mcvideoString> (contentType, TS 24.281 annex F.1.2) or, from an older peer,
    as bare text."""
    return re.compile(
        r'<req-type(?: type="Normal")?>(?:<mcvideoString>)?' + re.escape(value) + r'(?:</mcvideoString>)?</req-type>'
    )


ROOT = Path(__file__).resolve().parents[2]
ROLES = ['client-a', 'client-b', 'client-c', 'client-d']


# ------------------------------------------------------------------------------
def main():
    """Run the scenario against the lab and write its results JSON; exit status 0 when every check passed."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--project', default='openmcx-mcvideo')
    args = parser.parse_args()
    cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', args.project, '-f', str(args.compose.resolve())]
    generated = args.compose.resolve().parent / 'generated'
    # Over TLS the captured SIP is encrypted: the SIP wire checks need a --debug-sip lab.
    compose = json.loads(args.compose.read_text())
    sip_on_wire = '--disable-tls' in compose['services']['client-a']['command']
    ids = {role: json.loads((generated / f'{role}.json').read_text())['mcvideo']['user_id'] for role in ROLES}
    # Split servers: mcvideo-part-1 serves client-a and client-c, mcvideo-part-2 client-b and client-d, and
    # mcvideo-server owns the aliases; the capture on mcvideo-server then sees only the traffic between the servers,
    # and a second one on mcvideo-part-1 the traffic of client-a and client-c.
    split = (generated / 'mcvideo-part-1.json').exists()
    checks, observations = [], {}
    result = dict(scenario='mcvideo-functional-alias', passed=False, checks=checks, observations=observations)
    capture_file = args.artifacts / 'integration/mcvideo-functional-alias.pcap'
    capture_name = f'{args.project}-mcvideo-functional-alias-capture'
    serving_file = args.artifacts / 'integration/mcvideo-functional-alias-part-1.pcap'
    serving_name = f'{args.project}-mcvideo-functional-alias-part-1-capture'

    # ------------------------------------------------------------------------------
    def status(role):
        """The role's status.json as the lab container last wrote it, or {} while it is missing or half written."""
        try:
            return json.loads((args.artifacts / role / 'status.json').read_text())
        except (OSError, ValueError):
            return {}

    # ------------------------------------------------------------------------------
    def server_status():
        """mcvideo-server's status.json, or {} while it is missing or half written."""
        try:
            return json.loads((args.artifacts / 'mcvideo-server' / 'status.json').read_text())
        except (OSError, ValueError):
            return {}

    # ------------------------------------------------------------------------------
    def snapshot():
        """The MCVideo state of every client, quoted in a timeout message."""
        keys = (
            'mcvideo_call_state',
            'mcvideo_call_type',
            'mcvideo_peer',
            'mcvideo_functional_aliases',
            'mcvideo_functional_alias_in_use',
            'mcvideo_functional_alias_result',
            'mcvideo_functional_alias_redirect',
            'mcvideo_calling_functional_alias',
            'mcvideo_called_functional_alias',
            'mcvideo_participant_aliases',
            'mcvideo_last_call',
            'last_error',
        )
        out = {role: {key: status(role).get(key) for key in keys} for role in ROLES}
        out['mcvideo-server'] = server_status().get('functional_aliases')
        return out

    # ------------------------------------------------------------------------------
    def wait(label, condition, timeout=30):
        """Poll the condition until it holds (then record the check) or the timeout expires (then fail with a
        snapshot).
        """
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if condition():
                checks.append(label)
                return
            time.sleep(0.25)
        raise AssertionError(f'{label} timed out: ' + json.dumps(snapshot()))

    # ------------------------------------------------------------------------------
    def check(label, condition, detail=None):
        """Record the check if the condition holds, otherwise fail with the detail."""
        if not condition:
            raise AssertionError(f'{label}: {detail if detail is not None else "failed"}')
        checks.append(label)

    # ------------------------------------------------------------------------------
    def command(role, text):
        """Send a command line to the role's running mcx-client."""
        subprocess.run(
            cli + ['exec', '-T', role, 'mcx-client', '--config', f'/config/{role}.json', '--command', text],
            check=True,
            capture_output=True,
            text=True,
        )

    # ------------------------------------------------------------------------------
    def idle(*roles):
        """Whether every given client has no MCVideo call."""
        return all(status(role).get('mcvideo_call_state') == 'idle' for role in roles)

    # ------------------------------------------------------------------------------
    def start_capture(service='mcvideo-server', path=capture_file, name=capture_name):
        """Capture the SIP on a server's network namespace with tcpdump in a container; return once it listens."""
        server = subprocess.run(cli + ['ps', '-q', service], check=True, capture_output=True, text=True).stdout.strip()
        path.parent.mkdir(parents=True, exist_ok=True)
        log = path.with_suffix('.log')
        with open(path, 'wb') as out, open(log, 'wb') as err:
            subprocess.Popen(
                [
                    'docker',
                    'run',
                    '--rm',
                    '--name',
                    name,
                    '--network',
                    f'container:{server}',
                    '--cap-drop',
                    'ALL',
                    '--cap-add',
                    'NET_RAW',
                    'openmcx-dev:0.6',
                    'tcpdump',
                    '-Z',
                    'root',
                    '-i',
                    'eth0',
                    '-U',
                    '-s',
                    '0',
                    '-w',
                    '-',
                    'tcp port 5060 or tcp port 5061',
                ],
                stdout=out,
                stderr=err,
            )
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and b'listening on' not in log.read_bytes():
            time.sleep(0.1)

    # ------------------------------------------------------------------------------
    def sip_text():
        """The SIP messages of the capture as text."""
        return capture.sip_text(capture_file)

    domain = ids['client-a'].split('@', 1)[1]
    control_room, patrol_camera = f'sip:control-room.alias@{domain}', f'sip:patrol-car-12-camera.alias@{domain}'
    incident_camera = f'sip:incident-camera.alias@{domain}'

    # ------------------------------------------------------------------------------
    def holders(alias):
        """The MCVideo IDs mcvideo-server counts as having activated the functional alias."""
        return (server_status().get('functional_aliases') or {}).get(alias) or []

    # ------------------------------------------------------------------------------
    def fa(role, action, alias, code, label, outcome=None):
        """Send an activation, deactivation or take-over of the functional alias (TS 24.281 clause 20.2.1.2) and check
        the status code of the answer and, for a client following its own status, the alias's outcome in the NOTIFY
        with the request's p-id-fa (clause 20.2.2.2.5).
        """
        before = json.dumps(status(role).get('mcvideo_functional_alias_result'))
        command(role, f'mcvideo-fa {action} {alias}')
        wait(
            f'{label} answered',
            lambda: (
                json.dumps(status(role).get('mcvideo_functional_alias_result')) != before
                and (status(role).get('mcvideo_functional_alias_result') or {}).get('status', 0) >= 200
                and (
                    outcome is None
                    or alias in ((status(role).get('mcvideo_functional_alias_result') or {}).get('outcomes') or {})
                )
            ),
        )
        result = status(role).get('mcvideo_functional_alias_result') or {}
        observations[label] = result
        check(
            label,
            result.get('status') == code and (outcome is None or (result.get('outcomes') or {}).get(alias) == outcome),
            result,
        )

    # ------------------------------------------------------------------------------
    def hang_up(*roles):
        """Hang up the given clients that are still in a call."""
        for role in roles:
            if not idle(role):
                command(role, 'mcvideo-hangup')

    try:
        wait(
            'four clients MCVideo authorised and affiliated',
            lambda: all(
                status(role).get('mcvideo_authorized') and status(role).get('mcvideo_affiliated') for role in ROLES
            ),
            90,
        )
        start_capture()
        if split:
            start_capture('mcvideo-part-1', serving_file, serving_name)

        # MV-FA-01 TS 24.281 clause 20.2.1.3 and clause 20.2.2.2.4: client-c follows its own aliases
        # before changing them (clause 20.2.1.1); client-b follows the users of control-room
        # (clause 20.2.1.3 step 2A), which it may activate; client-d, outside its user list, is
        # refused (clause 20.2.2.3.4 step 5); client-c, without <allow-query-functional-alias-other-user>,
        # is refused by its serving server (clause 20.2.2.2.10 step 1). On split servers client-b's and
        # client-d's subscriptions go on to mcvideo-server (clause 20.2.2.2.10 steps 2 to 4).
        command('client-c', 'mcvideo-fa-subscribe')
        wait(
            'MV-FA-01 client-c\'s status subscription gets the per-user status, with no alias active',
            lambda: (
                status('client-c').get('mcvideo_functional_alias_status_known') is True
                and status('client-c').get('mcvideo_functional_aliases') == []
            ),
        )
        command('client-b', f'mcvideo-fa-subscribe {control_room}')
        wait(
            'MV-FA-01 client-b\'s subscription to control-room gets the per-alias status, with no user',
            lambda: (status('client-b').get('mcvideo_alias_users') or {}).get(control_room) == [],
        )
        command('client-b', 'mcvideo-fa-subscribe')
        wait(
            'MV-FA-01 client-b follows its own aliases too (clause 20.2.1.1)',
            lambda: status('client-b').get('mcvideo_functional_alias_status_known') is True,
        )
        command('client-d', f'mcvideo-fa-subscribe {control_room}')
        wait(
            'MV-FA-01 client-d\'s subscription to control-room is refused with 403',
            lambda: (
                status('client-d').get('mcvideo_functional_alias_subscription_result')
                == {'alias': control_room, 'status': 403}
            ),
        )
        command('client-c', f'mcvideo-fa-subscribe {patrol_camera}')
        wait(
            'MV-FA-01 client-c, in the user list of patrol-car-12-camera but without'
            ' <allow-query-functional-alias-other-user>, is refused with 403',
            lambda: (
                status('client-c').get('mcvideo_functional_alias_subscription_result')
                == {'alias': patrol_camera, 'status': 403}
            ),
        )

        # MV-FA-02 TS 24.281 clause 20.2.1.2 and clause 20.2.2.2.3: client-a activates
        # control-room, and client-b is notified of its user (clause 20.2.2.3.5).
        fa(
            'client-a',
            'activate',
            control_room,
            200,
            'MV-FA-02 client-a\'s activation of control-room is accepted with 200',
        )
        wait(
            'MV-FA-02 mcvideo-server holds client-a as its only user', lambda: holders(control_room) == [ids['client-a']]
        )
        check(
            'MV-FA-02 client-a counts it active',
            control_room in (status('client-a').get('mcvideo_functional_aliases') or []),
        )
        wait(
            'MV-FA-02 client-b is notified that client-a holds control-room',
            lambda: (status('client-b').get('mcvideo_alias_users') or {}).get(control_room) == [ids['client-a']],
        )

        # MV-FA-03 TS 24.281 clause 20.2.2.3.3: client-c is not in the alias's <mcvideo-user-list>, and one
        # activation at a time refuses client-b's plain activation; both are answered 200 (clause 20.2.2.2.3
        # step 8, which has no step 4B) and learn the outcome from their status NOTIFY. client-b, which may
        # take the alias over, is offered "take-over-possible".
        fa(
            'client-c',
            'activate',
            control_room,
            200,
            'MV-FA-03 client-c, not in the user list: 200, then refused in the NOTIFY',
            'refused',
        )
        fa(
            'client-b',
            'activate',
            control_room,
            200,
            'MV-FA-03 client-b\'s activation beyond the limit: 200, then NOTIFY "take-over-possible"',
            'take-over-possible',
        )
        check(
            'MV-FA-03 client-a still holds control-room',
            holders(control_room) == [ids['client-a']],
            holders(control_room),
        )

        # MV-FA-04 TS 24.281 clause 20.2.1.2 step 6d: client-b takes it over (<take-over>), which the alias
        # allows and its profile permits; client-a, without the right, cannot take it back.
        fa(
            'client-b',
            'takeover',
            control_room,
            200,
            'MV-FA-04 client-b\'s take-over after the offer: 200, then NOTIFY "activated"',
            'activated',
        )
        check(
            'MV-FA-04 client-b\'s take-over carries <take-over>',
            (status('client-b').get('mcvideo_functional_alias_result') or {}).get('take_over') is True,
        )
        wait(
            'MV-FA-04 mcvideo-server holds client-b in place of client-a',
            lambda: holders(control_room) == [ids['client-b']],
        )
        wait(
            'MV-FA-04 client-b is notified that it now holds control-room',
            lambda: (status('client-b').get('mcvideo_alias_users') or {}).get(control_room) == [ids['client-b']],
        )
        fa(
            'client-a',
            'takeover',
            control_room,
            200,
            'MV-FA-04 client-a, offered no take-over, asks for an activation (200) and does not get the alias',
        )
        check(
            'MV-FA-04 client-a\'s request carries no <take-over> and client-b keeps control-room',
            (status('client-a').get('mcvideo_functional_alias_result') or {}).get('take_over') is False
            and holders(control_room) == [ids['client-b']],
        )

        # MV-FA-05 TS 24.281 clause 10.2.2.3.1.1 step 17a: client-a, which does not follow its status, still
        # presents control-room; the participating function leaves out an alias it no
        # longer holds.
        command('client-a', f'mcvideo-fa use {control_room}')
        command('client-a', f'mcvideo-private {ids["client-b"]}')
        wait(
            'MV-FA-05 client-a and client-b are in a private call',
            lambda: all(status(role).get('mcvideo_call_state') == 'active' for role in ('client-a', 'client-b')),
        )
        check(
            'MV-FA-05 client-b is shown no functional alias for client-a',
            not status('client-b').get('mcvideo_calling_functional_alias'),
            status('client-b').get('mcvideo_calling_functional_alias'),
        )
        hang_up('client-a')
        wait('MV-FA-05 the private call ended', lambda: idle('client-a', 'client-b'), 30)

        # MV-FA-06 TS 24.281 clause 9.2.1.2.1.1: client-b presents control-room in a group call; the
        # invited members are told of it, and the conference lists it for client-b.
        command('client-b', f'mcvideo-fa use {control_room}')
        command('client-b', 'mcvideo-call')
        wait(
            'MV-FA-06 all four in client-b\'s group call',
            lambda: all(status(role).get('mcvideo_call_state') == 'active' for role in ROLES),
        )
        wait(
            'MV-FA-06 client-a and client-c are called by control-room',
            lambda: all(
                status(role).get('mcvideo_calling_functional_alias') == control_room for role in ('client-a', 'client-c')
            ),
        )
        wait(
            'MV-FA-06 the conference event lists client-b with control-room (6.3.3.4 step 2b-iii)',
            lambda: (status('client-a').get('mcvideo_participant_aliases') or {}).get(ids['client-b']) == control_room,
        )
        hang_up('client-b')
        wait('MV-FA-06 client-b left the call', lambda: idle('client-b'), 30)
        hang_up('client-a', 'client-c', 'client-d')
        wait('MV-FA-06 the call ended for all', lambda: idle(*ROLES), 30)

        # MV-FA-07 TS 24.281 clause 20.4.2.1.2 and clause 20.4.2.1.3: client-b binds
        # control-room to the MCVideo group, and the conference event lists it for client-b
        # in a group call where client-b presents no alias (clause 6.3.3.4 step 2b-iii). A second
        # alias cannot be bound to the same group (178, clause 20.4.2.3.2), and client-c, without
        # <allow-functional-alias-binding-with-group>, may not bind or unbind: its client informs the user and exits
        # (clause 20.4.2.1.3 p1, nothing sent), and the server refuses the request sent raw as client-c with 403 and
        # warning 176 (clause 20.4.2.2.2, refusal_probe.py).
        group = json.loads((generated / 'client-a.json').read_text())['mcvideo']['group_id']

        # ------------------------------------------------------------------------------
        def binding(role, text, code, warning, label):
            """Send a functional alias to group binding or unbinding (TS 24.281 clause 20.4.2.1.2 and clause
            20.4.2.1.3) and check the status code and warning code of the answer.
            """
            before = json.dumps(status(role).get('mcvideo_functional_alias_binding_result'))
            command(role, f'mcvideo-fa-{text}')
            wait(
                f'{label} answered',
                lambda: (
                    json.dumps(status(role).get('mcvideo_functional_alias_binding_result')) != before
                    and (status(role).get('mcvideo_functional_alias_binding_result') or {}).get('status', 0) >= 200
                ),
            )
            outcome = status(role).get('mcvideo_functional_alias_binding_result') or {}
            observations[label] = outcome
            check(label, outcome.get('status') == code and warning in outcome.get('warning', ''), outcome)

        binding(
            'client-b',
            f'bind {control_room} {group}',
            200,
            '',
            'MV-FA-07 client-b binds control-room to the group with 200',
        )
        binding('client-b', f'bind {control_room} {group}', 200, '', 'MV-FA-07 binding it again is accepted with 200')
        fa('client-b', 'activate', patrol_camera, 200, 'MV-FA-07 client-b activates patrol-car-12-camera with 200')
        binding(
            'client-b',
            f'bind {patrol_camera} {group}',
            403,
            '178',
            'MV-FA-07 binding patrol-car-12-camera to the same group is refused with 403 and warning 178',
        )
        fa('client-b', 'deactivate', patrol_camera, 200, 'MV-FA-07 client-b deactivates patrol-car-12-camera with 200')
        earlier = json.dumps(status('client-c').get('mcvideo_functional_alias_binding_result'))
        command('client-c', f'mcvideo-fa-unbind {patrol_camera} {group}')
        wait(
            'MV-FA-07 client-c, without <allow-functional-alias-binding-with-group>, does not send the unbinding',
            lambda: (
                'not authorised by the MCVideo user profile: functional alias unbinding'
                in (status('client-c').get('last_error') or '')
                and (status('client-c').get('mcvideo_not_authorised') or {}).get('action')
                == 'allow-functional-alias-binding-with-group'
                and json.dumps(status('client-c').get('mcvideo_functional_alias_binding_result')) == earlier
            ),
        )
        if refusal_probe.usable(args.compose, 'client-c', 'mcvideo'):
            answer = refusal_probe.run_in(cli, args.compose, 'client-c', ['--video-fa-unbind', patrol_camera, group])
            answer = answer['video_fa_unbind'][0]
            observations['MV-FA-07 client-c, without the binding right, is refused with 403 and warning 176'] = answer
            check(
                'MV-FA-07 client-c, without the binding right, is refused with 403 and warning 176',
                answer['status'] == 403 and '176' in answer['warning'],
                answer,
            )
        command('client-b', 'mcvideo-fa use none')
        command('client-b', 'mcvideo-call')
        wait(
            'MV-FA-07 all four in client-b\'s group call without a presented alias',
            lambda: all(status(role).get('mcvideo_call_state') == 'active' for role in ROLES),
        )
        check(
            'MV-FA-07 the invited members are shown no calling alias',
            not status('client-a').get('mcvideo_calling_functional_alias'),
            status('client-a').get('mcvideo_calling_functional_alias'),
        )
        wait(
            'MV-FA-07 the conference event lists client-b with its bound control-room',
            lambda: (status('client-a').get('mcvideo_participant_aliases') or {}).get(ids['client-b']) == control_room,
        )
        hang_up('client-b')
        wait('MV-FA-07 client-b left the call', lambda: idle('client-b'), 30)
        hang_up('client-a', 'client-c', 'client-d')
        wait('MV-FA-07 the call ended for all', lambda: idle(*ROLES), 30)
        binding(
            'client-b', f'unbind {control_room} {group}', 200, '', 'MV-FA-07 client-b unbinds control-room with 200'
        )

        # MV-FA-08 TS 24.281 clause 20.2.1.3: once client-a follows its own status, the NOTIFY shows it no
        # longer holds control-room, and it stops presenting it.
        command('client-a', 'mcvideo-fa-subscribe')
        wait(
            'MV-FA-08 client-a learns from the per-user status that it lost control-room',
            lambda: (
                status('client-a').get('mcvideo_functional_alias_status_known') is True
                and control_room not in status('client-a').get('mcvideo_functional_aliases', [control_room])
            ),
        )

        # MV-FA-09 TS 24.281 clause 10.2.2.2.1: client-c activates patrol-car-12-camera, and its own
        # subscription is notified with the p-id-fa of that PUBLISH (clause 20.2.2.2.5 step 2c);
        # client-a calls the alias (step 11c), the controlling function answers 300 naming
        # client-c, and client-a calls client-c with <called-functional-alias-URI> (steps 1 to 3
        # on receiving the SIP 300 (Multiple Choices) response).
        fa('client-c', 'activate', patrol_camera, 200, 'MV-FA-09 client-c\'s activation of patrol-car-12-camera is accepted with 200')
        pid = (status('client-c').get('mcvideo_functional_alias_result') or {}).get('p_id_fa')
        # On split servers the serving server's first NOTIFY with the p-id-fa says "activating"; the one with the
        # owning server's outcome (clause 20.2.2.2.7) carries the same p-id-fa.
        observations['patrol_camera_p_id_fa'] = pid
        wait(
            'MV-FA-09 client-c\'s status NOTIFY lists patrol-car-12-camera with the p-id-fa of its PUBLISH',
            lambda: (
                status('client-c').get('mcvideo_functional_aliases') == [patrol_camera]
                and (status('client-c').get('mcvideo_functional_alias_notified') or {}).get('p_id_fa') == pid
            ),
        )
        command('client-a', f'mcvideo-private-fa {patrol_camera}')
        wait(
            'MV-FA-09 client-a\'s call to patrol-car-12-camera is redirected to client-c',
            lambda: (
                (status('client-a').get('mcvideo_functional_alias_redirect') or {}).get('selected') == ids['client-c']
            ),
        )
        wait(
            'MV-FA-09 client-a and client-c are in a private call',
            lambda: all(
                status(role).get('mcvideo_call_state') == 'active'
                and status(role).get('mcvideo_call_type') == 'private'
                for role in ('client-a', 'client-c')
            ),
        )
        check(
            'MV-FA-09 client-c is told it was called by patrol-car-12-camera',
            status('client-c').get('mcvideo_called_functional_alias') == patrol_camera,
            status('client-c').get('mcvideo_called_functional_alias'),
        )
        check(
            'MV-FA-09 client-a\'s peer is client-c',
            status('client-a').get('mcvideo_peer') == ids['client-c'],
            status('client-a').get('mcvideo_peer'),
        )
        hang_up('client-a')
        wait('MV-FA-09 the private call ended', lambda: idle('client-a', 'client-c'), 30)

        # MV-FA-10 TS 24.281 clause 20.2.2.3.3 with Expires 0: client-c deactivates patrol-car-12-camera; a
        # call to it then finds no user and is refused with 403 and warning 145 (clause
        # 10.2.2.3.1.1).
        fa(
            'client-c',
            'deactivate',
            patrol_camera,
            200,
            'MV-FA-10 client-c\'s deactivation of patrol-car-12-camera is accepted with 200',
        )
        wait('MV-FA-10 mcvideo-server holds no user of patrol-car-12-camera', lambda: holders(patrol_camera) == [])
        wait(
            'MV-FA-10 client-c\'s status NOTIFY lists no alias',
            lambda: status('client-c').get('mcvideo_functional_aliases') == [],
        )
        before = json.dumps(status('client-a').get('mcvideo_last_call'))
        command('client-a', f'mcvideo-private-fa {patrol_camera}')
        wait(
            'MV-FA-10 client-a\'s call to the inactive alias answered',
            lambda: json.dumps(status('client-a').get('mcvideo_last_call')) != before and idle('client-a'),
        )
        outcome = status('client-a').get('mcvideo_last_call') or {}
        observations['inactive_alias_call'] = outcome
        check(
            'MV-FA-10 it is refused with 403 and warning 145',
            outcome.get('status') == 403 and '145' in outcome.get('warning', ''),
            outcome,
        )

        # MV-FA-11 TS 24.281 clause 20.2.1.3 step 5 and de-subscription: client-b fetches the users of
        # control-room once (Expires 0), and client-c ends its subscription.
        command('client-b', f'mcvideo-fa-unsubscribe {control_room}')
        wait(
            'MV-FA-11 client-b\'s subscription to control-room ends',
            lambda: control_room not in status('client-b').get('mcvideo_functional_alias_subscriptions', [control_room]),
        )
        command('client-b', f'mcvideo-fa-fetch {control_room}')
        wait(
            'MV-FA-11 client-b\'s fetch returns client-b and leaves no subscription',
            lambda: (
                (status('client-b').get('mcvideo_alias_users') or {}).get(control_room) == [ids['client-b']]
                and control_room not in status('client-b').get('mcvideo_functional_alias_subscriptions', [control_room])
            ),
        )

        # MV-FA-13 TS 24.281 clauses 10.2.2.3.1.1 step 11A and 10.2.2.3.2 step 6B: the functional alias call
        # policy. client-a activates incident-camera, which may call control-room (held by client-b, which
        # may be called from incident-camera): the call goes on. incident-camera may not call
        # patrol-car-12-camera (171), and control-room is not among the aliases patrol-car-12-camera may be
        # called from (172); both are refused before the alias is resolved.
        fa(
            'client-a',
            'activate',
            incident_camera,
            200,
            'MV-FA-13 client-a\'s activation of incident-camera is accepted with 200',
        )
        wait(
            'MV-FA-13 mcvideo-server holds client-a for incident-camera',
            lambda: holders(incident_camera) == [ids['client-a']],
        )
        command('client-a', f'mcvideo-fa use {incident_camera}')
        command('client-a', f'mcvideo-private-fa {control_room}')
        wait(
            'MV-FA-13 a call allowed by both lists (incident-camera to control-room) is redirected to client-b',
            lambda: (
                (status('client-a').get('mcvideo_functional_alias_redirect') or {}).get('selected') == ids['client-b']
            ),
        )
        wait(
            'MV-FA-13 client-a and client-b are in a private call',
            lambda: all(
                status(role).get('mcvideo_call_state') == 'active'
                and status(role).get('mcvideo_call_type') == 'private'
                for role in ('client-a', 'client-b')
            ),
        )
        hang_up('client-a')
        wait('MV-FA-13 the private call ended', lambda: idle('client-a', 'client-b'), 30)

        # ------------------------------------------------------------------------------
        def refused_call(role, target, warning, label):
            """Call the functional alias from the role and check the 403 with the warning (TS 24.281 clause 4.4)."""
            before = json.dumps(status(role).get('mcvideo_last_call'))
            command(role, f'mcvideo-private-fa {target}')
            wait(
                f'{label} answered',
                lambda: json.dumps(status(role).get('mcvideo_last_call')) != before and idle(role),
            )
            outcome = status(role).get('mcvideo_last_call') or {}
            observations[label] = outcome
            check(label, outcome.get('status') == 403 and warning in outcome.get('warning', ''), outcome)

        refused_call(
            'client-a',
            patrol_camera,
            '171 functional alias not allowed to call this particular functional alias',
            "MV-FA-13 a called alias outside the calling alias's <ListOfAllowedFAsToCall>: 403 with warning 171",
        )
        command('client-b', f'mcvideo-fa use {control_room}')
        refused_call(
            'client-b',
            patrol_camera,
            '172 functional alias not allowed to be called from this functional alias',
            "MV-FA-13 a calling alias outside the called alias's <ListOfAllowedFAsToBeCalledFrom>:"
            ' 403 with warning 172',
        )
        fa('client-a', 'deactivate', incident_camera, 200, 'MV-FA-13 client-a gives incident-camera up with 200')
        wait('MV-FA-13 mcvideo-server holds no user of incident-camera', lambda: holders(incident_camera) == [])
        refused_call(
            'client-b',
            incident_camera,
            '145',
            'MV-FA-13 aliases without the lists restrict nothing: the call reaches the resolution'
            ' (403 with warning 145)',
        )
        command('client-a', 'mcvideo-fa use none')
        command('client-b', 'mcvideo-fa use none')
        observations['server_events'] = server_status().get('functional_aliases')

        # MV-FA-12 on the wire: the MCVideo namespaces and elements of TS 24.281 clause 20.3.1 and
        # annex F.1.
        time.sleep(3)
        subprocess.run(['docker', 'stop', '-t', '2', capture_name], capture_output=True)
        subprocess.run(['docker', 'stop', '-t', '2', serving_name], capture_output=True)
        if sip_on_wire and split:
            serving = [
                message
                for message in capture.split(capture.sip_text(serving_file))
                if message.startswith('NOTIFY sip:')
                and re.search(r'<(?:\w+:)?p-id-fa>' + re.escape(pid or '-') + '<', message)
            ]
            observations['patrol_camera_p_id_fa_notifies'] = len(serving)
            check(
                'MV-FA-09 mcvideo-part-1 notifies client-c of its PUBLISH twice with its p-id-fa: "activating"'
                ' (clause 20.2.2.2.5 step 2c), then "activated" after mcvideo-server\'s outcome (clause 20.2.2.2.7)',
                any(
                    re.search(r'functionalAliasID="' + re.escape(patrol_camera) + r'" status="activating"', message)
                    for message in serving
                )
                and any(
                    re.search(r'functionalAliasID="' + re.escape(patrol_camera) + r'" status="activated"', message)
                    for message in serving
                ),
                len(serving),
            )
            sip = sip_text()
            subscribes = [message for message in capture.split(sip) if message.startswith('SUBSCRIBE sip:')]
            relayed = [
                message
                for message in subscribes
                if req_type('fa-user-status-determination').search(message)
                and re.search(r'<mcvideo-calling-user-id[^>]*><mcvideoURI>' + re.escape(ids['client-b']), message)
                and re.search(r'<mcvideo-request-uri[^>]*><mcvideoURI>' + re.escape(control_room), message)
            ]
            observations['relayed_subscribes'] = len(relayed)
            check(
                'MV-FA-14 mcvideo-part-2 passes client-b\'s subscription to the users of control-room on to'
                ' mcvideo-server: <req-type> fa-user-status-determination, the alias in <mcvideo-request-uri>,'
                ' client-b in <mcvideo-calling-user-id> (clause 20.2.2.2.10 step 4)',
                len(relayed) >= 2,
                len(relayed),
            )
            check(
                'MV-FA-14 the SUBSCRIBE passed on asserts the serving server, not the user (step 4 b))',
                all(
                    not re.search(r'(?im)^P-Asserted-Identity:[^\r\n]*' + re.escape(ids['client-b']), message)
                    for message in relayed
                ),
            )
            notifies = [message for message in capture.split(sip) if message.startswith('NOTIFY sip:')]
            check(
                'MV-FA-14 mcvideo-server\'s per-alias NOTIFY naming client-b goes to the serving server',
                any(
                    f'entity="{control_room}"' in message and f'user="{ids["client-b"]}"' in message
                    for message in notifies
                ),
            )
            check(
                'MV-FA-14 client-d\'s subscription is passed on as well, and refused by mcvideo-server'
                ' (clause 20.2.2.3.4 step 5; the 403 reached client-d in MV-FA-01)',
                any(
                    re.search(r'<mcvideo-calling-user-id[^>]*><mcvideoURI>' + re.escape(ids['client-d']), message)
                    for message in subscribes
                    if req_type('fa-user-status-determination').search(message)
                ),
            )
        elif sip_on_wire:
            sip = sip_text()
            publishes = [message for message in capture.split(sip) if message.startswith('PUBLISH sip:')]
            alias_publishes = [message for message in publishes if 'urn:3gpp:ns:mcvideoPresInfoFA:1.0' in message]
            check(
                'MV-FA-12 the alias PUBLISHes use urn:3gpp:ns:mcvideoPresInfoFA:1.0 and no MCPTT alias namespace',
                len(alias_publishes) >= 6 and not any('mcpttPresInfoFA' in message for message in publishes),
                len(alias_publishes),
            )
            check(
                'MV-FA-12 an activation has Expires 4294967295 and a deactivation Expires 0',
                any(re.search(r'(?im)^Expires:\s*4294967295', message) for message in alias_publishes)
                and any(re.search(r'(?im)^Expires:\s*0\s*$', message) for message in alias_publishes),
            )
            check(
                'MV-FA-12 the take-over carries <take-over>true</take-over>',
                any('take-over>true<' in message for message in alias_publishes),
            )
            subscribes = [message for message in capture.split(sip) if message.startswith('SUBSCRIBE sip:')]
            check(
                'MV-FA-12 the status SUBSCRIBEs carry both <req-type> values (contentType, TS 24.281 annex F.1.2)',
                any(req_type('functional-alias-status-determination').search(message) for message in subscribes)
                and any(req_type('fa-user-status-determination').search(message) for message in subscribes),
            )
            notifies = [message for message in capture.split(sip) if message.startswith('NOTIFY sip:')]
            check(
                'MV-FA-12 a per-user NOTIFY lists an alias with status="activated"',
                any(
                    re.search(r'functionalAliasID="' + re.escape(patrol_camera) + r'" status="activated"', message)
                    for message in notifies
                ),
            )
            check(
                'MV-FA-12 a per-user NOTIFY offers an alias with status="take-over-possible"',
                any(
                    re.search(
                        r'functionalAliasID="' + re.escape(control_room) + r'" status="take-over-possible"', message
                    )
                    for message in notifies
                ),
            )
            check(
                'MV-FA-12 a per-alias NOTIFY names the alias as entity and its user in "user"',
                any(
                    f'entity="{control_room}"' in message and f'user="{ids["client-b"]}"' in message
                    for message in notifies
                ),
            )
            messages = [message for message in capture.split(sip) if message.startswith('MESSAGE sip:')]
            check(
                'MV-FA-12 the binding MESSAGE carries fa-group-binding-req, <binding-ind> and <binding-fa-uri> with the group listed',
                any(
                    '<request-type>fa-group-binding-req</request-type>' in message
                    and '<binding-ind>true</binding-ind>' in message
                    and f'<binding-fa-uri>{control_room}</binding-fa-uri>' in message
                    and f'uri="{group}"' in message
                    for message in messages
                ),
            )
            check(
                'MV-FA-12 the unbinding MESSAGE carries <binding-ind>false and <unbinding-fa-uri>',
                any(
                    '<binding-ind>false</binding-ind>' in message
                    and f'<unbinding-fa-uri>{control_room}</unbinding-fa-uri>' in message
                    for message in messages
                ),
            )
            check(
                'MV-FA-12 the conference NOTIFY carries <functional-alias> for client-b',
                any('application/conference-info+xml' in message and control_room in message for message in notifies),
            )
            invites = [message for message in capture.split(sip) if message.startswith('INVITE sip:')]
            check(
                'MV-FA-12 the call to the alias carries <call-to-functional-alias-ind>true',
                any(
                    '<call-to-functional-alias-ind>true</call-to-functional-alias-ind>' in message
                    for message in invites
                ),
            )
            check(
                'MV-FA-12 the call after the 300 carries <called-functional-alias-URI> without the indication',
                any(
                    re.search(r'<called-functional-alias-URI[^>]*><mcvideoURI>' + re.escape(patrol_camera), message)
                    and 'call-to-functional-alias-ind' not in message
                    for message in invites
                ),
            )
            check(
                'MV-FA-12 the 300 names client-c in <mcvideo-request-uri>',
                re.search(
                    r'SIP/2\.0 300 [^\r\n]*\r\n(?:(?!SIP/2\.0 ).)*<mcvideo-request-uri[^>]*><mcvideoURI>'
                    + re.escape(ids['client-c']),
                    sip,
                    re.S,
                )
                is not None,
            )
            responses = [message for message in capture.split(sip) if message.startswith('SIP/2.0 403')]
            for code, text in (
                (171, 'functional alias not allowed to call this particular functional alias'),
                (172, 'functional alias not allowed to be called from this functional alias'),
            ):
                check(
                    f'MV-FA-12 the call policy refusal carries warning {code} with the text of TS 24.281 table 4.4.2-2',
                    any(re.search(rf'(?im)^Warning:\s*399 \S+ "{code} {text}"', message) for message in responses),
                )
        else:
            observations['sip_wire_checks'] = 'skipped: SIP over TLS'
        result['passed'] = True
    except (AssertionError, subprocess.SubprocessError, KeyError) as error:
        result['error'] = str(error)
    finally:
        subprocess.run(['docker', 'stop', '-t', '2', capture_name], capture_output=True)
        subprocess.run(['docker', 'stop', '-t', '2', serving_name], capture_output=True)
    output = args.artifacts / 'integration/mcvideo-functional-alias-results.json'
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
