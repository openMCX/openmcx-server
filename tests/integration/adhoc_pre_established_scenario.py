#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""Ad hoc group calls over a pre-established session.

client-a holds a pre-established session with the participating function serving it (the lab prepared with
--pre-established --private-call --adhoc): the combined MCPTT server, or with --split mcptt-part-1, which relays the
calls over the session to mcptt-server; the others are reached the usual way. The scenario checks that
  - AP-01 client-a's session is set up and confirmed (TS 24.379 clause 8.2);
  - AP-02 an ad hoc group call client-a starts with a list of users goes over the session: the participating function
    reads the REFER's own MCPTT-Info (<session-type> "adhoc", TS 24.379 clause 17.3.2.2.1 condition 2), answers the
    REFER only once the controlling function has answered the INVITE (steps 10 and 11, 2xx steps 1 to 3), the call
    reaches the listed users and speech flows; client-a's release (client clause 17.2.3.2.1, REFER "BYE" with Reason
    "User requested release") ends it for all (clause 17.4.3.2 with clause 6.3.8.1 item 3) and the session stays;
  - AP-03 an ad hoc group call by criteria goes over the session: the REFER's Refer-To names the MCPTT-Info (clause
    17.3.2.2.1 condition 1 b)), no longer refused 400;
  - AP-04 client-a, invited on demand to client-b's ad hoc group call, leaves it and rejoins it over its session: the
    Refer-To is the session identity with the MCPTT-Info in its hname "body" (clause 17.3.4.2.1), no longer refused 400;
    the INVITE goes to the session identity and the call has client-a again.

Not run by the server's CI on its own: it needs the client of the openmcx-client branch adhoc-pre-established (its
"adhoc", "adhoc criteria", "adhoc-release", "hangup" and "rejoin" commands go over an established session).

Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19), RFC 3515, RFC 4488.
"""

import argparse
import json
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ROLES = ['client-a', 'client-b', 'client-c', 'client-d']


# ------------------------------------------------------------------------------
def main():
    """Run the scenario against the lab of --compose; print the result and write
    integration/adhoc-pre-established-results.json."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--project', default='openmcx-adhoc-pre-established')
    args = parser.parse_args()
    if args.project == 'openmcx':
        parser.error('this scenario requires a separate test project')
    cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', args.project, '-f', str(args.compose.resolve())]
    generated = args.compose.resolve().parent / 'generated'
    configs = {role: json.loads((generated / f'{role}.json').read_text()) for role in ROLES}
    ids = {role: configs[role]['mcptt']['user_id'] for role in ROLES}
    # The participating function serving client-a: the combined server, or with --split mcptt-part-1 (mcptt-server then
    # controls the calls).
    part = 'mcptt-part-1' if (generated / 'mcptt-part-1.json').exists() else 'mcptt-server'
    server_cfg = json.loads((generated / f'{part}.json').read_text())
    if server_cfg.get('mcptt', {}).get('resource_sharing', 'none') == 'none':
        parser.error('the fixture must be prepared with --pre-established --private-call --adhoc')
    site = json.loads((generated / 'site.json').read_text())
    first_group = site['groups'][0]['id']
    checks = []
    result = dict(scenario='adhoc-pre-established', passed=False, checks=checks)

    # ------------------------------------------------------------------------------
    def status(role):
        """The status.json of a lab role, or {} while it has none."""
        try:
            return json.loads((args.artifacts / role / 'status.json').read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    # ------------------------------------------------------------------------------
    def command(role, text):
        """Run one command in the role's container (mcx-client)."""
        run = subprocess.run(
            cli + ['exec', '-T', role, 'mcx-client', '--config', f'/config/{role}.json', '--command', text],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if run.returncode:
            raise RuntimeError(f'{role} {text}: {run.stderr.strip() or run.stdout.strip()}')

    # ------------------------------------------------------------------------------
    def events(service, name):
        """The JSON log entries of the service whose 'event' is name."""
        run = subprocess.run(
            cli + ['logs', '--no-color', '--no-log-prefix', service], capture_output=True, text=True, timeout=30
        )
        found = []
        for line in run.stdout.splitlines():
            start = line.find('{"')
            try:
                entry = json.loads(line[start:]) if start >= 0 else {}
            except json.JSONDecodeError:
                continue
            if entry.get('event') == name:
                found.append(entry)
        return found

    # ------------------------------------------------------------------------------
    def wait(label, predicate, timeout=30):
        """Record label once predicate() holds; fail on timeout."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                checks.append(label)
                print(label, flush=True)
                return
            time.sleep(0.2)
        snapshot = {role: status(role) for role in ROLES}
        raise AssertionError(label + ' timed out: ' + json.dumps(snapshot)[:4000])

    # ------------------------------------------------------------------------------
    def matching(name, fields):
        return [
            entry
            for service in dict.fromkeys([part, 'mcptt-server'])
            for entry in events(service, name)
            if entry.get('user_id', ids['client-a']) == ids['client-a']
            and all(entry.get(key) == value for key, value in fields.items())
        ]

    # ------------------------------------------------------------------------------
    def server_event(name, **fields):
        """A predicate: the MCPTT server logged event name for client-a, with fields, more than before times."""
        before = len(matching(name, fields))
        return lambda: len(matching(name, fields)) > before

    # ------------------------------------------------------------------------------
    def session():
        """client-a's pre-established session in its status, or {}."""
        return status('client-a').get('pre_session') or {}

    # ------------------------------------------------------------------------------
    def established():
        return session().get('state') == 'established'

    # ------------------------------------------------------------------------------
    def in_call(roles):
        return lambda: all(status(role).get('call_state') not in (None, 'idle') for role in roles)

    # ------------------------------------------------------------------------------
    def idle(roles=ROLES):
        return lambda: all(status(role).get('call_state') == 'idle' for role in roles)

    # ------------------------------------------------------------------------------
    def speech(talker, listener, label):
        """talker sends speech; listener receives at least 100 packets; the floor is released."""
        before = status(listener).get('received_packets', 0)
        command(talker, 'ptt /artifacts/speech/alpha.wav')
        wait(f'{label} {talker} granted the floor', lambda: status(talker).get('talking'))
        wait(
            f'{label} {listener} receives the speech',
            lambda: status(listener).get('received_packets', 0) >= before + 100,
            20,
        )
        wait(f'{label} {talker} releases the floor', lambda: not status(talker).get('talking'), 30)

    try:
        wait(
            'four clients authorised and affiliated',
            lambda: all(status(role).get('authorized') and status(role).get('affiliated') for role in ROLES),
            90,
        )

        # AP-01 the session.
        started = server_event('pre_established_session_started')
        command('client-a', 'pre-establish')
        wait('AP-01 client-a\'s session is established', established)
        wait('AP-01 the participating function confirms the session', started)

        # AP-02 a list call over the session; released by its initiator for all.
        accepted = server_event('pre_session_refer_accepted', session_type='adhoc', kind='list')
        answered = server_event('pre_session_refer_answered', status=200)
        command('client-a', f"adhoc {ids['client-b']} {ids['client-c']}")
        wait('AP-02 the participating function accepts the ad hoc group call REFER (17.3.2.2.1)', accepted)
        wait('AP-02 the call reaches the listed users', in_call(['client-a', 'client-b', 'client-c']))
        wait('AP-02 the REFER is answered 200 (OK) after the INVITE\'s 2xx (2xx steps 2 and 3)', answered)
        speech('client-a', 'client-b', 'AP-02')
        left = server_event('pre_session_leave_requested')
        command('client-a', 'adhoc-release')
        wait('AP-02 the release REFER "BYE" reaches the participating function (17.3.3.2.1)', left)
        wait('AP-02 the call ends for all', idle(['client-a', 'client-b', 'client-c']), 30)
        wait('AP-02 the session stays', established, 10)

        # AP-03 a criteria call over the session.
        accepted = server_event('pre_session_refer_accepted', session_type='adhoc', kind='criteria')
        command('client-a', f'adhoc criteria member:{first_group}')
        wait('AP-03 the criteria REFER is accepted (17.3.2.2.1 condition 1 b))', accepted)
        wait('AP-03 the call reaches the users meeting the criteria', in_call(['client-a', 'client-b']))
        command('client-a', 'adhoc-release')
        wait('AP-03 the call ends', idle(), 30)
        wait('AP-03 the session stays', established, 10)

        # AP-04 client-a leaves client-b's call and rejoins it over its session.
        command('client-b', f"adhoc {ids['client-a']} {ids['client-c']}")
        wait('AP-04 client-b\'s ad hoc group call reaches client-a', in_call(['client-a', 'client-b', 'client-c']))
        command('client-a', 'hangup')
        wait('AP-04 client-a leaves the call', idle(['client-a']), 30)
        wait('AP-04 the call goes on', in_call(['client-b', 'client-c']), 5)
        accepted = server_event('pre_session_refer_accepted', session_type='adhoc', kind='rejoin')
        rejoined = server_event('adhoc_call_rejoined')
        command('client-a', 'rejoin')
        wait('AP-04 the rejoin REFER is accepted (17.3.4.2.1)', accepted)
        wait('AP-04 the controlling function has client-a rejoin by the session identity (17.4.4.1.1)', rejoined)
        wait('AP-04 client-a is back in the call', in_call(['client-a', 'client-b', 'client-c']))
        command('client-b', 'adhoc-release')
        wait('AP-04 the call ends', idle(), 30)
        result['passed'] = True
    except Exception as error:  # noqa: BLE001 - the result records any failure
        result['error'] = str(error)
    out = args.artifacts / 'integration' / 'adhoc-pre-established-results.json'
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2))
    print(json.dumps(dict(scenario=result['scenario'], passed=result['passed'], error=result.get('error', ''))))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
