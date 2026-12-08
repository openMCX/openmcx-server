#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""The acknowledged group call: timer TNG1 and the required members of a prearranged group.

Run in a lab prepared with --acknowledged-groups: two groups of the four clients whose required member
(<on-network-required>) is client-b, with timer TNG1 (acknowledged call setup timer) of 4 s and one member
acknowledging enough to start; at the expiry of TNG1 one group proceeds, the other abandons. client-b answers
manually where it has to stay silent or decline. The scenario checks, at the controlling function (TS 24.379 clause
6.3.3.3):
  - AK-01 every required member answers: TNG1 is stopped and client-a gets its 200 (OK) at once, without a warning;
  - AK-02 "proceed", client-b silent: client-a's 200 (OK) waits for the expiry of TNG1 although the other members have
    answered, and carries warning "111 group call proceeded without all required group members" (step 1 a)); the SIP
    INFO request after its ACK names client-b in <non-acknowledged-user>; client-b, answering later, joins the call;
  - AK-03 "proceed", client-b declines: once every other member has answered, the 200 (OK) with warning 111 comes
    before TNG1 expires, and the SIP INFO request names client-b;
  - AK-04 "abandon", client-b silent: at the expiry of TNG1 client-a gets 480 (Temporarily Unavailable) with warning
    "112 group call abandoned due to required group members not part of the group session" (step 2 a)); the members
    that had answered are released and client-b's invitation is cancelled (steps 2 b) and c));
  - AK-05 "abandon", client-b declines: its final response is forwarded to client-a with warning 112 before TNG1
    expires, and the others are released;
  - AK-06 "proceed", client-c the originator, whose user profile has no
    <allow-to-receive-non-acknowledged-users-information>: warning 111, and no list.
The times of TNG1 are measured at the originator (observations) and, exactly, in the capture
(verify_acknowledged_call.py).

Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19).
"""

import argparse
import json
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ROLES = ['client-a', 'client-b', 'client-c', 'client-d']
TNG1 = 4.0
WARNING_111 = '111 group call proceeded without all required group members'
WARNING_112 = '112 group call abandoned due to required group members not part of the group session'


# ------------------------------------------------------------------------------
def main():
    """Run the scenario against the lab of --compose; print the result and write
    integration/acknowledged-call-results.json."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--project', default='openmcx-acknowledged-call')
    args = parser.parse_args()
    if args.project == 'openmcx':
        parser.error('this scenario requires a separate test project')
    cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', args.project, '-f', str(args.compose.resolve())]
    checks, observations = [], {}
    result = dict(scenario='acknowledged-call', passed=False, checks=checks, observations=observations)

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
        run = subprocess.run(
            cli + ['exec', '-T', role, 'mcx-client', '--config', f'/config/{role}.json', '--command', text],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if run.returncode:
            raise RuntimeError(f'{role} {text}: {run.stderr.strip() or run.stdout.strip()}')

    # ------------------------------------------------------------------------------
    def wait(label, predicate, timeout=30):
        """Record label once predicate() holds; fail on timeout."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                checks.append(label)
                print(label, flush=True)
                return
            time.sleep(0.1)
        raise AssertionError(label + ' timed out: ' + json.dumps({role: status(role) for role in ROLES})[:4000])

    # ------------------------------------------------------------------------------
    def check(label, condition, detail=''):
        """Record label when condition holds; fail otherwise."""
        if not condition:
            raise AssertionError(f'{label} failed: {detail}')
        checks.append(label)
        print(label, flush=True)

    # ------------------------------------------------------------------------------
    def server_events(name):
        """The MCPTT server's events of a name, in order."""
        run = subprocess.run(
            cli + ['logs', '--no-color', '--no-log-prefix', 'mcptt-server'], capture_output=True, text=True, timeout=30
        )
        found = []
        for line in run.stdout.splitlines():
            if f'"{name}"' not in line:
                continue
            try:
                entry = json.loads(line[line.index('{') :])
            except ValueError:
                continue
            if entry.get('event') == name:
                found.append(entry)
        return found

    # ------------------------------------------------------------------------------
    def select(roles, group):
        """Select (and affiliate the roles to) the group; wait until each is affiliated and on it."""
        for role in roles:
            command(role, 'group ' + group)
        wait(
            f'{", ".join(roles)} on {group}',
            lambda: all(status(role).get('affiliated') and status(role).get('group_id') == group for role in roles),
        )

    def state(role):
        return status(role).get('call_state')

    def in_call(role):
        return state(role) == 'active'

    def acknowledged(role):
        return status(role).get('acknowledged_call') or {}

    # ------------------------------------------------------------------------------
    def idle(label):
        """Wait until no client is in a call."""
        wait(label, lambda: all(state(role) == 'idle' for role in ROLES))

    # ------------------------------------------------------------------------------
    def call(role):
        """Start a call from role; the time it started."""
        command(role, 'call')
        return time.monotonic()

    # ------------------------------------------------------------------------------
    def failed(role, before):
        """The role's new call failure, once its call has failed; None until then."""
        failure = status(role).get('last_call_failure')
        return failure if failure and failure != before and state(role) == 'idle' else None

    try:
        wait(
            'four clients authorised and affiliated',
            lambda: all(status(role).get('authorized') and status(role).get('affiliated') for role in ROLES),
            90,
        )
        base = status('client-a').get('group_id')
        ids = {role: status(role).get('user_id') for role in ROLES}
        proceed, abandon = (base.replace('@', f'-ack{action}@') for action in ('proceed', 'abandon'))
        timers = len(server_events('acknowledged_call_timer_started'))

        # AK-01: the required member answers (automatic commencement): no wait for TNG1, no warning.
        select(ROLES, proceed)
        started = call('client-a')
        wait('AK-01 every member is in the call', lambda: all(in_call(role) for role in ROLES))
        elapsed = time.monotonic() - started
        observations['AK-01'] = dict(answer_after_s=round(elapsed, 2), acknowledged_call=acknowledged('client-a'))
        check('AK-01 the 200 (OK) does not wait for TNG1', elapsed < TNG1 - 1, f'{elapsed:.2f} s')
        check(
            'AK-01 no warning 111: every required member acknowledged',
            not acknowledged('client-a') and not status('client-a').get('last_call_failure'),
            json.dumps(acknowledged('client-a')),
        )
        events = server_events('acknowledged_call_timer_started')
        check(
            'AK-01 the server started TNG1 for the required member client-b',
            len(events) == timers + 1
            and events[-1].get('required') == [ids['client-b']]
            and events[-1].get('timeout_ms') == int(TNG1 * 1000)
            and events[-1].get('action') == 'proceed',
            json.dumps(events[-1:]),
        )
        ended = server_events('acknowledged_call_timer_ended')
        check(
            'AK-01 the server stopped TNG1 on the required member\'s 200 (OK)',
            bool(ended) and ended[-1].get('outcome') == 'acknowledged' and not ended[-1].get('expired'),
            json.dumps(ended[-1:]),
        )
        command('client-a', 'hangup')
        idle('AK-01 the call ends')

        # AK-02: "proceed"; client-b does not answer.
        command('client-b', 'answer-mode manual')
        time.sleep(1.5)  # its settings PUBLISH reaches the server
        started = call('client-a')
        wait('AK-02 client-b is invited and does not answer', lambda: state('client-b') == 'ringing')
        wait('AK-02 client-c and client-d have answered', lambda: in_call('client-c') and in_call('client-d'))
        time.sleep(1.0)
        check(
            'AK-02 client-a is not answered while TNG1 runs, the other members in the call',
            state('client-a') == 'calling' and time.monotonic() - started < TNG1,
            f'{state("client-a")} after {time.monotonic() - started:.2f} s',
        )
        wait('AK-02 client-a is answered', lambda: in_call('client-a'))
        elapsed = time.monotonic() - started
        check('AK-02 the 200 (OK) came at the expiry of TNG1', TNG1 - 0.5 <= elapsed <= TNG1 + 3, f'{elapsed:.2f} s')
        wait(
            'AK-02 warning 111 shown and the SIP INFO request names client-b as not acknowledged',
            lambda: (
                acknowledged('client-a').get('proceeded_without_required')
                and acknowledged('client-a').get('non_acknowledged_users') == [ids['client-b']]
            ),
        )
        observations['AK-02'] = dict(answer_after_s=round(elapsed, 2), acknowledged_call=acknowledged('client-a'))
        ended = server_events('acknowledged_call_timer_ended')
        check(
            'AK-02 the server proceeded at the expiry of TNG1 without client-b',
            ended[-1].get('outcome') == 'proceed'
            and ended[-1].get('expired') is True
            and ended[-1].get('missing') == [ids['client-b']],
            json.dumps(ended[-1:]),
        )
        check('AK-02 client-b is still invited', state('client-b') == 'ringing', str(state('client-b')))
        command('client-b', 'answer')
        wait('AK-02 client-b, answering later, joins the call (NOTE 1)', lambda: in_call('client-b'))
        command('client-a', 'hangup')
        idle('AK-02 the call ends')

        # AK-03: "proceed"; client-b declines before TNG1 expires.
        started = call('client-a')
        wait('AK-03 client-b is invited', lambda: state('client-b') == 'ringing')
        wait('AK-03 client-c and client-d have answered', lambda: in_call('client-c') and in_call('client-d'))
        command('client-b', 'reject')
        wait('AK-03 client-a is answered', lambda: in_call('client-a'))
        elapsed = time.monotonic() - started
        check('AK-03 the 200 (OK) came before TNG1 expired', elapsed < TNG1 - 0.5, f'{elapsed:.2f} s')
        wait(
            'AK-03 warning 111 shown and the SIP INFO request names client-b as not acknowledged',
            lambda: (
                acknowledged('client-a').get('proceeded_without_required')
                and acknowledged('client-a').get('non_acknowledged_users') == [ids['client-b']]
            ),
        )
        observations['AK-03'] = dict(answer_after_s=round(elapsed, 2), acknowledged_call=acknowledged('client-a'))
        ended = server_events('acknowledged_call_timer_ended')
        check(
            'AK-03 the server stopped TNG1 and proceeded on the refusal',
            ended[-1].get('outcome') == 'proceed' and not ended[-1].get('expired'),
            json.dumps(ended[-1:]),
        )
        command('client-a', 'hangup')
        idle('AK-03 the call ends')

        # AK-06: "proceed"; the originator client-c may not receive the list.
        infos = len(server_events('non_acknowledged_users'))
        started = call('client-c')
        wait('AK-06 client-b is invited and does not answer', lambda: state('client-b') == 'ringing')
        wait('AK-06 client-c is answered', lambda: in_call('client-c'), 20)
        wait('AK-06 warning 111 shown to client-c', lambda: acknowledged('client-c').get('proceeded_without_required'))
        wait('AK-06 the server has decided on the list', lambda: len(server_events('non_acknowledged_users')) > infos)
        time.sleep(1.0)
        decided = server_events('non_acknowledged_users')[-1]
        check(
            'AK-06 no list for an originator without <allow-to-receive-non-acknowledged-users-information>',
            decided.get('sent') is False
            and decided.get('users') == [ids['client-b']]
            and acknowledged('client-c').get('non_acknowledged_users') == [],
            json.dumps(dict(server=decided, client=acknowledged('client-c'))),
        )
        observations['AK-06'] = dict(
            answer_after_s=round(time.monotonic() - started, 2), acknowledged_call=acknowledged('client-c')
        )
        command('client-c', 'hangup')
        idle('AK-06 the call ends, client-b\'s invitation with it')

        # AK-04: "abandon"; client-b does not answer.
        select(ROLES, abandon)
        before = status('client-a').get('last_call_failure')
        started = call('client-a')
        wait('AK-04 client-b is invited and does not answer', lambda: state('client-b') == 'ringing')
        wait('AK-04 client-c and client-d have answered', lambda: in_call('client-c') and in_call('client-d'))
        time.sleep(1.0)
        check(
            'AK-04 client-a is not answered while TNG1 runs',
            state('client-a') == 'calling' and time.monotonic() - started < TNG1,
            f'{state("client-a")} after {time.monotonic() - started:.2f} s',
        )
        wait('AK-04 the call fails', lambda: failed('client-a', before) is not None)
        elapsed = time.monotonic() - started
        failure = failed('client-a', before)
        observations['AK-04'] = dict(failure_after_s=round(elapsed, 2), failure=failure)
        check(
            'AK-04 480 with warning 112 at the expiry of TNG1',
            failure.get('status') == 480 and WARNING_112 in failure.get('warning', '') and elapsed >= TNG1 - 0.5,
            f'{failure} after {elapsed:.2f} s',
        )
        idle('AK-04 the members that answered are released and client-b\'s invitation is cancelled')
        ended = server_events('acknowledged_call_timer_ended')
        check(
            'AK-04 the server abandoned at the expiry of TNG1',
            ended[-1].get('outcome') == 'abandon' and ended[-1].get('expired') is True,
            json.dumps(ended[-1:]),
        )

        # AK-05: "abandon"; client-b declines before TNG1 expires.
        before = status('client-a').get('last_call_failure')
        failures = len(server_events('acknowledged_call_abandoned'))
        started = call('client-a')
        wait('AK-05 client-b is invited', lambda: state('client-b') == 'ringing')
        wait('AK-05 client-c and client-d have answered', lambda: in_call('client-c') and in_call('client-d'))
        command('client-b', 'reject')
        wait(
            'AK-05 the call fails',
            lambda: len(server_events('acknowledged_call_abandoned')) > failures and state('client-a') == 'idle',
        )
        elapsed = time.monotonic() - started
        failure = status('client-a').get('last_call_failure') or {}
        observations['AK-05'] = dict(failure_after_s=round(elapsed, 2), failure=failure)
        check(
            'AK-05 client-b\'s 480 forwarded with warning 112 before TNG1 expired',
            failure.get('status') == 480 and WARNING_112 in failure.get('warning', '') and elapsed < TNG1 - 0.5,
            f'{failure} after {elapsed:.2f} s',
        )
        idle('AK-05 the members that answered are released')
        ended = server_events('acknowledged_call_timer_ended')
        check(
            'AK-05 the server stopped TNG1 and abandoned on the refusal',
            ended[-1].get('outcome') == 'abandon' and not ended[-1].get('expired'),
            json.dumps(ended[-1:]),
        )
        observations['users'] = ids
        observations['groups'] = dict(proceed=proceed, abandon=abandon)
        observations['tng1_s'] = TNG1
        result['passed'] = True
    except Exception as error:  # noqa: BLE001 - the result records any failure
        result['error'] = str(error)
    finally:
        # Leave client-b answering automatically again.
        try:
            if status('client-b').get('call_state') == 'idle':
                command('client-b', 'answer-mode auto')
        except Exception:  # noqa: BLE001 - best effort
            pass
    out = args.artifacts / 'integration' / 'acknowledged-call-results.json'
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2))
    print(json.dumps(dict(scenario=result['scenario'], passed=result['passed'], error=result.get('error', ''))))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
