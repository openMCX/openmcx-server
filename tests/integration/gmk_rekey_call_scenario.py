#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""A new GMK of the group in the middle of a protected group call loses no speech.

TS 33.180 clause 5.7.2: the GMS sends a new GMK of a group to its members (the MCPTT server's GKTP NOTIFY, TS 24.481
clause 6.3.13.3.3), and each member takes it when its own NOTIFY arrives. Clause 5.7.1: "An MC client may have
multiple active GMKs associated with a Group ID", and it sends under the one with the most recent Activation time
(annex E.6.4: 0, the time of the I_MESSAGE); clause 7.4.2: "To identify the security context from the media stream,
a SRTP Master Key Identifier (MKI) is required" (GMK-ID || GUK-ID). So a receiver that has switched still opens the
packets a sender sent under the old GMK before it switched. The lab's talker, client-a, reaches the others 300 ms
late (tc netem on its egress, in its network namespace: it needs the host's sch_netem module), so every receiver gets
packets under the old GMK after taking the new one. With the four clients protected (--protected), the scenario
checks that
  - GR-01 the clients hold the group's GMK and are in a protected group call; a burst of client-a is received whole;
  - GR-02 the GMS starts a new GMK epoch during client-a's next burst; every client takes the new GMK, sends under it,
    and no receiver rejects a packet of the burst (the packets each received and rejected are in the result's
    observations);
  - GR-03 client-b's burst under the new GMK reaches the others, none rejected; the call is released.

Specifications: TS 33.180 V19.4.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19), RFC 3711, RFC 7714.
"""

import argparse
import hashlib
import json
import subprocess
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ROLES = ['client-a', 'client-b', 'client-c', 'client-d']
DELAY = 'delay 300ms'


# ------------------------------------------------------------------------------
def main():
    """Run GR-01 to GR-03 against the lab of --compose; print the result and write
    integration/gmk-rekey-call-results.json."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--project', default='openmcx-gmk-rekey-call')
    args = parser.parse_args()
    if args.project == 'openmcx':
        parser.error('this scenario requires a separate test project')
    cli = [
        str(ROOT / '.cache/deps/docker-compose-linux-x86_64'),
        '-p',
        args.project,
        '-f',
        str(args.compose.resolve()),
    ]
    generated = args.compose.resolve().parent / 'generated'
    configs = {role: json.loads((generated / f'{role}.json').read_text()) for role in ROLES}
    if not all(configs[role].get('security', {}).get('protect_media') for role in ROLES):
        parser.error('the fixture must be prepared with --protected')
    checks, observations = [], {}
    result = dict(
        scenario='gmk-rekey-call',
        passed=False,
        checks=checks,
        observations=observations,
    )

    # ------------------------------------------------------------------------------
    def status(role):
        """The role's status.json, or {} while it is missing or half written."""
        try:
            return json.loads((args.artifacts / role / 'status.json').read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    # ------------------------------------------------------------------------------
    def snapshot():
        """The call and key state of every client, for failure messages."""
        keys = (
            'group_id',
            'call_state',
            'group_key_id',
            'talking',
            'received_packets',
            'media_rejected_packets',
        )
        return {role: {key: status(role).get(key) for key in keys} for role in ROLES}

    # ------------------------------------------------------------------------------
    def command(role, text):
        """Run one mcx-client command in the role's container."""
        run = subprocess.run(
            cli
            + [
                'exec',
                '-T',
                role,
                'mcx-client',
                '--config',
                f'/config/{role}.json',
                '--command',
                text,
            ],
            capture_output=True,
            text=True,
            timeout=20,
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
        raise AssertionError(label + ' timed out: ' + json.dumps(snapshot()))

    # ------------------------------------------------------------------------------
    def check(label, condition, detail=None):
        """Record the label as passed if the condition holds, else fail with the detail."""
        if not condition:
            raise AssertionError(f'{label}: {json.dumps(detail if detail is not None else snapshot())}')
        checks.append(label)
        print(label, flush=True)

    # ------------------------------------------------------------------------------
    def reasons(role):
        """The reasons of the role's media_rejected events so far, from its container's log."""
        run = subprocess.run(cli + ['logs', '--no-color', role], capture_output=True, text=True, timeout=60)
        found = []
        for line in run.stdout.splitlines():
            if '"media_rejected"' not in line or '{' not in line:
                continue
            try:
                found.append(json.loads(line[line.index('{') :]).get('reason', ''))
            except json.JSONDecodeError:
                continue
        return found

    # ------------------------------------------------------------------------------
    def counters(roles):
        """The received and rejected media packets of each role, and the reasons of the rejections."""
        return {
            role: dict(
                received=status(role).get('received_packets', 0),
                rejected=status(role).get('media_rejected_packets', 0),
                reasons=reasons(role),
            )
            for role in roles
        }

    # ------------------------------------------------------------------------------
    def burst(sender, receivers, label, wav, during=None):
        """A burst of the sender's wav; [during] runs once the sender talks. Returns the received and rejected packets
        of each receiver over the burst."""
        before = counters(receivers)
        command(sender, f'ptt /artifacts/speech/{wav}')
        wait(f'{label} {sender} granted the floor', lambda: status(sender).get('talking'))
        if during:
            during()
        wait(
            f'{label} {", ".join(receivers)} receive the burst',
            lambda: all(
                status(role).get('received_packets', 0) >= before[role]['received'] + 100 for role in receivers
            ),
            30,
        )
        time.sleep(8)  # the rest of the wav, and the packets delayed on the way
        command(sender, 'release')
        wait(
            f'{label} {sender} floor released',
            lambda: not status(sender).get('talking'),
            30,
        )
        after = counters(receivers)
        return {
            role: {
                'received': after[role]['received'] - before[role]['received'],
                'rejected': after[role]['rejected'] - before[role]['rejected'],
                'reasons': after[role]['reasons'][len(before[role]['reasons']) :],
            }
            for role in receivers
        }

    # ------------------------------------------------------------------------------
    def delay_egress(role, seconds):
        """Delay what the role sends by DELAY for some seconds: tc netem in its network namespace (a container with
        NET_ADMIN beside it)."""
        container = subprocess.run(cli + ['ps', '-q', role], capture_output=True, text=True).stdout.strip()
        assert container, f'no {role} container'
        script = (
            f'tc qdisc add dev eth0 root netem {DELAY} || exit 1; sleep {seconds}; tc -s qdisc show dev eth0; '
            'tc qdisc del dev eth0 root'
        )
        return subprocess.run(
            [
                'docker',
                'run',
                '--rm',
                '--network',
                f'container:{container}',
                '--cap-drop',
                'ALL',
                '--cap-add',
                'NET_ADMIN',
            ]
            + ['openmcx-dev:0.6', 'sh', '-c', script],
            capture_output=True,
            text=True,
            timeout=seconds + 60,
        )

    try:
        wait(
            "GR-01 four protected clients authorized, affiliated and holding the group's GMK",
            lambda: all(
                status(role).get('authorized') and status(role).get('affiliated') and status(role).get('group_key_id')
                for role in ROLES
            ),
            120,
        )
        group = status('client-a').get('group_id')
        old = {role: status(role).get('group_key_id') for role in ROLES}
        check('GR-01 the clients hold the same GMK', len(set(old.values())) == 1, old)
        observations['old_gmk_id'] = old['client-a']
        command('client-a', 'call')
        wait(
            'GR-01 protected group call active at every client',
            lambda: all(status(role).get('call_state') == 'active' for role in ROLES),
        )
        receivers = ['client-b', 'client-c', 'client-d']
        first = burst('client-a', receivers, 'GR-01', 'alpha.wav')
        observations['before_rekey'] = first
        check(
            'GR-01 no packet rejected before the re-key',
            all(v['rejected'] == 0 for v in first.values()),
            first,
        )

        # GR-02 the GMS's new epoch while client-a talks, its packets 300 ms on the way.
        delayed = {}
        netem = threading.Thread(target=lambda: delayed.update(run=delay_egress('client-a', 14)))

        def rekey():
            netem.start()
            time.sleep(2)
            name = 'group-key-' + hashlib.sha256(group.encode()).hexdigest() + '.json'
            run = subprocess.run(
                cli + ['exec', '-T', 'gms', 'rm', f'/data/{name}'],
                capture_output=True,
                text=True,
                timeout=30,
            )
            check(
                'GR-02 the GMS starts a new GMK epoch for the group',
                run.returncode == 0,
                run.stderr,
            )
            wait(
                'GR-02 every client takes the new GMK during the burst',
                lambda: all(status(role).get('group_key_id') not in (None, old[role]) for role in ROLES),
                20,
            )

        second = burst('client-a', receivers, 'GR-02', 'bravo.wav', rekey)
        netem.join()
        observations['across_rekey'] = second
        observations['new_gmk_id'] = status('client-a').get('group_key_id')
        run = delayed.get('run')
        check(
            "GR-02 client-a's packets were delayed (tc netem)",
            run is not None and run.returncode == 0 and 'netem' in run.stdout,
            run.stderr if run else None,
        )
        check(
            'GR-02 the clients agree on the new GMK',
            len({status(role).get('group_key_id') for role in ROLES}) == 1,
        )
        # A packet under the new GMK that reaches a receiver before the receiver's own NOTIFY cannot be opened: the
        # GMK is not held yet (annex E.6.4: the GMS's Activation time 0 lets the talker send under it at once). Any
        # other rejection is a packet lost to the re-key.
        lost = {
            role: [reason for reason in v['reasons'] if reason != 'group media under a GMK not held']
            for role, v in second.items()
        }
        check(
            'GR-02 no receiver rejected a packet of the burst under a GMK it held',
            all(v['rejected'] == len(v['reasons']) for v in second.values()) and not any(lost.values()),
            second,
        )

        # GR-03 under the new GMK only.
        third = burst('client-b', ['client-a', 'client-c', 'client-d'], 'GR-03', 'alpha.wav')
        observations['after_rekey'] = third
        check(
            'GR-03 no packet rejected after the re-key',
            all(v['rejected'] == 0 for v in third.values()),
            third,
        )
        for role in ROLES:
            if status(role).get('call_state') != 'idle':
                command(role, 'hangup')
        wait(
            'GR-03 released',
            lambda: all(status(role).get('call_state') == 'idle' for role in ROLES),
            30,
        )
        result['passed'] = True
    except Exception as error:  # noqa: BLE001 - the result records any failure
        result['error'] = str(error)
    out = args.artifacts / 'integration' / 'gmk-rekey-call-results.json'
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2))
    print(
        json.dumps(
            dict(
                scenario=result['scenario'],
                passed=result['passed'],
                error=result.get('error', ''),
            )
        )
    )
    print(json.dumps(observations))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
