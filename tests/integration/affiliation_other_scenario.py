#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""Affiliation of another user in mandatory mode, checked in a split lab (tools/prepare-prearranged-test.py --split
--remote-affiliation): mcptt-part-1 serves client-a and client-c, mcptt-part-2 client-b and client-d, mcptt-server
controls the groups; only client-a has <allow-request-to-affiliate-other-users> (TS 24.484 table 8.3.2.7-25).

affiliation_other_probe.py, run in a client's container, sends a raw affiliation PUBLISH naming another user in
<mcptt-request-uri> and in the PIDF (TS 24.379 clause 9.2.1.2). The scenario checks that
  - client-a's PUBLISH for client-c (served by the same participating function) adding operations-parallel, a group
    client-c is a member of, is answered 200 (OK) with a SIP-ETag (clause 9.2.2.2.3 steps 4 and 8); client-c is then
    affiliated to both groups: its participating function's status says so, the controlling function took the
    affiliation (clause 9.2.2.2.6, clause 9.2.2.3.3) and client-c's own client learns it from its affiliation NOTIFY
    (clause 9.2.2.2.5);
  - the same PUBLISH back to operations alone, with SIP-If-Match of that entity tag, is answered 200 (OK) with the same
    entity tag (RFC 3903 section 6; the target's tag is kept, a local choice), and client-c leaves operations-parallel
    on both servers and in its client; a SIP-If-Match the server never issued gets 412;
  - client-a's PUBLISH for client-d (served by mcptt-part-2) is passed on by mcptt-part-1 (clause 9.2.2.2.9 step 3)
    and answered 200 (OK) with a SIP-ETag; client-d is then affiliated to both groups at mcptt-part-2, the controlling
    function and its client, the change attributed to client-a; and back to operations alone likewise;
  - a PUBLISH from client-c (not authorised) for client-a, and one from client-b (not authorised, at mcptt-part-2) for
    client-c, passed on to mcptt-part-1, are answered 403 (Forbidden) (clause 9.2.2.2.3 step 4), and neither target's
    affiliations change;
  - client-a's PUBLISH for an MCPTT ID no server serves is answered 404 (Not Found) (clause 9.2.2.2.9 with clause
    9.2.2.2.10: no server known; mcptt-part-1 passes it to its controlling server, clause 9.2.2.2.10 NOTE 4, which
    answers 404).
The PUBLISH for client-d, and client-b's for client-c, go by mcptt-server, the participating-only server's route
(clause 9.2.2.2.10 NOTE 4), to the target's participating function, which decides step 4.

Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.484 (Rel-19), RFC 3903.
"""

import argparse
import json
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
MEMBER = 'sip:operations@mcx.test'
EXTRA = 'sip:operations-parallel@mcx.test'
UNKNOWN = 'sip:nobody-served.mcptt@mcx.test'
JOINED = ('affiliated', 'affiliating')


# ------------------------------------------------------------------------------
def main():
    """Run the scenario against the lab of --compose; print the result and write
    integration/affiliation-other-results.json."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--project', default='openmcx-affiliation-other')
    args = parser.parse_args()
    if args.project == 'openmcx':
        parser.error('this scenario requires a separate test project')
    cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', args.project, '-f', str(args.compose.resolve())]
    services = json.loads(args.compose.read_text()).get('services', {})
    tls = '--disable-tls' not in ' '.join(str(part) for part in services.get('client-a', {}).get('command', []))
    generated = args.compose.resolve().parent / 'generated'
    ids = {role: json.loads((generated / f'{role}.json').read_text())['mcptt']
           for role in ('client-a', 'client-b', 'client-c', 'client-d')}
    checks, observations = [], {}
    result = dict(scenario='affiliation-other', passed=False, checks=checks, observations=observations)

    # ------------------------------------------------------------------------------
    def status(role):
        """The status.json of a lab role, or {} while it has none."""
        try:
            return json.loads((args.artifacts / role / 'status.json').read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    # ------------------------------------------------------------------------------
    def wait(label, predicate, timeout=30, detail=None):
        """Record label once predicate() holds; fail on timeout with detail()."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                checks.append(label)
                print(label, flush=True)
                return
            time.sleep(0.2)
        raise AssertionError(label + ' timed out' + (': ' + json.dumps(detail())[:2000] if detail else ''))

    # ------------------------------------------------------------------------------
    def expect(label, condition, detail=None):
        """Record label if condition holds; fail with detail otherwise."""
        if not condition:
            raise AssertionError(f'{label}: {json.dumps(detail)[:2000]}')
        checks.append(label)
        print(label, flush=True)

    # ------------------------------------------------------------------------------
    def events(server, names):
        """A server's JSON log entries whose 'event' is one of names, in log order."""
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
    def publish(name, sender, target, target_client, groups, if_match=None):
        """affiliation_other_probe.py in sender's container; records and returns [status, headers]."""
        probe = ['python3', '/tmp/affiliation_other_probe.py', '--config', f'/config/{sender}.json', '--target', target,
                 '--target-client', target_client, '--groups', ','.join(groups)]
        probe += [] if tls else ['--disable-tls']
        probe += ['--if-match', if_match] if if_match else []
        run = subprocess.run(cli + ['exec', '-T', sender] + probe, capture_output=True, text=True, timeout=60)
        if run.returncode:
            raise AssertionError(f'{name}: probe: ' + (run.stderr.strip() or run.stdout.strip())[-2000:])
        answer = json.loads(run.stdout.strip().splitlines()[-1])
        observations[name] = answer
        return answer

    # ------------------------------------------------------------------------------
    def groups_at(server, user):
        """The groups server's status lists user as affiliated to."""
        return set(status(server).get('affiliations', {}).get(user, []))

    # ------------------------------------------------------------------------------
    def client_groups(role):
        """The groups role's client counts itself affiliated to, from its affiliation NOTIFY."""
        return {group for group, state in status(role).get('affiliations', {}).items() if state in JOINED}

    # ------------------------------------------------------------------------------
    def controller_groups(user):
        """The groups mcptt-server, the controlling function, has user affiliated to (its status lists the
        affiliations it took from the participating functions, clause 9.2.2.3.3)."""
        return groups_at('mcptt-server', user)

    # ------------------------------------------------------------------------------
    def affiliated_everywhere(role, server, groups):
        """role's user affiliated to exactly groups at its participating function, the controlling function and in
        its own client."""
        user = ids[role]['user_id']
        return (groups_at(server, user) == groups and controller_groups(user) == groups
                and client_groups(role) == groups)

    # ------------------------------------------------------------------------------
    def snapshot(role, server):
        """What the servers and the client of role say, for a failure's detail."""
        user = ids[role]['user_id']
        return dict(participating=sorted(groups_at(server, user)), controlling=sorted(controller_groups(user)),
                    client=status(role).get('affiliations'))

    try:
        for role in ids:
            wait(f'{role} authorised and affiliated', lambda role=role: status(role).get('authorized')
                 and status(role).get('affiliated'), 90)
        for server, roles in (('mcptt-part-1', ('client-a', 'client-c')), ('mcptt-part-2', ('client-b', 'client-d'))):
            for role in roles:
                wait(f'{role} affiliated to {MEMBER} alone at {server}, the controlling function and its client',
                     lambda role=role, server=server: affiliated_everywhere(role, server, {MEMBER}), 30,
                     lambda role=role, server=server: snapshot(role, server))
        for role in ('client-a', 'client-b', 'client-c'):
            for name in ('affiliation_probe.py', 'affiliation_other_probe.py', 'sip_negative.py'):
                subprocess.run(cli + ['cp', str(HERE / name), f'{role}:/tmp/{name}'], check=True, capture_output=True)
        both = {MEMBER, EXTRA}

        # The target served by the same participating function (clause 9.2.2.2.3), then by the other (clause
        # 9.2.2.2.9).
        for target, server, local in (('client-c', 'mcptt-part-1', True), ('client-d', 'mcptt-part-2', False)):
            user, client = ids[target]['user_id'], ids[target]['client_id']
            where = 'same server' if local else 'other server'
            code, headers = publish(f'{target}_add', 'client-a', user, client, [MEMBER, EXTRA])
            etag = headers.get('sip-etag')
            expect(f'{where}: client-a affiliating {target} to {EXTRA} -> 200 with SIP-ETag and Expires 4294967295',
                   code == 200 and etag and headers.get('expires') == '4294967295', [code, headers])
            wait(f'{where}: {target} affiliated to both groups at {server}, the controlling function and its client',
                 lambda target=target, server=server: affiliated_everywhere(target, server, both), 30,
                 lambda target=target, server=server: snapshot(target, server))
            done = [entry for entry in events(server, {'affiliated'})
                    if entry.get('user_id') == user and entry.get('by') == ids['client-a']['user_id']
                    and set(entry.get('groups', [])) == both]
            expect(f'{where}: {server} logged the change of {target} as client-a\'s', done,
                   events(server, {'affiliated'})[-4:])
            if not local:
                relayed = [entry for entry in events('mcptt-part-1', {'affiliation_change_relayed'})
                           if entry.get('target') == user and entry.get('user_id') == ids['client-a']['user_id']]
                expect(f'{where}: mcptt-part-1 passed the PUBLISH for {target} on (clause 9.2.2.2.9)', relayed,
                       events('mcptt-part-1', {'affiliation_change_relayed', 'affiliation_change_rejected'})[-4:])
            stale = publish(f'{target}_stale_etag', 'client-a', user, client, [MEMBER], 'never-issued-etag')
            expect(f'{where}: SIP-If-Match never issued -> 412', stale[0] == 412, stale)
            expect(f'{where}: {target} still affiliated to both groups after the 412',
                   affiliated_everywhere(target, server, both), snapshot(target, server))
            code, headers = publish(f'{target}_remove', 'client-a', user, client, [MEMBER], etag)
            expect(f'{where}: client-a taking {target} back to {MEMBER} with SIP-If-Match -> 200, same SIP-ETag',
                   code == 200 and headers.get('sip-etag') == etag, [code, headers, etag])
            wait(f'{where}: {target} affiliated to {MEMBER} alone again at {server}, the controlling function and '
                 'its client',
                 lambda target=target, server=server: affiliated_everywhere(target, server, {MEMBER}), 30,
                 lambda target=target, server=server: snapshot(target, server))

        # Clause 9.2.2.2.3 step 4: no <allow-request-to-affiliate-other-users>, no change.
        for sender, target, server, where in (('client-c', 'client-a', 'mcptt-part-1', 'same server'),
                                              ('client-b', 'client-c', 'mcptt-part-1', 'other server')):
            user, client = ids[target]['user_id'], ids[target]['client_id']
            answer = publish(f'{sender}_for_{target}', sender, user, client, [MEMBER, EXTRA])
            expect(f'{where}: {sender} (not authorised) affiliating {target} -> 403', answer[0] == 403, answer)
            refused = [entry for entry in events(server, {'affiliation_change_rejected'})
                       if entry.get('target') == user and entry.get('user_id') == ids[sender]['user_id']
                       and entry.get('status') == 403]
            expect(f'{where}: refused by {server}, the target\'s participating function', refused,
                   events(server, {'affiliation_change_rejected', 'affiliation_change_relayed'})[-4:])
            time.sleep(2)
            expect(f'{where}: {target} still affiliated to {MEMBER} alone',
                   affiliated_everywhere(target, server, {MEMBER}), snapshot(target, server))

        answer = publish('unknown_target', 'client-a', UNKNOWN, 'urn:uuid:00000000-0000-4000-8000-000000000000',
                         [MEMBER])
        expect('client-a affiliating an MCPTT ID no server serves -> 404', answer[0] == 404, answer)
        unknown = [entry for server in ('mcptt-part-1', 'mcptt-server')
                   for entry in events(server, {'affiliation_change_rejected'})
                   if entry.get('target') == UNKNOWN and entry.get('status') == 404]
        expect('the 404 decided for want of a server serving the target', unknown)
        result['passed'] = True
    except Exception as error:  # noqa: BLE001 - the result records any failure
        result['error'] = str(error)
    out = args.artifacts / 'integration' / 'affiliation-other-results.json'
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2))
    print(json.dumps(dict(scenario=result['scenario'], passed=result['passed'], error=result.get('error', ''))))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
