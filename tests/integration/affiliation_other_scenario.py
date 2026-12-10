#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""Affiliation of other users. In a split lab (tools/prepare-prearranged-test.py --split --remote-affiliation), the
MCPTT mandatory mode, on one server and passed on; in a lab with MCData (--mcdata --remote-affiliation, one server),
the three MCData procedures. Only client-a has <allow-request-affiliated-groups> and
<allow-request-to-affiliate-other-users> (TS 24.484 tables 8.3.2.7-24 and 8.3.2.7-25; MCData tables 10.3.2.7-5 and
10.3.2.7-6).

MCPTT (split lab): mcptt-part-1 serves client-a and client-c, mcptt-part-2 client-b and client-d, mcptt-server
controls the groups.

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

MCData (mcdata-server serves the four clients; client-c is the target, its groups operations and operations-nosds,
of which every client is a member), with the Linux client's commands (mcx-client --command) and, for the refusals,
the raw requests of affiliation_other_probe.py --service mcdata:
  - MD-01 client-a's subscription to client-c's affiliation status (TS 24.282 clause 8.2.3) is accepted (clause
    8.3.2.4 steps 4 and 5) for at most 3600 s, and its NOTIFY (clause 8.3.2.5) gives client-a client-c's client and
    groups;
  - MD-02 client-a affiliates client-c to operations-nosds in mandatory mode (clause 8.2.2, a PUBLISH naming client-c):
    mcdata-server takes it as client-a's change of client-c (clause 8.3.2.3 steps 1 to 4), and both client-c's own
    client and client-a learn it by NOTIFY;
  - MD-03 client-c's own next PUBLISH, with the entity tag of its own publication (RFC 3903 section 6), is accepted:
    the mandatory-mode change kept client-c's entity tag (a local choice); client-c leaves operations-nosds;
  - MD-04 refusals: a SIP-If-Match never issued -> 412; client-b (not authorised) changing client-c -> 403 (clause
    8.3.2.3 step 4); client-b subscribing to client-c's status -> 403 (clause 8.3.2.4 step 4); client-b's request in
    negotiated mode -> 403 (clause 8.3.2.8 step 3), and client-c receives nothing; client-a naming an MCData ID that is
    not served -> 404 (clauses 8.3.2.9 and 8.3.2.10: no other MCData server); client-c's affiliations unchanged;
  - MD-05 client-a's request in negotiated mode (clause 8.2.4) reaches client-c's client (clause 8.3.2.8 steps 4 and
    5) with client-a as the requester, its 200 (OK) comes back to client-a, and client-c's acceptance (clause 8.2.5)
    affiliates it to operations-nosds, which client-a's subscription reports;
  - MD-06 client-a's de-subscription ends its subscription at mcdata-server.
On separate MCData servers (--split-mcdata: client-a and client-c at mcdata-part-1, client-b and client-d at
mcdata-part-2, mcdata-server controlling) the target is client-d and the user without the rights client-c, so that
every request above is forwarded by mcdata-part-1 and mcdata-server to mcdata-part-2 (TS 24.282 clauses 8.3.2.9 and
8.3.2.10; the MESSAGE of negotiated mode likewise), which decides; then:
  - MD-07 both forwarding servers logged each request forwarded and each final response and NOTIFY forwarded back,
    keep no forwarded subscription after its end, and the 404 was decided by the controlling server.

Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.282 V19.7.0 (Rel-19), TS 24.484 (Rel-19), RFC 3903, RFC 6665.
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
    # A split lab has an MCData server too, without the MCData groups of --mcdata: the MCData part runs on one server.
    split = 'mcptt-part-1' in services
    mcdata = 'mcdata-server' in services and not split
    split_data = mcdata and 'mcdata-part-1' in services
    if not split and not mcdata:
        parser.error('this scenario needs a split lab or a lab with MCData')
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

    # ------------------------------------------------------------------------------
    def command(role, text):
        """One mcx-client command in role's container."""
        run = subprocess.run(cli + ['exec', '-T', role, 'mcx-client', '--config', f'/config/{role}.json', '--command',
                                    text], capture_output=True, text=True, timeout=30)
        if run.returncode:
            raise AssertionError(f'{role} {text}: ' + (run.stderr.strip() or run.stdout.strip())[-2000:])

    # ------------------------------------------------------------------------------
    def mcdata_part():
        """The MCData checks MD-01 to MD-06 (see the module docstring)."""
        configs = {role: json.loads((generated / f'{role}.json').read_text()) for role in ids}
        data = {role: configs[role]['mcdata']['user_id'] for role in ids}
        group = configs['client-a']['mcdata']['group_id']
        group_user, domain = group.split(':', 1)[1].split('@', 1)
        extra = f'sip:{group_user}-nosds@{domain}'
        # On separate MCData servers (--split-mcdata: client-a and the target at mcdata-part-1, client-b and client-d
        # at mcdata-part-2 under the controlling mcdata-server) the target is served by the other participating
        # server than the requester, and the user without the rights by the requester's: every request goes through
        # mcdata-part-1 and mcdata-server to mcdata-part-2 (TS 24.282 clauses 8.3.2.9 and 8.3.2.10).
        target_role, other_role = ('client-d', 'client-c') if split_data else ('client-c', 'client-b')
        home = 'mcdata-part-2' if split_data else 'mcdata-server'
        servers = ('mcdata-part-1', 'mcdata-server', 'mcdata-part-2') if split_data else ('mcdata-server',)
        target = data[target_role]
        both = {group, extra}
        unknown = 'sip:nobody-served.mcdata@' + domain
        # For verify_mcdata_affiliation_other.py.
        observations['mcdata_ids'] = dict(requester=data['client-a'], target=target, unknown=unknown)

        def served():
            """The record of the target at the MCData server serving it."""
            return status(home).get('users', {}).get(target, {})

        def server_groups():
            return set(served().get('groups', []))

        def own_groups():
            """The groups the target's own client counts itself affiliated to (its own NOTIFY)."""
            return set(status(target_role).get('mcdata_affiliations') or [])

        def seen_by_a():
            """the target's affiliation as client-a's subscription reports it."""
            return (status('client-a').get('mcdata_target_affiliations') or {}).get(target, {})

        def subscriptions():
            return status(home).get('affiliation_subscriptions', [])

        def snapshot():
            return dict(server=served(), own=status(target_role).get('mcdata_affiliations'), seen_by_a=seen_by_a(),
                        subscriptions=subscriptions(), command=status(target_role).get('mcdata_affiliation_command'))

        def probe(name, sender, user, groups, if_match=None, subscribe=False):
            """affiliation_other_probe.py --service mcdata in sender's container; records and returns [status, ...]."""
            run_probe = ['python3', '/tmp/affiliation_other_probe.py', '--config', f'/config/{sender}.json',
                         '--service', 'mcdata', '--target', user, '--target-client',
                         served().get('client_id') or 'unknown', '--groups', ','.join(groups)]
            run_probe += [] if tls else ['--disable-tls']
            run_probe += ['--if-match', if_match] if if_match else []
            run_probe += ['--subscribe'] if subscribe else []
            run = subprocess.run(cli + ['exec', '-T', sender] + run_probe, capture_output=True, text=True, timeout=60)
            if run.returncode:
                raise AssertionError(f'{name}: probe: ' + (run.stderr.strip() or run.stdout.strip())[-2000:])
            answer = json.loads(run.stdout.strip().splitlines()[-1])
            observations['mcdata_' + name] = answer
            return answer

        for role in ids:
            wait(f'MD-00 {role} MCData-authorised and affiliated',
                 lambda role=role: status(role).get('mcdata_authorized') and status(role).get('mcdata_affiliated'), 90)
        # The target's starting groups: client-c's is the group alone; client-d of a split lab has the alert-only
        # group too (its configuration in the split labs).
        wait(f'MD-00 the target affiliated to {group} (and not {extra}) at its MCData server as in its client',
             lambda: group in server_groups() and extra not in server_groups() and own_groups() == server_groups(),
             30, snapshot)
        alone = server_groups()
        both = alone | {extra}
        for role in ('client-a', other_role):
            for name in ('affiliation_probe.py', 'affiliation_other_probe.py', 'sip_negative.py'):
                subprocess.run(cli + ['cp', str(HERE / name), f'{role}:/tmp/{name}'], check=True, capture_output=True)

        # MD-01 clauses 8.2.3, 8.3.2.4 and 8.3.2.5.
        command('client-a', f'mcdata-affiliation-subscribe {target}')
        wait('MD-01 client-a\'s subscription to client-c\'s status accepted at its MCData server, at most 3600 s',
             lambda: any(entry.get('served') == target and entry.get('subscriber') == data['client-a']
                         and entry.get('expires', 0) <= time.time() + 3600 for entry in subscriptions()), 20, snapshot)
        wait('MD-01 its NOTIFY gives client-a client-c\'s client and groups',
             lambda: seen_by_a().get('client_id') == served().get('client_id')
             and set(seen_by_a().get('groups', [])) == alone, 20, snapshot)

        # MD-02 clause 8.2.2 in mandatory mode, clause 8.3.2.3.
        command('client-a', f'mcdata-affiliate-remote {target} {extra} affiliate mandatory')
        wait(f'MD-02 the target affiliated to {extra} by client-a at its MCData server, in its own client and as client-a '
             'sees it', lambda: server_groups() == both and own_groups() == both
             and set(seen_by_a().get('groups', [])) == both, 30, snapshot)
        changed = [entry for entry in events(home, {'mcdata_affiliated'})
                   if entry.get('user_id') == target and entry.get('by') == data['client-a']]
        expect('MD-02 its MCData server logged the change of the target as client-a\'s', changed,
               events(home, {'mcdata_affiliated'})[-4:])

        # MD-03 RFC 3903 section 6: the target's own entity tag is still the current one.
        refusals_before = len([entry for entry in events(home, {'mcdata_rejected'})
                               if entry.get('request') == 'affiliation' and entry.get('status') == 412])
        command(target_role, f'mcdata-deaffiliate {extra}')
        wait(f'MD-03 the target left {extra} by its own PUBLISH', lambda: server_groups() == alone
             and own_groups() == alone and set(seen_by_a().get('groups', [])) == alone, 30, snapshot)
        refusals = [entry for entry in events(home, {'mcdata_rejected'})
                    if entry.get('request') == 'affiliation' and entry.get('status') == 412]
        expect('MD-03 client-c\'s PUBLISH with its own entity tag was not refused 412',
               len(refusals) == refusals_before,
               refusals[-3:])

        # MD-04 the refusals.
        answer = probe('stale_etag', 'client-a', target, [group, extra], 'never-issued-etag')
        expect('MD-04 SIP-If-Match never issued -> 412', answer[0] == 412, answer)
        answer = probe('b_for_c', other_role, target, [group, extra])
        expect('MD-04 a user without the rights affiliating the target -> 403', answer[0] == 403, answer)
        answer = probe('b_subscribes_c', other_role, target, [], subscribe=True)
        expect('MD-04 a user without the rights subscribing to client-c\'s status -> 403', answer[0] == 403, answer)
        command(other_role, f'mcdata-affiliate-remote {target} {extra} affiliate negotiated')
        wait('MD-04 client-b\'s request in negotiated mode refused 403 at its MCData server',
             lambda: any(entry.get('user_id') == data[other_role] and entry.get('target') == target
                         and entry.get('status') == 403
                         for entry in events(home, {'mcdata_negotiated_affiliation_rejected'})), 20)
        answer = probe('unknown_target', 'client-a', unknown, [group])
        expect('MD-04 client-a affiliating an MCData ID not served -> 404', answer[0] == 404, answer)
        time.sleep(2)
        expect('MD-04 the target still affiliated to its groups alone and asked nothing',
               server_groups() == alone and own_groups() == alone
               and not status(target_role).get('mcdata_affiliation_command'), snapshot())
        rejected = [entry for server in servers for entry in events(
            server, {'mcdata_affiliation_change_rejected', 'mcdata_affiliation_subscription_rejected'})]
        expect('MD-04 its MCData server logged the 403s and the 404',
               any(entry.get('user_id') == data[other_role] and entry.get('status') == 403
                   and entry['event'] == 'mcdata_affiliation_change_rejected' for entry in rejected)
               and any(entry.get('user_id') == data[other_role] and entry.get('status') == 403
                       and entry['event'] == 'mcdata_affiliation_subscription_rejected' for entry in rejected)
               and any(entry.get('target') == unknown and entry.get('status') == 404 for entry in rejected),
               rejected[-6:])

        # MD-05 clauses 8.2.4, 8.3.2.8 and 8.2.5.
        command('client-a', f'mcdata-affiliate-remote {target} {extra} affiliate negotiated')
        wait('MD-05 client-c\'s client received client-a\'s request to affiliate to ' + extra,
             lambda: (status(target_role).get('mcdata_affiliation_command') or {}).get('affiliate') == [extra], 20,
             snapshot)
        wait('MD-05 its MCData server passed it on and the 200 (OK) of the target came back',
             lambda: any(entry.get('user_id') == data['client-a'] and entry.get('target') == target
                         and entry.get('status') == 200
                         for entry in events(home, {'mcdata_negotiated_affiliation_answered'})), 20)
        expect('MD-05 the target not affiliated before it accepts', server_groups() == alone, snapshot())
        command(target_role, 'mcdata-affiliation-accept')
        wait(f'MD-05 the target accepted: affiliated to {extra} by its own PUBLISH, reported to client-a',
             lambda: server_groups() == both and own_groups() == both and set(seen_by_a().get('groups', [])) == both,
             30, snapshot)
        command(target_role, f'mcdata-deaffiliate {extra}')
        wait(f'MD-05 the target back to {sorted(alone)}', lambda: server_groups() == alone, 30, snapshot)

        # MD-06 RFC 6665 section 4.2.1.2.
        command('client-a', f'mcdata-affiliation-unsubscribe {target}')
        wait('MD-06 client-a\'s subscription to client-c\'s status ended at its MCData server',
             lambda: not any(entry.get('subscriber') == data['client-a'] for entry in subscriptions()), 20, snapshot)
        if not split_data:
            return

        # MD-07 clauses 8.3.2.9 and 8.3.2.10 (and the MESSAGE of clause 8.3.2.8 likewise): each request went from the
        # requester's participating server to the controlling server and on to the target's participating server.
        def relayed(server, name, user, status=None):
            return [entry for entry in events(server, {name}) if entry.get('target') == target
                    and entry.get('user_id') == user and (status is None or entry.get('status') == status)]

        for server, onward in (('mcdata-part-1', 'mcdata-server'), ('mcdata-server', 'mcdata-part-2')):
            for what, name in (('PUBLISH', 'mcdata_affiliation_change_relayed'),
                               ('SUBSCRIBE', 'mcdata_affiliation_subscription_relayed'),
                               ('MESSAGE', 'mcdata_negotiated_affiliation_relayed')):
                found = relayed(server, name, data['client-a'])
                expect(f'MD-07 {server} forwarded client-a\'s {what} for the target to {onward}',
                       found and all(entry.get('server') == onward for entry in found), events(server, {name})[-4:])
            expect(f'MD-07 {server} forwarded the 200 (OK) of the PUBLISH, the SUBSCRIBE and the MESSAGE back, and the '
                   '403 of each for the user without the rights',
                   all(relayed(server, name, data['client-a'], 200) and relayed(server, name, data[other_role], 403)
                       for name in ('mcdata_affiliation_change_relay_answered',
                                    'mcdata_affiliation_subscription_relay_answered',
                                    'mcdata_negotiated_affiliation_relay_answered')),
                   [entry for name in ('mcdata_affiliation_change_relay_answered',
                                       'mcdata_affiliation_subscription_relay_answered',
                                       'mcdata_negotiated_affiliation_relay_answered')
                    for entry in events(server, {name})][-12:])
            notified = [entry for entry in events(server, {'mcdata_affiliation_notify_relayed'})
                        if entry.get('target') == target and entry.get('user_id') == data['client-a']]
            expect(f'MD-07 {server} forwarded the NOTIFY requests of the subscription, the last one "terminated"',
                   len(notified) >= 3 and any(entry.get('state', '').startswith('terminated') for entry in notified),
                   notified[-6:])
            expect(f'MD-07 {server} keeps no forwarded subscription after its end',
                   not status(server).get('affiliation_subscription_relays'),
                   status(server).get('affiliation_subscription_relays'))
        expect('MD-07 the 404 for the MCData ID no server serves was decided by the controlling server',
               any(entry.get('target') == unknown and entry.get('status') == 404
                   for entry in events('mcdata-server', {'mcdata_affiliation_change_rejected'})),
               events('mcdata-server', {'mcdata_affiliation_change_rejected'})[-4:])

    try:
        for role in ids:
            wait(f'{role} authorised and affiliated', lambda role=role: status(role).get('authorized')
                 and status(role).get('affiliated'), 90)
        if split:
            for server, roles in (('mcptt-part-1', ('client-a', 'client-c')),
                                  ('mcptt-part-2', ('client-b', 'client-d'))):
                for role in roles:
                    wait(f'{role} affiliated to {MEMBER} alone at {server}, the controlling function and its client',
                         lambda role=role, server=server: affiliated_everywhere(role, server, {MEMBER}), 30,
                         lambda role=role, server=server: snapshot(role, server))
            for role in ('client-a', 'client-b', 'client-c'):
                for name in ('affiliation_probe.py', 'affiliation_other_probe.py', 'sip_negative.py'):
                    subprocess.run(cli + ['cp', str(HERE / name), f'{role}:/tmp/{name}'], check=True,
                                   capture_output=True)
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
                wait(f'{where}: {target} affiliated to both groups at {server}, the controlling function and its '
                     'client',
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
        if mcdata:
            mcdata_part()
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
