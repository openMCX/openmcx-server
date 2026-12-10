#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""A client's CSK is renewed before its Expiry time, and protected signalling goes on after that time.

A CSK expires at the end of the identity key period of its maker (TS 33.180 annex E.6.10: past its Expiry time the key
"shall no longer be used"). In a lab with a short KMS key period (--kms-key-period 120), the scenario checks, for
client-a's MCPTT CSK, its MCVideo CSK and, in a fixture with MCData (--mcdata), its MCData CSK, that
  - CR-01 the clients are authorised for MCPTT and MCVideo (and MCData) with XML protection, each CSK expiring at the
    end of the short key period;
  - CR-02 before that Expiry time the CSK is replaced by one that outlives it: with confidentiality protection by the
    server's key download (TS 33.180 clauses 9.2.1.2 and 9.2.1.4, TS 24.379 and TS 24.281 clause 7.3.7), which the
    client takes (clause 7.2.5); with integrity protection only, where clause 7.3.7 does not apply, by the client's
    renewed service authorisation carrying a new CSK (TS 24.379 and TS 24.281 clause 7.2.2 step 3); the MCData CSK
    always by the client's renewed service authorisation (TS 24.282 clause 7.2.2 step 3: the MCData server sends no
    key download), which the MCData server takes;
  - CR-03 after the old CSK's Expiry time, a protected MCPTT private call with floor control and an MCVideo private
    call are set up between client-a and client-b (their mcptt-info and mcvideo-info protected under the new CSKs),
    and one-to-one SDS messages pass both ways between them, their signalling and XML under the new MCData CSKs
    (TS 24.282 clauses 6.5.2 and 6.6.3);
  - CR-04 no XML content was refused by any client or server, and the servers opened client-a's signalling under
    the new CSKs;
  - CR-05 the renewed CSK is renewed again before its own Expiry time, and not more often (one renewal per CSK).
Run against a fixture prepared with --private-call --mcvideo --protected --key-parameters-iei N --kms-key-period 120
and --xml-protection or --integrity-protection, with or without --mcdata.

Specifications: TS 33.180 V19.4.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), TS 24.282 V19.7.0
(Rel-19).
"""

import argparse
import json
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ROLES = ['client-a', 'client-b', 'client-c', 'client-d']
# The CSKs checked: the client status keys of their CSK-ID and Expiry time, the server holding them and the MC
# service ID they are keyed to; download: whether the server renews the CSK by a key download where confidentiality
# protection is enabled (the MCData server sends none: its CSK is renewed by the client's service authorisation).
CSKS = {
    'mcptt': dict(id='csk_id', expiry='csk_expiry', server='mcptt-server', download=True),
    'mcvideo': dict(id='mcvideo_csk_id', expiry='mcvideo_csk_expiry', server='mcvideo-server', download=True),
    'mcdata': dict(id='mcdata_csk_id', expiry='mcdata_csk_expiry', server='mcdata-server', download=False),
}


# ------------------------------------------------------------------------------
def main():
    """Run CR-01 to CR-05 against the lab of --compose; print the result and write
    integration/csk-renewal-results.json."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--project', default='openmcx-csk-renewal')
    args = parser.parse_args()
    if args.project == 'openmcx':
        parser.error('this scenario requires a separate test project')
    cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', args.project, '-f', str(args.compose.resolve())]
    generated = args.compose.resolve().parent / 'generated'
    configs = {role: json.loads((generated / f'{role}.json').read_text()) for role in ROLES}
    site = json.loads((generated / 'site.json').read_text())
    period = site.get('security', {}).get('kms_key_period_seconds')
    security = configs['client-a'].get('security', {})
    if not period or period > 300 or 'mcvideo' not in configs['client-a']:
        parser.error('the fixture must be prepared with --mcvideo --protected --kms-key-period 120')
    confidentiality = security.get('confidentiality_protection', False)
    if not confidentiality and not security.get('integrity_protection', False):
        parser.error('the fixture must be prepared with --xml-protection or --integrity-protection')
    # MCData is checked in a fixture prepared with --mcdata.
    csks = {service: csk for service, csk in CSKS.items() if service in configs['client-a']}
    servers = [csk['server'] for csk in csks.values()]
    ids = {service: {role: configs[role][service]['user_id'] for role in ROLES} for service in csks}
    checks, observations = [], dict(period=period, confidentiality=confidentiality)
    result = dict(scenario='csk-renewal', passed=False, checks=checks, observations=observations)

    # ------------------------------------------------------------------------------
    def status(role):
        """The role's status.json, or {} while it is missing or half written."""
        try:
            return json.loads((args.artifacts / role / 'status.json').read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    # ------------------------------------------------------------------------------
    def counters(role):
        """The XML protection counters of a role (encrypted, decrypted, signed, verified, refused)."""
        return status(role).get('xml_protection') or {}

    # ------------------------------------------------------------------------------
    def signalling(role):
        """The MCData signalling protection counters of a role (sealed, opened, refused; TS 33.180 clause 9.5)."""
        state = status(role)
        return state.get('mcdata_signalling_protection') or state.get('signalling_protection') or {}

    # ------------------------------------------------------------------------------
    def snapshot():
        """The CSKs, authorisation, call state and XML counters of the clients and servers, for failure messages."""
        keys = (
            'authorized',
            'mcvideo_authorized',
            'mcdata_authorized',
            'csk_id',
            'csk_expiry',
            'mcvideo_csk_id',
            'mcvideo_csk_expiry',
            'mcdata_csk_id',
            'mcdata_csk_expiry',
            'mcdata_signalling_protection',
            'call_state',
            'mcvideo_call_state',
            'last_error',
        )
        out = {role: {key: status(role).get(key) for key in keys} | {'xml': counters(role)} for role in ROLES}
        return out | {server: counters(server) for server in servers} | {'now': int(time.time())}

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
        raise AssertionError(label + ' timed out: ' + json.dumps(snapshot())[:4000])

    # ------------------------------------------------------------------------------
    def check(label, condition, detail=None):
        """Record label if condition holds, else fail with detail."""
        if not condition:
            raise AssertionError(f'{label}: {json.dumps(detail) if detail is not None else "failed"}')
        checks.append(label)
        print(label, flush=True)

    # ------------------------------------------------------------------------------
    def command(role, text):
        """Run one command in the role's mcx-client."""
        run = subprocess.run(
            cli + ['exec', '-T', role, 'mcx-client', '--config', f'/config/{role}.json', '--command', text],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if run.returncode:
            raise RuntimeError(f'{role} {text}: {run.stderr.strip() or run.stdout.strip()}')

    # ------------------------------------------------------------------------------
    def events(role, name, *needles):
        """The JSON log lines of the role's container with the event name and every needle."""
        run = subprocess.run(cli + ['logs', '--no-color', role], capture_output=True, text=True, timeout=60)
        return [
            line
            for line in run.stdout.splitlines()
            if f'"{name}"' in line and all(needle in line for needle in needles)
        ]

    # ------------------------------------------------------------------------------
    def renewed(service, old_id, old_expiry):
        """client-a holds another CSK for the service, one that outlives old_expiry."""
        state = status('client-a')
        csk = csks[service]
        return state.get(csk['id']) not in (None, old_id) and (state.get(csk['expiry']) or 0) > old_expiry

    # ------------------------------------------------------------------------------
    def renewal(service, old_id, old_expiry, label):
        """Wait for client-a's CSK of the service to be renewed before old_expiry; check by whom (CR-02, CR-05).
        Returns the new CSK-ID and Expiry time."""
        csk = csks[service]
        wait(
            f'{label} client-a {service} CSK {old_id:#x} renewed before its Expiry time',
            lambda: renewed(service, old_id, old_expiry) or time.time() > old_expiry,
            max(30, old_expiry - time.time() + 30),
        )
        check(
            f'{label} {service} renewal came before the Expiry time', renewed(service, old_id, old_expiry), snapshot()
        )
        state = status('client-a')
        new_id, new_expiry = state[csk['id']], state[csk['expiry']]
        if confidentiality and csk['download']:
            # TS 33.180 clause 9.2.1.4 and TS 24.379 / TS 24.281 clause 7.3.7: the server's key download.
            sent = events(csk['server'], 'csk_download_sent', f'"{ids[service]["client-a"]}"', '"renewal":true')
            check(f'{label} {csk["server"]} sent a renewal key download to client-a', sent, snapshot())
            taken = events('client-a', 'csk_key_download', f'"{service}"', f'{new_id}')
            check(f'{label} client-a took the downloaded {service} CSK', taken, snapshot())
        else:
            # TS 24.379 / TS 24.281 / TS 24.282 clause 7.2.2 step 3: the client's renewed authorisation with a new CSK.
            started = events('client-a', 'csk_renewal', f'"{service}"', f'{old_id}')
            check(f'{label} client-a renewed its {service} authorisation with a new CSK', started, snapshot())
        if service == 'mcdata':
            # TS 24.282 clause 7.3.3 steps 2 and 3: the MCData server took the CSK uploaded, and the authorisation
            # went on (no new binding: the client stays authorised).
            wait(
                f'{label} the MCData server holds client-a\'s new CSK {new_id:#x}',
                lambda: status('mcdata-server').get('users', {}).get(ids['mcdata']['client-a'], {}).get('csk_id')
                == new_id,
            )
            taken = events('mcdata-server', 'mcdata_service_authorised', f'"{ids["mcdata"]["client-a"]}"', f'{new_id}')
            check(f'{label} the MCData server authorised client-a again with the new CSK', taken, snapshot())
            check(f'{label} client-a is still authorised for MCData', status('client-a').get('mcdata_authorized'))
        observations[f'{label}_{service}'] = dict(old=old_id, old_expiry=old_expiry, new=new_id, expiry=new_expiry)
        return new_id, new_expiry

    try:
        # CR-01 authorised with XML protection and CSKs expiring at the end of the short key period.
        wait(
            'CR-01 four clients authorised for MCPTT and MCVideo, holding CSKs',
            lambda: all(
                status(role).get('authorized')
                and status(role).get('mcvideo_authorized')
                and ('mcdata' not in csks or status(role).get('mcdata_authorized'))
                and all(status(role).get(csk['expiry']) for csk in csks.values())
                for role in ROLES
            ),
            120,
        )
        first = {
            service: (status('client-a')[csk['id']], status('client-a')[csk['expiry']]) for service, csk in csks.items()
        }
        # Within two key periods: one renewed at once (authorised just before the end of a period) outlives the next.
        check(
            'CR-01 the CSKs expire within the short key period',
            all(0 < expiry - time.time() <= 2 * period + 5 for _, expiry in first.values()),
            first,
        )
        # CR-02 renewed before the Expiry time.
        second = {
            service: renewal(service, old_id, old_expiry, 'CR-02') for service, (old_id, old_expiry) in first.items()
        }

        # CR-03 XML-protected signalling after the old CSKs expired.
        latest = max(expiry for _, expiry in first.values())
        wait(
            'CR-03 the old CSKs are past their Expiry time', lambda: time.time() > latest + 2, latest - time.time() + 10
        )
        before = {
            server: counters(server).get('decrypted', 0) + counters(server).get('verified', 0) for server in servers
        }
        command('client-a', f"private {ids['mcptt']['client-b']} auto")
        wait(
            'CR-03 protected MCPTT private call between client-a and client-b',
            lambda: all(status(role).get('call_state') == 'active' for role in ('client-a', 'client-b')),
        )
        received = status('client-b').get('received_packets', 0)
        command('client-a', 'ptt /artifacts/speech/alpha.wav')
        wait('CR-03 client-a granted the floor over protected floor control', lambda: status('client-a').get('talking'))
        wait(
            'CR-03 client-b decrypts the burst',
            lambda: status('client-b').get('received_packets', 0) >= received + 100,
            20,
        )
        command('client-a', 'release')
        wait('CR-03 floor released', lambda: not status('client-a').get('talking'), 30)
        command('client-a', 'hangup')
        wait('CR-03 MCPTT call released', lambda: all(status(role).get('call_state') == 'idle' for role in ROLES), 30)
        command('client-a', f"mcvideo-private {ids['mcvideo']['client-b']} auto")
        wait(
            'CR-03 MCVideo private call between client-a and client-b',
            lambda: all(status(role).get('mcvideo_call_state') == 'active' for role in ('client-a', 'client-b')),
        )
        command('client-a', 'mcvideo-hangup')
        wait(
            'CR-03 MCVideo call released',
            lambda: all(status(role).get('mcvideo_call_state') == 'idle' for role in ('client-a', 'client-b')),
            30,
        )

        if 'mcdata' in csks:
            # TS 24.282 clauses 6.5.2 and 6.6.3: one-to-one SDS messages both ways, every client's MCData CSK renewed
            # (the first ones are past their Expiry time: nothing passes under them).
            wait(
                'CR-03 client-b holds a renewed MCData CSK that the MCData server took',
                lambda: (status('client-b').get('mcdata_csk_expiry') or 0) > latest
                and status('mcdata-server').get('users', {}).get(ids['mcdata']['client-b'], {}).get('csk_id')
                == status('client-b').get('mcdata_csk_id'),
            )
            sealed = signalling('client-a').get('sealed', 0), signalling('mcdata-server').get('opened', 0)
            for sender, receiver in (('client-a', 'client-b'), ('client-b', 'client-a')):
                text = f'csk-renewal-{sender}-{int(time.time())}'
                sent = len(status(sender).get('mcdata_sent') or [])
                command(sender, f"sds {ids['mcdata'][receiver]} {text}")
                wait(
                    f'CR-03 SDS message of {sender} accepted with 202',
                    lambda: (
                        lambda messages: len(messages) > sent and messages[-1].get('status') == 202
                    )(status(sender).get('mcdata_sent') or []),
                )
                wait(
                    f'CR-03 {receiver} receives the SDS message of {sender}',
                    lambda: any(
                        payload.get('text') == text
                        for message in status(receiver).get('mcdata_inbox') or []
                        for payload in message.get('payloads', [])
                    ),
                )
            check(
                'CR-03 the SDS signalling was sealed by client-a and opened by the MCData server under the new CSK',
                signalling('client-a').get('sealed', 0) > sealed[0]
                and signalling('mcdata-server').get('opened', 0) > sealed[1],
                dict(before=sealed, client=signalling('client-a'), server=signalling('mcdata-server')),
            )

        # CR-04 nothing refused; the servers opened the signalling under the new CSKs.
        refused = {role: counters(role).get('refused', 0) for role in ROLES + servers}
        if 'mcdata' in csks:
            refused |= {
                f'{role} MCData signalling': signalling(role).get('refused', 0) for role in ROLES + ['mcdata-server']
            }
        check('CR-04 no protected content was refused', not any(refused.values()), refused)
        after = {
            server: counters(server).get('decrypted', 0) + counters(server).get('verified', 0) for server in servers
        }
        check(
            'CR-04 the servers opened protected signalling after the renewal',
            all(after[server] > before[server] for server in servers),
            dict(before=before, after=after),
        )

        # CR-05 the renewed CSKs are renewed again, once each.
        for service, (old_id, old_expiry) in second.items():
            renewal(service, old_id, old_expiry, 'CR-05')
        if confidentiality:
            for service, csk in csks.items():
                if not csk['download']:
                    continue
                sent = events(csk['server'], 'csk_download_sent', f'"{ids[service]["client-a"]}"', '"renewal":true')
                observations[f'{service}_renewals'] = len(sent)
                check(f'CR-05 {csk["server"]} renewed client-a\'s CSK once per CSK', 2 <= len(sent) <= 3, len(sent))
        result['passed'] = True
    except Exception as error:  # noqa: BLE001 - the result records any failure
        result['error'] = str(error)
    out = args.artifacts / 'integration' / 'csk-renewal-results.json'
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2))
    print(json.dumps(dict(scenario=result['scenario'], passed=result['passed'], error=result.get('error', ''))))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
