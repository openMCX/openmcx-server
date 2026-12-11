#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""TLS access security without client certificates (TS 33.203 clause O.2.1) in a lab prepared with
--no-client-certificates.

  digest_access_scenario.py --compose COMPOSE.json --artifacts A --project P

Waits for client-a to be authorised (it reached the SIP core under the access name and registered by digest), then
runs digest_access_probe.py in client-a's container: no CertificateRequest under the access name, a registration by
SIP digest on a connection without a client certificate, and the servers' side of the SIP core still asking for one.
Over the TCP debug transport there is no TLS to check: reported as passed, with "skipped".

Prints one JSON line {"scenario": "digest-access", "passed": ..., "error": ...}; the result is written to
integration/digest-access-results.json.

Specifications: TS 33.203 V19.1.0 annexes N and O (Rel-19).
"""

import argparse
import json
import subprocess
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


# ------------------------------------------------------------------------------
def main():
    """Run the probe against the lab of --compose; print the result."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--project', default='openmcx-digest-access')
    args = parser.parse_args()
    if args.project == 'openmcx':
        parser.error('this scenario requires a separate test project')
    cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', args.project, '-f', str(args.compose.resolve())]
    services = json.loads(args.compose.read_text()).get('services', {})
    tls = '--disable-tls' not in ' '.join(str(part) for part in services.get('client-a', {}).get('command', []))
    out = args.artifacts / 'integration' / 'digest-access-results.json'
    out.parent.mkdir(parents=True, exist_ok=True)
    result = dict(scenario='digest-access', passed=False)
    try:
        deadline = time.monotonic() + 90
        while True:
            try:
                status = json.loads((args.artifacts / 'client-a' / 'status.json').read_text())
            except (FileNotFoundError, json.JSONDecodeError):
                status = {}
            if status.get('authorized'):
                break
            if time.monotonic() > deadline:
                raise AssertionError('client-a not authorised')
            time.sleep(0.5)
        if not tls:
            result['skipped'] = 'TCP debug transport'
        else:
            for name in ('sip_negative.py', 'digest_access_probe.py'):
                subprocess.run(cli + ['cp', str(HERE / name), f'client-a:/tmp/{name}'], check=True, capture_output=True)
            run = subprocess.run(
                cli + ['exec', '-T', 'client-a', 'python3', '/tmp/digest_access_probe.py', '--config', '/config/client-a.json'],
                capture_output=True, text=True, timeout=120,
            )
            probes = json.loads(run.stdout.strip().splitlines()[-1])
            result.update(probes)
            failed = [check['name'] for check in probes.get('checks', []) if not check['passed']]
            if failed or not probes.get('passed'):
                result['error'] = 'failed: ' + ', '.join(failed or [probes.get('error_type', 'unknown')])
    except Exception as error:  # noqa: BLE001 - the result records any failure
        result['error'] = str(error)
    result['passed'] = not result.get('error')
    out.write_text(json.dumps(result, indent=2))
    print(json.dumps(dict(scenario=result['scenario'], passed=result['passed'], error=result.get('error', ''))))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
