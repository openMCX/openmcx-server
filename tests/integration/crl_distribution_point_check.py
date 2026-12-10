#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""Check a running --crl-distribution-point lab: revocation by the CRL distribution point the certificates name.

  crl_distribution_point_check.py --compose C --project P [--artifacts A]

Every certificate of the lab CA names http://crl:8080/lab.crl (TS 33.310 clause 6.1.3a), served over plain HTTP by
the crl service (clause 7.1); the CRL lists one spare client certificate, revoked-client.

1. Retrieval (TS 33.310 clauses 6.3.1 and 7.6): the OpenMCX programs that verified a peer fetched the CRL from the
   distribution point (the crl service's access log, by source container) and report it ("crl_fetched" events of the
   MCPTT server and the clients); none reports a failed fetch.
2. Revocation, TLS lab only (the debug TCP lab has no SIP TLS listener): from the crl service's network namespace,
   openssl s_client connects over TLS 1.2 to the MCPTT server's SIP TLS port, which requires a client certificate
   (TS 33.180 clause 6.1.1): with spare-client's certificate the handshake completes; with revoked-client's the server
   refuses it with the "certificate revoked" alert (RFC 5246 section 7.2.2) and its log names the error.
3. On the wire: tcpdump in the crl service's namespace while client-c restarts (its cache is empty again); the
   capture (<artifacts>/crl-distribution-point.pcap, read with tshark) holds its HTTP GET /lab.crl and the 200 answer.
4. The CRL file (TS 33.180 clause 6.1.1, TS 33.310 clause 6.1.1): client-d has tls.crl_file, a current CRL of the
   lab CA: it is authorised without fetching from the distribution point (no crl_fetched event, no GET from its
   address). TLS lab only: with a CRL that lists the SIP core's certificate put in the file, client-d restarted
   refuses the SIP core's certificate as revoked and is not authorised; with the file restored and client-d
   restarted, it is authorised again.

The services' own traffic (step 1) shows that the unrevoked certificates work: the lab came up and authorised. Prints
one JSON line {"scenario": "crl_distribution_point", "passed": ..., "checks": [...], "error": ...}; exit status 0 when
passed.

Specifications: TS 33.310 V19.5.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19); RFC 5280 sections 4.2.1.13 and 6.3.
"""

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

TOOLS = 'openmcx-dev:0.6'
FETCH = re.compile(r'^(\d+\.\d+\.\d+\.\d+) - - \[[^]]*\] "GET /lab\.crl HTTP/1\.[01]" 200 ')


# ------------------------------------------------------------------------------
def containers(project):
    """The lab's running containers: service name -> (container id, IPv4 address)."""
    ids = subprocess.run(
        ['docker', 'ps', '-q', '--filter', f'label=com.docker.compose.project={project}'],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    found = {}
    for cid in ids:
        out = subprocess.run(
            [
                'docker',
                'inspect',
                '-f',
                '{{index .Config.Labels "com.docker.compose.service"}} '
                '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}',
                cid,
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split()
        if len(out) >= 2:
            found[out[0]] = (cid, out[1])
    return found


# ------------------------------------------------------------------------------
def logs(cid):
    """A container's log, stdout and stderr."""
    result = subprocess.run(['docker', 'logs', cid], capture_output=True, text=True, errors='replace')
    return result.stdout + result.stderr


# ------------------------------------------------------------------------------
def events(text, kind):
    """The JSON events of one kind in a log."""
    found = []
    for line in text.splitlines():
        start = line.find('{')
        if start < 0 or f'"{kind}"' not in line:
            continue
        try:
            event = json.loads(line[start:])
        except json.JSONDecodeError:
            continue
        if event.get('event') == kind:
            found.append(event)
    return found


# ------------------------------------------------------------------------------
def fetchers(found):
    """The services whose address fetched the CRL (the crl service's access log; its own health check excluded)."""
    by_address = {address: service for service, (_, address) in found.items()}
    sources = set()
    for line in logs(found['crl'][0]).splitlines():
        match = FETCH.match(line.strip())
        if match and match.group(1) != '127.0.0.1':
            sources.add(by_address.get(match.group(1), match.group(1)))
    return sources


# ------------------------------------------------------------------------------
def handshake(found, tls_dir, port, name):
    """openssl s_client output of a TLS 1.2 connection to the MCPTT server's SIP port with a client certificate."""
    address = found['mcptt-server'][1]
    script = (
        f'timeout 10 openssl s_client -connect {address}:{port} -tls1_2 -servername mcptt-server -CAfile /tls/ca.crt '
        f'-cert /tls/{name}.crt -key /tls/{name}.key </dev/null 2>&1; sleep 1'
    )
    result = subprocess.run(
        [
            'docker',
            'run',
            '--rm',
            '--network',
            f'container:{found["crl"][0]}',
            '-v',
            f'{tls_dir}:/tls:ro',
            TOOLS,
            'bash',
            '-c',
            script,
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    return result.stdout + result.stderr


# ------------------------------------------------------------------------------
def capture_restart(found, artifacts, role):
    """Step 3: the HTTP exchanges with the distribution point while a client restarts, as (source, uri, status)."""
    pcap = (artifacts or Path('/tmp')) / 'crl-distribution-point.pcap'
    pcap.parent.mkdir(parents=True, exist_ok=True)
    name = f'crl-capture-{found["crl"][0][:12]}'
    subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
    with open(pcap, 'wb') as out:
        subprocess.Popen(
            ['docker', 'run', '--rm', '--name', name, '--network', f'container:{found["crl"][0]}', '--cap-drop', 'ALL']
            + ['--cap-add', 'NET_RAW', TOOLS, 'tcpdump', '-Z', 'root', '-i', 'eth0', '-U', '-s', '0', '-w', '-']
            + ['tcp port 8080'],
            stdout=out,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    try:
        time.sleep(3)
        subprocess.run(['docker', 'restart', '-t', '5', found[role][0]], capture_output=True, timeout=120)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            started = subprocess.run(
                ['docker', 'inspect', '-f', '{{.State.StartedAt}}', found[role][0]], capture_output=True, text=True
            ).stdout.strip()
            since = subprocess.run(
                ['docker', 'logs', '--since', started, found[role][0]], capture_output=True, text=True, errors='replace'
            )
            if events(since.stdout + since.stderr, 'crl_fetched'):
                break
            time.sleep(2)
        time.sleep(2)
    finally:
        subprocess.run(['docker', 'stop', '-t', '2', name], capture_output=True)
    fields = subprocess.run(
        [
            'tshark',
            '-r',
            str(pcap),
            '-Y',
            'http',
            '-T',
            'fields',
            '-E',
            'separator=|',
            '-e',
            'ip.src',
            '-e',
            'http.request.uri',
            '-e',
            'http.response.code',
        ],
        capture_output=True,
        text=True,
    ).stdout
    return [tuple((line.split('|') + ['', '', ''])[:3]) for line in fields.splitlines() if line.strip()]


# ------------------------------------------------------------------------------
def restart_and_wait(found, artifacts, role, timeout=60):
    """Restart a client and wait for its status file to say authorised; its log since the restart, and whether."""
    status = artifacts / role / 'status.json' if artifacts else None
    restarted = time.time()
    subprocess.run(['docker', 'restart', '-t', '5', found[role][0]], capture_output=True, timeout=120)
    started = subprocess.run(
        ['docker', 'inspect', '-f', '{{.State.StartedAt}}', found[role][0]], capture_output=True, text=True
    ).stdout.strip()
    deadline = time.monotonic() + timeout
    authorised = False
    while time.monotonic() < deadline and not authorised:
        time.sleep(2)
        try:
            # A status file written since the restart (the one before it may still say authorised).
            fresh = status is not None and status.stat().st_mtime > restarted
            authorised = fresh and bool(json.loads(status.read_text()).get('authorized'))
        except (OSError, ValueError):
            authorised = False
    since = subprocess.run(
        ['docker', 'logs', '--since', started, found[role][0]], capture_output=True, text=True, errors='replace'
    )
    return since.stdout + since.stderr, authorised


# ------------------------------------------------------------------------------
def check_crl_file(found, generated, artifacts, tls_lab, checks, errors):
    """Step 4: client-d's CRL file, spared fetches and (TLS lab) the SIP core's certificate revoked in it."""
    role = 'client-d'
    if role not in found or not (generated / 'crl-file/client.pem').exists():
        errors.append('no client-d with a CRL file in this lab')
        return
    log = logs(found[role][0])
    if events(log, 'crl_fetched') or role in fetchers(found):
        errors.append(f'{role} fetched from the distribution point despite a current CRL in its tls.crl_file')
    else:
        checks.append(f'{role} (tls.crl_file) is authorised without fetching from the distribution point')
    if not tls_lab:
        checks.append('debug TCP lab: no SIP TLS, the SIP core revoked in the CRL file is checked in the TLS lab')
        return
    files = generated / 'crl-file'
    current = (files / 'client.pem').read_bytes()
    try:
        (files / 'client.pem').write_bytes((files / 'sip-core-revoked.pem').read_bytes())
        text, authorised = restart_and_wait(found, artifacts, role, timeout=40)
        if artifacts:
            (artifacts / 'crl-file-sip-core-revoked.log').write_text(text)
        if authorised:
            errors.append(f'{role} was authorised with the SIP core certificate revoked in its CRL file')
        elif 'certificate revoked' in text:
            checks.append(f'{role} refuses the SIP core certificate its CRL file revokes ("certificate revoked")')
        else:
            errors.append(f'{role} was not authorised but its log names no revoked certificate: {text[-600:]}')
    finally:
        (files / 'client.pem').write_bytes(current)
    text, authorised = restart_and_wait(found, artifacts, role)
    if authorised:
        checks.append(f'{role} is authorised again with its CRL file restored')
    else:
        errors.append(f'{role} was not authorised again with its CRL file restored: {text[-600:]}')


# ------------------------------------------------------------------------------
def main():
    """Run the checks and print the report."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--compose', type=Path, required=True, help='The lab compose file')
    parser.add_argument('--project', required=True, help='The lab compose project')
    parser.add_argument('--artifacts', type=Path, help='Directory for the handshake transcripts')
    args = parser.parse_args()
    compose = json.loads(args.compose.read_text())
    generated = args.compose.resolve().parent / 'generated'
    checks, errors = [], []
    found = containers(args.project)
    if 'crl' not in found or 'mcptt-server' not in found:
        errors.append('no crl or mcptt-server container: not a --crl-distribution-point lab')
        print(
            json.dumps(
                {'scenario': 'crl_distribution_point', 'passed': False, 'checks': checks, 'error': '; '.join(errors)}
            )
        )
        return 1

    # Step 1: the fetches, once the clients have reached their servers.
    programs = [
        name
        for name in ('mcptt-server', 'mcdata-server', 'mcvideo-server', 'client-a', 'client-b', 'client-c', 'client-d')
        if name in found
    ]
    deadline = time.monotonic() + 90
    while True:
        sources = fetchers(found)
        fetched = {name: events(logs(found[name][0]), 'crl_fetched') for name in programs}
        if all(fetched[name] for name in ('mcptt-server', 'client-a', 'client-b')) or time.monotonic() > deadline:
            break
        time.sleep(3)
    if sources:
        checks.append(f'the CRL was fetched from http://crl:8080/lab.crl by {", ".join(sorted(sources))}')
    else:
        errors.append('no service fetched the CRL from the distribution point')
    for name in programs:
        failed = events(logs(found[name][0]), 'crl_fetch_failed')
        if failed:
            errors.append(f'{name} reports a failed CRL fetch: {failed[0]}')
        elif fetched[name]:
            checks.append(f'{name} reports crl_fetched ({fetched[name][0].get("detail")}) and no failed fetch')
    for name in ('mcptt-server', 'client-a', 'client-b'):
        if not fetched.get(name):
            errors.append(f'{name} reports no crl_fetched event')
    services = compose['services']
    go_fetchers = sources & {
        name for name, service in services.items() if 'mcx-common' in json.dumps(service) or name == 'http-proxy'
    }
    if go_fetchers:
        checks.append(f'Go services fetched it as well: {", ".join(sorted(go_fetchers))}')

    tls_lab = '--disable-tls' not in services['mcptt-server'].get('command', [])
    # Step 2: the revoked client certificate over TLS.
    if not tls_lab:
        checks.append('debug TCP lab: no SIP TLS listener, the revoked client certificate is checked in the TLS lab')
    else:
        port = json.loads((generated / 'mcptt-server.json').read_text())['sip']['port']
        accepted = handshake(found, generated / 'tls', port, 'spare-client')
        refused = handshake(found, generated / 'tls', port, 'revoked-client')
        if args.artifacts:
            args.artifacts.mkdir(parents=True, exist_ok=True)
            (args.artifacts / 'crl-spare-client.txt').write_text(accepted)
            (args.artifacts / 'crl-revoked-client.txt').write_text(refused)
        if re.search(r'Cipher is ECDHE', accepted) and 'SSL alert number' not in accepted:
            checks.append(f'mcptt-server:{port} accepts the unrevoked client certificate spare-client (TLS 1.2)')
        else:
            errors.append(f'mcptt-server:{port} refused spare-client: {accepted[-400:]}')
        # s_client still prints the summary of the aborted session; the alert (number 44) ends the handshake.
        if re.search(r'alert certificate revoked.*SSL alert number 44', refused):
            checks.append(f'mcptt-server:{port} refuses revoked-client with the "certificate revoked" alert')
        else:
            errors.append(f'mcptt-server:{port} did not refuse revoked-client as revoked: {refused[-400:]}')
        if 'certificate revoked' in logs(found['mcptt-server'][0]):
            checks.append('the MCPTT server logs the revoked certificate')
        else:
            errors.append('the MCPTT server does not log the revoked certificate')

    # Step 3: on the wire.
    role = 'client-c'
    exchanges = capture_restart(found, args.artifacts, role)
    requests = [source for source, uri, _ in exchanges if uri == '/lab.crl' and source == found[role][1]]
    answered = [status for _, _, status in exchanges if status == '200']
    if requests and answered:
        checks.append(f'capture: {role} sends GET /lab.crl over plain HTTP after its restart, answered 200')
    else:
        errors.append(f'capture: no GET /lab.crl from {role} answered 200 ({exchanges[:6]})')

    # Step 4: client-d's CRL file.
    check_crl_file(found, generated, args.artifacts, tls_lab, checks, errors)

    report = {'scenario': 'crl_distribution_point', 'passed': not errors, 'checks': checks, 'error': '; '.join(errors)}
    print(json.dumps(report))
    return 0 if not errors else 1


if __name__ == '__main__':
    sys.exit(main())
