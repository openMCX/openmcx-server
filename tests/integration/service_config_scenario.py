#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The MC servers follow their service configuration documents (TS 24.484 V19.6.0 clauses 6.3.13.2.3 and 6.3.3.2.3).

Run against a fixture prepared with --private-call --mcdata --mcvideo --group-management (client-a is an MC service
administrator, config_management). The MCVideo and MCData servers subscribe to their service configuration documents
at the PSI of the CMS, whose SIP front is the MCPTT server (clause 6.3.13.3.2.4), and retrieve them over XCAP; the
MCPTT server, the CMS's SIP front itself, follows its own document by conditional retrieval. client-a then replaces
the three documents (clause 6.3.4, XCAP PUT through the HTTP proxy) with another <normal-resource-priority> and, for
MCVideo, <allow-transmission-control-protection> turned over: the running servers apply the new values without a restart
(their service_config_changed events and status), and the original documents are put back. Check IDs SC-01 to SC-05
match tests/mcptt/GROUP_MANAGEMENT_TEST.md; the SUBSCRIBE and NOTIFY on the wire are checked by
verify_service_config_subscription.py (wire_check.py).

Specifications: TS 24.484 V19.6.0 (Rel-19), RFC 5875, RFC 4825.
"""

import argparse
import json
import re
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Runs in client-a's container: OIDC sign-in as the configured user (PKCE, as the client does) with the configuration
# management scopes of the three services, then the XCAP requests given as the second argument; prints each status,
# entity tag and body. No token or password is printed.
PROBE = r'''
import base64, hashlib, http.client, json, secrets, ssl, sys, urllib.parse
cfg = json.load(open(sys.argv[1]))
requests = json.loads(sys.argv[2])
context = ssl.create_default_context(cafile=cfg["tls"]["ca_file"])
def call(method, url, body=None, headers=None):
    u = urllib.parse.urlsplit(url)
    c = http.client.HTTPSConnection(u.hostname, u.port or 443, context=context, timeout=15)
    c.request(method, u.path + ("?" + u.query if u.query else ""), body=body, headers=headers or {})
    r = c.getresponse()
    out = (r.status, r.getheader("Location") or "", r.getheader("ETag") or "", r.read())
    c.close()
    return out
oauth = cfg["oauth"]
verifier = secrets.token_urlsafe(48)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
query = urllib.parse.urlencode({"response_type": "code", "client_id": oauth["client_id"],
    "redirect_uri": oauth["redirect_uri"],
    "scope": "openid 3gpp:mc:ptt_service 3gpp:mc:ptt_config_management_service 3gpp:mc:video_config_management_service "
             "3gpp:mc:data_config_management_service",
    "state": secrets.token_hex(8), "nonce": secrets.token_hex(8), "code_challenge": challenge,
    "acr_values": "3gpp:acr:password", "code_challenge_method": "S256"})
answer = call("GET", oauth["issuer"] + "/authorize?" + query, headers={"Accept": "application/json"})
request_id = json.loads(answer[3])["request_id"]
form = {"Content-Type": "application/x-www-form-urlencoded"}
location = call("POST", oauth["issuer"] + "/login", urllib.parse.urlencode({"request_id": request_id,
    "username": oauth["username"], "password": oauth["password"]}), form)[1]
code = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)["code"][0]
grant = urllib.parse.urlencode({"grant_type": "authorization_code", "client_id": oauth["client_id"],
    "redirect_uri": oauth["redirect_uri"], "code": code, "code_verifier": verifier})
token = json.loads(call("POST", oauth["issuer"] + "/token", grant, form)[3])["access_token"]
results = []
for method, url, content_type, body in requests:
    headers = {"Authorization": "Bearer " + token}
    if content_type:
        headers["Content-Type"] = content_type
    status, _, etag, raw = call(method, url, body.encode() if body is not None else None, headers)
    results.append({"status": status, "etag": etag, "body": raw.decode("utf-8", "replace")})
print(json.dumps(results))
'''

SERVICES = ('mcptt', 'mcvideo', 'mcdata')
SERVERS = {'mcptt': 'mcptt-server', 'mcvideo': 'mcvideo-server', 'mcdata': 'mcdata-server'}
NORMAL = re.compile(
    r'(<normal-resource-priority><resource-priority-namespace>)(mcpttp|mcpttq)(</resource-priority-namespace>'
    r'<resource-priority-priority>)(\d+)(</resource-priority-priority>)'
)
VIDEO_PROTECTION = '<protection-between-mcvideo-servers>'
TRANSMISSION = re.compile(r'<allow-transmission-control-protection>([^<]*)</allow-transmission-control-protection>')
TRANSMISSION_ELEMENT = '<allow-transmission-control-protection>false</allow-transmission-control-protection>'


# ------------------------------------------------------------------------------
def changed(service, document):
    """The document with <normal-resource-priority> one level up (down from 15) and, for MCVideo,
    <allow-transmission-control-protection> turned over; the new Resource-Priority value and, for MCVideo, the new
    transmission control protection (None otherwise)."""
    match = NORMAL.search(document)
    if not match:
        raise AssertionError(f'{service}: no <normal-resource-priority> in\n{document[:2000]}')
    level = int(match.group(4))
    level = level + 1 if level < 15 else level - 1
    out = document[: match.start()] + match.group(1) + match.group(2) + match.group(3) + str(level) + match.group(5)
    out += document[match.end() :]
    if service == 'mcvideo':
        # TS 24.484 clause 9.4.2.1 item 2: <allow-transmission-control-protection> of
        # <protection-between-mcvideo-servers> turned over (absent, it is "true", clause 9.4.2.7 NOTE 1).
        found = TRANSMISSION.search(out)
        if found:
            turned = 'true' if found.group(1) in ('false', '0') else 'false'
            out = out[: found.start(1)] + turned + out[found.end(1) :]
        elif VIDEO_PROTECTION in out:
            turned = 'false'
            out = out.replace(VIDEO_PROTECTION, VIDEO_PROTECTION + TRANSMISSION_ELEMENT, 1)
        else:
            # <protection-between-mcvideo-servers> follows <signalling-protection>, before the resource priorities.
            turned = 'false'
            anchor = '<emergency-resource-priority>'
            element = VIDEO_PROTECTION + TRANSMISSION_ELEMENT + '</protection-between-mcvideo-servers>'
            out = out.replace(anchor, element + anchor, 1)
        return out, f'{match.group(2)}.{level}', turned == 'true'
    return out, f'{match.group(2)}.{level}', None


# ------------------------------------------------------------------------------
def main():
    """Run the checks SC-01 to SC-05 and write integration/service-config-results.json."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--project', default='openmcx-service-config')
    args = parser.parse_args()
    if args.project == 'openmcx':
        parser.error('this scenario requires a separate test project')
    cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', args.project, '-f', str(args.compose.resolve())]
    generated = args.compose.resolve().parent / 'generated'
    cfg = json.loads((generated / 'client-a.json').read_text())
    cms = cfg['endpoints']['cms']
    urls = {service: f'{cms}/org.3gpp.{service}.service-config/global/service-config.xml' for service in SERVICES}
    mimes = {service: f'application/vnd.3gpp.{service}-service-config+xml' for service in SERVICES}
    checks, observations = [], {}
    result = dict(scenario='service-config', passed=False, checks=checks, observations=observations)

    # ------------------------------------------------------------------------------
    def status(role):
        """The container's status.json from the artifacts, or {} while it is missing or half written."""
        try:
            return json.loads((args.artifacts / role / 'status.json').read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    # ------------------------------------------------------------------------------
    def follower(service):
        """The service server's service configuration client state, or {}."""
        return status(SERVERS[service]).get('service_configuration') or {}

    # ------------------------------------------------------------------------------
    def snapshot():
        """The three servers' service configuration state and the MCPTT server's configuration subscriptions."""
        out = {service: follower(service) for service in SERVICES}
        out['mcptt-server subscriptions'] = status('mcptt-server').get('configuration_subscriptions')
        return out

    # ------------------------------------------------------------------------------
    def wait(label, predicate, timeout=30):
        """Poll the predicate until it holds, then record the label as a passed check; raise on timeout."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                checks.append(label)
                print(label, flush=True)
                return
            time.sleep(0.3)
        raise AssertionError(label + ' timed out: ' + json.dumps(snapshot())[:6000])

    # ------------------------------------------------------------------------------
    def xcap(requests):
        """The answers to the XCAP requests (method, URL, content type, body) of client-a."""
        run = subprocess.run(
            cli + ['exec', '-T', 'client-a', 'python3', '-c', PROBE, '/config/client-a.json', json.dumps(requests)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if run.returncode:
            raise RuntimeError('XCAP probe: ' + (run.stderr.strip() or run.stdout.strip())[-2000:])
        return json.loads(run.stdout.strip().splitlines()[-1])

    # ------------------------------------------------------------------------------
    def events(role, kind):
        """The detail of the role's event lines of the kind, oldest first."""
        logs = subprocess.run(cli + ['logs', '--no-color', role], capture_output=True, text=True, timeout=60).stdout
        out = []
        for line in logs.splitlines():
            start = line.find('{')
            if kind not in line or start < 0:
                continue
            try:
                entry = json.loads(line[start:])
            except json.JSONDecodeError:
                continue
            if entry.get('event') == kind:
                out.append(entry)
        return out

    # ------------------------------------------------------------------------------
    def applied(service, value):
        """Whether the service's server logged that it applied the normal Resource-Priority value."""
        return any(value in json.dumps(entry) for entry in events(SERVERS[service], 'service_config_changed'))

    try:
        # SC-01: every server knows its document; the MCVideo and MCData servers through a subscription that the
        # MCPTT server, the SIP front of the CMS, accepted.
        wait(
            'SC-01 the MCPTT, MCVideo and MCData servers read their service configuration documents',
            lambda: all(follower(service).get('known') for service in SERVICES),
            90,
        )
        wait(
            'SC-01 the MCVideo and MCData servers subscribe to them at the CMS PSI (TS 24.484 clause 6.3.13.2.3)',
            lambda: (
                all(follower(service).get('subscribed') for service in ('mcvideo', 'mcdata'))
                and (status('mcptt-server').get('configuration_subscriptions') or {}).get('active', 0) >= 2
            ),
        )
        notifies = {service: follower(service).get('notifies', 0) for service in ('mcvideo', 'mcdata')}
        changes = {service: follower(service).get('changes', 0) for service in SERVICES}
        observations['before'] = snapshot()

        # SC-02: client-a replaces the three documents.
        originals = xcap([['GET', urls[service], None, None] for service in SERVICES])
        if any(answer['status'] != 200 for answer in originals):
            raise AssertionError('GET of the documents: ' + json.dumps([answer['status'] for answer in originals]))
        documents = {service: answer['body'] for service, answer in zip(SERVICES, originals, strict=True)}
        updates, values, transmission = {}, {}, None
        for service in SERVICES:
            updates[service], values[service], turned = changed(service, documents[service])
            transmission = turned if service == 'mcvideo' else transmission
        observations['allow_transmission_control'] = transmission
        observations['normal_resource_priority'] = values
        answers = xcap([['PUT', urls[service], mimes[service], updates[service]] for service in SERVICES])
        observations['put'] = [(answer['status'], answer['body'][:300]) for answer in answers]
        if any(answer['status'] != 200 for answer in answers):
            raise AssertionError('PUT of the changed documents: ' + json.dumps(observations['put']))
        checks.append('SC-02 the administrator replaces the three service configuration documents (XCAP PUT, 200)')

        # SC-03: the subscribed servers are notified and apply the new values; the MCPTT server, which follows its
        # own document, too.
        wait(
            'SC-03 the MCVideo and MCData servers are notified of the change (xcap-diff NOTIFY)',
            lambda: all(follower(service).get('notifies', 0) > notifies[service] for service in notifies),
        )
        wait(
            'SC-03 the running MCPTT, MCVideo and MCData servers apply the new documents',
            lambda: all(follower(service).get('changes', 0) > changes[service] for service in SERVICES),
        )
        for service in SERVICES:
            wait(
                f'SC-04 the {service} server logs the new normal Resource-Priority {values[service]}',
                lambda service=service: applied(service, values[service]),
                10,
            )
        wait(
            f'SC-04 the MCVideo server applies <allow-transmission-control-protection> {str(transmission).lower()}',
            lambda: any(
                (entry.get('protection_between_servers') or {}).get('allow_transmission_control') is transmission
                for entry in events('mcvideo-server', 'service_config_changed')
            ),
            10,
        )
        observations['after'] = snapshot()

        # SC-05: the original documents are put back, and applied again.
        changes = {service: follower(service).get('changes', 0) for service in SERVICES}
        answers = xcap([['PUT', urls[service], mimes[service], documents[service]] for service in SERVICES])
        if any(answer['status'] != 200 for answer in answers):
            raise AssertionError(
                'PUT of the original documents: ' + json.dumps([answer['status'] for answer in answers])
            )
        wait(
            'SC-05 the original documents are put back and applied again',
            lambda: all(follower(service).get('changes', 0) > changes[service] for service in SERVICES),
        )
        result['passed'] = True
    except (AssertionError, KeyError, OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        result['error'] = str(exc)
    result['status'] = snapshot()
    output = args.artifacts / 'integration/service-config-results.json'
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({key: value for key, value in result.items() if key != 'status'}, indent=2))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
