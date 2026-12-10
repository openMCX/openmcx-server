#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""Capture a scenario's traffic at its server and check it with the scenario's wire verifier.

The scenarios check the state the clients and servers report; the wire verifiers (verify_*.py) check the messages
themselves, independently of the C++ implementation: their order, their bodies and the messages that must not be
sent. tools/regress.py and run_all_call_types.sh use this module to run both:

  wire_check.py start  --compose C --project P --artifacts A --scenario S [--lab-flags "..."]
  ... the scenario ...
  wire_check.py finish --compose C --project P --artifacts A --scenario S [--lab-flags "..."]

start captures in the network namespace of the scenario's server (the participating and controlling function of a
single-server lab, or the MCData server) and returns once tcpdump listens; finish stops the capture, runs the
verifier and prints one JSON line {"scenario": "S/wire", "passed": ..., "error": ...}; its exit status is that of the
verifier. A scenario without a verifier, a lab with SIP over TLS (the SIP is not readable) and a split lab (the
verifiers read a single server's capture; a split MCData lab has verify_mcdata_split.py and
verify_mcdata_affiliation_split.py and verify_mcdata_pre_established.py --split at mcdata-part-1 only, the
pre-established-split lab verify_pre_established_split.py at mcptt-part-1) are skipped: finish prints "skipped" and exits 0.

The capture and the verifier's report are kept as integration/<scenario>-wire.pcap and -wire.json.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
MCPTT = 'sip:mcptt@mcx.test'
MCDATA = 'sip:mcdata@mcx.test'
MCVIDEO = 'sip:mcvideo@mcx.test'


# ------------------------------------------------------------------------------
def verifiers(scenario, flags):
    """The server to capture at and the verifier command lines (without capture and output) of a scenario in a lab
    with flags; None when the scenario has no wire verifier. With --integrity-protection, verify_xml_signatures.py
    also checks that every XML body is signed (TS 33.180 clause 9.3.5), at the scenario's server."""
    found = scenario_verifiers(scenario, flags)
    # TS 24.481 clause 6.3.13.2.1 step b: with a GMS-URI apart from the MCPTT PSI, the Request-URIs of the group
    # document and GKTP subscriptions, at the MCPTT server.
    if '--gms-user' in flags and scenario in GMS_URI_SCENARIOS:
        gms = 'sip:' + flags[flags.index('--gms-user') + 1] + '@mcx.test'
        command = ['verify_subscription_uris.py', '--gms-uri', gms, '--service', MCPTT]
        # TS 24.481 clause 6.3.13.2.2: the MCData server's own group document subscriptions.
        if '--mcdata' in flags:
            command += ['--mcs-server', MCDATA]
        found = ('mcptt-server', (found[1] if found else []) + [command])
    # TS 24.484 and TS 24.481 clause 6.3.13: the CMS, GMS and GKTP subscriptions without identity hiding stay
    # unprotected in labs with XML protection, before and after the service authorisation.
    if '--xml-protection' in flags or '--integrity-protection' in flags:
        cases = SUBSCRIPTION_CASES.get(scenario, '') if '--documents-on-notify' in flags else ''
        if found or cases:
            server, commands = found if found else ('mcptt-server', [])
            found = (server, commands + [['verify_subscription_protection.py'] + (['--require', cases] if cases else [])])
    # TS 24.482 annex A.2.1.2: in forward mode, the clients' HTTP through the home HTTP proxy, from its request log.
    if '--http-proxy-mode' in flags and flags[flags.index('--http-proxy-mode') + 1] == 'forward':
        required = HTTP_PROXY_ROLES.get(scenario, 'gms,cms')
        found = (found[0] if found else 'http-proxy',
                 (found[1] if found else []) + [['verify_http_proxy.py', '{proxy_log}', '--require', required]])
    if '--integrity-protection' not in flags:
        return found
    server = found[0] if found else SIGNED_SCENARIO_SERVERS.get(scenario)
    if not server:
        return found
    # At the controlling server of split MCData servers no client authorises: the servers' own signed bodies only.
    signatures = ['verify_xml_signatures.py'] + (['--users', '0'] if scenario == 'mcdata_split_scenario' else [])
    return server, (found[1] if found else []) + [signatures]


# The servers whose client requests verify_http_proxy.py requires through the proxy, per scenario (gms,cms otherwise).
HTTP_PROXY_ROLES = {
    'mcdata_fd_scenario': 'gms,cms,content',
    'mcdata_msgstore_scenario': 'gms,cms,msgstore',
}

# The subscription cases verify_subscription_protection.py requires of a scenario in a --documents-on-notify lab.
SUBSCRIPTION_CASES = {
    # No document changes after the authorisation here, so no NOTIFY follows it: 'authorised' is
    # group_management_scenario's and service_logoff_scenario's.
    'xml_key_scenario': 'bootstrap',
    'group_management_scenario': 'bootstrap,authorised,update,refresh,gktp',
    'service_logoff_scenario': 'bootstrap,authorised,termination',
    'bootstrap_recovery_scenario': 'bootstrap,unauthorised-refresh,unauthorised-termination',
}


# The scenarios that subscribe to group documents or GKTP documents (verify_subscription_uris.py with --gms-user).
GMS_URI_SCENARIOS = ('group_management_scenario', 'prearranged_scenario', 'mcdata_group_subscription_scenario')


# The scenarios of the XML integrity labs without a wire verifier of their own, and the server they run at.
SIGNED_SCENARIO_SERVERS = {
    'xml_protection_scenario': 'mcptt-server',
}


# ------------------------------------------------------------------------------
def scenario_verifiers(scenario, flags):
    """The server to capture at and the scenario's own verifier command lines in a lab with flags; None when the
    scenario has no wire verifier."""
    protected = '--protected' in flags
    # TS 24.379 clause 8 with separate servers: the session at mcptt-part-1 and the calls it relays over it.
    if scenario == 'pre_established_scenario':
        return ('mcptt-part-1', [['verify_pre_established_split.py']]) if '--split' in flags else None
    # TS 24.282 clause 18.3 with clause 9.2.5 with separate MCData servers: client-a's session at mcdata-part-1 and the
    # communications it passes on to the controlling server.
    if scenario == 'mcdata_pre_established_scenario' and '--split-mcdata' in flags:
        return 'mcdata-part-1', [['verify_mcdata_pre_established.py', '--service', MCDATA, '--split']]
    if scenario == 'prearranged_scenario':
        if '--mcvideo' in flags or '--admin' in flags:
            return None
        if protected:
            return 'mcptt-server', [['verify_protected.py']]
        return 'mcptt-server', [['verify_prearranged.py']]
    table = {
        # TS 24.229 clauses 5.1.3.1 and 5.1.4.1, RFC 3840: the clients' media feature tags (audio, application).
        'private_call_scenario': (
            'mcptt-server',
            [['verify_private_call.py', '--service', MCPTT], ['verify_media_feature_tags.py', '--service', MCPTT]],
        ),
        # TS 24.379 clause 11.1.8.2.3 step 3: the announced transfer by re-INVITE, its <replaces-header-value> and the
        # Replaces of the transferred user's call.
        'private_services_scenario': ('mcptt-server', [['verify_private_transfer.py', '--results', '{results}']]),
        'broadcast_call_scenario': ('mcptt-server', [['verify_broadcast_call.py', '--service', MCPTT]]),
        # TS 33.180 clauses 7.3.4 and 7.3.5: the broadcast hierarchy calls' SRTP and SRTCP, the GMKs in GKTP NOTIFYs.
        'protected_broadcast_scenario': ('mcptt-server', [['verify_protected.py']]),
        'chat_call_scenario': (
            'mcptt-server',
            [['verify_chat_call.py', '--service', MCPTT, '--chat-group', 'sip:operations-chat@mcx.test']],
        ),
        'adhoc_call_scenario': (
            'mcptt-server',
            [
                ['verify_adhoc_call.py', '--service', MCPTT]
                + (['--protected'] if protected else [])
                + (['--auto-commencement'] if '--adhoc-auto-commencement' in flags else [])
            ],
        ),
        'multicast_scenario': ('mcptt-server', [['verify_multicast.py', '{results}']]),
        # RFC 4961 (media.latching): where the server's packets to a client at an unreachable SDP address went.
        'media_latching_scenario': ('mcptt-server', [['verify_media_latching.py', '{results}']]),
        'remote_group_call_scenario': (
            'mcptt-server',
            [['verify_remote_group_call.py', '--service', MCPTT, '--group', 'sip:operations@mcx.test']],
        ),
        'ambient_listening_scenario': ('mcptt-server', [['verify_ambient_listening.py', '--service', MCPTT]]),
        # TS 24.379 clause 6.3.3.3: warnings 111 and 112, the SIP INFO request with the <non-acknowledged-user> list,
        # the BYE and CANCEL of an abandoned call, and timer TNG1 between the INVITE and its answer.
        'acknowledged_call_scenario': (
            'mcptt-server',
            [['verify_acknowledged_call.py', '--service', MCPTT, '--results', '{results}']],
        ),
        # With --grant-in-answer the server grants by "mc_granted" in the 200 (OK) (TS 24.380 clause 14.3.4).
        'implicit_floor_scenario': (
            'mcptt-server',
            [
                ['verify_implicit_floor.py', '--service', MCPTT]
                + (['--granted'] if '--grant-in-answer' in flags else [])
            ],
        ),
        'xml_key_scenario': (
            'mcptt-server',
            [
                ['verify_xml_keys.py', '--users', '3' if '--kms-unreachable' in flags else '4']
                + (['--confidentiality'] if '--xml-protection' in flags else [])
                + (['--integrity'] if '--integrity-protection' in flags else [])
                + (['--documents-first'] if '--documents-on-notify' in flags else [])
            ],
        ),
        'reinvite_ssrc_scenario': ('mcptt-server', [['verify_reinvite_ssrc.py']]),
        'held_rekey_scenario': ('mcptt-server', [['verify_held_rekey.py']]),
        # TS 24.379 clause 7.2.2 step 3: every service authorisation, the renewals with a new CSK included, carries
        # the CSK, and no protected content goes out clear or unsigned.
        'csk_renewal_scenario': (
            'mcptt-server',
            [
                ['verify_xml_keys.py', '--users', '4']
                + (['--confidentiality'] if '--xml-protection' in flags else [])
                + (['--integrity'] if '--integrity-protection' in flags else [])
            ],
        ),
        'first_to_answer_emergency_scenario': (
            'mcptt-server',
            [['verify_first_to_answer_emergency.py', '--service', MCPTT, '--emergency-priority', 'mcpttp.15']],
        ),
        'prearranged_priority_scenario': (
            'mcptt-server',
            [
                [
                    'verify_group_priority.py',
                    '--service',
                    MCPTT,
                    '--emergency-priority',
                    'mcpttp.15',
                    '--imminent-priority',
                    'mcpttp.10',
                ]
            ],
        ),
        'functional_alias_scenario': ('mcptt-server', [['verify_functional_alias.py', '--service', MCPTT]]),
        'regroup_scenario': ('mcptt-server', [['verify_regroup.py', '--service', MCPTT]]),
        # TS 24.380 clause 6.3.4.8: 'G: Initialising' of the call on the temporary group of TG-05.
        'temporary_group_scenario': (
            'mcptt-server',
            [['verify_temporary_group_floor.py', '--service', MCPTT, '--group', 'sip:operations-temp-1@mcx.test']],
        ),
        # TS 24.379 clauses 10.1.1.4.1.2 and 6.3.4.1.3, TS 24.380 clause 6.5: the INVITEs to the non-controlling
        # function of south, its SIP INFO floor request and the Track Info of the relayed floor control.
        'temporary_group_merge_scenario': (
            'mcptt-server',
            [
                [
                    'verify_temporary_group_merge.py',
                    '--service',
                    MCPTT,
                    '--south',
                    'sip:operations-south@mcx.test',
                    '--new',
                    'sip:operations-temp-new@mcx.test',
                    '--merge',
                    'sip:operations-temp-merge@mcx.test',
                    '--carol',
                    'sip:client-c.mcptt@mcx.test',
                    '--south-members',
                    'sip:client-c.mcptt@mcx.test,sip:client-d.mcptt@mcx.test',
                    '--ack',
                    'sip:operations-temp-ack@mcx.test',
                    '--origin',
                    'sip:operations-temp-south@mcx.test',
                    '--peril',
                    'sip:operations-temp-peril@mcx.test',
                ]
            ],
        ),
        # TS 24.281 clauses 9.2.1.4.1.2 and 6.3.4.1.3, TS 24.581 clause 6.5: the INVITEs to the non-controlling MCVideo
        # function of south, its SIP INFO transmission request and the Track Info of the relayed transmission control.
        'mcvideo_temporary_group_merge_scenario': (
            'mcvideo-server',
            [
                [
                    'verify_mcvideo_temporary_group_merge.py',
                    '--service',
                    MCVIDEO,
                    '--south',
                    'sip:operations-south@mcx.test',
                    '--new',
                    'sip:operations-temp-new@mcx.test',
                    '--merge',
                    'sip:operations-temp-merge@mcx.test',
                    '--reported',
                    'sip:client-d.mcvideo@mcx.test',
                    '--south-members',
                    'sip:client-c.mcvideo@mcx.test,sip:client-d.mcvideo@mcx.test',
                ]
            ],
        ),
        'location_scenario': ('mcptt-server', [['verify_location.py', '--service', MCPTT]]),
        'protected_private_scenario': ('mcptt-server', [['verify_protected_private.py']]),
        'register_authorisation_scenario': (
            'mcptt-server',
            [
                ['verify_third_party_register.py']
                + (['--protected'] if '--xml-protection' in flags else [])
                + (['--integrity'] if '--integrity-protection' in flags else [])
            ],
        ),
        'mcdata_location_scenario': (
            'mcdata-server',
            [
                ['verify_location.py', '--service', MCDATA, '--mcdata'] + (['--protected'] if protected else []),
                # TS 24.545 clauses 6.2.6.1.1 and 6.2.7: the MCData server's location subscription at the SLM-S over
                # SIP, the MCPTT server being the SIP front of the location management server.
                ['verify_seal_subscription.py', '--service', MCPTT, '--server', MCDATA, '--notifications', '2'],
            ],
        ),
        # TS 24.484 clauses 6.3.13.2.3 and 6.3.13.3.2.4: the MCVideo and MCData servers' subscriptions to their service
        # configuration documents at the MCPTT server, the SIP front of the CMS; each document changed once.
        'service_config_scenario': (
            'mcptt-server',
            [['verify_service_config_subscription.py', '--service', MCPTT, '--server', MCVIDEO, '--server', MCDATA,
              '--changes', '1']],
        ),
        'mcdata_sds_scenario': (
            'mcdata-server',
            [['verify_mcdata_sds.py', '--service', MCDATA, '--results', '{results}']],
        ),
        'mcdata_fd_scenario': ('mcdata-server', [['verify_mcdata_fd.py', '--service', MCDATA]]),
        'mcdata_release_scenario': ('mcdata-server', [['verify_mcdata_release.py', '--service', MCDATA]]),
        'mcdata_status_scenario': ('mcdata-server', [['verify_mcdata_status.py', '--service', MCDATA]]),
        'mcdata_media_scenario': ('mcdata-server', [['verify_mcdata_media.py', '--service', MCDATA]]),
        'mcdata_ipconn_scenario': ('mcdata-server', [['verify_mcdata_ipconn.py', '--service', MCDATA]]),
        # TS 24.282 clauses 18.3 and 9.2.5, TS 24.582 clause 12: MCData over pre-established sessions.
        'mcdata_pre_established_scenario': (
            'mcdata-server',
            [['verify_mcdata_pre_established.py', '--service', MCDATA]],
        ),
        'mcdata_protected_scenario': ('mcdata-server', [['verify_mcdata_protected.py', '--results', '{results}']]),
        # TS 24.282 clauses 8.3.2.6, 9.2.2.3.1 and 9.2.2.4.1.1: the requests between split MCData servers, at the
        # controlling one.
        'mcdata_split_scenario': (
            'mcdata-server',
            [
                ['verify_mcdata_split.py', '--service', MCDATA]
                + (['--protected'] if protected else [])
                + (['--adhoc-security', 'sip:adhoc-security@mcx.test'] if '--mcdata-adhoc-security' in flags else [])
            ],
        ),
    }
    # TS 24.282 clause 8.3.2: the affiliation of other MCData users (the MCPTT part of the scenario runs in a split
    # lab, which is not captured).
    if scenario == 'affiliation_other_scenario' and '--mcdata' in flags and not protected:
        # Clauses 8.3.2.9 and 8.3.2.10 on split MCData servers: the forwarded requests, at the controlling server.
        name = 'verify_mcdata_affiliation_split.py' if '--split-mcdata' in flags else 'verify_mcdata_affiliation_other.py'
        return 'mcdata-server', [[name, '--service', MCDATA, '--results', '{results}']]
    # The MCVideo scenarios: verify_mcvideo.py checks what the MCVideo server sends in each, and that the scenario
    # produced the signalling it is about.
    expected = {
        'mcvideo_affiliation_scenario': ['affiliation'],
        'mcvideo_group_call_scenario': ['group', 'conference'],
        'mcvideo_private_call_scenario': ['private'],
        'mcvideo_emergency_scenario': ['emergency'],
        'mcvideo_pull_push_scenario': [],
        'mcvideo_ambient_scenario': [],
        'mcvideo_adhoc_scenario': [],
        'mcvideo_regroup_scenario': [],
        'mcvideo_functional_alias_scenario': [],
        'mcvideo_group_selection_scenario': [],
        'mcvideo_location_scenario': [],
        'mcvideo_protected_scenario': [],
        'mcvideo_xml_scenario': [],
    }
    if scenario in expected:
        command = ['verify_mcvideo.py', '--service', MCVIDEO]
        for kind in expected[scenario]:
            command += ['--expect', kind]
        commands = [command]
        # TS 24.229 clauses 5.1.3.1 and 5.1.4.1, RFC 3840: an MCVideo client's tags (audio, video, application).
        if scenario == 'mcvideo_private_call_scenario':
            commands.append(['verify_media_feature_tags.py', '--service', MCVIDEO, '--video'])
        return 'mcvideo-server', commands
    return table.get(scenario)


# ------------------------------------------------------------------------------
def applicable(args, cli):
    """The server to capture at and the verifiers, or the reason the scenario is skipped."""
    found = verifiers(args.scenario, args.lab_flags.split())
    if not found:
        return None, 'no wire verifier'
    if '--split' in args.lab_flags.split() and args.scenario != 'pre_established_scenario':
        return None, 'split lab'
    # A split MCData lab is checked at its controlling server by its own verifier only.
    if '--split-mcdata' in args.lab_flags.split() and args.scenario not in (
        'mcdata_split_scenario',
        'affiliation_other_scenario',
        'mcdata_pre_established_scenario',
    ):
        return None, 'split lab'
    # The MCData verifiers decode the clause 15 binary bodies, which protected signalling encrypts (TS 33.180 clause
    # 9.5); a protected lab is checked by verify_mcdata_protected.py and verify_location.py --protected instead.
    clear_only = {
        'mcdata_sds_scenario',
        'mcdata_fd_scenario',
        'mcdata_release_scenario',
        'mcdata_status_scenario',
        'mcdata_media_scenario',
        'mcdata_ipconn_scenario',
        'mcdata_pre_established_scenario',
    }
    if args.scenario in clear_only and '--protected' in args.lab_flags.split():
        return None, 'protected MCData signalling'
    compose = json.loads(Path(args.compose).read_text())
    services = compose.get('services', {})
    command = ' '.join(str(part) for part in services.get('client-a', {}).get('command', []))
    if '--disable-tls' not in command:
        return None, 'SIP over TLS'
    if found[0] not in services:
        return None, f'no {found[0]} in the lab'
    return found, ''


# ------------------------------------------------------------------------------
def paths(args):
    """The capture and report of the scenario."""
    base = Path(args.artifacts) / 'integration' / args.scenario.removesuffix('_scenario').replace('_', '-')
    return base.with_name(base.name + '-wire.pcap'), base.with_name(base.name + '-wire.json')


# ------------------------------------------------------------------------------
def start(args, cli):
    """Start the capture in the server's network namespace; return once tcpdump listens."""
    found, reason = applicable(args, cli)
    if not found:
        return 0
    server = subprocess.run(cli + ['ps', '-q', found[0]], capture_output=True, text=True).stdout.strip()
    if not server:
        subprocess.run(cli + ['up', '-d', '--wait', found[0]], capture_output=True, timeout=300)
        server = subprocess.run(cli + ['ps', '-q', found[0]], capture_output=True, text=True).stdout.strip()
    pcap, _ = paths(args)
    pcap.parent.mkdir(parents=True, exist_ok=True)
    name = f'{args.project}-wire'
    subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
    log = pcap.with_suffix('.log')
    with open(pcap, 'wb') as out, open(log, 'wb') as err:
        subprocess.Popen(
            ['docker', 'run', '--rm', '--name', name, '--network', f'container:{server}', '--cap-drop', 'ALL']
            + ['--cap-add', 'NET_RAW', 'openmcx-dev:0.6', 'tcpdump', '-Z', 'root', '-i', 'eth0', '-U']
            + ['--immediate-mode', '-s', '0', '-w', '-', 'tcp or (udp and not port 53)'],
            stdout=out,
            stderr=err,
            start_new_session=True,
        )
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if b'listening on' in log.read_bytes():
            return 0
        time.sleep(0.2)
    print(f'wire capture of {args.scenario} did not start: {log.read_text(errors="replace")[:300]}', file=sys.stderr)
    return 1


# ------------------------------------------------------------------------------
def name_capture(report, copy, pcap):
    """Name the kept capture, not the temporary copy the verifier read, in its report."""
    try:
        text = report.read_text()
    except OSError:
        return
    report.write_text(text.replace(json.dumps(str(copy))[1:-1], json.dumps(str(pcap))[1:-1]))


# ------------------------------------------------------------------------------
def finish(args, cli):
    """Stop the capture and run the scenario's verifiers; print one JSON result line."""
    found, reason = applicable(args, cli)
    label = f'{args.scenario}/wire'
    if not found:
        print(json.dumps(dict(scenario=label, passed=True, skipped=reason)))
        return 0
    pcap, report = paths(args)
    # Buffered final packets: tcpdump writes each packet at once (-U, --immediate-mode); a short grace still lets
    # the last responses of the scenario arrive.
    time.sleep(2)
    subprocess.run(['docker', 'stop', '-t', '2', f'{args.project}-wire'], capture_output=True)
    results = (
        Path(args.artifacts)
        / 'integration'
        / f'{args.scenario.removesuffix("_scenario").replace("_", "-")}-results.json'
    )
    errors, reports = [], []
    # The verifiers read a copy in a temporary directory: Ubuntu 26.04 confines tshark with AppArmor
    # (/etc/apparmor.d/tshark), which lets it read files under /tmp but not under the user's home directory.
    with tempfile.TemporaryDirectory(prefix='openmcx-wire-') as scratch:
        capture = Path(scratch) / pcap.name
        shutil.copyfile(pcap, capture)
        # tshark reads its preferences from the user's configuration directory; a fresh one keeps them default.
        environment = dict(os.environ, WIRESHARK_CONFIG_DIR=str(Path(scratch) / '.wireshark'))
        Path(environment['WIRESHARK_CONFIG_DIR']).mkdir()
        # The HTTP proxy's request log, for verify_http_proxy.py.
        proxy_log = Path(scratch) / 'http-proxy.log'
        if any('{proxy_log}' in verifier for verifier in found[1]):
            logs = subprocess.run(cli + ['logs', '--no-color', 'http-proxy'], capture_output=True, text=True)
            proxy_log.write_text(logs.stdout + logs.stderr)
        for index, verifier in enumerate(found[1]):
            output = report if index == 0 else report.with_name(f'{report.stem}-{index}.json')
            places = {'{results}': str(results), '{proxy_log}': str(proxy_log)}
            command = [sys.executable, str(HERE / verifier[0]), str(capture)] + [
                places.get(part, part) for part in verifier[1:]
            ]
            command += ['--output', str(output)]
            run = subprocess.run(command, capture_output=True, text=True, timeout=600, env=environment)
            reports.append(str(output))
            name_capture(output, capture, pcap)
            if run.returncode:
                text = (run.stdout + run.stderr).strip().splitlines()
                errors.append(f'{verifier[0]}: ' + ' | '.join(text[-3:])[:400])
    print(json.dumps(dict(scenario=label, passed=not errors, error='; '.join(errors), reports=reports)))
    return 1 if errors else 0


# ------------------------------------------------------------------------------
def main():
    """Parse the command line and start or finish the wire check."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('action', choices=['start', 'finish'])
    parser.add_argument('--compose', required=True)
    parser.add_argument('--project', required=True)
    parser.add_argument('--artifacts', required=True)
    parser.add_argument('--scenario', required=True)
    parser.add_argument('--lab-flags', default='')
    args = parser.parse_args()
    cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', args.project, '-f', args.compose]
    return (start if args.action == 'start' else finish)(args, cli)


if __name__ == '__main__':
    raise SystemExit(main())
