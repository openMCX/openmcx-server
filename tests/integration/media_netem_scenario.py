#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""RTP loss and reordering between the MCPTT server and its clients, in a prearranged group call.

The Linux client holds a speech packet that comes ahead of a gap until the missing ones arrive or media.reorder_ms
(default 160) has passed, decodes in the order of the RTP sequence numbers (RFC 3550 section 5.1), drops a packet
that comes after that wait, and puts 20 ms of silence in its received audio for each packet lost. The lab is prepared
with --media-netem: client-c has media.reorder_ms 0 (packets decoded as they come), the reference that shows what the
network did; client-b has the default.

  - client-a calls the group and talks once over the lab network as it is: client-b and client-c receive the same
    packets, none held, none concealed, none out of order;
  - client-a talks again, and for three seconds in the middle of the talk burst what the server sends is delayed by
    60 ms +/- 50 ms, which reorders it, and 8 % of it is lost (the Linux network emulator, tc netem, as the root
    queueing discipline in the server's network namespace; it needs the host's sch_netem module, and no other: the
    start and the end of the talk burst, with their floor control messages, are left alone instead of filtering);
  - client-c decodes packets out of order and its audio is shorter by the packets lost; client-b decodes none out of
    order (it held those ahead of a gap), conceals the lost ones, and its audio of the talk burst is as long as the
    first one's;
  - a capture at client-b's interface during that talk burst (integration/media-netem-client-b.pcap) is the
    reference: speech packets did arrive there out of order and some never did; client-b decoded every packet that
    arrived and concealed exactly the ones missing between the first and the last;
  - client-a talks a third time, and its network stalls: everything it sends is lost for 0.2 s, and what it sends
    after that is delayed by 1.3 s (to the end of the talk burst). The packets after the gap so reach the server,
    and the listeners, a second and a half after the last one before it. The frames lost are lost whenever the next
    packet arrives: client-b conceals each of them, by the capture at its interface
    (integration/media-netem-stall-client-b.pcap) again.

Specifications: RFC 3550, TS 24.380 V19.2.0 (Rel-19), TS 26.179 V19.0.0 (Rel-19).
"""

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_media_latching import datagrams  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
NETEM = 'delay 60ms 50ms loss 8%'
STALL_LOSS_S, STALL_DELAY_MS = 0.2, 1300
COUNTERS = [
    'received_packets',
    'rtp_reordered',
    'rtp_concealed_frames',
    'rtp_late_dropped',
    'rtp_duplicates_dropped',
    'rtp_out_of_order',
]


# ------------------------------------------------------------------------------
def main():
    """Run a talk burst without and one with loss and reordering; write the results."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--project', default='openmcx-prearranged')
    args = parser.parse_args()
    cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', args.project, '-f', str(args.compose.resolve())]
    roles = ['client-a', 'client-b', 'client-c', 'client-d']
    generated = args.compose.resolve().parent / 'generated'
    configs = {role: json.loads((generated / f'{role}.json').read_text()) for role in roles}
    checks = []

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
        subprocess.run(
            cli + ['exec', '-T', role, 'mcx-client', '--config', f'/config/{role}.json', '--command', text],
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        )

    # ------------------------------------------------------------------------------
    def impair(seconds):
        """Loss and reordering of what the MCPTT server sends, for some seconds: tc netem in its network namespace
        (a container with NET_ADMIN beside it); the queueing discipline's statistics before it is removed."""
        server = subprocess.run(cli + ['ps', '-q', 'mcptt-server'], capture_output=True, text=True).stdout.strip()
        assert server, 'no mcptt-server container'
        script = (
            f'tc qdisc add dev eth0 root netem {NETEM} || exit 1; sleep {seconds}; tc -s qdisc show dev eth0; '
            'tc qdisc del dev eth0 root'
        )
        run = subprocess.run(
            ['docker', 'run', '--rm', '--network', f'container:{server}', '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN']
            + ['openmcx-dev:0.6', 'sh', '-c', script],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert run.returncode == 0, 'tc failed (is the sch_netem module loaded on the host?): ' + run.stderr.strip()
        assert 'netem' in run.stdout, run.stdout
        return run.stdout

    # ------------------------------------------------------------------------------
    def stall():
        """A stall of the talker's network: what client-a sends is lost for STALL_LOSS_S, then delayed by
        STALL_DELAY_MS until the talk burst and its Floor Release are over (a queueing discipline removed with
        packets in it loses them). Not at the MCPTT server, whose requests to the common services would stall with
        it. Returns the function that waits for the end and gives the statistics."""
        server = subprocess.run(cli + ['ps', '-q', 'client-a'], capture_output=True, text=True).stdout.strip()
        assert server, 'no client-a container'
        script = (
            f'tc qdisc add dev eth0 root netem loss 100% || exit 1; sleep {STALL_LOSS_S}; '
            f'tc qdisc change dev eth0 root netem delay {STALL_DELAY_MS}ms || exit 1; sleep 10; '
            'tc -s qdisc show dev eth0; tc qdisc del dev eth0 root'
        )
        process = subprocess.Popen(
            ['docker', 'run', '--rm', '--network', f'container:{server}', '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN']
            + ['openmcx-dev:0.6', 'sh', '-c', script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        # ------------------------------------------------------------------------------
        def finish():
            """Wait for the queueing discipline to be removed; its statistics."""
            output, errors = process.communicate(timeout=60)
            assert process.returncode == 0, 'tc failed: ' + errors.strip()
            return output

        return finish

    # ------------------------------------------------------------------------------
    def capture_at(role, pcap):
        """Start a capture of a role's UDP in its network namespace; returns the function that stops it."""
        container = subprocess.run(cli + ['ps', '-q', role], capture_output=True, text=True).stdout.strip()
        assert container, f'no {role} container'
        name = f'{args.project}-netem-capture'
        pcap.parent.mkdir(parents=True, exist_ok=True)
        log = pcap.with_suffix('.log')
        with open(pcap, 'wb') as out, open(log, 'wb') as err:
            subprocess.Popen(
                ['docker', 'run', '--rm', '--name', name, '--network', f'container:{container}', '--cap-drop', 'ALL']
                + ['--cap-add', 'NET_RAW', 'openmcx-dev:0.6', 'tcpdump', '-Z', 'root', '-i', 'eth0', '-U']
                + ['--immediate-mode', '-s', '0', '-w', '-', 'udp and not port 53'],
                stdout=out,
                stderr=err,
                start_new_session=True,
            )
        deadline = time.monotonic() + 30
        while b'listening on' not in log.read_bytes():
            assert time.monotonic() < deadline, 'tcpdump did not start: ' + log.read_text(errors='replace')
            time.sleep(0.1)

        # ------------------------------------------------------------------------------
        def stop():
            """Stop the capture and wait until its container is removed, so that the next capture can take the name."""
            subprocess.run(['docker', 'stop', '-t', '2', name], capture_output=True)
            deadline = time.monotonic() + 30
            while subprocess.run(['docker', 'container', 'inspect', name], capture_output=True).returncode == 0:
                assert time.monotonic() < deadline, f'capture container {name} was not removed'
                time.sleep(0.1)

        return stop

    # ------------------------------------------------------------------------------
    def arrivals(pcap, port):
        """The speech packets (RTP with payload to the speech port) of the capture's last talker, in arrival order:
        how many arrived, how many of them after a newer one, and how many are missing between the first and the
        last sequence number."""
        speech = [
            (payload[8:12], int.from_bytes(payload[2:4], 'big'))
            for _, _, _, dport, payload in datagrams(pcap)
            if dport == port and len(payload) > 12 and payload[0] >> 6 == 2 and not 192 <= payload[1] <= 223
        ]
        assert speech, 'no speech in the capture'
        sequences = [sequence for ssrc, sequence in speech if ssrc == speech[-1][0]]
        first, highest, late = sequences[0], sequences[0], 0
        for sequence in sequences[1:]:
            if 0 < (sequence - highest) % 65536 < 32768:
                highest = sequence
            else:
                late += 1
        span = max((sequence - first) % 65536 for sequence in sequences) + 1
        return dict(
            arrived=len(sequences),
            unique=len(set(sequences)),
            out_of_order=late,
            span=span,
            missing=span - len(set(sequences)),
        )

    # ------------------------------------------------------------------------------
    def wait(label, predicate, timeout=30):
        """Record label once predicate() holds; fail with every status on timeout."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                checks.append(label)
                return
            time.sleep(0.1)
        raise AssertionError(label + ': ' + json.dumps({role: status(role) for role in roles + ['mcptt-server']}))

    # ------------------------------------------------------------------------------
    def counters():
        """The receive counters of client-b and client-c."""
        return {role: {key: status(role).get(key, 0) for key in COUNTERS} for role in ['client-b', 'client-c']}

    # ------------------------------------------------------------------------------
    def talk_burst(label, impaired_s=0, stalled=False):
        """client-a talks through its speech file, with loss and reordering for impaired_s seconds once the receivers
        hear it, or with a stall of the network from then on; the change of the receivers' counters, once the floor
        is idle and the packets held have been released."""
        before = counters()
        command('client-a', 'ptt /artifacts/speech/alpha.wav')
        wait(f'{label}: client-a talks', lambda: status('client-a').get('talking'))
        wait(
            f'{label}: the receivers hear it',
            lambda: all(
                status(role).get('received_packets', 0) >= before[role]['received_packets'] + 25 for role in before
            ),
        )
        if impaired_s:
            result['qdisc_statistics'] = impair(impaired_s)
            assert status('client-a').get('talking'), 'the talk burst ended before the impairment did'
            checks.append('loss and reordering applied to what the server sends, in the middle of the talk burst')
        finish_stall = stall() if stalled else None
        wait(f'{label}: talk burst over', lambda: not status('client-a').get('talking'), 90)
        if finish_stall:
            result['stall_qdisc_statistics'] = finish_stall()
            checks.append('a stall of the network applied to what client-a sends, from the middle of the talk burst')
        time.sleep(2)
        after = counters()
        return {role: {key: after[role][key] - before[role][key] for key in COUNTERS} for role in after}

    result = dict(scenario='media-netem', passed=False, checks=checks, netem=NETEM)
    try:
        assert configs['client-c']['media'].get('reorder_ms') == 0, 'lab not prepared with --media-netem'
        assert 'reorder_ms' not in configs['client-b']['media'], 'client-b must have the default media.reorder_ms'
        wait(
            'four clients authorized and affiliated',
            lambda: all(status(role).get('authorized') and status(role).get('affiliated') for role in roles),
            90,
        )
        command('client-d', 'deaffiliate')
        wait('client-d deaffiliated', lambda: not status('client-d').get('affiliated'))
        command('client-a', 'call')
        wait(
            'call of three clients',
            lambda: all(status(role).get('call_state') == 'active' for role in ['client-a', 'client-b', 'client-c']),
        )
        clean = talk_burst('unimpaired')
        result['unimpaired'] = clean
        sent = clean['client-c']['received_packets']
        assert sent >= 50, f'short talk burst: {clean}'
        assert clean['client-b']['received_packets'] == sent, f'receivers differ without impairment: {clean}'
        for role in clean:
            for key in COUNTERS[1:]:
                assert clean[role][key] == 0, f'{role} {key} without impairment: {clean}'
        checks.append('without impairment both clients decode every packet, none held, concealed or out of order')

        assert sent >= 300, f'the speech file is too short for three seconds of impairment: {sent} packets'
        pcap = args.artifacts / 'integration/media-netem-client-b.pcap'
        stop_capture = capture_at('client-b', pcap)
        try:
            impaired = talk_burst('impaired', 3)
        finally:
            stop_capture()
        result['impaired'] = impaired
        wire = arrivals(pcap, configs['client-b']['media']['rtp_port'])
        result['client_b_wire'] = wire
        reference, ordered = impaired['client-c'], impaired['client-b']
        # The reference: the network lost packets and delivered some out of order.
        assert reference['received_packets'] < sent, f'no loss at the reference client: {impaired}'
        assert reference['rtp_out_of_order'] > 0, f'no reordering at the reference client: {impaired}'
        assert reference['rtp_reordered'] == 0 and reference['rtp_concealed_frames'] == 0, (
            f'reference reordered: {impaired}'
        )
        checks.append('the reference client (media.reorder_ms 0) decodes out of order and loses packets')
        assert ordered['rtp_reordered'] > 0, f'client-b held no packet: {impaired}'
        assert ordered['rtp_out_of_order'] == 0, f'client-b decoded out of order: {impaired}'
        checks.append('client-b holds the packets ahead of a gap and decodes none out of order')
        assert ordered['rtp_concealed_frames'] > 0, f'client-b concealed nothing: {impaired}'
        frames = ordered['received_packets'] + ordered['rtp_concealed_frames']
        result['frames'] = dict(sent=sent, client_b=frames, client_c=reference['received_packets'])
        # The capture at client-b: the network did deliver out of order and lose packets; every packet that arrived
        # was decoded, unless it came after the wait for it, and every one missing between the first and the last is
        # one frame of silence, as is one that came too late.
        assert wire['out_of_order'] > 0 and wire['missing'] > 0, f'capture at client-b shows no impairment: {wire}'
        assert ordered['received_packets'] + ordered['rtp_late_dropped'] == wire['unique'], f'{wire} {impaired}'
        assert ordered['rtp_concealed_frames'] == wire['missing'] + ordered['rtp_late_dropped'], f'{wire} {impaired}'
        assert frames == wire['span'], f'client-b audio of {frames} frames for a span of {wire["span"]}: {impaired}'
        checks.append('client-b decoded every packet that arrived on its interface and concealed each missing one')
        # The talk burst keeps its length; a packet lost at its very end has none after it to show the gap.
        assert sent - 5 <= frames <= sent, f'client-b audio of {frames} frames for {sent} sent: {impaired}'
        checks.append('client-b\'s audio keeps the length of the talk burst')
        # A stall: the packets after a gap arrive a second and a half after the last one before it.
        pcap = args.artifacts / 'integration/media-netem-stall-client-b.pcap'
        stop_capture = capture_at('client-b', pcap)
        try:
            stalled = talk_burst('stalled', stalled=True)['client-b']
        finally:
            stop_capture()
        wire = arrivals(pcap, configs['client-b']['media']['rtp_port'])
        result['stalled'], result['stalled_client_b_wire'] = stalled, wire
        assert 3 <= wire['missing'] <= 40 and wire['out_of_order'] == 0, f'capture at client-b shows no stall: {wire}'
        assert stalled['received_packets'] == wire['unique'] and stalled['rtp_late_dropped'] == 0, f'{wire} {stalled}'
        assert stalled['rtp_concealed_frames'] == wire['missing'], (
            f'client-b concealed {stalled["rtp_concealed_frames"]} of the {wire["missing"]} frames lost before the '
            f'stall: {wire} {stalled}'
        )
        assert stalled['received_packets'] + stalled['rtp_concealed_frames'] == wire['span'] == sent, (
            f'{wire} {stalled}'
        )
        checks.append('client-b conceals the frames lost before a stall, though the next packets arrive late')
        command('client-a', 'hangup')
        wait('call released', lambda: all(status(role).get('call_state') == 'idle' for role in roles))
        result['passed'] = True
    except (AssertionError, KeyError, OSError, subprocess.SubprocessError) as exc:
        result['error'] = str(exc)[:4000]
    result['status'] = {role: status(role) for role in roles + ['mcptt-server']}
    output = args.artifacts / 'integration/media-netem-results.json'
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
