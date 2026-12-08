#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""Verify media_latching_scenario.py from the capture at the MCPTT server: where the server's packets went.

The scenario's results file names the lab's addresses, the unreachable SDP address of client-b (RFC 5737) and whether
the server latches (media.latching, RFC 4961). In both cases the server sends no datagram to the unreachable address:
an address that no packet of the client authenticated is not sent to.

With latching:
  - client-b sends keepalives from its own address: RTCP receiver reports without report blocks to the server's floor
    control port (RFC 6263 section 4.3, RFC 3550 section 6.4.2) and RTP packets of the fixed header only, with a
    payload type that is not the speech's, to its speech port (RFC 6263 section 4.6);
  - the server sends to client-b's own address only after a packet from that address and port reached it (symmetric
    RTP, RFC 4961 section 4): floor control (RTCP APP, TS 24.380 clause 8.1) and at least 50 speech packets, each
    stream to the address and port client-b's packets of that stream came from;
  - client-b's speech (at least 50 RTP packets with payload, from its own address) reaches the server, which forwards
    it to client-a and client-c.
Without latching: the server sends client-b no UDP datagram at all (its SDP answer was refused).

Usage: verify_media_latching.py capture.pcap RESULTS.json --output result.json
Self-contained (no tshark).

Specifications: RFC 4961, RFC 6263, RFC 3550, RFC 5737, TS 24.380 V19.2.0 (Rel-19).
"""

import argparse
import json
import socket
import struct
from pathlib import Path


# ------------------------------------------------------------------------------
def datagrams(path):
    """(source address, source port, destination address, destination port, payload) of each UDP datagram of the
    classic PCAP at path (Ethernet, IPv4), in capture order."""
    raw = Path(path).read_bytes()
    endian = '<' if raw[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    offset = 24
    while offset + 16 <= len(raw):
        captured = struct.unpack_from(endian + 'IIII', raw, offset)[2]
        offset += 16
        packet = raw[offset : offset + captured]
        offset += captured
        if len(packet) < 42 or packet[12:14] != b'\x08\x00':
            continue
        ip = packet[14:]
        ihl = (ip[0] & 15) * 4
        if ip[9] != 17 or len(ip) < ihl + 8:
            continue
        sport, dport = struct.unpack_from('!HH', ip, ihl)
        yield socket.inet_ntoa(ip[12:16]), sport, socket.inet_ntoa(ip[16:20]), dport, ip[ihl + 8 :]


# ------------------------------------------------------------------------------
def rtcp(payload):
    """Whether a datagram is RTCP (RFC 5761 section 4: packet types 192 to 223), version 2."""
    return len(payload) >= 8 and payload[0] >> 6 == 2 and 192 <= payload[1] <= 223


# ------------------------------------------------------------------------------
def rtp(payload):
    """Whether a datagram is RTP, version 2, not RTCP."""
    return len(payload) >= 12 and payload[0] >> 6 == 2 and not rtcp(payload)


# ------------------------------------------------------------------------------
def main():
    """Read the capture and the scenario's results, run the checks and write the result file."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('results', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    results = json.loads(args.results.read_text())
    server, client = results['addresses']['mcptt-server'], results['addresses']['client-b']
    others = {results['addresses'][role] for role in ['client-a', 'client-c']}
    unreachable, latching = results['unreachable'], results['latching']
    checks, failures = [], []

    # ------------------------------------------------------------------------------
    def check(label, condition):
        """Record label as passed or failed."""
        (checks if condition else failures).append(label)

    packets = list(datagrams(args.capture))
    check('the capture has UDP datagrams of the server', any(server in (packet[0], packet[2]) for packet in packets))
    to_unreachable = [packet for packet in packets if packet[2] == unreachable]
    check(f'no datagram is sent to the unreachable SDP address {unreachable}', not to_unreachable)
    to_client = [packet for packet in packets if packet[0] == server and packet[2] == client]
    from_client = [packet for packet in packets if packet[0] == client and packet[2] == server]
    counts = dict(datagrams=len(packets), to_unreachable=len(to_unreachable), server_to_client_b=len(to_client))
    if latching:
        # RFC 6263 sections 4.3 and 4.6: the keepalives, by which the server learns client-b's address.
        reports = [
            packet for packet in from_client if rtcp(packet[4]) and packet[4][1] == 201 and packet[4][0] & 0x1F == 0
        ]
        empty = [packet for packet in from_client if rtp(packet[4]) and len(packet[4]) == 12]
        check('client-b sends RTCP keepalives (receiver reports without report blocks)', bool(reports))
        check('client-b sends RTP keepalives (the fixed header only)', bool(empty))
        # RFC 4961 section 4: the server sends each stream to the address and port client-b sends that stream from,
        # and not before a packet from there reached it.
        seen, early = set(), 0
        for source, sport, destination, dport, _ in packets:
            if source == client and destination == server:
                seen.add((sport, dport))
            elif source == server and destination == client:
                early += (dport, sport) not in seen
        check('the server sends to client-b only where and after client-b sent from (symmetric RTP)', early == 0)
        speech = [packet for packet in to_client if rtp(packet[4]) and len(packet[4]) > 12]
        floor = [packet for packet in to_client if rtcp(packet[4]) and packet[4][1] == 204]
        check('the server sends client-b floor control (RTCP APP)', bool(floor))
        check('the server sends client-b at least 50 speech packets', len(speech) >= 50)
        spoken = [packet for packet in from_client if rtp(packet[4]) and len(packet[4]) > 12]
        check('client-b sends at least 50 speech packets from its own address', len(spoken) >= 50)
        forwarded = {address: 0 for address in others}
        ssrcs = {packet[4][8:12] for packet in spoken}
        for source, _, destination, _, payload in packets:
            relayed = rtp(payload) and len(payload) > 12 and payload[8:12] in ssrcs
            if source == server and destination in others and relayed:
                forwarded[destination] += 1
        check(
            "the server forwards client-b's speech to client-a and client-c",
            all(count >= 50 for count in forwarded.values()),
        )
        counts.update(
            rtcp_keepalives=len(reports),
            rtp_keepalives=len(empty),
            speech_to_client_b=len(speech),
            floor_to_client_b=len(floor),
            speech_from_client_b=len(spoken),
            sent_before_latch=early,
            forwarded=forwarded,
        )
    else:
        check('without latching the server sends client-b no datagram', not to_client)
    report = dict(passed=not failures, checks=checks, failures=failures, counts=counts, latching=latching)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))
    return 1 if failures else 0


if __name__ == '__main__':
    raise SystemExit(main())
