#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""Check a capture at mcptt-part-1 of the pre-established-split lab (pre_established_scenario.py with --split) against
TS 24.379 clause 8 and TS 24.380 clause 9.3 with separate participating and controlling servers.

Reads clear TCP/5060 SIP (debug SIP) and the UDP media plane. The requests between the servers are those routed to a
server directly (a loose Route naming mcptt-server or mcptt-part-1, RFC 3261 section 8.1.2). Checked:
- the pre-established session is set up (a 2xx whose Contact is the session's URI, ";mcptt-pre-session=", TS 24.379
  clause 8.2.2 step 8): its speech and media plane control ports and SSRCs;
- every REFER to the session's URI (other than a REFER "BYE") is answered 2xx and followed by an INVITE of
  mcptt-part-1 to mcptt-server (TS 24.379 clauses 10.1.1.3.1.2 and 11.1.1.3.1.2 with clause 6.3.2.1.4): this
  function's PSI in P-Asserted-Identity (clause 6.3.2.1.3 step 4), the user in <mcptt-calling-user-id>, and the
  session's SDP at the session's ports (clause 6.3.2.1.1.2: the media relayed through the session), without ICE;
- an INVITE of mcptt-server for client-a answered over the session (TS 24.379 clause 6.3.2.2.5.3): its 2xx has
  P-Answer-State "Unconfirmed" (step 4), the session's ports and the floor SSRC client-a offered for the session
  (TS 24.380 clause 14.3.8), and no INVITE goes to client-a for it;
- the media plane call control (TS 24.380 clause 8.3) on the session's control channel: Connects (at least one per
  call, the originated and the received), the client's Acknowledges and the Disconnects;
- the floor control client-a sends on its session reaches mcptt-server with the SSRC mcptt-server's SDP gave
  ("mc_floor_ssrc", TS 24.380 clauses 4.3.3.1 and 14.2.7), not the one of the session's answer.

Usage: verify_pre_established_split.py capture.pcap --output result.json

Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19).
"""

import argparse
import json
import re
import socket
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_private_call import header, timed_messages  # noqa: E402

CONNECT, DISCONNECT, ACKNOWLEDGE = 0, 1, 2  # TS 24.380 table 8.3.2-2


# ------------------------------------------------------------------------------
def sdp(message):
    """The SDP of the message's body, or an empty string."""
    body = message['body']
    return body[body.find('v=0') :] if 'v=0' in body else ''


# ------------------------------------------------------------------------------
def media(message):
    """(address, audio port, control port, mc_floor_ssrc or None, has ICE) of the message's SDP, or None."""
    text = sdp(message)
    if not text:
        return None
    address = re.search(r'(?m)^c=IN IP4 (\S+)', text)
    audio = re.search(r'(?m)^m=audio (\d+)', text)
    control = re.search(r'(?m)^m=application (\d+)', text)
    ssrc = re.search(r'mc_floor_ssrc=(\d+)', text)
    return (
        address.group(1) if address else '',
        int(audio.group(1)) if audio else 0,
        int(control.group(1)) if control else 0,
        int(ssrc.group(1)) if ssrc else None,
        'a=ice-ufrag' in text or 'a=candidate' in text,
    )


# ------------------------------------------------------------------------------
def rtcp_app(path):
    """(time, source, destination, name, subtype, ssrc) of every RTCP APP packet over UDP in the classic PCAP."""
    raw = Path(path).read_bytes()
    endian = '<' if raw[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    nano = raw[:4] in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d')
    offset = 24
    while offset + 16 <= len(raw):
        seconds, fraction, captured, _ = struct.unpack_from(endian + 'IIII', raw, offset)
        offset += 16
        packet = raw[offset : offset + captured]
        offset += captured
        if len(packet) < 42 or packet[12:14] != b'\x08\x00':
            continue
        ip = packet[14:]
        ihl = (ip[0] & 15) * 4
        if ip[9] != 17:
            continue
        sport, dport = struct.unpack_from('!HH', ip, ihl)
        payload = ip[ihl + 8 : struct.unpack_from('!H', ip, 2)[0]]
        if len(payload) < 12 or payload[0] >> 6 != 2 or payload[1] != 204:
            continue
        yield (
            seconds + fraction / (1e9 if nano else 1e6),
            (socket.inet_ntoa(ip[12:16]), sport),
            (socket.inet_ntoa(ip[16:20]), dport),
            payload[8:12].decode('ascii', 'replace'),
            payload[0] & 0x0F,  # the subtype without the acknowledgement bit (TS 24.380 clause 8.3.2)
            struct.unpack_from('!I', payload, 4)[0],
        )


# ------------------------------------------------------------------------------
def routed(message, name):
    """Whether the request is routed to the server name directly (a Route naming it)."""
    return name in ' '.join(message['headers'].get('route', []))


# ------------------------------------------------------------------------------
def main():
    """Decode the capture, run the checks and write the report; exit status 1 on any failure."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    messages, seen = [], set()
    for message in timed_messages(args.capture):
        key = (message['call_id'], header(message, 'cseq'), message['line'])
        if key not in seen:
            seen.add(key)
            messages.append(message)
    failures, checks = [], []

    def check(condition, text):
        (checks if condition else failures).append(text)

    def answer_to(request, final=True):
        """The first (final) response to request."""
        cseq = header(request, 'cseq')
        for message in messages:
            if (
                not message['request']
                and message['call_id'] == request['call_id']
                and header(message, 'cseq') == cseq
                and (message['status'] >= 200 or not final)
            ):
                return message
        return None

    # The session: the 2xx whose Contact is the session's URI, and the INVITE it answers.
    sessions = []
    for message in messages:
        if message['request'] or message['method'] != 'INVITE' or message['status'] // 100 != 2:
            continue
        if 'mcptt-pre-session=' not in header(message, 'contact'):
            continue
        offer = next(
            (m for m in messages if m['request'] and m['call_id'] == message['call_id'] and m['method'] == 'INVITE'),
            None,
        )
        answered, offered = media(message), media(offer) if offer else None
        if answered and offered and answered not in [s['local'] for s in sessions]:
            user = re.search(r'<?(sip:[^>;]+)', header(offer, 'from'))
            sessions.append(
                dict(local=answered, remote=offered, call_id=message['call_id'], user=user.group(1) if user else '')
            )
    check(bool(sessions), 'a pre-established session is set up (a 2xx with the session URI in its Contact)')
    if not sessions:
        return report(args, checks, failures)
    session_ports = {(s['local'][1], s['local'][2]) for s in sessions}
    local_floor_ssrcs = {s['local'][3] for s in sessions}
    client_floor_ssrcs = {s['remote'][3] for s in sessions}
    client_uris = {s['user'] for s in sessions if s['user']}

    # The calls client-a starts over the session: REFER, then the INVITE to mcptt-server.
    refers = [
        m
        for m in messages
        if m['request'] and m['method'] == 'REFER' and 'mcptt-pre-session=' in m['target']
    ]
    upstream = [m for m in messages if m['request'] and m['method'] == 'INVITE' and routed(m, 'mcptt-server')]
    originated = []
    for refer in refers:
        refer_to = header(refer, 'refer-to')
        if re.search(r'method=BYE', refer_to, re.I):
            continue
        answer = answer_to(refer)
        check(answer is not None and answer['status'] // 100 == 2, f'REFER {refer["call_id"]} answered 2xx')
        following = [m for m in upstream if 0 <= m['time'] - refer['time'] < 5]
        if not following:
            failures.append(f'no INVITE to mcptt-server after REFER {refer["call_id"]}')
            continue
        invite = following[0]
        offered = media(invite)
        check(
            offered is not None and (offered[1], offered[2]) in session_ports,
            f'INVITE {invite["call_id"]} offers the session\'s ports ({offered and offered[1:3]})',
        )
        check(offered is not None and not offered[4], f'INVITE {invite["call_id"]} has no ICE attributes')
        check(
            offered is not None and offered[3] in client_floor_ssrcs,
            f'INVITE {invite["call_id"]} offers the floor SSRC client-a offered for the session',
        )
        check(
            bool(invite['info'].get('mcptt-calling-user-id')),
            f'INVITE {invite["call_id"]} names the user in <mcptt-calling-user-id>',
        )
        check(
            'mcptt-part-1' in header(invite, 'p-asserted-identity') or 'mcptt' in header(invite, 'p-asserted-identity'),
            f'INVITE {invite["call_id"]} asserts the participating function\'s PSI',
        )
        ok = answer_to(invite)
        if ok and ok['status'] // 100 == 2 and media(ok):
            bye = next(
                (m for m in messages if m['request'] and m['method'] == 'BYE' and m['call_id'] == invite['call_id']),
                None,
            )
            originated.append(
                dict(
                    invite=invite,
                    controller=(media(ok)[0], media(ok)[2]),
                    controller_ssrc=media(ok)[3],
                    start=invite['time'],
                    end=bye['time'] if bye else float('inf'),
                )
            )
    check(bool(originated), 'at least one call over the session is relayed to mcptt-server and answered')

    # The calls mcptt-server offers over the session: answered "Unconfirmed" with the session's media.
    downstream = [m for m in messages if m['request'] and m['method'] == 'INVITE' and routed(m, 'mcptt-part-1')]
    # TS 24.379 clauses 10.1.1.4.1.1 step 2 and 11.1.1.4.1 step 5: mcptt-server addresses the PSI of the participating
    # function serving the user, not the user (the PSI that mcptt-part-1 asserts), with the user in <mcptt-request-uri>.
    initial = [m for m in downstream if 'tag=' not in header(m, 'to')]
    named = [re.search(r'<mcptt-request-uri[^>]*>\s*<mcpttURI>\s*([^<\s]+)', m['body']) for m in initial]
    check(
        bool(initial) and all(m['target'].startswith('sip:mcptt@') for m in initial),
        'every INVITE of mcptt-server to mcptt-part-1 has the participating function\'s PSI as Request-URI '
        f'({sorted({m["target"] for m in initial})})',
    )
    check(
        bool(initial) and all(found and not found.group(1).startswith('sip:mcptt@') for found in named),
        'every INVITE of mcptt-server to mcptt-part-1 names the invited user in <mcptt-request-uri>',
    )
    terminated = 0
    for invite in downstream:
        ok = answer_to(invite)
        if not ok or ok['status'] // 100 != 2 or header(ok, 'p-answer-state').lower() != 'unconfirmed':
            continue
        terminated += 1
        answered = media(ok)
        check(
            answered is not None and (answered[1], answered[2]) in session_ports,
            f'2xx to INVITE {invite["call_id"]} answers with the session\'s ports',
        )
        check(
            answered is not None and answered[3] in client_floor_ssrcs,
            f'2xx to INVITE {invite["call_id"]} gives the floor SSRC client-a offered for the session',
        )
        # No INVITE to client-a for this call: none to client-a within a second (an initial INVITE, no To tag).
        onward = [
            m
            for m in messages
            if m['request']
            and m['method'] == 'INVITE'
            and not routed(m, 'mcptt-server')
            and not routed(m, 'mcptt-part-1')
            and 0 <= m['time'] - invite['time'] < 1
            and m['call_id'] != invite['call_id']
            and 'tag=' not in header(m, 'to')
            and any(uri in m['target'] or uri in header(m, 'to') for uri in client_uris)
        ]
        check(not onward, f'the call of INVITE {invite["call_id"]} reaches client-a with no INVITE of its own')
    check(terminated > 0, 'at least one call of mcptt-server is answered over the session ("Unconfirmed")')

    # The media plane: call control on the session's control channel, floor control relayed with the right SSRC.
    packets = list(rtcp_app(args.capture))
    control_ports = {port for _, port in session_ports}
    from_session = [p for p in packets if p[1][1] in control_ports]
    to_session = [p for p in packets if p[2][1] in control_ports]
    connects = [p for p in from_session if p[3] == 'MCPC' and p[4] == CONNECT]
    disconnects = [p for p in from_session if p[3] == 'MCPC' and p[4] == DISCONNECT]
    acknowledges = [p for p in to_session if p[3] == 'MCPC' and p[4] == ACKNOWLEDGE]
    check(len(connects) >= 2, f'Connects on the session\'s control channel ({len(connects)}, the two directions)')
    check(bool(acknowledges), f'Acknowledges from client-a ({len(acknowledges)})')
    check(bool(disconnects), f'Disconnects on the session\'s control channel ({len(disconnects)})')
    check(
        all(p[5] in client_floor_ssrcs for p in connects + disconnects),
        'the Connects and Disconnects carry the floor SSRC client-a offered for the session',
    )
    # Floor control from the session's port to mcptt-server during a call client-a started over the session: the SSRC
    # of mcptt-server's SDP for that call.
    upstream_floor = []
    for packet in from_session:
        call = next(
            (o for o in originated if o['start'] <= packet[0] <= o['end'] and packet[2] == o['controller']), None
        )
        if packet[3] == 'MCPT' and call:
            upstream_floor.append((packet, call['controller_ssrc']))
    check(bool(upstream_floor), f'floor control relayed from the session to mcptt-server ({len(upstream_floor)})')
    wrong = sorted({p[5] for p, expected in upstream_floor if p[5] != expected})
    check(not wrong, f'the relayed floor control carries the SSRC of mcptt-server\'s SDP for its call ({wrong})')
    check(
        not any(p[5] in local_floor_ssrcs for p, _ in upstream_floor),
        'no relayed floor control keeps the SSRC of the session\'s answer',
    )
    return report(args, checks, failures)


# ------------------------------------------------------------------------------
def report(args, checks, failures):
    """Write the report; 0 when every check passed."""
    result = dict(passed=not failures, checks=checks, failures=failures)
    args.output.write_text(json.dumps(result, indent=2))
    print(json.dumps(dict(passed=result['passed'], failures=failures[:10])))
    return 0 if not failures else 1


if __name__ == '__main__':
    raise SystemExit(main())
