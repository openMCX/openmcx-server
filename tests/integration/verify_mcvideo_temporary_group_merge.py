#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""Verify the calls of mcvideo_temporary_group_merge_scenario.py through the non-controlling MCVideo function from a
clear-SIP capture at the controlling MCVideo function of the temporary groups (mcvideo-server).

The checks:
  - for each temporary group call, mcvideo-server sends one INVITE for the constituent group south to the function
    controlling it (TS 24.281 clause 9.2.1.4.1.2): <mcvideo-request-uri> south, <mcvideo-calling-group-id> the
    temporary group, the isfocus media feature tag in the Contact header field, Recv-Info
    g.3gpp.mcvideo-transmission-request, the Accept-Contact header fields of g.3gpp.mcvideo and the MCVideo ICSI, and
    an SDP offer with transmission control;
  - its 200 (OK) carries <mcvideo-called-party-id> south and <transmission-state> (clause 6.3.4.2.2.2 step 9):
    "transmit-idle" for the new call, "transmit-taken" for the call joined while dave transmits (clause 9.2.1.5.2.3);
    the element is not in the schema of TS 24.281 annex F.1 and its values are not defined: it is carried in <anyExt>
    with these project values;
  - after the transmit-taken answer, a SIP INFO request in that dialog with Info-Package
    g.3gpp.mcvideo-transmission-request and an application/vnd.3gpp.mcvideo-transmission-request+xml body (TS 24.281
    annex F.5) naming dave, with a transmission participant reference, answered 200 (OK) (clause 6.3.4.1.3);
  - no INVITE of the temporary group sessions goes from mcvideo-server's controlling function to a member of south;
    the members of south are invited for the new call by mcvideo-south with <mcvideo-calling-group-id> the temporary
    group and <associated-group-id> south (mcvideo-server relays them as their participating function);
  - on the transmission control channel of each link, the Transmission Requests from mcvideo-south carry a User ID
    and a Track Info field, and the Transmission Granted, Rejected, Revoked and Queue Position Info answering them
    carry the Track Info back (TS 24.581 clauses 6.5.4.2, 6.5.4.6, 6.5.4.7, 6.5.4.10 and 6.5.4.11, 9.2.3.13); the
    Transmission Idle and Media Transmission Notification to every client carry none (clauses 6.5.4.8 and 6.5.4.9);
  - in the joined call, after the SIP INFO request, a Transmission Request of carol (queued at mcvideo-south before
    the join) goes to the controlling function with a Track Info field naming another client than the reported one
    (TS 24.581 clause 6.5.2.3.3 step 2), and is answered with Queue Position Info carrying that Track Info.

Usage: verify_mcvideo_temporary_group_merge.py capture.pcap --service sip:mcvideo@DOMAIN --south GROUP --new TGI
       --merge TGI --reported ID --south-members ID,ID --output result.json

Specifications: TS 24.281 V19.6.0 (Rel-19), TS 24.581 V19.2.0 (Rel-19).
"""

import argparse
import collections
import json
from pathlib import Path
import re
import socket
import struct
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_implicit_floor import floor_endpoint  # noqa: E402
from verify_private_call import header, timed_messages  # noqa: E402

# TS 24.581 tables 9.2.2.1-1 to 9.2.2.1-3: (message name, subtype).
REQUEST, GRANTED, REJECTED, REVOKED, QUEUE_INFO, NOTIFICATION, IDLE = (
    (b'MCV0', 0),
    (b'MCV1', 0),
    (b'MCV1', 1),
    (b'MCV1', 4),
    (b'MCV1', 5),
    (b'MCV1', 6),
    (b'MCV1', 15),
)
USER_ID, TRACK_INFO = 6, 11  # TS 24.581 table 9.2.3.1-1
REQUEST_MIME = 'application/vnd.3gpp.mcvideo-transmission-request+xml'
SESSION = r'mc(?:video|ptt)-session=([^;>\s]+)'  # the session identity in a Contact URI


# ------------------------------------------------------------------------------
def video_info(body):
    """The elements of the <mcvideoinfo> document in a SIP body as {local name: text} (first of each name)."""
    match = re.search(r'<(?:[\w.-]+:)?mcvideoinfo\b.*?</(?:[\w.-]+:)?mcvideoinfo\s*>', body, re.S)
    info = {}
    if match:
        for node in ET.fromstring(match.group()).iter():
            info.setdefault(node.tag.rsplit('}', 1)[-1], ''.join(node.itertext()).strip())
    return info


# ------------------------------------------------------------------------------
def transmission_packets(path):
    """(time, source, destination, (name, subtype), fields, SSRC) of every transmission control message (TS 24.581
    clause 9.1.2) in the classic PCAP at path."""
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
        if payload[8:12] not in (b'MCV0', b'MCV1', b'MCV2'):
            continue
        fields, at = {}, 12
        while at + 2 <= len(payload):
            ident = payload[at]
            size = payload[at + 1] if ident < 192 else struct.unpack_from('!H', payload, at + 1)[0]
            start = at + (2 if ident < 192 else 3)
            fields[ident] = payload[start : start + size]
            at = start + size
            at += (-at) % 4
        yield (
            seconds + fraction / (1e9 if nano else 1e6),
            (socket.inet_ntoa(ip[12:16]), sport),
            (socket.inet_ntoa(ip[16:20]), dport),
            (bytes(payload[8:12]), payload[0] & 0x0F),
            fields,
            struct.unpack_from('!I', payload, 4)[0],
        )


# ------------------------------------------------------------------------------
def track_reference(value):
    """The last <Transmission Participant Reference> of a Track Info field value (TS 24.581 clause 9.2.3.13), or
    None."""
    if len(value) < 4:
        return None
    # <Queueing Capability>, <Participant Type Length>, the padded <Participant Type>, then the 32-bit references.
    at = 2 + value[1] + (-value[1]) % 4
    references = [struct.unpack_from('!I', value, offset)[0] for offset in range(at, len(value) - 3, 4)]
    return references[-1] if references else None


# ------------------------------------------------------------------------------
def control_ssrc(message):
    """The mc_transmission_ssrc of the message's SDP (TS 24.581 clause 14.2.1), or None."""
    match = re.search(r'mc_transmission_ssrc=(\d+)', message['body'])
    return int(match.group(1)) if match else None


# ------------------------------------------------------------------------------
def headers(message, name):
    """Every value of the header field name of message."""
    return message['headers'].get(name.lower(), [])


# ------------------------------------------------------------------------------
def element(body, name):
    """The text of the first XML element name (any prefix) in body, or an empty string."""
    match = re.search(rf'<(?:[\w.-]+:)?{name}\b[^>]*>(.*?)</(?:[\w.-]+:)?{name}\s*>', body, re.S)
    if not match:
        return ''
    inner = re.sub(r'<[^>]+>', '', match.group(1))
    return inner.strip()


# ------------------------------------------------------------------------------
def main():
    """Decode the capture, run the checks and write the result file; exit status 1 on any failure."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('--service', required=True)
    parser.add_argument('--south', required=True, help='the constituent group controlled by mcvideo-south')
    parser.add_argument('--new', required=True, help='the temporary group of the new call (TM-02)')
    parser.add_argument('--merge', required=True, help='the temporary group of the joined call (TM-03)')
    parser.add_argument(
        '--reported', required=True, help='the MCVideo ID of the member of south transmitting when TM-03 joins its call'
    )
    parser.add_argument('--south-members', required=True, type=lambda text: text.split(','), help='their MCPTT IDs')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    messages, seen = [], set()
    for message in timed_messages(args.capture):
        key = (message['call_id'], header(message, 'cseq'), message['line'])
        if key not in seen:
            seen.add(key)
            # The MCVideo information of the message (application/vnd.3gpp.mcvideo-info+xml), by element name.
            message['info'] = video_info(message['body'])
            messages.append(message)
    checks, failures, observations = [], [], {}

    # ------------------------------------------------------------------------------
    def check(label, condition):
        """Record label as passed or failed."""
        (checks if condition else failures).append(label)

    responses = collections.defaultdict(list)
    for message in messages:
        if not message['request']:
            responses[(message['call_id'], header(message, 'cseq'))].append(message)

    # ------------------------------------------------------------------------------
    def final(message):
        """The final response to the request message, or None."""
        found = [r for r in responses[(message['call_id'], header(message, 'cseq'))] if r['status'] >= 200]
        return found[0] if found else None

    initial = [m for m in messages if m['request'] and m['method'] == 'INVITE' and 'tag=' not in header(m, 'to')]
    links = {}
    for tgi, state in ((args.new, 'transmit-idle'), (args.merge, 'transmit-taken')):
        found = [
            m
            for m in initial
            if m['info'].get('mcvideo-request-uri') == args.south
            and m['info'].get('mcvideo-calling-group-id') == tgi
            and 'isfocus' in header(m, 'contact')
        ]
        invite = found[0] if found else None
        check(
            f'{tgi}: one INVITE for south to its controlling function (TS 24.281 clause 9.2.1.4.1.2)', len(found) == 1
        )
        if not invite:
            continue
        accept = ','.join(headers(invite, 'accept-contact'))
        check(
            f'{tgi}: Recv-Info g.3gpp.mcvideo-transmission-request, Accept-Contact g.3gpp.mcvideo and the MCVideo '
            'ICSI, an SDP offer with a transmission control channel',
            'g.3gpp.mcvideo-transmission-request' in ','.join(headers(invite, 'recv-info'))
            and '+g.3gpp.mcvideo' in accept
            and '3gpp-service.ims.icsi.mcvideo' in accept
            and floor_endpoint(invite) is not None
            and invite['info'].get('mcvideo-calling-user-id'),
        )
        answer = final(invite)
        observations[f'{tgi} answer'] = answer['status'] if answer else None
        check(
            f'{tgi}: 200 (OK) with <mcvideo-called-party-id> south and <transmission-state> {state} (clause 9.2.1.5.2)',
            answer is not None
            and answer['status'] == 200
            and answer['info'].get('mcvideo-called-party-id') == args.south
            and answer['info'].get('transmission-state') == state
            and floor_endpoint(answer) is not None,
        )
        links[tgi] = (invite, answer)

    # The SIP INFO request with the current speaker of the joined call.
    merge = links.get(args.merge)
    infos = [
        m for m in messages if merge and m['request'] and m['method'] == 'INFO' and m['call_id'] == merge[0]['call_id']
    ]
    info = infos[0] if infos else None
    body = info['body'] if info else ''
    observations['transmission_request_info'] = body[-1200:]
    check(
        'a SIP INFO request in the dialog of the joined call with Info-Package g.3gpp.mcvideo-transmission-request '
        '(TS 24.281 clause 6.3.4.1.3)',
        info is not None and header(info, 'info-package') == 'g.3gpp.mcvideo-transmission-request',
    )
    check(
        'its application/vnd.3gpp.mcvideo-transmission-request+xml body is a <transmission-request> of '
        'urn:3gpp:ns:transmissionRequest:1.0 naming dave, an SSRC and a transmission participant reference (annex '
        'F.5); its MCVideo information names the temporary group and south',
        REQUEST_MIME in body
        and 'urn:3gpp:ns:transmissionRequest:1.0' in body
        and element(body, 'user-id') == args.reported
        and element(body, 'ssrc').isdigit()
        and element(body, 'transmission-participant-reference') != ''
        and info['info'].get('mcvideo-request-uri') == args.merge
        and info['info'].get('mcvideo-calling-group-id') == args.south,
    )
    info_answer = final(info) if info else None
    check('the SIP INFO request is answered 200 (OK)', info_answer is not None and info_answer['status'] == 200)
    check(
        'the INFO comes after the 200 (OK) of the joined call',
        info is not None and merge is not None and merge[1] is not None and info['time'] > merge[1]['time'],
    )

    # The members of south are invited by mcvideo-south, never by the controlling function of the temporary groups.
    sessions = {
        re.search(SESSION, header(invite, 'contact')).group(1)
        for invite, _ in links.values()
        if re.search(SESSION, header(invite, 'contact'))
    }
    to_south = [
        m
        for m in initial
        if m['info'].get('mcvideo-calling-group-id') in (args.new, args.merge)
        and m['info'].get('mcvideo-request-uri', '').startswith('sip:')
        and m['info'].get('associated-group-id') == args.south
    ]
    observations['south_member_invites'] = len(to_south)
    check(
        'the members of south are invited for the new call by mcvideo-south with <mcvideo-calling-group-id> the '
        'temporary group and <associated-group-id> south (as TS 24.281 clause 9.2.1.5.2.2)',
        any(m['info'].get('mcvideo-calling-group-id') == args.new for m in to_south),
    )
    # The temporary group sessions of mcvideo-server: the session identity in the Contact of its INVITEs to
    # mcvideo-south.
    own = [m for m in initial if any(session in header(m, 'contact') for session in sessions)]
    check(
        'no INVITE of mcvideo-server\'s temporary group sessions goes to a member of south',
        sessions and not any(m['info'].get('mcvideo-request-uri') in args.south_members for m in own),
    )

    # The transmission control channel of each link.
    # Both servers use one port for all their legs, and mcvideo-server is also the participating function of south's
    # members: a message of a link is told by the addresses of its two ends and by its SSRC, which is the receiver's
    # mc_transmission_ssrc of that leg.
    up, down = set(), set()
    for tgi, (invite, answer) in links.items():
        if answer and floor_endpoint(answer) and floor_endpoint(invite):
            up.add((floor_endpoint(answer), floor_endpoint(invite), control_ssrc(invite)))
            down.add((floor_endpoint(invite), floor_endpoint(answer), control_ssrc(answer)))
    packets = list(transmission_packets(args.capture))
    upstream = [p for p in packets if (p[1], p[2], p[5]) in up]
    downstream = [p for p in packets if (p[1], p[2], p[5]) in down]
    observations['link_transmission_messages'] = {
        'from_non_controlling': [f'{p[3][0].decode()}/{p[3][1]}' for p in upstream],
        'to_non_controlling': [f'{p[3][0].decode()}/{p[3][1]}' for p in downstream],
    }
    requests = [p for p in upstream if p[3] == REQUEST]
    check(
        'only messages of participants go from mcvideo-south to the controlling function, only messages of the '
        'server to mcvideo-south',
        upstream
        and downstream
        and all(p[3][0] in (b'MCV0', b'MCV2') for p in upstream)
        and all(p[3][0] in (b'MCV1', b'MCV2') for p in downstream),
    )
    check(
        'Transmission Requests from mcvideo-south carry the User ID and a Track Info field (TS 24.581 clause 6.5.4.2)',
        requests and all(USER_ID in p[4] and TRACK_INFO in p[4] for p in requests),
    )
    answers = [p for p in downstream if p[3] in (GRANTED, REJECTED, REVOKED, QUEUE_INFO)]
    check(
        'the Transmission Granted, Rejected, Revoked and Queue Position Info to mcvideo-south carry the Track Info '
        'back (clauses 6.5.4.6, 6.5.4.7, 6.5.4.10 and 6.5.4.11)',
        all(any(p[3] == kind for p in answers) for kind in (GRANTED, REJECTED, REVOKED, QUEUE_INFO))
        and all(TRACK_INFO in p[4] for p in answers),
    )
    # TS 24.581 clause 6.5.2.3.3 step 2: the request queued in the joined call, after the reported transmitter's SIP
    # INFO request, names another client (its own temporary identifier) and is answered with Queue Position Info for
    # that client (the controlling function's initiator transmits).
    reported = re.search(r'<(?:[\w.-]+:)?transmission-participant-reference\b[^>]*>\s*(\d+)', body)
    merge_up = set()
    if merge and merge[1] and floor_endpoint(merge[1]) and floor_endpoint(merge[0]):
        merge_up = {(floor_endpoint(merge[1]), floor_endpoint(merge[0]), control_ssrc(merge[0]))}
    moved = [
        p
        for p in upstream
        if p[3] == REQUEST
        and (p[1], p[2], p[5]) in merge_up
        and info is not None
        and p[0] > info['time']
        and TRACK_INFO in p[4]
        and (not reported or track_reference(p[4][TRACK_INFO]) != int(reported.group(1)))
    ]
    first = moved[0] if moved else None
    observations['moved_request'] = (
        {'time': first[0], 'user_id': first[4].get(USER_ID, b'').decode(errors='replace')} if first else None
    )
    check(
        'in the joined call a Transmission Request of another client than the reported one goes to the controlling '
        'function after the SIP INFO request (the queued request moved, TS 24.581 clause 6.5.2.3.3 step 2)',
        first is not None,
    )
    check(
        'it is answered with Queue Position Info carrying its Track Info (clause 6.5.4.11)',
        first is not None
        and any(
            p[3] == QUEUE_INFO and p[0] > first[0] and p[4].get(TRACK_INFO) == first[4][TRACK_INFO] for p in downstream
        ),
    )
    broadcast = [p for p in downstream if p[3] in (NOTIFICATION, IDLE)]
    check(
        'the Media Transmission Notification and Transmission Idle to mcvideo-south carry no Track Info (to every '
        'client, clauses 6.5.4.8 and 6.5.4.9)',
        any(p[3] == NOTIFICATION for p in broadcast)
        and any(p[3] == IDLE for p in broadcast)
        and all(TRACK_INFO not in p[4] for p in broadcast),
    )

    result = dict(passed=not failures, checks=checks, failures=failures, observations=observations)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(passed=result['passed'], checks=len(checks), failures=failures)))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
