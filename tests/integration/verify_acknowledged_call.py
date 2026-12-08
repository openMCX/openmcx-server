#!/usr/bin/env python3
#
# OpenMCX Licence Information : AGPL-3.0-or-later
#

"""Verify the acknowledged group calls of acknowledged_call_scenario.py from a clear-SIP capture at the MCPTT server.

TS 24.379 clause 6.3.3.3 (timer TNG1, acknowledged call setup timer), for the calls on the two groups of the lab
(--acknowledged-groups: client-b the required member, TNG1 4 s), in the scenario's order:

- AK-01 (proceed group): the 200 (OK) to the originator follows the required member's 200 (OK), before TNG1 would
  expire, without warning 111;
- AK-02: the 200 (OK) comes TNG1 after the INVITE, with the Warning header field "111 group call proceeded without all
  required group members" (step 1 a) ii)); after the originator's ACK the server sends, in the same dialog, a SIP INFO
  request with Info-Package g.3gpp.mcptt-info whose MCPTT-Info has one <non-acknowledged-user> element, the required
  member's MCPTT ID in <mcpttURI>, and it is answered 200 (OK);
- AK-03: the required member's final 4xx response precedes the 200 (OK) with warning 111, which comes before TNG1
  would expire; the SIP INFO request as above;
- AK-06: the 200 (OK) with warning 111 to an originator without <allow-to-receive-non-acknowledged-users-information>
  is followed by no SIP INFO request;
- AK-04 (abandon group): TNG1 after the INVITE the originator gets 480 (Temporarily Unavailable) with warning "112
  group call abandoned due to required group members not part of the group session" (step 2 a)); the server then sends
  CANCEL for the required member's unanswered INVITE (step 2 c)) and BYE to the members that had answered (step 2 b));
- AK-05: the required member's final 4xx response is forwarded with its status and warning 112 before TNG1 would
  expire; BYE to the members that had answered.
No 200 (OK) to an originator on these groups carries warning 111 or 112 otherwise.

Usage: verify_acknowledged_call.py capture.pcap --service sip:mcptt@mcx.test --results results.json --output report.json

Specifications: TS 24.379 V19.7.0 (Rel-19).
"""

import argparse
import json
import re
import sys
from pathlib import Path

from verify_private_call import header, timed_messages

WARNING_111 = '111 group call proceeded without all required group members'
WARNING_112 = '112 group call abandoned due to required group members not part of the group session'


# ------------------------------------------------------------------------------
def to_tag(message):
    """The To header field's tag, or ''."""
    match = re.search(r';\s*tag=([^;>\s]+)', header(message, 'to'), re.I)
    return match.group(1) if match else ''


# ------------------------------------------------------------------------------
def warnings(message):
    """Every Warning header field value of a message, joined."""
    return ' , '.join(message['headers'].get('warning', []))


# ------------------------------------------------------------------------------
def final(messages, request):
    """The final response to request (same Call-ID and CSeq), or None."""
    for message in messages:
        if (
            not message['request']
            and message['status'] >= 200
            and message['call_id'] == request['call_id']
            and header(message, 'cseq') == header(request, 'cseq')
            and message['time'] >= request['time']
        ):
            return message
    return None


# ------------------------------------------------------------------------------
def non_acknowledged(message):
    """The MCPTT IDs of the <non-acknowledged-user> elements of a message's MCPTT-Info."""
    return re.findall(
        r'<(?:[\w.-]+:)?non-acknowledged-user\b[^>]*>\s*<(?:[\w.-]+:)?mcpttURI>([^<]+)</', message['body']
    )


# ------------------------------------------------------------------------------
def main():
    """Check the six calls of the scenario; exit status 1 on any failure."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('--service', required=True, help='MCPTT service URI, e.g. sip:mcptt@mcx.test')
    parser.add_argument('--results', type=Path, required=True, help="The scenario's result file (observations)")
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    observed = json.loads(args.results.read_text()).get('observations', {}) if args.results.exists() else {}
    users, groups, tng1 = observed.get('users', {}), observed.get('groups', {}), observed.get('tng1_s', 4.0)
    failures, calls = [], []
    report = dict(passed=False, calls=calls, failures=failures)
    if not users or not groups:
        failures.append('the scenario recorded no users and groups (it did not complete)')
    messages, seen = [], set()
    for message in timed_messages(args.capture):
        key = (message['call_id'], header(message, 'cseq'), message['line'], header(message, 'via'))
        if key not in seen:
            seen.add(key)
            messages.append(message)
    required = users.get('client-b', '')
    invites = [m for m in messages if m['request'] and m['method'] == 'INVITE' and not to_tag(m)]
    # The originators' INVITEs: the group in <mcptt-request-uri>; the server's to a member names the member there and
    # the group in <mcptt-calling-group-id>.
    for request in invites:
        group = request['info'].get('mcptt-request-uri', '')
        if group not in groups.values():
            continue
        answer = final(messages, request)
        if answer is None:
            failures.append(f'no final response to the group call INVITE {request["call_id"]}')
            continue
        legs = {}
        for leg in invites:
            if (
                leg['info'].get('mcptt-calling-group-id') == group
                and request['time'] <= leg['time'] <= answer['time']
                and leg['info'].get('mcptt-request-uri') in users.values()
            ):
                legs.setdefault(leg['info']['mcptt-request-uri'], leg)
        in_dialog = [m for m in messages if m['call_id'] == request['call_id'] and m['time'] >= answer['time']]
        acks = [m for m in in_dialog if m['request'] and m['method'] == 'ACK']
        infos = [m for m in in_dialog if m['request'] and m['method'] == 'INFO' and non_acknowledged(m)]
        calls.append(
            dict(
                group=group,
                call_id=request['call_id'],
                status=answer['status'],
                warning=warnings(answer),
                after_s=round(answer['time'] - request['time'], 3),
                invited=sorted(legs),
                request=request,
                answer=answer,
                legs=legs,
                acks=acks,
                infos=infos,
            )
        )
    proceed = [call for call in calls if call['group'] == groups.get('proceed')]
    abandon = [call for call in calls if call['group'] == groups.get('abandon')]
    if len(proceed) != 4 or len(abandon) != 2:
        failures.append(
            f'{len(proceed)} calls on the proceed group and {len(abandon)} on the abandon group; 4 and 2 expected'
        )

    # ------------------------------------------------------------------------------
    def leg_final(call, user):
        """The final response of the member's leg of a call, or None."""
        leg = call['legs'].get(user)
        return final(messages, leg) if leg else None

    # ------------------------------------------------------------------------------
    def requests_after(call, user, method):
        """The requests of a method in the member's leg after the call's answer to its originator."""
        leg = call['legs'].get(user)
        if not leg:
            return []
        return [
            m
            for m in messages
            if m['request']
            and m['method'] == method
            and m['call_id'] == leg['call_id']
            and m['time'] >= call['answer']['time']
        ]

    # ------------------------------------------------------------------------------
    def check_info(name, call, expected):
        """The SIP INFO request with the <non-acknowledged-user> list of a call that went ahead (expected), or none."""
        if not expected:
            if call['infos']:
                failures.append(
                    f'{name}: a SIP INFO request with <non-acknowledged-user> although the profile forbids it'
                )
            return
        if len(call['infos']) != 1:
            failures.append(f'{name}: {len(call["infos"])} SIP INFO requests with <non-acknowledged-user>, 1 expected')
            return
        info = call['infos'][0]
        call['non_acknowledged'] = non_acknowledged(info)
        if header(info, 'info-package') != 'g.3gpp.mcptt-info':
            failures.append(f'{name}: Info-Package {header(info, "info-package")!r}, not g.3gpp.mcptt-info')
        if 'application/vnd.3gpp.mcptt-info+xml' not in header(info, 'content-type'):
            failures.append(f'{name}: the SIP INFO request has Content-Type {header(info, "content-type")!r}')
        if non_acknowledged(info) != [required]:
            failures.append(f'{name}: <non-acknowledged-user> {non_acknowledged(info)}, [{required}] expected')
        if not re.search(r'<(?:[\w.-]+:)?non-acknowledged-user\b[^>]*\btype="Normal"', info['body']):
            failures.append(f'{name}: <non-acknowledged-user> is no contentType of type "Normal"')
        if not call['acks'] or call['acks'][0]['time'] > info['time']:
            failures.append(f'{name}: the SIP INFO request does not follow the ACK to the 200 (OK)')
        reply = final(messages, info)
        if reply is None or reply['status'] != 200:
            failures.append(f'{name}: the SIP INFO request is answered {reply["status"] if reply else "not at all"}')

    # ------------------------------------------------------------------------------
    def check_call(name, call, status, warning, at_expiry, refused):
        """One call: the originator's final response, its warning and its time against TNG1, and whether the
        required member's own final response (4xx: refused; none: silent) precedes it."""
        if call['status'] != status and not (refused and status == 480 and 400 <= call['status'] < 700):
            failures.append(f'{name}: the originator is answered {call["status"]}, {status} expected')
        for text in (WARNING_111, WARNING_112):
            if (text == warning) != (text in call['warning']):
                failures.append(f'{name}: Warning {call["warning"]!r}; {warning or "no warning 111 or 112"} expected')
        if at_expiry and not tng1 - 0.3 <= call['after_s'] <= tng1 + 2.5:
            failures.append(f'{name}: answered {call["after_s"]} s after the INVITE; TNG1 is {tng1} s')
        if not at_expiry and call['after_s'] >= tng1 - 0.3:
            failures.append(
                f'{name}: answered {call["after_s"]} s after the INVITE, not before TNG1 ({tng1} s) expires'
            )
        if required not in call['legs']:
            failures.append(f'{name}: no INVITE to the required member {required}')
            return
        reply = leg_final(call, required)
        before = reply is not None and reply['time'] <= call['answer']['time']
        call['required_member'] = dict(status=reply['status'] if reply else None, before_answer=before)
        if refused is None:
            if not before or reply['status'] != 200:
                failures.append(f"{name}: the originator is answered before the required member's 200 (OK)")
        elif refused:
            if not before or reply['status'] < 400:
                failures.append(f"{name}: no final 4xx of the required member before the originator's answer")
            elif status == 480 and call['status'] != reply['status']:
                failures.append(f"{name}: the member's {reply['status']} is forwarded as {call['status']}")
        elif before:
            failures.append(f'{name}: the required member answered {reply["status"]} before TNG1 expired')
        # Every other member invited had answered 200 (OK) before the originator was answered.
        others = [user for user in call['legs'] if user != required]
        if len(others) != 2:
            failures.append(f'{name}: {len(others)} other members invited, 2 expected')
        for user in others:
            other = leg_final(call, user)
            if other is None or other['status'] != 200 or other['time'] > call['answer']['time']:
                failures.append(f'{name}: {user} had not answered 200 (OK) before the originator was answered')
            if status == 480:
                if not requests_after(call, user, 'BYE'):
                    failures.append(f'{name}: no BYE to {user}, which had answered the abandoned call')
        if status == 480 and not refused:
            cancels = requests_after(call, required, 'CANCEL')
            call['cancel_to_required'] = len(cancels)
            if not cancels:
                failures.append(f"{name}: no CANCEL for the required member's unanswered INVITE")
            cancelled = final(messages, call['legs'][required])
            if cancelled is None or cancelled['status'] != 487:
                failures.append(f"{name}: the required member's INVITE does not end with 487 after the CANCEL")

    if len(proceed) == 4 and len(abandon) == 2:
        check_call('AK-01', proceed[0], 200, '', False, None)
        check_info('AK-01', proceed[0], False)
        check_call('AK-02', proceed[1], 200, WARNING_111, True, False)
        check_info('AK-02', proceed[1], True)
        check_call('AK-03', proceed[2], 200, WARNING_111, False, True)
        check_info('AK-03', proceed[2], True)
        check_call('AK-06', proceed[3], 200, WARNING_111, True, False)
        check_info('AK-06', proceed[3], False)
        check_call('AK-04', abandon[0], 480, WARNING_112, True, False)
        check_call('AK-05', abandon[1], 480, WARNING_112, False, True)
    for call in calls:
        for key in ('request', 'answer', 'legs', 'acks', 'infos'):
            call.pop(key)
    report['passed'] = not failures
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))
    return 0 if not failures else 1


if __name__ == '__main__':
    sys.exit(main())
