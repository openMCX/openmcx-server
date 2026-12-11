#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

# Prepares the single-system lab: runs tools/provision.py on a copy of the lab description
# with four clients (client-a to client-d), then adds what the flags ask for to the generated
# configuration (the user profiles, group documents and service configuration the MCPTT,
# MCData and MCVideo servers and the clients read) and writes the lab's compose.json. It
# never starts containers. Lab provisioning only: the profiles and groups follow the user
# profile and group configuration of TS 24.484 and TS 24.481 and the procedures each lab
# exercises, named at each function.
#
# Specifications: TS 23.379 V19.11.0, TS 24.281 V19.6.0, TS 24.282 V19.7.0, TS 24.379 V19.7.0,
# TS 24.481 V19.3.0, TS 24.484 V19.6.0, TS 24.581 V19.2.0, TS 33.180 V19.4.0 (all Rel-19);
# TS 24.545, TS 24.229, TS 23.032 (cited only).
"""Prepare a separate four-client Compose lab; never starts containers."""

import argparse
import copy
import json
import os
from pathlib import Path
import shutil
import re
import secrets
import subprocess
import uuid

import lab_images

ROOT = Path(__file__).resolve().parents[1]
# The pre-activated MBMS bearer of the --multicast lab (TS 24.380 clause 4.1.3.1, emulated on the lab network): its
# TMGI (TS 24.008 clause 10.5.6.13 octets 3 to 8: MBMS Service ID 000001, MCC 999, MNC 70), one MBMS service area
# (TS 29.061 MBMS-Service-Area coding of SAI 1), the general purpose MBMS subchannel and the subchannel pool
# (administratively scoped host groups, RFC 2365); client-d's emulated MBMS interface starts outside the area.
MBMS_BEARER = dict(
    tmgi='00000199f907',
    qci=65,
    service_areas=['0001'],
    report_suspension=True,
    general_purpose='239.10.1.1:40100',
    subchannels=['239.10.0.2:40002', '239.10.0.3:40004'],
)
MBMS_VIDEO_BEARER = dict(
    MBMS_BEARER, tmgi='00000299f907', general_purpose='239.10.1.2:40200', subchannels=['239.10.0.4:40006']
)


# ------------------------------------------------------------------------------
def drop_absent_debug_servers(fixture, names):
    """Removes the debug-transport application-server checks (SIP_DEBUG_NO_TLS: source address against a DNS lookup
    of each server name) for servers this lab does not run. The lookup of a name absent from the lab network goes
    through Docker's resolver to the host's, and a slow host resolver then holds a SIP core worker for every request
    from a UE (lab-only debug mode; the TLS checks match the certificate name first and are left as they are)."""
    path = fixture / 'generated/kamailio.cfg'
    text = path.read_text()
    for name in names:
        block = (
            f'    dns_query("{name}", "as");\n'
            f'    if ($si == $dns(as=>addr[0])) {{ $var(from_as) = 1; $var(as_user) = '
        )
        start = text.find(block)
        if start < 0:
            raise SystemExit(f'kamailio.cfg: no debug application-server check for {name}')
        end = text.index('\n', start + len(block)) + 1
        text = text[:start] + text[end:]
    path.write_text(text)


# ------------------------------------------------------------------------------
def add_parallel_group(fixture, source):
    """Extend only the separately generated fixture, preserving its credentials: a second
    prearranged group of client-c and client-d, which both may select."""
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    first = site['groups'][0]['id']
    second = f"sip:{source['group_user']}-parallel@{source['domain']}"
    configs = {}
    for role in ['client-c', 'client-d']:
        path = fixture / f'generated/{role}.json'
        config = json.loads(path.read_text())
        config['mcptt']['allowed_groups'] = [first, second]
        path.write_text(json.dumps(config, indent=2) + '\n')
        configs[role] = config
    members = [config['mcptt']['user_id'] for config in configs.values()]
    site['groups'] = [group for group in site['groups'] if group['id'] != second]
    site['groups'].append(dict(id=second, members=members, protect_media=False, protect_floor=False))
    for user in site['users']:
        if user['mcptt_id'] in members and second not in user['groups']:
            user['groups'].append(second)
    site_file.write_text(json.dumps(site, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_multi_talker(fixture, source, target):
    """TS 24.481 clause 7.2.4.2: a multi-talker group (<multi-talker-control> "true", <max-number-simultaneous-talkers>
    4, <audio-mixing-entity> "UE": the clients mix, TS 24.380 6.2.4.5.8) whose four members have <multi-talker-allowed>.
    target "new": a group <group_user>-multitalker of client-a to client-d, which each client may select; otherwise
    the ID of a group of the lab, which is marked so."""
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    roles = ['client-a', 'client-b', 'client-c', 'client-d']
    configs = {role: json.loads((fixture / f'generated/{role}.json').read_text()) for role in roles}
    members = [config['mcptt']['user_id'] for config in configs.values()]
    if target == 'new':
        group_id = f"sip:{source['group_user']}-multitalker@{source['domain']}"
        site['groups'] = [group for group in site['groups'] if group['id'] != group_id]
        # protected when the lab protects group media (--protected): a client then affiliates to a group only once it
        # holds the group's GMK (TS 33.180 5.7), and the GMS issues GMKs to protected groups only
        protected = [group for group in site['groups'] if group.get('protect_media')]
        site['groups'].append(dict(id=group_id, members=members, protect_media=bool(protected),
                                   protect_floor=any(group.get('protect_floor') for group in protected)))
        for user in site['users']:
            if user['mcptt_id'] in members and group_id not in user['groups']:
                user['groups'].append(group_id)
        for role, config in configs.items():
            allowed = config['mcptt'].get('allowed_groups')
            if allowed is not None and group_id not in allowed:
                allowed.append(group_id)
                (fixture / f'generated/{role}.json').write_text(json.dumps(config, indent=2) + '\n')
    else:
        group_id = target
    group = next((group for group in site['groups'] if group['id'] == group_id), None)
    if group is None:
        raise SystemExit(f'--multi-talker: no group {group_id} in site.json')
    group['multi_talker'] = dict(
        max_talkers=4, audio_mixing_entity='UE', allowed=[member for member in group['members'] if member in members]
    )
    site_file.write_text(json.dumps(site, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_admission_groups(fixture):
    """Four prearranged groups of the four clients, each refusing a group call for one reason (TS 24.379 clauses
    6.3.5.2 step 5a, 10.1.1.4.2 and 6.3.8.2): <on-network-disabled> (warning 115), initiation by client-b only (119),
    joining by client-b and client-c only (121) and client-d a required affiliated member (480, 112). Every client may
    select them. A chat group, and <MaxAffiliationsN2> 1 for client-c and client-d, for the N2 limit of an implicit
    affiliation (TS 24.379 clause 10.1.2.3.1.1 step 7 and NOTE 5): client-c may make emergency calls on it, client-d
    may not.
    """
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    roles = ['client-a', 'client-b', 'client-c', 'client-d']
    configs = {role: json.loads((fixture / f'generated/{role}.json').read_text()) for role in roles}
    ids = {role: config['mcptt']['user_id'] for role, config in configs.items()}
    base = configs['client-a']['mcptt']['group_id']
    members = list(ids.values())
    groups = {
        'disabled': dict(disabled=True),
        'initiate': dict(call_policy=dict(initiate_members=[ids['client-b']])),
        'join': dict(call_policy=dict(join_members=[ids['client-b'], ids['client-c']])),
        'required': dict(call_policy=dict(required_affiliated_members=[ids['client-d']])),
    }
    names = [base.replace('@', f'-{kind}@') for kind in groups]
    chat = base.replace('@', '-n2chat@')
    resources = dict(normal='mcpttp.0', imminent='mcpttp.10', emergency='mcpttp.15')
    site['groups'] = [group for group in site['groups'] if group['id'] not in names + [chat]]
    for name, extra in zip(names, groups.values()):
        site['groups'].append(dict(id=name, members=members, protect_media=False, protect_floor=False, **extra))
    priority = dict(
        emergency_users=[ids['client-c']],
        emergency_cancel_users=[ids['client-c']],
        resource_priority=resources,
        emergency_timeout_ms=300000,
    )
    site['groups'].append(
        dict(id=chat, type='chat', members=members, protect_media=False, protect_floor=False, priority_policy=priority)
    )
    names.append(chat)
    for user in site['users']:
        if user['mcptt_id'] in members:
            user['groups'] += [name for name in names if name not in user['groups']]
        if user['mcptt_id'] in (ids['client-c'], ids['client-d']):
            user['max_affiliations'] = 1
    site_file.write_text(json.dumps(site, indent=2) + '\n')
    for role, config in configs.items():
        allowed = config['mcptt'].get('allowed_groups', [config['mcptt']['group_id']])
        config['mcptt']['allowed_groups'] = allowed + [name for name in names if name not in allowed]
        config['mcptt'].setdefault('resource_priority', resources)
        (fixture / f'generated/{role}.json').write_text(json.dumps(config, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_acknowledged_groups(fixture):
    """Two prearranged groups of the four clients for the acknowledged group call (TS 24.379 clause 6.3.3.3, TS 24.481
    clause 7.2.4.2): client-b is their <on-network-required> member, timer TNG1 is 4 s
    (<on-network-timeout-for-acknowledgement-of-required-members>) and one member acknowledging starts the call
    (<on-network-minimum-number-to-start>); at the expiry one proceeds (-ackproceed), the other abandons (-ackabandon).
    Every client may select them. client-a's user profile has <allow-to-receive-non-acknowledged-users-information>;
    the others' have not.
    """
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    roles = ['client-a', 'client-b', 'client-c', 'client-d']
    configs = {role: json.loads((fixture / f'generated/{role}.json').read_text()) for role in roles}
    ids = {role: config['mcptt']['user_id'] for role, config in configs.items()}
    base = configs['client-a']['mcptt']['group_id']
    members = list(ids.values())
    names = {action: base.replace('@', f'-ack{action}@') for action in ('proceed', 'abandon')}
    site['groups'] = [group for group in site['groups'] if group['id'] not in names.values()]
    for action, name in names.items():
        policy = dict(
            required_members=[ids['client-b']],
            minimum_participants=2,
            acknowledgement_timeout_ms=4000,
            acknowledgement_action=action,
            setup_timeout_ms=30000,
        )
        site['groups'].append(
            dict(id=name, members=members, protect_media=False, protect_floor=False, call_policy=policy)
        )
    for user in site['users']:
        if user['mcptt_id'] in members:
            user['groups'] += [name for name in names.values() if name not in user['groups']]
        if user['mcptt_id'] == ids['client-a']:
            user.setdefault('group_call', {})['non_acknowledged_users'] = True
    site_file.write_text(json.dumps(site, indent=2) + '\n')
    for role, config in configs.items():
        allowed = config['mcptt'].get('allowed_groups', [config['mcptt']['group_id']])
        config['mcptt']['allowed_groups'] = allowed + [name for name in names.values() if name not in allowed]
        (fixture / f'generated/{role}.json').write_text(json.dumps(config, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_private_call_policy(fixture, refresh=False):
    """Give each fixture user a different TS 24.484 private-call ruleset.

    client-a: all commencement modes and first-to-answer calls, restricted
              <PrivateCall> list (b, c); emergency private calls and alerts to
              anyone, with cancellation; both ambient listening types
    client-b: automatic and manual, no force auto answer, any target;
              emergency private calls to client-a only, no cancellation or alerts;
              locally initiated ambient listening only
    client-c: automatic commencement only, any target; accepts incoming
              private calls only from client-a (<IncomingPrivateCallList>)
    client-d: no private-call authorization and unable to be called
    """
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    ids = {
        client: json.loads((fixture / f'generated/{client}.json').read_text())['mcptt']['user_id']
        for client in ['client-a', 'client-b', 'client-c', 'client-d']
    }
    policies = {
        ids['client-a']: dict(
            allow=True,
            automatic_commencement=True,
            manual_commencement=True,
            force_auto_answer=True,
            first_to_answer=True,
            targets=[ids['client-b'], ids['client-c']],
            emergency=True,
            emergency_any=True,
            emergency_cancel=True,
            alert=True,
            alert_any=True,
            alert_cancel=True,
            ambient_remote=True,
            ambient_local=True,
        ),
        ids['client-b']: dict(
            allow=True,
            automatic_commencement=True,
            manual_commencement=True,
            any_target=True,
            emergency=True,
            emergency_recipients=[ids['client-a']],
            ambient_local=True,
        ),
        ids['client-c']: dict(
            allow=True, automatic_commencement=True, any_target=True, incoming_from=[ids['client-a']]
        ),
        ids['client-d']: dict(allow=False, callable=False),
    }
    for user in site['users']:
        user.pop('private_call', None)
        user.pop('group_call', None)
        # client-a may remotely initiate a group call (TS 24.379 clause 10.1.5).
        if user['mcptt_id'] == ids['client-a']:
            user['group_call'] = dict(remote_init=True)
        if user['mcptt_id'] in policies:
            user['private_call'] = policies[user['mcptt_id']]
    # A preconfigured-use-only group (TS 24.379 clause 10.1.5.2.1 step 1A, clause 10.1.5.4 step 2A)
    # without client-a: its GMS serves the document to members only, so client-a's
    # request reaches the server (167), while member client-c refuses it itself.
    group = json.loads((fixture / 'generated/client-a.json').read_text())['mcptt']['group_id']
    preconf = group.replace('@', '-ric-preconf@')
    members = [ids['client-b'], ids['client-c'], ids['client-d']]
    site['groups'] = [existing for existing in site['groups'] if existing['id'] != preconf]
    site['groups'].append(
        dict(id=preconf, members=members, protect_media=False, protect_floor=False, preconfigured_use_only=True)
    )
    for user in site['users']:
        if user['mcptt_id'] in members and preconf not in user['groups']:
            user['groups'].append(preconf)
    site_file.write_text(json.dumps(site, indent=2) + '\n')
    # Emergency private calls carry Resource-Priority (TS 24.379 clause 6.2.8.3.3).
    resources = dict(normal='mcpttp.0', imminent='mcpttp.10', emergency='mcpttp.15')
    for role in ['mcptt-server', 'client-a', 'client-b', 'client-c', 'client-d']:
        path = fixture / f'generated/{role}.json'
        cfg = json.loads(path.read_text())
        cfg['mcptt'].setdefault('resource_priority', resources)
        if role != 'mcptt-server':
            # Synthetic TS 23.032 encoded fields for the isolated simulator only.
            cfg['mcptt'].setdefault('emergency_location', dict(latitude=1, longitude=2))
        path.write_text(json.dumps(cfg, indent=2) + '\n')
    server_file = fixture / 'generated/mcptt-server.json'
    server = json.loads(server_file.read_text())
    # Short setup and private call timers keep timeout scenarios bounded. With
    # refresh, the private call timer outlasts the 45 s refresh point of the
    # 90 s SIP session timer, and inactivity cannot end the call first.
    server['mcptt']['private_call'] = dict(
        setup_timeout_ms=5000,
        max_calls=1,
        inactivity_timeout_ms=120000 if refresh else 60000,
        maximum_duration_ms=70000 if refresh else 30000,
    )
    server_file.write_text(json.dumps(server, indent=2) + '\n')


# ------------------------------------------------------------------------------
def square(lat, lon, half):
    """A square polygon of [latitude, longitude] corners, half degrees either side of its centre."""
    return [[lat - half, lon - half], [lat - half, lon + half], [lat + half, lon + half], [lat + half, lon - half]]


# Location management (TS 24.379 clauses 13, 6.3.2.4): every client starts at its
# own position near 48 N 2 E; a zone north of them is a reporting trigger, one
# area further north-east is an emergency alert area, and one the group's
# geographic area.
LOCATION_ZONE = square(48.01, 2.0, 0.002)
LOCATION_HAZARD = square(48.05, 2.05, 0.003)
LOCATION_GROUP_AREA = square(48.02, 2.02, 0.003)
# The area whose entry and exit trigger a report to the SEAL location management server (TS 24.545 clause 7.4,
# <geographical-area-change>), away from the others.
SEAL_ZONE = square(48.3, 2.3, 0.01)


# ------------------------------------------------------------------------------
def add_location_when_talking(fixture, allowed, always):
    """TS 24.379 clauses 6.3.2.1.3 step 9 and 10.1.1.2.1.1 step 16 a): <allow-location-info-when-talking> for the
    clients in allowed; the clients in always send their location with an implicit floor request whatever the
    profile says. Each such client gets a simulated position if it has none."""
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    for role in allowed:
        mcptt = json.loads((fixture / f'generated/{role}.json').read_text())['mcptt']['user_id']
        for user in site['users']:
            if user['mcptt_id'] == mcptt:
                user['location_when_talking'] = True
    site_file.write_text(json.dumps(site, indent=2) + '\n')
    for item, role in enumerate(['client-a', 'client-b', 'client-c', 'client-d']):
        if role not in allowed and role not in always:
            continue
        path = fixture / f'generated/{role}.json'
        cfg = json.loads(path.read_text())
        cfg['mcptt'].setdefault('location', dict(position=[48.0, 2.0 + 0.01 * item]))
        if role in always:
            cfg['mcptt']['location_when_talking'] = 'always'
        path.write_text(json.dumps(cfg, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_location(fixture, reporters=()):
    """Location reporting, requests and areas (TS 24.379 clause 13, TS 24.282 clause 17,
    TS 24.281 clause 18): each client's location rights in its profile, the server's reporting
    configuration, alert and group areas, and each client's simulated position. client-d has no right
    to report (the regression's refusal case; the right is an OpenMCS setting, see Known limitations,
    "Location report authorisation") unless it is in reporters."""
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    ids = {
        client: json.loads((fixture / f'generated/{client}.json').read_text())['mcptt']['user_id']
        for client in ['client-a', 'client-b', 'client-c', 'client-d']
    }
    rights = {
        ids['client-a']: dict(request=True, configure=True),
        ids['client-b']: dict(share_with=['*']),
        ids['client-c']: dict(share_with=[ids['client-b']]),
        ids['client-d']: dict(report='client-d' in reporters),
    }
    for user in site['users']:
        if user['mcptt_id'] in rights:
            user['location'] = rights[user['mcptt_id']]
    site_file.write_text(json.dumps(site, indent=2) + '\n')
    group = site['groups'][0]['id']
    server_file = fixture / 'generated/mcptt-server.json'
    server = json.loads(server_file.read_text())
    # The same reporting configuration from both participating functions: MCPTT
    # (TS 24.379 clause 13) and MCData (TS 24.282 clause 17).
    server['mcptt']['location'] = dict(
        configuration=dict(
            non_emergency=dict(coordinate=True, serving_ecgi=True, minimum_interval=1),
            emergency=dict(coordinate=True, minimum_interval=1),
            triggers=[
                dict(event='InitialLogOn'),
                dict(event='GroupCallNonEmergency'),
                dict(distance=250),
                dict(enter_area=dict(polygon=LOCATION_ZONE, inner_border=10)),
                dict(exit_area=dict(polygon=LOCATION_ZONE, outer_border=10)),
                dict(any_change='cell'),
            ],
            emergency_triggers=[dict(periodic=2)],
        ),
        max_age_ms=4000,
        wait_ms=4000,
        emergency_alert_areas=dict(hazard=dict(polygon=LOCATION_HAZARD)),
        group_areas={group: dict(polygon=LOCATION_GROUP_AREA)},
    )
    server_file.write_text(json.dumps(server, indent=2) + '\n')
    data_file = fixture / 'generated/mcdata-server.json'
    if data_file.exists():
        data_server = json.loads(data_file.read_text())
        mcdata_group = (
            json.loads((fixture / 'generated/client-a.json').read_text()).get('mcdata', {}).get('group_id', group)
        )
        data_server['mcdata']['location'] = dict(
            server['mcptt']['location'], group_areas={mcdata_group: dict(polygon=LOCATION_GROUP_AREA)}
        )
        data_file.write_text(json.dumps(data_server, indent=2) + '\n')
    # MCVideo (TS 24.281 clause 18): the same configuration and areas from the MCVideo
    # server, and the same rights in each MCVideo profile, naming MCVideo IDs.
    video_file = fixture / 'generated/mcvideo-server.json'
    if video_file.exists():
        video_server = json.loads(video_file.read_text())
        video_server['mcvideo']['location'] = copy.deepcopy(server['mcptt']['location'])
        video_file.write_text(json.dumps(video_server, indent=2) + '\n')
        site = json.loads(site_file.read_text())
        by_mcptt = {profile['mcptt_id']: profile for profile in site['users']}
        video_ids = {mcptt: by_mcptt[mcptt].get('mcvideo_id') for mcptt in rights}
        for mcptt, right in rights.items():
            if 'mcvideo' in by_mcptt[mcptt]:
                by_mcptt[mcptt]['mcvideo']['location'] = dict(
                    right,
                    **(
                        {
                            'share_with': [
                                video_ids.get(item, item) if item != '*' else item for item in right['share_with']
                            ]
                        }
                        if 'share_with' in right
                        else {}
                    ),
                )
        site_file.write_text(json.dumps(site, indent=2) + '\n')
    for item, role in enumerate(['client-a', 'client-b', 'client-c', 'client-d']):
        path = fixture / f'generated/{role}.json'
        cfg = json.loads(path.read_text())
        cfg['mcptt']['location'] = dict(position=[48.0, 2.0 + 0.01 * item])
        path.write_text(json.dumps(cfg, indent=2) + '\n')
    add_seal_location(fixture)


# ------------------------------------------------------------------------------
def add_seal_location(fixture):
    """The SEAL location management server (TS 24.545) in the LMS: the clients
    report to it through the HTTP proxy, and the MCPTT and MCData servers use it
    as VAL servers with their server credentials."""
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    service = site['service_uri']
    site['seal_lm'] = dict(
        identity=f"sip:lms@{site['domain']}",
        periodic_seconds=2,
        minimum_interval=1,
        # The other triggers of the clients' <triggering-criteria> (TS 24.545 clause 6.2.2.3.1 c) 2) ii) B)).
        travelled_distance=500,
        cell_change=dict(any=True),
        area_change=dict(enter=dict(polygon=SEAL_ZONE), exit=dict(polygon=SEAL_ZONE)),
        events=['location-configuration-received'],
        # A stored position older than this is asked of the client again (TS 24.545 clause 6.2.4.2 b) and c)).
        report_validity=3,
        val_servers=[service, service.replace('sip:mcptt@', 'sip:mcdata@')],
    )
    site_file.write_text(json.dumps(site, indent=2) + '\n')
    for path in sorted((fixture / 'generated').glob('*.json')):
        cfg = json.loads(path.read_text())
        if path.stem.startswith(('mcptt-server', 'mcptt-part', 'mcdata-server', 'mcdata-part')) and 'common' in cfg:
            cfg['common']['lms'] = 'https://lms:8443'
            # TS 24.545 clause 6.2.6.1.1.1 a): the MCData server subscribes over SIP, at the PSI of the SLM-S: the
            # MCPTT server is the SIP front of the location management server.
            if 'mcdata' in cfg:
                cfg['mcdata']['seal_lm_psi'] = service
        elif path.stem.startswith('client-') and 'endpoints' in cfg:
            # endpoints.cms is the CMS XCAP root URI (TS 24.484), .../cms/xcap-root behind the HTTP proxy.
            cfg['endpoints']['lms'] = cfg['endpoints']['cms'].removesuffix('/xcap-root').rsplit('/', 1)[0] + '/lms'
        else:
            continue
        path.write_text(json.dumps(cfg, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_msgstore(fixture):
    """Storage of communications in the MCData message store (TS 24.282 clause 21.3).

    client-a may store its private and group communications, client-b its private
    ones only, client-c none (<allow-store-comms-in-msgstore> absent), and client-d
    may store communications but not private ones."""
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    group = site['groups'][0]['id']
    rights = {
        'client-a': dict(store_comms=True, store_private_comms=True, store_group_comms=[group]),
        'client-b': dict(store_comms=True, store_private_comms=True),
        'client-d': dict(store_comms=True),
    }
    ids = {
        client: json.loads((fixture / f'generated/{client}.json').read_text())['mcdata']['user_id'] for client in rights
    }
    for user in site['users']:
        for role, right in rights.items():
            if user.get('mcdata_id') == ids[role]:
                user.setdefault('mcdata', {}).update(right)
    site_file.write_text(json.dumps(site, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_group_management(fixture):
    """Group document writes and subscriptions (TS 24.481 clauses 6.3.2 to 6.3.13): client-a may
    create groups and update user profiles (TS 24.484 clause 6.3.4), client-b manages the
    provisioned group, client-c and client-d manage nothing."""
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    group = site['groups'][0]['id']
    ids = {
        role: json.loads((fixture / f'generated/{role}.json').read_text())['mcptt']['user_id']
        for role in ['client-a', 'client-b']
    }
    for user in site['users']:
        if user['mcptt_id'] == ids['client-a']:
            user['group_management'] = dict(create=True)
            # An MC service administrator: updates others' profiles (TS 24.484 clause 6.3.4).
            user['config_management'] = True
        if user['mcptt_id'] == ids['client-b']:
            user['group_management'] = dict(manage=[group])
    site_file.write_text(json.dumps(site, indent=2) + '\n')


# ------------------------------------------------------------------------------
def service_configuration(fixture, documents_only=False):
    """The site's service_config (TS 24.484 clauses 8.4, 9.4 and 10.4): the RFC 8101 Resource-Priority values of
    each service, the MCPTT floor settings and MCData file availabilities the lab gave its servers, and the signalling
    protection its servers and clients run (<signalling-protection>, <protection-between-*-servers>). The clients
    and servers read them from the CMS, so no other file keeps Resource-Priority values. A protection that is on is
    left out of the document, which means enabled (TS 24.379 clauses 6.6.2.3 and 6.6.3.3, TS 24.484 clause 8.4.2.7
    NOTE 4); one that is off is written "false". With documents_only (a test aid) the local switches the lab
    derived them from are removed from every configuration afterwards, so that nothing but the documents can decide."""
    generated = fixture / 'generated'
    resources = dict(emergency='mcpttp.15', imminent='mcpttp.10', normal='mcpttp.0')
    mcptt = dict(resource_priority=resources)
    mcvideo = dict(resource_priority=resources)
    mcdata = dict(resource_priority=resources)

    def protection(service, confidentiality, integrity, control_name=None, control=False):
        """The service's <signalling-protection> and <protection-between-*-servers>: false where off, absent where
        on. Between servers the lab's XML protection is the same as towards the clients (the servers' SPK)."""
        signalling = {
            name: False for name, on in (('confidentiality', confidentiality), ('integrity', integrity)) if not on
        }
        between = {} if confidentiality or integrity else dict(allow_signalling=False)
        if control_name and not control:
            between[control_name] = False
        if signalling:
            service['signalling_protection'] = signalling
        if between:
            service['protection_between_servers'] = between

    protection(mcptt, False, False, 'allow_floor_control')
    protection(mcvideo, False, False, 'allow_transmission_control')
    protection(mcdata, False, False)
    for path in sorted(generated.glob('*.json')):
        if path.name == 'site.json':
            continue
        cfg = json.loads(path.read_text())
        if not isinstance(cfg, dict):
            continue
        for service in ('mcptt', 'mcvideo', 'mcdata'):
            if isinstance(cfg.get(service), dict):
                cfg[service].pop('resource_priority', None)
        security = cfg.get('security', {})
        if path.name in ('mcptt-server.json', 'mcvideo-server.json'):
            target = mcptt if path.name == 'mcptt-server.json' else mcvideo
            for key in ('signalling_protection', 'protection_between_servers'):
                target.pop(key, None)
            protection(
                target,
                security.get('confidentiality_protection', False),
                security.get('integrity_protection', False),
                'allow_floor_control' if target is mcptt else 'allow_transmission_control',
                security.get('protect_floor', False),
            )
        if path.name == 'mcdata-server.json':
            for key in ('signalling_protection', 'protection_between_servers'):
                mcdata.pop(key, None)
            protection(
                mcdata,
                cfg.get('mcdata', {}).get('confidentiality_protection', False),
                cfg.get('mcdata', {}).get('integrity_protection', False),
            )
        if path.name == 'mcptt-server.json':
            # <transmit-time>/<time-limit> (T2) and <floor-control-queue> of the MCPTT service configuration.
            if 'max_talk_ms' in cfg.get('mcptt', {}):
                mcptt['transmit_time_limit_ms'] = cfg['mcptt']['max_talk_ms']
            if cfg.get('mcptt', {}).get('floor_queue'):
                mcptt['floor_queue'] = True
                # <floor-control-queue>/<depth>: room for the three clients other than the talker.
                mcptt['floor_queue_depth'] = 3
            if cfg.get('mcptt', {}).get('adhoc_call', {}).get('enabled'):
                # <adhoc-group-call> of the <anyExt> of <on-network> of the MCPTT service configuration (TS 24.484
                # clauses 8.4.2.1 13) d), 8.4.2.3): absent or "false", the MCPTT client does not set up an ad hoc group
                # call within a pre-established session (TS 24.379 clause 17.2.2.2.1, first paragraph). The same
                # limit as the controlling server's mcptt.adhoc_call.
                limit = cfg['mcptt']['adhoc_call']['max_participants']
                mcptt['adhoc_group_call'] = dict(allow=True, max_participants=limit)
        if path.name == 'mcvideo-server.json' and cfg.get('mcvideo', {}).get('adhoc_call', {}).get('enabled'):
            # <adhoc-group-call> of the MCVideo service configuration (TS 24.484 clauses 9.4.2.1 c), 9.4.2.3): absent,
            # ad hoc group calls are not supported (clause 9.4.2.6) and the client does not start one (TS 24.281
            # clause 22.2.2.1.1 steps 1-2). The same limit as the controlling server's mcvideo.adhoc_call.
            limit = cfg['mcvideo']['adhoc_call']['max_participants']
            mcvideo['adhoc_group_call'] = dict(allow=True, max_participants=limit)
        if path.name == 'mcdata-server.json':
            fd = cfg.get('mcdata', {}).get('fd', {})
            if 'default_file_availability_ms' in fd:
                mcdata['default_file_availability_s'] = max(1, fd['default_file_availability_ms'] // 1000)
            if 'max_file_availability_ms' in fd:
                mcdata['max_file_availability_s'] = max(1, fd['max_file_availability_ms'] // 1000)
            adhoc = cfg.get('mcdata', {}).get('adhoc', {})
            if adhoc.get('allow'):
                # <adhoc-group-data-comn> of the <anyExt> of <on-network> of the MCData service configuration (TS
                # 24.484 clauses 10.4.2.1, 10.4.2.3): absent or "false", the MCData client does not set up an ad hoc
                # group data communication (TS 24.282 clause 24.2.2.1.1, first paragraph). The same limit as the
                # controlling server's mcdata.adhoc.
                mcdata['adhoc_group_data_comn'] = dict(allow=True, max_participants=adhoc['max_participants'])
        if documents_only:
            for section in ('security', 'mcdata'):
                for key in ('confidentiality_protection', 'integrity_protection'):
                    if isinstance(cfg.get(section), dict):
                        cfg[section].pop(key, None)
        path.write_text(json.dumps(cfg, indent=2) + '\n')
    site_file = generated / 'site.json'
    site = json.loads(site_file.read_text())
    for group in site['groups']:
        for policy in (group.get('priority_policy'), group.get('mcvideo', {}).get('priority_policy')):
            if isinstance(policy, dict):
                policy.pop('resource_priority', None)
    # <max-immediate-forwardings> (TS 24.484 clause 8.4.2.1 item 13 c)) a lab set before (add_private_services).
    earlier = site.get('service_config', {}).get('mcptt', {})
    if 'max_immediate_forwardings' in earlier:
        mcptt['max_immediate_forwardings'] = earlier['max_immediate_forwardings']
    site['service_config'] = dict(mcptt=mcptt, mcvideo=mcvideo, mcdata=mcdata)
    site_file.write_text(json.dumps(site, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_broadcast_hierarchy(fixture, source, protect=False):
    """Add a group-broadcast group over both prearranged groups (initiator a) and a
    user-broadcast group of b, c and d (TS 23.379 clause 10.6.2.5.2; project profile).
    client-c may start and cancel emergency calls on the second group, whose
    ongoing emergency call a group-broadcast must not preempt. client-a and
    client-b may raise and cancel emergency and imminent peril on the first
    group (emergency and imminent-peril broadcast)."""
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    ids = {
        client: json.loads((fixture / f'generated/{client}.json').read_text())['mcptt']['user_id']
        for client in ['client-a', 'client-b', 'client-c', 'client-d']
    }
    first, second = site['groups'][0]['id'], site['groups'][1]['id']
    everyone = f"sip:{source['group_user']}-all@{source['domain']}"
    users = f"sip:{source['group_user']}-users@{source['domain']}"
    site['groups'] = [existing for existing in site['groups'] if existing['id'] not in (everyone, users)]
    site['groups'].append(
        dict(
            id=everyone,
            type='group-broadcast',
            members=[ids['client-a']],
            subordinate_groups=[first, second],
            protect_media=protect,
            protect_floor=protect,
        )
    )
    site['groups'].append(
        dict(
            id=users,
            type='user-broadcast',
            members=[ids['client-b'], ids['client-c'], ids['client-d']],
            protect_media=protect,
            protect_floor=protect,
        )
    )
    resources = dict(normal='mcpttp.0', imminent='mcpttp.10', emergency='mcpttp.15')
    for group in site['groups']:
        if group['id'] == second:
            group.setdefault('priority_policy', {}).update(
                emergency_users=[ids['client-c']], emergency_cancel_users=[ids['client-c']], emergency_timeout_ms=300000
            )
        if group['id'] == first:
            # Emergency and imminent-peril broadcast (H7): client-a may raise and
            # cancel both; client-b is authorised too, so its refusal as a
            # broadcast receiver is not an authorisation failure.
            permitted = [ids['client-a'], ids['client-b']]
            group.setdefault('priority_policy', {}).update(
                emergency_users=permitted,
                emergency_cancel_users=permitted,
                imminent_users=permitted,
                imminent_cancel_users=permitted,
                emergency_timeout_ms=300000,
            )
    extra = {ids['client-a']: [everyone], ids['client-b']: [users], ids['client-c']: [users], ids['client-d']: [users]}
    for user in site['users']:
        user['groups'] += [existing for existing in extra.get(user['mcptt_id'], []) if existing not in user['groups']]
    site_file.write_text(json.dumps(site, indent=2) + '\n')
    for role, added in [('client-a', [everyone]), ('client-b', [users]), ('client-c', []), ('client-d', [])]:
        path = fixture / f'generated/{role}.json'
        config = json.loads(path.read_text())
        config['mcptt']['allowed_groups'] = config['mcptt'].get('allowed_groups', [first]) + added
        config['mcptt'].setdefault('resource_priority', resources)
        path.write_text(json.dumps(config, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_functional_aliases(fixture, source):
    """Functional aliases (TS 24.379 clause 9A) managed by the CMS: "duty-officer" for a
    and b (one activation, take-over allowed, b may take over) and "patrol-car-12" for
    c and d (two activations); "incident-commander" for a. The group forbids client-a's
    de-affiliation while it holds incident-commander, or as the last user to have bound
    duty-officer to it; client-a may bind aliases to groups. The alias call policy (TS 24.379
    clauses 11.1.1.3.1.1 step 13 and 11.1.1.3.2 step 10): duty-officer may call patrol-car-12 only,
    and patrol-car-12 may be called from duty-officer only (FA-18). client-b and client-c may follow the users of an
    alias (<allow-query-functional-alias-other-user>, FA-19)."""
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    ids = {
        role: json.loads((fixture / f'generated/{role}.json').read_text())['mcptt']['user_id']
        for role in ['client-a', 'client-b', 'client-c', 'client-d']
    }
    alias = lambda name: f"sip:{name}.alias@{source['domain']}"
    site['functional_aliases'] = [
        dict(
            id=alias('duty-officer'),
            users=[ids['client-a'], ids['client-b']],
            max_simultaneous_activations=1,
            allow_takeover=True,
            allowed_to_call=[alias('patrol-car-12')],
        ),
        dict(
            id=alias('patrol-car-12'),
            users=[ids['client-c'], ids['client-d']],
            max_simultaneous_activations=2,
            allowed_called_from=[alias('duty-officer')],
        ),
        dict(id=alias('incident-commander'), users=[ids['client-a']], max_simultaneous_activations=1),
    ]
    # TS 24.481 clause 7.2.4.2, TS 24.379 clause 9.2.2.3.3 step 10 a0: client-a may not leave the group while it holds
    # incident-commander, nor while it is the last user to have bound duty-officer to it (FA-16, FA-17).
    group_id = json.loads((fixture / 'generated/client-a.json').read_text())['mcptt']['group_id']
    for group in site['groups']:
        if group['id'] == group_id:
            group['forbidden_deaffiliation_fas'] = [alias('incident-commander')]
            group['forbidden_deaffiliation_if_last_fas'] = [alias('duty-officer')]
    for user in site['users']:
        if user['mcptt_id'] == ids['client-a']:
            user['functional_alias_binding'] = True
        if user['mcptt_id'] == ids['client-b']:
            user['functional_alias_takeover'] = True
        # <allow-query-functional-alias-other-user> (TS 24.379 clause 9A.2.2.2.10 step 1, FA-19).
        if user['mcptt_id'] in (ids['client-b'], ids['client-c']):
            user['functional_alias_query'] = True
        # Both patrol-car-12 users must be reachable by private calls in this fixture.
        if user['mcptt_id'] == ids['client-d'] and 'private_call' in user:
            user['private_call']['callable'] = True
    site_file.write_text(json.dumps(site, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_pre_established(fixture):
    """Pre-established sessions (TS 24.379 clause 8): the MCPTT servers with a participating function (the combined
    server, or with --split mcptt-part-1 and mcptt-part-2) allow them, with resource sharing left to the PCC
    deployment (mcptt.resource_sharing "rx", clause 8.1A); the lab's SIP core sends no Resource-Share, and its default
    "none" refuses every session with 403 and warning 100."""
    for server_file in sorted((fixture / 'generated').glob('mcptt-*.json')):
        server = json.loads(server_file.read_text())
        if 'mcptt' not in server or server['mcptt'].get('role', 'both') == 'controlling':
            continue
        server['mcptt']['resource_sharing'] = 'rx'
        server_file.write_text(json.dumps(server, indent=2) + '\n')


def add_mcdata_pre_established(fixture):
    """MCData pre-established sessions (TS 24.282 clause 18.3): the MCData servers with a participating function (the
    combined one, or with --split-mcdata the participating ones) allow them, with resource sharing left to the PCC
    deployment (mcdata.resource_sharing "rx", clause 18.2); the default "none" refuses every session with 403 and
    warning 226."""
    for server_file in sorted((fixture / 'generated').glob('mcdata-*.json')):
        server = json.loads(server_file.read_text())
        if 'mcdata' not in server or server['mcdata'].get('role', 'both') == 'controlling':
            continue
        server['mcdata']['resource_sharing'] = 'rx'
        server_file.write_text(json.dumps(server, indent=2) + '\n')


def add_manual_only_caller(fixture):
    """On top of --private-call, client-d may make private calls with manual commencement only: a call with automatic
    commencement is refused with 403 and warning 125 (TS 24.379 clause 11.1.1.3.1.1 step 10). It stays unable to be
    called."""
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    user_id = json.loads((fixture / 'generated/client-d.json').read_text())['mcptt']['user_id']
    for user in site['users']:
        if user['mcptt_id'] == user_id:
            user['private_call'] = dict(allow=True, manual_commencement=True, any_target=True, callable=False)
    site_file.write_text(json.dumps(site, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_private_services(fixture):
    """Private call services (TS 24.379 clauses 11.1.5 to 11.1.9) on top of --private-call:
    client-a may request call-backs, remotely initiated calls and transfers and
    forward manually; client-b may forward manually and force automatic commencement (the transferred user's
    call to the target carries Priv-Answer-Mode, TS 24.379 clause 11.1.1.2.1.1 14A a)); client-c forwards every
    private call immediately to client-b, and may also call client-d (an announced
    transfer target); client-d becomes callable and forwards
    to client-a on no answer after 3 s (TS 24.379 clause 6.3.2.5). The call forwarding settings are those of the
    MCPTT user profile (TS 24.484 clause 8.3.2.7): <allow-call-forwarding>, <call-forwarding-on>,
    <call-forwarding-condition>, <call-forwarding-target> and <call-forwarding-no-answer-timeout>. Three more users
    never register: "offline" forwards to client-a on no answer, so it is forwarded at once (TS 24.379 clause
    11.1.1.3.2 step 6); "relay" forwards immediately to client-c, whose own immediate forwarding then exceeds the
    <max-immediate-forwardings> of 1 of the service configuration (step 4 a), warning 174); "chain" forwards to
    "offline" on no answer, which then refuses the call already forwarded on no answer (step 6 a), warning 174). Each
    user may be in two private calls at a time, as a transferred user is while it calls the target."""
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    ids = {
        role: json.loads((fixture / f'generated/{role}.json').read_text())['mcptt']['user_id']
        for role in ['client-a', 'client-b', 'client-c', 'client-d']
    }

    def forwarding(condition, target, **extra):
        """The call forwarding settings of a user profile (TS 24.484 clause 8.3.2.7) as the site gives them."""
        return dict(
            allow_forwarding=True, forwarding_on=True, forwarding_condition=condition, forwarding_target=target, **extra
        )

    for user in site['users']:
        policy = user.setdefault('private_call', {})
        if user['mcptt_id'] == ids['client-a']:
            policy.update(callback=True, callback_cancel=True, remote_init=True, transfer=True, forward_manual=True)
            # client-a calls client-d to announce a transfer (TS 24.379 clause 11.1.8.2.3).
            policy['targets'] = sorted(set(policy.get('targets', [])) | {ids['client-d']})
        elif user['mcptt_id'] == ids['client-b']:
            # client-b is the transferred user of PS-06 to PS-08: its client calls the target with a Priv-Answer-Mode
            # of the transferred call's value (TS 24.379 clause 11.1.1.2.1.1 14A a)), which the participating function
            # refuses without <allow-force-auto-answer> (clause 11.1.1.3.1.1 step 18 b), warning 143).
            policy.update(forward_manual=True, force_auto_answer=True)
        elif user['mcptt_id'] == ids['client-c']:
            policy.update(forwarding('immediate', ids['client-b']))
        elif user['mcptt_id'] == ids['client-d']:
            policy.update(callable=True, **forwarding('no-answer', ids['client-a'], forward_no_answer_timeout_ms=3000))
    template = next(profile for profile in site['users'] if profile['mcptt_id'] == ids['client-d'])

    def unregistered(name, private_call):
        """A user like client-d, named name, that never registers."""
        user = {
            key: value.replace('client-d', name) if isinstance(value, str) else value for key, value in template.items()
        }
        user.update(client_id=f'urn:uuid:{uuid.uuid4()}', groups=[], private_call=private_call)
        user.pop('mcdata', None)
        user.pop('mcdata_id', None)
        return user

    offline = ids['client-d'].replace('client-d', 'offline')
    added = [
        unregistered('offline', dict(callable=True, **forwarding('no-answer', ids['client-a']))),
        unregistered('relay', dict(callable=True, **forwarding('immediate', ids['client-c']))),
        unregistered('chain', dict(callable=True, **forwarding('no-answer', offline))),
    ]
    names = {user['username'] for user in added}
    site['users'] = [profile for profile in site['users'] if profile['username'] not in names] + added
    # TS 24.484 clause 8.4.2.1 item 13 c): <max-immediate-forwardings> of the MCPTT service configuration, carried
    # into the document by service_configuration.
    site.setdefault('service_config', {}).setdefault('mcptt', {})['max_immediate_forwardings'] = 1
    site_file.write_text(json.dumps(site, indent=2) + '\n')
    # TS 24.379 clause 11.1.8.2.2: the transferred user keeps its call with the requester while it calls the target,
    # so it is briefly in two private calls; the limit (N10, TS 24.484 <MaxCall>) must allow that.
    server_file = fixture / 'generated/mcptt-server.json'
    server = json.loads(server_file.read_text())
    server['mcptt']['private_call']['max_calls'] = 2
    server_file.write_text(json.dumps(server, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_mcdata_adhoc_security(fixture):
    """The preconfigured group whose security related information protects the payloads of MCData ad hoc group data
    communications end to end (TS 24.282 clauses 24.1, 24.4.2.2 step 14 and 24.4.7.2 step 6 ii); TS 33.180 clauses 5.7
    and 8.4): the preconfigured group of the ad hoc group calls (add_adhoc_security) when the lab has it, else a copy
    of the lab's first group, preconfigured use only and protected so that the GMS issues its GMK; its MCData members
    are the lab's four MCData users. The controlling MCData server chooses it (mcdata.adhoc.security_groups); the
    clients subscribe to its GMK from the start (mcdata.adhoc_security_groups, as the Linux client reads it). Run after
    add_mcdata_policy, which gives the first group its MCData section."""
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    first = site['groups'][0]
    domain = first['id'].split('@', 1)[1]
    gid = f'sip:adhoc-security@{domain}'
    group = next((existing for existing in site['groups'] if existing['id'] == gid), None)
    if group is None:
        group = copy.deepcopy(first)
        group.update(id=gid, preconfigured_use_only=True, protect_media=True, protect_floor=True)
        group.pop('regrouped', None)
        site['groups'].append(group)
    group['mcdata'] = dict(
        members=[user['mcdata_id'] for user in site['users'] if user.get('mcdata_id')],
        sds_supported=True,
        allow_sds=True,
    )
    for user in site['users']:
        if user['mcptt_id'] in group['members'] and gid not in user['groups']:
            user['groups'].append(gid)
    site_file.write_text(json.dumps(site, indent=2) + '\n')
    for path in sorted((fixture / 'generated').glob('*.json')):
        if path.name == 'site.json':
            continue
        cfg = json.loads(path.read_text())
        if not isinstance(cfg.get('mcdata'), dict):
            continue
        if path.name.startswith('client-'):
            cfg['mcdata']['adhoc_security_groups'] = [gid]
        elif isinstance(cfg['mcdata'].get('adhoc'), dict):
            cfg['mcdata']['adhoc']['security_groups'] = [gid]
        else:
            continue
        path.write_text(json.dumps(cfg, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_adhoc_security(fixture):
    """The preconfigured group whose security related information keys an end-to-end protected ad hoc group call
    (TS 24.379 clauses 17.1 and 17.4.2.2 step 11, TS 24.281 clause 22.4.2.2; TS 33.180 clause 5.7): a copy of the lab's
    first group (its MCVideo section too), preconfigured use only, media and floor protected, all four users members,
    so that the GMS issues them its GMK. The controlling servers choose it (adhoc_call.security_groups); the clients
    subscribe to its GMK from the start (mcptt.adhoc_security_groups, as the Linux client reads it; its MCVideo service
    takes the same groups while mcvideo.adhoc_security_groups is absent)."""
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    first = site['groups'][0]
    domain = first['id'].split('@', 1)[1]
    group = copy.deepcopy(first)
    group.update(id=f'sip:adhoc-security@{domain}', preconfigured_use_only=True,
                 protect_media=True, protect_floor=True)
    group.pop('regrouped', None)
    if 'mcvideo' in group:
        group['mcvideo']['preconfigured_use_only'] = True
    site['groups'] = [existing for existing in site['groups'] if existing['id'] != group['id']] + [group]
    for user in site['users']:
        if user['mcptt_id'] in group['members'] and group['id'] not in user['groups']:
            user['groups'].append(group['id'])
    site_file.write_text(json.dumps(site, indent=2) + '\n')
    for path in sorted((fixture / 'generated').glob('*.json')):
        if path.name == 'site.json':
            continue
        cfg = json.loads(path.read_text())
        changed = False
        for section in ('mcptt', 'mcvideo'):
            if isinstance(cfg.get(section), dict) and isinstance(cfg[section].get('adhoc_call'), dict):
                cfg[section]['adhoc_call']['security_groups'] = [group['id']]
                changed = True
        if path.name.startswith('client-') and isinstance(cfg.get('mcptt'), dict):
            cfg['mcptt']['adhoc_security_groups'] = [group['id']]
            changed = True
        if changed:
            path.write_text(json.dumps(cfg, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_mcvideo_policy(fixture):
    """MCVideo configuration for the MCVideo server scenario (TS 24.281 clauses 7.2.2, 8.2).

    Each client gets an "mcvideo" section: its MCVideo ID, the MCVideo PSI and the
    group operations, of which all four users are MCVideo members. The extra group
    video-closed has client-a as its only member, MCPTT and MCVideo alike, so an
    affiliation of anyone else to it is refused. Chat group video-chat has all
    four users as MCPTT and MCVideo members (TS 24.281 clause 9.2.2). The MCVideo server queues
    Transmission Requests, revokes a transmission after 15 s and applies reception
    control (TS 24.581 clause 4.1.1.2); client-d does not queue, so its request while another
    user transmits is rejected, and it accepts each transmission by hand.
    MCVideo private-call rulesets (TS 24.281 clause 10.2, in each user's "mcvideo" profile):
    client-a all commencement modes to client-b and client-c; client-b automatic and
    manual to anyone; client-c automatic only to anyone, called only by client-a;
    client-d may neither call nor be called.
    Priority (TS 24.281 clauses 4.6, 6.2.8): on operations, client-a and client-b may raise and
    cancel emergency and imminent peril group calls and emergency alerts (only client-a
    cancels alerts); client-a may make emergency private calls to anyone.
    """
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    service = json.loads((fixture / 'generated/mcvideo-server.json').read_text())['mcvideo']['service_uri']
    roles = ['client-a', 'client-b', 'client-c', 'client-d']
    configs = {client: json.loads((fixture / f'generated/{client}.json').read_text()) for client in roles}
    by_mcptt = {profile['mcptt_id']: profile for profile in site['users']}
    video_ids = {client: by_mcptt[configs[client]['mcptt']['user_id']]['mcvideo_id'] for client in roles}
    group = site['groups'][0]
    resources = dict(normal='mcpttp.0', imminent='mcpttp.10', emergency='mcpttp.15')
    permitted = [video_ids['client-a'], video_ids['client-b']]
    group['mcvideo'] = dict(
        members=[video_ids[client] for client in roles],
        priority_policy=dict(
            emergency_users=permitted,
            emergency_cancel_users=permitted,
            imminent_users=permitted,
            imminent_cancel_users=permitted,
            alert_users=permitted,
            alert_cancel_users=[video_ids['client-a']],
            resource_priority=resources,
            emergency_timeout_ms=300000,
        ),
    )
    private = {
        'client-a': dict(
            allow=True,
            automatic_commencement=True,
            manual_commencement=True,
            force_auto_answer=True,
            targets=[video_ids['client-b'], video_ids['client-c']],
            emergency=True,
            emergency_any=True,
            emergency_cancel=True,
            # V7: <allow-request-remote-initiated-ambient-viewing> and
            # <allow-request-locally-initiated-ambient-viewing> (TS 24.484).
            ambient_remote=True,
            ambient_local=True,
        ),
        'client-b': dict(allow=True, automatic_commencement=True, manual_commencement=True, any_target=True),
        'client-c': dict(
            allow=True, automatic_commencement=True, any_target=True, incoming_from=[video_ids['client-a']]
        ),
        'client-d': dict(allow=False, callable=False),
    }
    # V6 (TS 24.281 clauses 12.2, 13.2; TS 24.581 clauses 9.2.22 to 9.2.25), project profile names where
    # TS 24.484 has no element (tests/mcvideo/MCVIDEO_PULL_PUSH_TEST.md): client-a may
    # start and end other users' transmissions remotely (<allow-revoke-transmit> for
    # the end) and push to and pull from the server; client-b may pull from the server;
    # client-c and client-d may do none of these.
    video_rights = {
        'client-a': dict(
            allow_remote_transmit=True,
            allow_revoke_transmit=True,
            allow_video_push_to_server=True,
            allow_video_pull_from_server=True,
        ),
        'client-b': dict(allow_video_pull_from_server=True),
        'client-c': {},
        'client-d': {},
    }
    # V8a (TS 24.281 clause 22): ad hoc group calls as in the MCPTT profile
    # (<allow-adhoc-group-call>, <allow-to-modify-adhoc-group-call-participants-info>):
    # everyone but client-d; only client-a may modify the participants.
    for role in roles:
        video_rights[role]['adhoc_call'] = dict(allow=role != 'client-d')
    video_rights['client-a']['adhoc_call'].update(modify=True)
    # TS 24.281 clause 12.1A: client-a may also raise and cancel an ad hoc group emergency alert
    # (<allow-activate-adhoc-group-emergency-alert>, <allow-cancel-adhoc-group-emergency-alert>).
    video_rights['client-a']['adhoc_call'].update(alert=True, alert_cancel=True)
    # MV-EM-03 (TS 24.281 clause 6.3.3.1.12): client-c holds <allow-emergency-group-call> and
    # <allow-cancel-group-emergency> in its user profile, so its client sends the request (clause 6.2.8.1.8 checks
    # the profile only), but is not named in the group's emergency_users, so the server refuses it for want of the
    # group document's action.
    video_rights['client-c']['group_call'] = dict(emergency=True, emergency_cancel=True)
    for role in roles:
        by_mcptt[configs[role]['mcptt']['user_id']]['mcvideo'] = dict(private_call=private[role], **video_rights[role])
    domain = group['id'].split('@', 1)[1]
    closed = copy.deepcopy(group)
    closed['id'] = f'sip:video-closed@{domain}'
    closed['members'] = [configs['client-a']['mcptt']['user_id']]
    closed['mcvideo'] = dict(members=[video_ids['client-a']])
    site['groups'].append(closed)
    chat = copy.deepcopy(group)
    chat.update(id=f'sip:video-chat@{domain}', type='chat')
    site['groups'].append(chat)
    # V8b (TS 24.281 clause 21): a preconfigured group that only gives a regroup its
    # configuration (<preconfigured-group-use-only>); client-a may regroup
    # (<allow-regroup>), client-b may not.
    preconf = copy.deepcopy(group)
    preconf.update(id=f'sip:video-regroup@{domain}', preconfigured_use_only=True)
    # The regroup takes its whole configuration from it (TS 24.281 clause 21.1), priority policy included.
    preconf['mcvideo'] = dict(
        copy.deepcopy(group['mcvideo']), members=[video_ids[client] for client in roles], preconfigured_use_only=True
    )
    site['groups'].append(preconf)
    # V8d (TS 24.281 clause 9.2.4): a second prearranged group, video-field, of which all four
    # are MCVideo members but none is affiliated at the start; client-a may change the
    # selected group of client-b and client-d (<RemoteGroupSelectionURIList>), client-c that of
    # client-d only (mcvideo_group_selection MV-SG-04: client-b is not in its list; MV-SG-06: client-d
    # on a preconfigured-use-only group).
    field = copy.deepcopy(group)
    field['id'] = f'sip:video-field@{domain}'
    site['groups'].append(field)
    by_mcptt[configs['client-a']['mcptt']['user_id']]['mcvideo']['remote_group_selection'] = [
        video_ids['client-b'],
        video_ids['client-d'],
    ]
    by_mcptt[configs['client-c']['mcptt']['user_id']]['mcvideo']['remote_group_selection'] = [video_ids['client-d']]
    for user in site['users']:
        if 'mcvideo' in user:
            user['mcvideo']['regroup'] = user['mcptt_id'] == configs['client-a']['mcptt']['user_id']
    # V8c (TS 24.281 clause 20; <mcvideo-user-list> of TS 24.484 clause 9.4.2): control-room
    # for client-a and client-b, one activation, take-over allowed, and only client-b
    # has <allow-takeover-functional-alias-other-user>; patrol-car-12-camera for client-b and
    # client-c, two activations; incident-camera for client-a and client-d, one activation.
    # Only client-b has <allow-functional-alias-binding-with-group> (TS 24.281 clause 20.4.2.2.2 step 4a).
    # client-b and client-d have <allow-query-functional-alias-other-user> (TS 24.281 clause 20.2.2.2.10 step 1).
    # The alias call policy (TS 24.281 clauses 10.2.2.3.1.1 step 11A and 10.2.2.3.2 step 6B, MV-FA-13):
    # incident-camera may call control-room only; control-room and patrol-car-12-camera may be called from
    # incident-camera only.
    alias = lambda name: f'sip:{name}.alias@{domain}'
    site['functional_aliases'] = [
        entry
        for entry in site.get('functional_aliases', [])
        if entry['id'] not in (alias('control-room'), alias('patrol-car-12-camera'), alias('incident-camera'))
    ]
    site['functional_aliases'] += [
        dict(
            id=alias('control-room'),
            users=[],
            mcvideo_users=[video_ids['client-a'], video_ids['client-b']],
            max_simultaneous_activations=1,
            allow_takeover=True,
            allowed_called_from=[alias('incident-camera')],
        ),
        dict(
            id=alias('patrol-car-12-camera'),
            users=[],
            mcvideo_users=[video_ids['client-b'], video_ids['client-c']],
            max_simultaneous_activations=2,
            allowed_called_from=[alias('incident-camera')],
        ),
        dict(
            id=alias('incident-camera'),
            users=[],
            mcvideo_users=[video_ids['client-a'], video_ids['client-d']],
            max_simultaneous_activations=1,
            allowed_to_call=[alias('control-room')],
        ),
    ]
    by_mcptt[configs['client-b']['mcptt']['user_id']]['mcvideo'].update(
        functional_alias_takeover=True, functional_alias_binding=True, functional_alias_query=True
    )
    by_mcptt[configs['client-d']['mcptt']['user_id']]['mcvideo'].update(functional_alias_query=True)
    site_file.write_text(json.dumps(site, indent=2) + '\n')
    server_file = fixture / 'generated/mcvideo-server.json'
    server = json.loads(server_file.read_text())
    server['mcvideo']['adhoc_call'] = dict(
        enabled=True,
        max_participants=3,
        setup_timeout_ms=5000,
        inactivity_timeout_ms=60000,
        maximum_duration_ms=60000,
        end_when_initiator_leaves=True,
    )
    server['mcvideo'].update(
        floor_queue=True,
        max_talk_ms=15000,
        reception_control=True,
        private_call=dict(setup_timeout_ms=5000, max_calls=1),
        resource_priority=resources,
    )
    server_file.write_text(json.dumps(server, indent=2) + '\n')
    for role in roles:
        # The MCVideo call's own ports, apart from the MCPTT call's media.rtp_port and floor_port.
        configs[role]['mcvideo'] = dict(
            user_id=video_ids[role],
            service_uri=service,
            group_id=group['id'],
            media=dict(audio_port=4200, control_port=5200, video_port=6200),
            queueing=role != 'client-d',
            auto_receive=role != 'client-d',
            resource_priority=resources,
        )
        # client-c leaves the checks of TS 24.281 clause 9.2.4.2.1 1) (<RemoteGroupSelectionURIList>) and 1A)
        # (<preconfigured-group-use-only>) to the server, so that mcvideo_group_selection MV-SG-04 and MV-SG-06 reach
        # the server's refusals (403 with warning 155, 167); the switch governs the remote group selection only. The
        # other clients, client-a (the DUT of the conformance lab) among them, apply them as the client procedure says.
        if role == 'client-c':
            configs[role]['mcvideo']['enforce_profile_ruleset'] = False
        # Synthetic TS 23.032 encoded fields for the isolated simulator only.
        configs[role]['mcptt'].setdefault('emergency_location', dict(latitude=1, longitude=2))
        (fixture / f'generated/{role}.json').write_text(json.dumps(configs[role], indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_group_subscription(fixture):
    """The MCData server subscribes, as an MCS server, to the group documents it reads
    (TS 24.481 clause 6.3.13.2.2) at the PSI of the GMS's subscription proxy function (step b),
    which the MCPTT servers provide (their mcptt.gms_subscription_psi when the lab names one apart,
    else their MCPTT PSI) and which accept the MCData server's PSI."""
    data_path = fixture / 'generated/mcdata-server.json'
    data = json.loads(data_path.read_text())
    for path in sorted((fixture / 'generated').glob('mcptt-*.json')):
        cfg = json.loads(path.read_text())
        servers = cfg['mcptt'].setdefault('mcs_servers', [])
        if data['mcdata']['service_uri'] not in servers:
            servers.append(data['mcdata']['service_uri'])
        if path.name == 'mcptt-server.json':
            data['mcdata']['group_subscription_uri'] = cfg['mcptt'].get(
                'gms_subscription_psi', cfg['mcptt']['service_uri']
            )
        path.write_text(json.dumps(cfg, indent=2) + '\n')
    data_path.write_text(json.dumps(data, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_mcdata_policy(fixture, source):
    """MCData rulesets and groups for the SDS scenario (TS 24.282 clauses 9.2.2, 11.1); the
    numbers in brackets are the TS 24.282 warning codes a scenario expects.

    client-a: may send, one-to-one targets b and c only, at most 300 bytes per request
    client-b: may send, receives one-to-one SDS only from client-a
    client-c: may send, no one-to-one limits, not allowed to send on the group
    client-d: not allowed to transmit data
    Ad hoc group SDS: a and b may initiate, c may not (238), d may not take part
    (241); at most 3 participants (242).
    Emergency alert (TS 24.282 clause 16.2): a may alert on any group allowing alerts and cancel;
    b may alert only on its dedicated group operations-nosds; c may neither alert
    nor cancel; d may cancel alerts of others. Groups operations and
    operations-nosds allow alerts; operations-alertonly excludes a (120);
    operations-preconf is preconfigured-use-only (168 for alerts, 167 for SDS);
    operations-regrouped is marked regrouped (148).
    Implicit affiliation (TS 24.282 clause 8.3.2.15): client-d to operations-alertonly.
    Functional aliases (TS 24.282 clause 22): front-desk.fa (a, b; one activation; take-over allowed and
    b holds the take-over permission), patrol-car-12.fa (c, d; two activations) and
    incident-commander.fa (a; never activated).
    Service limits: 1000 bytes over the signalling plane, 4096 bytes per one-to-one SDS (above the signalling
    plane limit, so a longer one-to-one SDS goes over the media plane, TS 24.582 clause 6.3.1.3 step 1).
    Group operations: all four members, at most 400 bytes per SDS and 800 per request.
    Extra groups: operations-nosds (SDS and FD not allowed), operations-nosupport
    (no SDS or FD enabler) and operations-noemergency (SDS allowed, but neither
    emergency nor imminent peril group communications).
    Priority group communications (TS 24.282 clause 6.2.8.1): client-a may initiate and cancel both
    an emergency and an imminent peril group communication, client-b only an
    imminent peril one, and client-c neither (233, 236).
    File distribution over HTTP (TS 24.282 clause 10.2.4): client-b may release another user's file
    distribution (TS 24.282 clause 13.2.5); TDC3 is 6 s and an extension adds 120 s.
    Group operations allows FD with at most
    2000 bytes per file; the service allows 4000; files of at most 64 bytes are
    auto-received; TDC2 is 20 s by default (the sender can ask for less) and TDU2 8 s.
    """
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    ids = {
        client: json.loads((fixture / f'generated/{client}.json').read_text())['mcdata']['user_id']
        for client in ['client-a', 'client-b', 'client-c', 'client-d']
    }
    policies = {
        ids['client-a']: dict(
            transmit_data=True,
            targets=[ids['client-b'], ids['client-c']],
            max_data_1to1=300,
            incoming_any=True,
            adhoc=True,
            adhoc_participation=True,
            emergency_alert=True,
            alert_cancel=True,
            organization='Alpha Fire',
            emergency_private=True,
            emergency_private_any=True,
            emergency_private_cancel=True,
            emergency_group=True,
            emergency_group_cancel=True,
            imminent_peril=True,
            imminent_peril_cancel=True,
        ),
        ids['client-b']: dict(
            transmit_data=True,
            incoming_from=[ids['client-a']],
            adhoc=True,
            adhoc_participation=True,
            functional_alias_takeover=True,
            emergency_alert=True,
            release_any_user=True,
            imminent_peril=True,
            imminent_peril_cancel=True,
            alert_groups=[f"sip:{source['group_user']}-nosds@{source['domain']}"],
        ),
        ids['client-c']: dict(transmit_data=True, incoming_any=True, adhoc_participation=True),
        ids['client-d']: dict(
            transmit_data=False,
            incoming_any=True,
            alert_cancel=True,
            alert_cancel_any_user=True,
            implicit_affiliations=[f"sip:{source['group_user']}-alertonly@{source['domain']}"],
        ),
    }
    for user in site['users']:
        if user.get('mcdata_id') in policies:
            user['mcdata'] = policies[user['mcdata_id']]
    everyone = list(ids.values())
    first = site['groups'][0]['id']
    for group in site['groups']:
        if group['id'] == first:
            group['mcdata'] = dict(
                members=everyone,
                sds_supported=True,
                allow_sds=True,
                transmit_members=[ids['client-a'], ids['client-b'], ids['client-d']],
                max_sds_bytes=400,
                max_request_bytes=800,
                allow_emergency_alert=True,
                allow_emergency_call=True,
                allow_imminent_peril=True,
                allow_fd=True,
                fd_supported=True,
                max_fd_bytes=2000,
                # Enhanced status (TS 24.282 clause 14.2): three operational values.
                allow_enhanced_status=True,
                enhanced_status_values=[
                    dict(id='1', value='On scene'),
                    dict(id='2', value='En route'),
                    dict(id='3', value='Available'),
                ],
            )
    for suffix, settings, extra in [
        (
            'nosds',
            dict(sds_supported=True, allow_sds=False, allow_emergency_alert=True, fd_supported=True, allow_fd=False),
            {},
        ),
        ('nosupport', dict(sds_supported=False, allow_sds=True, allow_fd=True, fd_supported=False), {}),
        (
            'alertonly',
            dict(
                sds_supported=True,
                allow_sds=True,
                allow_emergency_alert=True,
                members=[ids['client-b'], ids['client-c'], ids['client-d']],
            ),
            {},
        ),
        (
            'preconf',
            dict(sds_supported=True, allow_sds=True, allow_emergency_alert=True),
            dict(preconfigured_use_only=True),
        ),
        ('regrouped', dict(sds_supported=True, allow_sds=True), dict(regrouped=True)),
        # Neither priority group communication is allowed on this group (233, 236).
        # Operational values without <mcdata-allow-enhanced-status> (TS 24.282 clause 14.2.1.1).
        (
            'noemergency',
            dict(sds_supported=True, allow_sds=True, enhanced_status_values=[dict(id='1', value='On scene')]),
            {},
        ),
    ]:
        gid = f"sip:{source['group_user']}-{suffix}@{source['domain']}"
        site['groups'] = [existing for existing in site['groups'] if existing['id'] != gid]
        site['groups'].append(
            dict(
                id=gid,
                members=[profile['mcptt_id'] for profile in site['users']],
                protect_media=False,
                protect_floor=False,
                mcdata=dict(dict(members=everyone), **settings),
                **extra,
            )
        )
    aliases = {
        f"sip:{name}.fa@{source['domain']}": dict(users, max_simultaneous_activations=limit, allow_takeover=takeover)
        for name, users, limit, takeover in [
            ('front-desk', dict(mcdata_users=[ids['client-a'], ids['client-b']]), 1, True),
            ('patrol-car-12', dict(mcdata_users=[ids['client-c'], ids['client-d']]), 2, False),
            ('incident-commander', dict(mcdata_users=[ids['client-a']]), 1, False),
        ]
    }
    site['functional_aliases'] = [entry for entry in site.get('functional_aliases', []) if entry['id'] not in aliases]
    site['functional_aliases'] += [dict(id=alias, users=[], **settings) for alias, settings in aliases.items()]
    site['mcdata_service'] = dict(site.get('mcdata_service', {}), max_data_size_fd_bytes=4000)
    site_file.write_text(json.dumps(site, indent=2) + '\n')
    server_file = fixture / 'generated/mcdata-server.json'
    server = json.loads(server_file.read_text())
    server['mcdata'].update(max_payload_size_sds_cplane_bytes=1000, max_data_size_sds_bytes=4096)
    server['mcdata']['adhoc'] = dict(allow=True, max_participants=3, lifetime_ms=1800000)
    server['mcdata']['redelivery'] = dict(tdp1_ms=2000, max_attempts=2, retention_ms=600000, max_held=1000)
    server['mcdata']['aggregation'] = dict(enabled=True, tdc1_ms=3000, max_per_message=50)
    # File distribution over HTTP: small files are auto-received (TS 24.282 clause 11.2), and the file
    # availability timer TDC2 is short enough to observe its expiry.
    # The media plane session is released by the server if it outlives its purpose.
    # An SDS session is released after this long without traffic.
    server['mcdata']['media'] = dict(session_ms=20000, idle_ms=25000)
    server['mcdata']['fd'] = dict(
        server['mcdata'].get('fd', {}),
        max_data_size_auto_recv_bytes=64,
        max_file_availability_ms=600000,
        default_file_availability_ms=20000,
        tdc3_ms=6000,
        extension_ms=120000,
    )
    server_file.write_text(json.dumps(server, indent=2) + '\n')
    for role in ids:
        path = fixture / f'generated/{role}.json'
        cfg = json.loads(path.read_text())
        # TDU1 long enough for a scripted display indication; application ID 7 is known.
        # A file offered over the media plane without a mandatory download is
        # auto-received up to this size, and declined above it (TS 24.282 clause 11.2 with
        # clause 10.2.5.2.4).
        cfg['mcdata'].update(
            tdu1_ms=3000, tdu2_ms=8000, applications=[7], fd=dict(cfg['mcdata'].get('fd', {}), auto_receive_bytes=300)
        )
        path.write_text(json.dumps(cfg, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_mcdata_release_policy(fixture):
    """Communication release (TS 24.282 clause 13) over the media plane: a
    communication is released by the server after 20 s or 5000 bytes, without prior
    indication; TDC3 is 5 s, and the server accepts an extension request. The media
    idle timer (25 s) is longer than the time limit, so the limit is what ends an
    idle session."""
    server_file = fixture / 'generated/mcdata-server.json'
    server = json.loads(server_file.read_text())
    server['mcdata']['release'] = dict(
        max_duration_ms=20000,
        max_bytes=5000,
        prior_indication=False,
        tdc3_ms=5000,
        accept_extension=True,
        initiator_leave=True,
    )
    server_file.write_text(json.dumps(server, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_chat_group(fixture, source, protect=False):
    """Add a chat group (TS 24.379 clause 10.1.2) that every fixture user may select."""
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    chat = f"sip:{source['group_user']}-chat@{source['domain']}"
    members = [profile['mcptt_id'] for profile in site['users']]
    site['groups'] = [existing for existing in site['groups'] if existing['id'] != chat]
    # Group call_policy replaces the server default for this group only.
    # Emergency and imminent peril chat calls (TS 24.379 clause 10.1.2.4.1 steps 14 to 15)
    # are authorised for clients a-c; client-d is not.
    resources = dict(normal='mcpttp.0', imminent='mcpttp.10', emergency='mcpttp.15')
    permitted = members[:3]
    priority = dict(
        emergency_users=permitted,
        emergency_cancel_users=permitted,
        imminent_users=permitted,
        imminent_cancel_users=permitted,
        resource_priority=resources,
        emergency_timeout_ms=300000,
    )
    # client-c has a higher <user-priority> and displaces a participant at the
    # limit (TS 24.379 clause 10.1.2.4.1 step 12a); two further chat groups carry the
    # <preconfigured-group-use-only> and regrouped restrictions (steps 4b to 4c).
    site['groups'].append(
        dict(
            id=chat,
            type='chat',
            members=members,
            # --chat-protected-floor: protected as the prearranged group of --protected, media under the group's GMK
            # (which the GMS gives only for a group with protected media) and floor control under each client's
            # CSK (TS 33.180 clauses 7.3 and 9.4.2).
            protect_media=protect,
            protect_floor=protect,
            call_policy=dict(max_participants=3, inactivity_timeout_ms=20000),
            priority_policy=priority,
            user_priorities={members[2]: 10},
        )
    )
    restricted = [
        f"sip:{source['group_user']}-chat-{kind}@{source['domain']}" for kind in ('preconfigured', 'regrouped')
    ]
    site['groups'] = [existing for existing in site['groups'] if existing['id'] not in restricted]
    site['groups'].append(
        dict(
            id=restricted[0],
            type='chat',
            members=members,
            protect_media=False,
            protect_floor=False,
            preconfigured_use_only=True,
        )
    )
    site['groups'].append(
        dict(id=restricted[1], type='chat', members=members, protect_media=False, protect_floor=False, regrouped=True)
    )
    for user in site['users']:
        for group in [chat] + restricted:
            if group not in user['groups']:
                user['groups'].append(group)
    site_file.write_text(json.dumps(site, indent=2) + '\n')
    first = site['groups'][0]['id']
    for role in ['client-a', 'client-b', 'client-c', 'client-d']:
        path = fixture / f'generated/{role}.json'
        config = json.loads(path.read_text())
        allowed = config['mcptt'].get('allowed_groups', [first])
        config['mcptt']['allowed_groups'] = allowed + [chat] + restricted
        config['mcptt'].setdefault('resource_priority', resources)
        path.write_text(json.dumps(config, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_remote_affiliation(fixture):
    """The affiliation of other users (TS 24.379 clauses 9.2.2.2.4 and 9.2.2.2.8, TS 24.281 and TS 24.282 likewise):
    client-a may determine other users' affiliation status (<allow-request-affiliated-groups>, TS 24.484 table
    8.3.2.7-24) and ask them to affiliate or de-affiliate in negotiated mode (<allow-request-to-affiliate-other-users>,
    table 8.3.2.7-25), for MCPTT and, where the user has an MCVideo or MCData section, MCVideo and MCData (tables
    10.3.2.7-5 and 10.3.2.7-6 of the MCData user profile); the other users may not. Run after add_mcdata_policy, which
    sets the MCData sections."""
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    authorised = json.loads((fixture / 'generated/client-a.json').read_text())['mcptt']['user_id']
    for user in site['users']:
        if user['mcptt_id'] != authorised:
            continue
        user.update(request_affiliated_groups=True, affiliate_others=True)
        for service in ('mcvideo', 'mcdata'):
            if isinstance(user.get(service), dict):
                user[service].update(request_affiliated_groups=True, affiliate_others=True)
    site_file.write_text(json.dumps(site, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_regroup_policy(fixture, source):
    """A preconfigured group and two constituent groups for a regroup (TS 24.379 clause 16).

    The regroup takes its configuration from the preconfigured group, which is
    marked <preconfigured-group-use-only> so that it cannot be called directly,
    and its members are the union of the two constituent groups. client-a may
    create and remove regroups; client-b may not, so 160 and 161 can be seen."""
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    ids = [profile['mcptt_id'] for profile in site['users']]
    domain, group_user = source['domain'], source['group_user']
    preconf = f'sip:{group_user}-preconf@{domain}'
    north, south = f'sip:{group_user}-north@{domain}', f'sip:{group_user}-south@{domain}'
    policy = dict(
        end_when_initiator_leaves=False, setup_timeout_ms=5000, minimum_participants=2, inactivity_timeout_ms=60000
    )
    # A second preconfigured group of type chat, so that a regroup over the same
    # constituents carries a chat group call (TS 24.379 clause 10.1.2.4.1 steps 5, 5a and 11b).
    chat_preconf = f'sip:{group_user}-chat-preconf@{domain}'
    keep = {preconf, chat_preconf, north, south}
    site['groups'] = [existing for existing in site['groups'] if existing['id'] not in keep]
    site['groups'].append(
        dict(
            id=preconf,
            members=ids,
            protect_media=False,
            protect_floor=False,
            preconfigured_use_only=True,
            call_policy=policy,
        )
    )
    site['groups'].append(
        dict(
            id=chat_preconf,
            type='chat',
            members=ids,
            protect_media=False,
            protect_floor=False,
            preconfigured_use_only=True,
            call_policy=dict(policy, max_participants=4, inactivity_timeout_ms=60000),
        )
    )
    site['groups'].append(dict(id=north, members=ids[:2], protect_media=False, protect_floor=False, call_policy=policy))
    site['groups'].append(dict(id=south, members=ids[2:], protect_media=False, protect_floor=False, call_policy=policy))
    for index, user in enumerate(site['users']):
        user['regroup'] = index == 0
        if index == 0:
            user.setdefault('group_management', {})['temporary'] = True
        for group in [north] if index < 2 else [south]:
            if group not in user['groups']:
                user['groups'].append(group)
        for group in (preconf, chat_preconf):
            if group not in user['groups']:
                user['groups'].append(group)
    site_file.write_text(json.dumps(site, indent=2) + '\n')
    for index, role in enumerate(['client-a', 'client-b', 'client-c', 'client-d']):
        path = fixture / f'generated/{role}.json'
        config = json.loads(path.read_text())
        own = north if index < 2 else south
        config['mcptt']['group_id'] = own
        config['mcptt']['allowed_groups'] = sorted(
            {own, north, south, preconf, chat_preconf} | set(config['mcptt'].get('allowed_groups', []))
        )
        if index == 0:
            # TS 24.380 clause 6.3.4.8.1: 'G: Initialising' relies on the SIP timers, not the floor timers. Client-a's
            # T101 (Floor Request, TS 24.483) outlasts the wait for the members of south in TG-05, so its implicit
            # floor request is still pending when the grant comes.
            config['mcptt']['floor_request_retry_ms'] = 2000
        path.write_text(json.dumps(config, indent=2) + '\n')


# The temporary groups of temporary_group_merge_scenario: the new call and the joined call (TM-02 to TM-04), the
# acknowledged call (TM-05), the call started from south (TM-06) and the imminent peril and emergency calls (TM-07).
TEMPORARY_MERGE_GROUPS = ('temp-merge', 'temp-new', 'temp-ack', 'temp-south', 'temp-peril')


# ------------------------------------------------------------------------------
def add_temporary_merge(fixture, source, servers):
    """The controlling functions of the temporary group merge lab (TS 24.379 clauses 10.1.1.4.1.2 and 10.1.1.5).

    mcptt-south controls the constituent group south; every other server sends the calls on south there. The temporary
    groups of temporary_group_merge_scenario (temp-merge, temp-new) and north are controlled by mcptt-server, which is
    the controlling function of their calls and invites south through mcptt-south, the non-controlling function."""
    domain, group_user = source['domain'], source['group_user']
    south = f'sip:{group_user}-south@{domain}'
    owner = next(name for name in servers if name != 'mcptt-south' and json.loads(
        (fixture / f'generated/{name}.json').read_text())['mcptt'].get('role', 'both') != 'participating')
    temporary = [f'sip:{group_user}-{name}@{domain}' for name in TEMPORARY_MERGE_GROUPS]
    others = [f'sip:{group_user}-{name}@{domain}' for name in ('north', 'preconf', 'chat-preconf')] + temporary
    north = f'sip:{group_user}-north@{domain}'
    roles = ('client-a', 'client-b', 'client-c', 'client-d')
    ids = {role: json.loads((fixture / f'generated/{role}.json').read_text())['mcptt']['user_id'] for role in roles}
    # Emergency and imminent peril calls (TM-07): client-a on the temporary groups, which take the priority policy of
    # north (their documents name none), and client-c on south, with the Resource-Priority values of each state.
    resources = dict(normal='mcpttp.0', imminent='mcpttp.10', emergency='mcpttp.15')
    permitted = [ids['client-a'], ids['client-c']]
    priority = dict(
        emergency_users=permitted,
        emergency_cancel_users=permitted,
        imminent_users=permitted,
        imminent_cancel_users=permitted,
        resource_priority=resources,
        emergency_timeout_ms=300000,
    )
    # The acknowledged call through the non-controlling function (TS 24.379 clauses 10.1.1.5.2.2 step 10 and
    # 10.1.1.4.2): client-c is the <on-network-required> member of south (TNG1 of 8 s at mcptt-south, which proceeds
    # at its expiry), and client-b that of the temporary groups, whose documents have no call policy of their own and
    # take the one of their controlling function (TNG1 of 16 s there, so that it runs while mcptt-south is awaited).
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    for group in site['groups']:
        if group['id'] in (north, south):
            group['priority_policy'] = dict(priority)
        if group['id'] == south:
            group['call_policy'] = dict(
                group.get('call_policy', {}),
                required_members=[ids['client-c']],
                acknowledgement_timeout_ms=8000,
                acknowledgement_action='proceed',
                setup_timeout_ms=20000,
            )
    site_file.write_text(json.dumps(site, indent=2) + '\n')
    for name in servers:
        path = fixture / f'generated/{name}.json'
        cfg = json.loads(path.read_text())
        if name == 'mcptt-south':
            cfg['mcptt']['group_controllers'] = {group: owner for group in others}
        elif cfg['mcptt'].get('role') == 'participating':
            # The regroup notice of a temporary group reaches the members of south from mcptt-south; their
            # participating servers still send the calls and affiliations on the temporary groups to mcptt-server.
            cfg['mcptt']['group_controllers'] = {south: 'mcptt-south'} | {group: owner for group in temporary}
        else:
            cfg['mcptt']['group_controllers'] = {south: 'mcptt-south'}
        cfg['mcptt'].setdefault('resource_priority', resources)
        if name == owner:
            cfg['mcptt']['call_policy'] = dict(
                cfg['mcptt'].get('call_policy', {}),
                required_members=[ids['client-b']],
                acknowledgement_timeout_ms=16000,
                acknowledgement_action='proceed',
                # Longer than TNG1: a call that awaits a required member fails at the setup timeout (LIMITATIONS).
                setup_timeout_ms=25000,
            )
        path.write_text(json.dumps(cfg, indent=2) + '\n')
    for role in roles:
        path = fixture / f'generated/{role}.json'
        cfg = json.loads(path.read_text())
        cfg['mcptt'].setdefault('resource_priority', resources)
        # Synthetic TS 23.032 encoded fields for the isolated simulator only.
        cfg['mcptt'].setdefault('emergency_location', dict(latitude=1, longitude=2))
        path.write_text(json.dumps(cfg, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_mcvideo_temporary_merge(fixture, source, video_servers):
    """The MCVideo groups and controlling functions of the MCVideo temporary group merge lab (TS 24.281 clauses
    9.2.1.4.1.2 and 9.2.1.5, TS 24.581 clause 6.5).

    north (client-a, client-b) and south (client-c, client-d) of --regroup become MCVideo groups too, each client
    with its own as its MCVideo group. mcvideo-south controls south; every other MCVideo server sends the calls on
    south there. The temporary groups of mcvideo_temporary_group_merge_scenario (temp-merge, temp-new) and north are
    controlled by mcvideo-server, which is the controlling function of their calls and invites south through
    mcvideo-south, the non-controlling function."""
    domain, group_user = source['domain'], source['group_user']
    north, south = f'sip:{group_user}-north@{domain}', f'sip:{group_user}-south@{domain}'
    roles = ['client-a', 'client-b', 'client-c', 'client-d']
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    configs = {role: json.loads((fixture / f'generated/{role}.json').read_text()) for role in roles}
    by_mcptt = {profile['mcptt_id']: profile for profile in site['users']}
    video_ids = [by_mcptt[configs[role]['mcptt']['user_id']]['mcvideo_id'] for role in roles]
    policy = dict(
        end_when_initiator_leaves=False, setup_timeout_ms=5000, minimum_participants=2, inactivity_timeout_ms=60000
    )
    for group in site['groups']:
        if group['id'] in (north, south):
            members = video_ids[:2] if group['id'] == north else video_ids[2:]
            group['mcvideo'] = dict(members=members, call_policy=policy)
    site_file.write_text(json.dumps(site, indent=2) + '\n')
    for index, role in enumerate(roles):
        configs[role]['mcvideo']['group_id'] = north if index < 2 else south
        (fixture / f'generated/{role}.json').write_text(json.dumps(configs[role], indent=2) + '\n')
    owner = next(name for name in video_servers if name != 'mcvideo-south' and json.loads(
        (fixture / f'generated/{name}.json').read_text())['mcvideo'].get('role', 'both') != 'participating')
    others = [f'sip:{group_user}-{name}@{domain}' for name in ('north', 'temp-merge', 'temp-new')]
    for name in video_servers:
        path = fixture / f'generated/{name}.json'
        cfg = json.loads(path.read_text())
        if name == 'mcvideo-south':
            cfg['mcvideo']['group_controllers'] = {group: owner for group in others}
        elif cfg['mcvideo'].get('role') == 'participating':
            cfg['mcvideo']['group_controllers'] = {south: 'mcvideo-south'} | {group: owner for group in others[1:]}
        else:
            cfg['mcvideo']['group_controllers'] = {south: 'mcvideo-south'}
        path.write_text(json.dumps(cfg, indent=2) + '\n')


# ------------------------------------------------------------------------------
def add_adhoc_policy(fixture):
    """Enable ad hoc group calls (TS 24.379 clause 17) with client-d unauthorised.
    Only client-a may start emergency or imminent peril ad hoc calls or modify
    participants; only client-c is sent the participant lists of an ad hoc group
    emergency alert; TNG2 is 12 s so its release is observable."""
    site_file = fixture / 'generated/site.json'
    site = json.loads(site_file.read_text())
    denied = json.loads((fixture / 'generated/client-d.json').read_text())['mcptt']['user_id']
    priority_user = json.loads((fixture / 'generated/client-a.json').read_text())['mcptt']['user_id']
    lists_user = json.loads((fixture / 'generated/client-c.json').read_text())['mcptt']['user_id']
    for user in site['users']:
        user['adhoc_call'] = dict(allow=user['mcptt_id'] != denied)
        if user['mcptt_id'] == priority_user:
            # <allow-to-modify-adhoc-group-call-participants-info> too (TS 24.379 clause 17.4.5.1.1 step 3).
            # ... and <allow-activate/cancel-adhoc-group-emergency-alert> (TS 24.379 clause 12.1A).
            user['adhoc_call'].update(emergency=True, imminent=True, modify=True, alert=True, alert_cancel=True)
        if user['mcptt_id'] == lists_user:
            # <allow-to-recv-adhoc-group-emergency-alert-participants-info> (TS 24.379 clauses 6.3.3.1.13.10 and
            # 12.1A.3.3): client-c, a recipient of the alerts of adhoc_call_scenario.py AH-17 and AH-18, is sent their
            # participant lists (AH-19); the initiator client-a and the other recipients are not.
            user['adhoc_call'].update(alert_participants=True)
    site_file.write_text(json.dumps(site, indent=2) + '\n')
    server_file = fixture / 'generated/mcptt-server.json'
    server = json.loads(server_file.read_text())
    server['mcptt']['adhoc_call'] = dict(
        enabled=True,
        max_participants=3,
        setup_timeout_ms=5000,
        inactivity_timeout_ms=60000,
        maximum_duration_ms=30000,
        end_when_initiator_leaves=True,
        emergency_timeout_ms=12000,
    )
    resources = dict(normal='mcpttp.0', imminent='mcpttp.10', emergency='mcpttp.15')
    server['mcptt'].setdefault('resource_priority', resources)
    server_file.write_text(json.dumps(server, indent=2) + '\n')
    for role in ['client-a', 'client-b', 'client-c', 'client-d']:
        path = fixture / f'generated/{role}.json'
        config = json.loads(path.read_text())
        config['mcptt'].setdefault('resource_priority', resources)
        path.write_text(json.dumps(config, indent=2) + '\n')


# ------------------------------------------------------------------------------
def status_probes(gen, site, args):
    """The services the MCX Admin dashboard checks: health URLs, or the SIP ports."""
    https = lambda name, url: dict(name=name, url=url)
    # With --debug-sip the servers listen on sip.debug_port (default 5060) over TCP.
    sip = lambda role: json.loads((gen / f'{role}.json').read_text())['sip']
    sip_port = lambda role: sip(role).get('debug_port', 5060) if args.debug_sip else sip(role)['port']
    return [
        https('IdMS', site['endpoints']['idms'] + '/readyz'),
        https('Configuration management (CMS)', 'https://cms:8443/readyz'),
        https('Group management (GMS)', 'https://gms:8443/readyz'),
        https('Key management (KMS)', 'https://kms:8443/readyz'),
        https('Credential Service', 'https://credentials:8443/readyz'),
        https('HTTP proxy', 'https://http-proxy:8443/readyz'),
        dict(name='SIP core', tcp=f'sip-core:{5060 if args.debug_sip else 5061}'),
        dict(name='MCPTT server', tcp=f'mcptt-server:{sip_port("mcptt-server")}'),
        dict(name='MCData server', tcp=f'mcdata-server:{sip_port("mcdata-server")}'),
    ]


# ------------------------------------------------------------------------------
def add_pcf(fixture):
    """N5 (TS 29.514): the MCPTT server's "pcf" block, pointing at mock-pcf. The lab network's addresses are assigned by
    Docker, so every client address counts as a 5G UE. Without --pcf the server has no "pcf" block: N5 off."""
    path = fixture / 'generated/mcptt-server.json'
    cfg = json.loads(path.read_text())
    cfg['pcf'] = dict(enabled=True, pcf_uri='http://mock-pcf:8080', dnn='mcptt', snssai=dict(sst=1),
                      af_app_id='mcptt', notif_bind='0.0.0.0:8099', notif_uri_base='http://mcptt-server:8099/npcf-af',
                      ue_subnets=['0.0.0.0/0'], audio_bw_kbps=41, required=False,
                      prio_map=dict(normal='', imminent='PRIO_12', emergency='PRIO_16'))
    path.write_text(json.dumps(cfg, indent=2) + '\n')


def add_mock_pcf(compose, fixture):
    """The mock PCF: tests/integration/mock_pcf.go, run with the Go toolchain of the development image."""
    server = compose['services']['mcptt-server']
    compose['services']['mock-pcf'] = {
        'image': 'openmcx-dev:0.6',
        'init': True,
        'entrypoint': ['go', 'run', '/mock/mock_pcf.go'],
        'command': ['-listen', ':8080', '-record', '/artifacts/mock-pcf/requests.jsonl'],
        'environment': {'GOCACHE': '/tmp/go-cache', 'GOPATH': '/tmp/go', 'HOME': '/tmp'},
        'working_dir': '/tmp',
        'volumes': [{'type': 'bind', 'source': str(ROOT / 'tests/integration/mock_pcf.go'), 'target': '/mock/mock_pcf.go',
                     'read_only': True},
                    {'type': 'bind', 'source': str(fixture / 'artifacts'), 'target': '/artifacts'}],
        'networks': copy.deepcopy(server['networks']),
        'healthcheck': {'test': ['CMD', 'curl', '-sf', '--http2-prior-knowledge', 'http://127.0.0.1:8080/healthz'],
                        'interval': '2s', 'timeout': '3s', 'retries': 60, 'start_period': '5s'},
    }
    server.setdefault('depends_on', {})['mock-pcf'] = {'condition': 'service_healthy'}


# The Rx lab's network: Docker assigns addresses from the lower half (the EPS UEs of rx.ue_subnets); client-d has a
# fixed address in the upper half, a UE on an access without dedicated bearers (WLAN, TS 24.379 clause 4.13).
RX_LAB_SUBNET, RX_LAB_EPS, RX_LAB_WLAN_CLIENT = '10.231.0.0/24', '10.231.0.0/25', '10.231.0.200'


def add_rx(fixture):
    """Rx (TS 29.214, MCPTT-5): the MCPTT server's "rx" block and the mock PCRF as a Diameter peer of its core, which
    MCPTT-2 shares: over SCTP like MCPTT-2 but without TLS (the mock has none). client-a to client-c are EPS UEs,
    client-d is on WLAN. Without --rx the server has no "rx" block: Rx off."""
    path = fixture / 'generated/mcptt-server.json'
    cfg = json.loads(path.read_text())
    domain = json.loads((fixture / 'generated/site.json').read_text())['domain']
    cfg['rx'] = dict(enabled=True, destination_realm=domain, destination_host=f'mock-pcrf.{domain}',
                     ue_subnets=[RX_LAB_EPS], audio_bw_kbps=41, required=False)
    path.write_text(json.dumps(cfg, indent=2) + '\n')
    conf = fixture / 'generated/diameter-server.conf'
    peer = f'ConnectTo = "mock-pcrf"; TcTimer = 5; Port = 3868; No_TCP; No_TLS; Realm = "{domain}";'
    comment = '# Rx to the mock PCRF (TS 29.214), over SCTP without TLS.'
    conf.write_text(conf.read_text() + f'{comment}\nConnectPeer = "mock-pcrf.{domain}" {{ {peer} }};\n')


def add_multicast(fixture, protected=False, mbs=False):
    """MBMS delivery of the prearranged group's media over a pre-activated MBMS bearer (TS 24.379 clause 14, TS 24.380
    clause 10; the BM-SC and the radio emulated on the lab network): the bearer is announced to the four users, whose
    clients have the emulated MBMS interface (the mbms block); client-d starts outside the bearer's service area, so it
    keeps unicast. T15 is 10 s, so the scenario sees the conversation unmapped after a silence."""
    roles = ['client-a', 'client-b', 'client-c', 'client-d']
    configs = {role: json.loads((fixture / f'generated/{role}.json').read_text()) for role in roles}
    server_file = fixture / 'generated/mcptt-server.json'
    server = json.loads(server_file.read_text())
    # TS 24.379 clause 14.2.2: the bearer is announced to the four users; client-d is outside its service area.
    announced = [configs[role]['mcptt']['user_id'] for role in roles]
    server['mcptt']['mbms'] = dict(users=announced, bearers=[MBMS_BEARER], bearer_announcement_ms=5000, t15_ms=10000)
    # TS 24.380 clause 13: with key management (the protected labs) the subchannel control messages are protected with
    # an MSCCK and the multicast floor control with a MuSiK (TS 24.379 clauses 14.2.2.2 and 14.2.2.5).
    if protected:
        server['mcptt']['mbms'].update(mscck=True, musik=True)
    # TS 24.379 clause 14B, TS 24.380 clause 10B: with --mbs the bearers are 5G MBS sessions (multicast mode, with UE
    # session join notifications; the MBS session ID is the TMGI).
    if mbs:
        for bearer in server['mcptt']['mbms']['bearers']:
            bearer.update(system='mbs', mode='multicast', report_join=True, fsa_ids=['000001'])
    server_file.write_text(json.dumps(server, indent=2) + '\n')
    for role, cfg in configs.items():
        cfg['mbms'] = dict(service_areas=['0002' if role == 'client-d' else '0001'])
        (fixture / f'generated/{role}.json').write_text(json.dumps(cfg, indent=2) + '\n')
    # TS 24.281 clause 16.3.2: with an MCVideo server, a bearer of its own announced to every MCVideo user.
    video_file = fixture / 'generated/mcvideo-server.json'
    if video_file.is_file():
        video = json.loads(video_file.read_text())
        video['mcvideo']['mbms'] = dict(bearers=[MBMS_VIDEO_BEARER], bearer_announcement_ms=5000)
        if protected:
            video['mcvideo']['mbms'].update(mscck=True, musik=True)
        if mbs:
            for bearer in video['mcvideo']['mbms']['bearers']:
                bearer.update(system='mbs', mode='multicast', report_join=True, fsa_ids=['000001'])
        video_file.write_text(json.dumps(video, indent=2) + '\n')


def add_srsran(compose, fixture, image):
    """The --srsran lab's radio (docker/srsran, tests/integration/srsran): instead of the lab network, the MBMS bearers
    are carried by srsRAN 4G eMBMS. ran-core holds the EPC and the MBMS gateway and forwards the servers' host groups
    into SGi-mb; each client runs in the network namespace of its ran-<x> container, an eNodeB and a UE over ZeroMQ,
    and receives the host groups only over the UE's MTCH. SIP and unicast media stay on the lab network."""
    roles = ['client-a', 'client-b', 'client-c', 'client-d']
    groups = [MBMS_BEARER['general_purpose'], *MBMS_BEARER['subchannels']]
    groups += [MBMS_VIDEO_BEARER['general_purpose'], *MBMS_VIDEO_BEARER['subchannels']]
    scripts = {'type': 'bind', 'source': str(ROOT / 'tests/integration/srsran'), 'target': '/ran', 'read_only': True}
    artifacts = {'type': 'bind', 'source': str(fixture / 'artifacts'), 'target': '/artifacts'}

    def radio(command):
        return {
            'image': image,
            'init': True,
            'privileged': True,
            'entrypoint': ['bash', *command],
            'volumes': [scripts, artifacts],
            'healthcheck': {'test': ['CMD', 'test', '-f', '/tmp/ready'], 'interval': '1s', 'timeout': '3s',
                            'retries': 90, 'start_period': '2s'},
        }

    services = compose['services']
    services['ran-core'] = radio(['/ran/ran-core.sh', str(len(roles)), *groups])
    services['ran-core']['networks'] = {'mcx': None}
    for index, role in enumerate(roles, start=1):
        name = 'ran-' + role.removeprefix('client-')
        services[name] = radio(['/ran/ran-ue.sh', name, str(index)])
        # The client's address is the ran container's: it keeps the client's name on the lab network.
        services[name]['networks'] = {'mcx': {'aliases': [role]}}
        services[name]['depends_on'] = {'ran-core': {'condition': 'service_healthy'}}
        client = services[role]
        client.pop('networks', None)
        client['network_mode'] = f'service:{name}'
        client['depends_on'][name] = {'condition': 'service_healthy'}
        (fixture / 'artifacts' / name).mkdir(parents=True, exist_ok=True)
    (fixture / 'artifacts/ran-core').mkdir(parents=True, exist_ok=True)


def add_mock_pcrf(compose, fixture):
    """The mock PCRF (tests/integration/mock_pcrf.py, with the Python of the development image) and the Rx lab's
    network: a fixed subnet, client-d outside rx.ue_subnets."""
    domain = json.loads((fixture / 'generated/site.json').read_text())['domain']
    server = compose['services']['mcptt-server']
    compose['services']['mock-pcrf'] = {
        'image': 'openmcx-dev:0.6',
        'init': True,
        'entrypoint': ['python3', '/mock/mock_pcrf.py'],
        'command': ['--identity', f'mock-pcrf.{domain}', '--realm', domain, '--record',
                    '/artifacts/mock-pcrf/requests.jsonl'],
        'volumes': [{'type': 'bind', 'source': str(ROOT / 'tests/integration/mock_pcrf.py'),
                     'target': '/mock/mock_pcrf.py', 'read_only': True},
                    {'type': 'bind', 'source': str(fixture / 'artifacts'), 'target': '/artifacts'}],
        'networks': copy.deepcopy(server['networks']),
        'healthcheck': {'test': ['CMD', 'curl', '-sf', 'http://127.0.0.1:8080/healthz'],
                        'interval': '2s', 'timeout': '3s', 'retries': 60, 'start_period': '2s'},
    }
    (fixture / 'artifacts/mock-pcrf').mkdir(parents=True, exist_ok=True)
    server.setdefault('depends_on', {})['mock-pcrf'] = {'condition': 'service_healthy'}
    compose['networks']['mcx']['ipam'] = {'config': [{'subnet': RX_LAB_SUBNET, 'ip_range': RX_LAB_EPS}]}
    compose['services']['client-d']['networks'] = {'mcx': {'ipv4_address': RX_LAB_WLAN_CLIENT}}


# The CRL distribution point of the --crl-distribution-point lab (a name the lab's DNS resolves; plain HTTP, TS 33.310
# clause 7.1: "accessible without relying on a secure connection").
CRL_DISTRIBUTION_POINT = 'http://crl:8080/lab.crl'


def add_crl_distribution_point(compose, fixture):
    """TS 33.310 clauses 6.1.3a, 6.3.1, 7.1 and 7.6: every certificate of the lab CA names CRL_DISTRIBUTION_POINT,
    served over HTTP by the crl service (Python's http.server, whose access log shows each fetch). Two spare client
    certificates of the CA, spare-client and revoked-client; the CRL (version 2, full, SHA-256, DER as RFC 5280
    section 4.2.1.13 says) lists revoked-client only. Every other service waits for the distribution point.

    TS 33.180 clause 6.1.1 (TS 33.310 clause 6.1.1): client-d has a CRL file as well (tls.crl_file, generated/crl-file
    mounted at /config/crl): client.pem, the same CRL in PEM, which covers every certificate of the lab CA, so that
    client-d's HTTPS and SIP TLS need no fetch; sip-core-revoked.pem, a CRL that lists the SIP core's certificate too,
    which the check puts in its place to see client-d's SIP TLS refuse the SIP core."""
    tls = fixture / 'generated/tls'
    point = fixture / 'generated/crl-point'
    point.mkdir(exist_ok=True)

    def openssl(*command):
        subprocess.run(['openssl', *map(str, command)], check=True, capture_output=True)

    for name in ('spare-client', 'revoked-client'):
        openssl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', tls / f'{name}.key',
                '-out', tls / f'{name}.csr', '-subj', f'/CN={name}')
        extension = tls / f'{name}.ext'
        extension.write_text(
            f'subjectAltName=DNS:{name}\nextendedKeyUsage=clientAuth\nbasicConstraints=CA:FALSE\n'
            'keyUsage=critical,digitalSignature\n'
        )
        openssl('x509', '-req', '-in', tls / f'{name}.csr', '-CA', tls / 'ca.crt', '-CAkey', tls / 'ca.key',
                '-days', '30', '-extfile', extension, '-out', tls / f'{name}.crt')
        extension.unlink()
        (tls / f'{name}.csr').unlink()
        (tls / f'{name}.key').chmod(0o644)  # read by the check's tools container, as another user
    # TS 33.310 clause 6.1.3a: "Mandatory non-critical Distribution points: CRL distribution point": the CA signs each
    # of its certificates again with the extension added, through a request that carries the others (OpenSSL 3.0's
    # x509 -CA refuses a certificate that is not self-signed).
    extension = point / 'distribution-point.ext'
    extension.write_text(f'crlDistributionPoints=URI:{CRL_DISTRIBUTION_POINT}\n')
    for certificate in sorted(tls.glob('*.crt')):
        if certificate.name == 'ca.crt':
            continue
        signed = certificate.with_suffix('.crt.new')
        request = certificate.with_suffix('.csr')
        openssl('x509', '-x509toreq', '-copy_extensions', 'copyall', '-in', certificate,
                '-signkey', certificate.with_suffix('.key'), '-out', request)
        openssl('x509', '-req', '-copy_extensions', 'copyall', '-in', request, '-CA', tls / 'ca.crt',
                '-CAkey', tls / 'ca.key', '-days', '30', '-extfile', extension, '-out', signed)
        request.unlink()
        shutil.copymode(certificate, signed)
        signed.replace(certificate)
    extension.unlink()
    # TS 33.310 clause 6.1a and 7.6: the CA's full CRL, revoking revoked-client.
    work = point / 'ca'
    work.mkdir()
    (work / 'index.txt').write_text('')
    (work / 'crlnumber').write_text('01\n')
    (work / 'openssl.cnf').write_text(
        f"[ca]\ndefault_ca = lab\n[lab]\ndatabase = {work / 'index.txt'}\ncrlnumber = {work / 'crlnumber'}\n"
        "default_md = sha256\ndefault_crl_days = 30\n"
    )
    authority = ['-config', work / 'openssl.cnf', '-keyfile', tls / 'ca.key', '-cert', tls / 'ca.crt']
    openssl('ca', *authority, '-revoke', tls / 'revoked-client.crt', '-crl_reason', 'keyCompromise')
    openssl('ca', *authority, '-gencrl', '-out', work / 'lab.pem')
    openssl('crl', '-in', work / 'lab.pem', '-outform', 'DER', '-out', point / 'lab.crl')
    files = fixture / 'generated/crl-file'
    files.mkdir(exist_ok=True)
    shutil.copyfile(work / 'lab.pem', files / 'client.pem')
    openssl('ca', *authority, '-revoke', tls / 'sip-core.crt', '-crl_reason', 'keyCompromise')
    openssl('ca', *authority, '-gencrl', '-out', files / 'sip-core-revoked.pem')
    for name in ('client.pem', 'sip-core-revoked.pem'):
        (files / name).chmod(0o644)
    files.chmod(0o755)
    shutil.rmtree(work)
    (point / 'lab.crl').chmod(0o644)
    point.chmod(0o755)
    server = compose['services']['mcptt-server']
    compose['services']['crl'] = {
        'image': 'openmcx-dev:0.6',
        'init': True,
        'entrypoint': ['python3', '-u', '-m', 'http.server', '8080', '--directory', '/crl'],
        'volumes': [{'type': 'bind', 'source': str(point), 'target': '/crl', 'read_only': True}],
        'networks': copy.deepcopy(server['networks']),
        'healthcheck': {'test': ['CMD', 'curl', '-sf', '-o', '/dev/null', 'http://127.0.0.1:8080/lab.crl'],
                        'interval': '2s', 'timeout': '3s', 'retries': 60, 'start_period': '2s'},
    }
    for name, service in compose['services'].items():
        if name != 'crl':
            service.setdefault('depends_on', {})['crl'] = {'condition': 'service_healthy'}
    client = fixture / 'generated/client-d.json'
    config = json.loads(client.read_text())
    config['tls']['crl_file'] = '/config/crl/client.pem'
    client.write_text(json.dumps(config, indent=2) + '\n')
    compose['services']['client-d']['volumes'].append(
        {'type': 'bind', 'source': str(files), 'target': '/config/crl', 'read_only': True}
    )


def rights_from_group_lists(fixture):
    """TS 24.379 clause 6.3.3.1.13 and TS 24.281 clause 6.3.3.1.12: an emergency group call, imminent peril call or emergency alert needs
    the right in the caller's user profile (TS 24.484) and the group document's action for the caller (TS 24.481);
    cancelling an alert or imminent peril needs the profile right. The labs name who may in the groups' priority
    policies (the action for each listed member); every user a list names gets the matching profile right, so a lab
    authorises exactly whom its lists name. An MCData group without transmit_members lets every member transmit
    (transmit_all, <mcdata-allow-transmit-data-in-this-group> for all members), as the labs expect."""
    site_file = fixture / 'generated/site.json'
    if not site_file.exists():
        return
    site = json.loads(site_file.read_text())
    rights = dict(emergency_users='emergency', imminent_users='imminent', imminent_cancel_users='imminent_cancel',
                  alert_users='alert', alert_cancel_users='alert_cancel', emergency_cancel_users='emergency_cancel')
    by_mcptt = {user['mcptt_id']: user for user in site['users']}
    by_mcvideo = {user.get('mcvideo_id'): user for user in site['users'] if user.get('mcvideo_id')}
    for group in site['groups']:
        for key, right in rights.items():
            for member in group.get('priority_policy', {}).get(key, []):
                if member in by_mcptt:
                    by_mcptt[member].setdefault('group_call', {})[right] = True
            for member in group.get('mcvideo', {}).get('priority_policy', {}).get(key, []):
                if member in by_mcvideo:
                    video = by_mcvideo[member].setdefault('mcvideo', {})
                    video.setdefault('group_call', {})[right] = True
        if 'mcdata' in group and 'transmit_members' not in group['mcdata']:
            group['mcdata']['transmit_all'] = True
    # <allow-adhoc-group-call-participation> (TS 24.379 clause 17.4.2.2.1 step 6): every user the labs may invite to
    # an ad hoc group call, unless a lab says otherwise.
    for user in site['users']:
        for policy in (user.get('adhoc_call'), user.get('mcvideo', {}).get('adhoc_call')):
            if isinstance(policy, dict):
                policy.setdefault('participation', True)
        user.setdefault('adhoc_call', {'allow': False, 'participation': True}).setdefault('participation', True)
    site_file.write_text(json.dumps(site, indent=2) + '\n')


def add_admin(fixture, compose, args):
    """MCX Admin manages the accounts.

    mcxadmin seeds its store from this site.json, in its own database on the lab's
    MySQL; IdMS and the CMS take accounts and user records from it; mcx-user-db
    follows the users file it writes. IdMS starts with verifiers of the lab users'
    passwords, so that the clients sign in as before; alice (client-a) is an
    administrator (config_management).

    Slice F1: the Credential Service (mcx-common role credentials) holds the SIP
    credentials of accounts it issues, in the SIP core's subscriber table, and moves
    them aside on suspension; mcxadmin issues activation URLs. client-e, in the
    profile "activation", is a client with local settings only: admin_scenario.py
    creates its user and starts it with an activation URL."""
    import base64
    import hashlib
    import secrets as admin_secrets

    gen = fixture / 'generated'
    site_path = gen / 'site.json'
    site = json.loads(site_path.read_text())
    site['users'][0]['config_management'] = True
    site['admin_accounts'] = dict(url='https://mcxadmin:8443', link_base_url=site['endpoints']['idms'])
    # Slice F2: the Credential Service certifies devices' keys with the system CA, whose
    # key only its container mounts.
    rpc_url = 'http://sip-core:5060/RPC' if args.debug_sip else 'https://sip-core:5061/RPC'
    site['credentials'] = dict(
        mysql_dsn_file='/config/credentials-dsn',
        issuer_cert_file='/config/tls/ca.crt',
        issuer_key_file='/config/issuer/ca.key',
        certificate_days=30,
        # The revocation list the SIP core reads, reloaded over its operator RPC.
        crl_file='/crl/devices.crl',
        sip_core_rpc=rpc_url,
        client_cert_file='/config/tls/credentials.crt',
        client_key_file='/config/tls/credentials.key',
        ca_file='/config/tls/ca.crt',
    )
    # Slice E1: the console signs administrators in at IdMS with the lab's OAuth client.
    console_callback = 'https://mcxadmin:8443/ui/callback'
    site['oauth_redirect_uris'] = [*site['oauth_redirect_uris'], console_callback]
    site_path.write_text(json.dumps(site, indent=2) + '\n')
    password, credentials_password = admin_secrets.token_hex(24), admin_secrets.token_hex(24)
    (gen / 'mcxadmin.sql').write_text(
        "CREATE DATABASE IF NOT EXISTS mcxadmin;\n"
        f"CREATE USER 'mcxadmin'@'%' IDENTIFIED BY '{password}';\n"
        "GRANT ALL ON mcxadmin.* TO 'mcxadmin'@'%';\n"
        "CREATE TABLE mcx.subscriber_suspended LIKE mcx.subscriber;\n"
        f"CREATE USER 'credentials'@'%' IDENTIFIED BY '{credentials_password}';\n"
        "GRANT SELECT, INSERT, UPDATE, DELETE ON mcx.subscriber TO 'credentials'@'%';\n"
        "GRANT SELECT, INSERT, UPDATE, DELETE ON mcx.subscriber_suspended TO 'credentials'@'%';\n"
        # TS 33.180 clause 6.2.1: the Credential Service issues no digest credential for an IMS AKA identity.
        "GRANT SELECT ON mcx.ims_subscription TO 'credentials'@'%';\n"
        "CREATE TABLE mcx.client_certificates (serial VARCHAR(64) PRIMARY KEY, username VARCHAR(64) NOT NULL, "
        "domain VARCHAR(64) NOT NULL, client_id VARCHAR(255) NOT NULL, not_after DATETIME NOT NULL, "
        "issued_at DATETIME NOT NULL, revoked_at DATETIME NULL, KEY (username, domain));\n"
        "GRANT SELECT, INSERT, UPDATE ON mcx.client_certificates TO 'credentials'@'%';\n"
    )
    (gen / 'mcxadmin.sql').chmod(0o644)  # read by the MySQL image's own user, as sip-db.sql
    (gen / 'credentials-dsn').write_text(f'credentials:{credentials_password}@tcp(sip-db:3306)/mcx\n')
    (gen / 'mcxadmin-dsn').write_text(f'mcxadmin:{password}@tcp(sip-db:3306)/mcxadmin?parseTime=true\n')
    (gen / 'server-secret').write_text(site['server_secret'] + '\n')
    client = json.loads((gen / 'client-a.json').read_text())
    activation = dict(
        base_url='https://mcxadmin:8443',
        ttl_seconds=3600,
        idms={field: client['oauth'][field] for field in ('issuer', 'client_id', 'redirect_uri')},
        sip_core_uri=client['sip']['core_uri'],
        credentials_url='https://credentials:8443',
        services=dict(mcptt=client['mcptt']['service_uri'], mcdata=client.get('mcdata', {}).get('service_uri', '')),
        # TS 24.484 clause 7.2.2.7: the URIs used to contact the GMS and CMS (item 4, through the HTTP proxy, as
        # provision.py gives them) and, apart, the XCAP root URIs the clients use as their gms and cms (items 7, 8).
        endpoints={
            **client['endpoints'],
            **{
                function: (f'https://{function}:8443' if 'http' in client else 'https://http-proxy:8443/' + function)
                for function in ('cms', 'gms')
            },
            # TS 24.484 clause 7.2.2.1 item 3 f): the KMS of the UE initial configuration, where the clients use one.
            **({'kms': client['security']['kms_uri']} if client.get('security', {}).get('kms_uri') else {}),
        },
        xcap_roots={function: client['endpoints'][function] for function in ('cms', 'gms')},
        trust_root_file='/config/tls/ca.crt',
        # TS 24.484 clause 7.2.2.1 item 3 c): the home HTTP proxy of the UE initial configuration (forward mode).
        **({'http_proxy': client['http']['proxy']} if 'proxy' in client.get('http', {}) else {}),
    )
    (gen / 'mcxadmin.json').write_text(
        json.dumps(
            dict(
                listen=':8443',
                domain=site['domain'],
                tls_cert='/config/tls/mcxadmin.crt',
                tls_key='/config/tls/mcxadmin.key',
                mysql_dsn_file='/config/mcxadmin-dsn',
                projections=dict(
                    userdb_file='/shared/userdb.json',
                    credentials_url='https://credentials:8443',
                    gms_url='https://gms:8443',
                ),
                idms=dict(
                    url=site['endpoints']['idms'],
                    client_id=site['server_client_id'],
                    secret_file='/config/server-secret',
                    ca_file='/config/tls/ca.crt',
                ),
                activation=activation,
                console=dict(
                    authorize_url=site['endpoints']['idms'] + '/authorize',
                    client_id=site['oauth_client_id'],
                    redirect_uri=console_callback,
                ),
                status=dict(services=status_probes(gen, site, args), sip_core_rpc=rpc_url),
            ),
            indent=2,
        )
        + '\n'
    )
    # client-e: the local settings of a device (its ports, paths and TLS files), no
    # identity; activation fills in the rest and marks the file, which is writable.
    device = json.loads((gen / 'client-c.json').read_text().replace('client-c', 'client-e'))
    for key in ('oauth', 'mcdata', 'msgstore', 'endpoints'):
        device.pop(key, None)
    for key in ('core_uri', 'identity', 'username', 'password'):
        device['sip'].pop(key, None)
    device['mcptt'] = {
        field: item
        for field, item in device['mcptt'].items()
        if field not in ('user_id', 'client_id', 'service_uri', 'group_id')
    }
    # No device certificate: activation makes a key and the Credential Service certifies
    # it (slice F2); only the system CA is local.
    device['tls'] = {'ca_file': device['tls']['ca_file']}
    activate = gen / 'activate-e'
    activate.mkdir()
    (activate / 'client-e.json').write_text(json.dumps(device, indent=2) + '\n')
    # The SIP core refuses SDP whose address is not the sender's (TS 24.229 clause 5.2.7.2),
    # so the MCPTT server accepts the address of a user its configuration names no
    # device for, such as erin, whom admin_scenario.py creates at runtime.
    server_file = gen / 'mcptt-server.json'
    server = json.loads(server_file.read_text())
    server['sip']['core_checks_media_address'] = True
    server_file.write_text(json.dumps(server, indent=2) + '\n')
    # A copy of the local settings, for activating the device again (ADM-09).
    (activate / 'device.json').write_text(json.dumps(device, indent=2) + '\n')
    for name in ('client-e.json', 'device.json'):
        (activate / name).chmod(0o666)
    activate.chmod(0o777)

    # IdMS's credential file: PBKDF2-HMAC-SHA256 verifiers in its own format
    # (services/internal/common/idms_accounts.go), of the passwords the clients use.
    # ------------------------------------------------------------------------------
    def verifier(secret):
        """An IdMS verifier of secret: PBKDF2-HMAC-SHA256, 600000 iterations, random 16-byte salt."""
        salt = admin_secrets.token_bytes(16)
        key = hashlib.pbkdf2_hmac('sha256', secret.encode(), salt, 600000, 32)
        b64 = lambda raw: base64.b64encode(raw).decode().rstrip('=')
        return f'$pbkdf2-sha256$600000${b64(salt)}${b64(key)}'

    data = gen / 'idms-data'
    data.mkdir()
    (data / 'idms-credentials.json').write_text(
        json.dumps(dict(verifiers={user['username']: verifier(user['password']) for user in site['users']}, links={}))
        + '\n'
    )
    data.chmod(0o777)
    (data / 'idms-credentials.json').chmod(0o666)
    services = compose['services']
    # The SIP core checks clients' SDP addresses (route[CLIENT_SDP_ADDRESS]), which the
    # MCPTT server's core_checks_media_address relies on for users created in MCX Admin.
    core = services['sip-core']
    command = core.get('command') or ['-DD', '-E', '-f', '/config/kamailio.cfg']
    at = command.index('-f')
    # CORE_RPC: MCX Admin reads the registrations for its dashboard, and the Credential
    # Service reloads TLS after a new revocation list (event_route[xhttp:request]).
    core['command'] = command[:at] + ['-A', 'CLIENT_SDP_CHECK', '-A', 'CORE_RPC'] + command[at:]
    bind = lambda source, target, read_only=True: dict(
        type='bind', source=str(source), target=target, read_only=read_only
    )
    shared = dict(type='volume', source='userdb', target='/shared')
    compose['volumes']['userdb'] = dict(name=args.project + '_userdb')
    services['sip-db']['volumes'].append(bind(gen / 'mcxadmin.sql', '/docker-entrypoint-initdb.d/02-mcxadmin.sql'))
    services['mcxadmin'] = dict(
        image=args.admin_image,
        command=['--config', '/config/mcxadmin.json', '--seed', '/config/site.json'],
        volumes=[
            bind(gen / 'site.json', '/config/site.json'),
            bind(gen / 'mcxadmin.json', '/config/mcxadmin.json'),
            bind(gen / 'mcxadmin-dsn', '/config/mcxadmin-dsn'),
            bind(gen / 'server-secret', '/config/server-secret'),
            bind(gen / 'tls/ca.crt', '/config/tls/ca.crt'),
            bind(gen / 'tls/mcxadmin.crt', '/config/tls/mcxadmin.crt'),
            bind(gen / 'tls/mcxadmin.key', '/config/tls/mcxadmin.key'),
            shared,
        ],
        networks=copy.deepcopy(services['cms']['networks']),
        depends_on={'sip-db': {'condition': 'service_healthy'}},
        healthcheck=dict(
            test=[
                'CMD',
                'curl',
                '--fail',
                '--silent',
                '--cacert',
                '/config/tls/ca.crt',
                'https://mcxadmin:8443/healthz',
            ],
            interval='2s',
            timeout='3s',
            retries=60,
        ),
    )
    credentials = json.loads(
        json.dumps(copy.deepcopy(services['cms']))
        .replace('/cms.', '/credentials.')
        .replace('https://cms:', 'https://credentials:')
    )
    credentials['command'][credentials['command'].index('--role') + 1] = 'credentials'
    credentials['volumes'] = [item for item in credentials['volumes'] if item.get('target') != '/data'] + [
        bind(gen / 'credentials-dsn', '/config/credentials-dsn'),
        bind(gen / 'issuer', '/config/issuer'),
    ]
    # The revocation list: an empty one signed by the CA to start with (the SIP core reads it
    # at start), then the Credential Service's; shared, written by that service only.
    crl = gen / 'crl'
    crl.mkdir(exist_ok=True)
    (crl / 'index.txt').write_text('')
    (crl / 'crlnumber').write_text('01\n')
    (crl / 'openssl.cnf').write_text(
        f"[ca]\ndefault_ca = lab\n[lab]\ndatabase = {crl / 'index.txt'}\ncrlnumber = {crl / 'crlnumber'}\n"
        "default_md = sha256\ndefault_crl_days = 30\n"
    )
    subprocess.run(
        [
            'openssl',
            'ca',
            '-gencrl',
            '-config',
            str(crl / 'openssl.cnf'),
            '-keyfile',
            str(gen / 'tls/ca.key'),
            '-cert',
            str(gen / 'tls/ca.crt'),
            '-out',
            str(crl / 'devices.crl'),
        ],
        check=True,
        capture_output=True,
    )
    for filename in ('index.txt', 'crlnumber', 'openssl.cnf', 'index.txt.attr', 'crlnumber.old'):
        (crl / filename).unlink(missing_ok=True)
    (crl / 'devices.crl').chmod(0o666)
    crl.chmod(0o777)
    credentials['volumes'].append(bind(crl, '/crl', read_only=False))
    services['sip-core']['volumes'].append(bind(crl, '/crl'))
    if not args.debug_sip:
        # The SIP core refuses a revoked device certificate at the TLS handshake.
        tls_cfg = gen / 'tls.cfg'
        tls_cfg.write_text(
            tls_cfg.read_text().replace('[server:default]\n', '[server:default]\ncrl = /crl/devices.crl\n', 1)
        )
    issuer = gen / 'issuer'
    issuer.mkdir(exist_ok=True)
    shutil.copyfile(gen / 'tls/ca.key', issuer / 'ca.key')
    (issuer / 'ca.key').chmod(0o644)  # read by the service's own user in its container; the lab's CA key
    issuer.chmod(0o755)
    credentials['tmpfs'] = [*credentials.get('tmpfs', []), '/data']
    credentials['depends_on'] = {'sip-db': {'condition': 'service_healthy'}}
    services['credentials'] = credentials
    services['mcxadmin']['depends_on']['credentials'] = {'condition': 'service_healthy'}
    services['mcxadmin']['depends_on']['gms'] = {'condition': 'service_healthy'}
    # The services that read users from MCX Admin in admin mode reach it over TLS.
    for name in ('idms', 'cms', 'credentials', 'gms', 'kms', 'lms'):
        if '--ca-file' not in services[name]['command']:
            services[name]['command'] += ['--ca-file', '/config/tls/ca.crt']
    # client-e starts only when admin_scenario.py has written its activation URL.
    client_e = json.loads(json.dumps(copy.deepcopy(services['client-c'])).replace('client-c', 'client-e'))
    client_e['volumes'] = [
        item
        for item in client_e['volumes']
        if item.get('target') not in ('/config/client-e.json', '/config/tls/client-e.crt', '/config/tls/client-e.key')
    ] + [bind(activate, '/config/activate', read_only=False)]
    client_e['entrypoint'] = [
        'sh',
        '-c',
        'exec /usr/local/bin/mcx-client "$@" --activate "$(cat /config/activate/url)" '
        '--password-file /config/activate/password',
        'mcx-client',
    ]
    client_e['command'] = [
        ('/config/activate/client-e.json' if argument == '/config/client-e.json' else argument)
        for argument in client_e['command']
    ]
    client_e['profiles'] = ['activation']
    client_e['depends_on'] = {'mcxadmin': {'condition': 'service_healthy'}}
    services['client-e'] = client_e
    services['idms']['volumes'] = [item for item in services['idms']['volumes'] if item.get('target') != '/data'] + [
        bind(data, '/data', read_only=False)
    ]
    userdb = services['mcx-user-db']
    userdb['command'] = [
        '--config',
        '/shared/userdb.json',
        '--diameter-config',
        '/config/diameter-user-db.conf',
        '--watch',
    ]
    userdb['volumes'].append(dict(shared, read_only=True))
    userdb.setdefault('depends_on', {})['mcxadmin'] = {'condition': 'service_healthy'}


# ------------------------------------------------------------------------------
# The OIDC scopes of TS 33.180 table B.4.2.2-1 OpenMCS serves.
MC_SCOPES = [
    f'3gpp:mc:{scope}'
    for scope in (
        'ptt_service', 'video_service', 'data_service',
        'ptt_key_management_service', 'video_key_management_service', 'data_key_management_service',
        'ptt_config_management_service', 'video_config_management_service', 'data_config_management_service',
        'ptt_group_management_service', 'video_group_management_service', 'data_group_management_service',
        'location_management_service',
    )
]


# ------------------------------------------------------------------------------
def key_client(site, identity):
    """The key management client (TS 33.180 clause 5.3.3) of the server keyed as identity, from site.json: its OAuth
    client ID, secret and key management scope."""
    entry = next(client for client in site['key_clients'] if client['identity'] == identity)
    return dict(client_id=entry['client_id'], secret=entry['secret'], scope=entry['scope'])


# ------------------------------------------------------------------------------
def add_keycloak(fixture, compose, args):
    """Keycloak (args.keycloak, an image) as the lab's IdMS instead of OpenMCS's. It answers at the same address (the service "idms", https://idms:8443) with its own paths, the
    realm "openmcx" (issuer https://idms:8443/realms/openmcx), and signs with the lab's IdMS key, which the common
    services verify with. The realm holds the users, with their MC service IDs as attributes; the client of
    oauth_client_id (public, PKCE S256, the lab's redirect URIs) and its mappers give the tokens the claims of
    TS 33.180 annex B.2: mcptt_id, mcdata_id, mcvideo_id, and in the access token the MC servers' audience
    (server_client_id) and client_id; the MC scopes are client scopes. Keycloak's own login page signs users in:
    the clients have no password and keep a refresh token in /refresh (generated/refresh), which
    tools/keycloak-sign-in.py obtains for them before they start."""
    gen = fixture / 'generated'
    site_path = gen / 'site.json'
    site = json.loads(site_path.read_text())
    issuer = 'https://idms:8443/realms/openmcx'
    client_id, audience = site['oauth_client_id'], site['server_client_id']

    def mapper(name, kind, config, access=True, id_token=True):
        """A protocol mapper of the client, its claim in the access token and the ID token as asked."""
        flags = {'access.token.claim': str(access).lower(), 'id.token.claim': str(id_token).lower(),
                 'introspection.token.claim': 'true', 'userinfo.token.claim': 'false'}
        return dict(name=name, protocol='openid-connect', protocolMapper=kind, config={**flags, **config})

    def attribute(claim):
        """A user attribute as the claim of the same name, in both tokens."""
        config = {'user.attribute': claim, 'claim.name': claim, 'jsonType.label': 'String'}
        return mapper(claim, 'oidc-usermodel-attribute-mapper', config)

    realm = dict(
        realm='openmcx',
        enabled=True,
        sslRequired='external',
        accessTokenLifespan=site['token_ttl_seconds'],
        ssoSessionIdleTimeout=36000,
        ssoSessionMaxLifespan=36000,
        clientScopes=[
            dict(name=scope, protocol='openid-connect',
                 attributes={'include.in.token.scope': 'true', 'display.on.consent.screen': 'false'})
            for scope in MC_SCOPES
        ],
        clients=[
            dict(
                clientId=client_id,
                enabled=True,
                publicClient=True,
                standardFlowEnabled=True,
                directAccessGrantsEnabled=False,
                implicitFlowEnabled=False,
                redirectUris=site['oauth_redirect_uris'],
                attributes={'pkce.code.challenge.method': 'S256', 'post.logout.redirect.uris': '+'},
                defaultClientScopes=[],
                optionalClientScopes=MC_SCOPES,
                protocolMappers=[
                    mapper('sub', 'oidc-sub-mapper', {}),
                    attribute('mcptt_id'),
                    attribute('mcdata_id'),
                    attribute('mcvideo_id'),
                    mapper(
                        'MC servers', 'oidc-audience-mapper', {'included.custom.audience': audience}, id_token=False
                    ),
                    mapper('client_id', 'oidc-hardcoded-claim-mapper',
                           {'claim.name': 'client_id', 'claim.value': client_id, 'jsonType.label': 'String'},
                           id_token=False),
                ],
            )
        ],
        users=[
            dict(
                username=user['username'],
                enabled=True,
                email=f"{user['username']}@{site['domain']}",
                emailVerified=True,
                firstName=user['username'],
                lastName='lab',
                credentials=[dict(type='password', value=user['password'], temporary=False)],
                attributes={
                    claim: [user[claim]] for claim in ('mcptt_id', 'mcdata_id', 'mcvideo_id') if user.get(claim)
                },
            )
            for user in site['users']
        ],
        components={
            # The lab's IdMS key signs the tokens (RS256); Keycloak adds its own key for its HS512 tokens.
            'org.keycloak.keys.KeyProvider': [
                dict(name='openmcx', providerId='rsa', subComponents={},
                     config=dict(priority=['200'], enabled=['true'], active=['true'], algorithm=['RS256'],
                                 privateKey=[(gen / 'oidc-private.pem').read_text()]))
            ],
            # The MC service IDs are attributes of their own, outside Keycloak's user profile.
            'org.keycloak.userprofile.UserProfileProvider': [
                dict(providerId='declarative-user-profile', subComponents={},
                     config={'kc.user.profile.config': [json.dumps(dict(
                         unmanagedAttributePolicy='ENABLED',
                         attributes=[
                             dict(name=name, displayName=name,
                                  permissions=dict(view=['admin', 'user'], edit=['admin']), multivalued=False)
                             for name in ('username', 'email', 'firstName', 'lastName')
                         ]))]})
            ],
        },
    )
    if args.protected:
        # TS 33.180 clause 5.3.3: the key management clients of the MC servers and the GMS, confidential clients
        # with a service account (RFC 6749 section 4.4); their tokens name the keyed identity as subject (the realm
        # adds no sub of its own without the basic scope), the MC servers' audience and the client ID.
        realm['clients'] += [
            dict(
                clientId=entry['client_id'],
                enabled=True,
                publicClient=False,
                clientAuthenticatorType='client-secret',
                secret=entry['secret'],
                serviceAccountsEnabled=True,
                standardFlowEnabled=False,
                directAccessGrantsEnabled=False,
                implicitFlowEnabled=False,
                defaultClientScopes=[entry['scope']],
                optionalClientScopes=[],
                protocolMappers=[
                    mapper('sub', 'oidc-hardcoded-claim-mapper',
                           {'claim.name': 'sub', 'claim.value': entry['identity'], 'jsonType.label': 'String'},
                           id_token=False),
                    mapper('MC servers', 'oidc-audience-mapper', {'included.custom.audience': audience},
                           id_token=False),
                    mapper('client_id', 'oidc-hardcoded-claim-mapper',
                           {'claim.name': 'client_id', 'claim.value': entry['client_id'], 'jsonType.label': 'String'},
                           id_token=False),
                ],
            )
            for entry in site['key_clients']
        ]
    keycloak = gen / 'keycloak'
    keycloak.mkdir()
    (keycloak / 'openmcx.json').write_text(json.dumps(realm, indent=2) + '\n')
    (keycloak / 'openmcx.json').chmod(0o644)  # read by Keycloak's own user in its container
    keycloak.chmod(0o755)
    refresh = gen / 'refresh'
    refresh.mkdir()
    refresh.chmod(0o777)  # the clients' own users write their refresh tokens

    site['issuer'] = issuer
    site_path.write_text(json.dumps(site, indent=2) + '\n')
    for path in gen.glob('*.json'):
        cfg = json.loads(path.read_text())
        if not isinstance(cfg, dict):
            continue
        if 'common' in cfg:
            # TS 33.180 annex B.11.2: the MC servers check the tokens of Keycloak's issuer.
            cfg['common']['issuer'] = issuer
        elif 'oauth' in cfg:
            cfg['oauth']['issuer'] = issuer
            # Another IdMS: its endpoints come from its discovery document (no configured <idms-auth-endpoint>,
            # <idms-token-endpoint> or JWKS URI of the lab IdMS).
            for key in ('idms_auth_endpoint', 'idms_token_endpoint', 'jwks_uri'):
                cfg['oauth'].pop(key, None)
            for key in ('username', 'password'):
                cfg['oauth'].pop(key, None)
            cfg['oauth']['refresh_token_file'] = f'/refresh/{path.stem}.json'
        else:
            continue
        path.write_text(json.dumps(cfg, indent=2) + '\n')

    def bind(source, target, read_only=True):
        """A bind mount of the fixture."""
        return dict(type='bind', source=str(source), target=target, read_only=read_only)

    services = compose['services']
    services['idms'] = dict(
        image=args.keycloak,
        command=[
            'start', '--import-realm', '--hostname=https://idms:8443', '--https-port=8443', '--http-enabled=false',
            '--https-certificate-file=/opt/keycloak/conf/idms.crt',
            '--https-certificate-key-file=/opt/keycloak/conf/idms.key', '--health-enabled=true',
        ],
        volumes=[
            bind(gen / 'tls/idms.crt', '/opt/keycloak/conf/idms.crt'),
            bind(gen / 'tls/idms.key', '/opt/keycloak/conf/idms.key'),
            bind(keycloak / 'openmcx.json', '/opt/keycloak/data/import/openmcx.json'),
        ],
        networks=copy.deepcopy(services['idms']['networks']),
        # Keycloak opens its management port (health) once the realm is imported.
        healthcheck=dict(
            test=['CMD-SHELL', 'exec 3<>/dev/tcp/127.0.0.1/9000'], interval='3s', timeout='3s', retries=100
        ),
    )
    compose['volumes'].pop('idms', None)
    for name, service in services.items():
        if name.startswith('client-'):
            service['volumes'].append(bind(refresh, '/refresh', read_only=False))


# ------------------------------------------------------------------------------
TRANSPORT_KEY_ROLES = {'client-a': ('trk', 'ink'), 'client-b': ('trk',)}


def add_transport_keys(fixture, site_path, users, roles=TRANSPORT_KEY_ROLES, mcptt_only=False):
    """TS 33.180 clause 5.3.2: the TrK and InK pre-provisioned to the KM clients of client-a (both: the InK signs) and
    client-b (a TrK only: it signs and wraps, annexes D.2.2 and D.3.1), and shared with the KMS (security.transport_keys
    of both sides, mcx::transport::load: owner-only files with the hexadecimal key, 32-bit identifiers). Each MC
    service user ID the role's client is configured with (MCPTT, MCData, MCVideo) gets its own keys, as the clients
    look them up per MC service user ID; with mcptt_only, only the MCPTT ID. The KMS's request time window
    (annex D.2.2, "e.g. 5 seconds", left to the KMS) is the lab's 30 s."""
    import secrets as transport_random

    directory = fixture / 'generated/transport-keys'
    directory.mkdir(mode=0o700, exist_ok=True)
    site = json.loads(site_path.read_text())
    site.setdefault('security', {})['transport_keys'] = {}
    site['security']['kms_request_window_seconds'] = 30
    for role, kinds in roles.items():
        client_path = fixture / f'generated/{role}.json'
        cfg = json.loads(client_path.read_text())
        ids = [('', users[role])] + (
            []
            if mcptt_only
            else [(f'-{service}', cfg[service]['user_id']) for service in ('mcdata', 'mcvideo') if cfg.get(service, {}).get('user_id')]
        )
        cfg.setdefault('security', {})['transport_keys'] = {}
        for suffix, identity in ids:
            entry = {}
            for kind in kinds:
                name = f'{role}-{kind}{suffix}'
                path = directory / name
                path.write_text(transport_random.token_hex(32) + '\n')
                path.chmod(0o600)
                entry[kind] = dict(file=f'/config/transport-keys/{name}', id=transport_random.randbits(32))
            site['security']['transport_keys'][identity] = entry
            cfg['security']['transport_keys'][identity] = entry
        client_path.write_text(json.dumps(cfg, indent=2) + '\n')
    site_path.write_text(json.dumps(site, indent=2) + '\n')


def transport_key_roles(args):
    """The roles --transport-key-role names (ROLE=trk or ROLE=trk+ink, repeated), or by default TRANSPORT_KEY_ROLES."""
    if not args.transport_key_role:
        return TRANSPORT_KEY_ROLES
    roles = {}
    for item in args.transport_key_role:
        role, _, kinds = item.partition('=')
        kinds = tuple(kinds.split('+'))
        if role not in ('client-a', 'client-b', 'client-c', 'client-d') or not kinds or set(kinds) - {'trk', 'ink'}:
            raise SystemExit(f'--transport-key-role {item!r}: ROLE=trk or ROLE=trk+ink, ROLE one of client-a..client-d')
        roles[role] = kinds
    return roles


def mount_transport_keys(compose, fixture, roles=TRANSPORT_KEY_ROLES):
    """The key files of add_transport_keys: all of them in the KMS, each client's own (ROLE-KIND[-SERVICE]) in its
    container."""
    directory = fixture / 'generated/transport-keys'
    compose['services']['kms']['volumes'].append(
        dict(type='bind', source=str(directory), target='/config/transport-keys', read_only=True))
    for role, kinds in roles.items():
        for kind in kinds:
            for path in (directory / f'{role}-{kind}{suffix}' for suffix in ('', '-mcdata', '-mcvideo')):
                if not path.exists():
                    continue
                compose['services'][role]['volumes'].append(
                    dict(type='bind', source=str(path), target=f'/config/transport-keys/{path.name}', read_only=True))


# ------------------------------------------------------------------------------
def add_pcscf(compose, args, roles):
    """IMS AKA (TS 33.203 clauses 6 and 7, TS 24.229 clause 5.2.2): the P-CSCF pcscf (docker/pcscf.cfg, the SIP
    core's Kamailio image) in front of the SIP core, and the clients of roles, which register through it. The
    P-CSCF and those clients set up IPsec security associations in their own network namespaces, so they need
    NET_ADMIN; the host must provide the xfrm_user, esp4, authenc, hmac(sha1) and cbc(aes) kernel modules. The
    P-CSCF binds the associations to its container address (PCSCF_IP)."""
    core = compose['services']['sip-core']
    generated = ROOT / 'config/generated'
    mounts = [('pcscf.cfg', '/config/pcscf.cfg'), ('tls/ca.crt', '/config/tls/ca.crt'),
              ('tls/pcscf.crt', '/config/tls/pcscf.crt'), ('tls/pcscf.key', '/config/tls/pcscf.key')]
    if not args.debug_sip:
        mounts.append(('pcscf-tls.cfg', '/config/pcscf-tls.cfg'))
    defines = '-A SIP_DEBUG_NO_TLS ' if args.debug_sip else ''
    compose['services']['pcscf'] = {
        'image': core['image'],
        'cap_add': ['NET_ADMIN'],
        'depends_on': {'sip-core': {'condition': 'service_healthy'}},
        'entrypoint': ['/bin/sh', '-c'],
        'command': [
            'PCSCF_IP="$${PCSCF_IP:-$$(hostname -i | cut -d " " -f 1)}" exec /opt/kamailio/sbin/kamailio -DD -E '
            + defines + '-f /config/pcscf.cfg'
        ],
        'volumes': [dict(type='bind', source=str(generated / source), target=target, read_only=True)
                    for source, target in mounts],
        'networks': copy.deepcopy(core['networks']),
        'healthcheck': {**core['healthcheck'], 'test': ['CMD-SHELL', 'nc -z 127.0.0.1 5060']},
    }
    for role in roles:
        client = compose['services'][role]
        client.setdefault('cap_add', []).append('NET_ADMIN')
        client['depends_on']['pcscf'] = {'condition': 'service_healthy'}


# ------------------------------------------------------------------------------
def main():
    """Parse the command line, provision the lab, apply the flags and write compose.json."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, default=ROOT / 'artifacts/prearranged-lab')
    parser.add_argument('--input', type=Path, default=ROOT / 'config/lab.json')
    parser.add_argument('--project', default='openmcx-prearranged')
    parser.add_argument('--debug-sip', action='store_true')
    parser.add_argument('--log-level', choices=['info', 'debug'], default='info',
                        help='debug: the servers and clients log every SIP message, the common services every HTTP '
                        'request (log_level in their configurations)')
    parser.add_argument('--tls-keylog', action='store_true',
                        help='troubleshooting only: the SIP core writes its TLS session secrets to '
                        '/tmp/kamailio-tls-keylog.txt, so a capture can be decrypted')
    parser.add_argument('--floor-queue', action='store_true')
    parser.add_argument(
        '--grant-in-answer',
        action='store_true',
        help='the MCPTT server grants an implicit floor request by "mc_granted" in the 200 (OK) when the floor is free '
        '(mcptt.implicit_grant_in_answer, TS 24.380 clause 14.3.4) and the clients offer "mc_granted" with it '
        '(their mcptt.offer_granted, clause 14.2.4)',
    )
    parser.add_argument(
        '--adhoc-auto-commencement',
        action='store_true',
        help='the MCPTT server commences an ad hoc group call automatically by local policy, whatever the member\'s '
        'Answer-Mode Indication (mcptt.adhoc_call.auto_commencement, TS 24.379 clause 17.3.2.1.2 step 7 ii)',
    )
    parser.add_argument(
        '--no-offer-floor-ssrc',
        action='store_true',
        help='the MCPTT server offers its media plane control channel without "mc_floor_ssrc" (mcptt.offer_floor_ssrc: '
        'false; TS 24.380 clause 14.2.7: only with multiplexing), so the clients it invites answer without it '
        '(clause 14.3.8) and send floor control with their own SSRC',
    )
    parser.add_argument(
        '--media-latching',
        action='store_true',
        help='the MCPTT server latches to the source of its clients\' media and floor control (media.latching, RFC '
        '4961), for clients behind a NAT',
    )
    parser.add_argument(
        '--unreachable-client',
        action='store_true',
        help='client-b offers and answers with a media address it cannot be reached at (media.advertise 192.0.2.10, '
        'RFC 5737), as behind a NAT, and sends keepalives (media.nat_keepalive_s, RFC 6263)',
    )
    parser.add_argument(
        '--media-netem',
        action='store_true',
        help='for media_netem_scenario.py: client-c does not reorder received speech nor conceal its losses '
        '(media.reorder_ms 0), as the reference beside client-b, which does',
    )
    parser.add_argument(
        '--multicast',
        action='store_true',
        help='MBMS delivery of group call media over a pre-activated bearer (TS 24.380 clause 10): client-d outside',
    )
    parser.add_argument(
        '--mbs',
        action='store_true',
        help='with --multicast: the bearers are 5G MBS sessions (TS 24.379 clause 14B, TS 24.380 clause 10B)',
    )
    parser.add_argument(
        '--srsran',
        action='store_true',
        help='with --multicast: the MBMS bearers go over srsRAN 4G eMBMS (an eNodeB and a UE over ZeroMQ per client) '
        'instead of the lab network',
    )
    parser.add_argument(
        '--srsran-image',
        default='docker.io/openmcx/openmcx-srsran:23.11',
        help='image of docker/srsran for --srsran (Docker Hub; a local build of docker/srsran can be given instead)',
    )
    parser.add_argument('--priority', action='store_true')
    parser.add_argument('--protected', action='store_true')
    parser.add_argument(
        '--transport-keys',
        action='store_true',
        help='TS 33.180 clause 5.3.2: client-a gets an InK and a TrK, client-b a TrK only, shared with the KMS (signed '
        'KMS requests and responses, key sets wrapped under the TrK); requires --protected',
    )
    parser.add_argument(
        '--transport-keys-mcptt-only',
        action='store_true',
        help='with --transport-keys: only the MCPTT IDs get transport keys, not the MCData and MCVideo IDs (the KMS '
        'init for the token\'s user is signed, the KeyProvision of the other MC service user IDs is not)',
    )
    parser.add_argument(
        '--transport-key-role',
        action='append',
        default=[],
        help='with --transport-keys: the roles that get transport keys instead of the default ones, as ROLE=trk or '
        'ROLE=trk+ink (repeatable; e.g. client-d=trk+ink for the IMS AKA client of the IP-only test 5.1 tutorial)',
    )
    parser.add_argument(
        '--xml-protection',
        action='store_true',
        help='With --protected: MCPTT XML confidentiality protection (TS 24.379 6.6.2)',
    )
    parser.add_argument(
        '--integrity-protection',
        action='store_true',
        help='With --protected: MCPTT XML integrity protection (TS 24.379 6.6.3)',
    )
    parser.add_argument(
        '--group-keys-expires',
        type=int,
        help='Test aid: the Expires (seconds) of the clients\' GKTP subscriptions, so that they refresh during a scenario',
    )
    parser.add_argument(
        '--documents-on-notify',
        action='store_true',
        help='The clients read their MCPTT documents on the subscription NOTIFYs (mcptt.documents_on_notify), the '
        'configuration subscription before the service authorisation (TS 37.579-1 order)',
    )
    parser.add_argument(
        '--protection-documents-only',
        action='store_true',
        help='Test aid: remove the local confidentiality_protection and integrity_protection switches from every '
        'configuration once the service configuration documents are written, so that only the documents decide',
    )
    parser.add_argument(
        '--http-proxy-mode',
        choices=('path', 'forward'),
        default='path',
        help='forward: the clients name every server by its own URI and send their HTTP requests (but the IdMS\'s and '
        'the KMS\'s) through the home HTTP proxy in absolute-form (TS 24.482 annex A.2.1.2), as MCX Admin\'s '
        '<http-proxy> says; path (default): the servers at path prefixes of the proxy',
    )
    parser.add_argument(
        '--gms-user',
        help='A GMS-URI apart from the MCPTT PSI: sip:<GMS_USER>@<domain>, routed by the SIP core to the MCPTT server '
        '(TS 24.481 clause 6.3.13.2.1 step b); the clients subscribe to group documents and group keys there',
    )
    parser.add_argument(
        '--xml-only',
        action='store_true',
        help='Test aid, with --protected and --xml-protection or --integrity-protection: XML protection without media '
        'and floor protection (protect_media and protect_floor false), so the CSK serves the XML protection alone',
    )
    parser.add_argument(
        '--mcdata-adhoc-security',
        action='store_true',
        help='With --protected and --mcdata: a preconfigured group whose GMK protects the payloads of MCData ad hoc '
        'groups end to end (TS 24.282 clause 24.1; server mcdata.adhoc.security_groups, client '
        'mcdata.adhoc_security_groups)',
    )
    parser.add_argument(
        '--mcdata-clear-signalling',
        action='store_true',
        help='Test aid, with --protected and --mcdata: MCData signalling, XML confidentiality and integrity protection '
        'off (a mixed configuration with MCPTT XML protection on)',
    )
    parser.add_argument(
        '--kms-unreachable',
        metavar='ROLE',
        help='Test aid, with --protected: this client is configured with a KMS that cannot be reached',
    )
    parser.add_argument(
        '--private-call',
        action='store_true',
        help='Provision differentiated private-call profile policies; with --protected, '
        'private calls carry an end-to-end PCK (TS 33.180 7.2)',
    )
    parser.add_argument(
        '--private-refresh',
        action='store_true',
        help='With --private-call, use a 70 s private call timer so a call outlasts the SIP refresh point',
    )
    parser.add_argument(
        '--manual-only-caller',
        action='store_true',
        help='With --private-call, client-d may make private calls with manual commencement only',
    )
    parser.add_argument(
        '--pre-established',
        action='store_true',
        help='The MCPTT server allows pre-established sessions (TS 24.379 clause 8; mcptt.resource_sharing "rx")',
    )
    parser.add_argument(
        '--mcdata-pre-established',
        action='store_true',
        help='With --mcdata, the MCData server allows pre-established sessions (TS 24.282 clause 18.3; '
        'mcdata.resource_sharing "rx")',
    )
    parser.add_argument(
        '--broadcast', action='store_true', help='Restrict broadcast group call initiation to client-a and client-b'
    )
    parser.add_argument(
        '--multi-talker',
        nargs='?',
        const='new',
        metavar='GROUP',
        help='a multi-talker group (TS 24.481 <multi-talker-control>, 4 talkers, mixed in the UE): without GROUP a new '
        'group <group>-multitalker of client-a to client-d, with GROUP that group of the lab',
    )
    parser.add_argument(
        '--regroup',
        action='store_true',
        help='Add a preconfigured group and two constituent groups for regroup (TS 24.379 clause 16)',
    )
    parser.add_argument(
        '--temporary-merge',
        action='store_true',
        help='With --regroup: a second controlling MCPTT server, mcptt-south, controls the group south, so that a call '
        'on a temporary group of north and south reaches south through its non-controlling function (TS 24.379 clause '
        '10.1.1.4.1.2)',
    )
    parser.add_argument(
        '--mcvideo-temporary-merge',
        action='store_true',
        help='With --mcvideo and --regroup: north and south are MCVideo groups too and a second controlling MCVideo '
        'server, mcvideo-south, controls south, so that an MCVideo call on a temporary group of north and south '
        'reaches south through its non-controlling function (TS 24.281 clause 9.2.1.4.1.2)',
    )
    parser.add_argument(
        '--remote-affiliation',
        action='store_true',
        help='client-a may determine and change other users\' affiliation (TS 24.379 clauses 9.2.2.2.4, 9.2.2.2.8)',
    )
    parser.add_argument(
        '--chat', action='store_true', help='Add a four-member chat group (max 3 participants, 20 s inactivity)'
    )
    parser.add_argument(
        '--chat-protected-floor',
        action='store_true',
        help="With --chat and --protected: the chat group's media under its GMK and floor control under the CSK",
    )
    parser.add_argument(
        '--adhoc',
        action='store_true',
        help='Enable ad hoc group calls (max 3 invitees, 5 s setup, 30 s call timer); client-d not authorised',
    )
    parser.add_argument(
        '--private-services',
        action='store_true',
        help='With --private-call, add call-back, remote-call, transfer and forwarding permissions',
    )
    parser.add_argument(
        '--enforce-profile',
        action='append',
        default=[],
        metavar='ROLE',
        help='Let this client (e.g. client-b) check its own user profiles before a request (repeatable)',
    )
    parser.add_argument('--mcdata', action='store_true', help='Provision differentiated MCData rulesets and SDS groups')
    parser.add_argument(
        '--register-auth',
        action='store_true',
        help='The four clients authorise in their REGISTER (TS 24.379 clause 7.2.1, a third-party REGISTER to the server)',
    )
    parser.add_argument(
        '--no-client-certificates',
        action='store_true',
        help='TS 33.203 clause O.2.1: the SIP core asks the clients for no certificate ("sip_core": '
        '{"client_certificates": "none"}); they reach it as sip-core.<domain>, the servers as sip-core',
    )
    parser.add_argument(
        '--admission-groups',
        action='store_true',
        help='Add groups refusing a group call: disabled (115), initiation (119), join (121), required member (112)',
    )
    parser.add_argument(
        '--acknowledged-groups',
        action='store_true',
        help='Add two groups with a required member (client-b) and timer TNG1 of 4 s: -ackproceed and -ackabandon',
    )
    parser.add_argument(
        '--mcvideo',
        action='store_true',
        help='Add mcvideo-server: openmcx-mcvideo-server with the MCVideo service profile (TS 24.281), and '
        "give every client its MCVideo ID, the MCVideo PSI and the MCVideo group and private-call policy",
    )
    parser.add_argument(
        '--sign-payloads',
        action='store_true',
        help='With --mcdata --protected, sign every DATA PAYLOAD (TS 33.180 8.5.5)',
    )
    parser.add_argument(
        '--mcdata-release', action='store_true', help='With --mcdata, add the communication release limits of clause 13'
    )
    parser.add_argument(
        '--functional-alias',
        action='store_true',
        help='Provision functional aliases duty-officer, patrol-car-12 and incident-commander (TS 24.379 9A)',
    )
    parser.add_argument(
        '--group-management',
        action='store_true',
        help='Group document writes and subscriptions (TS 24.481 6.3.2-6.3.13)',
    )
    parser.add_argument(
        '--msgstore',
        action='store_true',
        help='Storage of MCData communications in the message store (TS 24.282 21.3); needs --mcdata',
    )
    parser.add_argument(
        '--location', action='store_true', help='Location reporting, requests and areas (TS 24.379 clause 13, 6.3.2.4)'
    )
    parser.add_argument(
        '--location-when-talking',
        action='append',
        default=[],
        choices=['client-a', 'client-b', 'client-c', 'client-d'],
        help='<allow-location-info-when-talking> "true" in this client\'s MCPTT user profile (TS 24.484 clause 8.3.2.7)',
    )
    parser.add_argument(
        '--location-when-talking-always',
        action='append',
        default=[],
        choices=['client-a', 'client-b', 'client-c', 'client-d'],
        help='This client sends its location with an implicit floor request whatever its profile says (a lab sender '
        'for the participating function\'s check)',
    )
    parser.add_argument(
        '--location-reporter',
        action='append',
        default=[],
        choices=['client-d'],
        help='With --location: give client-d the right to report its location (by default it has none, the refusal case)',
    )
    parser.add_argument(
        '--split',
        action='store_true',
        help='Separate participating and controlling servers (H2): mcptt-server controls every call; '
        'mcptt-part-1 serves client-a and client-c, mcptt-part-2 client-b and client-d; with --mcvideo '
        'likewise mcvideo-server, mcvideo-part-1 and mcvideo-part-2',
    )
    parser.add_argument(
        '--split-mcdata',
        action='store_true',
        help='Separate participating and controlling MCData servers (TS 23.282 clause 6.4.3.1.2, needs --mcdata): '
        'mcdata-server controls; mcdata-part-1 serves client-a and client-c, mcdata-part-2 client-b and client-d',
    )
    parser.add_argument(
        '--pcf',
        action='store_true',
        help='N5 AF role (TS 29.514): mcptt-server requests QoS from mock-pcf, a recording mock PCF '
        '(tests/integration/mock_pcf.go) over HTTP/2 cleartext; every client counts as a 5G UE',
    )
    parser.add_argument(
        '--rx',
        action='store_true',
        help='Rx AF role (TS 29.214): mcptt-server requests QoS from mock-pcrf, a recording mock PCRF '
        '(tests/integration/mock_pcrf.py) over Diameter; client-a to client-c are EPS UEs, client-d is on WLAN',
    )
    parser.add_argument(
        '--crl-distribution-point',
        action='store_true',
        help='every certificate of the lab CA names the CRL distribution point http://crl:8080/lab.crl (TS 33.310 '
        'clauses 6.1.3a and 7.1), served by the crl service; its CRL revokes a spare client certificate '
        '(tests/integration/crl_distribution_point_check.py)',
    )
    parser.add_argument(
        '--admin',
        action='store_true',
        help='MCX Admin manages the accounts (admin mode of IdMS, CMS and user database; needs --admin-image)',
    )
    parser.add_argument('--admin-image', help='the MCX Admin image (built from the openmcs-admin repository)')
    parser.add_argument(
        '--aka',
        action='store_true',
        help='IMS AKA (TS 33.203): client-a and client-b register with IMS AKA through the P-CSCF pcscf (IPsec, '
        'needs NET_ADMIN and the host\'s xfrm/esp kernel modules); client-c and client-d keep SIP digest',
    )
    parser.add_argument(
        '--aka-role',
        action='append',
        choices=['client-a', 'client-b', 'client-c', 'client-d'],
        help='IMS AKA (TS 33.203) for this client only, through the P-CSCF pcscf; repeatable, instead of --aka\'s '
        'client-a and client-b, and also with --admin (a tutorial\'s UE on 3GPP access, TS 33.180 clause 6.2.1)',
    )
    parser.add_argument(
        '--aka-imsi',
        action='append',
        metavar='ROLE=IMSI',
        help='an IMS AKA client\'s ISIM with identities of the IMSI form (TS 23.003 clause 13.3): IMPI <IMSI>@<domain> '
        'and a barred registration IMPU sip:<IMSI>@<domain>, the client\'s own identity the default public user '
        'identity of the implicit registration set (TS 23.228 clause 5.2.1 item 7); repeatable',
    )
    parser.add_argument(
        '--test-card',
        action='append',
        choices=['client-a', 'client-b', 'client-c', 'client-d'],
        help='a digest client that also has a card subscription (TS 23.228 clause 4.3.3.4, its identity shared): a '
        'lab-only key file with a test ICCID, a test-network IMSI (MCC 001, MNC 01) and random K and OPc, loaded into '
        'the SIP database by tools/load-card-keys.py; repeatable',
    )
    parser.add_argument(
        '--aka-transport',
        choices=['tcp', 'udp'],
        default='tcp',
        help='the IMS AKA clients\' SIP transport towards the P-CSCF (TS 24.229 clause 4.2A, TS 33.203 clause 7.1): '
        'TCP (default) or UDP, with requests of 1300 bytes or more over TCP (RFC 3261 section 18.1.1)',
    )
    parser.add_argument(
        '--keycloak',
        metavar='IMAGE',
        help='Keycloak (this image) as IdMS instead of OpenMCS\'s (TS 33.180 annex B)',
    )
    parser.add_argument(
        '--token-ttl',
        type=int,
        help='IdMS access token lifetime in seconds instead of the input\'s (token renewal tests)',
    )
    parser.add_argument(
        '--kms-key-period',
        type=int,
        metavar='SECONDS',
        help='the KMS key period of the identity keys (TS 33.180 clause 5.3.1.2) instead of 30 days, at least 60 '
        'seconds; the CSKs expire at the end of the period (CSK renewal tests, TS 33.180 clause 9.2.1.4)',
    )
    parser.add_argument('--image', help='Application image for MCx services instead of the compose default')
    parser.add_argument(
        '--images',
        metavar='TAG',
        help='per-program images openmcx-<program>:TAG (docker/Dockerfile targets) instead of one application image',
    )
    parser.add_argument(
        '--client-image', help='mcx-client image (built from the openmcs-client repository) instead of the compose default'
    )
    parser.add_argument(
        '--username', action='append', metavar='ROLE=NAME',
        help='the user name of client-c or client-d (default the role): its identities become NAME@<domain>, '
        'NAME.mcptt@<domain>, ...; the role keeps its service and file names (e.g. --username client-d=mc-client)'
    )
    parser.add_argument(
        '--key-parameters-iei',
        type=lambda spec: int(spec, 0),
        help='Explicit interoperability-profile IEI; not assigned by supplied TS33.180',
    )
    args = parser.parse_args()
    if (args.xml_protection or args.integrity_protection) and not args.protected:
        parser.error("--xml-protection and --integrity-protection require --protected")
    if args.xml_only and not (args.xml_protection or args.integrity_protection):
        parser.error('--xml-only requires --xml-protection or --integrity-protection')
    if args.mcdata_adhoc_security and not (args.protected and args.mcdata) or (
        args.mcdata_adhoc_security and args.xml_only
    ):
        parser.error('--mcdata-adhoc-security requires --protected and --mcdata, without --xml-only')
    if args.mcdata_clear_signalling and not (args.protected and args.mcdata):
        parser.error('--mcdata-clear-signalling requires --protected and --mcdata')
    if args.kms_unreachable and (not args.protected or args.kms_unreachable not in ('client-c', 'client-d')):
        parser.error('--kms-unreachable takes client-c or client-d and requires --protected')
    if args.transport_keys and not args.protected:
        parser.error('--transport-keys requires --protected')
    if args.location_reporter and not args.location:
        parser.error('--location-reporter requires --location')
    if args.transport_key_role and not args.transport_keys:
        parser.error('--transport-key-role requires --transport-keys')
    if args.transport_keys_mcptt_only and not args.transport_keys:
        parser.error('--transport-keys-mcptt-only requires --transport-keys')
    if args.protected and (args.key_parameters_iei is None or not 0 <= args.key_parameters_iei <= 255):
        parser.error('--protected requires an explicit --key-parameters-iei interoperability value')
    if args.project == 'openmcx':
        parser.error('choose a project different from the original openmcx lab')
    if args.kms_key_period is not None and (not args.protected or args.kms_key_period < 60):
        parser.error('--kms-key-period requires --protected and at least 60 seconds')
    if args.private_refresh and not args.private_call:
        parser.error('--private-refresh requires --private-call')
    if args.manual_only_caller and not args.private_call:
        parser.error('--manual-only-caller requires --private-call')
    if args.srsran and (not args.multicast or args.mbs):
        parser.error('--srsran requires --multicast, without --mbs (srsRAN 4G carries MBMS bearers only)')
    fixture = args.directory.resolve()
    if fixture.exists():
        parser.error(f'refusing to overwrite existing fixture {fixture}')
    source = json.loads(args.input.read_text())
    if args.token_ttl is not None:
        if args.token_ttl < 60:
            parser.error('--token-ttl must be at least 60 seconds')
        source['token_ttl_seconds'] = args.token_ttl
    if args.gms_user:
        source['gms_user'] = args.gms_user
    if args.http_proxy_mode == 'forward':
        source['http_proxy_mode'] = 'forward'
    if args.admin and not args.admin_image:
        parser.error('--admin needs --admin-image')
    if args.keycloak and args.admin:
        parser.error('--keycloak and --admin exclude each other: MCX Admin manages the accounts of OpenMCS\'s IdMS')
    if args.admin:
        source['extra_roles'] = [*source.get('extra_roles', []), 'mcxadmin', 'credentials', 'client-e']
    if [user['role'] for user in source['users']] != ['client-a', 'client-b']:
        parser.error('input must contain client-a and client-b, in that order')
    for role in ['client-c', 'client-d']:
        # Fixture identities derive from the new role and configured domain.
        source['users'].append(dict(role=role, username=role, mcptt_user=role + '.mcptt'))
    for item in args.username or []:
        role, _, name = item.partition('=')
        user = next((user for user in source['users'] if user['role'] == role and role in ('client-c', 'client-d')), None)
        if user is None or not re.fullmatch(r'[a-z][a-z0-9-]{0,30}', name):
            parser.error(f'--username {item}: client-c or client-d, and a lower-case name of letters, digits and -')
        user['username'], user['mcptt_user'] = name, name + '.mcptt'
    if args.aka:
        if args.split or args.admin or args.keycloak or args.aka_role:
            parser.error('--aka runs on a combined server without --admin, --keycloak or --aka-role')
        # An IMS AKA identity of no client, for aka_negative_scenario's challenge and refusal checks.
        source['aka_probes'] = ['aka-probe']
    if args.aka_role and (args.split or args.keycloak):
        parser.error('--aka-role runs on a combined server without --keycloak')
    if args.aka_role and args.admin and 'client-c' in args.aka_role:
        # add_admin makes MCX Admin's activated device (client-e) from client-c's local settings.
        parser.error('--aka-role client-c excludes --admin: client-c is the template of the activated device')
    aka_roles = sorted(set(args.aka_role or [])) or (['client-a', 'client-b'] if args.aka else [])
    if args.aka_transport != 'tcp':
        if not aka_roles:
            parser.error('--aka-transport needs --aka or --aka-role')
        source['aka_transport'] = args.aka_transport
    for user in source['users']:
        if user['role'] in aka_roles:
            user['auth'] = 'aka'
    for item in args.aka_imsi or []:
        role, _, imsi = item.partition('=')
        user = next((user for user in source['users'] if user['role'] == role), None)
        if user is None or user.get('auth') != 'aka' or not re.fullmatch(r'[0-9]{6,15}', imsi):
            parser.error(f'--aka-imsi {item}: needs an IMS AKA client role and an IMSI of 6 to 15 digits')
        user['isim_imsi'] = imsi
    test_cards = []
    for number, role in enumerate(sorted(set(args.test_card or [])), start=1):
        user = next(user for user in source['users'] if user['role'] == role)
        if user.get('auth', 'digest') != 'digest':
            parser.error(f'--test-card {role}: needs a SIP digest client')
        # ITU-T E.118: an ICCID starts with 89; the IMSI is of the test network MCC 001, MNC 01 (TS 23.003 clause 2.2).
        card = dict(iccid=f'89000000000000000{number:02d}', imsi=f'0010100000000{number:02d}',
                    ki=secrets.token_hex(16), opc=secrets.token_hex(16), amf='8000')
        user['card'] = card['iccid']
        test_cards.append(card)
    if args.split:
        source['servers'] = [
            dict(name='mcptt-server', role='controlling'),
            dict(name='mcptt-part-1', role='participating', users=['client-a', 'client-c']),
            dict(name='mcptt-part-2', role='participating', users=['client-b', 'client-d']),
        ]
        if args.mcvideo:
            # TS 24.281 clauses 6.3.2, 6.3.3: MCVideo split the same way, with the controlling
            # function on mcvideo-server.
            source['mcvideo_servers'] = [
                dict(name='mcvideo-server', role='controlling'),
                dict(name='mcvideo-part-1', role='participating', users=['client-a', 'client-c']),
                dict(name='mcvideo-part-2', role='participating', users=['client-b', 'client-d']),
            ]
    if args.split_mcdata:
        if not args.mcdata:
            parser.error('--split-mcdata needs --mcdata')
        # TS 24.282 clause 6.3.1: the controlling MCData function on mcdata-server, a participating one per user pair.
        source['mcdata_servers'] = [
            dict(name='mcdata-server', role='controlling'),
            dict(name='mcdata-part-1', role='participating', users=['client-a', 'client-c']),
            dict(name='mcdata-part-2', role='participating', users=['client-b', 'client-d']),
        ]
    if args.temporary_merge:
        if not args.regroup:
            parser.error('--temporary-merge needs --regroup')
        # TS 24.379 clause 10.1.1.4.1.2: south is controlled by a function of its own, mcptt-south.
        source['servers'] = source.get('servers', [dict(name='mcptt-server', role='both')]) + [
            dict(name='mcptt-south', role='controlling')
        ]
    if args.mcvideo_temporary_merge:
        if not args.regroup or not args.mcvideo:
            parser.error('--mcvideo-temporary-merge needs --mcvideo and --regroup')
        # TS 24.281 clause 9.2.1.4.1.2: south is controlled by an MCVideo function of its own, mcvideo-south.
        source['mcvideo_servers'] = source.get('mcvideo_servers', [dict(name='mcvideo-server', role='both')]) + [
            dict(name='mcvideo-south', role='controlling')
        ]
    servers = [spec['name'] for spec in source.get('servers', [dict(name='mcptt-server')])]
    data_servers = [spec['name'] for spec in source.get('mcdata_servers', [dict(name='mcdata-server')])]
    video_servers = (
        [spec['name'] for spec in source.get('mcvideo_servers', [dict(name='mcvideo-server')])] if args.mcvideo else []
    )
    if (
        len({user['username'] for user in source['users']}) != 4
        or len({user['mcptt_user'] for user in source['users']}) != 4
    ):
        parser.error('fixture identities conflict with input users')
    os.umask(0o077)
    fixture.mkdir(parents=True)
    (fixture / 'tools').mkdir()
    (fixture / 'docker').mkdir()
    # Provisioner derives its artifacts root from __file__; copy it to isolate
    # even its mkdir operations from the original lab's artifacts.
    shutil.copyfile(ROOT / 'tools/provision.py', fixture / 'tools/provision.py')
    shutil.copyfile(ROOT / 'docker/kamailio.cfg', fixture / 'docker/kamailio.cfg')
    shutil.copyfile(ROOT / 'docker/pcscf.cfg', fixture / 'docker/pcscf.cfg')
    if args.no_client_certificates:
        source['sip_core'] = dict(
            source.get('sip_core', {}), client_certificates='none', access_name='sip-core.' + source['domain']
        )
    (fixture / 'lab.json').write_text(json.dumps(source, indent=2) + '\n')
    card_args = []
    if test_cards:
        # Owner-only, as an operator's key file (tools/load-card-keys.py refuses any other).
        keys = fixture / 'test-cards.csv'
        keys.write_text('iccid,imsi,ki,opc,amf\n' + ''.join(
            f"{card['iccid']},{card['imsi']},{card['ki']},{card['opc']},{card['amf']}\n" for card in test_cards))
        keys.chmod(0o600)
        card_args = ['--card-keys', str(keys)]
        shutil.copyfile(ROOT / 'tools/load-card-keys.py', fixture / 'tools/load-card-keys.py')
    subprocess.run(
        [
            'python3',
            str(fixture / 'tools/provision.py'),
            '--input',
            str(fixture / 'lab.json'),
            '--output',
            str(fixture / 'generated'),
        ] + card_args,
        check=True,
    )
    if not args.mcvideo:
        drop_absent_debug_servers(
            fixture, [spec['name'] for spec in source.get('mcvideo_servers', [dict(name='mcvideo-server')])]
        )
    add_parallel_group(fixture, source)
    if args.admission_groups:
        add_admission_groups(fixture)
    if args.acknowledged_groups:
        add_acknowledged_groups(fixture)
    if args.register_auth:
        for role in ['client-a', 'client-b', 'client-c', 'client-d']:
            path = fixture / f'generated/{role}.json'
            config = json.loads(path.read_text())
            config['mcptt']['authorise_by_register'] = True
            path.write_text(json.dumps(config, indent=2) + '\n')
    server_file = fixture / 'generated/mcptt-server.json'
    server = json.loads(server_file.read_text())
    server['mcptt']['call_policy'] = dict(end_when_initiator_leaves=True, setup_timeout_ms=3000, minimum_participants=2)
    server_file.write_text(json.dumps(server, indent=2) + '\n')
    for role in servers + ['client-a', 'client-b', 'client-c', 'client-d']:
        path = fixture / f'generated/{role}.json'
        cfg = json.loads(path.read_text())
        cfg['sip']['session_expires'] = 90
        cfg['mcptt']['floor_queue'] = args.floor_queue
        if args.no_offer_floor_ssrc and role in servers:
            cfg['mcptt']['offer_floor_ssrc'] = False
        if args.grant_in_answer:
            cfg['mcptt']['implicit_grant_in_answer' if role in servers else 'offer_granted'] = True
        if args.media_latching and role in servers:
            cfg['media']['latching'] = True
        if args.unreachable_client and role == 'client-b':
            # RFC 5737: 192.0.2.0/24 is for documentation, routed nowhere.
            cfg['media'].update(advertise='192.0.2.10', nat_keepalive_s=5)
        if args.media_netem and role == 'client-c':
            cfg['media']['reorder_ms'] = 0
        path.write_text(json.dumps(cfg, indent=2) + '\n')
    if args.multicast or args.mbs:
        add_multicast(fixture, args.protected, args.mbs)
    if args.priority or args.protected:
        site_path = fixture / 'generated/site.json'
        site = json.loads(site_path.read_text())
        users = {
            client: json.loads((fixture / f'generated/{client}.json').read_text())['mcptt']['user_id']
            for client in ['client-a', 'client-b', 'client-c', 'client-d']
        }
        resources = dict(normal='mcpttp.0', imminent='mcpttp.10', emergency='mcpttp.15')
        wire_profile = dict(
            message_type=10, algorithm=1, key_parameters_iei=args.key_parameters_iei, encrypted_payload_iei=0x78
        )
        if args.protected:
            site['security'] = dict(key_parameter_profile=wire_profile)
            if args.kms_key_period is not None:
                site['security']['kms_key_period_seconds'] = args.kms_key_period
        for group in site['groups']:
            if args.protected:
                group['protect_media'] = group['protect_floor'] = True
            if args.priority:
                permitted = [users['client-a'], users['client-b']]
                group['priority_policy'] = dict(
                    emergency_users=permitted,
                    emergency_cancel_users=permitted,
                    imminent_users=permitted,
                    imminent_cancel_users=permitted,
                    alert_users=permitted,
                    alert_cancel_users=[users['client-a']],
                    resource_priority=resources,
                    emergency_timeout_ms=300000,
                    floor_preemptive_users=[users['client-b']],
                    preemptive_priority=75,
                    num_levels=99,
                )
                group['floor_priority_caps'] = {id: (90 if role == 'client-b' else 10) for role, id in users.items()}
        if args.xml_only:
            # Test aid: no group asks for media or floor protection, which the clients then do not offer.
            for entry in site['groups']:
                entry['protect_media'] = entry['protect_floor'] = False
        site_path.write_text(json.dumps(site, indent=2) + '\n')
        for role in servers + ['client-a', 'client-b', 'client-c', 'client-d']:
            path = fixture / f'generated/{role}.json'
            cfg = json.loads(path.read_text())
            if args.priority:
                cfg['mcptt']['resource_priority'] = resources
                cfg['mcptt']['maximum_floor_priority'] = 90 if role == 'client-b' else 10
                cfg['mcptt']['floor_priority'] = 10
                if role not in servers:
                    # Synthetic TS 23.032 encoded fields for the isolated simulator only.
                    cfg['mcptt']['emergency_location'] = dict(latitude=1, longitude=2)
            if args.protected:
                cfg['security'] = dict(
                    kms_uri=site['endpoints']['kms'],
                    gms_uri=site['endpoints']['gms'] + '/xcap-root/org.openmobilealliance.groups',
                    key_parameter_profile=wire_profile,
                    protect_media=not args.xml_only,
                    protect_floor=not args.xml_only,
                    confidentiality_protection=args.xml_protection,
                    integrity_protection=args.integrity_protection,
                )
                if role == args.kms_unreachable:
                    # Test aid: a name that does not resolve (RFC 6761 section 6.4, .invalid).
                    cfg['security']['kms_uri'] = 'https://kms.unreachable.invalid'
                if role in servers:
                    cfg['common']['kms'] = site['endpoints']['kms']
                    cfg['security']['key_client'] = key_client(site, cfg['mcptt']['service_uri'])
            path.write_text(json.dumps(cfg, indent=2) + '\n')
        if args.protected and args.mcvideo:
            # TS 24.281 clauses 4.7 and 6.6: the MCVideo server keys its own identity, holds its
            # users' CSKs, and protects MCVideo signalling as the MCPTT server does.
            for name in video_servers:
                path = fixture / f'generated/{name}.json'
                cfg = json.loads(path.read_text())
                cfg['security'] = dict(
                    kms_uri=site['endpoints']['kms'],
                    gms_uri=site['endpoints']['gms'] + '/xcap-root/org.openmobilealliance.groups',
                    key_parameter_profile=wire_profile,
                    protect_media=not args.xml_only,
                    protect_floor=not args.xml_only,
                    confidentiality_protection=args.xml_protection,
                    integrity_protection=args.integrity_protection,
                    key_client=key_client(site, cfg['mcvideo']['service_uri']),
                )
                cfg['common']['kms'] = site['endpoints']['kms']
                path.write_text(json.dumps(cfg, indent=2) + '\n')
    # TS 33.180 clause 5.5: an SPK (purpose tag 3), its SPK-ID and SPK-RAND, provisioned into
    # both servers of each pair of one service; it protects the floor and transmission
    # control between them (TS 33.180 clause 9.4.5), and the MCData signalling and XML (TS 33.180
    # clauses 9.3.3 and 9.5; the participating MCData servers copy it from mcdata-server below).
    for group_servers, section in ((servers, 'mcptt'), (video_servers, 'mcvideo'), (data_servers, 'mcdata')):
        if not args.protected or len(group_servers) < 2:
            continue
        import secrets as spk_random

        keys = {}
        for first in group_servers:
            for second in group_servers:
                if first < second:
                    keys[(first, second)] = dict(
                        id=0x30000000 | spk_random.randbits(28),
                        key=spk_random.token_hex(16),
                        rand=spk_random.token_hex(16),
                    )
        for name in group_servers:
            path = fixture / f'generated/{name}.json'
            cfg = json.loads(path.read_text())
            for other, entry in cfg[section].get('servers', {}).items():
                entry['spk'] = keys[tuple(sorted((name, other)))]
            path.write_text(json.dumps(cfg, indent=2) + '\n')
    if args.private_call:
        add_private_call_policy(fixture, args.private_refresh)
    if args.manual_only_caller:
        add_manual_only_caller(fixture)
    if args.pre_established:
        add_pre_established(fixture)
    if args.mcdata_pre_established:
        if not args.mcdata:
            parser.error('--mcdata-pre-established needs --mcdata')
        add_mcdata_pre_established(fixture)
    if args.chat:
        add_chat_group(fixture, source, protect=args.chat_protected_floor and args.protected)
    if args.adhoc:
        add_adhoc_policy(fixture)
    if args.adhoc_auto_commencement:
        for role in servers:
            path = fixture / f'generated/{role}.json'
            cfg = json.loads(path.read_text())
            cfg['mcptt'].setdefault('adhoc_call', {})['auto_commencement'] = True
            path.write_text(json.dumps(cfg, indent=2) + '\n')
    if args.regroup:
        add_regroup_policy(fixture, source)
    if args.temporary_merge:
        add_temporary_merge(fixture, source, servers)
    if args.functional_alias:
        add_functional_aliases(fixture, source)
    if args.mcvideo:
        add_mcvideo_policy(fixture)
    if args.protected and not args.xml_only and (args.adhoc or args.mcvideo):
        add_adhoc_security(fixture)
    if args.mcdata:
        add_mcdata_policy(fixture, source)
        add_group_subscription(fixture)
        if args.protected:
            # TS 33.180 clause 8: end-to-end protected MCData payloads (PCK one-to-one, GMK
            # group); TS 33.180 clause 9.5: signalling protected with each client's CSK; clause 9.3:
            # sensitive XML content encrypted with it.
            client_security = json.loads((fixture / 'generated/client-a.json').read_text())['security']
            for role in ['client-a', 'client-b', 'client-c', 'client-d', 'mcdata-server']:
                path = fixture / f'generated/{role}.json'
                cfg = json.loads(path.read_text())
                cfg['mcdata']['protect_signalling'] = not args.mcdata_clear_signalling
                cfg['mcdata']['confidentiality_protection'] = not args.mcdata_clear_signalling  # TS 24.282 6.5.2 (XML)
                cfg['mcdata']['integrity_protection'] = (
                    args.integrity_protection and not args.mcdata_clear_signalling
                )  # TS 24.282 clause 6.5.3
                if role == 'mcdata-server':
                    cfg['security'] = dict(
                        kms_uri=client_security['kms_uri'],
                        key_parameter_profile=client_security['key_parameter_profile'],
                        key_client=key_client(json.loads((fixture / 'generated/site.json').read_text()),
                                              cfg['mcdata']['service_uri']),
                    )
                else:
                    cfg['mcdata']['protect_payload'] = True
                    cfg['mcdata']['authenticate_payload'] = args.sign_payloads
                path.write_text(json.dumps(cfg, indent=2) + '\n')
            if args.mcdata_adhoc_security:
                add_mcdata_adhoc_security(fixture)
    if args.remote_affiliation:
        add_remote_affiliation(fixture)
    if args.mcdata_release:
        if not args.mcdata:
            parser.error('--mcdata-release requires --mcdata')
        add_mcdata_release_policy(fixture)
    if args.private_services:
        if not args.private_call:
            parser.error('--private-services requires --private-call')
        add_private_services(fixture)
    if args.broadcast:
        server_file = fixture / 'generated/mcptt-server.json'
        server = json.loads(server_file.read_text())
        initiators = [
            json.loads((fixture / f'generated/{client}.json').read_text())['mcptt']['user_id']
            for client in ['client-a', 'client-b']
        ]
        server['mcptt']['call_policy']['broadcast_members'] = initiators
        # Broadcast override (TS 23.379 clause 10.6.2.5 NOTE 3): client-d may take over.
        server['mcptt']['call_policy']['broadcast_overriders'] = [
            json.loads((fixture / 'generated/client-d.json').read_text())['mcptt']['user_id']
        ]
        server_file.write_text(json.dumps(server, indent=2) + '\n')
        # On a protected lab its groups are protected as the lab's others: a client affiliates to a group only once it
        # holds the group's GMK (TS 33.180 clause 5.7), which the GMS issues for protected groups only.
        add_broadcast_hierarchy(fixture, source, protect=args.protected and not args.xml_only)
    if args.multi_talker:
        add_multi_talker(fixture, source, args.multi_talker)
    if args.group_management:
        add_group_management(fixture)
    if args.msgstore:
        if not args.mcdata:
            parser.error('--msgstore requires --mcdata')
        add_msgstore(fixture)
    if args.location_when_talking or args.location_when_talking_always:
        add_location_when_talking(fixture, args.location_when_talking, args.location_when_talking_always)
    if args.location:
        if args.split:
            parser.error('--location runs on a combined server')
        add_location(fixture, args.location_reporter)
    if args.pcf:
        if args.split:
            parser.error('--pcf runs on a combined server')
        add_pcf(fixture)
    if args.rx:
        if args.split:
            parser.error('--rx runs on a combined server')
        add_rx(fixture)
    # Scenario clients leave authorisation to the server so its rejections are
    # exercised; the private-services lab keeps client-d enforcing its profile,
    # and --enforce-profile names further clients that check their profiles.
    roles = ['client-a', 'client-b', 'client-c', 'client-d']
    for role in args.enforce_profile:
        if role not in roles:
            parser.error(f'--enforce-profile: unknown client {role}')
    for role in roles:
        path = fixture / f'generated/{role}.json'
        config = json.loads(path.read_text())
        config['mcptt']['enforce_profile_ruleset'] = (
            args.private_services and role == 'client-d'
        ) or role in args.enforce_profile
        path.write_text(json.dumps(config, indent=2) + '\n')
    # The MCVideo service settings above were written to mcvideo-server; the
    # participating MCVideo servers take the same, keeping their own role and peers.
    if len(video_servers) > 1:
        controlling = json.loads((fixture / 'generated/mcvideo-server.json').read_text())
        own = ('role', 'servers', 'controller')
        for name in video_servers[1:]:
            path = fixture / f'generated/{name}.json'
            cfg = json.loads(path.read_text())
            cfg['mcvideo'] = {
                **{field: value for field, value in controlling['mcvideo'].items() if field not in own},
                **{field: value for field, value in cfg['mcvideo'].items() if field in own},
            }
            for key in ('security',):
                if key in controlling:
                    cfg[key] = controlling[key]
            if 'kms' in controlling['common']:
                cfg['common']['kms'] = controlling['common']['kms']
            path.write_text(json.dumps(cfg, indent=2) + '\n')
    if args.mcvideo_temporary_merge:
        # After the copy above, which would give every MCVideo server the group controllers of mcvideo-server.
        add_mcvideo_temporary_merge(fixture, source, video_servers)
    # The MCData service settings above were written to mcdata-server; the participating MCData servers take the
    # same, keeping their own role, peers and identity.
    if len(data_servers) > 1:
        controlling = json.loads((fixture / 'generated/mcdata-server.json').read_text())
        own = ('role', 'servers', 'controller')
        for name in data_servers[1:]:
            path = fixture / f'generated/{name}.json'
            cfg = json.loads(path.read_text())
            mine = {field: value for field, value in cfg['mcdata'].items() if field in own}
            kept = {key: cfg[key] for key in ('sip', 'tls', 'status_file')}
            cfg = copy.deepcopy(controlling)
            cfg['mcdata'] = {
                **{field: value for field, value in controlling['mcdata'].items() if field not in own},
                **mine,
            }
            cfg.update(kept)
            path.write_text(json.dumps(cfg, indent=2) + '\n')
        # TS 24.282 clause 18.3: the participating MCData servers hold the pre-established sessions.
        if args.mcdata_pre_established:
            add_mcdata_pre_established(fixture)
    compose_bin = ROOT / '.cache/deps/docker-compose-linux-x86_64'
    profiles = ['--profile', 'mcvideo'] if args.mcvideo else []
    rendered = subprocess.run(
        [str(compose_bin), '-f', str(ROOT / 'docker/compose/compose.yaml'), *profiles, 'config', '--format', 'json'],
        check=True,
        capture_output=True,
        text=True,
    )
    compose = json.loads(rendered.stdout)
    compose['name'] = args.project
    for service in compose['services'].values():
        service.pop('profiles', None)  # selected above; the lab starts every service it lists
    for kind in ['networks', 'volumes']:
        for key, definition in compose[kind].items():
            definition['name'] = args.project + '_' + key
    for role in ['client-c', 'client-d']:
        # Replace role strings in both mount source/target and health commands.
        compose['services'][role] = json.loads(
            json.dumps(copy.deepcopy(compose['services']['client-a'])).replace('client-a', role)
        )
    for name in servers:
        if name == 'mcptt-server':
            continue
        # A further MCPTT server: its own configuration, certificate, Diameter
        # identity and status file; the same executable.
        service = json.loads(
            json.dumps(copy.deepcopy(compose['services']['mcptt-server'])).replace('mcptt-server', name)
        )
        service['entrypoint'] = compose['services']['mcptt-server']['entrypoint']
        for mount in service['volumes']:
            if mount['target'] == '/config/diameter-server.conf':
                mount['source'] = mount['source'].replace('diameter-server.conf', f'diameter-{name}.conf')
        compose['services'][name] = service
    for name in video_servers[1:]:
        # A further MCVideo server, as for MCPTT.
        compose['services'][name] = json.loads(
            json.dumps(copy.deepcopy(compose['services']['mcvideo-server'])).replace('mcvideo-server', name)
        )
        compose['services'][name]['entrypoint'] = compose['services']['mcvideo-server']['entrypoint']
    for name in data_servers[1:]:
        # A further MCData server, as for MCPTT.
        compose['services'][name] = json.loads(
            json.dumps(copy.deepcopy(compose['services']['mcdata-server'])).replace('mcdata-server', name)
        )
        compose['services'][name]['entrypoint'] = compose['services']['mcdata-server']['entrypoint']
    for role in ['client-a', 'client-b', 'client-c', 'client-d']:
        for name in servers + video_servers[1:] + data_servers[1:]:
            compose['services'][role]['depends_on'][name] = {'condition': 'service_healthy'}
    if aka_roles:
        add_pcscf(compose, args, aka_roles)
    for service in compose['services'].values():
        for mount in service.get('volumes', []):
            if mount['type'] != 'bind':
                continue
            old = Path(mount['source'])
            if old.is_relative_to(ROOT / 'config/generated'):
                mount['source'] = str(fixture / 'generated' / old.relative_to(ROOT / 'config/generated'))
            elif old == ROOT / 'artifacts':
                mount['source'] = str(fixture / 'artifacts')
            else:
                raise RuntimeError(f'unexpected bind source {old}')
    if args.transport_keys:
        # After every client configuration is written (the MCVideo and MCData sections come late), so that each MC
        # service user ID a client is configured with gets its keys.
        add_transport_keys(
            fixture,
            fixture / 'generated/site.json',
            {
                role: json.loads((fixture / f'generated/{role}.json').read_text())['mcptt']['user_id']
                for role in ['client-a', 'client-b', 'client-c', 'client-d']
            },
            transport_key_roles(args),
            args.transport_keys_mcptt_only,
        )
        mount_transport_keys(compose, fixture, transport_key_roles(args))
    client_default = compose['services']['client-a']['image']
    if args.images:
        lab_images.use_program_images(compose['services'], compose['services']['mcptt-server']['image'], args.images)
    elif args.image:
        default = compose['services']['mcptt-server']['image']
        for service in compose['services'].values():
            if service.get('image') == default:
                service['image'] = args.image
    if args.client_image:
        for service in compose['services'].values():
            if service.get('image') == client_default:
                service['image'] = args.client_image
    if args.protected:
        for name in servers:
            compose['services'][name].setdefault('depends_on', {})['kms'] = {'condition': 'service_healthy'}
        if args.mcdata:
            for name in data_servers:
                compose['services'][name].setdefault('depends_on', {})['kms'] = {'condition': 'service_healthy'}
        for name in video_servers:
            compose['services'][name].setdefault('depends_on', {})['kms'] = {'condition': 'service_healthy'}
        compose['services']['gms']['depends_on'] = {'kms': {'condition': 'service_healthy'}}
    if args.log_level == 'debug':
        # MCX_LOG overrides the configured log_level of every OpenMCS program (C++ servers and clients, Go services).
        for name, service in compose['services'].items():
            if name in ('sip-core', 'sip-db') or str(service.get('image', '')).startswith(('mysql', 'mongo')):
                continue
            environment = service.setdefault('environment', {})
            if isinstance(environment, list):
                environment.append('MCX_LOG=debug')
            else:
                environment['MCX_LOG'] = 'debug'
    if args.no_client_certificates:
        # The access name of the clients, resolved in the lab network (tools/provision.py: "access_name").
        compose['services']['sip-core']['networks'] = {'mcx': {'aliases': ['sip-core.' + source['domain']]}}
    if args.tls_keylog and not args.debug_sip:
        core = compose['services']['sip-core']
        command = core.get('command') or ['-DD', '-E', '-f', '/config/kamailio.cfg']
        core['command'] = command[:2] + ['-A', 'TLS_KEYLOG'] + command[2:]
    if args.debug_sip:
        core = compose['services']['sip-core']
        core['command'] = ['-DD', '-E', '-A', 'SIP_DEBUG_NO_TLS', '-f', '/config/kamailio.cfg']
        core['healthcheck']['test'] = ['CMD-SHELL', 'nc -z 127.0.0.1 5060']
        for role in servers + data_servers + ['client-a', 'client-b', 'client-c', 'client-d'] + video_servers:
            compose['services'][role]['command'].append('--disable-tls')
    if args.pcf:
        add_mock_pcf(compose, fixture)
    if args.rx:
        add_mock_pcrf(compose, fixture)
    if args.srsran:
        add_srsran(compose, fixture, args.srsran_image)
    rights_from_group_lists(fixture)
    service_configuration(fixture, args.protection_documents_only)
    if args.documents_on_notify:
        # TS 37.579-2 table 5.1.3.2-1 steps 17-19: the MCPTT documents read on the configuration and group document
        # subscriptions' NOTIFYs, the configuration subscription before the service authorisation (TS 37.579-1 table
        # 5.3.2.5.1-1 NOTE 1).
        for role in ('client-a', 'client-b', 'client-c', 'client-d'):
            path = fixture / f'generated/{role}.json'
            cfg = json.loads(path.read_text())
            cfg['mcptt']['documents_on_notify'] = True
            path.write_text(json.dumps(cfg, indent=2) + '\n')
    if args.group_keys_expires is not None:
        # The Expires of the clients' GKTP subscriptions (local policy, subscriptions.group_keys_expires_s): a short
        # one makes them refresh in their dialogs during a scenario.
        for role in ('client-a', 'client-b', 'client-c', 'client-d'):
            path = fixture / f'generated/{role}.json'
            cfg = json.loads(path.read_text())
            cfg.setdefault('subscriptions', {})['group_keys_expires_s'] = args.group_keys_expires
            path.write_text(json.dumps(cfg, indent=2) + '\n')
    if args.admin:
        add_admin(fixture, compose, args)
    if args.keycloak:
        add_keycloak(fixture, compose, args)
    if args.crl_distribution_point:
        add_crl_distribution_point(compose, fixture)
    # Docker log rotation (docs/USAGE.md section 2): each container's log at most three files of 10 MB, for the services
    # added above as for those of docker/compose/compose.yaml.
    for service in compose['services'].values():
        service.setdefault('logging', {'driver': 'json-file', 'options': {'max-size': '10m', 'max-file': '3'}})
    path = fixture / 'compose.json'
    path.write_text(json.dumps(compose, indent=2) + '\n')
    subprocess.run([str(compose_bin), '-p', args.project, '-f', str(path), 'config', '--quiet'], check=True)
    print(path)


if __name__ == '__main__':
    main()
