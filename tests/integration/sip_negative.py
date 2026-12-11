#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Wire-level authorization probes; run inside the isolated MCPTT Docker network.

SIP: REGISTER and PUBLISH must be challenged and a wrong digest password refused (RFC 3261 section 22), a PUBLISH whose
From does not match the authenticated identity is refused, a service authorisation PUBLISH with an invalid access token
is answered 403 with warning 101 (TS 24.379 clause 7.3.3 step 6; for MCData, TS 24.282 clause 7.3.3), a forged in-dialog
BYE must authenticate, and with --peer-config a CANCEL carrying another connection's transaction identifiers is refused
(RFC 3261 section 9.2). With --mcdata,
SDS disposition notifications without a resource list (145) or for an unknown message (216) and FD requests without
one Payload IE (210), with a payload that is not FILEURL (211) or without a target (205) are refused (TS 24.282 clauses
12.2.3 and 10.2.4.4.2). HTTP: the CMS refuses a request without a bearer access token with 403 and challenges an invalid
one with 401 (TS 24.482 annex A.2.3, RFC 6750; TS 33.180 annex B.10), its internal route is hidden, and the IdMS
authorization endpoint accepts a PKCE request (TS 33.180 annex B.4.2.2) but refuses a wrong password.

Example: python3 sip_negative.py --config /config/client-a.json
The temporary REGISTER Contact uses Expires: 0 and never removes another binding.
No credential, token, SIP payload or digest is written to the result artifact.

Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.282 V19.7.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19).
"""

import argparse
import base64
import hashlib
import json
import pathlib
import re
import secrets
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from xml.sax.saxutils import escape


# ------------------------------------------------------------------------------
class SipProbe:
    """A raw SIP client on its own TCP or TLS connection to the SIP core, with the client certificate of cfg."""

    # ------------------------------------------------------------------------------
    def __init__(self, cfg, disable_tls=False):
        """Connect to the SIP core named in cfg (TLS on 5061 unless disable_tls)."""
        self.cfg = cfg
        self.transport = "tcp" if disable_tls else "tls"
        self.port = 5060 if disable_tls else 5061
        tls = cfg["tls"]
        context = ssl.create_default_context(cafile=tls["ca_file"])
        context.load_cert_chain(tls["cert_file"], tls["key_file"])
        core = urllib.parse.urlparse(cfg["sip"]["core_uri"].split(";", 1)[0].replace("sip:", "sip://", 1))
        connection = socket.create_connection(
            (core.hostname, self.port if disable_tls else core.port or 5061), timeout=10
        )
        self.sock = connection if disable_tls else context.wrap_socket(connection, server_hostname=core.hostname)
        self.buffer = b""
        self.sequence = 0

    # ------------------------------------------------------------------------------
    def request(self, method, uri, headers=None, body="", identity=None, authorization=None):
        """Send one out-of-dialog request (fresh Contact, Via branch, From tag and Call-ID; headers override or add
        fields) and return the final response code and its headers.
        """
        self.sequence += 1
        identity = identity or self.cfg["sip"]["identity"]
        contact = f"sip:negative-probe-{secrets.token_hex(8)}@{self.cfg['sip']['advertise']}:{self.port};transport={self.transport}"
        fields = [
            f"{method} {uri} SIP/2.0",
            f"Via: SIP/2.0/{self.transport.upper()} {self.cfg['sip']['advertise']}:{self.port};branch=z9hG4bK{secrets.token_hex(12)}",
            f"From: <{identity}>;tag={secrets.token_hex(8)}",
            f"To: <{identity if method == 'REGISTER' else uri}>",
            f"Call-ID: security-{secrets.token_hex(16)}",
            f"CSeq: {self.sequence} {method}",
            "Max-Forwards: 16",
            f"Contact: <{contact}>",
        ]
        if headers:
            for key, value in headers.items():
                existing = next(
                    (
                        index
                        for index, field in enumerate(fields[1:], 1)
                        if field.split(":", 1)[0].lower() == key.lower()
                    ),
                    None,
                )
                if existing is None:
                    fields.append(f"{key}: {value}")
                else:
                    fields[existing] = f"{key}: {value}"
        self.last_request_headers = dict(field.split(": ", 1) for field in fields[1:])
        if authorization:
            fields.append(authorization)
        payload = body if isinstance(body, bytes) else body.encode()
        self.sock.sendall(("\r\n".join(fields) + f"\r\nContent-Length: {len(payload)}\r\n\r\n").encode() + payload)
        while True:
            while b"\r\n\r\n" not in self.buffer:
                chunk = self.sock.recv(65536)
                if not chunk:
                    raise RuntimeError("SIP connection closed before response")
                self.buffer += chunk
            raw, remainder = self.buffer.split(b"\r\n\r\n", 1)
            lines = raw.decode().split("\r\n")
            response_headers = {}
            # Every value of a header field, in order (a 401 or 407 carries one challenge per digest algorithm).
            self.last_fields = []
            for line in lines[1:]:
                key, value = line.split(":", 1)
                response_headers[key.lower()] = value.strip()
                self.last_fields.append((key.lower(), value.strip()))
            length = int(response_headers.get("content-length", "0"))
            while len(remainder) < length:
                chunk = self.sock.recv(65536)
                if not chunk:
                    raise RuntimeError("SIP connection closed during response")
                remainder += chunk
            self.buffer = remainder[length:]
            code = int(lines[0].split()[1])
            if code >= 200:
                return code, response_headers

    # ------------------------------------------------------------------------------
    @staticmethod
    def challenge_values(value):
        """The parameters of a Digest challenge or of an Authentication-Info value, names in lower case."""
        return {
            match[0].lower(): match[1] or match[2]
            for match in re.findall(r'(\w+)=(?:"([^"]*)"|([^,\s]+))', value)
        }

    # ------------------------------------------------------------------------------
    def challenges(self, code):
        """The challenges of the last response (a 401 or 407), in the order received (RFC 7616 section 3.7)."""
        name = "www-authenticate" if code == 401 else "proxy-authenticate"
        return [self.challenge_values(value) for key, value in self.last_fields if key == name]

    # ------------------------------------------------------------------------------
    def digest(self, method, uri, challenge, password=None, algorithm=None, qop=True):
        """The Authorization or Proxy-Authorization header field answering the 401 or 407 challenge (RFC 3261 section
        22.4, RFC 7616 section 3.4; MD5 or SHA-256, qop=auth when offered unless qop is False), with password or the
        configured one. With algorithm, the challenge of that algorithm among those of the last response is answered;
        otherwise the last one listed. self.last_digest keeps what the network's response digest is made of.
        """
        code, headers = challenge
        name = "www-authenticate" if code == 401 else "proxy-authenticate"
        values = self.challenge_values(headers[name])
        if algorithm is not None:
            values = next(item for item in self.challenges(code) if item.get("algorithm", "MD5").upper() == algorithm)
        algorithm = values.get("algorithm", "MD5").upper()
        if algorithm not in ("MD5", "SHA-256"):
            raise RuntimeError("Unsupported digest challenge algorithm")
        digest = lambda value: hashlib.new(algorithm.replace("-", "").lower(), value.encode()).hexdigest()
        username = self.cfg["sip"]["username"]
        password = password if password is not None else self.cfg["sip"]["password"]
        realm, nonce = values["realm"], values["nonce"]
        ha1, ha2 = digest(f"{username}:{realm}:{password}"), digest(f"{method}:{uri}")
        extras = ""
        self.last_digest = None
        if "qop" in values and qop:
            if "auth" not in values["qop"].split(","):
                raise RuntimeError("Digest qop=auth not offered")
            cnonce = secrets.token_hex(16)
            answer = digest(f"{ha1}:{nonce}:00000001:{cnonce}:auth:{ha2}")
            extras = f', qop=auth, nc=00000001, cnonce="{cnonce}"'
            # RFC 7616 section 3.5: rspauth is the response with A2 = ":" request-uri.
            self.last_digest = dict(
                cnonce=cnonce, rspauth=digest(f"{ha1}:{nonce}:00000001:{cnonce}:auth:" + digest(f":{uri}"))
            )
        else:
            answer = digest(f"{ha1}:{nonce}:{ha2}")
        if "opaque" in values:
            extras += f', opaque="{values["opaque"]}"'
        field = "Authorization" if code == 401 else "Proxy-Authorization"
        return f'{field}: Digest username="{username}", realm="{realm}", nonce="{nonce}", uri="{uri}", response="{answer}", algorithm={algorithm}{extras}'

    # ------------------------------------------------------------------------------
    def network_authenticated(self, headers):
        """TS 33.203 clause N.2.1.1, RFC 7616 section 3.5: whether the response carries an Authentication-Info whose
        response digest (rspauth) is the one expected for the last digest() with qop, with its cnonce and nonce count."""
        info = self.challenge_values(headers.get("authentication-info", ""))
        expected = self.last_digest
        return bool(
            expected
            and info.get("rspauth") == expected["rspauth"]
            and info.get("cnonce") == expected["cnonce"]
            and info.get("nc") == "00000001"
            and info.get("qop") == "auth"
        )


# ------------------------------------------------------------------------------
def main():
    """Run the probes and write the result artifact (check names, statuses and verdicts only)."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="/config/client-a.json")
    parser.add_argument("--forged-identity")
    parser.add_argument("--peer-config", help="Second TLS client identity for transaction peer-binding probes")
    parser.add_argument("--output", default="/artifacts/integration/security-results.json")
    parser.add_argument("--disable-tls", action="store_true")
    parser.add_argument("--mcdata", action="store_true", help="also probe the MCData service authorisation")
    args = parser.parse_args()
    results = {"passed": False, "checks": []}

    # ------------------------------------------------------------------------------
    def check(name, actual, accepted):
        """Record whether actual is one of the accepted statuses."""
        passed = actual in accepted
        results["checks"].append({"name": name, "status": actual, "expected": sorted(accepted), "passed": passed})
        return passed

    try:
        cfg = json.loads(pathlib.Path(args.config).read_text())
        sip = SipProbe(cfg, args.disable_tls)
        domain = cfg["sip"]["identity"].split("@", 1)[1]
        registrar = "sip:" + domain
        options = {"Expires": "0"}
        challenge = sip.request("REGISTER", registrar, options)
        check("sip_register_requires_digest", challenge[0], {401})
        invalid = sip.digest("REGISTER", registrar, challenge, secrets.token_hex(24))
        check(
            "sip_wrong_password_rejected",
            sip.request("REGISTER", registrar, options, authorization=invalid)[0],
            {401, 403},
        )
        challenge = sip.request("REGISTER", registrar, options)
        valid = sip.digest("REGISTER", registrar, challenge)
        check("sip_valid_digest_control", sip.request("REGISTER", registrar, options, authorization=valid)[0], {200})

        # TS 33.203 clause N.2.1.1 (SM4, SM7, SM10) and clause N.2.3; RFC 7616 sections 3.5 and 3.7: the challenge
        # lists SHA-256 before MD5, each with qop "auth"; a response with either algorithm is accepted and its 200
        # (OK) carries the network's response digest; a response without qop is challenged again; the same response
        # sent again (its nonce count already seen) is challenged with stale=true.
        challenge = sip.request("REGISTER", registrar, options)
        offered = sip.challenges(401)
        check("sip_digest_challenge_sha256_then_md5", [item.get("algorithm", "").upper() for item in offered], [["SHA-256", "MD5"]])
        check("sip_digest_challenge_qop_auth", all(item.get("qop") == "auth" for item in offered), {True})
        check("sip_digest_challenge_nonces_differ", len({item.get("nonce") for item in offered}), {2})
        for algorithm in ["MD5", "SHA-256"]:
            label = algorithm.lower().replace("-", "")
            challenge = sip.request("REGISTER", registrar, options)
            valid = sip.digest("REGISTER", registrar, challenge, algorithm=algorithm)
            code, headers = sip.request("REGISTER", registrar, options, authorization=valid)
            check(f"sip_digest_{label}_accepted", code, {200})
            check(f"sip_digest_{label}_authentication_info", sip.network_authenticated(headers), {True})
            code, headers = sip.request("REGISTER", registrar, options, authorization=valid)
            check(f"sip_digest_{label}_nonce_count_replay_challenged", code, {401})
            check(f"sip_digest_{label}_nonce_count_replay_stale", all(item.get("stale", "").lower() == "true" for item in sip.challenges(401)), {True})
            challenge = sip.request("REGISTER", registrar, options)
            without = sip.digest("REGISTER", registrar, challenge, algorithm=algorithm, qop=False)
            check(f"sip_digest_{label}_without_qop_challenged", sip.request("REGISTER", registrar, options, authorization=without)[0], {401})

        service = cfg["mcptt"]["service_uri"]
        bogus = args.forged_identity or f"sip:forged-{secrets.token_hex(6)}@{domain}"
        challenge = sip.request("PUBLISH", service, {"Event": "poc-settings"})
        check("sip_publish_requires_digest", challenge[0], {407})
        check("sip_digest_proxy_challenge_sha256_then_md5", [item.get("algorithm", "").upper() for item in sip.challenges(407)], [["SHA-256", "MD5"]])
        valid = sip.digest("PUBLISH", service, challenge)
        check(
            "sip_forged_from_rejected",
            sip.request("PUBLISH", service, {"Event": "poc-settings"}, identity=bogus, authorization=valid)[0],
            {403},
        )

        # ------------------------------------------------------------------------------
        def invalid_token(service):
            """A service authorisation PUBLISH to the service's PSI with an access token the IdMS never issued: the
            final status and Warning (TS 24.379 clause 7.3.3 step 6, TS 24.282 clause 7.3.3)."""
            root, prefix, string = ("mcdatainfo", "mcdata", "mcdataString") if service == "mcdata" else (
                "mcpttinfo", "mcptt", "mcpttString")
            namespace = "urn:3gpp:ns:mcdataInfo:1.0" if service == "mcdata" else "urn:3gpp:ns:mcpttInfo:1.0"
            info = (
                f'<{root} xmlns="{namespace}"><{prefix}-Params><{prefix}-access-token type="Normal"><{string}>'
                "invalid-security-probe-token"
                f'</{string}></{prefix}-access-token><{prefix}-client-id type="Normal"><{string}>'
                + escape(cfg["mcptt"]["client_id"])
                + f"</{string}></{prefix}-client-id></{prefix}-Params></{root}>"
            )
            settings = (
                '<poc-settings xmlns="urn:oma:params:xml:ns:poc:poc-settings" xmlns:mc="urn:3gpp:mcsSettings:1.0"><entity id="'
                + escape(cfg["mcptt"]["client_id"], {'"': '&quot;'})
                + '"><am-settings><answer-mode>automatic</answer-mode></am-settings><mc:selected-user-profile-index><mc:user-profile-index>0</mc:user-profile-index></mc:selected-user-profile-index><mc:multiplex-support>true</mc:multiplex-support></entity></poc-settings>'
            )
            boundary = "probe-" + secrets.token_hex(12)
            body = f"--{boundary}\r\nContent-Type: application/vnd.3gpp.{service}-info+xml\r\n\r\n{info}\r\n--{boundary}\r\nContent-Type: application/poc-settings+xml\r\n\r\n{settings}\r\n--{boundary}--\r\n"
            uri = cfg[service]["service_uri"]
            fields = {
                "Event": "poc-settings",
                "Expires": "4294967295",
                "Content-Type": "multipart/mixed; boundary=" + boundary,
            }
            challenge = sip.request("PUBLISH", uri, fields, body)
            valid = sip.digest("PUBLISH", uri, challenge)
            return sip.request("PUBLISH", uri, fields, body, authorization=valid)

        for service in ["mcptt"] + (["mcdata"] if args.mcdata else []):
            code, headers = invalid_token(service)
            check(f"{service}_invalid_access_token_rejected", code, {403})
            # The warning text is fixed by the specification; only whether it matched is recorded.
            warned = "101 service authorisation failed" in headers.get("warning", "")
            check(f"{service}_invalid_access_token_warning_101", warned, {True})
        if args.mcdata:
            def sds_notification(kind, originator=None):
                """An SDS disposition notification of the kind (1 UNDELIVERED, 2 DELIVERED) for a random Message ID,
                with a resource list naming the originator when one is given: the final status and Warning. The Conversation and Message IDs are
                random 7-bit octets (the probe sends a text body)."""
                ids = bytes(octet & 0x7F for octet in secrets.token_bytes(32))
                notice = (bytes([0x05, kind]) + bytes(5) + ids).decode()
                info = '<mcdatainfo xmlns="urn:3gpp:ns:mcdataInfo:1.0"><mcdata-Params/></mcdatainfo>'
                boundary = "probe-" + secrets.token_hex(12)
                body = (
                    f"--{boundary}\r\nContent-Type: application/vnd.3gpp.mcdata-info+xml\r\n\r\n{info}\r\n"
                    f"--{boundary}\r\nContent-Type: application/vnd.3gpp.mcdata-signalling\r\n\r\n{notice}\r\n"
                )
                if originator:
                    entries = f'<entry uri="{escape(originator, {chr(34): "&quot;"})}"/>'
                    body += (
                        f"--{boundary}\r\nContent-Type: application/resource-lists+xml\r\n\r\n"
                        '<resource-lists xmlns="urn:ietf:params:xml:ns:resource-lists"><list>'
                        f"{entries}</list></resource-lists>\r\n"
                    )
                body += f"--{boundary}--\r\n"
                uri = cfg["mcdata"]["service_uri"]
                fields = {
                    "Accept-Contact": '*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcdata.sds"'
                    ';require;explicit',
                    "Content-Type": "multipart/mixed; boundary=" + boundary,
                }
                challenge = sip.request("MESSAGE", uri, fields, body)
                valid = sip.digest("MESSAGE", uri, challenge)
                return sip.request("MESSAGE", uri, fields, body, authorization=valid)

            # TS 24.282 clause 12.2.3 step 3: without the resource list naming the originator, 403 with warning
            # "145 unable to determine called party".
            code, headers = sds_notification(1)
            check("mcdata_notification_without_resource_list_rejected", code, {403})
            warned = "145 unable to determine called party" in headers.get("warning", "")
            check("mcdata_notification_without_resource_list_warning_145", warned, {True})
            # TS 24.282 clause 12.2.3 step 5: a notification for a message the server never relayed cannot be
            # correlated: 403 with warning "216 unable to correlate the disposition notification".
            code, headers = sds_notification(2, cfg["mcdata"]["user_id"])
            check("mcdata_uncorrelated_notification_rejected", code, {403})
            warned = "216 unable to correlate the disposition notification" in headers.get("warning", "")
            check("mcdata_uncorrelated_notification_warning_216", warned, {True})

            def fd_request(payloads, target=True):
                """A one-to-one FD request over HTTP (TS 24.282 clause 10.2.4) whose FD SIGNALLING PAYLOAD carries the
                Payload IEs given as (content type, data), to a resource list naming the user itself when target:
                the final status and Warning."""
                signalling = bytes([0x02]) + bytes(4) + bytes([7]) + secrets.token_bytes(32)
                for content_type, data in payloads:
                    value = bytes([content_type]) + data.encode()
                    signalling += bytes([0x78]) + len(value).to_bytes(2, "big") + value
                info = (
                    '<mcdatainfo xmlns="urn:3gpp:ns:mcdataInfo:1.0"><mcdata-Params><request-type>one-to-one-fd'
                    '</request-type><mcdata-client-id type="Normal"><mcdataString>'
                    + escape(cfg["mcptt"]["client_id"])
                    + "</mcdataString></mcdata-client-id></mcdata-Params></mcdatainfo>"
                )
                boundary = "probe-" + secrets.token_hex(12)
                body = (
                    f"--{boundary}\r\nContent-Type: application/vnd.3gpp.mcdata-info+xml\r\n\r\n{info}\r\n"
                    f"--{boundary}\r\nContent-Type: application/vnd.3gpp.mcdata-signalling\r\n\r\n"
                ).encode() + signalling + b"\r\n"
                if target:
                    entry = escape(cfg["mcdata"]["user_id"], {chr(34): "&quot;"})
                    body += (
                        f"--{boundary}\r\nContent-Type: application/resource-lists+xml\r\n\r\n"
                        '<resource-lists xmlns="urn:ietf:params:xml:ns:resource-lists"><list>'
                        f'<entry uri="{entry}"/></list></resource-lists>\r\n'
                    ).encode()
                body += f"--{boundary}--\r\n".encode()
                uri = cfg["mcdata"]["service_uri"]
                fields = {
                    "Accept-Contact": '*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcdata.fd"'
                    ';require;explicit',
                    "Content-Type": "multipart/mixed; boundary=" + boundary,
                }
                challenge = sip.request("MESSAGE", uri, fields, body)
                valid = sip.digest("MESSAGE", uri, challenge)
                return sip.request("MESSAGE", uri, fields, body, authorization=valid)

            # TS 24.282 clause 10.2.4.4.2 steps 6 and 7a and clause 10.2.4.4.2 step 10a: 403 with warning 210 for
            # no Payload IE and for two, 211 for a payload that is not FILEURL (content type 4), 205 for a one-to-one
            # FD without the resource list naming the target.
            url = "https://" + domain + "/probe/" + secrets.token_hex(8)
            for name, payloads, target, warning in [
                ("mcdata_fd_without_payload", [], True, "210 Only one File URL must be present in the FD request"),
                ("mcdata_fd_two_payloads", [(4, url), (4, url)], True,
                 "210 Only one File URL must be present in the FD request"),
                ("mcdata_fd_payload_not_fileurl", [(1, "text")], True, "211 payload for an FD request is not FILEURL"),
                ("mcdata_fd_without_target", [(4, url)], False,
                 "205 unable to determine targeted user for one-to-one FD"),
            ]:
                code, headers = fd_request(payloads, target)
                check(f"{name}_rejected", code, {403})
                check(f"{name}_warning_{warning[:3]}", warning in headers.get("warning", ""), {True})

            def mcdata_message(info, parts, icsi="sds"):
                """A digest-authenticated MESSAGE to the MCData server with the mcdata-info params and the further
                (Content-Type, bytes) parts, accepting the ICSI of icsi (None: no Accept-Contact): the final status
                and Warning."""
                boundary = "probe-" + secrets.token_hex(12)
                body = (
                    f"--{boundary}\r\nContent-Type: application/vnd.3gpp.mcdata-info+xml\r\n\r\n"
                    f'<mcdatainfo xmlns="urn:3gpp:ns:mcdataInfo:1.0"><mcdata-Params>{info}<mcdata-client-id '
                    f'type="Normal"><mcdataString>{escape(cfg["mcptt"]["client_id"])}</mcdataString>'
                    "</mcdata-client-id></mcdata-Params></mcdatainfo>\r\n"
                ).encode()
                for content_type, data in parts:
                    body += f"--{boundary}\r\nContent-Type: {content_type}\r\n\r\n".encode() + data + b"\r\n"
                body += f"--{boundary}--\r\n".encode()
                uri = cfg["mcdata"]["service_uri"]
                fields = {"Content-Type": "multipart/mixed; boundary=" + boundary}
                if icsi:
                    fields["Accept-Contact"] = (
                        f'*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcdata.{icsi}";require;explicit'
                    )
                challenge = sip.request("MESSAGE", uri, fields, body)
                valid = sip.digest("MESSAGE", uri, challenge)
                return sip.request("MESSAGE", uri, fields, body, authorization=valid)

            mcdata_domain = cfg["mcdata"]["user_id"].split("@", 1)[1]

            # TS 24.282 clause 16.2.3.1 step 2: an emergency alert without the MCData ICSI in Accept-Contact: 403
            # (Forbidden). To a group that does not exist, with the ICSI: 404 (Not Found) with warning 163. Clause
            # 16.2.3.1 leaves this case open (no group document, clause 6.3.3); the server answers as clause 9.2.2.4.2
            # does for a group that no longer exists.
            group = escape(f"sip:mcdata-nosuch-group-{secrets.token_hex(4)}@{mcdata_domain}")
            alert = (f'<mcdata-request-uri type="Normal"><mcdataURI>{group}</mcdataURI></mcdata-request-uri>'
                     '<alert-ind type="Normal"><mcdataBoolean>true</mcdataBoolean></alert-ind>')
            code, headers = mcdata_message(alert, [], icsi=None)
            check("mcdata_alert_without_icsi_rejected", code, {403})
            code, headers = mcdata_message(alert, [], icsi="sds")
            check("mcdata_alert_unknown_group_rejected", code, {404})
            warned = "163 the group identity indicated in the request does not exist" in headers.get("warning", "")
            check("mcdata_alert_unknown_group_warning_163", warned, {True})
        core = cfg["sip"]["core_uri"]
        check(
            "sip_dialog_route_requires_authentication",
            sip.request("BYE", service, {"To": f"<{service}>;tag=forged", "Route": f"<{core};lr>"})[0],
            {407},
        )
        if args.peer_config:
            # A malformed INVITE creates a real, harmless failed transaction.
            # Supply its exact public transaction identifiers from a different
            # certificate: TM matching alone must not authorize its CANCEL.
            challenge = sip.request("INVITE", service)
            valid = sip.digest("INVITE", service, challenge)
            failed = sip.request("INVITE", service, authorization=valid)
            check("sip_transaction_probe_failed_invite", failed[0], {400, 403, 415, 488})
            transaction = {name: sip.last_request_headers[name] for name in ("Via", "From", "To", "Call-ID", "CSeq")}
            transaction["CSeq"] = transaction["CSeq"].split()[0] + " CANCEL"
            peer = SipProbe(json.loads(pathlib.Path(args.peer_config).read_text()), args.disable_tls)
            check("sip_cross_peer_cancel_rejected", peer.request("CANCEL", service, transaction)[0], {403})
            peer.sock.close()
            check("sip_same_peer_cancel_control", sip.request("CANCEL", service, transaction)[0], {200})
        sip.sock.close()

        context = ssl.create_default_context(cafile=cfg["tls"]["ca_file"])

        # ------------------------------------------------------------------------------
        def http(method, url, data=None):
            """An HTTPS request trusting the configured CA: the status and body, also for an HTTP error."""
            encoded = urllib.parse.urlencode(data).encode() if data else None
            # Accept: application/json: the IdMS's request ID, not its sign-in form (TS 24.482 clause 6.3.1 item 2).
            request = urllib.request.Request(url, data=encoded, method=method, headers={"Accept": "application/json"})
            try:
                with urllib.request.urlopen(request, context=context, timeout=10) as response:
                    return response.status, response.read()
            except urllib.error.HTTPError as error:
                return error.code, error.read()

        # ------------------------------------------------------------------------------
        def http_with(method, url, headers):
            """An HTTPS GET with extra header fields, trusting the configured CA: the status and body."""
            request = urllib.request.Request(url, method=method, headers=headers)
            try:
                with urllib.request.urlopen(request, context=context, timeout=10) as response:
                    return response.status, response.read()
            except urllib.error.HTTPError as error:
                return error.code, error.read()

        cms = cfg["endpoints"]["cms"]
        user_id = urllib.parse.quote(cfg["mcptt"]["user_id"], safe="")
        # TS 24.482 annex A.2.3 step 1: a request without a bearer access token (and without X-3GPP-Asserted-Identity)
        # is refused with 403 (Forbidden); RFC 6750's 401 is for an invalid token (step 2a).
        check(
            "cms_requires_bearer_token",
            http("GET", cms + "/org.3gpp.mcptt.user-profile/users/" + user_id + "/mcptt-user-profile-1.xml")[0],
            {403},
        )
        check(
            "cms_invalid_bearer_token_challenged",
            http_with("GET", cms + "/org.3gpp.mcptt.user-profile/users/" + user_id + "/mcptt-user-profile-1.xml",
                      {"Authorization": "Bearer invalid-security-probe-token"})[0],
            {401},
        )
        check("proxy_internal_cms_route_hidden", http("GET", cms + "/internal/user?mcptt_id=" + user_id)[0], {404})
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        oauth = cfg["oauth"]
        query = urllib.parse.urlencode(
            {
                "response_type": "code",
                "client_id": oauth["client_id"],
                "redirect_uri": oauth["redirect_uri"],
                "scope": "openid",
                "state": secrets.token_hex(16),
                "nonce": secrets.token_hex(16),
                "code_challenge": challenge,
                # TS 33.180 table B.4.2.2-1: REQUIRED.
                "acr_values": "3gpp:acr:password",
                "code_challenge_method": "S256",
            }
        )
        code, raw = http("GET", oauth["issuer"] + "/authorize?" + query)
        check("idms_authorization_request_control", code, {200})
        request_id = json.loads(raw)["request_id"]
        code, _ = http(
            "POST",
            oauth["issuer"] + "/login",
            {"request_id": request_id, "username": oauth["username"], "password": secrets.token_hex(24)},
        )
        check("idms_wrong_password_rejected", code, {401})
        results["passed"] = all(item["passed"] for item in results["checks"])
    except Exception as error:
        # Exception class only: remote response bodies can contain sensitive data.
        results["error_type"] = type(error).__name__
    output = pathlib.Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps(results))
    return 0 if results["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
