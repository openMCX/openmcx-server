#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""TLS access security without client certificates, probed from a client's container (TS 33.203 clause O.2.1).

Run in a lab prepared with --no-client-certificates ("sip_core": {"client_certificates": "none"}), next to
sip_negative.py (its SipProbe is used). Checks:

1. Under the access name of the client's configuration the SIP core sends no CertificateRequest ("The P-CSCF shall
   not request a certificate in a Server Hello Message from the UE"), and a connection without a client certificate
   registers with SIP digest (annex N: SHA-256, qop "auth") and gets the network's response digest in the 200 (OK).
2. Under the name of the application servers ("sip-core") the SIP core still sends a CertificateRequest and ends a
   handshake without a certificate: the servers stay mutually authenticated.
3. A connection without a certificate is no application server: a request whose From is the MCPTT service identity
   is refused.

Example: python3 digest_access_probe.py --config /config/client-a.json
No credential or digest is written to the result.

Specifications: TS 33.203 V19.1.0 annexes N and O (Rel-19), RFC 7616.
"""

import argparse
import json
import pathlib
import socket
import ssl
import sys
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from sip_negative import SipProbe  # noqa: E402 - the probe's raw SIP client, copied next to this file

CERTIFICATE_REQUEST = 13  # RFC 8446 section 4 and RFC 5246 section 7.4: HandshakeType certificate_request


# ------------------------------------------------------------------------------
class AccessProbe(SipProbe):
    """SipProbe on a TLS connection to the host of the configuration's core URI under server_name, without a client
    certificate unless certificate; the handshake message types received are added to handshake (the caller's list:
    it is filled also when the SIP core ends the handshake)."""

    # ------------------------------------------------------------------------------
    def __init__(self, cfg, server_name, handshake, certificate=False):  # pylint: disable=super-init-not-called
        """Connect and complete the handshake (ssl.SSLError or OSError when the SIP core ends it)."""
        self.cfg = cfg
        self.transport, self.port = "tls", 5061
        context = ssl.create_default_context(cafile=cfg["tls"]["ca_file"])
        if certificate:
            context.load_cert_chain(cfg["tls"]["cert_file"], cfg["tls"]["key_file"])

        def seen(_connection, direction, _version, content_type, message_type, _data):
            if direction == "read" and getattr(content_type, "name", "") == "HANDSHAKE":
                handshake.append(int(message_type))

        # CPython's hook for the TLS messages of a context (ssl.SSLContext._msg_callback).
        context._msg_callback = seen  # pylint: disable=protected-access
        core = urllib.parse.urlparse(cfg["sip"]["core_uri"].split(";", 1)[0].replace("sip:", "sip://", 1))
        connection = socket.create_connection((core.hostname, core.port or 5061), timeout=10)
        self.sock = context.wrap_socket(connection, server_hostname=server_name)
        self.buffer = b""
        self.sequence = 0


# ------------------------------------------------------------------------------
def main():
    """Run the probes and print the result (check names, values and verdicts only)."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="/config/client-a.json")
    args = parser.parse_args()
    results = {"passed": False, "checks": []}

    # ------------------------------------------------------------------------------
    def check(name, actual, accepted):
        """Record whether actual is one of the accepted values."""
        results["checks"].append({"name": name, "status": actual, "expected": sorted(accepted), "passed": actual in accepted})

    try:
        cfg = json.loads(pathlib.Path(args.config).read_text())
        core = urllib.parse.urlparse(cfg["sip"]["core_uri"].split(";", 1)[0].replace("sip:", "sip://", 1))
        domain = cfg["sip"]["identity"].split("@", 1)[1]
        registrar = "sip:" + domain
        check("clients_use_an_access_name", core.hostname != "sip-core", {True})
        seen = []
        access = AccessProbe(cfg, core.hostname, seen)
        check("access_name_no_certificate_request", CERTIFICATE_REQUEST in seen, {False})
        options = {"Expires": "0"}
        challenge = access.request("REGISTER", registrar, options)
        check("access_register_challenged", challenge[0], {401})
        valid = access.digest("REGISTER", registrar, challenge, algorithm="SHA-256")
        code, headers = access.request("REGISTER", registrar, options, authorization=valid)
        check("access_register_by_digest_without_certificate", code, {200})
        check("access_register_authentication_info", access.network_authenticated(headers), {True})
        service = cfg["mcptt"]["service_uri"]
        challenge = access.request("PUBLISH", service, {"Event": "poc-settings"})
        valid = access.digest("PUBLISH", service, challenge, algorithm="SHA-256")
        check(
            "access_connection_is_no_application_server",
            access.request("PUBLISH", service, {"Event": "poc-settings"}, identity=service, authorization=valid)[0],
            {403},
        )
        # Under the servers' name, without a certificate: the request for one is seen and the SIP core ends the
        # handshake (with TLS 1.3 that may only show at the first read).
        seen, refused = [], False
        try:
            servers = AccessProbe(cfg, "sip-core", seen)
            servers.request("OPTIONS", registrar)
        except (ssl.SSLError, OSError, RuntimeError):
            refused = True
        check("server_name_certificate_request", CERTIFICATE_REQUEST in seen, {True})
        check("server_name_refuses_without_certificate", refused, {True})
        # With the client's certificate under the servers' name, as a client that still names "sip-core" does.
        seen = []
        mutual = AccessProbe(cfg, "sip-core", seen, certificate=True)
        check("server_name_with_certificate_accepted", mutual.request("REGISTER", registrar, options)[0], {401})
        results["passed"] = all(item["passed"] for item in results["checks"])
    except Exception as error:  # noqa: BLE001 - the result records any failure
        results["error_type"] = type(error).__name__ + ": " + str(error)[:200]
    print(json.dumps(results))
    return 0 if results["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
