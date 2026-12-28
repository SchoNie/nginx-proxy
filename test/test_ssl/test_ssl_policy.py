import re
import socket
import ssl

import pytest

from conftest import DockerComposer


CURVES = "X25519MLKEM768:X25519:prime256v1:secp384r1"

# TLSRef 6.0 intermediate cipher suites, in their recommended order.
INTERMEDIATE_CIPHERS = (
    "ECDHE-ECDSA-AES128-GCM-SHA256:"
    "ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:"
    "ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:"
    "ECDHE-RSA-CHACHA20-POLY1305"
)

# Mozilla 5.8 Old profile, retaining the legacy OpenSSL security-level override.
OLD_CIPHERS = (
    INTERMEDIATE_CIPHERS + ":"
    "ECDHE-ECDSA-AES128-SHA256:"
    "ECDHE-RSA-AES128-SHA256:"
    "ECDHE-ECDSA-AES128-SHA:"
    "ECDHE-RSA-AES128-SHA:"
    "ECDHE-ECDSA-AES256-SHA384:"
    "ECDHE-RSA-AES256-SHA384:"
    "ECDHE-ECDSA-AES256-SHA:"
    "ECDHE-RSA-AES256-SHA:"
    "AES128-GCM-SHA256:AES256-GCM-SHA384:"
    "AES128-SHA256:AES256-SHA256:AES128-SHA:AES256-SHA:"
    "DES-CBC3-SHA:@SECLEVEL=0"
)

MODERN = {
    "ssl_protocols": "TLSv1.3",
    "ssl_ecdh_curve": CURVES,
    "ssl_prefer_server_ciphers": "off",
}
INTERMEDIATE = {
    "ssl_protocols": "TLSv1.2 TLSv1.3",
    "ssl_ciphers": INTERMEDIATE_CIPHERS,
    "ssl_ecdh_curve": CURVES,
    "ssl_prefer_server_ciphers": "off",
}
OLD = {
    "ssl_protocols": "TLSv1 TLSv1.1 TLSv1.2 TLSv1.3",
    "ssl_ciphers": OLD_CIPHERS,
    "ssl_ecdh_curve": CURVES,
    "ssl_prefer_server_ciphers": "on",
}
POLICIES = {
    "TLSRef-Modern": MODERN,
    "Mozilla-Modern": MODERN,
    "TLSRef-Intermediate": INTERMEDIATE,
    "Mozilla-Intermediate": INTERMEDIATE,
    "Mozilla-Old": OLD,
}


@pytest.fixture(params=[
    (None, "TLSRef-Modern"),
    ("TLSRef-Modern", "Mozilla-Intermediate"),
    ("Mozilla-Modern", "TLSRef-Intermediate"),
    ("TLSRef-Intermediate", "Mozilla-Modern"),
    ("Mozilla-Intermediate", "TLSRef-Modern"),
    ("Mozilla-Old", "Mozilla-Old"),
], ids=[
    "default", "tlsref-modern", "mozilla-modern",
    "tlsref-intermediate", "mozilla-intermediate", "mozilla-old",
])
def ssl_policy(request, monkeypatch):
    global_policy, vhost_policy = request.param
    if global_policy is None:
        monkeypatch.delenv("SSL_POLICY", raising=False)
    else:
        monkeypatch.setenv("SSL_POLICY", global_policy)
    monkeypatch.setenv("TEST_VHOST_SSL_POLICY", vhost_policy)
    return global_policy or "TLSRef-Intermediate", vhost_policy


@pytest.fixture
def docker_composer(ssl_policy, monkeypatch):
    # The standard module-scoped composer reuses the same Compose files.
    # Start a fresh proxy for each policy so environment changes take effect.
    # This also isolates Mozilla-Old, which lowers the HTTP-context policy.
    with DockerComposer() as composer:
        yield composer


def policy_directives(config):
    # Compare complete values (including cipher and curve ordering), ignoring
    # quoting and indentation. Detect accidental ssl_conf_command additions.
    directives = re.findall(
        r"(?m)^\s*(ssl_(?:protocols|ciphers|ecdh_curve|prefer_server_ciphers|conf_command))"
        r"\s+([^;\n]+);",
        config,
    )
    return {name: value.strip().strip("'\"") for name, value in directives}


def https_server(config, hostname):
    # Generated top-level server blocks close at column zero, unlike locations.
    # Select the HTTPS server rather than the HTTP redirect server.
    for block in re.findall(r"(?ms)^server \{\n(.*?)^\}", config):
        if (
            f"server_name {hostname};" in block
            and re.search(r"(?m)^\s*ssl_certificate\s+", block)
        ):
            return block
    pytest.fail(f"No HTTPS server block found for {hostname}")


def negotiate_tls(hostname, version, ca_root_certificate, ciphers=None):
    context = ssl.create_default_context(cafile=ca_root_certificate)
    # Match the existing HTTPS fixture's handling of the test certificates.
    context.verify_flags &= ~ssl.VerifyFlags.VERIFY_X509_STRICT
    context.minimum_version = version
    context.maximum_version = version
    if ciphers:
        context.set_ciphers(ciphers)
    elif version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
        # Allow legacy protocol negotiation on the test client only.
        context.set_ciphers("DEFAULT:@SECLEVEL=0")

    with socket.create_connection((hostname, 443), timeout=5) as connection:
        with context.wrap_socket(connection, server_hostname=hostname) as tls:
            return tls.version(), tls.cipher()[0]


def test_ssl_policy(docker_compose, nginxproxy, ca_root_certificate, ssl_policy):
    global_policy, vhost_policy = ssl_policy
    inherited = "inherited.nginx-proxy.tld"
    overridden = "overridden.nginx-proxy.tld"

    # Check that both the default and explicit policy names are resolved.
    for hostname, policy in ((inherited, ""), (overridden, vhost_policy)):
        r = nginxproxy.get(f"https://{hostname}/nginx-proxy-debug", timeout=10)
        assert r.status_code == 200
        assert r.json()["global"]["ssl_policy"] == global_policy
        assert r.json()["vhost"]["ssl_policy"] == policy

    # Assert on the rendered NGINX configuration, not the template source.
    config = nginxproxy.get_conf().decode()
    assert policy_directives(config.split("\nserver {", 1)[0]) == POLICIES[global_policy]
    assert policy_directives(https_server(config, inherited)) == {}
    assert policy_directives(https_server(config, overridden)) == POLICIES[vhost_policy]

    # Validate that the proxy can serve HTTPS, and that all policies retain
    # the new two-year default HSTS header.
    for hostname, port in ((inherited, 81), (overridden, 82)):
        r = nginxproxy.get(f"https://{hostname}/port", timeout=10)
        assert r.status_code == 200
        assert r.text == f"answer from port {port}\n"
        assert r.headers["Strict-Transport-Security"] == "max-age=63072000"
        version, _ = negotiate_tls(hostname, ssl.TLSVersion.TLSv1_3, ca_root_certificate)
        assert version == "TLSv1.3"

    # ssl_protocols can be taken from the default server before SNI selection.
    # Test protocol acceptance/rejection against the inherited global policy.
    if POLICIES[global_policy] == MODERN:
        with pytest.raises(ssl.SSLError, match="TLSV1_ALERT_PROTOCOL_VERSION"):
            negotiate_tls(inherited, ssl.TLSVersion.TLSv1_2, ca_root_certificate)
    else:
        expected = "ECDHE-RSA-AES128-GCM-SHA256"
        assert negotiate_tls(
            inherited, ssl.TLSVersion.TLSv1_2, ca_root_certificate, expected
        ) == ("TLSv1.2", expected)

    # A legacy RSA/CBC cipher is permitted only by the Old policy.
    if POLICIES[global_policy] == INTERMEDIATE:
        with pytest.raises(ssl.SSLError, match="SSLV3_ALERT_HANDSHAKE_FAILURE"):
            negotiate_tls(
                inherited, ssl.TLSVersion.TLSv1_2, ca_root_certificate,
                "AES128-SHA:@SECLEVEL=0",
            )
    elif POLICIES[global_policy] == OLD:
        assert negotiate_tls(
            inherited, ssl.TLSVersion.TLSv1_2, ca_root_certificate,
            "AES128-SHA:@SECLEVEL=0",
        ) == ("TLSv1.2", "AES128-SHA")

    # Verify the legacy protocol behavior whenever the client's OpenSSL
    # provides the relevant protocol. The config above is always checked.
    for version, supported in (
        (ssl.TLSVersion.TLSv1, ssl.HAS_TLSv1),
        (ssl.TLSVersion.TLSv1_1, ssl.HAS_TLSv1_1),
    ):
        if not supported:
            continue
        if POLICIES[global_policy] == OLD:
            negotiated, _ = negotiate_tls(inherited, version, ca_root_certificate)
            assert negotiated == version.name.replace("_", ".")
        else:
            with pytest.raises(ssl.SSLError, match="TLSV1_ALERT_PROTOCOL_VERSION"):
                negotiate_tls(inherited, version, ca_root_certificate)
