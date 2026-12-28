import re
import socket
import ssl
from pathlib import Path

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


@pytest.fixture(scope="module", params=[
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
def ssl_policy(request):
    global_policy, vhost_policy = request.param

    # Keep these variables set for the whole policy group, including Compose
    # teardown. A module-scoped MonkeyPatch avoids ScopeMismatch with pytest's
    # built-in function-scoped monkeypatch fixture.
    with pytest.MonkeyPatch.context() as monkeypatch:
        if global_policy is None:
            monkeypatch.delenv("SSL_POLICY", raising=False)
        else:
            monkeypatch.setenv("SSL_POLICY", global_policy)
        monkeypatch.setenv("TEST_VHOST_SSL_POLICY", vhost_policy)
        monkeypatch.setenv("PYTEST_MODULE_PATH", Path(__file__).parent.as_posix())
        yield global_policy or "TLSRef-Intermediate", vhost_policy


@pytest.fixture(scope="module")
def docker_composer(ssl_policy):
    # Reuse the same proxy for all assertions in one policy group. The
    # parametrized ssl_policy fixture recreates this composer between groups.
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


INHERITED_HOST = "inherited.nginx-proxy.tld"
OVERRIDDEN_HOST = "overridden.nginx-proxy.tld"


@pytest.fixture(params=[
    (INHERITED_HOST, 81),
    (OVERRIDDEN_HOST, 82),
], ids=["inherited", "overridden"])
def vhost(request):
    return request.param


@pytest.fixture
def debug_response(docker_compose, nginxproxy, vhost):
    hostname, _ = vhost
    return nginxproxy.get(f"https://{hostname}/nginx-proxy-debug", timeout=10)


@pytest.fixture
def https_response(docker_compose, nginxproxy, vhost):
    hostname, _ = vhost
    return nginxproxy.get(f"https://{hostname}/port", timeout=10)


@pytest.fixture
def generated_config(docker_compose, nginxproxy):
    return nginxproxy.get_conf().decode()


# Policy resolution: three independent checks for each virtual host.
def test_debug_endpoint_status(debug_response):
    assert debug_response.status_code == 200


def test_debug_global_policy(debug_response, ssl_policy):
    global_policy, _ = ssl_policy
    assert debug_response.json()["global"]["ssl_policy"] == global_policy


def test_debug_vhost_policy(debug_response, ssl_policy, vhost):
    _, vhost_policy = ssl_policy
    hostname, _ = vhost
    expected = "" if hostname == INHERITED_HOST else vhost_policy
    assert debug_response.json()["vhost"]["ssl_policy"] == expected


# Compare the actual rendered NGINX configuration, not the template source.
def test_global_ssl_directives(generated_config, ssl_policy):
    global_policy, _ = ssl_policy
    assert policy_directives(generated_config.split("\nserver {", 1)[0]) == POLICIES[global_policy]


def test_inherited_ssl_directives(generated_config):
    assert policy_directives(https_server(generated_config, INHERITED_HOST)) == {}


def test_overridden_ssl_directives(generated_config, ssl_policy):
    _, vhost_policy = ssl_policy
    assert policy_directives(https_server(generated_config, OVERRIDDEN_HOST)) == POLICIES[vhost_policy]


# HTTPS routing and HSTS: independent checks for each virtual host.
def test_https_status(https_response):
    assert https_response.status_code == 200


def test_https_response_body(https_response, vhost):
    _, port = vhost
    assert https_response.text == f"answer from port {port}\n"


def test_hsts_default(https_response):
    assert https_response.headers["Strict-Transport-Security"] == "max-age=63072000"


# TLS 1.3 must work on both inherited and explicitly overridden virtual hosts.
def test_tls13(docker_compose, vhost, ca_root_certificate):
    hostname, _ = vhost
    version, _ = negotiate_tls(hostname, ssl.TLSVersion.TLSv1_3, ca_root_certificate)
    assert version == "TLSv1.3"


# ssl_protocols can be taken from the default server before SNI selection.
# Test protocol acceptance/rejection against the inherited global policy.
def test_tls12(docker_compose, ca_root_certificate, ssl_policy):
    global_policy, _ = ssl_policy
    if POLICIES[global_policy] == MODERN:
        with pytest.raises(ssl.SSLError, match="TLSV1_ALERT_PROTOCOL_VERSION"):
            negotiate_tls(INHERITED_HOST, ssl.TLSVersion.TLSv1_2, ca_root_certificate)
    else:
        expected = "ECDHE-RSA-AES128-GCM-SHA256"
        assert negotiate_tls(
            INHERITED_HOST, ssl.TLSVersion.TLSv1_2, ca_root_certificate, expected
        ) == ("TLSv1.2", expected)


# A legacy RSA/CBC cipher is permitted only by the Old policy.
def test_tls12_legacy_cipher(docker_compose, ca_root_certificate, ssl_policy):
    global_policy, _ = ssl_policy
    if POLICIES[global_policy] == MODERN:
        pytest.skip("TLS 1.2 is not enabled for Modern policies")

    if POLICIES[global_policy] == INTERMEDIATE:
        with pytest.raises(ssl.SSLError, match="SSLV3_ALERT_HANDSHAKE_FAILURE"):
            negotiate_tls(
                INHERITED_HOST, ssl.TLSVersion.TLSv1_2, ca_root_certificate,
                "AES128-SHA:@SECLEVEL=0",
            )
    else:
        assert negotiate_tls(
            INHERITED_HOST, ssl.TLSVersion.TLSv1_2, ca_root_certificate,
            "AES128-SHA:@SECLEVEL=0",
        ) == ("TLSv1.2", "AES128-SHA")


# Report legacy protocol checks separately; unsupported clients are skipped.
@pytest.mark.parametrize("version, expected_version", [
    pytest.param(
        ssl.TLSVersion.TLSv1, "TLSv1", id="tls1.0",
        marks=pytest.mark.skipif(not ssl.HAS_TLSv1, reason="Client does not support TLS 1.0"),
    ),
    pytest.param(
        ssl.TLSVersion.TLSv1_1, "TLSv1.1", id="tls1.1",
        marks=pytest.mark.skipif(not ssl.HAS_TLSv1_1, reason="Client does not support TLS 1.1"),
    ),
])
@pytest.mark.filterwarnings(
    r"ignore:ssl\.TLSVersion\.TLSv1(?:_1)? is deprecated:DeprecationWarning"
)
def test_legacy_tls_protocol(docker_compose, ca_root_certificate, ssl_policy, version, expected_version):
    global_policy, _ = ssl_policy
    if POLICIES[global_policy] == OLD:
        negotiated, _ = negotiate_tls(INHERITED_HOST, version, ca_root_certificate)
        assert negotiated == expected_version
    else:
        with pytest.raises(ssl.SSLError, match="TLSV1_ALERT_PROTOCOL_VERSION"):
            negotiate_tls(INHERITED_HOST, version, ca_root_certificate)
