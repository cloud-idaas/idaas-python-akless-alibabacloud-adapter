"""Observe real CONNECT tunnels for the public Token-to-PAM credential chain."""

import json
import logging
import select
import socket
import socketserver
import ssl
import subprocess
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.metadata import version
from threading import Thread

import pytest
import urllib3

from cloud_idaas.adapter.alibabacloud.pam import IDaaSPamAklessCredentialFactory
from cloud_idaas.core.exceptions import CacheException, IDaaSException
from cloud_idaas.core.factory.idaas_credential_provider_factory import IDaaSCredentialProviderFactory
from tests.test_error_diagnostics import SECRET, assert_safe_chain


@pytest.fixture(scope="module")
def proxy_certificate(tmp_path_factory, request):
    directory = tmp_path_factory.mktemp("proxy-cert")
    key, cert = directory / "key.pem", directory / "cert.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-subj",
            "/CN=offline-test.invalid",
            "-addext",
            "subjectAltName=" + getattr(request, "param", "DNS:localhost,IP:127.0.0.1"),
        ],
        check=True,
        capture_output=True,
    )
    return key, cert


@contextmanager
def running(server):
    with server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join()


@pytest.mark.parametrize(
    ("enabled", "expected"),
    [
        (None, []),
        (False, []),
        (True, ["Token", "PAM"]),
    ],
)
def test_public_credential_chain_proxy_routes(enabled, expected, proxy_certificate, monkeypatch, tmp_path):
    result = check_chain(enabled, expected, proxy_certificate, monkeypatch, tmp_path)
    assert result["attempts"] == {"Token": 1, "PAM": 1}


@pytest.mark.parametrize("enabled", [False, True])
def test_sts_refresh_reuses_the_connection_and_leaves_core_token_client_open(
    enabled, proxy_certificate, monkeypatch, tmp_path
):
    result = check_chain(
        enabled, ["Token", "PAM"] if enabled else [], proxy_certificate, monkeypatch, tmp_path, probe_pool_reuse=True
    )
    assert result["attempts"] == {"Token": 1, "PAM": 1}


@pytest.mark.parametrize("explicit_inputs", [False, True])
@pytest.mark.parametrize("override", [None, "custom-agent/1.0"])
def test_pam_user_agent_identifies_adapter(explicit_inputs, override, proxy_certificate, monkeypatch, tmp_path):
    http_options = {"userAgentApplicationName": "proxy-chain"}
    if override is not None:
        http_options["userAgent"] = override
    result = check_chain(
        False, [], proxy_certificate, monkeypatch, tmp_path, explicit_inputs=explicit_inputs, http_options=http_options
    )
    headers = result["user_agents"]

    if override is not None:
        assert headers == {"Token": [override], "PAM": [override]}
    else:
        package_version = version("cloud-idaas-akless-alibabacloud-adapter")
        component = f"idaas-python-akless-alibabacloud-adapter/{package_version}"
        core_version = version("cloud-idaas-core")
        assert len(headers["PAM"]) == len(headers["Token"]) == 1
        assert headers["PAM"][0].startswith(f"{component} idaas-python-core-sdk/{core_version} Python/")
        assert headers["PAM"][0].split().count(component) == 1
        assert component not in headers["Token"][0].split()
        assert "app/proxy-chain" in headers["PAM"][0].split()


@pytest.mark.parametrize(
    ("source", "enabled", "expected", "explicit_inputs", "change_environment"),
    [
        ("file", True, ["Token", "PAM"], True, False),
        ("file", False, ["Token", "PAM"], False, True),
        ("environment", True, ["Token", "PAM"], False, True),
        ("environment", False, [], False, True),
        ("environment", None, [], False, False),
    ],
)
def test_token_and_sts_share_core_proxy_precedence(
    source, enabled, expected, explicit_inputs, change_environment, proxy_certificate, monkeypatch, tmp_path
):
    result = check_chain(
        enabled,
        expected,
        proxy_certificate,
        monkeypatch,
        tmp_path,
        proxy_source=source,
        explicit_inputs=explicit_inputs,
        change_environment=change_environment,
    )
    assert result["attempts"] == {"Token": 1, "PAM": 1}


@pytest.mark.parametrize("stage", ["Token", "PAM"])
@pytest.mark.parametrize(
    ("enabled", "failure_kind", "error_code"),
    [
        pytest.param(False, "connect", "ConnectError", id="direct-connect"),
        pytest.param(False, "timeout", "ConnectTimeOut", id="direct-timeout"),
        pytest.param(True, "connect", "ProxyConnectError", id="proxy-connect"),
        pytest.param(True, "timeout", "ProxyConnectError", id="proxy-timeout"),
    ],
)
def test_real_connection_failure_only_retried_during_factory_warmup(
    enabled, stage, failure_kind, error_code, proxy_certificate, monkeypatch, tmp_path, caplog
):
    caplog.set_level(logging.DEBUG)
    result = check_chain(
        enabled,
        ["Token"] if enabled and stage == "PAM" else [],
        proxy_certificate,
        monkeypatch,
        tmp_path,
        failures={stage: failure_kind},
        expected_error=stage,
        error_code=error_code,
        caplog=caplog,
    )
    assert result["attempts"] == ({"Token": 4, "PAM": 0} if stage == "Token" else {"Token": 1, "PAM": 1})


@pytest.mark.parametrize("enabled", [False, True])
@pytest.mark.parametrize(
    ("proxy_certificate", "stage"),
    [("DNS:localhost", "PAM"), ("IP:127.0.0.1", "Token")],
    indirect=["proxy_certificate"],
)
def test_real_tls_diagnostics(enabled, stage, proxy_certificate, monkeypatch, tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    result = check_chain(
        enabled,
        (["Token"] if stage == "Token" else ["Token", "PAM"]) if enabled else [],
        proxy_certificate,
        monkeypatch,
        tmp_path,
        expected_error=stage,
        error_code="TlsError",
        caplog=caplog,
    )
    assert result["attempts"][stage] == 1


@pytest.mark.parametrize("enabled", [False, True])
def test_core_tls_override_does_not_disable_pam_certificate_validation(
    enabled, proxy_certificate, monkeypatch, tmp_path, caplog
):
    with pytest.warns(urllib3.exceptions.InsecureRequestWarning):
        result = check_chain(
            enabled,
            ["Token", "PAM"] if enabled else [],
            proxy_certificate,
            monkeypatch,
            tmp_path,
            http_options={"unsafeIgnoreSslCert": True},
            trust_origin_certificate=False,
            expected_error="PAM",
            error_code="TlsError",
            caplog=caplog,
        )
    assert result["attempts"] == {"Token": 1, "PAM": 1}


@pytest.mark.parametrize("stage", ["Token", "PAM"])
def test_real_proxy_rejection_diagnostics(stage, proxy_certificate, monkeypatch, tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    result = check_chain(
        True,
        ["Token"] if stage == "Token" else ["Token", "PAM"],
        proxy_certificate,
        monkeypatch,
        tmp_path,
        expected_error=stage,
        error_code="ProxyError",
        caplog=caplog,
        proxy_reject_stage=stage,
    )
    assert result["attempts"][stage] == 1


def check_chain(
    enabled,
    expected,
    proxy_certificate,
    monkeypatch,
    tmp_path,
    *,
    failures=None,
    expected_error=None,
    caplog=None,
    error_code=None,
    proxy_reject_stage=None,
    proxy_source="legacy",
    explicit_inputs=False,
    change_environment=False,
    http_options=None,
    trust_origin_certificate=True,
    probe_pool_reuse=False,
):
    origins, tunnels, allowed = [], [], {}
    attempts = {"Token": 0, "PAM": 0}
    user_agents = {}
    original_new_conn = urllib3.connection.HTTPSConnection._new_conn

    def new_conn(connection):
        host = connection._tunnel_host or connection.host
        label = "Token" if host == "localhost" else "PAM"
        attempts[label] += 1
        if label in (failures or {}):
            if failures[label] == "timeout":
                raise urllib3.exceptions.ConnectTimeoutError(SECRET)
            raise urllib3.exceptions.NewConnectionError(connection, SECRET)
        return original_new_conn(connection)

    monkeypatch.setattr(urllib3.connection.HTTPSConnection, "_new_conn", new_conn)
    key, cert = proxy_certificate
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)

    class Origin(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1" if probe_pool_reuse else "HTTP/1.0"

        def log_message(self, *args):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            self.respond(
                {
                    "access_token": "offline-token",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "expires_at": int(datetime.now(timezone.utc).timestamp()) + 3600,
                }
            )

        def do_GET(self):
            assert self.headers["Authorization"].strip() == "Bearer offline-token"
            expiration = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
            self.respond(
                {
                    "cloudAccountRoleAccessCredential": {
                        "alibabaCloudStsToken": {
                            "accessKeyId": "offline-key",
                            "accessKeySecret": "offline-secret",
                            "securityToken": "offline-sts",
                            "expiration": expiration,
                        }
                    }
                }
            )

        def respond(self, body):
            origins.append(self.server.label)
            user_agents[self.server.label] = self.headers.get_all("User-Agent")
            payload = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    class Proxy(socketserver.ThreadingTCPServer):
        daemon_threads = True

    class Tunnel(socketserver.StreamRequestHandler):
        def handle(self):
            line = self.rfile.readline(8192).split()
            assert len(line) == 3 and line[0] == b"CONNECT"
            target = line[1].decode()
            assert target in allowed
            while self.rfile.readline(8192) not in (b"\r\n", b""):
                pass
            label, port = allowed[target]
            tunnels.append(label)
            if label == proxy_reject_stage:
                self.wfile.write(("HTTP/1.1 407 " + SECRET + "\r\nContent-Length: 0\r\n\r\n").encode())
                self.wfile.flush()
                return
            with socket.create_connection(("127.0.0.1", port), timeout=5) as upstream:
                self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                self.wfile.flush()
                peers = {self.connection: upstream, upstream: self.connection}
                while True:
                    readable, _, _ = select.select(list(peers), [], [], 5)
                    if not readable:
                        return
                    for stream in readable:
                        data = stream.recv(65536)
                        if not data:
                            return
                        peers[stream].sendall(data)

    with ExitStack() as stack:
        endpoints = []
        for host, label in (("localhost", "Token"), ("127.0.0.1", "PAM")):
            server = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
            server.label = label
            server.socket = context.wrap_socket(server.socket, server_side=True)
            port = stack.enter_context(running(server))
            allowed[f"{host}:{port}"] = label, port
            endpoints.append(f"https://{host}:{port}")
        proxy_port = stack.enter_context(running(Proxy(("127.0.0.1", 0), Tunnel)))
        for name in (
            "IDAAS_USE_HTTPS_PROXY",
            "idaas_use_https_proxy",
            "USE_HTTPS_PROXY",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
        ):
            monkeypatch.delenv(name, raising=False)
        proxy_auth = f"{SECRET}:{SECRET}@" if proxy_reject_stage else ""
        proxy_url = f"http://{proxy_auth}127.0.0.1:{proxy_port}"
        if trust_origin_certificate:
            monkeypatch.setenv("SSL_CERT_FILE", str(cert))
        else:
            monkeypatch.delenv("SSL_CERT_FILE", raising=False)
            monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)
        monkeypatch.setenv("PROXY_TEST_SECRET", SECRET)
        http_config = {"connectTimeout": 2000, "readTimeout": 3000, **(http_options or {})}
        if proxy_source == "file":
            http_config.update(useHttpsProxy=enabled, httpsProxy=proxy_url)
            monkeypatch.setenv("IDAAS_USE_HTTPS_PROXY", "false" if enabled else "true")
            monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1" if enabled else proxy_url)
        elif proxy_source == "environment":
            if enabled is not None:
                monkeypatch.setenv("IDAAS_USE_HTTPS_PROXY", str(enabled).lower())
                monkeypatch.setenv("HTTPS_PROXY", proxy_url)
        else:
            monkeypatch.setenv("HTTPS_PROXY", proxy_url)
            if enabled is not None:
                http_config["useEnvProxy"] = enabled
        config = {
            "idaasInstanceId": "test-instance",
            "clientId": "test-client",
            "issuer": endpoints[0],
            "tokenEndpoint": endpoints[0] + "/token",
            "developerApiEndpoint": endpoints[1],
            "scope": "urn:cloud:idaas:pam|.all",
            "authnConfiguration": {"authnMethod": "CLIENT_SECRET_BASIC", "clientSecretEnvVarName": "PROXY_TEST_SECRET"},
            "httpConfiguration": http_config,
        }
        config_path = tmp_path / "client-config.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        factory = IDaaSCredentialProviderFactory
        factory.reset()
        try:

            def obtain():
                factory.init(str(config_path), sleeper=lambda _: None)
                if change_environment:
                    monkeypatch.setenv("IDAAS_USE_HTTPS_PROXY", "false" if expected else "true")
                    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1" if expected else proxy_url)
                provider_inputs = {}
                if explicit_inputs:
                    provider_inputs = {
                        "developer_api_endpoint": endpoints[1],
                        "idaas_instance_id": config["idaasInstanceId"],
                        "oidc_token_provider": factory.get_idaas_credential_provider(),
                    }
                provider = IDaaSPamAklessCredentialFactory.get_alibaba_cloud_credentials_provider(
                    "acs:ram::1234567890123456:role/test", **provider_inputs
                )
                try:
                    assert provider.get_credentials().security_token == "offline-sts"
                    if probe_pool_reuse:
                        supplier = provider.get_cached_result_supplier()
                        monkeypatch.setattr(supplier._cached_value, "_stale_time", datetime.now(timezone.utc))
                        assert provider.get_credentials().security_token == "offline-sts"
                finally:
                    provider.close()
                if probe_pool_reuse:
                    other_scope = factory.get_idaas_credential_provider_by_scope("urn:cloud:idaas:pam|another")
                    assert other_scope.get_oidc_token() == "offline-token"

            if expected_error:
                exception = CacheException if expected_error == "Token" else IDaaSException
                with pytest.raises(exception) as caught:
                    obtain()
                assert_safe_chain(caught.value, error_code, caplog)
                assert origins == ([] if expected_error == "Token" else ["Token"])
                assert tunnels == expected
            else:
                obtain()
                assert origins == (["Token", "PAM", "PAM", "Token"] if probe_pool_reuse else ["Token", "PAM"])
                assert tunnels == expected
            return {"attempts": attempts, "user_agents": user_agents}
        finally:
            factory.reset()
