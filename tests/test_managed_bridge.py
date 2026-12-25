"""Opt-in consumer rehearsal inside tests/isolation/listeners only."""
from contextlib import contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
from threading import Thread
import time

import pytest

from bmcyber.constants.DGateway import DGateway as G
from bmcyber.interface import HAProxy
from bmcyber.interface.Applications import route_for


class Sandbox(BaseHTTPRequestHandler):
    def handle(self):
        try:
            super().handle()
        except ConnectionError:
            pass  # A TLS-only check closes without HTTP.

    def do_GET(self):
        self.send_response(200 if self.path == '/' else 404)
        self.end_headers()
        self.wfile.write(b'bmsandbox-dev')


def exchange(store, data):
    proc = subprocess.run([sys.executable, '-m', 'bmcyber.managed', 'exchange', store],
                          input=json.dumps(data), text=True, capture_output=True, timeout=5, check=True)
    return json.loads(proc.stdout)


@contextmanager
def gateway(root, routes):
    config = HAProxy.configuration('gateway.test', root / 'bundle.pem', routes, standard_https=True)
    config = config.replace(' transparent\n', '\n').replace(
        '    user haproxy\n    group haproxy', '    nbthread 1')
    path = root / 'candidate.cfg'
    path.write_text(config)
    binary = os.environ['BMCYBER_HAPROXY']
    subprocess.run([binary, '-c', '-f', path], check=True, timeout=5)
    with subprocess.Popen([binary, '-db', '-f', path]) as proc:
        try:
            for _ in range(60):
                if proc.poll() is not None:
                    pytest.fail('gateway exited')
                try:
                    with socket.create_connection((G.VIP, 443), timeout=.2):
                        break
                except ConnectionRefusedError:
                    time.sleep(.05)
            else:
                pytest.fail('gateway startup timeout')
            yield
        finally:
            proc.terminate()


def client(bmops, root, fingerprint, expected, success):
    # The consumer's own interpreter owns its endpoint check. Only DNS is substituted.
    subprocess.run([bmops / '.venv/bin/python', '-B', '-c', '''
from pathlib import Path
import socket, sys
from bmops.entity.Enrollment import Certificate
from bmops.interface.EndpointCheck import check_client
ca, vip, fingerprint, body, success = sys.argv[1:]
result = check_client("bmsandbox.test", vip, Path(ca), Certificate("1", "", fingerprint),
                      body.encode(), resolver=lambda name, port, **kw: socket.getaddrinfo(vip, port, **kw))
print(result)
if result.passed != (success == "True") or not result.connected:
    raise SystemExit(1)
if body == "wrong" and result.application is not False:
    raise SystemExit(1)
if (body == "withdrawn" or fingerprint == "0" * 64) and result.certificate is not False:
    raise SystemExit(1)
''', root / 'ca.pem', G.VIP, fingerprint, expected, str(success)], cwd=bmops, check=True, timeout=10)


@pytest.mark.skipif(not os.environ.get('BMCYBER_TEST_BMOPS'), reason='isolated BMOps fixture only')
def test_bmsandbox_bridge(tmp_path, monkeypatch):
    assert os.environ.get('BMCYBER_PRIVATE_APACHE')
    bmops = Path(os.environ['BMCYBER_TEST_BMOPS'])
    sandbox = Path(os.environ['BMCYBER_TEST_SANDBOX'])
    scope = json.loads((sandbox / 'bmops.json').read_bytes())
    register = json.loads((Path(__file__).parent / 'managed/bmsandbox.jsonl').read_text().splitlines()[0])
    assert register['resource_id'] == scope['application'] + '-' + scope['environment']
    tmp_path.chmod(0o700)
    policy = dict(owner='bmops', reserved_names=['gateway.test'], approvals={})
    (tmp_path / 'registry.json').write_text('{"version":1,"routes":{}}')
    path = tmp_path / 'policy.json'
    path.write_text(json.dumps(policy))
    staged = exchange(tmp_path, register)
    policy['approvals'][register['resource_id']] = dict(expected_revision=1, candidate=staged['candidate'])
    path.write_text(json.dumps(policy))
    base = {k: v for k, v in register.items() if k != 'route'}
    active = exchange(tmp_path, dict(base, operation='activate', expected_revision=1))
    declaration = active['candidate']
    assert declaration['load_balancing']['enabled'] and active['inspection'] == 'incomplete'
    route = route_for(declaration['application'], declaration['load_balancing'])
    monkeypatch.setattr(G, 'VIP', '127.0.0.2')
    monkeypatch.setattr(G, 'INTERNAL_NETWORK', '127.0.0.1/32')
    monkeypatch.setattr(G, 'NODES', {'only': ('lo', '127.0.0.3', 1)})
    cert, key = tmp_path / 'ca.pem', tmp_path / 'key'
    monkeypatch.setattr(G, 'CA_FILE', cert)
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=bmsandbox.test', '-addext', 'subjectAltName=DNS:bmsandbox.test',
                    '-keyout', key, '-out', cert], capture_output=True, timeout=10, check=True)
    fingerprint = sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    # The readiness listener never receives the application key.
    ready = tmp_path / 'ready'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=gateway.test', '-addext', 'subjectAltName=DNS:gateway.test',
                    '-keyout', ready, '-out', tmp_path / 'ready.crt'],
                   capture_output=True, timeout=10, check=True)
    (tmp_path / 'bundle.pem').write_bytes((tmp_path / 'ready.crt').read_bytes() + ready.read_bytes())
    with ThreadingHTTPServer(('127.0.0.3', route.node_port), Sandbox) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with gateway(tmp_path, [route]):
                client(bmops, tmp_path, fingerprint, 'bmsandbox-dev', True)
                client(bmops, tmp_path, fingerprint, 'wrong', False)
                client(bmops, tmp_path, '0' * 64, 'bmsandbox-dev', False)
            disabled = exchange(tmp_path, dict(base, operation='disable', expected_revision=2))
            assert not disabled['candidate']['load_balancing']['enabled']
            with gateway(tmp_path, []):
                client(bmops, tmp_path, fingerprint, 'withdrawn', False)
        finally:
            server.shutdown()
            thread.join(3)
