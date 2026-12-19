"""Opt-in HAProxy integration on private loopback sockets with a disposable PEM."""
from contextlib import ExitStack
from http.client import HTTPResponse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import socket
import ssl
import subprocess
from threading import Thread
import time

import pytest

from bmcyber.constants.DGateway import DGateway as G
from bmcyber.interface import Applications, HAProxy


def test_native_tls_routing_and_client_address(tmp_path, monkeypatch):
    binary = os.environ.get('BMCYBER_HAPROXY')
    if not binary:
        pytest.skip('Set BMCYBER_HAPROXY to a local HAProxy binary')
    cert, key, pem = (tmp_path / file for file in ('cert', 'key', 'bundle.pem'))
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', str(key), '-out', str(cert), '-days', '1', '-subj', '/CN=gateway.test',
                    '-addext', 'subjectAltName=DNS:gateway.test,DNS:shop.test,DNS:files.test'],
                   check=True, capture_output=True, timeout=10)
    pem.write_bytes(cert.read_bytes() + key.read_bytes())
    context = ssl.create_default_context(cafile=str(cert))
    monkeypatch.setattr(G, 'VIP', '127.0.0.2')
    with socket.socket() as probe:
        probe.bind((G.VIP, 0))
        monkeypatch.setattr(G, 'PORT', probe.getsockname()[1])

    forwarded = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == '/status' and not self.headers.get('X-Shop-Client-IP'):
                self.send_response(204 if self.server.healthy else 503)
                self.end_headers()
                return
            forwarded.append((self.command, self.path))
            self.send_response(200)
            self.end_headers()
            if self.command == 'HEAD':
                return
            self.wfile.write(f"{self.server.server_port} {self.headers['X-Shop-Client-IP']} "
                             f"{self.headers.get('X-Forwarded-For')}".encode())

        do_POST = do_OPTIONS = do_HEAD = do_PUT = do_PATCH = do_DELETE = do_GET

        def log_message(self, *args):
            pass

    def request(sni, host, path='/', address=G.VIP, method='GET'):
        with socket.create_connection((address, G.PORT), timeout=2) as connection:
            with context.wrap_socket(connection, server_hostname=sni) as tls:
                tls.sendall((f'{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n'
                             'X-Shop-Client-IP: 192.0.2.1\r\nX-Forwarded-For: 192.0.2.2\r\n\r\n').encode())
                with HTTPResponse(tls, method=method) as response:
                    response.begin()
                    return response.status, response.read()

    with ExitStack() as stack:
        servers = []
        for _ in range(3):
            server = stack.enter_context(ThreadingHTTPServer(('127.0.0.1', 0), Handler))
            server.healthy = True
            Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
            servers.append(server)
        directory = tmp_path / 'applications'
        directory.mkdir()
        endpoints = {
            'shop': [('GET', '/'), ('POST', '/count'), ('OPTIONS', '/count'), ('GET', '/get_count')],
            'files': [('GET', '/'), ('GET', '/count'), ('HEAD', '/metadata'),
                      ('PUT', '/file'), ('PATCH', '/file'), ('DELETE', '/file')],
            'gateway': [],
        }
        for app, group in [('shop', servers[:2]), ('files', servers[2:]), ('gateway', servers[:1])]:
            (directory / f'{app}.json').write_text(json.dumps({
                'version': 1, 'application': app, 'load_balancing': {
                    'enabled': True, 'hostname': app + '.test', 'health_check': '/status',
                    'client_ip_header': 'X-Shop-Client-IP',
                    'endpoints': [{'method': method, 'path': path} for method, path in endpoints[app]],
                    'backends': [f'127.0.0.1:{item.server_port}' for item in group],
                },
            }))
        config = HAProxy.configuration('gateway.test', pem, Applications.load(tmp_path).routes)
        # No privileged binds or account changes in the test process.
        config = config.replace(' transparent ', ' ').replace(
            '    user haproxy\n    group haproxy', '    nbthread 1')
        path = tmp_path / 'haproxy.cfg'
        path.write_text(config)
        subprocess.run([binary, '-c', '-f', str(path)], check=True, timeout=5)
        process = stack.enter_context(subprocess.Popen([binary, '-db', '-f', str(path)]))
        stack.callback(process.terminate)
        for _ in range(50):
            try:
                ready = request('gateway.test', f'gateway.test:{G.PORT}', '/ready', '127.0.0.1')
                break
            except ConnectionRefusedError:
                time.sleep(0.05)
        else:
            pytest.fail('HAProxy did not start')
        assert ready[0] == 204
        for sni, host, uri in [('gateway.test', 'gateway.test', '/'), ('files.test', 'shop.test', '/'),
                               ('shop.test', 'shop.test', '/ready'), ('shop.test', 'unknown.test', '/')]:
            assert request(sni, host, uri)[0] == 403
        assert request('shop.test', 'shop.test', address='127.0.0.1')[0] == 403
        for method, uri in [
            ('GET', '/status'), ('GET', '/admin'), ('GET', '/count'), ('HEAD', '/get_count'),
            ('POST', '/get_count'), ('DELETE', '/count'), ('POST', '/Count'), ('POST', '/count/'),
            ('POST', '/count/extra'), ('POST', '/%63ount'), ('POST', '/other/../count'),
            ('GET', '/admin?path=/get_count'), ('GET', '//get_count'),
        ]:
            assert request('shop.test', 'shop.test', uri, method=method)[0] == 403, (method, uri)
        assert request('files.test', 'files.test', '/count', method='POST')[0] == 403
        assert request('files.test', 'files.test', '/metadata')[0] == 403
        assert not forwarded
        for method, uri in [('GET', '/get_count?site=example'), ('POST', '/count'), ('OPTIONS', '/count')]:
            assert request('shop.test', 'shop.test', uri, method=method)[0] == 200
            assert forwarded[-1] == (method, uri)
        expected = [(200, f'{item.server_port} 127.0.0.1 None'.encode()) for item in servers]
        for method, uri in endpoints['files']:
            result = request('files.test', 'files.test', uri, method=method)
            assert result == ((200, b'') if method == 'HEAD' else expected[2])
            assert forwarded[-1] == (method, uri)
        assert {request('shop.test', f'shop.test:{G.PORT}') for _ in range(4)} == set(expected[:2])
        servers[0].healthy = False
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if all(request('shop.test', 'shop.test') == expected[1] for _ in range(4)):
                break
            time.sleep(0.25)
        else:
            pytest.fail('unhealthy backend still receiving requests')
