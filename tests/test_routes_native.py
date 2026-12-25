"""Opt-in HAProxy integration with independent TLS identities on loopback."""
from contextlib import ExitStack
from http.client import HTTPResponse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import socket
import ssl
import subprocess
from threading import Thread
import time

import pytest

from bmcyber.constants.DGateway import DGateway as G
from bmcyber.entity.Applications import Route
from bmcyber.interface import HAProxy


def test_native_k3s_passthrough(tmp_path, monkeypatch):
    binary = os.environ.get('BMCYBER_HAPROXY')
    if not binary:
        pytest.skip('Set BMCYBER_HAPROXY to a local HAProxy binary')
    coexist = os.environ.get('BMCYBER_PRIVATE_APACHE')
    trust = tmp_path / 'ca.pem'
    certificates = {}
    for host in ('gateway.test', 'shop.test', 'files.test', 'apache.test'):
        cert, key = tmp_path / host, tmp_path / (host + '.key')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', key, '-out', cert, '-days', '1', '-subj', f'/CN={host}',
                        '-addext', f'subjectAltName=DNS:{host}'],
                       check=True, capture_output=True, timeout=10)
        with trust.open('ab') as bundle:
            bundle.write(cert.read_bytes())
        cert.write_bytes(cert.read_bytes() + key.read_bytes())
        certificates[host] = cert
    context = ssl.create_default_context(cafile=str(trust))
    monkeypatch.setattr(G, 'CA_FILE', trust)
    monkeypatch.setattr(G, 'VIP', '127.0.0.2')
    monkeypatch.setattr(G, 'INTERNAL_NETWORK', '127.0.0.1/32')
    nodes = {'one': ('lo', '127.0.0.3', 1), 'two': ('lo', '127.0.0.4', 2)}
    monkeypatch.setattr(G, 'NODES', nodes)
    with socket.socket() as probe:
        probe.bind((G.VIP, 0))
        monkeypatch.setattr(G, 'PORT', probe.getsockname()[1])

    if coexist:
        monkeypatch.setattr(G, 'PORT', 9443)

    class Handler(BaseHTTPRequestHandler):
        def handle(self):
            try:
                super().handle()
            except ConnectionError:
                pass  # TLS checks may close before HTTP.

        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(self.server.server_address[0].encode())

        def log_message(self, *args):
            pass

    def request(host, source='127.0.0.1', address=G.VIP):
        port = 443 if coexist and address != '127.0.0.1' else G.PORT
        with socket.create_connection((address, port), timeout=2, source_address=(source, 0)) as conn:
            with context.wrap_socket(conn, server_hostname=host) as tls:
                tls.sendall(f'GET /ready HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n'.encode())
                with HTTPResponse(tls) as response:
                    response.begin()
                    return response.status, response.read()

    def eventually(check):
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            try:
                if check():
                    return
            except (ConnectionError, TimeoutError, ssl.SSLEOFError):
                pass
            time.sleep(0.2)
        pytest.fail('gateway failed to converge')

    with ExitStack() as stack:
        if coexist:
            start_apache(stack, tmp_path, coexist, certificates['apache.test'])
            eventually(lambda: request('apache.test', address='127.0.0.6') == (200, b'apache'))
        routes = []
        servers = {}
        for app in ('shop', 'files'):
            port = 0
            host = app + '.test'
            for node, (_, address, _) in nodes.items():
                server = stack.enter_context(ThreadingHTTPServer((address, port), Handler))
                port = server.server_port
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                # A trusted certificate for the wrong name must fail health checks.
                identity = 'shop.test' if (app, node) == ('files', 'two') else host
                tls.load_cert_chain(certificates[identity])
                server.socket = tls.wrap_socket(server.socket, server_side=True)
                Thread(target=server.serve_forever, daemon=True).start()
                stack.callback(server.shutdown)
                servers[app, node] = server
            routes.append(Route(app, host, port, public=app == 'files'))

        config = HAProxy.configuration('gateway.test', certificates['gateway.test'],
                                       routes, standard_https=bool(coexist))
        config = config.replace(' transparent\n', '\n').replace(
            '    user haproxy\n    group haproxy', '    nbthread 1')
        # A separate test pool sends its first TLS check to a socket that
        # never answers. Its data endpoint is healthy and reports identity.
        stall = stack.enter_context(socket.socket())
        stall.bind(('127.0.0.3', 0))
        stall.listen()
        stall.settimeout(5)
        config = config.replace('    use_backend app_shop ', '''    use_backend app_startup if { req.ssl_sni -i startup.test } { src 127.0.0.1 }
    use_backend app_shop ''')
        port = servers['shop', 'one'].server_port
        config += f'''
backend app_startup
    server first 127.0.0.3:{port} check port {stall.getsockname()[1]} check-ssl check-sni shop.test verify required verifyhost shop.test ca-file {trust} inter 1s fall 1 rise 2
'''

        path = tmp_path / 'haproxy.cfg'
        path.write_text(config)
        subprocess.run([binary, '-c', '-f', path], check=True, timeout=5)
        process = stack.enter_context(subprocess.Popen([binary, '-db', '-f', path]))
        stack.callback(process.terminate)
        eventually(lambda: request('gateway.test', address='127.0.0.1')[0] == 204)
        # A trusted leaf with a mismatched hostname proves data reached
        # the backend while its first check was still unanswered.
        with stall.accept()[0] as check:
            check.settimeout(2)
            assert check.recv(1) == b'\x16'
            with pytest.raises(ssl.SSLCertVerificationError, match='Hostname mismatch'):
                request('startup.test')
        eventually(lambda: startup_withdrawn(request))
        eventually(lambda: {request('shop.test') for _ in range(4)} ==
                   {(200, b'127.0.0.3'), (200, b'127.0.0.4')})
        eventually(lambda: request('files.test') == (200, b'127.0.0.3'))
        for _ in range(4):
            assert request('files.test', '127.0.0.5') == (200, b'127.0.0.3')
        for host, source in [('shop.test', '127.0.0.5'), ('gateway.test', '127.0.0.1'),
                             ('unknown.test', '127.0.0.1'),
                             # Python omits SNI for a numeric server_hostname.
                             (G.VIP, '127.0.0.1')]:
            with pytest.raises((ConnectionResetError, ssl.SSLEOFError)):
                request(host, source)
        for node in ('one', 'two'):
            servers['shop', node].shutdown()
            servers['shop', node].server_close()
            if node == 'one':
                eventually(lambda: all(request('shop.test') == (200, b'127.0.0.4') for _ in range(4)))
        with pytest.raises((ConnectionError, TimeoutError, ssl.SSLEOFError)):
            request('shop.test')
        assert request('gateway.test', address='127.0.0.1')[0] == 204
        assert request('files.test')[0] == 200

        if coexist:
            assert request('apache.test', address='127.0.0.6') == (200, b'apache')


def start_apache(stack, root, apache, cert):
    (root / 'www').mkdir()
    (root / 'www/ready').write_bytes(b'apache')
    path = root / 'apache.conf'
    path.write_text(f'''ServerRoot "{root}"
DefaultRuntimeDir "{root}"
PidFile "{root}/apache.pid"
ErrorLog /dev/stderr
ServerName apache.test
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule ssl_module /usr/lib/apache2/modules/mod_ssl.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
User #{os.getuid()}
Group #{os.getgid()}
Listen 127.0.0.6:443
DocumentRoot "{root}/www"
SSLEngine on
SSLCertificateFile "{cert}"
SSLCertificateKeyFile "{cert}.key"
<Directory "{root}/www">
    Require all granted
</Directory>
''')
    subprocess.run([apache, '-t', '-f', path], check=True, timeout=5)
    process = stack.enter_context(subprocess.Popen([apache, '-X', '-f', path]))
    stack.callback(process.terminate)


def startup_withdrawn(request):
    try:
        request('startup.test')
    except ssl.SSLCertVerificationError:
        return False
    except (ConnectionResetError, ssl.SSLEOFError):
        return True
    return False
