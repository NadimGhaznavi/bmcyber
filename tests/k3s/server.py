"""Temporary identity endpoint for an isolated K3s acceptance run."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import ssl


class Handler(BaseHTTPRequestHandler):
    def handle(self):
        # TLS health checks disconnect before sending an HTTP request.
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        if self.path != '/':
            self.send_error(404)
            return
        body = (os.environ['NODE_NAME'] + '\n').encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == '__main__':
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain('/tls/tls.crt', '/tls/tls.key')
    with ThreadingHTTPServer(('0.0.0.0', 8443), Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.serve_forever()
