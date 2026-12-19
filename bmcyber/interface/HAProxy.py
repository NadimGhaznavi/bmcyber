"""Render the zero-application TLS listener and its local readiness check."""
from bmcyber.constants.DGateway import DGateway as G

BMFORGE_COMPONENT = {"id": "bmforge.haproxy", "spec_version": "0.1.0"}


def readiness(name):
    # curl uses the host trust store and the deployment hostname, even on a standby.
    return (f'{G.CURL} -q --noproxy {name} --silent --show-error --fail --max-time 1 '
            f'--resolve {name}:{G.PORT}:127.0.0.1 https://{name}:{G.PORT}/ready')


def configuration(name, pem):
    # Per-socket nonlocal binding lets a standby start without changing host sysctls.
    return f"""global
    user haproxy
    group haproxy
    ssl-default-bind-options ssl-min-ver TLSv1.2

defaults
    mode http
    timeout connect 3s
    timeout client 15s
    timeout server 15s
    timeout http-request 5s

frontend gateway
    bind {G.VIP}:{G.PORT} transparent ssl crt {pem} strict-sni
    bind 127.0.0.1:{G.PORT} ssl crt {pem} strict-sni
    acl local_client src 127.0.0.1
    acl local_socket dst 127.0.0.1
    acl expected_sni ssl_fc_sni -i {name}
    acl expected_host hdr(host) -i {name}:{G.PORT}
    http-request return status 204 if local_client local_socket expected_sni expected_host METH_GET {{ path /ready }}
    http-request deny deny_status 403
"""
