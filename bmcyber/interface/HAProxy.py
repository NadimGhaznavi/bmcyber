"""Render the shared TLS listener, private readiness probe and approved HTTP backends."""
from bmcyber.constants.DGateway import DGateway as G

BMFORGE_COMPONENT = {"id": "bmforge.haproxy", "spec_version": "0.1.0"}


def readiness(name):
    # curl uses the host trust store and the deployment hostname, even on a standby.
    return (f'{G.CURL} -q --noproxy {name} --silent --show-error --fail --max-time 1 '
            f'--resolve {name}:{G.PORT}:127.0.0.1 https://{name}:{G.PORT}{G.READY_PATH}')


def configuration(name, pem, routes=()):
    # Per-socket nonlocal binding lets a standby start without changing host sysctls.
    frontend = f"""global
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
    http-request return status 204 if local_client local_socket expected_sni expected_host METH_GET {{ path {G.READY_PATH} }}
"""
    if not routes:
        return frontend + '    http-request deny deny_status 403\n'

    # Keep the probe private even when an application uses the gateway DNS name.
    frontend += f"""    http-request deny deny_status 403 if local_socket
    http-request deny deny_status 403 if {{ path {G.READY_PATH} }}
    http-request deny deny_status 403 unless {{ hdr_cnt(host) eq 1 }}
    http-request del-header Forwarded
    http-request del-header X-Forwarded-For
    http-request del-header X-Real-IP
"""
    switches, backends = [], []
    for route in routes:
        app = route.application
        hostname = route.hostname
        frontend += f"""    acl sni_{app} ssl_fc_sni -i {hostname}
    acl host_{app} hdr(host) -i {hostname} {hostname}:{G.PORT}
"""
        # Assign a backend only for an explicit pair. Query arguments stay with the application.
        for endpoint in route.endpoints:
            frontend += (f'    http-request set-var(txn.route) str({app}) if sni_{app} host_{app} '
                         f'{{ method {endpoint.method} }} {{ path {endpoint.path} }}\n')
        switches.append(f'    use_backend app_{app} if {{ var(txn.route) -m str {app} }}')
        servers = '\n'.join(f'    server node{index} {endpoint} check'
                            for index, endpoint in enumerate(route.backends, 1))
        backends.append(f"""
backend app_{app}
    balance roundrobin
    http-request set-header {route.client_ip_header} %[src]
    http-request set-header X-Forwarded-Proto https
    option httpchk
    http-check send meth GET uri {route.health_check} ver HTTP/1.1 hdr Host {hostname}
    http-check expect rstatus ^2[0-9][0-9]$
{servers}
""")
    frontend += '    http-request deny deny_status 403 unless { var(txn.route) -m found }\n'
    return frontend + '\n'.join(switches) + '\n' + ''.join(backends)
