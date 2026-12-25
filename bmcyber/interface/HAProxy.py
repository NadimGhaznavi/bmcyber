"""Route encrypted connections by ClientHello name to dedicated K3s Services."""
from bmcyber.constants.DGateway import DGateway as G


def readiness(name):
    return (f'{G.CURL} -q --noproxy {name} --silent --show-error --fail --max-time 1 '
            f'--resolve {name}:{G.PORT}:127.0.0.1 https://{name}:{G.PORT}{G.READY_PATH}')


def managed_configuration(name, pem):
    return configuration(name, pem, (G.RECCITY, G.MYCOUNT_STAGE, G.MYCOUNT_ORIGIN),
                         standard_https=True, wait_for_checks=True,
                         proxy_v2_route=G.MYCOUNT_STAGE, worker_routes=(G.MYCOUNT_ORIGIN,))


def configuration(name, pem, routes=(), *, standard_https=False,
                  wait_for_checks=False, proxy_v2_route=None, worker_routes=()):
    # Only the gateway operator can select a complete, reviewed internal route.
    if proxy_v2_route is not None and (proxy_v2_route.public or proxy_v2_route not in routes):
        raise ValueError
    if any(route.public or route not in routes for route in worker_routes):
        raise ValueError
    listener = G.HTTPS_PORT if standard_https else G.PORT
    # Only the standby probe terminates locally. The VIP never holds an app key.
    frontend = f"""global
    user haproxy
    group haproxy
    ssl-default-bind-options ssl-min-ver TLSv1.2

defaults
    mode tcp
    timeout connect 3s
    timeout client 60s
    timeout server 60s
    timeout check 3s

frontend readiness
    mode http
    timeout http-request 5s
    bind 127.0.0.1:{G.PORT} ssl crt {pem} strict-sni
    acl local_client src 127.0.0.1
    acl expected_sni ssl_fc_sni -i {name}
    acl expected_host hdr(host) -i {name}:{G.PORT}
    http-request return status 204 if local_client expected_sni expected_host METH_GET {{ path {G.READY_PATH} }}
    http-request deny deny_status 403

frontend gateway
    bind {G.VIP}:{listener} transparent
    tcp-request inspect-delay 5s
    tcp-request content accept if {{ req.ssl_hello_type 1 }}
    tcp-request content reject
"""
    startup = " init-state fully-down" if wait_for_checks else ""
    pools = []
    for route in routes:
        proxy = ' send-proxy-v2' if route == proxy_v2_route else ''
        pool = f'app_{route.application}'
        condition = f'{{ req.ssl_sni -i {route.hostname} }}'
        if not route.public:
            condition += f' {{ src {G.INTERNAL_NETWORK} }}'
        frontend += f'    use_backend {pool} if {condition}\n'
        # check-ssl applies only to probes. Client traffic already carries TLS.
        targets = G.WORKERS if proxy or route in worker_routes else {
            node: address for node, (_, address, _) in G.NODES.items()}
        servers = '\n'.join(
            f'    server {node} {address}:{route.node_port} check check-ssl '
            f'check-sni {route.hostname} verify required verifyhost {route.hostname} '
            f'ca-file {G.CA_FILE} inter 1s fall 1 rise 2{startup}{proxy}'
            for node, address in targets.items())
        pools.append(f"""
backend {pool}
    balance roundrobin
    option redispatch
{servers}
""")
    # Deliberately no default backend, including for unknown or absent SNI.
    return frontend + ''.join(pools)
