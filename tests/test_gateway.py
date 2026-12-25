"""Gateway contracts use the same node inventory as native installation."""
import pytest

from bmcyber.constants.DGateway import DGateway as G
from bmcyber.constants.DBMCyber import DBMCyber
from bmcyber.interface import Gateway, HAProxy, Keepalived


@pytest.mark.parametrize('name', [
    '', 'localhost', '192.168.0.10', 'x..test', 'foo-.test', 'a.b/path', 'a.b:9443',
    'gateway.example\nhttp-request allow', '$(id).example', 'x' * 64 + '.test',
])
def test_gateway_name_is_one_dns_name(name):
    with pytest.raises(ValueError):
        Gateway.checked_name(name)


def test_gateway_listens_only_on_vip_and_loopback_without_application_routes():
    name = Gateway.checked_name('Gateway.Example')
    assert name == 'gateway.example'
    proxy = HAProxy.configuration(name, '/' + G.PEM)
    binds = [line.strip() for line in proxy.splitlines() if line.strip().startswith('bind ')]
    assert len(binds) == 2
    assert '192.168.0.10:9443 transparent' in binds[1] and 'ssl' not in binds[1]
    assert '127.0.0.1:9443' in binds[0] and 'strict-sni' in binds[0]
    assert {(addr, port) for _, addr, port in DBMCyber.CMDB_NETWORK} == {
        (G.VIP, G.PORT), ('127.0.0.1', G.PORT)}
    assert 'backend' not in proxy
    assert 'local_client expected_sni expected_host' in proxy
    assert proxy.strip().endswith('tcp-request content reject')
    probe = HAProxy.readiness(name)
    assert 'gateway.example:9443:127.0.0.1' in probe
    assert '--insecure' not in probe and G.VIP not in probe


def test_gateway_election_group_is_independent_and_symmetric():
    assert G.VRID != 86 and G.VIP != '192.168.0.50'
    addresses = {src for _, src, _ in G.NODES.values()}
    assert len(addresses) == len({p for _, _, p in G.NODES.values()}) == 3
    for node, (interface, src, priority) in G.NODES.items():
        probe = HAProxy.readiness('gateway.test')
        conf = Keepalived.configuration(node, probe)
        vip_lines = conf.split('virtual_ipaddress {')[1].split('}')[0].strip().splitlines()
        assert vip_lines == [f'{G.VIP}/32 dev {interface} preferred_lft 0']
        peers = conf.split('unicast_peer {')[1].split('}')[0].split()
        assert len(peers) == 2 and set(peers) == addresses - {src}
        for required in (f'unicast_src_ip {src}', f'priority {priority}', f'virtual_router_id {G.VRID}',
                         'state BACKUP', 'nopreempt', 'check_unicast_src',
                         'track_src_ip', 'unicast_fault_no_peer', 'init_fail', 'weight 0', probe):
            assert required in conf
        assert 'LAB_DB' not in conf and '192.168.0.50' not in conf


def test_standard_https_keeps_probe_private():
    from bmcyber.interface import HAProxy
    config = HAProxy.configuration('gateway.test', '/tmp/test.pem', standard_https=True)
    binds = [line.strip() for line in config.splitlines() if line.strip().startswith('bind ')]
    assert binds == ['bind 127.0.0.1:9443 ssl crt /tmp/test.pem strict-sni',
                     'bind 192.168.0.10:443 transparent']


def test_managed_startup_waits_for_every_verified_pool_member():
    from bmcyber.entity.Applications import Route

    route = Route('managed-reccity-dev', 'rec-city.lab.osoyalce.com', 30443)
    config = HAProxy.configuration('gateway.test', '/tmp/ready.pem', [route],
                                   standard_https=True, wait_for_checks=True)
    servers = [line for line in config.splitlines() if line.strip().startswith('server ')]
    assert len(servers) == len(G.NODES)
    for line in servers:
        assert 'check-ssl check-sni rec-city.lab.osoyalce.com verify required' in line
        assert line.endswith('fall 1 rise 2 init-state fully-down')


def test_proxy_protocol_is_scoped_to_reviewed_internal_route():
    from dataclasses import replace
    from bmcyber.entity.Applications import Route

    selected = Route('managed-mycount-dev', 'mycount-stage.lab.osoyalce.com', 30444)
    other = Route('managed-reccity-dev', 'rec-city.lab.osoyalce.com', 30443)
    args = ('gateway.test', '/tmp/ready.pem', [selected, other])
    assert 'send-proxy' not in HAProxy.configuration(*args)
    config = HAProxy.configuration(*args, proxy_v2_route=selected)
    servers = [line for line in config.splitlines() if 'send-proxy' in line]
    assert len(servers) == len(G.WORKERS) == 2
    assert {s.split()[2] for s in servers} == {'192.168.0.239:30444', '192.168.0.106:30444'}
    assert config.count(':30443 check ') == len(G.NODES)
    assert all(':30444 ' in line and line.endswith(' send-proxy-v2') for line in servers)
    with pytest.raises(ValueError):
        HAProxy.configuration(*args, proxy_v2_route=replace(selected, node_port=30445))
    public = replace(selected, public=True)
    with pytest.raises(ValueError):
        HAProxy.configuration('gateway.test', '/tmp/ready.pem', [public], proxy_v2_route=public)


def test_authenticated_origin_uses_local_workers_without_a_proxy_preface():
    from dataclasses import replace
    from bmcyber.entity.Applications import Route

    origin = Route('managed-mycount-prod', 'mycount-prod.lab.osoyalce.com', 30445)
    stage = Route('managed-mycount-dev', 'mycount-stage.lab.osoyalce.com', 30444)
    args = ('gateway.test', '/tmp/ready.pem', [origin, stage])
    config = HAProxy.configuration(*args, worker_routes=(origin,), proxy_v2_route=stage)
    servers = [s for s in config.splitlines() if ':30445 check ' in s]
    assert len(servers) == 2
    assert {s.split()[1] for s in servers} == set(G.WORKERS)
    assert all('send-proxy' not in s and 'verifyhost ' + origin.hostname in s for s in servers)
    assert config.count('send-proxy-v2') == 2
    with pytest.raises(ValueError):
        HAProxy.configuration(*args, worker_routes=(replace(origin, node_port=30446),))
    public = replace(origin, public=True)
    with pytest.raises(ValueError):
        HAProxy.configuration('gateway.test', '/tmp/ready.pem', [public], worker_routes=(public,))
