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
        peers = conf.split('unicast_peer {')[1].split('}')[0].split()
        assert len(peers) == 2 and set(peers) == addresses - {src}
        for required in (f'unicast_src_ip {src}', f'priority {priority}', f'virtual_router_id {G.VRID}',
                         f'{G.VIP}/32 dev {interface}', 'state BACKUP', 'nopreempt', 'check_unicast_src',
                         'track_src_ip', 'unicast_fault_no_peer', 'init_fail', 'weight 0', probe):
            assert required in conf
        assert 'LAB_DB' not in conf and '192.168.0.50' not in conf


def test_standard_https_keeps_probe_private():
    from bmcyber.interface import HAProxy
    config = HAProxy.configuration('gateway.test', '/tmp/test.pem', standard_https=True)
    binds = [line.strip() for line in config.splitlines() if line.strip().startswith('bind ')]
    assert binds == ['bind 127.0.0.1:9443 ssl crt /tmp/test.pem strict-sni',
                     'bind 192.168.0.10:443 transparent']
