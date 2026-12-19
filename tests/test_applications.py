"""An independent application needs only a registration file."""
import json
from pathlib import Path

import pytest

from bmcyber.interface import Applications, HAProxy, JournalPolicy
from bmcyber.interface.ServiceControl import owned_resources
from bmcyber.constants.DInstallation import DInstallation


def test_documented_example_and_source_registrations_are_valid(tmp_path):
    root = Path(__file__).resolve().parents[1]
    Applications.load(root)
    guide = (root / 'pages/applications.md').read_text()
    example = json.loads(guide.split('```json')[1].split('```')[0])
    write(tmp_path, example)
    apps = Applications.load(tmp_path)
    assert not apps.routes
    assert [rule.jail for rule in apps.rules] == ['bmcyber-orders-bad', 'bmcyber-orders-auth']


def test_mycount_public_operations_are_explicit_and_disabled(tmp_path):
    root = Path(__file__).resolve().parents[1]
    data = json.loads((root / 'applications/mycount.json').read_text())
    assert data['load_balancing']['enabled'] is False
    data['load_balancing']['enabled'] = True
    write(tmp_path, data, 'mycount')
    route, = Applications.load(tmp_path).routes
    assert {(item.method, item.path) for item in route.endpoints} == {
        ('POST', '/count'), ('OPTIONS', '/count'), ('GET', '/get_count'),
    }


def declaration():
    return {
        'version': 1, 'application': 'orders',
        'load_balancing': {
            'enabled': True, 'hostname': 'Orders.Example',
            'backends': ['worker1:8080', '[2001:db8::2]:8080'], 'health_check': '/status',
            'endpoints': [{'method': 'GET', 'path': '/orders'}, {'method': 'POST', 'path': '/items'}],
        },
        'protection': {
            'verified': False, 'journal_unit': 'orders-api.service',
            'rules': [
                {'name': 'bad', 'event': 'bad_request', 'find_time': 60, 'max_retry': 3},
                {'name': 'auth', 'event': 'auth_failure', 'find_time': 300, 'max_retry': 5},
            ],
        },
    }


def write(root, data, name='orders'):
    directory = root / 'applications'
    directory.mkdir(exist_ok=True)
    path = directory / f'{name}.json'
    path.write_text(json.dumps(data))
    return path


@pytest.mark.parametrize('omit', [None, 'protection', 'load_balancing'])
def test_independent_capabilities(tmp_path, omit):
    data = declaration()
    if omit:
        del data[omit]
    write(tmp_path, data)
    apps = Applications.load(tmp_path)
    files = JournalPolicy.configuration(apps.rules)
    proxy = HAProxy.configuration('gateway.example', 'test.pem', apps.routes)
    if omit == 'load_balancing':
        assert 'backend' not in proxy
    else:
        assert 'http-request deny deny_status 403 if { path /ready }' in proxy
        assert 'ssl_fc_sni -i orders.example' in proxy
        assert 'hdr(host) -i orders.example orders.example:9443' in proxy
        assert [line.strip() for line in proxy.splitlines() if 'set-var(txn.route)' in line] == [
            'http-request set-var(txn.route) str(orders) if sni_orders host_orders { method GET } { path /orders }',
            'http-request set-var(txn.route) str(orders) if sni_orders host_orders { method POST } { path /items }',
        ]
        assert 'http-request set-header X-Client-IP %[src]' in proxy
        assert 'http-check send meth GET uri /status' in proxy
        assert 'balance roundrobin' in proxy
        assert 'server node2 [2001:db8::2]:8080 check' in proxy
    if omit == 'protection':
        assert not files
    else:
        assert JournalPolicy.jail_names(files) == ('bmcyber-orders-bad', 'bmcyber-orders-auth')
        assert b'findtime = 300' in files['etc/fail2ban/jail.d/bmcyber-orders-auth.conf']
        assert b'maxretry = 3' in files['etc/fail2ban/jail.d/bmcyber-orders-bad.conf']
        for key, value in files.items():
            assert b'mycount' not in value
            if 'filter.d' in key:
                assert b'_SYSTEMD_UNIT=orders-api.service' in value
                assert b'^%(__prefix_line)sSECURITY event=' in value
            else:
                assert b'enabled = false' in value


@pytest.mark.parametrize('omitted', [True, False])
def test_no_public_endpoints_keeps_checks_and_denies_requests(tmp_path, omitted):
    data = declaration()
    if omitted:
        del data['load_balancing']['endpoints']
    else:
        data['load_balancing']['endpoints'] = []
    write(tmp_path, data)
    apps = Applications.load(tmp_path)
    assert apps.routes[0].endpoints == ()
    proxy = HAProxy.configuration('gateway.example', 'test.pem', apps.routes)
    assert 'set-var(txn.route)' not in proxy
    assert 'http-request deny deny_status 403 unless { var(txn.route) -m found }' in proxy
    assert 'http-check send meth GET uri /status' in proxy


@pytest.mark.parametrize('items', [
    None, {}, 'GET /orders', [None], [{}], [{'path': '/orders'}], [{'method': 'GET'}],
    [{'method': 'GET', 'path': '/orders', 'extra': True}],
    [{'method': 'GET', 'path': '/orders'}] * 2,
    *[[{'method': value, 'path': '/orders'}] for value in
      (None, [], 'get', 'GET POST', 'GET\n', 'CONNECT', 'TRACE', '*')],
    *[[{'method': 'GET', 'path': value}] for value in
      (False, '', 'orders', '/status', '/ready', '/orders*', '/orders?x', '/x#y',
       '/a//b', '/./b', '/a/..', '/%2F', '/a b', '/a\nbackend other')],
])
def test_invalid_endpoints_rejected_even_when_disabled(tmp_path, items):
    data = declaration()
    data['load_balancing'].update(enabled=False, endpoints=items)
    write(tmp_path, data)
    with pytest.raises(ValueError, match='orders.json'):
        Applications.load(tmp_path)


@pytest.mark.parametrize('field,value', [
    ('version', True), ('version', 2), ('application', 'other'), ('extra', {}),
    ('load_balancing.enabled', 'yes'), ('load_balancing.hostname', 'name.test\nmore'),
    ('load_balancing.backends', []), ('load_balancing.backends', ['host:0']),
    ('load_balancing.backends', ['host:65536']), ('load_balancing.backends', ['host:80 check']),
    ('load_balancing.backends', ['Host:80', 'host:80']),
    ('load_balancing.health_check', '/status\nbackend other'),
    ('load_balancing.client_ip_header', 'Host'), ('protection.verified', 1),
    ('protection.journal_unit', 'x.service + _COMM=test'), ('protection.rules', []),
    ('protection.rules.0.name', '../other'), ('protection.rules.0.event', 'invalid.*'),
    ('protection.rules.0.find_time', False), ('protection.rules.0.max_retry', -1),
    ('protection.rules.0.name', 'x' * 64), ('protection.rules.1.name', 'bad'),
    ('protection.rules.1.event', 'bad_request'),
])
def test_invalid_declarations_are_rejected_with_the_filename(tmp_path, field, value):
    data = declaration()
    cursor = data
    *keys, last = field.split('.')
    for key in keys:
        cursor = cursor[int(key) if key.isdigit() else key]
    cursor[last] = value
    write(tmp_path, data)
    with pytest.raises(ValueError, match='orders.json'):
        Applications.load(tmp_path)


def test_duplicates_and_empty_catalogue(tmp_path):
    data = declaration()
    path = write(tmp_path, data)
    path.write_text('{"application":"a","application":"orders"}')
    with pytest.raises(ValueError, match='duplicate field'):
        Applications.load(tmp_path)
    path.unlink()
    assert Applications.load(tmp_path) == Applications.Applications()
    write(tmp_path, data)
    data['application'] = 'books'
    data['load_balancing']['hostname'] = 'orders.example'
    write(tmp_path, data, 'books')
    with pytest.raises(ValueError, match='duplicate hostname'):
        Applications.load(tmp_path)
    del data['load_balancing']
    write(tmp_path, data, 'books')
    with pytest.raises(ValueError, match='duplicate jail or journal event'):
        Applications.load(tmp_path)


def test_ownership_requires_complete_pairs_and_rejects_old_layout(tmp_path):
    marker = tmp_path / 'marker'
    base = [target for _, target in DInstallation.SERVICE_RESOURCES]
    for extra in [
        ['etc/fail2ban/jail.d/bmcyber-orders-auth.conf'],
        ['etc/fail2ban/filter.d/bmcyber-mycount.conf', 'etc/fail2ban/jail.d/bmcyber-mycount.local'],
        [f'etc/fail2ban/{part}.d/other.conf' for part in ('jail', 'filter')],
        [f'etc/fail2ban/{part}.d/../other.conf' for part in ('jail', 'filter')],
    ]:
        marker.write_text(json.dumps(base + extra))
        with pytest.raises(ValueError, match='ownership|owned jail'):
            owned_resources(marker)
