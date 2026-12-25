import json
from pathlib import Path
import subprocess
import sys

import pytest

from bmcyber.interface.Applications import load
from bmcyber.managed import preview

FIXTURE = Path(__file__).parent / 'managed/bmsandbox.jsonl'
REGISTER = json.loads(FIXTURE.read_text().splitlines()[0])


def test_preview_is_disabled_v2(tmp_path):
    result = preview(REGISTER)
    declaration = result['candidate']
    directory = tmp_path / 'applications'
    directory.mkdir()
    (directory / 'managed-bmsandbox-dev.json').write_text(json.dumps(declaration))
    assert load(tmp_path).routes == ()
    assert declaration['load_balancing'] == dict(REGISTER['route'], enabled=False, public=False)
    assert result['dry_run'] and result['desired_revision'] is None
    assert set(result['gateways']) == {'paris', 'kermit', 'islands'}
    assert all(set(row.values()) == {None} for row in result['gateways'].values())


@pytest.mark.parametrize('override', [
    {'version': True}, {'expected_revision': -1}, {'expected_revision': False},
    {'owner': '../'}, {'resource_id': 'A'}, {'operation': 'deploy'}, {'key': 'secret'},
    *[{'route': dict(REGISTER['route'], **extra)} for extra in (
        {'public': True}, {'enabled': True}, {'node_port': 443}, {'hostname': 'bad name'})],
])
def test_bad_envelope(override):
    with pytest.raises(ValueError):
        preview(dict(REGISTER, **override))


def test_json_lines():
    text = FIXTURE.read_text() + '{"owner":"secret","owner":"duplicate"}\n'
    proc = subprocess.run([sys.executable, '-m', 'bmcyber.managed', 'preview'],
                          input=text, capture_output=True, text=True, timeout=5)
    assert proc.returncode == 1 and not proc.stderr and 'secret' not in proc.stdout
    results = list(map(json.loads, proc.stdout.splitlines()))
    assert [r['operation'] for r in results[:-1]] == ['register', 'activate', 'inspect']
    assert results[-1]['error'] == 'invalid_request'


@pytest.fixture
def store(tmp_path):
    tmp_path.chmod(0o700)
    (tmp_path / 'registry.json').write_text('{"version":1,"routes":{}}')
    policy = {'owner': 'bmops', 'reserved_names': ['gateway.test', 'legacy.test'], 'approvals': {}}
    (tmp_path / 'policy.json').write_text(json.dumps(policy))
    return tmp_path


def submit(store, operation, revision, **overrides):
    from bmcyber.activity.ManagedRoutes import exchange
    data = dict(REGISTER, operation=operation, expected_revision=revision)
    if operation not in ('register', 'validate', 'update'):
        del data['route']
    return exchange(store, Path(__file__).resolve().parents[1], dict(data, **overrides))


def approve(store, result):
    path = store / 'policy.json'
    policy = json.loads(path.read_bytes())
    policy['approvals']['bmsandbox-dev'] = {
        'expected_revision': result['desired_revision'], 'candidate': result['candidate']}
    path.write_text(json.dumps(policy))


def test_lifecycle(store):
    assert submit(store, 'validate', 0)['status'] == 'validated'
    first = submit(store, 'register', 0)
    assert first == submit(store, 'register', 0)
    assert first['state'] == 'disabled'
    with pytest.raises(ValueError, match='approval_required'):
        submit(store, 'activate', 1)
    approve(store, first)
    active = submit(store, 'activate', 1)
    assert active['candidate']['load_balancing']['enabled']
    assert active == submit(store, 'inspect', 0)
    with pytest.raises(ValueError, match='disable_first'):
        submit(store, 'retire', 2)
    disabled = submit(store, 'disable', 2)
    assert disabled['state'] == 'disabled'
    observations(store, disabled)
    updated = submit(store, 'update', 3, route={'hostname': 'new.test', 'node_port': 31000})
    assert updated['desired_revision'] == 4
    with pytest.raises(ValueError, match='approval_required'):
        submit(store, 'activate', 4)
    assert submit(store, 'retire', 4)['state'] == 'retired'
    with pytest.raises(ValueError, match='stale_revision'):
        submit(store, 'register', 0)


def test_migration_boundaries(store):
    submit(store, 'register', 0)
    before = (store / 'registry.json').read_bytes()
    for hostname, port in [('count.osoyalce.com', 31000), ('legacy.test', 31000),
                           ('GATEWAY.test', 31000), ('bmsandbox.test', 31000),
                           ('other.test', 30443)]:
        with pytest.raises(ValueError, match='route_conflict'):
            submit(store, 'register', 0, resource_id='other',
                   route={'hostname': hostname, 'node_port': port})
    with pytest.raises(ValueError, match='foreign_owner'):
        submit(store, 'inspect', 1, owner='other')
    with pytest.raises(ValueError, match='stale_revision'):
        submit(store, 'update', 0)
    assert (store / 'registry.json').read_bytes() == before


def test_store_permissions_and_lock(store):
    from bmcyber.interface.RouteStore import locked
    with locked(store), pytest.raises(BlockingIOError):
        submit(store, 'register', 0)
    store.chmod(0o755)
    with pytest.raises(PermissionError):
        submit(store, 'register', 0)


def observations(store, result):
    import time
    for node in result['gateways']:
        path = store / f'bmsandbox-dev.{node}.json'
        row = dict(resource_id='bmsandbox-dev', node=node, observed_at=int(time.time()),
                   active_revision=result['desired_revision'], candidate=result['candidate'],
                   listener=True, backend_tls=True, vip_owner=node == 'paris')
        path.write_text(json.dumps(row))


@pytest.mark.parametrize('change, expected', [
    ({'observed_at': 0}, 'expired'), ({'active_revision': 0}, 'drift'),
    ({'candidate': {}}, 'drift'), ({'node': 'paris'}, 'unobserved'),
    ({'listener': False}, 'listener_down'), ({'backend_tls': None}, 'backend_unverified'),
])
def test_inspection(store, change, expected):
    approve(store, submit(store, 'register', 0))
    active = submit(store, 'activate', 1)
    assert active['inspection'] == 'incomplete'
    observations(store, active)
    assert submit(store, 'inspect', 0)['inspection'] == 'observed'
    path = store / 'bmsandbox-dev.kermit.json'
    row = json.loads(path.read_bytes())
    path.write_text(json.dumps(dict(row, vip_owner=True)))
    assert submit(store, 'inspect', 0)['inspection'] == 'ownership_conflict'
    path.write_text(json.dumps(dict(row, **change)))
    seen = submit(store, 'inspect', 0)
    assert seen['inspection'] == 'incomplete'
    assert seen['gateways']['kermit']['error'] == expected


def test_interrupted_activation_and_restore(store):
    other = submit(store, 'register', 0, resource_id='other',
                   route={'hostname': 'second.test', 'node_port': 30444})
    disabled = submit(store, 'register', 0)
    approve(store, disabled)
    active = submit(store, 'activate', 1)
    observations(store, active)
    (store / 'bmsandbox-dev.islands.json').unlink()
    # Lost acknowledgement. Never increment or pretend all nodes switched.
    retry = submit(store, 'activate', 1)
    assert retry['desired_revision'] == 2 and retry['inspection'] == 'incomplete'
    restore = submit(store, 'disable', 2)
    assert restore['candidate'] == disabled['candidate']
    for operation in ('update', 'retire'):
        with pytest.raises(ValueError, match='withdrawal_unverified'):
            submit(store, operation, 3)
    with pytest.raises(ValueError, match='route_conflict'):
        submit(store, 'register', 0, resource_id='replacement')
    observations(store, restore)
    assert submit(store, 'inspect', 0)['inspection'] == 'observed'
    assert submit(store, 'retire', 3)['state'] == 'retired'
    assert other == submit(store, 'inspect', 0, resource_id='other')


def test_registry_write_failure_and_lost_reply(store, monkeypatch):
    import os
    from bmcyber.interface import RouteStore
    before = (store / 'registry.json').read_bytes()
    replace = os.replace

    def interrupted(*args):
        raise OSError

    with monkeypatch.context() as patch:
        patch.setattr(RouteStore.os, 'replace', interrupted)
        with pytest.raises(OSError):
            submit(store, 'register', 0)
    assert before == (store / 'registry.json').read_bytes()

    def lost_reply(*args):
        replace(*args)
        raise OSError

    with monkeypatch.context() as patch:
        patch.setattr(RouteStore.os, 'replace', lost_reply)
        with pytest.raises(OSError):
            submit(store, 'register', 0)
    original = submit(store, 'inspect', 0)
    assert original['desired_revision'] == 1
    assert original == submit(store, 'register', 0)
