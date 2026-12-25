import json
import os
from pathlib import Path
import shutil
import subprocess
import zipfile

import pytest

ROOT = Path(__file__).resolve().parents[1]
from bmcyber.constants.DInstallation import DInstallation
from bmcyber.constants.DService import DService
from bmcyber.constants.DGateway import DGateway as G
from bmcyber.constants.DFail2ban import DFail2ban
from bmcyber.entity.Applications import Route
from bmcyber.interface import Applications, HAProxy, JournalPolicy
from bmcyber.interface.Installation import Installation, relative_path
from bmcyber.interface.ServiceInstallation import ServiceInstallation
from maintenance import retire_mycount_043 as retirement
from scripts import install as install_cli


class Firewall:
    def __init__(self):
        self.present = False
        self.checked = False

    def initialize(self, *, check=False):
        self.checked = check

    def exists(self):
        return self.present

    def inspect(self):
        return {}

    def uninstall(self):
        self.present = False


@pytest.fixture
def deployment(tmp_path):
    destination = tmp_path / 'prod'
    calls = []
    venv = destination / DInstallation.VENV_DIR

    def run(arguments, **kwargs):
        calls.append(arguments)
        if arguments[:3] == [DInstallation.SYSTEM_PYTHON, '-m', 'venv']:
            assert arguments[3] == str(venv)
            (venv / 'bin').mkdir(parents=True, exist_ok=True)
            (venv / 'bin/python').write_text('test interpreter')
            (venv / 'pyvenv.cfg').write_text('home = /usr/bin\n')
        elif arguments[0] == str(venv / 'bin/python'):
            assert (arguments[1:3] == ['-m', 'pip']
                    or arguments[1:3] == ['-B', '-c']
                    or arguments[1:4] == ['-I', '-B', '-c']
                    or arguments[1:4] in (['-B', '-m', 'bmcyber'], ['-B', '-m', 'bmcyber.client']))
            assert kwargs['cwd'] == destination
            assert 'PYTHONPATH' not in kwargs['env']
            assert kwargs['env']['PYTHONNOUSERSITE'] == '1'
            assert (venv / 'bin/python').is_file()
        elif arguments[0] == str(destination / 'scripts/bmcyber-client'):
            assert (venv / 'bin/python').is_file()
        elif arguments[0] == DInstallation.SYSTEM_PYTHON:
            assert arguments[1:4] == ['-I', '-B', '-c']
        elif arguments[0] in (G.HAPROXY, G.KEEPALIVED):
            assert arguments[1] == ('-c' if arguments[0] == G.HAPROXY else '--config-test')
            assert Path(arguments[-1]).read_text()
        elif arguments[0] == G.OPENSSL:
            assert arguments[1] == 'verify'
        else:
            assert arguments[0] in ('systemctl', 'fail2ban-client', 'groupadd'), arguments
        output = "['set', 'loglevel', 'INFO']" if arguments[-1] == '-d' else 'ok'
        return subprocess.CompletedProcess(arguments, 0, stdout=output, stderr='')

    server = tmp_path / 'fail2ban-server'
    server.write_text('#! /usr/bin/python3\n')
    firewall = Firewall()
    checkout = tmp_path / 'checkout'
    for tree in DInstallation.COPY_TREES:
        source = ROOT / 'tests/fixtures' if tree == 'applications' else ROOT
        shutil.copytree(source / tree, checkout / tree, ignore=shutil.ignore_patterns('__pycache__'))
    for name in DInstallation.COPY_FILES:
        shutil.copy2(ROOT / name, checkout / name)
    host = ServiceInstallation(checkout, destination, root=tmp_path / 'host', run=run,
                               which=lambda executable: str(server) if executable == DFail2ban.SERVER else executable,
                               firewall=firewall)
    installation = Installation(checkout, destination=destination, host=host, run=run)
    return installation, host, calls


def test_check_is_read_only_and_missing_dependency_precedes_changes(deployment):
    installation, host, calls = deployment
    installation.apply('install', check=True)
    assert not installation.destination.exists()
    assert host.firewall.checked
    assert not any(call[0] in ('systemctl', 'groupadd') for call in calls)
    host.which = lambda name: None if name == 'fail2ban-client' else name
    for check in (True, False):
        with pytest.raises(ValueError, match='fail2ban-client'):
            installation.apply('install', check=check)
        assert not installation.destination.exists()


def gateway_inputs(root):
    for relative, text in ((G.NAME_FILE, 'gateway.example'), (G.PEM, 'external test bundle'),
                           ('proc/sys/kernel/hostname', 'kermit.lab.osoyalce.com')):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(0o600)
    (root / 'sys/class/net/eno1').mkdir(parents=True)


def test_gateway_upgrades_from_core_preserving_shared_services(deployment):
    installation, host, calls = deployment
    installation.apply('install')
    assert not any((host.root / f).exists() for f in G.FILES)
    gateway_inputs(host.root)
    shared = host.root / 'etc/keepalived/keepalived.conf'
    shared.parent.mkdir()
    shared.write_text('vrrp_instance LAB_DB {}')
    calls.clear()
    installation.apply('upgrade', check=True)
    assert not any((host.root / f).exists() for f in G.FILES)
    assert [cmd[0] for cmd in calls if cmd[0] in (G.OPENSSL, G.HAPROXY, G.KEEPALIVED)] == [
        G.OPENSSL, G.HAPROXY, G.KEEPALIVED]
    assert not any(cmd[0] == 'systemctl' for cmd in calls)
    installation.apply('upgrade')
    assert all((host.root / f).is_file() for f in G.FILES)
    assert 'unicast_src_ip 192.168.0.176' in (host.root / G.VRRP_CONFIG).read_text()
    assert 'https://gateway.example:9443/ready' in (host.root / G.FILES[2]).read_text()
    assert calls.index(['systemctl', 'enable', '--now', G.PROXY]) < calls.index(
        ['systemctl', 'enable', '--now', G.VRRP])
    calls.clear()
    installation.apply('upgrade')
    assert '192.168.0.10/32 dev eno1 preferred_lft 0' in (host.root / G.VRRP_CONFIG).read_text()
    assert calls.index(['systemctl', 'stop', G.VRRP]) < calls.index(['systemctl', 'stop', G.PROXY])
    assert calls.index(['systemctl', 'stop', G.PROXY]) < calls.index(['systemctl', 'stop', DService.UNIT])
    (host.root / G.NAME_FILE).unlink()
    with pytest.raises(FileNotFoundError):
        installation.apply('upgrade')
    installation.apply('uninstall')
    assert not any((host.root / f).exists() for f in G.FILES)
    assert shared.read_text() == 'vrrp_instance LAB_DB {}'
    assert (host.root / G.PEM).read_text() == 'external test bundle'
    assert not any(cmd[-1] in ('keepalived.service', 'haproxy.service', 'httpd.service') for cmd in calls)


def managed_gateway(deployment):
    installation, host, calls = deployment
    gateway_inputs(host.root)
    installation.apply('install')
    routes = (Route('managed-reccity-dev', 'rec-city.lab.osoyalce.com', 30443),
              Route('managed-mycount-dev', 'mycount-stage.lab.osoyalce.com', 30444),
              Route('managed-mycount-prod', 'mycount-prod.lab.osoyalce.com', 30445))
    proxy = host.root / G.PROXY_CONFIG
    proxy.write_text(HAProxy.configuration('gateway.example', host.root / G.PEM, routes,
                     standard_https=True, wait_for_checks=True, proxy_v2_route=routes[1],
                     worker_routes=(routes[2],)))
    calls.clear()
    return proxy


def test_managed_gateway_survives_repeated_upgrade(deployment):
    installation, host, calls = deployment
    proxy = managed_gateway(deployment)
    expected = proxy.read_bytes()
    installation.apply('upgrade', check=True)
    assert not any(cmd[0] == 'systemctl' for cmd in calls)
    assert host.gateway_files[G.PROXY_CONFIG] == expected == proxy.read_bytes()
    for _ in range(2):
        installation.apply('upgrade')
        assert proxy.read_bytes() == expected
        constants = (installation.destination / installation.version_file).read_text()
        assert '("Gateway HTTPS", "192.168.0.10", 443)' in constants
        assert '("Gateway readiness", "127.0.0.1", 9443)' in constants


@pytest.mark.parametrize('change', ['withdrawn', 'unknown', 'competing', 'missing'])
def test_managed_gateway_refuses_unreviewed_replacement_before_stop(deployment, change):
    installation, host, calls = deployment
    proxy = managed_gateway(deployment)
    if change == 'missing':
        proxy.unlink()
    elif change == 'competing':
        (installation.checkout / 'applications/shop.json').write_text(json.dumps({
            'version': 2, 'application': 'shop', 'load_balancing': {
                'enabled': True, 'hostname': 'shop.example', 'node_port': 30449}}))
    elif change == 'withdrawn':
        proxy.write_text(proxy.read_text().replace(' send-proxy-v2', ''))
    else:
        proxy.write_text(proxy.read_text().replace('30445', '30446'))
    before = proxy.read_bytes() if proxy.exists() else None
    marker = installation.destination / DInstallation.VERSION_MARKER
    marker.write_text('previous')
    for check in (True, False):
        with pytest.raises(ValueError, match='gateway'):
            installation.apply('upgrade', check=check)
        assert not any(cmd[0] == 'systemctl' for cmd in calls)
        assert (proxy.read_bytes() if proxy.exists() else None) == before
        assert marker.read_text() == 'previous'


@pytest.mark.parametrize('broken', [G.OPENSSL, G.HAPROXY, G.KEEPALIVED])
def test_gateway_rejects_failed_candidate_before_stopping(deployment, broken):
    installation, host, calls = deployment
    gateway_inputs(host.root)
    installation.apply('install')
    previous = (host.root / G.PROXY_CONFIG).read_bytes()
    original = host.run
    calls.clear()

    def reject(args, **kwargs):
        if args[0] == broken:
            raise subprocess.CalledProcessError(1, args)
        return original(args, **kwargs)

    host.run = reject
    for check in (True, False):
        with pytest.raises(subprocess.CalledProcessError):
            installation.apply('upgrade', check=check)
    assert not any(cmd[0] == 'systemctl' for cmd in calls)
    assert (host.root / G.PROXY_CONFIG).read_bytes() == previous


def test_gateway_rejects_exposed_keys_and_unowned_files(deployment):
    installation, host, _ = deployment
    gateway_inputs(host.root)
    (host.root / G.PEM).chmod(0o644)
    with pytest.raises(ValueError, match='private gateway'):
        installation.apply('install')
    (host.root / G.PEM).chmod(0o600)
    (host.root / G.PROXY_CONFIG).write_text('unrelated')
    with pytest.raises(ValueError, match='unowned gateway'):
        installation.apply('install')
    assert not installation.destination.exists()


def test_install_reinstall_upgrade_uninstall_and_reinstall_preserve_operator_data(deployment):
    installation, host, calls = deployment
    installation.apply('install')
    base = installation.destination
    assert (base / '.deployment-version').read_text().strip() == installation.metadata['VERSION']
    assert (base / '.venv/bin/python').is_file()
    assert json.loads((base / '.installation-manifest.json').read_text())['venv_owned']
    assert (base / 'bmcyber/constants/DBMCyber.py').is_file()
    assert ['systemctl', 'enable', '--now', 'bmcyber.service'] in calls
    configuration = base / 'conf/bmcyber.json'
    data = json.loads(configuration.read_text())
    data['ban']['base_hours'] = 21
    configuration.write_text(json.dumps(data))
    default = host.root / DFail2ban.JAIL.format('bmcyber-mycount-flood')
    jail = default.with_suffix('.local')
    jail.write_text('[bmcyber-mycount-flood]\nignoreip = 127.0.0.0/8 ::1 192.0.2.99\n')
    unrelated = host.root / 'etc/fail2ban/jail.d/unrelated.local'
    unrelated.parent.mkdir(parents=True, exist_ok=True)
    unrelated.write_text('[unrelated]\nenabled = false\n')
    (base / 'operator-notes.txt').write_text('keep me')
    installation.apply('install')
    installation.apply('upgrade')
    assert calls.count([DInstallation.SYSTEM_PYTHON, '-m', 'venv', str(base / '.venv')]) == 1
    assert sum(command[1:4] == ['-m', 'pip', 'install'] for command in calls) == 3
    assert json.loads(configuration.read_text())['ban']['base_hours'] == 21
    assert '192.0.2.99' in jail.read_text()
    installation.apply('uninstall')
    installation.apply('uninstall')
    assert unrelated.exists()
    assert (base / 'operator-notes.txt').read_text() == 'keep me'
    assert configuration.exists()
    assert '192.0.2.99' in jail.read_text()
    assert not default.exists()
    assert not (base / '.deployment-version').exists()
    assert not (base / '.venv').exists()
    installation.apply('install')
    assert json.loads(configuration.read_text())['ban']['base_hours'] == 21
    assert '192.0.2.99' in jail.read_text()


def test_invalid_configuration_and_unowned_resources_fail_before_stopping(deployment):
    installation, host, calls = deployment
    target = host.root / 'etc/systemd/system/bmcyber.service'
    target.parent.mkdir(parents=True)
    target.write_text('unowned')
    with pytest.raises(ValueError, match='unowned'):
        installation.apply('install')
    assert target.read_text() == 'unowned'
    assert not installation.destination.exists()
    target.unlink()
    installation.apply('install')
    configuration = installation.destination / 'conf/bmcyber.json'
    configuration.write_text('{"ban":{"base_hours":0}}')
    calls.clear()
    with pytest.raises(ValueError):
        installation.apply('upgrade')
    assert not any(call[:2] == ['systemctl', 'stop'] for call in calls)
    # Uninstall must still work when retained configuration is invalid.
    installation.apply('uninstall')
    assert configuration.exists()


def test_failed_activation_never_advances_success_marker(deployment):
    installation, host, _ = deployment
    def failed_health():
        raise subprocess.CalledProcessError(1, 'health')
    host.health = failed_health
    with pytest.raises(subprocess.CalledProcessError):
        installation.apply('install')
    assert not (installation.destination / '.deployment-version').exists()
    assert (installation.destination / '.installation-manifest.json').exists()
    installation.apply('uninstall')


@pytest.mark.parametrize('action', ['install', 'upgrade'])
def test_fail2ban_readiness_timeout_prevents_deployment_success(deployment, monkeypatch, action):
    installation, host, calls = deployment
    marker = installation.destination / DInstallation.VERSION_MARKER
    if action == 'upgrade':
        installation.apply('install')
        marker.write_text('previous\n')
        calls.clear()

    installation.apply(action, check=True)
    assert [DFail2ban.CLIENT, 'ping'] not in calls
    normal_run = host.control.jails.run

    def unresponsive(command, **kwargs):
        if command == [DFail2ban.CLIENT, 'ping']:
            raise subprocess.TimeoutExpired(command, kwargs['timeout'])
        return normal_run(command, **kwargs)

    host.control.jails.run = unresponsive
    monkeypatch.setattr(DFail2ban, 'READY_TIMEOUT', 0.01)
    with pytest.raises(subprocess.TimeoutExpired):
        installation.apply(action)
    assert not any(cmd[:2] == [DFail2ban.CLIENT, 'reload'] for cmd in calls)
    if action == 'upgrade':
        assert marker.read_text() == 'previous\n'
    else:
        assert not marker.exists()


def test_symlink_and_manifest_escape_rejected(deployment, tmp_path):
    installation, host, _ = deployment
    outside = tmp_path / 'outside'
    outside.mkdir()
    target = host.root / 'etc/systemd'
    target.parent.mkdir(parents=True)
    target.symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match='symlink'):
        installation.apply('install')
    assert not installation.destination.exists()
    with pytest.raises(ValueError):
        relative_path('../outside')


def test_empty_enforcement_removal_hooks():
    import configparser
    action = configparser.ConfigParser(interpolation=None)
    action.read(ROOT / 'fail2ban/action.d/bmcyber.conf')
    for hook in ('actionunban', 'actionstop', 'actionflush'):
        assert action['Definition'][hook] == ''
    assert '<matches>' not in action['Definition']['actionban']
    assert '<bantime>' not in action['Definition']['actionban']


def test_mycount_jails_are_disabled_and_have_independent_policies():
    import configparser
    config = configparser.ConfigParser(interpolation=None)
    rules = Applications.load(ROOT / 'tests/fixtures').rules
    files = JournalPolicy.configuration(rules)
    assert [(rule.jail, rule.event, rule.max_retry) for rule in rules] == [
        ('bmcyber-mycount-flood', 'collection_request', 60),
        ('bmcyber-mycount-malformed', 'malformed_payload', 5)]
    for rule in rules:
        jail = rule.jail
        assert not rule.verified
        config.read_string(files[DFail2ban.JAIL.format(jail)].decode())
        section = config[jail]
        assert not section.getboolean('enabled')
        assert section['backend'] == 'systemd'
        assert 'logpath' not in section
        assert section['filter'] == jail
        assert section.getint('findtime') == 60
        assert section.getint('maxretry') == rule.max_retry
        assert section['usedns'] == 'no'
        assert section['action'] == f'bmcyber[source={jail}]'


def test_uninstall_needs_no_fail2ban_client_when_daemon_is_inactive(deployment):
    installation, host, calls = deployment
    installation.apply('install')
    normal_run = host.control.jails.run

    def inactive(command, **kwargs):
        if command[:2] == ['systemctl', 'is-active']:
            calls.append(command)
            return subprocess.CompletedProcess(command, DFail2ban.INACTIVE)
        return normal_run(command, **kwargs)

    host.control.jails.run = inactive
    host.which = lambda executable: None if executable in (DFail2ban.CLIENT, DFail2ban.SERVER) else executable
    calls.clear()
    installation.apply('uninstall', check=True)
    installation.apply('uninstall')
    assert not any(command[0] == DFail2ban.CLIENT for command in calls)


def test_unsafe_owned_jail_is_rejected_before_stopping(deployment, tmp_path):
    installation, host, calls = deployment
    installation.apply('install')
    jail = host.root / DFail2ban.JAIL.format('bmcyber-mycount-flood')
    jail.unlink()
    jail.symlink_to(tmp_path / 'operator-data')
    for check in (True, False):
        calls.clear()
        with pytest.raises(ValueError, match='symlink'):
            installation.apply('uninstall', check=check)
        assert not any(command[:2] == ['systemctl', 'stop'] for command in calls)


def test_service_lifecycle_leaves_fail2ban_running(deployment):
    installation, host, calls = deployment
    installation.apply('install')
    calls.clear()
    installation.apply('upgrade')
    assert ['systemctl', 'stop', 'bmcyber.service'] in calls
    installation.apply('uninstall')
    assert not any(command == ['systemctl', 'stop', 'fail2ban.service'] or command == ['fail2ban-client', 'reload'] for command in calls)
    for jail in ("bmcyber-mycount-flood", "bmcyber-mycount-malformed"):
        assert ['fail2ban-client', 'stop', jail] in calls
        assert ['fail2ban-client', 'reload', '--if-exists', jail] in calls


def test_venv_preflight_and_dry_run_are_read_only(deployment):
    installation, host, calls = deployment
    installation.apply('install', check=True)
    assert not installation.destination.exists()
    assert [DInstallation.SYSTEM_PYTHON, '-I', '-B', '-c', 'import venv, ensurepip'] in calls
    assert not any('-m' in cmd and 'pip' in cmd for cmd in calls)
    assert not any(cmd[1:3] == ['-m', 'venv'] for cmd in calls)
    installation.apply('install')
    calls.clear()
    installation.apply('upgrade', check=True)
    assert not any(cmd[1:3] == ['-m', 'venv'] for cmd in calls)
    assert not any('pip' in cmd for cmd in calls)


@pytest.mark.parametrize('check', [True, False])
@pytest.mark.parametrize('failure', ['missing journal bindings', 'system journal is not readable'])
def test_journal_preflight_fails_before_host_or_file_changes(deployment, check, failure):
    installation, host, calls = deployment
    normal_run = host.run

    def fail_journal(command, **kwargs):
        if '-c' in command and 'from systemd import journal' in command[-1]:
            calls.append(command)
            raise subprocess.CalledProcessError(1, command, stderr=failure)
        return normal_run(command, **kwargs)

    host.run = fail_journal
    with pytest.raises(subprocess.CalledProcessError) as error:
        installation.apply('install', check=check)
    assert error.value.stderr == failure
    assert not installation.destination.exists()
    assert not any(command[0] in ('systemctl', 'groupadd') for command in calls)


@pytest.mark.parametrize('action', ['install', 'upgrade'])
@pytest.mark.parametrize('check', [True, False])
def test_journal_preflight_accepts_fedora_fail2ban_flags(deployment, action, check):
    installation, host, calls = deployment
    if action == 'upgrade':
        installation.apply('install')
        calls.clear()
    Path(host.which(DFail2ban.SERVER)).write_text('#! /usr/bin/python3 -sP\n')

    installation.apply(action, check=check)

    probes = [cmd for cmd in calls if 'from systemd import journal' in cmd[-1]]
    assert len(probes) == 1
    assert probes[0][:-1] == [DInstallation.SYSTEM_PYTHON, '-I', '-B', '-c']


@pytest.mark.parametrize('launcher', [
    '#!/opt/dev/mycount/.venv/bin/python -sP',
    '#!/usr/bin/env python3',
    '#!/usr/bin/python3-other -sP',
    '/usr/bin/python3',
    '#!',
    '',
])
def test_journal_preflight_rejects_invalid_fail2ban_interpreters(deployment, launcher):
    installation, host, calls = deployment
    Path(host.which(DFail2ban.SERVER)).write_text(launcher + '\n')
    with pytest.raises(ValueError, match='Fail2ban must use the host interpreter'):
        installation.apply('install', check=True)
    assert not installation.destination.exists()
    assert not any('from systemd import journal' in cmd[-1] for cmd in calls)


def test_uninstall_needs_no_journal(deployment):
    installation, host, calls = deployment
    installation.apply('install')
    host.which = lambda executable: None if executable == DFail2ban.SERVER else executable
    calls.clear()
    installation.apply('uninstall')
    assert not any('-c' in command or command[0] == DFail2ban.SERVER for command in calls)


@pytest.mark.parametrize('damage', ['missing-config', 'missing-python', 'development-home', 'global-packages'])
def test_damaged_owned_environment_is_rejected_before_stopping(deployment, damage):
    installation, host, calls = deployment
    installation.apply('install')
    marker = installation.destination / DInstallation.VERSION_MARKER
    before = marker.stat().st_mtime_ns
    venv = installation.destination / DInstallation.VENV_DIR
    if damage == 'missing-config':
        (venv / 'pyvenv.cfg').unlink()
    elif damage == 'missing-python':
        (venv / 'bin/python').unlink()
    elif damage == 'development-home':
        (venv / 'pyvenv.cfg').write_text('home = /opt/dev/mycount/.venv/bin\n')
    else:
        (venv / 'pyvenv.cfg').write_text('include-system-site-packages = true\n')
    for check in (True, False):
        calls.clear()
        with pytest.raises(ValueError, match='Production virtual environment'):
            installation.apply('upgrade', check=check)
        assert not any(command[0] == 'systemctl' for command in calls)
        assert marker.stat().st_mtime_ns == before
    installation.apply('uninstall')
    assert not venv.exists()


@pytest.mark.parametrize('entry', ['-e ./package', '-e./package', '--editable=./package',
                                  'dependency @ file:///opt/dev/package'])
def test_development_requirements_are_rejected_without_mutation(deployment, tmp_path, entry):
    installation, _, calls = deployment
    checkout = tmp_path / 'source'
    checkout.mkdir()
    for tree in DInstallation.COPY_TREES:
        shutil.copytree(ROOT / tree, checkout / tree, ignore=shutil.ignore_patterns('__pycache__'))
    (checkout / DInstallation.REQUIREMENTS_FILE).write_text(entry + '\n')
    installation.checkout = checkout
    for check in (True, False):
        with pytest.raises(ValueError, match='must not use editable or /opt/dev'):
            installation.apply('install', check=check)
    assert not installation.destination.exists()
    assert calls == []


@pytest.mark.parametrize('phase', ['pip-check', 'runtime-import'])
def test_python_validation_failure_preserves_marker_and_prevents_activation(deployment, phase):
    installation, _, calls = deployment
    installation.apply('install')
    marker = installation.destination / DInstallation.VERSION_MARKER
    before = marker.stat().st_mtime_ns
    normal_run = installation.run

    def fail_validation(command, **kwargs):
        if ((phase == 'pip-check' and command[1:4] == ['-m', 'pip', 'check'])
                or (phase == 'runtime-import' and command[1:3] == ['-B', '-c'])):
            raise subprocess.CalledProcessError(1, command)
        return normal_run(command, **kwargs)

    installation.run = fail_validation
    calls.clear()
    with pytest.raises(subprocess.CalledProcessError):
        installation.apply('upgrade')
    assert marker.stat().st_mtime_ns == before
    assert not any(command[:2] == ['systemctl', 'enable'] for command in calls)


def test_python_environment_does_not_inherit_development_or_user_site_settings(deployment, monkeypatch):
    installation, _, _ = deployment
    for key in ('PYTHONPATH', 'PYTHONHOME', 'VIRTUAL_ENV', 'PIP_TARGET', 'PIP_PREFIX', 'PIP_USER'):
        monkeypatch.setenv(key, '/opt/dev/example')
    environment = installation.python_environment()
    assert environment['PYTHONNOUSERSITE'] == '1'
    assert not any(key in environment for key in ('PYTHONPATH', 'PYTHONHOME', 'VIRTUAL_ENV',
                                                  'PIP_TARGET', 'PIP_PREFIX', 'PIP_USER'))


def test_pip_failure_retains_old_version_and_owned_venv_for_retry(deployment):
    installation, _, calls = deployment
    installation.apply('install')
    original_version = (installation.destination / '.deployment-version').read_text()
    original_run = installation.run

    def fail_pip(command, **kwargs):
        if command[1:4] == ['-m', 'pip', 'install']:
            raise subprocess.CalledProcessError(1, command)
        return original_run(command, **kwargs)

    installation.run = fail_pip
    with pytest.raises(subprocess.CalledProcessError):
        installation.apply('upgrade')
    assert (installation.destination / '.deployment-version').read_text() == original_version
    assert (installation.destination / '.venv/bin/python').is_file()
    assert json.loads((installation.destination / '.installation-manifest.json').read_text())['venv_owned']
    assert not any(cmd[:2] == ['systemctl', 'enable'] for cmd in calls[-3:])
    installation.run = original_run
    installation.apply('upgrade')
    assert (installation.destination / '.deployment-version').read_text() == original_version


def test_failed_first_dependency_install_can_be_uninstalled(deployment):
    installation, _, _ = deployment
    normal_run = installation.run

    def fail_install(command, **kwargs):
        if command[1:4] == ['-m', 'pip', 'install']:
            raise subprocess.CalledProcessError(1, command)
        return normal_run(command, **kwargs)

    installation.run = fail_install
    with pytest.raises(subprocess.CalledProcessError):
        installation.apply('install')
    assert not (installation.destination / '.deployment-version').exists()
    assert (installation.destination / '.venv').is_dir()
    installation.apply('uninstall')
    assert not (installation.destination / '.venv').exists()


def test_unowned_environment_is_never_replaced_or_removed(deployment):
    installation, _, _ = deployment
    installation.apply('install')
    manifest = installation.destination / '.installation-manifest.json'
    record = json.loads(manifest.read_text())
    record['venv_owned'] = False
    manifest.write_text(json.dumps(record))
    with pytest.raises(ValueError, match='unowned virtual environment'):
        installation.apply('upgrade', check=True)
    assert (installation.destination / '.venv').exists()
    installation.apply('uninstall')
    assert (installation.destination / '.venv').exists()


def test_production_launchers_never_use_global_python():
    unit = (ROOT / 'systemd/bmcyber.service').read_text()
    launcher = (ROOT / 'scripts/bmcyber-client').read_text()
    services_launcher = (ROOT / 'scripts/services').read_text()
    action = (ROOT / 'fail2ban/action.d/bmcyber.conf').read_text()
    assert 'ExecStart=/opt/prod/bmcyber/.venv/bin/python -B -m bmcyber' in unit
    assert 'cd /opt/prod/bmcyber' in launcher
    assert 'exec /opt/prod/bmcyber/.venv/bin/python -B -m bmcyber.client' in launcher
    assert 'exec /opt/prod/bmcyber/.venv/bin/python -B -m bmcyber.services' in services_launcher
    assert '/usr/bin/python3' not in unit + launcher + services_launcher
    assert '/opt/prod/bmcyber/scripts/bmcyber-client' in action


@pytest.mark.parametrize('timed_out', [False, True])
def test_cli_shows_both_diagnostic_streams_only_for_failed_check(deployment, monkeypatch, capsys, timed_out):
    installation, _, _ = deployment
    normal_run = installation.run

    def fail_check(command, **kwargs):
        if command[1:4] == ['-m', 'pip', 'check']:
            assert kwargs['capture_output'] and kwargs['check']
            if timed_out:
                raise subprocess.TimeoutExpired(command, 30, output=b'partial result\n', stderr=b'check stalled\n')
            raise subprocess.CalledProcessError(1, command, output='dependency conflict\n', stderr='check failed\n')
        return normal_run(command, **kwargs)

    installation.run = fail_check
    monkeypatch.setattr(install_cli, 'Installation', lambda _: installation)
    monkeypatch.setattr(install_cli.os, 'geteuid', lambda: 0)
    with pytest.raises(SystemExit) as failure:
        install_cli.main(['install'])
    assert failure.value.code == 1
    out, err = capsys.readouterr()
    assert out == ''
    assert 'pip' in err and 'check' in err
    assert err.endswith('partial result\ncheck stalled\n' if timed_out else 'dependency conflict\ncheck failed\n')
    assert not (installation.destination / DInstallation.VERSION_MARKER).exists()


def test_real_venv_imports_deployed_app_without_source_checkout(tmp_path, monkeypatch, capfd):
    """Use an offline dummy pyzmq wheel to test installation mechanics, not ZeroMQ."""
    checkout = tmp_path / 'source'
    checkout.mkdir()
    for tree in DInstallation.COPY_TREES:
        shutil.copytree(ROOT / tree, checkout / tree,
                        ignore=shutil.ignore_patterns('__pycache__', '.venv', '*.pyc'))
    for name in DInstallation.COPY_FILES:
        shutil.copy2(ROOT / name, checkout / name)
    wheels = tmp_path / 'wheels'
    wheels.mkdir()

    def wheel(version):
        dist = f'pyzmq-{version}.dist-info'
        with zipfile.ZipFile(wheels / f'pyzmq-{version}-py3-none-any.whl', 'w') as archive:
            archive.writestr('zmq/__init__.py', f'__version__ = "{version}"\nclass ZMQError(Exception): pass\n')
            archive.writestr(f'{dist}/METADATA', f'Metadata-Version: 2.1\nName: pyzmq\nVersion: {version}\n')
            archive.writestr(f'{dist}/WHEEL', 'Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n')
            archive.writestr(f'{dist}/RECORD', '')

    wheel('26.4.0')
    monkeypatch.setenv('PIP_NO_INDEX', '1')
    monkeypatch.setenv('PIP_FIND_LINKS', str(wheels))
    destination = tmp_path / 'deployed'
    activations = []

    class NoHost:
        def preflight(self, _): pass
        def stop(self): pass
        def configure(self): pass
        def start(self): activations.append('start')
        def health(self): pass
        def uninstall(self): pass

    installation = Installation(checkout, destination=destination, host=NoHost())
    prerequisites = subprocess.run([DInstallation.SYSTEM_PYTHON, '-I', '-B', '-c', 'import venv, ensurepip'],
                                   capture_output=True, text=True)
    if prerequisites.returncode:
        pytest.skip(f'Python venv unavailable: {prerequisites.stderr}')
    installation.apply('install', check=True)
    with monkeypatch.context() as cli:
        cli.setattr(install_cli, 'Installation', lambda _: installation)
        cli.setattr(install_cli.os, 'geteuid', lambda: 0)
        for action in ('install', 'upgrade'):
            if action == 'upgrade':
                wheel('26.4.1')
                (checkout / DInstallation.REQUIREMENTS_FILE).write_text('pyzmq==26.4.1\n')
            assert install_cli.main([action]) == 0
            expected = f"{action}: BMCyber {installation.metadata['VERSION']} deployed to {destination}.\n"
            assert capfd.readouterr() == (expected, '')
    python = destination / '.venv/bin/python'
    installed_version = subprocess.run([str(python), '-B', '-c', 'import zmq; print(zmq.__version__)'],
                                       cwd=destination, check=True, text=True, capture_output=True)
    assert installed_version.stdout.strip() == '26.4.1'
    assert activations == ['start', 'start']
    marker = destination / DInstallation.VERSION_MARKER
    before = marker.stat().st_mtime_ns
    with monkeypatch.context() as context:
        context.setattr(DInstallation, 'RUNTIME_IMPORTS', (*DInstallation.RUNTIME_IMPORTS, 'bmcyber.missing_module'))
        with pytest.raises(subprocess.CalledProcessError):
            installation.apply('upgrade')
    assert marker.stat().st_mtime_ns == before
    assert activations == ['start', 'start']
    checkout.rename(tmp_path / 'offline-source')
    environment = os.environ.copy()
    environment.pop('PYTHONPATH', None)
    environment.pop('PYTHONHOME', None)
    probe = subprocess.run([str(python), '-c',
                            'import sys, zmq, bmcyber.__main__; '
                            'print(sys.prefix); print(zmq.__file__); '
                            'print(bmcyber.__main__.__file__)'],
                           cwd=destination, env=environment, check=True, text=True,
                           capture_output=True)
    prefix, dependency, application = probe.stdout.strip().splitlines()
    assert Path(prefix).resolve() == (destination / '.venv').resolve()
    assert Path(dependency).is_relative_to(destination / '.venv')
    assert Path(application).is_relative_to(destination / 'bmcyber')
    subprocess.run([str(python), '-m', 'bmcyber', '--check-config',
                    '--config', str(destination / 'conf/bmcyber.json')],
                   cwd=destination, env=environment, check=True, capture_output=True)
    subprocess.run([str(python), '-B', '-m', 'bmcyber.client', '--help'],
                   cwd=destination, env=environment, check=True, capture_output=True)
    subprocess.run([str(python), '-B', '-m', 'bmcyber.services', '--help'],
                   cwd=destination, env=environment, check=True, capture_output=True)
    installation.apply('uninstall')
    assert not (destination / '.venv').exists()


def test_second_application_install_upgrade_remove_without_source_changes(deployment):
    installation, host, calls = deployment
    checkout = installation.checkout
    installation.apply('install')
    declaration = checkout / 'applications/shop.json'
    data = {
        'version': 2, 'application': 'shop',
        'load_balancing': {'enabled': True, 'hostname': 'shop.example', 'node_port': 30443},
        'protection': {'verified': False, 'journal_unit': 'shop.service',
                       'rules': [{'name': 'abuse', 'event': 'abuse', 'find_time': 120, 'max_retry': 1}]},
    }
    declaration.write_text(json.dumps(data))
    calls.clear()
    with pytest.raises(ValueError, match='configured gateway'):
        installation.apply('upgrade')
    assert not any(cmd[0] == 'systemctl' for cmd in calls)
    gateway_inputs(host.root)
    name = 'bmcyber-shop-abuse'
    jail = host.root / DFail2ban.JAIL.format(name)
    journal_filter = host.root / DFail2ban.FILTER.format(name)
    jail.write_text('foreign')
    with pytest.raises(ValueError, match='unowned'):
        installation.apply('upgrade')
    assert jail.read_text() == 'foreign'
    jail.unlink()
    installation.apply('upgrade', check=True)
    assert not jail.exists()
    assert not any(cmd[0] == 'systemctl' for cmd in calls)
    installation.apply('upgrade')
    assert 'findtime = 120' in jail.read_text()
    assert 'event=abuse' in journal_filter.read_text()
    assert 'backend app_shop' in (host.root / G.PROXY_CONFIG).read_text()
    assert 'req.ssl_sni -i shop.example' in (host.root / G.PROXY_CONFIG).read_text()
    assert 'count.osoyalce.com' not in (host.root / G.PROXY_CONFIG).read_text()
    assert not any(cmd[0] == G.OPENSSL and 'shop.example' in cmd for cmd in calls)
    assert [DFail2ban.CLIENT, 'reload', '--if-exists', name] in calls
    assert [DFail2ban.CLIENT, 'stop', name] not in calls
    assert Applications.load(installation.destination) == Applications.load(checkout)
    data['load_balancing']['node_port'] = 80
    declaration.write_text(json.dumps(data))
    calls.clear()
    with pytest.raises(ValueError, match='NodePort'):
        installation.apply('upgrade')
    assert not any(cmd[0] == 'systemctl' for cmd in calls)
    assert 'req.ssl_sni -i shop.example' in (host.root / G.PROXY_CONFIG).read_text()
    data['load_balancing'].update(node_port=30443, enabled=False)
    declaration.write_text(json.dumps(data))
    installation.apply('upgrade')
    assert 'backend app_shop' not in (host.root / G.PROXY_CONFIG).read_text()
    data['protection']['rules'][0]['max_retry'] = 0
    declaration.write_text(json.dumps(data))
    calls.clear()
    with pytest.raises(ValueError, match='max_retry'):
        installation.apply('upgrade')
    assert not any(cmd[0] == 'systemctl' for cmd in calls)
    override = jail.with_suffix('.local')
    override.write_text('[bmcyber-shop-abuse]\nenabled = false\n')
    declaration.unlink()
    installation.apply('upgrade')
    assert [DFail2ban.CLIENT, 'stop', name] in calls
    assert [DFail2ban.CLIENT, 'reload', '--if-exists', name] not in calls
    assert not jail.exists() and not journal_filter.exists()
    assert override.is_file()
    assert 'backend' not in (host.root / G.PROXY_CONFIG).read_text()
    assert (host.root / DFail2ban.JAIL.format('bmcyber-mycount-flood')).is_file()
    (checkout / 'applications/mycount.json').unlink()
    installation.apply('upgrade')
    assert not host.control.jails.names
    assert Applications.load(installation.destination).rules == ()
    installation.apply('uninstall')
    assert override.is_file()


def test_unmanaged_registration_fails_preflight_and_survives_removal(deployment):
    installation, host, calls = deployment
    installation.apply('install')
    unexpected = installation.destination / 'applications/foreign.json'
    unexpected.write_text('{}')
    calls.clear()
    with pytest.raises(ValueError, match='Unowned application'):
        installation.apply('upgrade')
    assert not any(cmd[0] == 'systemctl' for cmd in calls)
    installation.apply('uninstall')
    assert unexpected.read_text() == '{}'


@pytest.fixture
def islands(deployment):
    installation, host, calls = deployment
    base = installation.destination
    base.mkdir()
    resources = [
        'etc/systemd/system/bmcyber.service',
        'etc/fail2ban/action.d/bmcyber.conf',
        'etc/fail2ban/filter.d/bmcyber-mycount.conf',
        'etc/fail2ban/jail.d/bmcyber-mycount.local',
    ]
    payload = [installation.version_file]
    for relative in resources:
        target = host.root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text('installed ' + relative)
        payload.append(relative.removeprefix('etc/').replace('systemd/system/', 'systemd/'))
    for name in payload:
        path = base / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('original')
    (base / DInstallation.MANIFEST).write_text(json.dumps({
        'project': 'BMCyber', 'files': payload, 'venv_owned': True}))
    (base / DInstallation.VERSION_MARKER).write_text('0.4.3\n')
    (base / DInstallation.SERVICE_OWNERSHIP).write_text(json.dumps(resources, indent=2) + '\n')
    (host.root / 'etc/fail2ban/jail.d/other.local').write_text('[other]\nenabled = false\n')
    return installation, host, calls


def test_islands_cleanup_then_normal_upgrade(islands, tmp_path):
    installation, host, calls = islands
    base = installation.destination
    version = base / DInstallation.VERSION_MARKER
    marker = base / DInstallation.SERVICE_OWNERSHIP
    original = json.loads(marker.read_text())

    def snapshot():
        return {path: path.read_bytes() for path in tmp_path.rglob('*') if path.is_file()}

    before = snapshot()
    with pytest.raises(ValueError, match='ownership record'):
        installation.apply('upgrade', check=True)
    calls.clear()
    preview = retirement.cleanup(installation)
    assert all(name in preview for name in original[2:])
    assert not any('stop' in call for call in calls)
    assert snapshot() == before
    retirement.cleanup(installation, apply=True)
    assert [cmd for cmd in calls if 'stop' in cmd] == [
        ['fail2ban-client', 'stop', 'bmcyber-mycount-flood'],
        ['fail2ban-client', 'stop', 'bmcyber-mycount-malformed'],
    ]
    assert all(cmd[0] == 'fail2ban-client' or cmd[:2] == ['systemctl', 'is-active'] for cmd in calls)
    assert not any('reload' in cmd for cmd in calls)
    assert host.owned() == original[:2]
    assert version.read_text() == '0.4.3\n'
    after = snapshot()
    assert before.keys() - after.keys() == {host.root / path for path in original[2:]}
    assert not after.keys() - before.keys()
    assert [path for path in after if before[path] != after[path]] == [marker]
    calls.clear()
    retirement.cleanup(installation, apply=True)
    assert not calls and snapshot() == after
    installation.apply('upgrade', check=True)
    assert snapshot() == after
    installation.apply('upgrade')
    assert version.read_text().strip() == installation.metadata['VERSION']
    assert (host.root / 'etc/fail2ban/jail.d/bmcyber-mycount-flood.conf').is_file()
    assert not any((host.root / name).exists() for name in original[2:])
    assert not (base / 'maintenance').exists()


@pytest.mark.parametrize('damage', ['version', 'manifest', 'duplicate', 'gateway', 'extra',
                                    'missing-entry', 'symlink', 'directory', 'foreign'])
def test_cleanup_refuses_unexpected_ownership_before_stopping(islands, damage):
    installation, host, calls = islands
    base = installation.destination
    marker = base / DInstallation.SERVICE_OWNERSHIP
    names = json.loads(marker.read_text())
    jail = host.root / names[-1]
    if damage == 'version':
        (base / DInstallation.VERSION_MARKER).write_text('0.4.5\n')
    elif damage == 'manifest':
        manifest = base / DInstallation.MANIFEST
        data = json.loads(manifest.read_text())
        data['files'].pop()
        manifest.write_text(json.dumps(data))
    elif damage == 'symlink':
        jail.unlink()
        jail.symlink_to(host.root / names[0])
    elif damage == 'directory':
        jail.unlink()
        jail.mkdir()
    else:
        layouts = {'duplicate': names + names[:1], 'gateway': names + list(G.FILES),
                   'extra': names + ['etc/unknown'], 'missing-entry': names[:-1], 'foreign': names[:2]}
        marker.write_text(json.dumps(layouts[damage]))
    before = marker.read_bytes()
    for apply in (False, True):
        with pytest.raises(ValueError):
            retirement.cleanup(installation, apply=apply)
    assert not calls
    assert marker.read_bytes() == before and jail.exists()


@pytest.mark.parametrize('failure', ['-t', 'ping', 'stop'])
def test_cleanup_failure_leaves_files_owned(islands, failure):
    installation, host, calls = islands
    previous = host.run
    marker = installation.destination / DInstallation.SERVICE_OWNERSHIP
    before = marker.read_bytes()

    def broken(cmd, **options):
        if failure in cmd:
            raise subprocess.CalledProcessError(1, cmd)
        return previous(cmd, **options)

    host.run = host.control.jails.run = broken
    with pytest.raises(subprocess.CalledProcessError):
        retirement.cleanup(installation, apply=True)
    assert marker.read_bytes() == before
    assert all((host.root / path).exists() for path in json.loads(before))


def test_cleanup_resumes_after_interrupted_marker_write(islands, monkeypatch):
    installation, host, calls = islands
    marker = installation.destination / DInstallation.SERVICE_OWNERSHIP
    before = marker.read_bytes()

    def interrupted(*args):
        raise OSError('interrupted')

    with monkeypatch.context() as patch:
        patch.setattr(host, 'atomic_write', interrupted)
        with pytest.raises(OSError, match='interrupted'):
            retirement.cleanup(installation, apply=True)
    assert marker.read_bytes() == before
    assert not any((host.root / path).exists() for path in json.loads(before)[2:])
    retirement.cleanup(installation, apply=True)
    assert host.owned() == json.loads(before)[:2]


def test_cleanup_cli_requires_explicit_mode_and_root_for_apply(monkeypatch):
    monkeypatch.setattr(retirement.os, 'geteuid', lambda: 1000)
    for options in ([], ['--check', '--apply'], ['--app'], ['--apply']):
        with pytest.raises(SystemExit) as error:
            retirement.main(options)
        assert error.value.code == 2
