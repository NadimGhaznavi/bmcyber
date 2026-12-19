import json
import subprocess

import pytest

from bmcyber import services
from bmcyber.interface.Configuration import Configuration
from bmcyber.interface.MyCountJails import MyCountJails
from bmcyber.interface.ServiceControl import ServiceControl
from bmcyber.constants.DBMCyber import DBMCyber
from bmcyber.constants.DFail2ban import DFail2ban
from bmcyber.constants.DGateway import DGateway
from bmcyber.constants.DInstallation import DInstallation


CHECK = ['fail2ban-client', '-t']
START_FAIL2BAN = ['systemctl', 'start', 'fail2ban.service']
PING = ['fail2ban-client', 'ping']
RELOADS = [['fail2ban-client', 'reload', '--if-exists', jail] for jail in DFail2ban.JAILS]
START_JAILS = [START_FAIL2BAN, PING, *RELOADS]
STOP_JAILS = [['systemctl', 'is-active', '--quiet', 'fail2ban.service']]
for jail in DFail2ban.JAILS:
    STOP_JAILS += [['fail2ban-client', 'status', jail], ['fail2ban-client', 'stop', jail]]


@pytest.mark.parametrize('action,expected', [
    ('start', [CHECK, ['systemctl', 'start', 'bmcyber.service'], *START_JAILS]),
    ('stop', [*STOP_JAILS, ['systemctl', 'stop', 'bmcyber.service']]),
    ('restart', [CHECK, *STOP_JAILS, ['systemctl', 'stop', 'bmcyber.service'],
                 ['systemctl', 'start', 'bmcyber.service'], *START_JAILS]),
])
def test_cli_uses_shared_control_with_explicit_order(monkeypatch, tmp_path, action, expected):
    monkeypatch.setattr(DBMCyber, 'BASE_DIR', str(tmp_path))
    calls = []
    def run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0)

    control = ServiceControl(run=run)
    monkeypatch.setattr(services, 'ServiceControl', lambda: control)
    monkeypatch.setattr(Configuration, 'load', lambda: calls.append('validated'))
    assert services.main([action]) == 0
    assert calls == (['validated'] if action != 'stop' else []) + expected


def test_cli_restarts_only_complete_owned_gateway_in_order(monkeypatch, tmp_path):
    monkeypatch.setattr(DBMCyber, 'BASE_DIR', str(tmp_path))
    marker = tmp_path / DInstallation.SERVICE_OWNERSHIP
    resources = [path for _, path in DInstallation.SERVICE_RESOURCES]
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(services, 'ServiceControl', lambda: ServiceControl(run=run))
    monkeypatch.setattr(Configuration, 'load', lambda: None)
    marker.write_text(json.dumps([*resources, DGateway.PROXY_CONFIG]))
    assert services.main(['restart']) == 1
    assert calls == []
    marker.write_text(json.dumps([*resources, *DGateway.FILES]))
    assert services.main(['restart']) == 0
    assert calls == [
        CHECK, ['systemctl', 'stop', 'bmcyber-keepalived.service'],
        ['systemctl', 'stop', 'bmcyber-haproxy.service'],
        *STOP_JAILS, ['systemctl', 'stop', 'bmcyber.service'],
        ['systemctl', 'start', 'bmcyber.service'], *START_JAILS,
        ['systemctl', 'start', 'bmcyber-haproxy.service'],
        ['systemctl', 'start', 'bmcyber-keepalived.service'],
    ]


def test_jails_wait_for_socket_and_retry_only_ping(monkeypatch):
    calls = []
    delays = []
    monkeypatch.setattr('bmcyber.interface.MyCountJails.sleep', delays.append)

    def run(command, **kwargs):
        calls.append(command)
        if command == PING:
            assert not kwargs['check']
            if calls.count(PING) == 1:
                return subprocess.CompletedProcess(command, 255, stderr='Could not find server')
            if calls.count(PING) == 2:
                raise subprocess.TimeoutExpired(command, kwargs['timeout'])
        return subprocess.CompletedProcess(command, 0)

    MyCountJails(run=run).start()
    assert calls == [START_FAIL2BAN, PING, PING, PING, *RELOADS]
    assert delays == [DFail2ban.READY_INTERVAL] * 2


def test_jails_timeout_caps_ping_and_sleep_and_skips_reload(monkeypatch):
    calls = []
    now = 0.0

    def advance(seconds):
        nonlocal now
        now += seconds

    monkeypatch.setattr('bmcyber.interface.MyCountJails.monotonic', lambda: now)
    monkeypatch.setattr('bmcyber.interface.MyCountJails.sleep', advance)
    monkeypatch.setattr(DFail2ban, 'READY_TIMEOUT', 0.25)

    def run(command, **kwargs):
        calls.append(command)
        if command == PING:
            assert 0 < kwargs['timeout'] <= 0.25 - now
            return subprocess.CompletedProcess(command, 255, stderr='Could not find server')
        return subprocess.CompletedProcess(command, 0)

    with pytest.raises(subprocess.TimeoutExpired) as failure:
        MyCountJails(run=run).start()
    assert failure.value.cmd == PING
    assert failure.value.stderr == 'Could not find server'
    assert now == 0.25
    assert calls == [START_FAIL2BAN, PING, PING, PING]


@pytest.mark.parametrize('failed', [START_FAIL2BAN, RELOADS[0]])
def test_jail_start_does_not_retry_service_or_reload_failures(failed):
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        if command == failed:
            raise subprocess.CalledProcessError(1, command)
        return subprocess.CompletedProcess(command, 0)

    with pytest.raises(subprocess.CalledProcessError):
        MyCountJails(run=run).start()
    assert calls == START_JAILS[:START_JAILS.index(failed) + 1]


def test_invalid_configuration_prevents_stopping_and_failed_stop_prevents_start(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(DBMCyber, 'BASE_DIR', str(tmp_path))
    calls = []

    def failed_command(command, **kwargs):
        calls.append(command)
        if command == ['systemctl', 'stop', 'bmcyber.service']:
            raise subprocess.CalledProcessError(1, command, stderr='unit stop failed')
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(services, 'ServiceControl', lambda: ServiceControl(run=failed_command))

    def bad_configuration():
        raise ValueError('invalid policy')

    monkeypatch.setattr(Configuration, 'load', bad_configuration)
    assert services.main(['restart']) == 1
    assert calls == []
    assert 'invalid policy' in capsys.readouterr().err
    monkeypatch.setattr(Configuration, 'load', lambda: None)
    assert services.main(['restart']) == 1
    assert calls == [CHECK, *STOP_JAILS, ['systemctl', 'stop', 'bmcyber.service']]
    assert 'unit stop failed' in capsys.readouterr().err


def test_absent_jails_are_accepted_but_daemon_failure_prevents_service_stop():
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 1 if command[1] == 'status' else 0)

    control = ServiceControl(run=run)
    control.stop()
    assert sum(command == ['fail2ban-client', 'ping'] for command in calls) == 2
    assert not any(command[:2] == ['fail2ban-client', 'stop'] for command in calls)

    def failed_ping(command, **kwargs):
        if command == ['fail2ban-client', 'ping']:
            raise subprocess.CalledProcessError(1, command)
        return run(command, **kwargs)

    calls.clear()
    control = ServiceControl(run=failed_ping)
    with pytest.raises(subprocess.CalledProcessError):
        control.stop()
    assert ['systemctl', 'stop', 'bmcyber.service'] not in calls
