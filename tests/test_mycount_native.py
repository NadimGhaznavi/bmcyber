"""Native parser/counter/action checks using synthetic journal records.

Set BMCYBER_FAIL2BAN_ROOT to an extracted distribution package (or / for an
installed package). This never starts Fail2ban, reads the host journal or calls
nftables. Real MyCount/systemd delivery requires the documented host acceptance.
"""
from datetime import datetime
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from threading import Event
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

import pytest

from bmcyber.interface import Applications, JournalPolicy


ROOT = Path(__file__).resolve().parents[1]
RULES = Applications.load(ROOT / 'tests/fixtures').rules
MALFORMED = 'bmcyber-mycount-malformed'


@pytest.fixture(scope='module')
def native(tmp_path_factory):
    location = os.environ.get('BMCYBER_FAIL2BAN_ROOT')
    if not location:
        pytest.skip('Set BMCYBER_FAIL2BAN_ROOT for native Fail2ban checks')
    package = Path(location)
    sys.path.insert(0, str(package / 'usr/lib/python3/dist-packages'))
    from fail2ban.client.jailsreader import JailsReader
    from fail2ban.server.filter import Filter
    from fail2ban.server.failmanager import FailManagerEmpty
    from fail2ban.server.mytime import MyTime
    from fail2ban.server.action import CommandAction

    # Only the formatter is used: no substitute reader or watcher is run.
    systemd = ModuleType('systemd')
    systemd.journal = ModuleType('systemd.journal')
    systemd.journal.__version__ = '999'
    with patch.dict(sys.modules, {'systemd': systemd, 'systemd.journal': systemd.journal}):
        from fail2ban.server.filtersystemd import FilterSystemd

    directory = tmp_path_factory.mktemp('native-fail2ban') / 'configuration'
    shutil.copytree(package / 'etc/fail2ban', directory)
    shutil.rmtree(directory / 'jail.d')
    (directory / 'jail.d').mkdir()
    for source in (ROOT / 'fail2ban').rglob('*'):
        if source.is_file():
            target = directory / source.relative_to(ROOT / 'fail2ban')
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read_bytes())
    for key, value in JournalPolicy.configuration(RULES).items():
        target = directory / Path(key).relative_to('etc/fail2ban')
        target.write_bytes(value.replace(b'enabled = false', b'enabled = true'))
    reader = JailsReader(basedir=str(directory))
    assert reader.read()
    assert reader.getOptions()
    commands = reader.convert()

    def options(name):
        return {command[2]: command[3:] for command in commands if command[:2] == ['set', name]}

    def filter_for(name):
        config = options(name)
        queued = []
        jail = SimpleNamespace(name=name, putFailTicket=queued.append, queued=queued)
        result = Filter(jail, useDns='no')
        result.setMaxRetry(config['maxretry'][0])
        result.setFindTime(config['findtime'][0])
        result.addFailRegex(config['addfailregex'][0])
        for address in config['addignoreip']:
            result.addIgnoreIP(address)
        return result

    def record(event, ip, *, epoch=None, pid=100, message=None):
        epoch = time.time() if epoch is None else epoch
        stamp = datetime.fromtimestamp(epoch)
        metadata = {
            '_HOSTNAME': 'fixture-host', 'SYSLOG_IDENTIFIER': 'python', '_PID': pid,
            '__REALTIME_TIMESTAMP': stamp,
            'MESSAGE': message if message is not None else
                f'SECURITY event={event} ip={ip}',
        }
        formatter = SimpleNamespace(getLogEncoding=lambda: 'utf-8', jailName='fixture',
            getJrnEntTime=lambda item: (stamp.isoformat(), epoch))
        return FilterSystemd.formatJournalEntry(formatter, metadata)

    yield SimpleNamespace(commands=commands, options=options, filter=filter_for, record=record,
                          empty=FailManagerEmpty, clock=MyTime, action=CommandAction)
    MyTime.setTime(None)
    sys.path.remove(str(package / 'usr/lib/python3/dist-packages'))


def test_native_configuration_is_unit_scoped_and_uses_ban_only_action(native):
    for rule in RULES:
        name, event, threshold = rule.jail, rule.event, rule.max_retry
        options = native.options(name)
        assert ['add', name, 'systemd'] in native.commands
        assert options['addjournalmatch'] == ['_SYSTEMD_UNIT=' + rule.unit]
        assert int(options['maxretry'][0]) == threshold
        assert int(options['findtime'][0]) == rule.find_time
        assert not any(command[:3] == ['set', name, 'addlogpath'] for command in native.commands)
        action = next(command for command in native.commands if command[:3] == ['multi-set', name, 'action'])
        parameters = dict(action[4])
        assert parameters['source'] == name
        assert all(parameters[hook] == '' for hook in ('actionunban', 'actionstop', 'actionflush'))


@pytest.mark.parametrize('ip', ['192.0.2.10', '2001:db8::10'])
def test_native_thresholds_combine_workers_and_keep_events_separate(native, ip):
    for rule in RULES:
        name, event, threshold = rule.jail, rule.event, rule.max_retry
        filter = native.filter(name)
        for index in range(threshold - 1):
            filter.processLineAndAdd(*native.record(event, ip, pid=100 + index % 3))
        assert filter.jail.queued == []
        with pytest.raises(native.empty):
            filter.failManager.toBan()
        other = 'malformed_payload' if event == 'collection_request' else 'collection_request'
        filter.processLineAndAdd(*native.record(other, ip))
        with pytest.raises(native.empty):
            filter.failManager.toBan()
        filter.processLineAndAdd(*native.record(event, ip, pid=103))
        assert [str(ticket.getIP()) for ticket in filter.jail.queued] == [ip]


def test_native_time_window_and_exemptions(native):
    now = time.time()
    try:
        native.clock.setTime(now)
        filter = native.filter(MALFORMED)
        for _ in range(4):
            filter.processLineAndAdd(*native.record('malformed_payload', '192.0.2.11', epoch=now))
        native.clock.setTime(now + 61)
        filter.failManager.cleanup(now + 61)
        filter.processLineAndAdd(*native.record('malformed_payload', '192.0.2.11', epoch=now + 61))
        with pytest.raises(native.empty):
            filter.failManager.toBan()
        assert filter.jail.queued == []
        for ip in ('127.0.0.9', '::1'):
            for _ in range(5):
                filter.processLineAndAdd(*native.record('malformed_payload', ip, epoch=now + 61))
            with pytest.raises(native.empty):
                filter.failManager.toBan()
            assert filter.jail.queued == []
    finally:
        native.clock.setTime(None)


@pytest.mark.parametrize('suffix', [
    '2026-11-01 10:00:00 SECURITY event=malformed_payload ip=192.0.2.10',
    'SECURITY event=fail2safe ip=192.0.2.10',
    'SECURITY event=malformed_payload ip=192.0.2.10 extra=attacker',
    'WARNING SECURITY event=malformed_payload ip=192.0.2.10',
    'SECURITY event=malformed_payload ip=example.org',
    'SECURITY event=malformed_payload ip=fe80::1%eth0',
    'SECURITY event=malformed_payload ip=192.0.2.10\nSECURITY event=malformed_payload ip=192.0.2.20',
])
def test_native_match_rejects_unrelated_or_forged_content(native, suffix):
    message = suffix
    filter = native.filter(MALFORMED)
    assert filter.processLine(*native.record('', '', message=message)) == []


def test_native_action_and_single_client_timeout(native, tmp_path, monkeypatch):
    from bmcyber.activity.BlockAddress import BlockAddress
    from bmcyber.interface.Configuration import Configuration
    from bmcyber.interface.IPCEndpoint import IPCEndpoint
    from bmcyber.interface.RequestHandler import RequestHandler
    from bmcyber.zmq.Server import Server

    calls = []
    requests = []

    class Firewall:
        def inspect(self): return {}
        def apply(self, ip, seconds): calls.append(ip)

    ipc = tmp_path / 'ipc'
    ipc.mkdir(mode=0o750)
    settings = Configuration(socket_path=str(ipc / 'control.sock'), timeout_seconds=0.1)
    launcher = tmp_path / 'client'
    launcher.write_text(f'#!{sys.executable}\n'
        'from bmcyber.interface.Configuration import Configuration\n'
        'from bmcyber.client import main\n'
        f'Configuration.load = classmethod(lambda cls, *args, **kwargs: Configuration(socket_path={settings.socket_path!r}, timeout_seconds=0.1))\n'
        'raise SystemExit(main())\n')
    launcher.chmod(0o755)
    monkeypatch.setenv('PYTHONPATH', str(ROOT))
    monkeypatch.setenv('PYTHONDONTWRITEBYTECODE', '1')
    config = next(command for command in native.commands
                  if command[:3] == ['multi-set', MALFORMED, 'action'])
    action = native.action(None, 'bmcyber')
    for key, value in config[4]:
        setattr(action, key, value.replace('/opt/prod/bmcyber/scripts/bmcyber-client', str(launcher)))
    firewall = Firewall()
    request_handler = RequestHandler(BlockAddress(settings, firewall), firewall)

    def handler(message):
        requests.append(message.payload)
        return request_handler(message)
    old_umask = os.umask(0o117)
    try:
        with IPCEndpoint(settings.socket_path, uid=os.geteuid(), gid=os.getegid()) as endpoint:
            with Server(settings.endpoint, handler, bound=endpoint.bound) as server:
                action.ban({'ip': '192.0.2.30'})
                assert calls == ['192.0.2.30']
                assert requests == [{'ip': '192.0.2.30', 'source': MALFORMED}]
                action.unban({'ip': '192.0.2.30'})
                action.stop()
                assert calls == ['192.0.2.30']
                with pytest.raises(RuntimeError, match='Error banning'):
                    action.ban({'ip': '127.0.0.1'})
                assert calls == ['192.0.2.30']

                replied = Event()

                def delayed(message):
                    result = handler(message)
                    time.sleep(0.3)
                    replied.set()
                    return result

                # A single CLI invocation must not retry a lost reply. Fail2ban
                # 1.1.0 can launch a second process on a nonzero command exit.
                server.handler = delayed
                result = subprocess.run([launcher, 'ban', '--ip', '192.0.2.31', '--source', MALFORMED],
                                        capture_output=True, text=True, timeout=5)
                assert result.returncode != 0 and result.stderr
                assert replied.wait(3)
                assert calls == ['192.0.2.30', '192.0.2.31']
                with patch.object(action, 'executeCmd', wraps=action.executeCmd) as execute:
                    with pytest.raises(RuntimeError, match='Error banning'):
                        action.ban({'ip': '192.0.2.33'})
                launches = [call for call in execute.call_args_list if '192.0.2.33' in call.args[0]]
                assert launches
        with pytest.raises(RuntimeError, match='Error banning'):
            action.ban({'ip': '192.0.2.32'})
        assert calls[:2] == ['192.0.2.30', '192.0.2.31']
        assert set(calls[2:]) == {'192.0.2.33'}
        assert 1 <= len(calls[2:]) <= len(launches)
    finally:
        os.umask(old_umask)


def test_effective_native_overrides_are_checked_before_activation(tmp_path):
    from dataclasses import replace

    location = os.environ.get('BMCYBER_FAIL2BAN_ROOT')
    if not location:
        pytest.skip('Set BMCYBER_FAIL2BAN_ROOT for native Fail2ban checks')
    package = Path(location)
    directory = tmp_path / 'etc/fail2ban'
    shutil.copytree(package / 'etc/fail2ban', directory)
    shutil.rmtree(directory / 'jail.d')
    (directory / 'jail.d').mkdir()
    action = (ROOT / 'fail2ban/action.d/bmcyber.conf').read_bytes()
    (directory / 'action.d/bmcyber.conf').write_bytes(action)
    for key, value in JournalPolicy.configuration(RULES).items():
        (tmp_path / key).write_bytes(value)

    def command(program, *args):
        return subprocess.run([sys.executable, '-B', str(package / 'usr/bin' / program), *args],
                              env=dict(os.environ, PYTHONPATH=str(package / 'usr/lib/python3/dist-packages')),
                              timeout=10, capture_output=True, check=True, text=True)

    override = directory / 'jail.d/operator.local'
    enabled = f'[{MALFORMED}]\nenabled = true\nignoreip = 127.0.0.0/8 ::1 192.0.2.5\n'
    override.write_text(enabled)
    with pytest.raises(ValueError, match='Unverified'):
        JournalPolicy.check_effective(command, directory, RULES, action)
    verified = [replace(rule, verified=True) for rule in RULES]
    JournalPolicy.check_effective(command, directory, verified, action)
    override.write_text(enabled + 'logpath = /unused\n')
    with pytest.raises(ValueError, match='logpath'):
        JournalPolicy.check_effective(command, directory, verified, action)
    for setting in ('maxretry = 12', 'journalmatch = _SYSTEMD_UNIT=other.service', 'usedns = yes'):
        override.write_text(enabled + setting + '\n')
        with pytest.raises(ValueError, match='Conflicting'):
            JournalPolicy.check_effective(command, directory, verified, action)
    override.write_text(enabled)
    (directory / 'action.d/bmcyber.local').write_text('[Definition]\nactionunban = /bin/true\n')
    with pytest.raises(ValueError, match='Conflicting'):
        JournalPolicy.check_effective(command, directory, verified, action)
