"""Interface to the owned systemd unit, shared by deployment and the CLI."""
import json
import re
import subprocess
from pathlib import Path

from bmcyber.constants.DBMCyber import DBMCyber
from bmcyber.constants.DGateway import DGateway
from bmcyber.constants.DInstallation import DInstallation
from bmcyber.constants.DService import DService
from bmcyber.constants.DApplication import DApplication
from bmcyber.constants.DFail2ban import DFail2ban as F
from bmcyber.constants.DPolicy import DPolicy
from bmcyber.interface import Applications, JournalPolicy
from bmcyber.interface.Jails import Jails


class ServiceControl:
    def __init__(self, *, run=subprocess.run):
        self.run = run
        self.jails = Jails(run=run)
        self.gateway = False

    def load_installed_units(self):
        marker = Path(DBMCyber.BASE_DIR) / DInstallation.SERVICE_OWNERSHIP
        self.select(owned_resources(marker))

    def select(self, resources):
        self.gateway = DGateway.PROXY_CONFIG in resources
        self.jails.names = JournalPolicy.jail_names(resources)

    def check_installed(self):
        root = Path(DBMCyber.BASE_DIR)
        rules = Applications.load(root).rules
        if {rule.jail for rule in rules} != set(self.jails.names):
            raise ValueError('Application declarations disagree with installed jail ownership')
        JournalPolicy.check_effective(self.jails.command, Path('/') / F.ROOT, rules,
                                      (root / F.ACTION_SOURCE).read_bytes())

    def command(self, *arguments):
        return self.run([DService.SYSTEMCTL, *arguments], check=True, text=True,
                        capture_output=True, timeout=DInstallation.COMMAND_TIMEOUT)

    def start(self, *, enable=False):
        action = ('enable', '--now') if enable else ('start',)
        self.command(*action, DService.UNIT)
        self.jails.start()
        if self.gateway:
            for unit in DGateway.UNITS:
                self.command(*action, unit)

    def stop(self):
        if self.gateway:
            for unit in reversed(DGateway.UNITS):
                self.command('stop', unit)
        self.jails.stop()
        self.command('stop', DService.UNIT)

    def disable(self):
        if self.gateway:
            for unit in reversed(DGateway.UNITS):
                self.command('disable', '--now', unit)
        self.command('disable', '--now', DService.UNIT)

    def reload(self):
        self.command('daemon-reload')


def owned_resources(marker):
    names = json.loads(marker.read_text())
    base = {path for _, path in DInstallation.SERVICE_RESOURCES}
    if (not isinstance(names, list) or not all(isinstance(name, str) for name in names)
            or len(names) != len(set(names))):
        raise ValueError('invalid service resource ownership record')
    for jail in JournalPolicy.jail_names(names):
        if (not re.fullmatch(DPolicy.SOURCE_PATTERN, jail)
                or not re.fullmatch(f'{F.PREFIX}{DApplication.IDENTIFIER}-{DApplication.IDENTIFIER}', jail)):
            raise ValueError(f'invalid owned jail: {jail}')
        base.update((F.JAIL.format(jail), F.FILTER.format(jail)))
    if set(names) not in (base, base.union(DGateway.FILES)):
        raise ValueError('invalid service resource ownership record, inspect and retire any older layout first')
    return names
