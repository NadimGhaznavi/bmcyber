"""Interface to the owned systemd unit, shared by deployment and the CLI."""
import json
import subprocess
from pathlib import Path

from bmcyber.constants.DBMCyber import DBMCyber
from bmcyber.constants.DGateway import DGateway
from bmcyber.constants.DInstallation import DInstallation
from bmcyber.constants.DService import DService
from bmcyber.interface.MyCountJails import MyCountJails


class ServiceControl:
    def __init__(self, *, run=subprocess.run):
        self.run = run
        self.jails = MyCountJails(run=run)
        self.gateway = False

    def load_installed_units(self):
        marker = Path(DBMCyber.BASE_DIR) / DInstallation.SERVICE_OWNERSHIP
        if marker.is_file():
            self.gateway = DGateway.PROXY_CONFIG in owned_resources(marker)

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
            or len(names) != len(set(names)) or set(names) not in (base, base.union(DGateway.FILES))):
        raise ValueError('invalid service resource ownership record')
    return names

