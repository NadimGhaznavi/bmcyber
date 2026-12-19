#!/usr/bin/python3 -IB
"""Explicit, checkout-only cleanup of the 0.4.3 core MyCount files."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Final

CHECKOUT: Final = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CHECKOUT))

from bmcyber.constants.DFail2ban import DFail2ban
from bmcyber.constants.DInstallation import DInstallation
from bmcyber.constants.DText import DText
from bmcyber.interface import JournalPolicy
from bmcyber.interface.CommandText import command_text
from bmcyber.interface.Installation import Installation


VERSION: Final = '0.4.3'
KEEP: Final = ('etc/systemd/system/bmcyber.service', 'etc/fail2ban/action.d/bmcyber.conf')
REMOVE: Final = ('etc/fail2ban/jail.d/bmcyber-mycount.local', 'etc/fail2ban/filter.d/bmcyber-mycount.conf')
JAILS: Final = ('bmcyber-mycount-flood', 'bmcyber-mycount-malformed')


def cleanup(installation, *, apply=False, locale=None):
    localizer, _ = command_text()
    host = installation.host
    base = installation.destination
    marker = base / DInstallation.SERVICE_OWNERSHIP
    host.safe(marker)
    files = installation.installed_files() or []
    if (not marker.is_file() or not all(name.removeprefix('etc/') in files for name in REMOVE)
            or (base / DInstallation.VERSION_MARKER).read_text().strip() != VERSION):
        raise ValueError(localizer.text(DText.RETIRE_INSTALLATION, locale=locale))

    original = marker.read_bytes()
    names = json.loads(original)
    if (not isinstance(names, list) or not all(isinstance(name, str) for name in names)
            or sorted(names) not in (sorted(KEEP + REMOVE), sorted(KEEP))):
        raise ValueError(localizer.text(DText.RETIRE_OWNERSHIP, locale=locale))

    # Only fixed paths are deletion targets. Missing targets permit a retry
    # after an interruption between the first unlink and the marker swap.
    for name in KEEP + REMOVE:
        path = host.root / name
        host.safe(path)
        if (name in KEEP or path.exists()) and (not path.is_file() or name not in names):
            raise ValueError(localizer.text(DText.RETIRE_RESOURCE, locale=locale, path=path))
    if len(names) == len(KEEP):
        return localizer.text(DText.RETIRE_DONE, locale=locale)

    # Check the remaining native configuration without editing /etc or
    # reloading unrelated jails. Refuse another file enabling either name.
    with tempfile.TemporaryDirectory(prefix='bmcyber-retire-') as temporary:
        directory = Path(temporary) / DFail2ban.ROOT
        shutil.copytree(host.root / DFail2ban.ROOT, directory, symlinks=True)
        for name in REMOVE:
            (Path(temporary) / name).unlink(missing_ok=True)
        JournalPolicy.check_effective(host.command, directory, (), b'', previous=JAILS)

    jails = host.control.jails
    if jails.running():
        jails.command(DFail2ban.CLIENT, 'ping')
    if not apply:
        return localizer.text(DText.RETIRE_CHECKED, locale=locale,
                              paths='\n'.join(str(host.root / name) for name in REMOVE))

    jails.names = JAILS
    jails.stop()
    if marker.read_bytes() != original:
        raise ValueError(localizer.text(DText.RETIRE_OWNERSHIP, locale=locale))
    for name in REMOVE:
        (host.root / name).unlink(missing_ok=True)
    host.atomic_write(marker, (json.dumps(KEEP, indent=2) + '\n').encode())
    return localizer.text(DText.RETIRE_COMPLETE, locale=locale)


def main(argv=None):
    localizer, preference = command_text()
    parser = argparse.ArgumentParser(description=localizer.text(DText.RETIRE_DESCRIPTION),
                                     allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check', action='store_true', help=localizer.text(DText.INSTALL_CHECK_HELP))
    mode.add_argument('--apply', action='store_true', help=localizer.text(DText.RETIRE_APPLY))
    parser.add_argument('--locale', default=preference)
    args = parser.parse_args(argv)
    language = localizer.select(explicit=args.locale)
    if args.apply and os.geteuid() != 0:
        parser.error(localizer.text(DText.RETIRE_ROOT, locale=language))
    try:
        print(cleanup(Installation(CHECKOUT), apply=args.apply, locale=language))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, localizer.text(DText.FAILURE, locale=language,
                                     detail=f'{error} {getattr(error, "stderr", "")}'.strip()) + '\n')


if __name__ == '__main__':
    main()
