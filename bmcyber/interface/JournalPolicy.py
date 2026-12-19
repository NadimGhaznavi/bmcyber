"""Render native defaults and check Fail2ban's effective managed jails."""
from pathlib import Path
import re
import shutil
import tempfile

from bmcyber.constants.DFail2ban import DFail2ban as F


def configuration(rules):
    files = {}
    for rule in rules:
        name = rule.jail
        files[F.FILTER.format(name)] = f"""[INCLUDES]
before = common.conf

[DEFAULT]
logtype = journal

[Definition]
failregex = ^%(__prefix_line)sSECURITY event={rule.event} ip=<ADDR>$
ignoreregex =
journalmatch = _SYSTEMD_UNIT={rule.unit}
""".encode()
        files[F.JAIL.format(name)] = f"""[{name}]
enabled = false
backend = systemd
filter = {name}
usedns = no
findtime = {rule.find_time}
maxretry = {rule.max_retry}
bantime = {F.BANTIME}
ignoreip = 127.0.0.0/8 ::1
action = bmcyber[source={name}]
""".encode()
    return files


def jail_names(resources):
    return tuple(Path(path).stem for path in resources if path == F.JAIL.format(Path(path).stem))


def check_candidate(host, owned, files, rules):
    # Native layering includes the operator's .local files. Stage a private
    # copy so even a failing upgrade never edits the running configuration.
    with tempfile.TemporaryDirectory(prefix='bmcyber-check-') as temporary:
        root = Path(temporary)
        directory = root / F.ROOT
        source = host.root / F.ROOT
        if source.exists():
            shutil.copytree(source, directory, symlinks=True)
        for name in jail_names(owned):
            for template in (F.JAIL, F.FILTER):
                (root / template.format(name)).unlink(missing_ok=True)
        for relative, content in files.items():
            if not relative.startswith(F.ROOT + '/'):
                continue
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        check_effective(host.command, directory, rules, files[F.ACTION], jail_names(owned))


def check_effective(command, directory, rules, action, previous=()):
    names = {rule.jail for rule in rules} | set(previous)
    # The native systemd backend silently discards logpath before producing
    # its command dump. Reject explicit file inputs in managed jail sections.
    for path in [directory / 'jail.local', *(directory / 'jail.d').glob('*.local')]:
        if not path.is_file():
            continue
        section = None
        for line in path.read_text().splitlines():
            heading = re.match(r'\s*\[([^]]+)\]', line)
            if heading:
                section = heading[1]
            elif section in names and re.match(r'\s*logpath\s*[:=]', line, re.IGNORECASE):
                raise ValueError(f'File logpath is forbidden for {section} in {path}')
    args = [F.CLIENT, '-c', str(directory)]
    command(*args, '-t')
    dump = command(*args, '-d').stdout.splitlines()
    if not any(line.startswith("['set', 'loglevel',") for line in dump):
        raise ValueError('Cannot validate native Fail2ban command dump')
    active = {name for name in names
              if any(line.startswith(f"['add', '{name}',") for line in dump)}
    if not active:
        return
    allowed = {rule.jail for rule in rules if rule.verified}
    if active - allowed:
        raise ValueError(f'Unverified or retired jails enabled: {sorted(active - allowed)}')

    # Compare native command streams instead of parsing or merging INI.
    # Use the vendor defaults with only the approved rules enabled, so
    # backend, event, journal scope, counters and every hook must match.
    with tempfile.TemporaryDirectory(prefix='bmcyber-reference-') as temporary:
        root = Path(temporary)
        reference = root / F.ROOT
        reference.mkdir(parents=True)
        for filename in ('fail2ban.conf', 'jail.conf', 'paths-*.conf', 'filter.d/common.conf'):
            for path in directory.glob(filename):
                target = reference / path.relative_to(directory)
                target.parent.mkdir(exist_ok=True)
                shutil.copyfile(path, target)
        files = configuration(rule for rule in rules if rule.jail in active)
        files[F.ACTION] = action
        for relative, content in files.items():
            target = root / relative
            target.parent.mkdir(exist_ok=True)
            target.write_bytes(content.replace(b'enabled = false', b'enabled = true'))
        expected = command(F.CLIENT, '-c', str(reference), '-d').stdout.splitlines()
        for name in active:
            baseline = managed_commands(expected, name)
            if not baseline or managed_commands(dump, name) != baseline:
                raise ValueError(f'Conflicting effective Fail2ban configuration for {name}')


def managed_commands(lines, name):
    # Fail2ban 1.1 emits one command list per line. Operators may add exemptions.
    prefixes = tuple(f"['{verb}', '{name}'," for verb in ('add', 'set', 'multi-set'))
    return sorted(line for line in lines if line.startswith(prefixes)
                  and not line.startswith(f"['set', '{name}', 'addignoreip',"))
