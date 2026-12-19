"""Validate the node and both native configurations before touching running services."""
import os
import subprocess

from bmcyber.constants.DGateway import DGateway as G
from bmcyber.constants.DInstallation import DInstallation
from bmcyber.interface import HAProxy, Keepalived


def checked_name(value):
    labels = value.split('.')
    if (not value.isascii() or len(value) > 253 or len(labels) < 2 or labels[-1].isdigit()
            or any(not 1 <= len(label) <= 63 or not label.replace('-', '').isalnum()
                   or label.startswith('-') or label.endswith('-') for label in labels)):
        raise ValueError(f'Invalid TLS hostname: {value!r}')
    return value.lower()


def validate_native(run, program, option, content):
    # Both tools need a filename. Pass a private in-memory file even for --check.
    fd = os.memfd_create('bmcyber-config')
    with os.fdopen(fd, 'wb') as candidate:
        os.fchmod(fd, 0o600)
        candidate.write(content)
        candidate.seek(0)
        run([program, option, '-f', f'/proc/self/fd/{fd}'], pass_fds=(fd,), check=True,
            text=True, capture_output=True, timeout=DInstallation.COMMAND_TIMEOUT)


def prepare(host, routes=()):
    for program in (G.HAPROXY, G.KEEPALIVED, G.CURL, G.OPENSSL):
        if host.which(program) is None:
            raise ValueError(f'missing required executable: {program}')
    node = (host.root / 'proc/sys/kernel/hostname').read_text().strip().lower().split('.')[0]
    if node not in G.NODES:
        raise ValueError(f'Unknown BMCyber gateway node: {node}')
    interface, _, _ = G.NODES[node]
    if not (host.root / 'sys/class/net' / interface).is_dir():
        raise ValueError(f'Missing gateway interface: {interface}')
    name = checked_name((host.root / G.NAME_FILE).read_text().strip())
    pem = host.root / G.PEM
    host.safe(pem)
    if not pem.is_file() or pem.stat().st_uid != os.geteuid() or pem.stat().st_mode & 0o077:
        raise ValueError(f'Expected a private gateway certificate and key bundle at {pem}')
    for hostname in dict.fromkeys([name, *(route.hostname for route in routes)]):
        host.command(G.OPENSSL, 'verify', '-purpose', 'sslserver', '-verify_hostname', hostname,
                     '-untrusted', str(pem), str(pem))
    probe = HAProxy.readiness(name)
    files = {
        G.PROXY_CONFIG: HAProxy.configuration(name, pem, routes).encode(),
        G.VRRP_CONFIG: Keepalived.configuration(node, probe).encode(),
    }
    for unit in G.UNITS:
        template = (host.checkout / 'systemd' / unit).read_text()
        files[f'etc/systemd/system/{unit}'] = template.replace('__PROBE__', probe).encode()
    validate_native(host.run, G.HAPROXY, '-c', files[G.PROXY_CONFIG])
    validate_native(host.run, G.KEEPALIVED, '--config-test', files[G.VRRP_CONFIG])
    return files
