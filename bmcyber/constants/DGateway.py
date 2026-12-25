"""The lab's gateway network, independent of the Galera VIP and VRID 86."""
from typing import Final

from bmcyber.entity.Applications import Route


class DGateway:
    VIP: Final[str] = '192.168.0.10'
    HTTPS_PORT: Final[int] = 443
    PORT: Final[int] = 9443
    INTERNAL_NETWORK: Final = '192.168.0.0/24'
    CA_FILE: Final = '/etc/bmcyber/backend-ca.pem'
    READY_PATH: Final[str] = '/ready'
    VRID: Final[int] = 87
    # Interface, primary IPv4 address, VRRP priority.
    NODES: Final[dict[str, tuple[str, str, int]]] = {
        'paris': ('enp3s0', '192.168.0.101', 150),
        'kermit': ('eno1', '192.168.0.176', 140),
        'islands': ('enp2s0', '192.168.0.122', 130),
    }
    # Source-preserving Services accept traffic only on a worker with a local pod.
    WORKERS: Final[dict[str, str]] = {
        'wintermute': '192.168.0.239',
        'neuromancer': '192.168.0.106',
    }
    # Operator-reviewed lab inventory. Upgrades may preserve it, never activate it.
    RECCITY: Final = Route('managed-reccity-dev', 'rec-city.lab.osoyalce.com', 30443)
    MYCOUNT_STAGE: Final = Route('managed-mycount-dev', 'mycount-stage.lab.osoyalce.com', 30444)
    MYCOUNT_ORIGIN: Final = Route('managed-mycount-prod', 'mycount-prod.lab.osoyalce.com', 30445)
    NAME_FILE: Final[str] = 'etc/bmcyber/gateway-name'
    PEM: Final[str] = 'etc/bmcyber/credentials/gateway/value'
    PROXY_CONFIG: Final[str] = 'etc/bmcyber/haproxy.cfg'
    VRRP_CONFIG: Final[str] = 'etc/bmcyber/keepalived.conf'
    PROXY: Final[str] = 'bmcyber-haproxy.service'
    VRRP: Final[str] = 'bmcyber-keepalived.service'
    UNITS: Final[tuple[str, ...]] = (PROXY, VRRP)
    FILES: Final[tuple[str, ...]] = (
        PROXY_CONFIG, VRRP_CONFIG, f'etc/systemd/system/{PROXY}', f'etc/systemd/system/{VRRP}',
    )
    HAPROXY: Final[str] = '/usr/sbin/haproxy'
    KEEPALIVED: Final[str] = '/usr/sbin/keepalived'
    CURL: Final[str] = '/usr/bin/curl'
    OPENSSL: Final[str] = '/usr/bin/openssl'
    PROBE_USER: Final[str] = 'haproxy'
