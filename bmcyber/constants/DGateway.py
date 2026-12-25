"""The lab's gateway network, independent of the Galera VIP and VRID 86."""
from typing import Final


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
