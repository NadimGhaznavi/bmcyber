"""Native Fail2ban tools and shared journal policy."""
from typing import Final


class DFail2ban:
    CLIENT: Final[str] = 'fail2ban-client'
    SERVER: Final[str] = 'fail2ban-server'
    UNIT: Final[str] = 'fail2ban.service'
    READY_TIMEOUT: Final[float] = 10.0
    PING_TIMEOUT: Final[float] = 1.0
    READY_INTERVAL: Final[float] = 0.1
    PREFIX: Final = 'bmcyber-'
    ROOT: Final = 'etc/fail2ban'
    JAIL: Final = ROOT + '/jail.d/{}.conf'
    FILTER: Final = ROOT + '/filter.d/{}.conf'
    ACTION_SOURCE: Final = 'fail2ban/action.d/bmcyber.conf'
    ACTION: Final = 'etc/' + ACTION_SOURCE
    BANTIME: Final = '20h'
    INACTIVE: Final[int] = 3

