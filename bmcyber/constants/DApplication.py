"""Versioned application declaration and native identifier boundaries."""
from typing import Final


class DApplication:
    DIRECTORY: Final = 'applications'
    VERSION: Final = 'version'
    CURRENT: Final = 1
    APPLICATION: Final = 'application'
    BALANCING: Final = 'load_balancing'
    PROTECTION: Final = 'protection'
    ENABLED: Final = 'enabled'
    HOSTNAME: Final = 'hostname'
    BACKENDS: Final = 'backends'
    HEALTH: Final = 'health_check'
    ENDPOINTS: Final = 'endpoints'
    METHOD: Final = 'method'
    PATH: Final = 'path'
    PUBLIC_METHODS: Final = ('GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS')
    HTTP_PATH: Final = r'/[A-Za-z0-9_./-]*'
    HEADER: Final = 'client_ip_header'
    DEFAULT_HEADER: Final = 'X-Client-IP'
    VERIFIED: Final = 'verified'
    UNIT: Final = 'journal_unit'
    RULES: Final = 'rules'
    NAME: Final = 'name'
    EVENT: Final = 'event'
    WINDOW: Final = 'find_time'
    THRESHOLD: Final = 'max_retry'
    IDENTIFIER: Final = r'[a-z][a-z0-9]*(?:-[a-z0-9]+)*'
    MAX_PORT: Final = 65535
    MAX_POLICY_VALUE: Final = 2147483647
