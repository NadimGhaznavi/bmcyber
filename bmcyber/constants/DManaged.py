"""Stable vocabulary for the managed route exchange."""
from enum import StrEnum
from typing import Final


class Operation(StrEnum):
    VALIDATE = 'validate'
    REGISTER = 'register'
    ACTIVATE = 'activate'
    INSPECT = 'inspect'
    UPDATE = 'update'
    DISABLE = 'disable'
    RETIRE = 'retire'


class Managed:
    VERSION: Final = 1
    OPERATION: Final = 'operation'
    RESOURCE: Final = 'resource_id'
    OWNER: Final = 'owner'
    REVISION: Final = 'expected_revision'
    ROUTE: Final = 'route'
    COMMON: Final = frozenset({'version', OPERATION, RESOURCE, OWNER, REVISION})
    CANDIDATE: Final = (Operation.VALIDATE, Operation.REGISTER, Operation.UPDATE)
    MAX_ID: Final = 48
    POLICY: Final = 'policy.json'
    REGISTRY: Final = 'registry.json'
    ROUTES: Final = 'routes'
    DESIRED: Final = 'desired_revision'
    CANDIDATE_FIELD: Final = 'candidate'
    STATE: Final = 'state'
    LAST: Final = 'last_request'
    APPROVALS: Final = 'approvals'
    RESERVED: Final = 'reserved_names'
    GATEWAYS: Final = 'gateways'
    MAX_AGE: Final = 60


class State(StrEnum):
    DISABLED = 'disabled'
    ENABLED = 'enabled'
    RETIRED = 'retired'
