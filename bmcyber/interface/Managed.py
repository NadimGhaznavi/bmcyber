"""Validate the operator envelope independently of any permission to publish."""
from bmcyber.constants.DApplication import DApplication as A
from bmcyber.constants.DManaged import Managed as M, Operation
from bmcyber.interface.Applications import fields, route_for, token


def request(data):
    if not isinstance(data, dict):
        raise ValueError
    action = Operation(data.get(M.OPERATION))
    fields(data, M.COMMON | ({M.ROUTE} if action in M.CANDIDATE else set()))
    if type(data[A.VERSION]) is not int or data[A.VERSION] != M.VERSION:
        raise ValueError
    revision = data[M.REVISION]
    if type(revision) is not int or revision < 0:
        raise ValueError
    for key in (M.RESOURCE, M.OWNER):
        if len(token(data[key], A.IDENTIFIER, key)) > M.MAX_ID:
            raise ValueError
    if action not in M.CANDIDATE:
        return action, None
    route = data[M.ROUTE]
    fields(route, {A.HOSTNAME, A.NODE_PORT})
    app = 'managed-' + data[M.RESOURCE]
    checked = route_for(app, {**route, A.ENABLED: False})
    return action, {
        A.VERSION: A.CURRENT, A.APPLICATION: app,
        A.BALANCING: {A.ENABLED: False, A.PUBLIC: False,
                      A.HOSTNAME: checked.hostname, A.NODE_PORT: checked.node_port},
    }
