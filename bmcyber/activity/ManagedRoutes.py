"""Reserve reviewed route identities. Publication here means desired state only."""
import json

from bmcyber.constants.DApplication import DApplication as A
from bmcyber.constants.DManaged import Managed as M, Operation as Op, State
from bmcyber.interface.Applications import fields, load
from bmcyber.interface.Gateway import checked_name
from bmcyber.interface.Managed import request
from bmcyber.interface.RouteInspection import inspect
from bmcyber.interface.RouteStore import locked, publish, read


class Refusal(ValueError):
    pass


def check_allocation(checkout, policy, routes, resource, candidate):
    # Include disabled v1 names, v2 ports and journal-only application IDs.
    load(checkout)
    names = {checked_name(name) for name in policy[M.RESERVED]}
    ports = set()
    for path in (checkout / A.DIRECTORY).glob('*.json'):
        if path.stem == candidate[A.APPLICATION]:
            raise Refusal('application_conflict')
        source = read(path).get(A.BALANCING)
        if source:
            names.add(checked_name(source[A.HOSTNAME]))
            if A.NODE_PORT in source:
                ports.add(source[A.NODE_PORT])
    for key, record in routes.items():
        if key != resource and record[M.STATE] != State.RETIRED:
            route = record[M.CANDIDATE_FIELD][A.BALANCING]
            names.add(route[A.HOSTNAME])
            ports.add(route[A.NODE_PORT])
    route = candidate[A.BALANCING]
    if route[A.HOSTNAME] in names or route[A.NODE_PORT] in ports:
        raise Refusal('route_conflict')


def change(action, data, old, candidate, policy):
    if action == Op.REGISTER:
        if old:
            raise Refusal('already_registered')
        state = State.DISABLED
    elif not old or old[M.STATE] == State.RETIRED:
        raise Refusal('not_registered')
    elif action == Op.DISABLE:
        if old[M.STATE] != State.ENABLED:
            raise Refusal('invalid_transition')
        state = State.DISABLED
    elif old[M.STATE] != State.DISABLED:
        raise Refusal('disable_first')
    elif action == Op.ACTIVATE:
        approval = policy[M.APPROVALS].get(data[M.RESOURCE])
        expected = {M.REVISION: data[M.REVISION], M.CANDIDATE_FIELD: candidate}
        if json.dumps(approval, sort_keys=True) != json.dumps(expected, sort_keys=True):
            raise Refusal('approval_required')
        state = State.ENABLED
    elif action == Op.RETIRE:
        state = State.RETIRED
    else:
        state = State.DISABLED
    candidate = candidate or old[M.CANDIDATE_FIELD]
    declaration = {**candidate, A.BALANCING: {
        **candidate[A.BALANCING], A.ENABLED: state == State.ENABLED}}
    return {M.OWNER: data[M.OWNER], M.STATE: state, M.LAST: data,
            M.DESIRED: data[M.REVISION] + 1, M.CANDIDATE_FIELD: declaration}


def exchange(directory, checkout, data):
    action, candidate = request(data)
    resource = data[M.RESOURCE]
    with locked(directory) as routes:
        policy = read(directory / M.POLICY)
        fields(policy, {M.OWNER, M.RESERVED, M.APPROVALS})
        if not isinstance(policy[M.RESERVED], list) or not policy[M.RESERVED]:
            raise Refusal('missing_reservations')
        old = routes.get(resource)
        if data[M.OWNER] != policy[M.OWNER] or (old and old[M.OWNER] != data[M.OWNER]):
            raise Refusal('foreign_owner')
        result = old
        if action == Op.INSPECT:
            if not old:
                raise Refusal('not_registered')
        elif old and old[M.LAST] == data:
            pass  # Lost reply. The original revision is still current.
        else:
            if data[M.REVISION] != (old[M.DESIRED] if old else 0):
                raise Refusal('stale_revision')
            if action in M.CANDIDATE or (action == Op.ACTIVATE and old):
                candidate = candidate or old[M.CANDIDATE_FIELD]
                check_allocation(checkout, policy, routes, resource, candidate)
            if action == Op.VALIDATE:
                return {'status': 'validated', M.CANDIDATE_FIELD: candidate}
            result = change(action, data, old, candidate, policy)
            # Only the exact disabled revision can release a previously
            # serving name or be used as the base for reactivation.
            if old and old[M.LAST][M.OPERATION] == Op.DISABLE:
                evidence = inspect(directory, resource, old)
                if evidence['inspection'] != 'observed':
                    raise Refusal('withdrawal_unverified')
            routes[resource] = result
            publish(directory, M.REGISTRY, {A.VERSION: M.VERSION, M.ROUTES: routes})
        summary = {key: result[key] for key in (M.DESIRED, M.STATE, M.CANDIDATE_FIELD)}
        return {'status': 'desired', **inspect(directory, resource, result), **summary}
