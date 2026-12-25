"""Compare trusted operator observations. Never infer deployment from intent."""
import json
import time

from bmcyber.constants.DGateway import DGateway as G
from bmcyber.constants.DManaged import Managed as M, State
from bmcyber.interface.Applications import fields
from bmcyber.interface.RouteStore import read


def inspect(directory, resource, desired):
    rows = {}
    for node in G.NODES:
        path = directory / f'{resource}.{node}.json'
        try:
            row = read(path)
            fields(row, {M.RESOURCE, 'node', 'observed_at', 'active_revision',
                         'listener', 'backend_tls', 'vip_owner', M.CANDIDATE_FIELD})
            revision = row['active_revision']
            observed = row['observed_at']
            if (row[M.RESOURCE] != resource or row['node'] != node
                    or type(revision) is not int or revision < 0 or type(observed) is not int
                    or any(type(row[key]) is not bool for key in ('listener', 'vip_owner'))
                    or (row['backend_tls'] is not None and type(row['backend_tls']) is not bool)):
                raise ValueError
            candidate = row.pop(M.CANDIDATE_FIELD)
            error = None
            if not 0 <= time.time() - observed <= M.MAX_AGE:
                error = 'expired'
            elif (revision != desired[M.DESIRED] or json.dumps(candidate, sort_keys=True)
                  != json.dumps(desired[M.CANDIDATE_FIELD], sort_keys=True)):
                error = 'drift'
            elif not row['listener']:
                error = 'listener_down'
            elif desired[M.STATE] == State.ENABLED and row['backend_tls'] is not True:
                error = 'backend_unverified'
            rows[node] = {**row, 'error': error}
        except (ValueError, OSError, RecursionError):
            rows[node] = {'active_revision': None, 'listener': None, 'backend_tls': None,
                          'vip_owner': None, 'error': 'unobserved'}
    owners = sum(row['vip_owner'] is True for row in rows.values())
    if any(row['error'] for row in rows.values()):
        status = 'incomplete'
    elif owners != 1:
        status = 'ownership_conflict'
    else:
        status = 'observed'
    return {M.GATEWAYS: rows, 'inspection': status}
