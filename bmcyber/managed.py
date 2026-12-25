"""Offline JSON Lines contract rehearsal. No service or state writes."""
import json
import sys

from bmcyber.constants.DApplication import DApplication as A
from bmcyber.constants.DGateway import DGateway as G
from bmcyber.constants.DManaged import Managed as M, Operation
from bmcyber.interface.Applications import unique_keys
from bmcyber.interface.Managed import request


def preview(data):
    action, candidate = request(data)
    return {
        A.VERSION: M.VERSION, M.OPERATION: action, M.RESOURCE: data[M.RESOURCE],
        M.OWNER: data[M.OWNER], M.REVISION: data[M.REVISION],
        'status': 'validated', 'dry_run': True, 'candidate': candidate,
        'desired_revision': None,
        'gateways': {node: {'active_revision': None, 'listener': None,
                            'backend_tls': None, 'error': None} for node in G.NODES},
    }


def main():
    if sys.argv[1:] != ['preview']:
        print(json.dumps({'error': 'preview_only'}))
        return 2
    failed = False
    for line in sys.stdin:
        try:
            result = preview(json.loads(line, object_pairs_hook=unique_keys))
        except (ValueError, RecursionError):
            result = {A.VERSION: M.VERSION, 'error': 'invalid_request', 'dry_run': True}
            failed = True
        print(json.dumps(result, sort_keys=True), flush=True)
    return int(failed)


if __name__ == '__main__':
    sys.exit(main())
