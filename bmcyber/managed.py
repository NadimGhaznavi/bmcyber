"""JSON Lines preview and operator-controlled desired-state exchange."""
import json
import sys
from pathlib import Path

from bmcyber.activity.ManagedRoutes import exchange, Refusal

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
    dry_run = sys.argv[1:] == ['preview']
    if not dry_run and not (len(sys.argv) == 3 and sys.argv[1] == 'exchange'):
        print(json.dumps({'error': 'invalid_invocation'}))
        return 2
    failed = False
    for line in sys.stdin:
        try:
            data = json.loads(line, object_pairs_hook=unique_keys)
            result = preview(data)
            if not dry_run:
                result.update(exchange(Path(sys.argv[2]), Path(__file__).resolve().parents[1], data))
                result['dry_run'] = False
        except Refusal as error:
            result = {A.VERSION: M.VERSION, 'error': str(error), 'dry_run': dry_run}
            failed = True
        except (OSError, KeyError, TypeError, AttributeError):
            result = {A.VERSION: M.VERSION, 'error': 'store_unavailable', 'dry_run': dry_run}
            failed = True
        except (ValueError, RecursionError):
            result = {A.VERSION: M.VERSION, 'error': 'invalid_request', 'dry_run': dry_run}
            failed = True
        print(json.dumps(result, sort_keys=True), flush=True)
    return int(failed)


if __name__ == '__main__':
    sys.exit(main())
