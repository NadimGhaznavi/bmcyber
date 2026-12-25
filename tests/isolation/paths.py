"""Exercise actual socket outcomes within the private namespace."""
import socket

gateways = ('192.168.0.101', '192.168.0.176', '192.168.0.122')
clients = ('192.168.0.201', '192.168.0.202', '172.17.0.1')


def check(address, port, sources, permitted):
    with socket.create_server((address, port), family=socket.AF_INET6 if ':' in address else socket.AF_INET) as server:
        server.settimeout(1)
        for source in sources:
            try:
                client = socket.create_connection((address, port), .15, (source, 0))
            except TimeoutError:
                if source in permitted:
                    raise
            else:
                with client, server.accept()[0]:
                    if source not in permitted:
                        raise RuntimeError((source, address, port))



def check_peer(address, port, allowed):
    for source in ('192.168.0.176', '192.168.0.201', '172.17.0.1'):
        try:
            with socket.create_connection((address, port), .5, (source, 0)):
                if source not in allowed:
                    raise RuntimeError((source, address, port))
        except TimeoutError:
            if source in allowed:
                raise


if __name__ == '__main__':
    for target in gateways + clients[:2]:
        check(target, 30443, gateways + clients, gateways)
    check('::1', 30443, ['::1'], [])
    for port in (443, 9443):
        check('192.168.0.10', port, clients, clients[:2])
    check(gateways[0], 443, clients, clients)
    print('PASS private output paths')
