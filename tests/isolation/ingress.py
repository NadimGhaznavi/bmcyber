"""Test real prerouting on a veth pair between two disposable namespaces."""
from contextlib import ExitStack
import socket
import subprocess


def run(*command):
    subprocess.run(command, check=True, timeout=12)


with ExitStack() as stack:
    peer = stack.enter_context(subprocess.Popen(['unshare', '--net', 'sh', '-c', 'echo ready; exec sleep 60'],
                                                stdout=subprocess.PIPE))
    stack.callback(peer.terminate)
    if peer.stdout.readline() != b'ready\n':
        raise RuntimeError('Could not create isolated peer')
    run('ip', 'link', 'add', 'eth0', 'type', 'veth', 'peer', 'name', 'client')
    run('ip', 'link', 'set', 'client', 'netns', str(peer.pid))
    run('ip', 'link', 'set', 'eth0', 'up')
    prefix = ('nsenter', '-t', str(peer.pid), '-n')
    run(*prefix, 'ip', 'link', 'set', 'client', 'up')
    for address in ('192.168.0.176', '192.168.0.201', '172.17.0.1'):
        run('ip', 'addr', 'del', address + '/32', 'dev', 'lo')
        run(*prefix, 'ip', 'addr', 'add', address + '/32', 'dev', 'client')
        run('ip', 'route', 'add', address, 'dev', 'eth0')
    for address in ('192.168.0.10', '192.168.0.101'):
        run(*prefix, 'ip', 'route', 'add', address, 'dev', 'client')
    for ip, port in [('192.168.0.10', 443), ('192.168.0.10', 9443), ('192.168.0.101', 30443)]:
        stack.enter_context(socket.create_server((ip, port)))
    run(*prefix, 'python3', '-B', '-c', '''
from paths import check_peer
for port in (443, 9443):
    check_peer('192.168.0.10', port, ['192.168.0.176', '192.168.0.201'])
check_peer('192.168.0.101', 30443, ['192.168.0.176'])
print('PASS prerouting paths')
''')
