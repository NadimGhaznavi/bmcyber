"""Run only inside a disconnected disposable VM. See docs/up/gateway.md."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bmcyber.constants.DGateway import DGateway as G
from bmcyber.entity.Applications import Route
from bmcyber.interface import HAProxy, Keepalived


def run(*args):
    return subprocess.run(args, check=True, text=True, timeout=5, stdout=subprocess.PIPE).stdout


def main(work):
    nodes = {}
    name = 'gateway.test'
    probe = HAProxy.readiness(name)

    def inside(node, *args):
        return ['nsenter', '-t', str(nodes[node]['namespace'].pid), '-n', *args]

    def start(node, kind, *args):
        nodes[node][kind] = subprocess.Popen(inside(node, *args))

    def stop(node, kind):
        process = nodes[node][kind]
        process.terminate()
        process.wait(timeout=6)

    def proxy(node):
        start(node, 'proxy', 'haproxy', '-db', '-f', str(work / 'haproxy.cfg'))

    def owners():
        return [node for node in nodes if G.VIP + '/' in run(*inside(node, 'ip', '-4', '-brief', 'addr'))]

    def wait_owner(expected):
        started = time.monotonic()
        while time.monotonic() - started < 20:
            observed = owners()
            if observed == expected:
                print(f'Owner {observed} after {time.monotonic() - started:.2f}s', flush=True)
                return
            time.sleep(0.35)
        raise AssertionError(f'Expected {expected}, observed {observed}')

    def request(host=name, ip=G.VIP, path='/', method='GET'):
        return subprocess.run(['curl', '-q', '--noproxy', '*', '-sS', '--max-time', '2',
                               '--resolve', f'{host}:{G.PORT}:{ip}', '-o', '/dev/null',
                               '-w', '%{http_code}', '-X', method, f'https://{host}:{G.PORT}{path}'],
                              capture_output=True, text=True, timeout=4)

    def check():
        result = request(host='smoke.test')
        assert result.stdout == '200' and result.returncode == 0, result
        for invalid in (name, 'invalid.test'):
            assert request(invalid).returncode == 35
        for _, ip, _ in G.NODES.values():
            assert request('smoke.test', ip=ip).returncode != 0
        print('TLS passthrough, default deny and node isolation passed', flush=True)

    try:
        run('ip', 'link', 'add', 'bridge0', 'type', 'bridge')
        run('ip', 'addr', 'add', '192.168.0.1/24', 'dev', 'bridge0')
        run('ip', 'link', 'set', 'bridge0', 'up')
        route = Route('smoke', 'smoke.test', 8443)
        config = HAProxy.configuration(name, '/' + G.PEM, [route])
        (work / 'haproxy.cfg').write_text(config)
        run('haproxy', '-c', '-f', str(work / 'haproxy.cfg'))
        for node, (device, source, _) in G.NODES.items():
            ns = subprocess.Popen(['unshare', '-n', 'sleep', '240'])
            nodes[node] = {'namespace': ns}
            deadline = time.monotonic() + 5
            while os.path.samefile('/proc/self/ns/net', f'/proc/{ns.pid}/ns/net'):
                if time.monotonic() > deadline:
                    raise TimeoutError('Network namespace was not created')
                time.sleep(0.05)
            run('ip', 'link', 'add', node, 'type', 'veth', 'peer', 'name', device)
            run('ip', 'link', 'set', node, 'master', 'bridge0')
            run('ip', 'link', 'set', node, 'up')
            run('ip', 'link', 'set', device, 'netns', str(ns.pid))
            run(*inside(node, 'ip', 'link', 'set', 'lo', 'up'))
            run(*inside(node, 'ip', 'link', 'set', device, 'up'))
            run(*inside(node, 'ip', 'addr', 'add', source + '/24', 'dev', device))
            start(node, 'backend', 'env', f'NODE_NAME={node}', 'python3', '-IB', 'tests/k3s/server.py')
            path = work / f'{node}.conf'
            path.write_text(Keepalived.configuration(node, probe))
            run(*inside(node, 'keepalived', '--config-test', '-f', str(path)))
            start(node, 'vrrp', 'keepalived', '-l', '--dont-fork', '--vrrp', '--use-file=' + str(path),
                  f'--pid={work}/{node}.pid', f'--vrrp_pid={work}/{node}-vrrp.pid')
        time.sleep(5)
        assert not owners()
        proxy('paris')
        wait_owner(['paris'])
        for node in ('kermit', 'islands'):
            proxy(node)
        time.sleep(8)
        for node in nodes:
            run(*inside(node, *probe.split()))
        check()
        stop('paris', 'proxy')
        wait_owner(['kermit'])
        check()
        proxy('paris')
        time.sleep(8)
        assert owners() == ['kermit']
        stop('paris', 'proxy')
        time.sleep(7)
        stop('kermit', 'proxy')
        wait_owner(['islands'])
        check()
        stop('islands', 'proxy')
        wait_owner([])
    finally:
        for kind in ('vrrp', 'proxy', 'backend', 'namespace'):
            for node in nodes:
                if kind in nodes[node]:
                    stop(node, kind)
        if Path('/sys/class/net/bridge0').exists():
            run('ip', 'link', 'delete', 'bridge0')


if __name__ == '__main__':
    if (sys.argv[1:] != ['--disposable-vm'] or not __debug__ or os.geteuid()
            or os.listdir('/sys/class/net') != ['lo']):
        raise SystemExit('Requires a disposable, disconnected VM with only loopback and --disposable-vm')
    with tempfile.TemporaryDirectory(dir='/run') as directory:
        main(Path(directory))
