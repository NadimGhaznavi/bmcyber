# UC-GATEWAY · Operate an HTTPS gateway with no applications

[Scenario index](README.md) · [Operator instructions](../../pages/installation.md#gateway)

See [application registration](applications.md) for the extension to enabled routes.

## Use case

The operator approved a separate 192.168.0.10 address and TLS on TCP 9443
for Paris, Kermit and Islands. A visitor with the configured TLS name can
complete a handshake. Every public request is denied locally. When the
owner loses HTTPS readiness, a healthy peer should take over. If no peer
is ready, the address must be absent. No application, router or existing
database endpoint changes belong to this iteration.

## Analysis

The blocking service checks its own nftables state. Fail2ban runs with
zero enabled BMCyber jails. HAProxy terminates TLS without a backend.
Keepalived elects an eligible node independently of the Galera instance.
The operator owns address reservations, certificate delivery, network
policy and rollout. A node's health alone cannot prove a single owner.

## Design

```mermaid
sequenceDiagram
    participant V as Gateway Keepalived
    participant H as Local HAProxy
    participant P as Ready peers
    participant C as Test client
    V->>H: HTTPS GET /ready via loopback with verified hostname
    alt Two successes
        H-->>V: 204
        V->>P: Participate in VRRP election
        C->>H: HTTPS via the floating address on the owner
        H-->>C: 403 with no backend
    else Two failures
        V->>P: Withdraw from election
        P-->>C: Ready successor serves new TLS connections if available
    end
```

All candidates start in BACKUP with initial readiness failed. A recovered
node stays on standby while the current owner remains healthy. Readiness
runs under the unprivileged haproxy account. It uses the system trust store
and the same certificate as the VIP. The separate per-socket transparent
bind permits standby startup without a host-wide nonlocal bind setting.
VRRP provides no fencing. Loss of peer traffic can cause duplicate owners.
Connections, Fail2ban counters and kernel ban entries remain node-local.

The operator authorized local implementation against the unmerged BMForge
0.1.0 drafts. The existing released pins and manager remain unchanged.
The source pages and SHA-256 digests used for review were

- `pages/component-haproxy.md` — `0337bdbc45fc7731784cb43037bf0e8f64b8a267ff339847aa716febabfec8f4`
- `pages/component-keepalived.md` — `ff722b1d95fb36c8e3ec21b4e94bae9cdcbb8a2a84d3277a1da319ccbc600af5`

## Artifacts

- [Network inventory](../../bmcyber/constants/DGateway.py) and
  [CMDB listener declarations](../../bmcyber/constants/DBMCyber.py)
- [Candidate checks](../../bmcyber/interface/Gateway.py),
  [HAProxy rules](../../bmcyber/interface/HAProxy.py) and
  [VRRP instance](../../bmcyber/interface/Keepalived.py)
- [Ownership and installation](../../bmcyber/interface/ServiceInstallation.py),
  [service order](../../bmcyber/interface/ServiceControl.py) and
  [CLI](../../bmcyber/services.py)
- [Blocking service](../../systemd/bmcyber.service),
  [proxy unit template](../../systemd/bmcyber-haproxy.service) and
  [VRRP unit](../../systemd/bmcyber-keepalived.service)

## Acceptance

The local working tree based on 0.4.2 passed the
[configuration](../../tests/test_gateway.py),
[lifecycle](../../tests/test_installation.py) and
[service](../../tests/test_services.py) tests. The
[isolated firewall test](../../tests/live_firewall.py) verified blocking,
expiry and explicit removal for IPv4 and IPv6.

Run [the live gateway test](../../tests/live_gateway.py) as root only in
a disposable disconnected Linux VM with only loopback up. Provide iproute2,
util-linux, Python 3, HAProxy, Keepalived, curl, OpenSSL and an unprivileged
haproxy account. Deliver a temporary, VM-trusted PEM for `gateway.test` to
the documented credential path. Never reuse this key for deployment.
Run `python3 -B tests/live_gateway.py --disposable-vm` from the checkout.
The test builds a client bridge and three network namespaces inside the VM.

In QEMU with HAProxy 3.0.11 and Keepalived 2.3.3 the client observed
Paris, then Kermit, then Islands. Address takeover after each active
proxy stopped took about 5.8 and 5.3 seconds respectively. TLS verification,
unknown SNI rejection, denial of public requests including /ready and
direct-node isolation passed for every owner. Paris recovery left Kermit
in control. The last failure withdrew the VIP. The test used native
processes, independent of systemd. Target Fedora policy, live address
movement, physical network partitions and actual reboots remain untested.
