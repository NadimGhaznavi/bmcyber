# UC-GATEWAY · Balance K3s connections through a floating VIP

[Scenario index](README.md) · [Operator instructions](../../pages/installation.md#gateway)

## Use case

The maintainer wants internal clients to exercise the same gateway as
future public clients before rec-city-bm is running. Use a [temporary
HTTPS workload](../../tests/k3s/README.md). Leave MyCount unpublished.

## Analysis

[Applications](applications.md) own TLS and HTTP authorization.
The gateway reads the ClientHello name and checks the peer address.
A dedicated NodePort per application prevents sharing a public route
with an internal application behind the same HTTP dispatcher. A pool
outage must leave unrelated traffic and VIP ownership alone.

## Design

```mermaid
sequenceDiagram
    participant C as Client
    participant V as VIP owner
    participant S as K3s Service
    participant K as Local Keepalived
    K->>V: Loopback HTTPS readiness
    V-->>K: 204 independent of backend pools
    C->>V: TLS ClientHello on 192.168.0.10 port 9443
    alt Registered name and permitted source
        V->>S: Forward encrypted stream via healthy NodePort
        S-->>C: Workload certificate via VIP owner
    else Unknown name or denied source
        V--xC: Close connection
    end
```

All candidates start in BACKUP with initial readiness failed. A recovered
node stays on standby while the current owner remains healthy. Readiness
runs under the unprivileged haproxy account. It uses the system trust store
and a separate loopback certificate. The separate per-socket transparent
bind permits standby startup without a host-wide nonlocal bind setting.
VRRP provides no fencing. Loss of peer traffic can cause duplicate owners.
Connections, Fail2ban counters and kernel ban entries remain node-local.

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

Use the [issue 3 run record](gateway-acceptance.md) for internal DNS,
Service isolation, withdrawal, takeover and retirement on the real cluster.

See the [release review](magnolia.md) and [failover criteria](components/keepalived.md).
Run [the live gateway test](../../tests/live_gateway.py) as root only in
a disposable disconnected Linux VM with only loopback up. Provide iproute2,
util-linux, Python 3, HAProxy, Keepalived, curl, OpenSSL and an unprivileged
haproxy account. Deliver a temporary VM-trusted PEM for `gateway.test` to
the documented credential path and a separate trusted `smoke.test`
certificate and key at `/tls/tls.crt` and `/tls/tls.key`. Include the test
CA in `/etc/bmcyber/backend-ca.pem` and the curl trust bundle. Never reuse test keys.
Run `python3 -B tests/live_gateway.py --disposable-vm` from the checkout.
The test builds a client bridge and three network namespaces inside the VM
and runs the smoke server directly in place of the Kubernetes Service.
