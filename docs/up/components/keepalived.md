# UC-KEEPALIVED · Move a service address to a ready node

[Project scenarios](../README.md) · [bmforge-keepalived](../../../.agents/skills/bmforge-keepalived/references/specification.md) `0.1.0` · [Pin](../../../.agents/bmforge/lock.json)

The [gateway](../gateway.md) uses [Keepalived](../../../bmcyber/interface/Keepalived.py)
on Paris, Kermit and Islands. Local readiness must work on standbys and
remain independent of individual application outages. The VRRP group
must remain separate from Galera.

Run [unit checks](../../../tests/test_gateway.py) and the isolated
[failover exercise](../../../tests/live_gateway.py) before rollout.
The operator must verify one owner, takeover after loss, no preemption
on recovery, no owner on total failure and behavior under partition.
Record outage time from a separate client. VRRP has no fencing.

## K3s address selection

[BMOps incident 7](https://github.com/NadimGhaznavi/bmops/issues/7)
showed why the gateway VIP must remain a valid destination without becoming
Flannel's source. Render `preferred_lft 0` on the gateway address for
every candidate. The [upgrade check](../../../tests/test_installation.py)
exercises regeneration and preserves the independent Galera configuration.
After deployment check actual address lifetimes and fixed peer endpoints.
Run the [paired paths](../../../tests/k3s/README.md#bmsandbox-private-control)
separately from DNS, gateway and handover checks.

### 2026-12-25 · Working tree on 5c35990

The election and upgrade regressions failed before the change. Afterward
242 tests passed and one opt-in test skipped. Both isolated native listener
tests passed with BMOps v0.2.2 and BMSandbox c5b2d39. Each generated file
matched the SHA-256 of its corresponding installed file on Paris, Kermit
and Islands. All three passed native config validation. Paris held both
addresses with the deprecated flag. No reload, election or host upgrade
was exercised. Apache still held wildcard 443 on each candidate.

From 07:07:53 to 07:09:13 UTC the paired lab run passed 30 protected
and 45 control TLS identity checks, with 15 ordinary-client denials.
The disposable namespace was removed. These checks use pod addresses,
so DNS, NodePort, Service and public client results remain separate.

### 2026-12-25 · Live counterexample

The gateway moved from Paris to Kermit during the approved listener
split. The installed 2.3.4 parser accepted preferred_lft 0 and the file
matched the generator. The new IPv4 address nevertheless showed preferred_lft
forever. The operator corrected it in place and verified local VXLAN
192.168.0.176. Configuration equality cannot prove the IPv4 lifetime.
Check both VIPs after every transition. BMOps owns the K3s startup check.
