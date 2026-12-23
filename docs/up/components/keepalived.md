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
