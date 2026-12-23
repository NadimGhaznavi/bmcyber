---
name: bmforge-keepalived
description: Specify native Keepalived VRRP floating IPs, service readiness, standby eligibility and failover checks across Linux hosts.
---

# Keepalived Floating Service Address

Apply [our Unified Process](references/usdp.md).
Exercise the [risk](references/usdp/evolution.md#risk) that an address moves but the service remains unusable.

Read `references/specification.md` and `references/engineering-contract.md`.
This optional skill pins guidance only. No other component is required.
Do not install packages or change a host during skill selection.

- Define the VIP, prefix, interface, unique node priorities, shared virtual router ID, advertisement interval, peer transport and preemption policy. Confirm the network accepts VRRP and neighbor updates.
- Start in BACKUP. Gate ownership with a protected, unprivileged local probe using `init_fail`, `weight 0`, bounded timeout and explicit rise and fall thresholds. Check the local listener even without the VIP. Never rely on the VIP or a particular backend pool to judge readiness.
- Validate with `keepalived --config-test -f <candidate>` on each node. Start the protected service first and stop Keepalived first. Update standbys before the owner. Preserve unrelated resources.
- Exercise isolated failure, recovery, all nodes unhealthy and partition scenarios from an independent client. Record outage duration. VRRP provides no fencing or replication of connections, bans or counters.
- Mark the consuming project's owning interface with `BMFORGE_COMPONENT = {"id": "bmforge.keepalived", "spec_version": "0.1.0"}`. Record the native version, actual results and pending checks before adoption.
