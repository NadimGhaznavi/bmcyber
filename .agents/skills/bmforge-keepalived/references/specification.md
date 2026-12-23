---
title: Keepalived Floating Service Address
lang: en
locale: en-US
language_name: English
component_id: "bmforge.keepalived"
spec_version: "0.1.0"
spec_status: "draft"
translation_key: bmforge-component-keepalived
---

**Component ID:** `{{ page.component_id }}` · **Specification:** `{{ page.spec_version }}` ({{ page.spec_status }})

## Intent and scope

Use Keepalived VRRP to move one service address between eligible Linux
hosts on a common network segment. The upstream router continues to target
the same virtual IP (VIP). Under normal connectivity one host holds the VIP
and the others remain ready. With no eligible host the VIP must be absent.

This component can protect [HAProxy]({{ site.baseurl }}{% link pages/component-haproxy.md %})
or another explicitly selected local service. It owns address election
only. Leave load balancing, TLS, routing, NAT, firewall policy and backend
health to their respective owners. Do not enable IPVS or introduce a cluster
controller. Selecting the skill makes no network changes.

## Approved runtime modules

| Origin | Module/tool | Purpose |
| --- | --- | --- |
| Host package | `keepalived` with VRRP support | Election, tracked readiness, address assignment and configuration validation |
| Python stdlib | `ipaddress` | Validate address family, prefix, peer addresses and VIP |
| Python stdlib | `pathlib` | Resolve owned configuration and readiness executable paths |
| Python stdlib | `subprocess` | Checked native validation using bounded argument lists without a shell |

Use existing application service controls and a local readiness command
owned by the protected service. Record the tested package version and
network prerequisites. Changes to this inventory require owner approval
and a revised specification. Do not implement VRRP or a monitoring daemon
in application code.

## Election and network contract

Record the following values for the whole group before activation. Validate
the peer configurations together, then validate each node's actual network
and service separately.

| Shared setting | Constraint |
| --- | --- |
| Service address | One reserved, unused VIP and prefix on the intended segment, outside dynamic leases and permanent host addresses |
| Instance | Same address family, VRRP version, `virtual_router_id` (1–255), advertisement interval and VIP on every member. Reserve the ID against other groups on the segment |
| Peer transport | Select one verified multicast domain or explicit unicast peer lists. Confirm bidirectional VRRP traffic (IP protocol 112) only among approved nodes |
| Recovery policy | Explicit preemption choice and maximum acceptable interruption measured from the client |
| Readiness | Local probe, timeout, interval, consecutive failure and success thresholds |

Each node needs a stable source address, correct local interface, distinct
identity and unique priority from 1 through 254. Reserve priority 255 for
address owners outside this design. Start candidates in `state BACKUP`.
Use `nopreempt` on all members when a recovered preferred node should stay
on standby. Otherwise document and test the second move on recovery.
For unicast, set `unicast_src_ip`, enumerate every other member under
`unicast_peer`, check peer sources and require `unicast_fault_no_peer`.
Reject empty, asymmetric or self-referential lists. Constrain the control
network independently of public traffic. VRRP peer addresses alone provide
no cryptographic authentication.

For example, three eligible nodes with priorities 150, 120 and 90 can
protect one VIP. If the first owns it and fails, the remaining two elect
a successor. With non-preemption the recovered first node waits while the
successor remains healthy. These numbers are illustrative.

Confirm the network permits address movement and neighbor updates. Check
gratuitous ARP for IPv4 or unsolicited Neighbor Advertisements for IPv6
from the upstream path. Never configure a permanent duplicate VIP or
silently change switch settings, host firewalls, forwarding or system-wide
bind policy. A network that blocks VRRP or address movement needs an
explicit topology decision before deployment.

## Local eligibility

Use a native `vrrp_script` referenced by the instance's `track_script`.
Configure `init_fail`, `weight 0` with no weight override, positive
`fall` and `rise`, and a finite `timeout` shorter than the `interval`.
Require consecutive successes before eligibility. Consecutive failures
or timeouts put the instance into FAULT even when it is the last node.
Track the service interface and fail closed on loss of that interface.

Enable `enable_script_security`. Use a fixed absolute executable with
protected parent directories, a dedicated unprivileged script user and no
caller-controlled arguments. Return zero only for a successful local probe.
Do not give the probe permission to change service state or assign addresses.

Probe a local endpoint that works on a standby **without the VIP**. A PID
check misses a broken listener. A request to the VIP could reach another
node. For HAProxy verify the local serving path with an approved TLS name
and a local readiness response independent of backend pools. Ensure that
direct public requests cannot bypass the VIP. A single application outage
should produce a pool error on the proxy and leave the election alone.

## Failure and lifecycle

VRRP cannot guarantee exclusive ownership during a network partition.
Lost advertisements can produce two active nodes. Document how operators
detect duplicate ownership, isolate the conflicting node and verify a
single owner and restored neighbor resolution before rejoining. If the
service requires guaranteed fencing, stop and resolve that requirement
separately. Never claim quorum or uninterrupted client sessions.

Keepalived transfers neither live connections nor rate counters, Fail2ban
tickets or nftables bans. Define acceptable state loss and verify the same
approved application policy and valid credentials on every candidate.
A shared policy revision does not synchronize live enforcement state.

1. Stage only owned files. Validate the exact candidate on each target with
   `keepalived --config-test -f <candidate>`. Treat every nonzero status,
   including automatic corrections or script security errors, as failure.
   Preserve the working configuration on rejection.
2. Start the protected service before Keepalived and stop Keepalived first.
   Put the explicit order in `scripts/services` for multi-service projects.
   Verify the local probe before admission and the actual address and
   upstream service after election. Do not mark a healthy standby failed
   solely because it lacks the VIP.
3. Update one candidate at a time, starting with standbys. Verify a ready
   successor before withdrawing a serving node. Stop on failed verification,
   restore the known working revision and recheck eligibility. Keep a failed
   candidate out of service. Confirm VIP withdrawal before removing owned
   files. Preserve unrelated instances and resources.

Keep group settings in `entity/`, deployment order in `activity/` and
native validation in `interface/`. Mark the owning Python module per
[traceability]({{ site.baseurl }}{% link pages/specification-lifecycle.md %}).

```python
BMFORGE_COMPONENT = {"id": "bmforge.keepalived", "spec_version": "0.1.0"}
```

See the [Keepalived configuration manual](https://manpages.debian.org/trixie/keepalived/keepalived.conf.5.en.html),
[command reference](https://manpages.debian.org/trixie/keepalived/keepalived.8.en.html)
and [VRRPv3 specification](https://www.rfc-editor.org/rfc/rfc9568.html).
Confirm native options against the target package.

## Acceptance checks

Use a disposable network with at least two candidates and an independent
client. Exercise every intended member and address family. Record timestamps,
owner observations, client interruption and target versions.

1. Reject conflicting IDs, priorities, VIPs, invalid peers, unsafe scripts
   and broken candidate syntax without disrupting an active instance.
2. Boot with readiness failing everywhere. Observe no VIP. Admit candidates,
   verify a single owner, standby readiness and a real request via the router.
3. Separately fail the local listener, hang the probe, disconnect the
   interface and stop the active host. For each case verify a healthy
   successor, neighbor convergence and new requests within the agreed
   budget. Fail only one backend pool and verify no VIP movement.
4. Verify recovery with the declared preemption policy, all nodes unhealthy,
   planned handover, rejected upgrades and clean removal. Record which
   connections and restrictions were lost.
5. In isolation exercise advertisement loss and recovery. Document any
   duplicate ownership, the operator response and return to one owner.
