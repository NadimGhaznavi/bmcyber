# BMCyber handoff for cross-project coordination

> Historical snapshot. See the [Jackfish review](docs/up/jackfish.md) for completed changes and outstanding operator checks.

**25 December 2026, 06:52 UTC · Start with [BMOps #7](https://github.com/NadimGhaznavi/bmops/issues/7).**
Direct cross-node pod traffic recovered in the BMOps lab run. **Before
regenerating or upgrading the gateway configuration, preserve `preferred_lft 0`
in BMCyber's Keepalived generator.** The checked-in renderer still omits
the live correction. Keep #7 open for persistence and verification.
DNS failures and end-to-end gateway acceptance remain open.

Read the companion BMOps handoff (`session.md`) and
Flannel runbook (`docs/k3s-flannel.md`) in the sibling checkout
at `/opt/dev/bmops`. Both were local working files at handoff. The
post-fix observations below come from that session. This session checked
the renderer and issue status without repeating the live changes.

## First coordination decision

Assign the **gateway VIP** to BMCyber and the **Galera VIP provisioning
source** to its infrastructure owner through BMOps. Keep the two
Keepalived configurations independent. Sequence the work as follows.

1. **BMCyber** — Update [Keepalived.configuration](bmcyber/interface/Keepalived.py)
   to render `{G.VIP}/32 dev {interface} preferred_lft 0`. The current
   [gateway test](tests/test_gateway.py) checks only a substring. Assert
   the complete line for all three candidates. Exercise native validation
   through [Gateway.prepare](bmcyber/interface/Gateway.py) and test
   regeneration on upgrade. Leave Galera and other host configuration alone.
2. **BMOps and KB** — Identify the maintained Galera template and preserve
   the preference across provisioning. Update the cluster enrollment and
   recovery instructions. Investigate the separate intermittent DNS refusal
   with repeated Kubernetes and lab lookups from all five nodes. Its cause
   is unknown.
3. **BMCyber and BMSandbox** — Make the paired test reproducible. The
   committed [private test](tests/k3s/bmsandbox) checks same-node paths
   only. Use five sources per role, three destinations, separate protected
   and control selectors, synthetic TLS and exact node responses. Require
   complete results and a failing exit status on missing or failed checks.
   Keep the authorized and ordinary clients distinct. A timeout alone
   cannot establish that a policy enforced a denial. Verify cleanup by UID.
4. **Cluster operator** — In an approved maintenance window verify both
   VIPs after regeneration and a handover or restart. Check single ownership,
   deprecated VIPs, preferred fixed addresses, Galera health, gateway
   readiness, Flannel endpoint identity and all peer entries. Repeat the
   direct matrix and full enrollment. Report the build, UTC window, results
   and remaining limits on #7. Recheck current ownership before any change.

## Evidence and limits

The BMCyber investigation used `5c35990` and BMSandbox `c5b2d39` on
`lab-islands`, K3s v1.37.3+k3s1. Paris, Kermit and Islands are the three
gateway candidates. Neuromancer and Wintermute are workers. All five
were Ready. Every cross-node pair involving Paris timed out before TLS
in both test sets. The other pairs passed. The disposable namespace was
removed. [BMOps #7](https://github.com/NadimGhaznavi/bmops/issues/7)
contains the original matrix. The mistakenly filed ops #1 is closed.

Paris had the correct Kubernetes InternalIP but Flannel selected the
Galera VIP for VXLAN. Peer forwarding entries used that VIP. BMOps
confirmed Islands rejected those packets. The operator set both VIPs'
preferred lifetime to zero on all three servers, updated the existing
addresses on Paris and restarted only Paris K3s at 06:47 UTC. Reload
alone had left the existing addresses unchanged. No peer allowlist or
application placement changes were needed.

| Observation | Latest evidence from BMOps, 06:45–06:50 UTC |
| --- | --- |
| Direct pod HTTP identity | 25/25 after correction, including 20 cross-node paths |
| Authorized HTTPS, protected and control sets | Each improved from 9/15 to 15/15 |
| Ordinary clients to protected pods | All 15 attempts denied |
| Overlay identity | All five endpoints and 20 peer entries used fixed addresses |
| Full enrollment | Two runs encountered DNS refusals |

These direct checks bypass DNS, Services, NodePort, HAProxy and VIP
failover. The original temporary comparison was outside Git. The BMOps
handoff lists temporary scripts and logs. Review them before reuse.

## Remaining BMCyber work, one blocker at a time

- **[BMCyber #3](https://github.com/NadimGhaznavi/bmcyber/issues/3) ·
  [UC-GATEWAY](docs/up/gateway.md)** — Follow the [G1–G6 procedure](tests/k3s/README.md)
  and [acceptance record](docs/up/gateway-acceptance.md). The earlier
  9443 exercise demonstrated handovers. Durable pre-NAT restrictions,
  source preservation, reboot and scheduled DNS checks, fallback when
  local readiness fails, independent live route continuity and isolated
  withdrawal and partition recovery remain open. Keep forwarding off.
- **Startup** — HAProxy 3.0.11 forwarded before its first TLS check
  completed in the [native fixture](tests/test_routes_native.py). It
  rejected `init-state`. Establish fail-closed startup and repeat the
  pending-check case before unattended activation.
- **[BMCyber #4](https://github.com/NadimGhaznavi/bmcyber/issues/4) ·
  [Managed routing](docs/up/managed-routing.md)** — The CLI stages and
  approves desired v2 declarations, compares operator snapshots and holds
  reservations during recovery. It does not reload live hosts or collect
  live state automatically. Prove application, inspection, rollback and
  retirement across all candidates. The selected Apache host-address
  and HAProxy VIP 443 layout passed in isolation only. Installed defaults
  still use 9443. Verify Apache continuity before any shared cutover.
- **[BMOps #4](https://github.com/NadimGhaznavi/bmops/issues/4) and
  [#6](https://github.com/NadimGhaznavi/bmops/issues/6)** — Both BMSandbox
  catalog forms returned `service.invalid_request`. Confirm client/server
  compatibility and managed HTTPS availability. The isolated BMOps client
  verified response bytes, serving certificate and withdrawal. Live RecCity
  UC-01 still needs the stable URL on 443, private readiness and both
  approved placements. Keep its initial HTTPS goal database-independent.

## Shared direction and working state

The architect wants **one coherent K3s infrastructure**. Adapt applications
incrementally. BMForge guides application teams through UP and refers them
to BMOps. BMOps owns provisioning, DNS, certificates, termination, HTTP
policy and service verification. BMCyber owns the floating gateway, SNI
passthrough, access controls and recovery. The BMOps referral is in
BMForge development commit `afbbb7b`. BMCyber's 15 pins are current
against cached BMForge `25574794dee6` (0.39.2).

Keep [Wintermute's existing sites](docs/up/wintermute.md) working until
each replacement is accepted. Preserve MyCount client identity, Ax3lLive
content and headers, Snake behaviour, BMConHub mutual TLS and the local
catalog socket. Retire Caddy incrementally with rollback evidence.

Work from `/opt/dev/bmcyber` on `feat/maint-0.5.2`. Eight commits from
`bbf2183` through `5c35990` were pushed after release 0.5.1 (`07d5926`).
The last suite passed 242 tests with one opt-in skip. Both isolated
listener tests passed separately. No new release or live gateway
acceptance followed. This handoff and its changelog entry are local.

Use each repo's instructions and DevLog from its own root. Start with
the [UP scenario index](docs/up/README.md). Treat the shared architecture
as still under evaluation. For each blocker trace the operator goal,
owner, running configuration, expected outcome and observed evidence.
Correct upstream defects at their source and rerun the original scenario.
The user requested `dl commit` per resolved blocker. It stages everything
and pushes, so review the entire working tree and destination first.
Keep live maintenance, failover, releases and site migrations separately
authorized.
