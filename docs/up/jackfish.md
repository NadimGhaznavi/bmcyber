# Jackfish 0.5.2 release review

Compare v0.5.1 (`07d5926`) with the feature parent of the release merge
into dev. This review covers the eight route and gateway iterations and
the work remaining at the [December handoff](../../session.md). The scope
is a native software release. Deployment and disruption tests have separate
operator gates. The project release script predates automatic checkpoint
enforcement. Record the full reviewed SHA and rerun results in local Git
metadata and compare them with the clean branch immediately before publishing.

## Operator outcomes

- [Managed routing](managed-routing.md) separates a request, an approved
  revision and what each gateway serves. The [exchange](../../bmcyber/activity/ManagedRoutes.py)
  reuses registration checks and reserves withdrawn identities until all
  three gateways confirm the disabled revision. [Lifecycle tests](../../tests/test_managed.py)
  exercise conflicts, stale observations, lost replies and recovery.
  The operator still owns rollout. [Wintermute](wintermute.md) records
  the remaining site dependencies.
- [Gateway upgrades](../../bmcyber/interface/ServiceInstallation.py) previously
  replaced an operator-installed VIP 443 listener with the default 9443
  configuration. Five [installation cases](../../tests/test_installation.py)
  failed before the fix. Two successive upgrades now preserve the exact
  managed file, update the deployed CMDB listener and keep readiness on
  loopback 9443. Missing or changed files and competing enabled registrations
  stop preflight before service shutdown. Serialize upgrades and route changes.
- The [renderer](../../bmcyber/interface/HAProxy.py) uses three gateway
  targets for RecCity and the two local workers for MyCount. Only staging
  uses PROXY v2. Production uses the authenticated origin. Managed backends
  start down pending checks. [Pool tests](../../tests/test_gateway.py)
  distinguish these choices. A fresh install enables none of these routes.
- [Keepalived](components/keepalived.md) requests a non-preferred VIP.
  The [private pod procedure](../../tests/k3s/README.md) distinguishes
  protected and control paths on all five nodes. Pod checks cannot prove
  DNS, failover or public reachability.

## Checkpoint and reproducible evidence

The working tree passed 250 tests with one opt-in skip on Python 3.13.5,
pytest 8.3.5, PyZMQ 26.4.0, HAProxy 3.0.11 and Fail2ban 1.1.0.
The opt-in [bridge](../../tests/test_managed_bridge.py) and native listener
case both passed in `tests/isolation/listeners` with Apache, BMOps v0.3.0
and BMSandbox `c5b2d39`. One listener case overlaps the main suite.
Keep the loopback checks for TLS behavior and the isolated network for
privileged port coexistence. The 3.0.11 fixture exercises default routing.
For the managed startup option use the separate [3.4.9 evidence](gateway-acceptance.md).

Retain the installer doubles for pre-stop failure checks, native journal
and IPC fixtures for shared services, and the separate nftables namespace
for packet paths. Both output passes and prerouting passed in
`tests/isolation/check`. Kustomize rendered the Local Service on 30443
to 8443. Shell syntax, lifecycle help and CMDB validation passed. Live
scripts remain operator tests. CI publishes documentation. No test
dependency or coverage was retired.

The [manager and 15 pins](../../.agents/bmforge/lock.json) passed integrity
and source comparison against BMForge v0.39.3 (`9ffb5cec0bc3`).
The three removed container provisioning and verification templates had
no native callers. BMOps owns those operations. Keep the pinned bundles
independent of runtime code. The native distribution, package requirements,
shared service ownership and release script remain unchanged.

## Deployment boundary on 25 December 2026

Read-only checks found **0.5.1** and local readiness 204 on Kermit,
Paris and Islands. The managed render matched all three installed HAProxy
3.4.9 files (SHA-256 `41835e5e49d6113bdf4ce99ed1f387606b24021d3a2a30cdcf08abcaf2c1797b`).
Each host's Keepalived render matched its installed file. Kermit owned
the gateway VIP and Paris the database VIP. Both lacked the deprecated
flag despite the configuration. Flannel used fixed node addresses.
Verify both flags and VXLAN sources across transitions with
[BMOps #7](https://github.com/NadimGhaznavi/bmops/issues/7).

Before rollout, the operator must reconcile current routes with the
[acceptance procedure](gateway-acceptance.md) and approve a maintenance
window. Keep [#3](https://github.com/NadimGhaznavi/bmcyber/issues/3)
open for live failover and isolation and
[#4](https://github.com/NadimGhaznavi/bmcyber/issues/4) for managed
rollout and recovery. No live upgrade, forced transition or reboot was
part of this review.
