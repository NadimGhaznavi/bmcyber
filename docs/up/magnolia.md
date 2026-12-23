# Magnolia 0.5.0 release review

The baseline is v0.4.8. Review the feature parent of the release merge
on dev, then verify the annotated release tag and its metadata separately.
The existing release script predates automatic checkpoint enforcement.
The release reviewer records the exact candidate and rerun results locally.

## Scope and evidence

- The [gateway](gateway.md) retains the three-node inventory, VRRP group,
  service ownership and stop order. [K3s routing](../../bmcyber/interface/HAProxy.py)
  replaces the HTTP dispatcher. The old gateway certificate serves only
  the local readiness check. Backend probes use a separate operator CA
  bundle after system CA discovery failed in the disposable VM.
- [Registration](applications.md) keeps validation for disabled v1 files
  and native journal rules. Enabling v1 HTTP routing fails before shutdown.
  Version 2 rejects arbitrary destinations and shared NodePorts. The
  [installation tests](../../tests/test_installation.py) cover failed
  preflight, service ordering, upgrades and removal. Existing IPC,
  firewall and journal runtime behavior is unchanged.
- The working tree passed 217 pytest cases on Debian 13 with HAProxy
  3.0.11 and Fail2ban 1.1.0. [Native TLS tests](../../tests/test_routes_native.py)
  distinguish two workloads from the readiness certificate, reject a wrong
  certificate on a pool member and check source restrictions and pool loss.
  The [native action test](../../tests/test_mycount_native.py) separates one
  CLI exchange from Fail2ban's own repeat command after a nonzero exit.
- A disconnected VM with HAProxy 3.0.11 and Keepalived 2.3.3 passed the
  [three-node exercise](../../tests/live_gateway.py). After Paris stopped,
  Kermit acquired the VIP in 5.05 seconds. Recovery left Kermit in control.
  Islands took over in 5.98 seconds. All three owners served the smoke
  workload. The last failure withdrew the address. These are simulated
  ownership times, not a production availability guarantee.
- All 15 project pins verify against BMForge revision 07deec181a5d.
  The installed component copies are deliberate. The manager owns their
  shared references. The HAProxy HTTP termination and v1 registration
  skills do not describe the new TCP path. [Containerization](components/containerization.md)
  describes application ownership. BM Cyber still ships natively.

## Deployment remains separate

The [K3s fixture](../../tests/k3s/README.md) renders offline. The VM runs
its Python handler directly. No live cluster, host, certificate store, DNS,
router or firewall policy was changed. Before enabling routes the operator
must check the target labels and addresses, CA delivery, direct NodePort
isolation, source preservation, service readiness, partition recovery and
VIP takeover on the real network. No application is published by default.
