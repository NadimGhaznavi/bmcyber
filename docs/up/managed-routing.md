# Managed gateway routes · BMOps operator contract v1

[Scenarios](README.md) · [Issue 4](https://github.com/NadimGhaznavi/bmcyber/issues/4) · [Gateway evidence](gateway-acceptance.md)

## UC-MANAGED-ROUTE

The [Jackfish review](jackfish.md) defines the exact deployed route set
that an upgrade can preserve. The exchange never installs it.

A BMOps operator needs to submit one reviewed internal route, enable it
after approval and later withdraw it without touching other services.
BMCyber owns routing and VIP policy. BMOps supplies the dedicated Service,
TLS terminator and HTTP policy. Only BMOps checks DNS, the external leaf,
application bytes and private readiness. Keep all keys out of this exchange.

### Iteration 1 · Offline exchange

Run from the BMCyber checkout with Python 3.11 or later.

```sh
python3 -m bmcyber.managed preview < tests/managed/bmsandbox.jsonl
```

Each JSON line is independent. The [fixture](../../tests/managed/bmsandbox.jsonl)
uses BMSandbox's application and environment as a synthetic resource ID.
The .test hostname and port are examples, without any allocation.
One reply per line, exit 0 for successful validation, 1 for any invalid
request and 2 for incorrect invocation. A rejection returns
`{"version":1,"dry_run":true,"error":"invalid_request"}`.
Preview performs schema checks only. No authorization, reservation, state
changes or network activity occur. A successful register preview returns
the following fields plus the per-gateway map below.

```json
{"version":1,"operation":"register","resource_id":"bmsandbox-dev","owner":"bmops",
 "expected_revision":0,"status":"validated","dry_run":true,"desired_revision":null,
 "candidate":{"version":2,"application":"managed-bmsandbox-dev",
 "load_balancing":{"hostname":"bmsandbox.test","node_port":30443,"enabled":false,"public":false}}}
```

Owner and resource ID are lowercase application identifiers up to 48
characters. The ID is stable across hostname and port changes. Only
validate, register and update take a route, consisting of a DNS hostname
and integer NodePort 30000–32767. Extra fields and duplicate keys fail.
A claimed owner grants no permission. A trusted operator must bind the
request to the authorized owner and check conflicts with all declarations,
including disabled ones and the gateway readiness name.

### Lifecycle contract

| Operation | Required state | Outcome |
| --- | --- | --- |
| validate | Any | Check candidate without allocation |
| register | Absent, revision 0 | Reserve disabled internal route at revision 1 |
| activate | Reviewed disabled revision | Serve the approved revision after native checks |
| inspect | Owned resource | Read current state without changing it |
| update | Disabled | Replace the reviewed candidate, keep disabled |
| disable | Active | Withdraw traffic and retain identity |
| retire | Disabled | Release name and port, retain retirement history |

For writes compare expected_revision with the current nonnegative integer.
Increment once per accepted change. Reject stale or foreign changes,
hostname and NodePort collisions and project-owned file replacement.
Serialize changes. A matching retry must never allocate a second route.

## UC-ROUTE-INSPECTION

Compare desired_revision with each active_revision. The gateways member
of a preview has this shape. Null means unobserved, never healthy.

```json
{"paris":{"active_revision":null,"listener":null,"backend_tls":null,"error":null},
 "kermit":{"active_revision":null,"listener":null,"backend_tls":null,"error":null},
 "islands":{"active_revision":null,"listener":null,"backend_tls":null,"error":null}}
```

## UC-ROUTE-RECOVERY

After a lost reply inspect the same ID first. Compare the desired candidate,
owner and revision, then each gateway. Resume matching pending work only.
Stop on drift. On failed activation restore the last verified configuration
and verify every gateway. Surface partial application and failed restoration
explicitly. A successful preview cannot establish any of these observations.

## Evidence and remaining work

Iteration 1 checks the offline wire format, disabled v2 loader compatibility,
invalid types, unexpected fields and redaction in [tests](../../tests/test_managed.py).
The three scenarios above describe the intended lifecycle. Live activation
requires separate evidence for isolation, listener ownership and recovery.

## Iteration 3 · Separate host and VIP listeners

Decision for isolated testing: Apache listens on explicit host addresses.
HAProxy binds the VIP on 443 and retains the local readiness listener on
9443. The normal installation still uses VIP 9443. The renderer's
`standard_https=True` is opt-in for a reviewed candidate only.

[Listener rehearsal](../../tests/isolation/listeners) runs native Apache
and HAProxy in a private network namespace on two loopback addresses.
It requires Debian Apache modules and BMCYBER_HAPROXY if outside the
standard path. The test verified Apache's TLS identity and bytes before
and during gateway operation, two routed names, denied sources, missing
and unknown names, independent readiness and pool failure. No live VIP,
VRRP or SELinux behaviour is inferred.

Before an authorized migration inventory Apache IPv4 and IPv6 listeners,
virtual hosts and existing client names on all candidates. Stop if any
site depends on the VIP. Back up the effective configuration. Validate
the restricted Apache configuration and gateway candidate before changes.
On one standby at a time, verify host TLS and existing sites after the
listener change, then check the gateway, local readiness and independent
routes. Only move ownership in the agreed window. Repeat as owner from
an independent LAN client. On failure withdraw the 443 candidate before
restoring Apache wildcard bindings, restore VIP 9443, and repeat both
baseline checks. Keep forwarding off throughout.

## Iteration 5 · Desired route exchange

Run `python3 -m bmcyber.managed exchange DIR` with the same JSON Lines
input. Use a dedicated operator account with an owner-only (0700) directory
on local storage. The operator supplies requests for the owner bound to
that directory. Never give a requester shell or write access to this
directory. Use one registry for the entire gateway inventory. This CLI
accepts reviewed files locally and does not authenticate remote users.

Initialize a **new** test directory once with these two files. Never reset
a registry to resolve a failed request.

- `registry.json` contains `{"version":1,"routes":{}}`.
- `policy.json` contains `{"owner":"bmops","reserved_names":["gateway.test","legacy.test"],"approvals":{}}`.

Include the actual readiness name and all names still served outside
the checkout in reserved_names. Use the reviewed checkout on the operator
host. Even disabled declarations reserve names and ports. Before migrating
a service such as MyCount or Axel/live, test under a separate temporary
name. Inventory its actual frontend and journal rules. Require a reviewed
cutover and rollback plan before releasing a reservation. Never delete a
journal policy to free a hostname.

Submit register alone. Review the returned disabled candidate. To authorize
activation set approvals[resource_id] to an object containing that exact
candidate under `candidate` and its desired_revision under `expected_revision`.
Publish policy atomically between calls. Submit activate with that revision.
Read status desired as operator intent only. No reload, DNS or K3s change
occurs. Do not release a retired route's allocation on the cluster without
checking all gateways. For inspect use the last known revision, or 0.
On lock contention or uncertain completion inspect before retry. The last
identical write returns its existing revision. Earlier writes are stale.
The [lifecycle tests](../../tests/test_managed.py) cover authorization,
conflicts, lost replies, retirement and operator directory permissions.

## Iteration 6 · Operator observations

The trusted operator supplies a fresh snapshot per gateway via atomic
replacement of `RESOURCE.NODE.json` in the exchange directory. Each file
has the following fields. Substitute the observed v2 declaration and
current UTC epoch seconds. A null candidate produces drift for an existing
route. Do not copy desired state into observations.

```json
{"resource_id":"bmsandbox-dev","node":"paris","observed_at":0,
 "active_revision":2,"candidate":null,"listener":true,"vip_owner":true,"backend_tls":true}
```

Inspect compares these records with the reviewed revision. The operator
must check actual loaded configuration, VIP ownership, listener and TLS
before reporting. The proposed 60-second freshness limit assumes synchronized
clocks. Unknown or expired data, drift, listener failure and missing TLS
for an enabled route block acceptance. Require exactly one owner. The
result `observed` describes operator reports only. Automatic host collection
and application readiness remain separate. Follow the [Wintermute inventory](wintermute.md)
when reviewing existing names and HTTP policy.

## Iteration 7 · Interrupted changes

1. After a timeout inspect the resource before any write. If the revision
   already advanced, compare the recorded candidate to the request.
   The same last request can be repeated without another increment.
   Never overwrite a newer change or an unexpected owner.
2. With a partial rollout, stop further changes. Preserve the last good
   declarations and all independent routes. For an interrupted activation
   request disable against the current desired revision. This restores
   the disabled declaration with a fresh revision. The operator must
   restore or withdraw on the actual hosts and verify them individually.
3. Report the loaded disabled revision, listener health and ownership
   on all three gateways. Until inspection agrees, exchange refuses
   reactivation, update and retirement after disable. A failed restoration
   leaves reservations intact. Keep the route blocked and escalate.
4. To restore an earlier backend after verified withdrawal, submit the
   saved name and port as a new update. Repeat review and approval.
   Never rewind the registry. Recheck unrelated sites after recovery.

The fixture injects failures before and after atomic replacement, a
missing gateway acknowledgement and failed restoration. It tests
operator reconciliation. It does not automate host reloads.

## Iteration 8 · BMSandbox handoff · 2026-12-25

**PASS for isolated client compatibility.** BMSandbox c5b2d39 supplied
the dev identity. BMOps c749790 supplied the independent UC-032 client
check. The [bridge test](../../tests/test_managed_bridge.py) staged a
disabled registration through the CLI, approved it and rendered its
candidate on a real private HAProxy 443 listener. A controlled resolver
returned the private address. The client verified the serving leaf and
exact response, rejected wrong bytes and a stale fingerprint, and could
no longer obtain the application certificate after withdrawal. The test
uses a disposable backend and separate readiness key. Repeat with:

```sh
BMCYBER_TEST_BMOPS=/opt/dev/bmops BMCYBER_TEST_SANDBOX=/opt/dev/bmsandbox \
  tests/isolation/listeners
```

Requires the BMOps checkout's prepared .venv, Apache and HAProxy as above.
The normal suite passed 242 tests with this opt-in case skipped. Both
native listener tests passed in the private namespace.

**BLOCKED for live adoption.** The lab catalog returned
`service.invalid_request` for the BMSandbox manifest and the scope-only
request. No catalog offer or permissions were established. BMOps must
confirm client/server compatibility and availability of managed HTTPS.
No enrollment changes were requested. No BMCyber release is certified.

Before pinning a release, complete [gateway acceptance](gateway-acceptance.md),
resolve startup forwarding and the cross-node failure, review host
activation and recovery, and exercise real DNS, all owners, an independent
live route and private readiness with BMOps. Preserve the
[Wintermute service contracts](wintermute.md) until their individual
handoffs. The temporary isolated test does not migrate any existing site.

## Internal MyCount staging · 25 December 2026

The architect approved PROXY v2 for a trusted handoff to the MyCount
terminator. The operator reserved mycount-dev at revision 1, disabled,
on mycount-stage.lab.osoyalce.com and 30444. Keep the existing public
name and the version 1 journal declaration reserved. No route request
can set the PROXY flag. At rendering, the operator passes the reviewed
internal Route as proxy_v2_route. Absence, a changed port or public
scope prevents selection. Match the exact reviewed route and verify
the isolating network policy, TLS backend checks and the private
collector before activation. RecCity continues ordinary TLS passthrough.

The BMOps terminator must check the actual peer before accepting the
PROXY preface, then replace the visitor header with the reported client
address. MyCount trusts that header only on its local backend. Keep the
terminator and collector together with a loopback application listener.
Do not forward the request over a shared application port.

The internal Service uses externalTrafficPolicy Local so HAProxy can
authenticate the gateway by its transport address. Only Wintermute and
Neuromancer host the collector. The [renderer](../../bmcyber/interface/HAProxy.py)
therefore uses [worker addresses](../../bmcyber/constants/DGateway.py)
for this handoff. Using the three control-plane addresses would leave
the Service without a local endpoint. The [pool test](../../tests/test_gateway.py)
checks both address sets. The isolated BMSandbox proxy test verified
header replacement and direct denial. The native suite passed 244 cases
with the opt-in bridge skipped. See the BMOps Wintermute record for
deployment observations. A desired revision alone cannot establish health.

### UC-MANAGED-ROUTE · Authenticated production origin

The architect approved a temporary public listener on Wintermute while
BMOps moves the production collector. Route mycount-prod.lab.osoyalce.com
internally to worker-local port 30445. The edge overwrites the visitor
header and presents a dedicated client certificate. The terminator
requires its exact verified leaf for every HTTP request. An anonymous
gateway probe only verifies TLS. A second PROXY preface would identify
the edge and interfere with client authentication. The operator selects
the reviewed production route in worker_routes. Keep proxy_v2_route
limited to the staging route. Check [both pools](../../tests/test_gateway.py)
and the BMOps production record before any public change.
