# Managed gateway routes · BMOps operator contract v1

[Scenarios](README.md) · [Issue 4](https://github.com/NadimGhaznavi/bmcyber/issues/4) · [Gateway evidence](gateway-acceptance.md)

## UC-MANAGED-ROUTE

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

### Lifecycle to implement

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
