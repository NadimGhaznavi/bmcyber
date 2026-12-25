# Wintermute · Retiring the Caddy configuration

[Managed routes](managed-routing.md) · [Gateway](gateway.md)

The architect intends to retire the current Wintermute Caddy configuration
as its workloads move into the integrated provisioning process. BMForge
guides application teams through UP and refers them to BMOps. BMOps
coordinates infrastructure and TLS termination. BMCyber supplies VIP and
encrypted hostname routing. Application owners and BMOps must agree where
each HTTP rule and its tests live. BMCyber cannot inspect HTTP inside TLS.

## Current behaviour to preserve or explicitly change

Read-only inventory on 2026-12-25. Caddy 2.6.2 was active. The running HTTP
server configuration matched the adapted Caddyfile after normalizing SNI
list order. This records configuration, not client reachability or DNS.

| Consumer | Existing behaviour | Required migration evidence |
| --- | --- | --- |
| MyCount | count.osoyalce.com redirects HTTP to HTTPS and proxies /count, /health and /get_count to a local service. Other paths receive 404. The proxy overwrites X-MyCount-Client-IP. | Verify redirect and endpoint behaviour, decide health visibility and demonstrate trustworthy client identity at the workload. Plain passthrough alone cannot supply the original peer IP to a downstream proxy. |
| Ax3lLive | ax3llive.osoyalce.com serves files from /srv/ax3llive. CORS allows https://ax3l.osoyalce.com and /golden.json uses no-cache. | Verify content publication, freshness, CORS and the exact response after a placement change. |
| Snake | snake.osoyalce.com proxies to a separate LAN host on port 8080. | Identify the workload owner and compare actual web behaviour before removing the old upstream. |
| BMConHub | registry.lab.osoyalce.com and registry-primary.lab.osoyalce.com share a local registry. Both require verified client certificates. LAN, role, method and /v2/ constraints apply with default denial. | Exercise authorized pulls and publication, reject unauthorized identities and writes, and verify image availability for rollback. Agree how the two names map to dedicated ports. |
| Registry catalog | Local Unix socket permits GET and HEAD for selected catalog, tag and manifest paths. Other requests receive 403. | Preserve local-only access, permissions and consumers. Never publish the socket as a gateway route. |
| HTTP fallback | A port 80 file server uses /usr/share/caddy alongside site redirects. | Account for remaining consumers and redirects before retiring the listener. |

## Per-service handoff

1. Inventory real names, dependencies, content and policy with the owner.
   Reserve names in the operator policy until an approved transfer. Prepare
   the replacement under a temporary name. Keep the current site working.
2. Compare trusted external responses and private readiness. Verify gateway
   isolation, renewal, denied requests, placement changes and rollback.
3. Record the approved revision, traffic switch, observation deadline and
   rollback owner. Change only that service. Recheck independent sites.
4. Retire its Caddy import only after acceptance and rollback review.
   Remove the shared configuration last, including socket consumers and
   service drop-ins. No cutover or public exposure is authorized here.
