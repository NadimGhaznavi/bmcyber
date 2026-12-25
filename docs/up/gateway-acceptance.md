# UC-GATEWAY · Internal TLS and failover evidence

[Scenario](gateway.md) · [Operator procedure](../../tests/k3s/README.md) · [Issue 3](https://github.com/NadimGhaznavi/bmcyber/issues/3)

See the [Jackfish review](jackfish.md) for the subsequent three-route
upgrade check and address observations.

## Offline review

Base `cc9235f3385daf66244177bc1d282446fdce7984` with the working-tree
missing-SNI assertion. Debian 13, pytest 8.3.5, HAProxy 3.0.11 and
Fail2ban 1.1.0 from locally extracted packages.

- **PASS** — 217 tests passed in 19.30 s. The sandbox denied local socket
  binds on the first attempt. The complete rerun with local sockets
  available used BMCYBER_HAPROXY and BMCYBER_FAIL2BAN_ROOT and
  `python3 -m pytest -q`. The [native test](../../tests/test_routes_native.py)
  uses loopback substitutes. It covers absent, unknown and readiness SNI,
  denied sources, backend certificate mismatch and loss of one pool while
  another route and local readiness survive. It does not measure VRRP or
  rule out forwarding before the first backend check.
- **PASS** — `kubectl kustomize tests/k3s` with kubectl 1.37.3 and
  Kustomize 5.8.1 rendered the namespaced ConfigMap, DaemonSet and Local
  Service. The generated ConfigMap reference matches. Port 30443 maps to
  8443 and the HTTPS probe uses the identity handler. The hostname labels
  match the inventory. Rendering cannot validate admission or scheduling.
- [Magnolia](magnolia.md) contains earlier simulated failover observations.
  No new VM or live measurements were made here.

## Live preflight · 2026-12-23 10:57–10:59 UTC

**G1 BLOCKED** — Sally, context `lab-islands`, K3s v1.37.3+k3s1.
All five nodes were Ready. Only the three intended Fedora 45 control-plane
nodes matched the fixture labels. Include workers Neuromancer and Wintermute
in NodePort isolation checks before accepting the Service.

| Candidate | Interface and IPv4 | Core 0.5.0 | Gateway VIP | Galera VIP |
| --- | --- | --- | --- | --- |
| Paris | enp3s0 192.168.0.101 | OK | absent | 192.168.0.50 |
| Kermit | eno1 192.168.0.176 | OK | absent | absent |
| Islands | enp2s0 192.168.0.122 | OK | absent | absent |

All three acknowledged core health, had the bmcyber nft table and returned
Fail2ban pong with zero jails. MariaDB and system Keepalived were active.
Database replication was not tested. SELinux was enforcing and firewalld
active. Neither 9443 nor 30443 appeared in explicit FedoraServer port
openings. This does not establish effective NodePort isolation.

HAProxy was absent on every candidate. Neither BMCyber gateway unit was
installed. All three lacked the gateway name, readiness PEM and backend
CA bundle. No candidate listened on 9443. No Service claimed 30443 and
the smoke namespace did not exist. FreeIPA had no smoke record. Sally's
HTTPS request stopped at DNS resolution (curl exit 6), before TLS.

**G2–G6 NOT RUN during this initial preflight** — no deployment, policy, DNS, certificate or service
changes. No test resources to retire. Before retrying, the operator must
confirm VIP and VRID reservations, forwarding and isolation, authorize
gateway provisioning and arrange credentials and an independent route.
Rerun G1 before creating the Service. Live handoff remains unverified.

## Live exercise · 2026-12-23 11:00–11:21 UTC

The operator approved gateway setup and internal testing, confirmed the
reservations and kept forwarding off. Same cluster and revision as G1.
The servers ran **0.5.0** throughout. No reboot or partition was requested.
MyCount remained disabled. No public route was added.

### G1 · Activation and host identity

All three native preflights passed with HAProxy 3.4.9, Keepalived 2.3.4,
separate host-generated keys, FreeIPA readiness certificates and a separate
backend trust bundle. The readiness certificates expire 2028-12-23 UTC.
The operator must rotate them before expiry. They are not auto-renewed.

- On enforcing Fedora 45 a manual 204 coexisted with Keepalived curl exit
  7. Assigning just TCP 9443 to http_port_t allowed the real probe to
  succeed. The local bmcyber_haproxy module grants only the init_t to
  haproxy_t process2 nnp_transition. Both proxy processes then ran in
  haproxy_t with NoNewPrivileges retained. Check the actual process domain
  and VRRP log after rollout. These are host changes outside the installer.
- **Failed, corrected and retested.** Kermit's dynamic update published
  the VIP as a host address and PTR. NetworkManager on Islands adopted
  Kermit's name on takeover. Native preflight correctly rejected the
  mismatched interface. Withdrawal restored the name. Removed the extra
  A and PTR values, pinned Islands's static FQDN and excluded only the VIP
  in each host's /etc/sssd/conf.d/90-bmcyber-vip.conf using
  `dyndns_address = 0.0.0.0/0, ::/0, !192.168.0.10/32` under the existing
  domain. All three config checks passed and SSSD reported Online.
  Repeated ownership on Islands and Kermit. Restarted SSSD with Kermit
  owning the VIP and verified its A record remained 192.168.0.176 with
  no VIP A or PTR. Recheck after scheduled updates and reboot.

### G2 and G3 · Service and client observations

The temporary namespace UID was `833f8d6c-9164-4dd9-865a-8a4e966c5b6a`.
All candidates used the same internal v2 registration, SHA-256
`0a69d6dc402bd78068f0a89bfbdf85dcb6074227081e8738ae05b14b06e605ba`.
A dedicated temporary pre-DNAT table on each of five nodes limited local
TCP 30443 to gateway IPv4 sources. Sally's five direct LAN attempts timed
out and each drop counter recorded three packets. Other interfaces were
not independently exercised. All nine gateway paths returned 200 and the
expected node. The leaf fingerprints matched, one after retry.

**Corrected fixture.** Repeated self-checks timed out intermittently.
The live K3s rules sent host-originated NodePort connections through the
cluster-wide chain even with externalTrafficPolicy Local. InternalTrafficPolicy
Local left that path unchanged. Restored Cluster and applied PreferSameNode.
All three chains then selected their own ready pod. Six fresh self-requests
per gateway returned the expected node. The [fixture](../../tests/k3s/workload.yaml)
now requests the tested preference. Recheck fallback during readiness loss.

Sally resolved smoke.lab.osoyalce.com to 192.168.0.10 and received
certificate-verified HTTPS 200 responses on 9443 from all three nodes
through each owner. Missing, unknown and readiness SNI closed before a
peer certificate. HAProxy saw Sally's actual LAN address.

**Source preservation failed.** A local connection bound to the Paris
container bridge reached HAProxy with Paris's allowed LAN address and
completed TLS. Temporary filtering before source translation dropped the
retry (two packets, client timeout). This verifies containment on that
path only. It does not prove HAProxy rejected an external routed client.
The network operator must establish durable pre-NAT restrictions and
repeat the denied-source and interface matrix before application rollout.
No public exposure is approved.

### G4 and G5 · Failure and recovery

- At 11:09:17 UTC the first replacement began. Paris went DOWN at
  11:09:19 and UP at 11:09:55 after restoration. An early rollout success
  still showed a terminating pod. A repeat on Islands produced a confirmed
  404 readiness failure. Six client responses came only from Kermit and
  Paris. All three identities returned after probe restoration.
- At 11:12:04 UTC the selector removed the whole pool. By 11:12:05
  HAProxy reported no servers. TLS closed, all loopback probes returned
  204 and Paris retained the VIP. All servers were back by 11:12:12
  after restoring the selector. There was no other approved live route.
- Planned withdrawals used 28 fresh client attempts per transition with
  a 250 ms pause and 700 ms timeout. The gap measures consecutive successful
  completions around the failure. The journal interval runs from systemd
  stopping the old unit to the next MASTER event across host clocks.

| Handover | Failed samples | Success gap | Journal interval |
| --- | ---: | ---: | ---: |
| Paris to Kermit | 2 | 0.864 s | 0.454 s |
| Kermit to Islands | 1 | 1.241 s | 0.493 s |

One owner was observed after each move. Returning peers stayed on standby.
Galera's address stayed on Paris. These samples establish neither a service
guarantee nor continuous exclusion of duplicate ownership.

### G6 · Retirement and open work

All three registrations were removed and native checks and upgrades passed
after restoring host identity. Verified the smoke name no longer received
a certificate at the VIP. Removed test DNS, namespace, Secret, Service,
temporary service principal, filters, LAN allowance and 30443 label.
Revoked the disposable certificate. The namespace returned NotFound and
no Service used 30443. All five nodes were Ready. The three route-free
gateways were enabled and active with local 204, core OK, Fail2ban pong,
zero jails and the core nft table present. Kermit held the VIP.

**Handoff remains open.** In addition to the network checks above, the
operator still needs approved reboot evidence, startup observations before
the first backend check, independent live route continuity, isolated total
withdrawal and partition recovery. Keep these distinct from Magnolia's VM
results. Database replication and unrelated application transactions were
outside this exercise.

## Narcissus release review

Scope from v0.5.0 through the feature parent of the release merge covers
the smoke fixture, regression assertions, operator procedure and evidence.
No production code, installer, application registration or dependency
changed. The gateway and application designs still apply. The fixture
preference addresses the observed K3s routing behavior without changing
the v2 contract. Keep the native no-SNI case distinct from unknown SNI.
The checkpoint records the exact candidate and test results locally.
Publishing this maintenance update does not certify a public rollout.

## Operator run template

**NOT RUN** — start a fresh record for the next approved exercise. The operator owns execution and
the application owner reviews the handoff. Keep one copy per run. Separate
isolated exercises from cluster observations. Record UTC window, approvals,
revision on each host, registration checksum, context, namespace UID, node
and client networks, software versions, independent route, observation
deadlines and agreed interruption limit. Omit secrets and private logs.

| Procedure | Status | Record observations and sanitized evidence |
| --- | --- | --- |
| G1 | NOT RUN | Inventory, reservations, trust, policies, baseline and Galera |
| G2 | NOT RUN | Nine gateway/node results, fingerprints, denied paths per interface |
| G3 | NOT RUN | Preflights, host health after rollout and reboot, DNS, peer IPs, SNI outcomes and responses per owner |
| G4 | NOT RUN | Probe, endpoint, TLS and client transition times, startup attempts, independent route and 204 results |
| G5 | NOT RUN | Owner sequence, request gaps, takeover times, recovery and Galera |
| G5 isolated | NOT RUN | Withdrawal, partition, duplicate ownership response and restoration |
| G6 | NOT RUN | Route removal, DNS, resources, baseline comparison and handoff decision |

For each case replace NOT RUN with PASS, FAIL or BLOCKED as warranted.
Include expected versus observed results, timings, defects, fixes, regression
tests, rerun revision and owner of unresolved checks. Leave the handoff
unverified until the required live evidence has been reviewed.

## Iteration 2 · BMSandbox private paths · 2026-12-25

Development baseline bbf2183, BMSandbox c5b2d39, lab-islands.
All five nodes Ready at preflight. [Private procedure](../../tests/k3s/README.md#bmsandbox-private-control).

- **PASS local controls.** In namespace bmsandbox-gateway-df0dgfrerm
  (UID c195b599-0d89-4b9f-9794-af86791d202e), each same-node test client on
  Paris, Kermit and Islands verified the bmsandbox.test leaf and received
  the expected identity. All three ordinary clients received TCP refusal.
  All three positive controls then passed again. Namespace deleted.
- **BLOCKED cross-node.** In earlier disposable runs Neuromancer reached
  Kermit but timed out to Paris. Paris reached its local pod but timed
  out to Kermit and Islands. The network operator needs to distinguish
  pod network reachability and policy enforcement before relying on these
  paths. No inference about live NodePort filtering follows from these tests.
- **PASS isolated kernel test.** [Smoke policy](../../tests/isolation/README.md)
  loaded twice. Local source checks and a separate veth peer verified
  permitted and denied access with no active changes on cluster hosts.

The five-node pre-NAT matrix, routed denied source, persistence across
reboot and the remaining G1–G6 checks are open. No Service, shared
listener, DNS, enrollment or host policy was changed.

## Iteration 4 · First check and independent pool

**BLOCKED for unattended activation.** On HAProxy 3.0.11 the isolated
[listener test](../../tests/test_routes_native.py) held a separate first
TLS probe open after receiving the ClientHello. A fresh client reached
the data server and correctly rejected its trusted but mismatched leaf.
After probe failure HAProxy withdrew the server. This observation
characterizes the tested version. It is unsafe to infer that startup
waits for a verified backend. The candidate keyword `init-state` failed
native validation on this build and was excluded. Require an independent
activation interlock or a verified fail-closed startup mechanism before
managed rollout. Recheck at every restart.

**PASS in isolation.** After losing the full shop pool, local readiness,
the independent files route and Apache remained available on separate
addresses. This procedure does not move the VIP. The previously recorded
live handovers do not establish 443 takeover, reboot persistence, total
withdrawal, partition recovery or absence of duplicate owners. Keep
issue 3 open pending the approved G1–G6 exercise.

## RecCity startup interlock · 25 December 2026

On each of Islands, Kermit and Paris the operator started the native 3.4.9
binary in a disposable network namespace with a separate TLS check port.
With the ClientHello held unanswered, the client connection closed and
the listening data endpoint received no connection. Use standard_https
and wait_for_checks together for the reviewed managed candidate. This
adds init-state fully-down to each member. Reject unsupported builds at
native validation. Keep the previous 3.0.11 observation for comparison.
This does not establish live handover or survival of a reboot.

The operator reserved reccity-dev on 30443, internal only, then approved
the exact disabled candidate and rendered desired revision 2. Apache and
gateway candidates passed native checks. Islands, Kermit and Paris each
kept IPA 200 on both loopbacks, the fixed LAN address and all four current
global IPv6 addresses, with local gateway readiness 204. Monitor address
changes before restarting Apache. VIP 443 transferred to Kermit. Paris
retained the database VIP. See the [lifetime discrepancy](components/keepalived.md).
The native installer still defaults to VIP 9443. Preserve the operator
candidate and reconcile it before any subsequent gateway upgrade.

On the RecCity route, all nine gateway-to-NodePort paths passed while
the HAProxy domain logged permission denied. With only 30443 added to
http_port_t and haproxy_connect_any still off, BMOps completed activation.
The operator verified each host's loaded listener, file, revision, local
backend identity and VIP ownership. Revision 2 returned observed with
Kermit owning the VIP. Fifteen workstation and worker NodePort attempts
were denied. Unknown and missing SNI received no serving certificate.
See BMOps UC-032 for both worker placements. The report is time-bound.
