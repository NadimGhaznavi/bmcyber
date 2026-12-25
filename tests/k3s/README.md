# Internal K3s acceptance exercise

[UC-GATEWAY](../../docs/up/gateway.md) · [Issue 3](https://github.com/NadimGhaznavi/bmcyber/issues/3) · [Run record](../../docs/up/gateway-acceptance.md)

Only `kubectl kustomize tests/k3s` and inspection of checkout files are
offline. Obtain explicit approval for the target, window, changes, failure
drills and rollback before live work. Reboot and isolated disruption need
specific approval. Keep router forwarding off, MyCount disabled and
[smoke.json](smoke.json) internal throughout. Use only disposable test
credentials supplied outside Git. Never capture private keys in evidence.

Run commands individually from the repository root. Stop at any unexpected
result, record it and use G6. On duplicate ownership follow G5 immediately.
Keep out-of-band access. Save the previous registrations, deployment revision,
operator configuration, DNS and network policy securely before changes.
Agree on observation deadlines and acceptable interruption with the operator.

## G1 · Establish the baseline

- Record the context and cluster identity, versions, clocks and baseline
  health. Compare `kubectl get nodes -o wide -L kubernetes.io/hostname`
  and each host's `hostname -s` and `ip -brief address` with the
  [gateway inventory and installation checks](../../pages/installation.md#gateway).
  Require exactly the intended Ready targets for labels paris, kermit and
  islands, the reserved primary addresses and interfaces, and access to the
  pinned image. Record actual node names for response comparisons.
- Confirm DHCP exclusion and exclusive reservation of 192.168.0.10 and
  VRID 87, bidirectional peer protocol 112 and gratuitous ARP support.
  Expect no owner before first activation or one existing gateway owner.
  Pin static hostnames. Exclude the VIP from host dynamic DNS updates.
  Check A and PTR records before and after every takeover and refresh.
  Stop on any host identity change. See the [Fedora findings](../../docs/up/gateway-acceptance.md).
  Record independent Galera health, VIP 192.168.0.50 and VRID 86.
- Review enforcing SELinux, file contexts, bind permissions, audit denials,
  firewalld zones and effective forwarding/NAT rules on every interface.
  Check `kubectl get services -A -o wide` and local listeners for conflicts.
  Reserve TCP 30443 solely for smoke. Require an approved restriction to
  gateway sources on every path before creating the Service.
  Enforce the intended source ranges before NAT for both NodePort and VIP,
  including host-originated and container traffic. A translated source can
  appear to be a permitted LAN client. Stop on any unintended TLS success. Include
  secondary addresses, worker nodes without smoke pods and IPv6 where enabled. Verify VIP TCP 9443 policy.
- Confirm the separate system-trusted readiness name and protected PEM on
  each host. Install only approved public backend issuers in
  `/etc/bmcyber/backend-ca.pem`. Check the smoke leaf SAN, validity, chain
  and matching key. The LAN client must trust the issuer too.
- Identify an independent healthy route and its expected response for
  continuity checks. If unavailable mark that assertion BLOCKED. Do not
  enable MyCount or add another route without approval.

## G2 · Isolate the Service

Verify the lab context again. Set CERT and KEY to external chain and key
paths. Require a **new** namespace. If creation fails, stop without using
or deleting an existing namespace. Record its UID immediately on success.

```sh
kubectl config current-context
kubectl create namespace bmcyber-smoke
kubectl get namespace bmcyber-smoke -o jsonpath='{.metadata.uid}'
kubectl -n bmcyber-smoke create secret tls smoke-tls --cert="$CERT" --key="$KEY"
kubectl apply -k tests/k3s
kubectl -n bmcyber-smoke rollout status daemonset/smoke --timeout=180s
kubectl -n bmcyber-smoke get pods -o wide
kubectl -n bmcyber-smoke get service smoke -o yaml
kubectl -n bmcyber-smoke get endpointslices -l kubernetes.io/service-name=smoke -o yaml
```

Require one ready pod and one ready local endpoint per selected node.
Verify both `externalTrafficPolicy: Local` and `trafficDistribution: PreferSameNode`
in the live Service. The latter is a preference for traffic such as probes
originating on the node itself. It can fall back when the local pod is
unready. Check that this cluster supports it before rollout. On **each** gateway repeat the following at least six times to detect intermittent failures.
Compare each HTTP 200 body with the node at that address. Check the
presented leaf fingerprint against the supplied certificate on all nine
paths using OpenSSL with the smoke SNI. Stop on a mismatch.

```sh
name=smoke.lab.osoyalce.com
for ip in 192.168.0.101 192.168.0.176 192.168.0.122; do
  curl -q --noproxy '*' --cacert /etc/bmcyber/backend-ca.pem --max-time 5 \
    --resolve "$name:30443:$ip" -sS -w '%{http_code}\n' "https://$name:30443/"
done
```

From ordinary clients on each reachable network try TCP 30443 on every
node interface address with `nc -vz -w 3 ADDRESS 30443`. Any successful
TCP connection fails isolation even if TLS fails. Correlate with policy
counters and the positive controls above. Unreachable test networks leave
a gap. On exposure contain the Service immediately under the rollback plan.

## G3 · Register and verify from the LAN

Confirm the name and file are unused. Copy the reviewed fixture to
`applications/smoke.json` on all candidates and compare SHA-256 sums.
Run `sudo scripts/upgrade.sh --check` on **all three** before activation.
Then run `sudo scripts/upgrade.sh` one at a time, standbys first. After
each host and again after each approved rolling reboot run the complete
[health checklist](../../pages/installation.md#activation-and-verification).
Require active and enabled services, healthy core, expected jails and nft
table, loopback 204 even on standbys, one VIP owner after convergence and
unchanged Galera service. Check all three addresses concurrently.

Publish only the approved internal DNS record. On an independent LAN
client check the internal resolver and system lookup with no hosts override.
Expect only 192.168.0.10. Keep the timestamps, remote IP, status and body.

```sh
name=smoke.lab.osoyalce.com
dig +short "$name" A
dig +short "$name" AAAA
getent ahosts "$name"
for attempt in 1 2 3 4 5 6; do
  date -u +%FT%T.%3NZ
  curl -q --noproxy '*' --max-time 5 -sS -w '%{remote_ip} %{http_code} %{time_total}\n' "https://$name:9443/"
  date -u +%FT%T.%3NZ
done
```

Require verified HTTPS 200 and all three node identities across fresh
connections. Repeat on each owner. On the LAN set READY to the configured
readiness name and test the VIP directly.

```sh
timeout 8 openssl s_client -connect 192.168.0.10:9443 -noservername </dev/null
timeout 8 openssl s_client -connect 192.168.0.10:9443 -servername unknown.invalid </dev/null
timeout 8 openssl s_client -connect 192.168.0.10:9443 -servername "$READY" </dev/null
```

Expect connection closure before a peer certificate. A certificate error
or timeout alone cannot prove rejection. From an approved routed client
outside 192.168.0.0/24 repeat with `-servername smoke.lab.osoyalce.com`
and expect the same rejection. Correlate both allowed and denied attempts
with the owner’s HAProxy socket peer addresses (sample `sudo ss -ntp`
during repeated attempts or use approved connection tracing). Record the
observed sources after NAT. If upstream filtering prevents observation,
mark the ACL check BLOCKED. Keep forwarding off even if checks pass.

## G4 · Lose one endpoint, then the pool

Keep sampling G3, the independent route, ownership and local readiness
throughout. Watch pods and EndpointSlices from G2 in separate terminals
with `--watch`. Record UTC transitions alongside HAProxy health events
and fresh client results. Bound each experiment by the approved deadline.

1. Confirm the smoke DaemonSet uses RollingUpdate with maxUnavailable 1
   and no surge, all three pods ready and no other rollout. Change only
   its readiness probe to a path the [handler](server.py) answers with
   404. The first replacement should stall the rollout.

   ```sh
   kubectl -n bmcyber-smoke patch ds smoke --type=json -p='[{"op":"replace","path":"/spec/template/spec/containers/0/readinessProbe/httpGet/path","value":"/missing"}]'
   ```

   Wait for the terminating pod to disappear and a replacement to start.
   Confirm a 404 probe failure in its events and an unready local endpoint.
   The rollout status alone can report success during termination.
   Repeat G2 from local and remote gateways. Record any cross-node
   forwarding separately. After convergence expect only the two remaining
   identities via the VIP. A TLS handshake alone cannot prove HTTP
   readiness. Stop and investigate if the removed node still serves traffic.
   Restore the probe immediately after observation or on failure.

   ```sh
   kubectl -n bmcyber-smoke patch ds smoke --type=json -p='[{"op":"replace","path":"/spec/template/spec/containers/0/readinessProbe/httpGet/path","value":"/"}]'
   kubectl -n bmcyber-smoke rollout status ds/smoke --timeout=180s
   ```

   Verify all three endpoints and identities return before continuing.
2. Disconnect only smoke from its pods with an unused selector. Verify
   no matching pods first. Expect no usable endpoints and no successful
   smoke requests. Require continued 204 probes, unchanged owner and
   successful independent requests.

   ```sh
   kubectl -n bmcyber-smoke patch service smoke --type=merge -p='{"spec":{"selector":{"exercise":"no-match"}}}'
   ```

   During an approved standby proxy restart with this empty pool, observe
   initial backend connections and first TLS checks using approved timing
   traces. HAProxy may initially consider unchecked servers available.
   Record any attempts before the first check separately from steady state.
   A standby alone cannot demonstrate client startup behavior. Repeat
   against a client-facing proxy only in the approved isolated exercise
   with one endpoint unavailable and G3 sampling already active. Mark
   unobserved windows BLOCKED. Restore the selector and repeat G2 and G3.

   ```sh
   kubectl -n bmcyber-smoke patch service smoke --type=merge -p='{"spec":{"selector":{"exercise":null}}}'
   ```

## G5 · Measure failover

Run repeated G3 requests from the LAN before, during and after each
transition. Record sampling intervals, timeouts and failed requests.
Monitor address changes on all nodes with `ip monitor address` alongside
initial and final address snapshots. Verify a healthy eligible peer first.

1. On the owner run `sudo systemctl stop bmcyber-keepalived.service`.
   Leave system Keepalived and Galera alone. Confirm exactly one successor
   and repeat G3. Record the last successful completion before withdrawal,
   withdrawal time and first successful completion after takeover. Report
   the observed success gap and takeover delay separately. Sampling and
   request timeouts limit precision. Established connections may drop.
2. Restore the former owner with
   `sudo systemctl start bmcyber-keepalived.service`. Confirm readiness
   and no preemption over the agreed observation period.
3. To reach the third candidate, withdraw the already tested standby
   first, verify the remaining standby healthy, then withdraw the owner.
   Restore both individually after verifying the third owner. Repeat
   until all three have served the client. Verify Galera after every step.

**Isolated environment only.** With specific approval and console access,
withdraw all three BMCyber VRRP units, owner last. Expect zero owners and
failed VIP requests with local readiness intact. Restore one healthy
candidate first, then peers individually. Separately exercise the approved
temporary peer partition with a timed rollback and continuous ownership
monitoring. VRRP has no fencing. Never induce a partition on the shared LAN.

**Duplicate owners** — stop the drill and client traffic immediately.
Stop affected BMCyber VRRP units via console, restore peer connectivity,
confirm stale ownership is gone and verify Galera. Establish a single
healthy owner, check client reachability and readmit peers individually.
Leave uncertain nodes withdrawn and escalate to the operator.

## G6 · Roll back and retire

- On failure stop progression. Undo the active injection first if safe,
  except during duplicate ownership. Keep failed gateways withdrawn.
  For exposure delete only the verified temporary smoke Service immediately.
  Restore last working host configuration, credentials and revision under
  the approved recovery plan. Recheck before readmission.
- Remove only the added registration from each checkout. Preflight all
  three and repeat the rolling upgrade and health checks. Before withdrawing
  DNS, verify the smoke SNI now fails at the VIP while the independent
  route still succeeds. Restore the previous DNS state and check after TTL.
- Reconfirm context, namespace UID and exclusive ownership of all contents,
  including Secrets and ConfigMaps. If uncertain leave it for review.
  Otherwise run `kubectl delete namespace bmcyber-smoke` and confirm
  NotFound, released NodePort and no remaining temporary access. Restore
  temporary policy only after exposure is gone. Retire disposable keys
  and test trust additions without disturbing shared trust or credentials.
  Verify core, failover units, Galera and unrelated routes against G1.
- Complete the [run record](../../docs/up/gateway-acceptance.md). Hand off
  the reviewed [v2 contract](../../pages/applications.md#load-balancing),
  dedicated port, hostname, issuer, readiness behavior and rollback results.
  The workload owns TLS and HTTP authorization. Public access would expose
  the whole TLS service. Passthrough provides no trusted visitor IP to the
  application. Public rollout requires a separate decision.

## BMSandbox private control

For an authorized disposable run use
`tests/k3s/bmsandbox /opt/dev/bmsandbox`. The script checks the checkout's
dev identity, uses context lab-islands and creates a new namespace with
a temporary self-signed certificate, two separately selected DaemonSets and paired clients.
It creates no Service. Each of five sources checks all three gateway nodes.
Both roles must verify the control certificate, HTTP 200 and exact node
identity on every path. Authorized clients must also pass all 15 protected
paths before and after the 15 ordinary-client denials. A missing target,
unexpected connection or failed positive check fails the run.
The label selector is a test control within the disposable namespace.
It cannot authenticate an operator. Never reuse this policy as a host guard.
Confirm the reported namespace UID is gone after the run. If interrupted,
check the UID before retiring only that namespace. The database enrollment
is outside the test. A cross-node timeout is a separate finding.
