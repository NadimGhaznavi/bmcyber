# Internal K3s acceptance exercise

Use an isolated lab with a new namespace. The workload returns its node
name and needs no database or persistent storage. Do not expose it publicly.
Render offline with `kubectl kustomize tests/k3s`.

## Before deploying

Confirm the three nodes have the short hostname labels in
[workload.yaml](workload.yaml), can run the pinned Python image and have
a free NodePort 30443. Restrict that port to the three gateway nodes
on **every** interface before creating the Service. Verify an ordinary
client cannot reach any NodePort directly. Keep router forwarding off.
Use a disposable certificate for `smoke.lab.osoyalce.com` with the
intermediate chain, trusted by the gateways and test client. Supply the
certificate and key outside Git. Include its issuer in
`/etc/bmcyber/backend-ca.pem` on all gateways. The local readiness PEM is separate.

## Operator procedure after deployment approval

Use the verified lab context. Stop if namespace creation fails. Set
`CERT` and `KEY` to the test certificate and private key paths.

```sh
kubectl create namespace bmcyber-smoke
kubectl -n bmcyber-smoke create secret tls smoke-tls --cert="$CERT" --key="$KEY"
kubectl apply -k tests/k3s
kubectl -n bmcyber-smoke rollout status daemonset/smoke
kubectl -n bmcyber-smoke get pods -o wide
```

Expect one ready pod on each of the three nodes. From each gateway check
all three addresses with the client command below, substituting port
30443 and the appropriate node IP. Each should identify its own node.
Copy [smoke.json](smoke.json) to `applications/smoke.json` in each lab
source checkout and follow the [gateway procedure](../../pages/installation.md#gateway).
Keep the same file on all three nodes. From a separate LAN client run

```sh
name=smoke.lab.osoyalce.com
for attempt in 1 2 3 4 5 6; do
  curl -q --noproxy '*' --fail --max-time 5 --resolve "$name:9443:192.168.0.10" "https://$name:9443/"
done
```

Expect all three node names over fresh connections. An unknown hostname
and an outside source must fail the handshake. Confirm exactly one VIP
owner. During an approved handover withdraw only its BMCyber VRRP unit.
Measure time to the next successful request, verify a single new owner,
then restore the unit. Confirm Galera is unchanged. Record failures and
stop on duplicate ownership. An established connection may drop.

Remove only the temporary registration and reapply the gateway upgrade
on all three hosts. Confirm the hostname no longer connects. After
verifying the test namespace still contains only the temporary resources,
delete that namespace with `kubectl delete namespace bmcyber-smoke`.
