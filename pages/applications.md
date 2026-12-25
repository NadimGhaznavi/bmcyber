---
title: "Register an application with BMCyber"
lang: en
locale: en-US
language_name: English
translation_key: bmcyber-applications
---

An application supplies one reviewed JSON file at
`applications/<application>.json` in the BMCyber source checkout.
The application team owns its K3s Service, TLS certificate, HTTP policy
and event semantics. The gateway owns connection routing and VIP failover.

## Version 2

Use a dedicated HTTPS NodePort for each application. Start disabled.
This example leaves the independent native journal policies disabled too.

```json
{
  "version": 2,
  "application": "orders",
  "load_balancing": {
    "enabled": false,
    "hostname": "orders.example",
    "node_port": 30443,
    "public": false
  },
  "protection": {
    "verified": false,
    "journal_unit": "orders-api.service",
    "rules": [
      {"name": "bad", "event": "bad_request", "find_time": 60, "max_retry": 3},
      {"name": "auth", "event": "auth_failure", "find_time": 300, "max_retry": 5}
    ]
  }
}
```

Include either service section or both. Omit any unused section.
Only `public` is optional within the routing section. Use JSON booleans.
Unknown fields, repeated keys,
duplicate hostnames, duplicate jail names and repeated unit/event pairs
fail validation. Application and rule names start with a lowercase letter,
then use lowercase letters, digits or single interior hyphens. The generated
`bmcyber-<application>-<name>` must fit in 64 characters. Reserve that
namespace for these registrations. Keep credentials out of the files.

## Load balancing

- Use a unique DNS hostname and a unique integer NodePort from 30000
  through 32767, including for disabled registrations. Point internal DNS
  at the [gateway VIP]({{ site.baseurl }}{% link pages/installation.md %}#gateway).
  Checkout registrations use port 9443. Keep them disabled on the managed
  port 443 gateway. Each node address comes from the lab
  inventory. No application can supply arbitrary backend hosts.
- With `enabled: true`, the TLS ClientHello must contain the registered
  name. The default permits connections from 192.168.0.0/24.
  Only `public: true` removes that source restriction. This publishes the
  entire TLS service to clients who can reach the VIP. Leave router
  forwarding off until source preservation is proven. If the router
  rewrites Internet sources into the trusted LAN range, internal routes
  would be reachable from outside.
- Restrict direct NodePort access to the gateway nodes. Use one application
  per Service. Do not point at a shared ingress that could route an
  encrypted Host header to a different application. The workload must
  validate the requested hostname, enforce its own paths and authenticate
  users. HAProxy cannot sanitize headers or forward client identity through
  this encrypted stream. Never trust caller-supplied forwarded addresses.
- Each new connection goes to a healthy node in round-robin order.
  TLS probes use the application name and the backend CA bundle. Use Kubernetes
  readiness probes for application health. Use local traffic policy for
  a node-local endpoint. HAProxy 3.0 may send traffic before its first
  check completes. Verify all endpoints before enabling a route. Clients
  must verify the certificate on every connection.

### Migration from version 1

Enabled HTTP routes block upgrades. Disable them first. Disabled version 1
registrations and native journal rules remain readable. Do not carry over
backend lists, headers, health paths or method and path allowlists into
version 2. Review application-side controls before changing versions.
The shipped MyCount registration stays disabled.

## Journal protection

Use a single local producing systemd service per declaration. Identify it
with `journal_unit`, e.g. `orders-api.service`. Each rule selects an exact
`event` matching `[a-z][a-z0-9_]*`. Emit one timestamp-free journal MESSAGE
with the trusted numeric client IP. Journald supplies the time and unit.

```text
SECURITY event=bad_request ip=192.0.2.20
```

Fail2ban counts each rule independently across workers per address.
`find_time` is the window in seconds and `max_retry` is the matching event
count that requests a ban. Both are positive integers up to 2147483647.
The application needs no ban client, counters or firewall access.
Fail2ban 1.1.0 can invoke the action again on a nonzero exit. Each client
process sends one request. A timeout leaves the first outcome uncertain.

A ban affects **all inbound traffic on the enforcing host**. Journals,
counters and firewall entries are local. A remote backend's journal does
not reach the gateway through TLS passthrough. Verify event delivery
and the enforcement point on each intended host before enabling protection.

BMCyber creates one filter and one disabled jail per rule, for example
`/etc/fail2ban/filter.d/bmcyber-orders-bad.conf` and
`/etc/fail2ban/jail.d/bmcyber-orders-bad.conf`. The shared action sends a
ban request with the jail name as the diagnostic source. The ticket lasts
20 hours. Only BMCyber chooses the kernel timeout.

1. Start with `verified` false. On a disposable host exercise the real
   application. Inspect `journalctl -u orders-api.service` with both
   `-o cat` and `-o verbose`. Check unit, timestamp, numeric IPv4/IPv6,
   exclusions, malformed input and forged headers. Test the installed filter
   with `fail2ban-regex -m '_SYSTEMD_UNIT=orders-api.service' systemd-journal /etc/fail2ban/filter.d/bmcyber-orders-bad.conf`.
   Verify independent thresholds, time windows and exemptions in isolation.
2. After acceptance, review a change to `verified` true. This permits
   activation. Each native default remains disabled.
3. With operator approval, enable individual jails using separate
   operator-owned files such as `/etc/fail2ban/jail.d/bmcyber-orders-bad.local`.
   Preserve loopback exemptions and add required administrative and proxy
   addresses to `ignoreip` and BMCyber's `ban.protected_ips`.

```ini
[bmcyber-orders-bad]
enabled = true
ignoreip = 127.0.0.0/8 ::1 192.0.2.99
```

Use BMCyber service controls to apply approved overrides. Preflight checks
the effective native configuration with `fail2ban-client -t` and `-d`.
Enabled managed jails must match the reviewed rules, journal scope and
ban-only action. Leave all settings except enablement and exemptions alone.
Direct changes to the shared daemon outside these controls bypass preflight.

## Validate, apply and remove

From the BMCyber checkout, validate the declarations and base policy offline.

```sh
python3 -B -m bmcyber --check-config --config conf/bmcyber.json
```

Review the diff and use the normal [installation or upgrade procedure]({{ site.baseurl }}{% link pages/installation.md %}#install-upgrade-and-uninstall)
on each intended host. Native preflight validates candidates before service
shutdown. A service restart uses the installed snapshot. It cannot import
new JSON from a checkout. Avoid editing generated files and installed copies.

To retire a rule or application, first disable its operator overrides. Remove
the rule, section or JSON file and apply a reviewed upgrade. BMCyber stops
the previously installed jails, removes retired defaults and regenerates
routes. Operator files survive. Review them before reusing names. Removing
a registration leaves existing kernel bans to expire normally.

For a 0.4.3 core installation with the combined MyCount jail file,
follow the [one-time cleanup procedure]({{ site.baseurl }}{% link pages/installation.md %}#core-cleanup)
before upgrading. See the [MyCount example]({{ site.baseurl }}{% link pages/mycount-integration.md %}).

---

[Documentation index]({{ site.baseurl }}{% link index.md %})
