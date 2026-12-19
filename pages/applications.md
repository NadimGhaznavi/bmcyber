---
title: "Register an application with BMCyber"
lang: en
locale: en-US
language_name: English
translation_key: bmcyber-applications
---

An application supplies one reviewed JSON file at
`applications/<application>.json` in the BMCyber source checkout.
The application team owns the contents, HTTP service, health check,
client address handling and event semantics. BMCyber owns the listeners,
TLS, routing, detection machinery, firewall and service lifecycle. Operators
control rollout, certificates, exemptions and jail activation.

## Version 1

For example, an application team could supply `applications/orders.json`.
The example addresses and thresholds are for testing only.

```json
{
  "version": 1,
  "application": "orders",
  "load_balancing": {
    "enabled": false,
    "hostname": "orders.example",
    "backends": ["192.0.2.10:8080", "192.0.2.11:8080"],
    "health_check": "/health",
    "client_ip_header": "X-Client-IP"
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
All fields shown are required within their section except `client_ip_header`.
Use JSON booleans and integer version 1. Unknown fields, repeated keys,
duplicate hostnames, duplicate jail names and repeated unit/event pairs
fail validation. Application and rule names start with a lowercase letter,
then use lowercase letters, digits or single interior hyphens. The generated
`bmcyber-<application>-<name>` must fit in 64 characters. Reserve that
namespace for these registrations. Keep credentials out of the files.

## Load balancing

- `enabled` opts this hostname into routing. A disabled declaration still
  undergoes validation. Enabling requires the [gateway]({{ site.baseurl }}{% link pages/installation.md %}#gateway)
  and a shared PEM covering the gateway name and every enabled DNS name.
- `hostname` is a unique DNS name without a scheme, wildcard, path or port.
  HAProxy requires matching TLS SNI and HTTP Host. Host may include the
  listener port 9443. Unknown routes are denied. The loopback listener
  accepts only the gateway probe. Public `/ready` is reserved and denied.
- `backends` is a nonempty list of distinct HTTP destinations. Use a DNS
  name, IPv4 address or bracketed IPv6 address followed by a colon and a
  port from 1 to 65535. Every enabled route exposes the backend's entire
  HTTP surface except the reserved path. Review destinations and keep
  private administration interfaces separate.
- `health_check` is an absolute path using letters, digits, slashes, dots,
  hyphens and underscores. Implement GET with a 2xx response when ready.
  HAProxy distributes traffic round-robin among healthy servers. Gateway
  failover checks the listener independently of individual applications.
- HAProxy overwrites `X-Client-IP` or a declared header such as
  `X-Orders-Client-IP` with the TCP peer address. It strips Forwarded,
  X-Forwarded-For and X-Real-IP and sets X-Forwarded-Proto to https.
  Accept the chosen header only from a trusted immediate proxy. Restrict
  direct backend access and test spoofed headers through the real proxy.
  This contract assumes clients connect directly to HAProxy.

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
A ban affects **all inbound traffic on the enforcing host**. Journals,
counters and firewall entries are local. A remote backend's journal does
not reach the gateway through HTTP load balancing. Verify event delivery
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

**Earlier installations** with the combined MyCount filter and managed
`.local` file have a different ownership record. The new installer refuses
that layout. Plan a separate retirement using the matching old checkout,
preserve operator settings for review and validate a fresh installation.
There is no automatic conversion. See the [MyCount example]({{ site.baseurl }}{% link pages/mycount-integration.md %}).

---

[Documentation index]({{ site.baseurl }}{% link index.md %})
