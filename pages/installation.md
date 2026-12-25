---
title: "Installation and operation"
lang: en
locale: en-US
language_name: English
translation_key: bmcyber-installation
---

BMCyber runs a root systemd service and a local Fail2ban action client on each
host. The [optional gateway](#gateway) adds HTTPS and a floating service
address. [Application registrations]({{ site.baseurl }}{% link pages/applications.md %})
supply routes and journal rules. See [MyCount integration]({{ site.baseurl }}{% link pages/mycount-integration.md %})
for the first registration and its activation limits.

## Prerequisites

Use Linux with systemd, nftables timeout sets, Fail2ban, and Python 3.11 or
newer, including the standard `venv` and `ensurepip` modules (on Debian,
install the system `python3-venv` package). The installer checks host tools but
does not install OS packages. It uses `/usr/sbin/nft` explicitly;
`groupadd`, `systemctl`, `fail2ban-client` and `fail2ban-server` must also be available.

The `fail2ban-server` script must name `/usr/bin/python3` directly in its
shebang. Interpreter flags such as Fedora's `-sP` are supported. Install
`python3-systemd` or its distribution equivalent for the host interpreter.

Before changing files or stopping services, BMCyber checks the interpreter
path and opens the system journal using fixed Python arguments. At least one
readable runtime or persistent system journal file must exist. Application
event matching is a separate integration check.

**Global PyZMQ is not required.** `requirements.txt` pins the tested PyZMQ
version; installation and upgrade install it into
`/opt/prod/bmcyber/.venv` with that environment's Python and pip. Package
downloads require a configured package index or an available local wheel cache.
Run the lifecycle commands from a separate source checkout; the running
application never reads `/opt/dev`.

Verified here: Python 3.13.5, PyZMQ 26.4.0/libzmq 4.3.5, nftables 1.1.3,
Fail2ban 1.1.0, and Linux 6.12.111+deb13-amd64. Validate the native behavior
on wintermute's installed versions before deployment.

## Gateway

**The gateway is opt-in.** With no `/etc/bmcyber/gateway-name` on a new
or core-only installation, the existing service continues alone. After
gateway adoption, a missing name or invalid certificate blocks an upgrade.
The shipped lab profile has zero enabled routes. It leaves Apache, Java,
Galera's `LAB_DB` address at `192.168.0.50` and the system Keepalived
configuration alone.

| Node | Interface | Required primary IPv4 | Priority |
| --- | --- | --- | --- |
| Paris | enp3s0 | 192.168.0.101 | 150 |
| Kermit | eno1 | 192.168.0.176 | 140 |
| Islands | enp2s0 | 192.168.0.122 | 130 |

### Before rollout

1. Confirm the three DHCP reservations, node names and interfaces. Reserve
   `192.168.0.10` outside the lease pool and verify it is unused. Confirm
   VRID 87 is free on this segment. The database uses 86. Check bidirectional
   unicast VRRP (IP protocol 112) among the three peers and support for
   gratuitous ARP. Do not assign the VIP permanently.
2. Provide native HAProxy with OpenSSL, transparent binding and systemd
   support, Keepalived with VRRP and systemd support, curl, OpenSSL and
   the unprivileged `haproxy` account and group. BMCyber supplies its own
   units. Leave the existing database Keepalived unit running.
3. Check TCP 9443 availability and Fedora policy. The hosts use enforcing
   SELinux and firewalld. At baseline, 9443 was outside `http_port_t` and
   had no explicit firewalld port opening in the default zone. Review
   permitted bindings, configuration and key file labels, the local probe
   and any access for the intended test client to the VIP. The installer
   makes no SELinux, firewalld, sysctl, DNS or router changes.
4. Choose a gateway DNS name and a server certificate trusted by all
   three hosts for the loopback readiness probe alone. Each K3s workload
   holds its own key and serves a certificate trusted by the clients and
   the gateway probes. Before enabling a route, place the approved backend
   issuing CA certificates (PEM, public certificates only) in
   `/etc/bmcyber/backend-ca.pem` on each gateway. Keep this operator-owned
   file writable only by root. HAProxy checks it during preflight.
   Deliver the externally issued leaf, intermediates and
   matching unencrypted private key as one root-owned PEM at
   `/etc/bmcyber/credentials/gateway/value` (private directories 0700,
   file 0600). Keep the issuer's private material outside the checkout.
   Put only the DNS name on one line in `/etc/bmcyber/gateway-name`.
   These files belong to the operator and survive uninstall. For rotation,
   update the delivered PEM and revalidate one standby at a time.

### Activation and verification

On each already installed node, run `sudo scripts/upgrade.sh --check`
before `sudo scripts/upgrade.sh`. Review all candidates before activation.
Start with the standbys on subsequent rollouts. Preflight verifies the
certificate chain and hostname with OpenSSL, the key and listener configuration
with HAProxy, and the candidate VRRP configuration with Keepalived.
Do not advance to the next host if a check fails.

The service order is BMCyber, Fail2ban, `bmcyber-haproxy.service`, then
`bmcyber-keepalived.service`. Stop withdraws the gateway VIP first and
leaves the shared daemons running. New gateways bind the VIP on 9443.
Loopback readiness always uses 9443. The VRRP instance checks local HTTPS
every three seconds. It
requires two successes for readiness and two failures for withdrawal.
An eligible standby does not need the VIP. Recovery leaves an existing
healthy owner in place.

For an existing managed gateway, pause operator route changes during
preflight and upgrade. Run `scripts/upgrade.sh --check` first. The installer
recognizes the reviewed VIP 443 configuration only by a byte-for-byte
match with the RecCity, MyCount staging and MyCount production render.
Both installed and incoming checkout routes must be disabled. The deployed
CMDB listener follows that selection. If the file is missing or differs
from both the installed checkout render and the reviewed managed render,
stop and reconcile it with the operator. Never delete the file to force
a default or use an upgrade to activate a new route.

Check the actual IPv4 deprecated flag and the fixed Flannel source on
each owner after a transition, even when Keepalived accepts the file.
On each host, check the following after rollout and after an approved reboot.

```sh
sudo /opt/prod/bmcyber/scripts/bmcyber-client health
sudo fail2ban-client ping
sudo fail2ban-client status
sudo nft -t list table inet bmcyber
systemctl is-enabled bmcyber fail2ban bmcyber-haproxy bmcyber-keepalived
systemctl is-active bmcyber fail2ban bmcyber-haproxy bmcyber-keepalived
ip -brief -4 address
name=$(cat /etc/bmcyber/gateway-name)
curl -q --noproxy "$name" --resolve "$name:9443:127.0.0.1" -sS -o /dev/null -w '%{http_code}\n' "https://$name:9443/ready"
```

For the shipped profile expect local HTTP 204, a single owner of
`192.168.0.10/32` and zero BMCyber jails enabled. An independent client should fail
the TLS handshake for every unregistered name, including the readiness name.
Keep forwarding off. Before enabling any route, check the trusted LAN
range, source preservation and direct NodePort restrictions described in
the [routing contract]({{ site.baseurl }}{% link pages/applications.md %}#load-balancing).
Use the source checkout's `tests/k3s/README.md` for a temporary workload.

For a planned failover, verify a healthy peer before withdrawing only
the owner's BMCyber gateway unit. Check the new owner, client response
and unchanged database VIP before returning the old node. Address movement
does not transfer connections or bans. If more than one node owns the VIP,
stop the affected BMCyber VRRP units, restore peer connectivity and verify
one owner before readmitting peers. On activation failure keep the affected
node withdrawn and restore its last working configuration and certificate
before retrying. Deployment markers are gated on local checks. They cannot
establish cluster-wide exclusivity.

## Install, upgrade and uninstall

Review the [application contract]({{ site.baseurl }}{% link pages/applications.md %}#validate-apply-and-remove)
first. For a 0.4.3 core installation with the combined MyCount jail file,
follow the [one-time cleanup](#core-cleanup) before upgrading.

These commands are for operators. Development and tests leave the host
installation unchanged.

```sh
sudo scripts/install.sh --check
sudo scripts/install.sh
sudo scripts/upgrade.sh --check
sudo scripts/upgrade.sh
sudo scripts/uninstall.sh --check
sudo scripts/uninstall.sh
```

Successful installs and upgrades print one line with the action, version
and installation directory. If a command fails, the installer reports the
command and its captured output on standard error and exits unsuccessfully.

All three scripts support `--help`. `--check` validates Fail2ban candidates
in a private temporary directory. It leaves installed files, accounts,
services, virtual environments and rules unchanged. It verifies host
Python `venv`/`ensurepip` support, dependency declarations, existing venv integrity
and Fail2ban journal access without running pip. nftables preflight
still needs firewall inspection/check privileges. Invalid configuration or
missing prerequisites fail before stopping services. Package-index
availability, `pip check` and deployed runtime imports are verified during the
actual install, before the service is started. Editable dependencies and paths
under `/opt/dev` are rejected. An incomplete owned venv or one that enables
global site-packages is rejected rather than silently recreated.

Installation copies application-owned source and `requirements.txt` into
`/opt/prod/bmcyber`, creates or reuses the owned `.venv`, installs the
declared Python requirements, verifies the deployed service and client imports,
then creates the `bmcyber` system group when absent, writes only the named
units, shared action and generated filter and jail files, and starts BMCyber
before loading its registered jails. All managed jails default to disabled.
The systemd service, Fail2ban client (including its health probe) and service-control launcher
use `/opt/prod/bmcyber/.venv/bin/python`, not system Python.
The service runs as **root**, not a dedicated account. No `bmcyber` user is
created. systemd creates `/run/bmcyber` as `root:bmcyber`, mode `0750`; a
process umask of `0117` creates the IPC socket with mode `0660` immediately.
A root-owned lock prevents a second service instance replacing the socket.
Stale sockets are removed only after acquiring that lock; unrelated files
are rejected.

The installer refuses to overwrite unowned resources or virtual environments.
Upgrade and reinstall reuse the owned `.venv`, synchronize pinned dependencies
from the deployed `requirements.txt`, and preserve the base policy JSON,
operator data and Fail2ban overrides. The installed environment is recorded as
owned in `.installation-manifest.json`. `.deployment-version` advances only
after dependency installation, deployed Python validation, service startup
and a successful native IPC health probe. A failed deployment reports failure; file copying
is not a transactional rollback. Inspect or retry the checkout after failure.

Uninstall removes the owned units, action, generated filters, jails and source payload,
installer-owned `.venv` and nftables table. It never deletes an unowned
virtual environment. It preserves unrelated firewall tables and Fail2ban jails,
base policy JSON, user data and operator-owned `.local` overrides. It retains
the system group and its memberships.
Uninstall needs the native client when Fail2ban is running, but does not require
journal bindings or a working BMCyber venv.
An ownership manifest accounts for retained files and permits repeat uninstall
or reinstall. The last-successful version marker is removed on uninstall.

## One-time cleanup for 0.4.3 core installations
{: #core-cleanup}

Use the new checkout on the target host. This procedure applies only to
0.4.3 with the BMCyber unit, shared action and two obsolete MyCount files
in the service inventory. It refuses gateway installations and unexpected
ownership. Avoid concurrent service or deployment changes.

Preview the operation first.

```sh
sudo ./maintenance/retire_mycount_043.py --check
```

Review the paths. **Applying permanently deletes both files, including
any custom settings in the combined jail file. No backup is made.**

- `/etc/fail2ban/jail.d/bmcyber-mycount.local`
- `/etc/fail2ban/filter.d/bmcyber-mycount.conf`

The command checks the remaining native configuration in a temporary
directory, stops only the two named MyCount jails if running, removes the
files and updates `.service-resources.json`. BMCyber and the shared Fail2ban
daemon stay up. Existing kernel bans continue to expire normally. The
deployment version stays at 0.4.3 until the normal upgrade succeeds.

```sh
sudo ./maintenance/retire_mycount_043.py --apply &&
sudo ./scripts/upgrade.sh --check &&
sudo ./scripts/upgrade.sh
```

If cleanup is interrupted, resolve the reported failure and repeat the
preview and apply steps. A completed cleanup at 0.4.3 is a no-op. If the
upgrade fails after cleanup, diagnose the upgrade and retry it from this
checkout. Do not edit the ownership record or restart using the old checkout.

## Configure and operate

The production file is `/opt/prod/bmcyber/conf/bmcyber.json`. Missing fields
inherit constant defaults; malformed files, unknown settings, wrong types
and invalid values fail visibly. First installation generates the file from
constants only when missing. Explicit populated values are operator overrides
and remain fixed if later defaults change. Restart after editing.

| JSON setting | Default constant | Default and validation |
| --- | --- | --- |
| `ipc.socket_path` | `DZMQ.SOCKET_PATH` | `/run/bmcyber/control.sock`; a named socket directly under `/run/bmcyber`, within Linux's path-length limit. |
| `ipc.timeout_seconds` | `DZMQ.TIMEOUT_SECONDS` | `5`; finite number from `0.01` to `60`. |
| `ban.base_hours` | `DPolicy.BASE_HOURS` | `20`; finite number equivalent to at least one second. |
| `ban.random_extra_hours` | `DPolicy.RANDOM_EXTRA_HOURS` | `4`; finite nonnegative number. Base plus maximum addition cannot exceed seven days. |
| `ban.protected_ips` | `DPolicy.PROTECTED` | Loopback IPv4 and IPv6 networks; array of numeric addresses or canonical CIDR networks. |

Policy selects whole seconds from the base plus a random additional duration.
Keep the native jail's `bantime` at or below the service's minimum block
duration. The generated interval is 20 hours. Keep the minimum block
at least that long when enabling journal protection. This native
interval does not remove enforcement entries.

Validate configuration and operate the integration in an explicit order:

```sh
/opt/prod/bmcyber/.venv/bin/python -m bmcyber --check-config --config /opt/prod/bmcyber/conf/bmcyber.json
sudo scripts/services start
sudo scripts/services restart
sudo scripts/services stop
```

Start brings up BMCyber first, then starts Fail2ban. The installer and service
commands immediately run `fail2ban-client ping` and wait up to 10 seconds for
a successful response before reloading the installed jails. A timeout skips
jail reloads and leaves the last successful deployment version unchanged.
If this happens, check `systemctl status fail2ban.service` and
`fail2ban-client ping` before retrying.

Stop stops only those jails before BMCyber. Restart validates application
and Fail2ban configuration first. Unrelated Fail2ban jails remain running.
`scripts/services` always launches the installed `bmcyber.services` module with
the production venv. Its systemd interface is also used by the installer.
Add the account running any non-root action client to the `bmcyber` group and
start a new login/session for its supplementary group membership to apply.

The installed client supports:

```sh
/opt/prod/bmcyber/scripts/bmcyber-client health
/opt/prod/bmcyber/scripts/bmcyber-client ban --ip 192.0.2.10 --source operator
```

The ban command is an example using a documentation address. The client also
accepts global `--config`, `--timeout` and `--locale` options before the method.
It returns zero only after a correlated successful acknowledgement. Rejection,
missing service and timeout return nonzero. A missing reply has an uncertain
outcome: no blind retry or direct firewall fallback is performed. Human-facing
client messages use the bundled English catalogue; no translations are shipped.
Service diagnostics go to the systemd journal.

## IPC protocol

IPC uses BMForge ZMQ REQ/REP protocol version `1`, one UTF-8 JSON frame per
request and reply, with a maximum frame size of 65,536 bytes. The envelope is:

```json
{
  "protocol_version": 1,
  "sender": "bmcyber-client",
  "target": "bmcyber",
  "method": "ban",
  "payload": {"ip": "192.0.2.10", "source": "operator"}
}
```

`ban` accepts only a numeric individual IPv4/IPv6 address and a diagnostic
source token matching `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`. No duration, raw
log text, nft command, table name or source claim is accepted. `health` takes
an empty payload and performs a bounded read-only check of the owned rules.
The `target` may also be null. Unsupported methods and targets return errors.

Replies preserve the request method and address the original sender. Their
payload has `status: "ok"` or `status: "error"` with `error.code` and
`error.message`. Ban success returns the normalized `ip` and selected
`duration_seconds`. Error codes include `invalid_request`, `wrong_target`,
`unknown_method`, `enforcement_failed` and `internal_error`. Malformed requests,
including lone Unicode surrogates in nested data or keys, receive an error
without killing the worker. The IPC group is the caller authorization boundary;
`sender` and `source` are diagnostic strings, not authenticated identities.

## Firewall lifecycle

BMCyber owns only `table inet bmcyber`, marked with its ownership comment,
two timed address sets and input drop rules at priority `-10`. An existing
owned structure is verified, never flushed at startup. Other firewall tables
continue applying their normal policy. This targets host input, including
traffic to Caddy; it does not configure forwarded or container traffic.

On tested nftables 1.1.3, `add element` on an already active address refreshes
its timeout. Repeated requests therefore apply a fresh service-selected full
duration. There is no application deadline or duplicate ledger. Timeout-set
expiry restores traffic without an application cleanup loop. The adapter also
supports explicit administrative removal; there is no unban IPC method and
Fail2ban never invokes removal.

Service restarts preserve active kernel entries. A reboot loses them, and
BMCyber restores none. Native Fail2ban restored tickets may submit ordinary
fresh requests. External removal or alteration of the table makes health and
ban operations fail visibly; fix the structure and restart the service to
reinitialize it. Do not persist BMCyber's table in a saved host ruleset.

## Verification

Run the regular tests, which use temporary IPC sockets and filesystem/service
fixtures and do not modify firewall rules:

```sh
python3 -m pytest -q tests
```

In an environment permitting user/network namespaces, run the live firewall
check with the guard set to the parent namespace:

```sh
python3 - <<'PY'
import os, subprocess, sys
env = dict(os.environ, BMCYBER_PARENT_NETNS=str(os.stat('/proc/self/ns/net').st_ino))
subprocess.run(['unshare', '-Urn', sys.executable, 'tests/live_firewall.py'], env=env, check=True)
PY
```

`tests/live_permissions.py` requires root and uses only temporary sockets to
check a permitted non-root group member and an unrelated unprivileged account.
`tests/live_service.py` requires explicit private mount/network namespace guards
and root; it tests the real service entry point with temporary `/run` and group
mounts. Do not run those fixtures against an installed service.

The verified checks include native IPv4/IPv6 packet drop and expiry, repeated
insertion, explicit adapter removal, unrelated-table preservation, root service
start/stop/restart, actual IPC group permissions, malformed-message recovery,
client error status, systemd unit verification, and install/upgrade/uninstall
ownership and failure behavior using service fixtures. Application journal
detection still requires the real-host acceptance described in the
[integration guide]({{ site.baseurl }}{% link pages/mycount-integration.md %}).

Installation tests also exercise a real offline wheel install and dependency
upgrade, `pip check`, failed runtime imports, preserved success markers and
service/client/control imports with the source checkout unavailable. Host
journal preflight failure cases use fixtures; live journal access remains a
deployment acceptance check.

Before deployment, verify package versions, administrative exemptions and
complete install/upgrade/uninstall behavior on a disposable host with systemd.

---

[Documentation index]({{ site.baseurl }}{% link index.md %})
