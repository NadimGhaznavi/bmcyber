# UC-APPLICATIONS · Register an application for shared services

[Scenario index](README.md) · [Operator and application contract](../../pages/applications.md)

## Use case

The project owner requested configuration-only onboarding with MyCount
as the first consumer. An application team supplies one declaration for
routing, journal protection or both. The operator reviews the requested
services and applies the normal update. A bad declaration or native
candidate must fail before shutdown. Removing the final registration
must leave a working core and a deny-by-default gateway if installed.

## K3s routing

The owner replaced bare-metal routing with K3s TLS passthrough.
[Version 2 validation](../../bmcyber/interface/Applications.py) checks a
unique application hostname and dedicated NodePort. [HAProxy](../../bmcyber/interface/HAProxy.py)
balances connections and verifies the TLS service on each node. The
[application contract](../../pages/applications.md) defines who enforces
HTTP policy. See the [Magnolia review](magnolia.md) for evidence.

## Historical version 1 design and checks

The following records describe earlier releases. HTTP forwarding and
gateway-enforced endpoint allowlists are retired. Enabled legacy routes
now block upgrades. The journal contract is unchanged.

## Analysis

Applications define the HTTP destinations, health behavior, trusted
address handling and the meaning of journal events. BMCyber validates
requests, owns native service files and controls enforcement. The reviewed
file in this checkout is the handoff. There is no runtime import or
service discovery between projects. JSON version 1, the shared certificate
and the separate verification and activation steps are implementation
decisions. The [original gateway](gateway.md) remains the no-route case.

## Design

```mermaid
sequenceDiagram
    actor Operator
    participant Installer
    participant Applications
    participant Native as HAProxy and Fail2ban
    participant Control as Service control
    Operator->>Installer: Check or apply reviewed registrations
    Installer->>Applications: Validate the complete source directory
    Applications-->>Installer: Enabled routes and requested journal rules
    Installer->>Native: Check candidate files and effective overrides
    alt Invalid candidate or check only
        Installer-->>Operator: Report result with running services unchanged
    else Approved update
        Installer->>Control: Stop using previous ownership
        Installer->>Installer: Retire obsolete pairs and install new inventory
        Installer->>Native: Recheck installed journal policies
        Installer->>Control: Start using new ownership and verify health
        Installer-->>Operator: Record version only after success
    end
```

A route requires its own SNI, Host and a declared method and path pair.
Per-backend health does not
control VRRP eligibility. Each event has its own systemd filter, disabled
jail and diagnostic source. Direct native daemon changes outside BMCyber
are the operator's responsibility. Failure after shutdown requires operator
recovery. The installer does not implement transactional rollback or migrate
the previous combined MyCount ownership layout.

## Artifacts

- [Registration directory](../../applications/README.md), [MyCount](../../applications/mycount.json)
  and [operational limitations](../../pages/mycount-integration.md). The
  [site index](../../index.md) links the guide. [Pages configuration](../../_config.yml)
  excludes the registrations.
- [Contract constants](../../bmcyber/constants/DApplication.py),
  [declaration reader](../../bmcyber/interface/Applications.py),
  [route and rule values](../../bmcyber/entity/Applications.py) and
  [offline validation](../../bmcyber/__main__.py).
- [Gateway.prepare](../../bmcyber/interface/Gateway.py) and
  [HAProxy.configuration](../../bmcyber/interface/HAProxy.py).
- [Native policy](../../bmcyber/interface/JournalPolicy.py),
  [paths](../../bmcyber/constants/DFail2ban.py), [shared action](../../fail2ban/action.d/bmcyber.conf)
  and [ban client](../../bmcyber/client.py).
- [Payload inventory](../../bmcyber/constants/DInstallation.py),
  [installer](../../bmcyber/interface/Installation.py), [host preflight and resources](../../bmcyber/interface/ServiceInstallation.py),
  [service CLI](../../bmcyber/services.py), [ownership and ordering](../../bmcyber/interface/ServiceControl.py)
  and [named jail control](../../bmcyber/interface/Jails.py). See the
  [installation procedure](../../pages/installation.md).

## Acceptance

The local working tree based on 0.4.3 passed all 160 tests with both
native tools available. The [declaration tests](../../tests/test_applications.py)
exercise each combination, duplicate identities and malformed settings.
[Lifecycle tests](../../tests/test_installation.py) add and remove a second app,
preserve operator files and reject failed candidates. [Control tests](../../tests/test_services.py)
exercise restart order and daemon failure. The [fixed test registration](../../tests/fixtures/applications/mycount.json)
keeps these cases independent of later registrations.

The [loopback TLS test](../../tests/test_routes_native.py) uses HAProxy 3.0.11,
a temporary certificate and three HTTP servers. It checks two hostnames,
request denial, header replacement, distribution and unhealthy backend
exclusion. [Native journal tests](../../tests/test_mycount_native.py) use
Fail2ban 1.1.0, synthetic journal metadata, effective operator overrides
and local IPC with a fake firewall. To include these checks, set
`BMCYBER_HAPROXY` to the HAProxy executable and `BMCYBER_FAIL2BAN_ROOT` to
the extracted package root or `/` on a Debian host with the package.

Live gateway rollout, real application traffic and journal acceptance are
outstanding. The current MyCount development checkout removed its events.
No live MyCount detection is claimed.

## Public endpoint allowlist

The owner requested that enabling a hostname expose only the operations
the application explicitly publishes. The reviewed version 1 declaration
now carries an optional list of public endpoints. Omitted and empty lists
both deny all public traffic, including for previously enabled registrations.
Operators must review these lists before upgrading.

```mermaid
sequenceDiagram
    actor Visitor
    participant Proxy as HAProxy
    participant App as Backend
    Proxy->>App: Internal health check
    Visitor->>Proxy: HTTPS request
    alt SNI and Host match and the exact method and path are listed together
        Proxy->>App: Forward request including query
        App-->>Proxy: Application response
        Proxy-->>Visitor: Response
    else No authorized endpoint
        Proxy-->>Visitor: 403 without contacting the application
    end
```

[Applications.endpoints_for](../../bmcyber/interface/Applications.py) validates
the [method vocabulary and fields](../../bmcyber/constants/DApplication.py),
rejects duplicate pairs and reserves the [readiness path](../../bmcyber/constants/DGateway.py)
and backend health path. [Diagnostic keys](../../bmcyber/constants/DText.py)
link to the [English messages](../../bmcyber/locales/en.json).
[Route](../../bmcyber/entity/Applications.py) holds the immutable pairs.
[HAProxy.configuration](../../bmcyber/interface/HAProxy.py) sets the route
only when all four conditions hold for the same request. Query validation
remains with the application. Rate and body size checks are deferred.

On the working tree based on 0.4.7, [declaration tests](../../tests/test_applications.py)
checked invalid, missing and empty lists and the disabled MyCount registration.
[Upgrade tests](../../tests/test_installation.py) confirmed that an invalid
endpoint leaves the previous configuration running and an empty list removes
public access. The [loopback TLS test](../../tests/test_routes_native.py)
with HAProxy 3.0.11 observed allowed methods and query strings at the test
backends and no forwarded requests for rejected pairs, private probes or
the empty list. Live application traffic remains unverified.

## One-time 0.4.3 core cleanup

The owner approved removing the two obsolete MyCount files on the exact
core layout reported by Islands, without keeping a backup. The
[checkout-only command](../../maintenance/retire_mycount_043.py) is an
explicit step before the normal update. The [operator guide](../../pages/installation.md#core-cleanup)
covers preview, permanent deletion and retry. The [site configuration](../../_config.yml)
excludes the maintenance directory. Its [message keys](../../bmcyber/constants/DText.py)
use the [English catalogue](../../bmcyber/locales/en.json).

```mermaid
sequenceDiagram
    actor Operator
    participant Cleanup
    participant Files
    participant Fail2ban
    Operator->>Cleanup: Preview or apply
    Cleanup->>Files: Verify version, ownership and paths
    Cleanup->>Fail2ban: Validate remaining configuration in isolation
    alt Check only or validation failure
        Cleanup-->>Operator: Report without changing installed state
    else Apply
        Cleanup->>Fail2ban: Stop only the two named jails if running
        Cleanup->>Files: Delete combined jail and filter
        Cleanup->>Files: Atomically record remaining unit and action
        Cleanup-->>Operator: Ready for ordinary upgrade preflight
    end
```

The cleanup leaves the installed package manifest and deployment version
unchanged. The normal upgrade replaces the old payload. The command
rejects other versions, gateway resources and unexpected paths. Missing
retirement targets with the original record allow retry after interruption.
A completed cleanup can be repeated while still on 0.4.3.

The [installation tests](../../tests/test_installation.py) exercise the
Islands record, refusal cases, failures, retry and the subsequent upgrade.
A separate disposable check used the tagged 0.4.3 payload with Fail2ban
1.1.0 native parsing and simulated service control. Live hosts were untouched.

## Installation feedback

After the Islands upgrade displayed pip output and the client help screen,
the operator requested one confirmation on success and diagnostics on failure.
The [installer](../../bmcyber/interface/Installation.py) captures both streams
from its Python commands. The [CLI](../../scripts/install.py) prints the
confirmation only after activation and health checks succeed. A failed
command or timeout reports the available output on standard error.

On the working tree based on 0.4.6, the [installation tests](../../tests/test_installation.py)
verified one output line and empty standard error for each offline install
and upgrade, plus both diagnostic streams for a failed check and a timeout.
