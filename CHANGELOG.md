# Changelog

## [Unreleased]

## [0.5.2] - 2026-12-25 @ 08:34

### Summary

Operators can stage, approve and inspect BMOps route revisions. Upgrades
preserve the reviewed three-route HTTPS gateway and stop before shutdown
on an unknown configuration. Live failover and rollout checks remain open.
See the [Jackfish review](docs/up/jackfish.md).

### Fixed

- Preserve the reviewed VIP 443 listener, backend checks and deployed CMDB
  port across repeated upgrades. Test missing, modified and conflicting
  routes. Keep new gateways and loopback readiness on 9443.
- Start managed HAProxy 3.4.9 backends down until their checks pass.
- Request `preferred_lft 0` on all three gateway candidates and check the
  generated and upgraded files. Operators still need to verify the live flag.

### Added

- Select local worker targets independently of PROXY v2 for the authenticated MyCount production origin. Reject unregistered and public selections.

- Permit the operator to select one exact internal route for PROXY v2 in a staged MyCount handoff. Target both workers directly for the local Service policy. Keep RecCity passthrough unchanged.

- Compare protected and control traffic from every K3s node in the private
  BMSandbox rehearsal. Require node identity checks around denied paths.

- Document the BMOps Flannel correction, gateway upgrade risk and remaining
  acceptance work in the [coordination handoff](session.md).
- Exercise the BMOps HTTPS client against a disposable managed route on
  port 443, including wrong responses, stale certificates and withdrawal (#4).
- Hold route reservations after interrupted activation until every gateway
  reports the disabled revision. Test recovery after lost replies (#4).
- Compare per-gateway operator evidence against desired routes and record
  Wintermute Caddy dependencies for staged migration (#4).
- Store internal route intent with revision checks, approval, retirement
  and reservations for services awaiting container migration (#4).
- Measure startup forwarding while the first backend TLS check is pending
  and verify withdrawal after failure in the native fixture (#3).
- Rehearse a dedicated VIP 443 listener alongside host-specific Apache
  HTTPS without changing the installed gateway default (#4).
- Exercise a separate pre-NAT smoke policy in disposable network namespaces
  and compare private pod access on the three gateway nodes (#3).
- Add the managed route v1 preview, disabled v2 candidate and BMSandbox
  request examples for operator integration tests (#4).

### Changed

- Update the local manager and all 15 BMForge skills to v0.39.3
  (`9ffb5cec0bc3`). Align the scenario links and document how to
  distinguish the managed listener from the default during upgrades.

## [0.5.1] - 2026-12-23 @ 06:22

### Summary

The K3s smoke test now prefers a ready local pod for node-originated checks.
The live exercise measured two gateway handovers and identified DNS and
source-address checks required before onboarding applications.

### Fixed

- Request PreferSameNode in the temporary K3s Service to address intermittent
  local NodePort timeouts observed on the lab cluster. Check the rendered
  policy and registration against the fixture.

### Changed

- Record the live rollout, handover timings, cleanup, Fedora SELinux and
  dynamic DNS corrections, and the remaining pre-NAT access risk (#3).

### Added

- Expand the three-node smoke procedure with isolation checks, failure
  drills, stop conditions and a separate live evidence record (#3).
- Check rejection of TLS connections without SNI in the native HAProxy test.

## [0.5.0] - 2026-12-23 @ 05:15

### Summary

Codex now tracks BMCyber tasks in DevLog, including reviews and maintenance.
The gateway now balances encrypted connections across K3s nodes and keeps
applications internal unless explicitly published.

### Added

- Route version 2 TLS hostnames to dedicated NodePorts on Paris, Kermit and
  Islands. Verify backend certificates on health checks. Keep the local
  readiness certificate separate from application traffic. Supply the
  public CA bundle at `/etc/bmcyber/backend-ca.pem` before enabling routes.
- Add an isolated TLS failover exercise and an internal K3s smoke workload
  to test the path before rec-city-bm is available.
- Reject enabled version 1 HTTP routes before upgrade. Disable them first,
  then review whole-service access before enabling a version 2 route.

### Fixed

- Test the CLI timeout independently of Fail2ban's command retries. A
  failed native action can invoke the CLI again after an uncertain reply.

### Changed

- Pin BMForge Keepalived 0.1.0, testing 0.2.0 and checkpoint 0.1.0 for
  gateway design, failure testing and iteration review.
- Pin BMForge containerization 0.7.0 and document how K3s workloads relate
  to the native gateway.
- Refresh the BMForge manager and ten existing skills to `07deec181a5d`.
  Pin `bmforge-dl` 0.4.0 and document how to start, resume and close tasks.

## [0.4.8] - 2026-12-19 @ 16:31

### Summary

Enabling a hostname now exposes only the HTTP methods and paths the
application explicitly lists. An omitted or empty list denies all public requests.

### Changed

- Add `load_balancing.endpoints` to version 1 registrations. Review enabled
  registrations before upgrading. HAProxy matches each method and path
  together and keeps probes private. MyCount lists its three public operations
  with routing still disabled. Document migration and test registration
  validation, upgrades and request forwarding through a local TLS gateway.

## [0.4.7] - 2026-12-19 @ 16:08

### Summary

Successful installs and upgrades now print one confirmation line. If a
check fails, operators see the failed command and its diagnostics.

### Fixed

- Capture routine dependency, configuration and client help output while
  keeping all validation steps. Report both output streams on failure,
  including partial results on timeout. Test the CLI with an offline
  install and upgrade, failed validation and a timeout.

## [0.4.6] - 2026-12-19 @ 16:04

### Summary

Operators can prepare a 0.4.3 core installation for the standard upgrade
without uninstalling BMCyber or clearing active firewall bans.

### Added

- Add a checkout-only MyCount cleanup command with explicit preview and
  apply modes. Verify ownership and the remaining Fail2ban configuration,
  delete only the obsolete jail and filter without backup, then update the
  service inventory. Document and test interrupted cleanup and upgrade.

## [0.4.5] - 2026-12-19 @ 15:55

### Summary

Applications can request HTTPS load balancing, journal protection or both
through a reviewed JSON declaration. MyCount is the first registration,
with routing and enforcement off by default.

### Added

- Validate versioned application declarations and generate host-specific
  HAProxy routes, backend health checks and client IP headers. Keep the
  readiness probe private and deny requests without a matching route.
- Document the registration contract and offline configuration check.
  Test a second application through onboarding and removal, native TLS
  routing, unhealthy backends and effective Fail2ban overrides. Reject
  unowned declarations and retain a valid empty application directory
  after the final registration is removed.

### Changed

- Replace fixed MyCount policy files with per-rule native Fail2ban defaults.
  Track installed jail names through upgrade and removal, preserving
  operator overrides. Require timestamp-free journal events and verified
  producers before enabling detection. MyCount no longer emits these events.
  Existing installations with the old ownership layout need explicit
  retirement before adopting the new layout.

## [0.4.3] - 2026-12-19 @ 15:35

### Summary

BMCyber can now serve a floating HTTPS address with no applications configured.
The gateway checks local TLS readiness and denies every public request.

### Added

- Add an opt-in HAProxy listener on `192.168.0.10:9443` and a separate
  Keepalived election for Paris, Kermit and Islands. Preserve Galera,
  Apache and Java services and keep certificate delivery external.
- Validate the certificate and both native configurations before stopping
  services. Manage gateway units in order across installation, upgrade,
  service control and removal. Document rollout and test handover,
  recovery, loss of all candidates and default denial in an isolated VM.

### Fixed

- Request Fail2ban at boot through BMCyber's systemd unit and order the
  local blocking service before Fail2ban. Keep both MyCount jails disabled
  by default.

## [0.4.2] - 2026-12-19 @ 15:11

### Summary

BMCyber now waits for Fail2ban to answer before reloading its MyCount jails,
so a slow control socket no longer causes an immediate startup failure.

### Fixed

- During install, upgrade, start and restart, retry only `fail2ban-client ping`
  for up to 10 seconds. On timeout, report the failure, skip jail reloads
  and preserve the last successful deployment version. Document recovery
  and test delayed readiness, timeouts and command failures.

## [0.4.1] - 2026-12-19 @ 15:01

### Summary

Installation and upgrades now recognize Fedora's Fail2ban launcher while
still requiring the system Python interpreter and a readable journal.

### Fixed

- Check the interpreter path separately from flags such as `-sP` in the
  `fail2ban-server` shebang. Cover install, upgrade and their `--check`
  modes, including rejection of missing shebangs and other interpreters.

## [0.4.0] - 2026-12-19 @ 14:49

### Summary

Refactor installation and service controls and add two initially disabled MyCount jails that use the existing ban action and kernel expiry. Refresh the pinned BMForge skills and add guidance for managing gateway credentials and tracing requirements to tests.

### Added

- Pin BMForge Credentials `0.2.0` for delivery of externally issued TLS secrets and UP Docs `0.1.0` for linking gateway use cases to design, implementation and tests. This adds guidance and templates only.
- Add a native journal-aware MyCount filter scoped to `mycount-server.service`, plus independent disabled flood (60 requests/60 seconds) and malformed-payload (5 events/60 seconds) jails. Match numeric IPv4/IPv6 with native journal-prefix handling and keep Fail2ban's 20-hour ticket interval separate from BMCyber's 20–24-hour enforcement policy.
- Manage both owned jails in explicit service order, preserve operator jail settings through upgrade/uninstall/reinstall, and leave unrelated jails running. Add native Fail2ban configuration/counter/action tests with synthetic journal metadata and real CLI/IPC failures; document the outstanding real Caddy/MyCount/systemd acceptance before activation.

### Removed

- Remove the unused `fail2safe` filter, sample MyCount logfile jail, its retention and controls, polling integration test, and obsolete English/Ukrainian integration guides. Retain the ban service, acknowledged client and ban-only Fail2ban action for the journal integration.
- Drop preservation and restoration of the unused jail across upgrade, uninstall and reinstall. Existing deployments are disposable, so no migration is provided; this change does not modify or redeploy Wintermute.

### Changed

- Refresh the eight existing BMForge skills and local manager to BMForge `0.28.0` (`69bfb762d812`). The manager can now verify pinned files without Git or network access. The new Fail2ban `0.3.1` and installation `0.2.0` specifications are guidance only. The MyCount filter still expects an application timestamp and the installer still follows `0.1.3`.
- Move deployment and host-resource interfaces into `bmcyber/interface/`, centralize deployment/service identifiers, and share systemd controls between installation and the service CLI. Run `scripts/services` through the installed production venv and use English catalogue keys for installation and service-control CLI messages.
- Apply installation specification `0.1.3` to the actual installer: reject editable/development requirements and damaged or globally exposed environments; verify host venv support before mutation, run deployed `pip check` and runtime imports before activation, and retain last-successful markers on failure.
- Preflight native Fail2ban journal bindings and system-journal access with the verified host interpreter before install/upgrade changes. Uninstall requires the native client only when stopping a running Fail2ban integration; journal access is not required for removal.
- Extend failure, ownership and service-order coverage, including real offline dependency installation/upgrade and deployed entry-point imports with the checkout unavailable; refresh operator documentation.
- Refresh all eight installed BMForge skill bundles and the project-local manager to upstream revision `efb49f99fc86`; update each bundle's integrity fingerprint and source revision in the lock file.
- Update the pinned Fail2ban specification from `0.2.0` to `0.3.0` and installation specification from `0.1.2` to `0.1.3`, including the bundled installer template and shared component catalogue. This maintenance update does not migrate application code, add optional skills, install dependencies or alter host configuration.

## [0.3.1] - 2026-10-31 @ 11:03

### Summary

Deploy BMCyber with its own managed Python environment so running services and Fail2ban clients never depend on a development checkout or globally installed PyZMQ. Refresh the pinned BMForge installation guidance and starter installer template to support application-owned production Python environments.

### Changed

- Update `bmforge-installation` from `0.1.1` to `0.1.2` and refresh the installer template bundled with `bmforge-project` at cached BMForge revision `f2fe90fd395e`; record both bundle fingerprints and revisions in the lock file.
- Include production virtual-environment ownership, dependency installation and deployed-path guidance in the pinned bundles.
- Create/reuse `/opt/prod/bmcyber/.venv` during installation and upgrades, install pinned `requirements.txt` dependencies, and verify deployed modules before activating the service.
- Run the systemd service, Fail2ban action client and health probe with the production venv interpreter; require only Python venv/ensurepip in host preflight.
- Track virtual-environment ownership in the install manifest, refuse unowned environments and remove only owned environments on uninstall; keep successful version markers gated by health checks.
- Add lifecycle and isolation tests, fix the outdated 0.0.0 assertion, and update English and Ukrainian operator guides.

## [0.3.0] - 2026-10-31 @ 08:58

This release is named for the element **Seaborgium  (Sg)**. Seaborgium was named after Glenn Seaborg while he was still alive, an unusual honor for an element discoverer.

### Summary

Make BMCyber's GitHub Pages documentation available in Ukrainian using R3el's existing locale and shared language selector.

### Added

- Translate the homepage, installation and operation guide, and application security-log integration guide using `lang: uk`, `locale: uk` and paired translation keys.
- Add `/uk/` and `/uk/pages/.../` URLs with localized navigation, baseurl-aware links and stable section anchors; retain the English-only changelog and unchanged executable examples.

## [0.2.0] - 2026-10-31 @ 08:30

### Summary

Refresh the pinned BMForge engineering guidance and prepare BMCyber documentation for GitHub Pages using BMForge's canonical scaffold, with BMDynIP as the project reference.

### Added

- Install the pinned BMForge GitHub Pages skill `0.1.0` at cached revision `1f98e6dc89ba`.
- Add the shared dark theme configuration and main-only GitHub Pages workflow for `bmcyber.osoyalce.com`, reusing BMDynIP's author settings and BMCyber's existing logo.

### Changed

- Update all seven installed skill bundles and their integrity locks to cached BMForge revision `1f98e6dc89ba`; component specification versions remain unchanged.
- Refresh the shared component catalogue and manager with support for the optional GitHub Pages skill; application dependencies remain unchanged.
- Move the detailed README overview to the documentation homepage, retain a short website-linked README, and add English metadata and baseurl-aware navigation to both existing guides.
- Ignore generated Jekyll output and exclude application source, configuration and tooling from the documentation site.

## [0.1.0] - 2026-10-31 @ 06:54

This release is named for the element **Nobelium (No)**. Nobelium was named for Alfred Nobel, the inventor whose fortune established the Nobel Prizes.

### Summary

Implement host-local timed IP blocking through a root IPC service, a Fail2ban action client and nftables. BMCyber selects the default 20–24-hour duration while the kernel owns expiry; group permissions restrict local callers and the application keeps no ban state.

### Added

- Install the project, constants, localization, and installation skills with a local manager and revision lock.
- Add project instructions, BMCyber application metadata, and release tooling with deployment-disabled lifecycle stubs.
- Document application log registration, the proposed `fail2safe` event format, trusted client IP handling, and validation requirements for timed bans in `pages/application-log-integration.md`.
- Pin BMForge ZMQ 0.4.0, Fail2ban 0.1.0, and nftables 0.1.0 skills at cached source revision `0002bd59ee8e` for the agreed host-local blocking implementation.
- Add the root IPC service, ban/health protocol, validated policy configuration, English CLI catalogue, and nftables adapter with owned-table verification and no persistent ban tracking.
- Add native Fail2ban filter, ban-only action and disabled MyCount jail, plus sequential service controls and complete install/upgrade/uninstall ownership and health verification.
- Add unit and lifecycle tests, isolated native firewall/Fail2ban/root-service/permission checks, and installation and operation documentation.

### Changed

- Update the pinned Fail2ban and nftables contracts to `0.2.0` from BMForge `0.19.1` (`609326cb618e`): use ban-only actions and kernel-owned expiry without application ban tracking or saved deadlines.
- Point offline BMForge checks at the dedicated clean main cache; retain the other five pinned skills and the unchanged manager.
- Refresh the application integration guide with root/group IPC permissions, the native Fail2ban ticket interval, JSON policy configuration, and stateless restart/reboot behavior.
