# UC-NFTABLES · Expire a temporary address block

[Project scenarios](../README.md) · [bmforge-nftables](../../../.agents/skills/bmforge-nftables/references/specification.md) `__SPEC_VERSION__` · [Pin](../../../.agents/bmforge/lock.json)

**Starter · unverified.** Confirm the project goal and record the decision before treating it as approved.

## Use case

The host service requests a timed block. The kernel expires it at the end of the interval. A rejected operation returns an error.

[Analysis](#analysis) · [Design](#design) · [Artifacts](#artifacts) · [Acceptance](#acceptance)

## Analysis

The service owns duration policy. The host enforcement interface applies the decision. The kernel owns live state and expiry.

## Design

Limit the adapter to the application’s own timed sets. Keep unrelated firewall state untouched and omit application expiry trackers.

## Acceptance

In an isolated fixture, check insertion, expiry, failure reporting and preservation of unrelated state.

**Evidence** — Not run. Link tests and record the revision and observed results.

## Artifacts

Link the adapter, owned table definition and isolated checks.
