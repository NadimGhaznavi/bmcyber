# UC-FAIL2BAN · Request a local ban for a matching event

[Project scenarios](../README.md) · [bmforge-fail2ban](../../../.agents/skills/bmforge-fail2ban/references/specification.md) `__SPEC_VERSION__` · [Pin](../../../.agents/bmforge/lock.json)

**Starter · unverified.** Confirm the project goal and record the decision before treating it as approved.

## Use case

A host operator defines a policy for events from a service. A qualifying event leads to a local request. A failed acknowledgement remains visible.

[Analysis](#analysis) · [Design](#design) · [Artifacts](#artifacts) · [Acceptance](#acceptance)

## Analysis

The journal supplies service events. The policy counts qualifying events and requests a decision from the blocking service.

## Design

Keep matching and thresholds in the native jail. Send a bounded request over the local ZeroMQ interface. The service chooses the duration.

## Acceptance

Check that a matching fixture produces the intended request and that a failed acknowledgement produces an error. Record native journal checks separately.

**Evidence** — Not run. Link tests and record the revision and observed results.

## Artifacts

Link the filter, jail, action client and integration checks.
