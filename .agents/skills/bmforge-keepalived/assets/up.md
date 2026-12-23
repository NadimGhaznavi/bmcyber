# UC-KEEPALIVED · Move a service address to a ready node

[Project scenarios](../README.md) · [bmforge-keepalived](../../../.agents/skills/bmforge-keepalived/references/specification.md) `__SPEC_VERSION__` · [Pin](../../../.agents/bmforge/lock.json)

**Starter · unverified.** Confirm the project goal and record the decision before treating it as approved.

## Use case

A client accesses a stable address. When the owner fails, a ready peer takes over. With no ready peers the address stays unassigned.

[Analysis](#analysis) · [Design](#design) · [Artifacts](#artifacts) · [Acceptance](#acceptance)

## Analysis

Keepalived elects the owner. Each service proves local readiness independently of the address. The operator owns the interruption budget and partition response.

## Design

Track the local interface and bounded readiness command. Check standby startup, the preemption policy and neighbor convergence at the router.

## Acceptance

Measure new requests during owner loss, local probe failure and recovery. Observe all candidates unhealthy and a partition on an isolated segment.

**Evidence** — Not run. Link tests and record the revision and observed results.

## Artifacts

Link group settings, the readiness command, service controls and client observations.
