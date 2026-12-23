# UC-ID · Verb and goal

[Project scenarios](README.md) · [Analysis](#analysis) · [Design](#design) · [Artifacts](#artifacts) · [Acceptance](#acceptance)

[USDP glossary](../../.agents/skills/bmforge-up-docs/references/usdp.md#glossary)

**Intent** — Proposed, inferred or approved. Cite the requirement or decision.
**Scope** — Name the system boundary, iteration objective and decision owner.

## Use case

- **Actor and trigger** — Who needs what, under which conditions?
- **Main flow** — What does the actor do and what observable outcome follows?
- **Alternative** — What changes or remains unchanged on the important exception?

## Analysis

Which [analysis classes](../../.agents/skills/bmforge-up-docs/references/usdp/analysis.md)
explain this outcome? Describe the collaboration in domain language.
Link a shared rule to the other goals that depend on it.

## Design

Name the activity, interfaces, entities and ownership boundaries that matter.
Explain the interaction and failure path. Link shared component scenarios.
Replace the sketch with the actual participants and messages or remove it
when prose alone explains the decision.

Show the shared request once. Use an `alt` fragment to name the condition
for each reply. On acceptance the boundary shows the confirmed result.
On refusal it explains why the state is unchanged.

<details>
<summary>Accept or refuse a request · BMUml sequence</summary>

```json bmuml
{
  "type": "sequence",
  "title": "Accept or refuse a request",
  "lifelines": [
    {"id": "user", "name": "User"},
    {"id": "boundary", "name": "Boundary"},
    {"id": "activity", "name": "Activity"}
  ],
  "messages": [
    {"id": "m1", "from": "user", "to": "boundary", "label": "Request outcome"},
    {"id": "m2", "from": "boundary", "to": "activity", "label": "Submit validated input"},
    {"id": "m3", "from": "activity", "to": "boundary", "label": "Confirmed result", "kind": "reply"},
    {"id": "m4", "from": "boundary", "to": "user", "label": "Show result", "kind": "reply"},
    {"id": "m5", "from": "activity", "to": "boundary", "label": "Reason for refusal", "kind": "reply"},
    {"id": "m6", "from": "boundary", "to": "user", "label": "Explain unchanged state", "kind": "reply"}
  ],
  "fragments": [
    {"operator": "alt", "operands": [
      {"guard": "accepted", "messageIds": ["m3", "m4"]},
      {"guard": "refused", "messageIds": ["m5", "m6"]}
    ]}
  ]
}
```

</details>

## Artifacts

**Implementation** — Link the files and symbols that realize the decision.
Identify shared rules and the other scenarios they affect.

**Deployment** — Where relevant, identify the artifact, target and configuration
source. Link version evidence separately. Mark missing or planned work.

## Acceptance

If the project maintains a test model, link its case IDs and evaluation
here in place of repeating their contents.

| Scenario | Initial state and input | Expected outcome and invariant | Procedure or test | Result, revision and environment |
| --- | --- | --- | --- | --- |
| Main | Define the trigger | Define the outcome | Identify a check | Not run |
| Alternative | Define the exception | Define the invariant | Identify a check | Not run |

**Release review** — Link the review or record the baseline, affected views,
unchanged decisions and why, coverage gaps and disposition. Distinguish
candidate results, publication and each deployment.

## Open decisions

List differences between approved intent and observations. Identify the
decision needed and its impact. Remove resolved questions after recording
the decision and updating the trace.
