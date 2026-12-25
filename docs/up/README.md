# BMCyber scenarios

[Jackfish 0.5.2 release review](jackfish.md) covers gateway upgrades, managed routing and open operator checks.

- [VIP failover](components/keepalived.md), [test plan](components/testing.md) and [iteration review](components/checkpoint.md) cover the K3s gateway.

- [Containerized application boundary](components/containerization.md) describes what K3s provides to the native gateway.

- [UC-DL · Track project work through DevLog](components/dl.md)
  covers automatic time tracking for BMCyber maintenance.

- [UC-GATEWAY · Balance K3s connections through a floating VIP](gateway.md)
  covers the three lab nodes, local service checks and address failover.
  See the [Magnolia review](magnolia.md) for verification scope.
- [UC-APPLICATIONS · Register an application for shared services](applications.md)
  covers the JSON handoff, NodePort exposure and native journal policies.
- [UC-MANAGED-ROUTE, UC-ROUTE-INSPECTION and UC-ROUTE-RECOVERY](managed-routing.md)
  cover the BMOps operator exchange, serving state and interrupted changes.
- [Wintermute migration](wintermute.md) records which existing Caddy
  behaviours need explicit acceptance before retirement.
