# Containerized application boundary

[Project scenarios](../README.md) · [Containerization 0.7.0](../../../.agents/skills/bmforge-containerization/references/specification.md) · [Pin](../../../.agents/bmforge/lock.json)

The maintainer selected this skill to inform the gateway design. HAProxy
and Keepalived run on the hosts. The applications they serve run in K3s.
The first test workload stands in for rec-city-bm until it is available.

The application owner builds and publishes the image and provisions any
resources. The orchestrator runs it and exposes a Service. BM Cyber needs
a reachable TLS endpoint for that Service. An image receipt alone cannot
establish reachability or readiness.

The [credential contract](../../../.agents/skills/bmforge-credentials/references/specification.md)
covers Secret delivery to workloads. TLS passthrough leaves the server key
with the workload. No image publication, resource provisioning or container
distribution of BM Cyber is part of this iteration.

## Verification

Run `python3 .agents/bmforge/manage.py verify --project .` to check the pin.
Test the running workload through the VIP separately from image publication.
