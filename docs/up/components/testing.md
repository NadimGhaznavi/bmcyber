# UC-TESTING · Evaluate an iteration

[Project scenarios](../README.md) · [bmforge-testing](../../../.agents/skills/bmforge-testing/references/specification.md) `0.2.0` · [Pin](../../../.agents/bmforge/lock.json)

The maintainer wants to test the path intended for rec-city-bm without
depending on its release. Check two independent hostnames, backend TLS
identity, source restrictions, explicit publication, unknown names and
loss of one backend. A successful connection alone could hide a wrong
pool or a proxy that decrypts traffic.

[Native checks](../../../tests/test_routes_native.py) exercise the proxy.
[Installer checks](../../../tests/test_installation.py) exercise candidate
rejection and service order. Only a separate lab run can establish actual
K3s reachability, client source preservation and VIP takeover.
